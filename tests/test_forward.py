# Copyright (c) 2016-2026 by Ron Frederick <ronf@timeheart.net> and others.
#
# This program and the accompanying materials are made available under
# the terms of the Eclipse Public License v2.0 which accompanies this
# distribution and is available at:
#
#     http://www.eclipse.org/legal/epl-2.0/
#
# This program may also be made available under the following secondary
# licenses when the conditions for such availability set forth in the
# Eclipse Public License v2.0 are satisfied:
#
#    GNU General Public License, Version 2.0, or any later versions of
#    that license
#
# SPDX-License-Identifier: EPL-2.0 OR GPL-2.0-or-later
#
# Contributors:
#     Ron Frederick - initial implementation, API, and documentation
#     Sean Li - regression test for disconnects during forwarding setup

"""Unit tests for AsyncSSH forwarding API"""

import asyncio
import codecs
import contextlib
import errno
import os
import pkgutil
import socket
import sys
import unittest

from typing import Any, List, Set, cast
from unittest.mock import Mock, patch

import asyncssh
from asyncssh.constants import OPEN_CONNECT_FAILED
from asyncssh.forward import SSHForwarder, SSHLocalForwarder
from asyncssh.forward import SSHLocalPathForwarder, SSHLocalPortForwarder
from asyncssh.forward import forward_tracked_remote_port
from asyncssh.listener import _bind_tcp_local_listeners
from asyncssh.listener import create_unix_forward_listener
from asyncssh.misc import maybe_wait_closed, write_file
from asyncssh.packet import String, UInt32
from asyncssh.public_key import CERT_TYPE_USER
from asyncssh.socks import SOCKS5, SOCKS5_AUTH_NONE, SSHSOCKSForwarder
from asyncssh.socks import SOCKS4_OK_RESPONSE, SOCKS5_OK_RESPONSE_HDR

from .server import Server, ServerTestCase
from .util import add_async_tests, also_async, asynctest, cancel_during
from .util import close_after, echo, make_certificate, track_calls
from .util import try_remove, wait_channels_closed, wait_for_condition


def _echo_non_async(stdin, stdout, stderr=None):
    """Non-async version of echo callback"""

    conn = stdin.get_extra_info('connection')
    conn.create_task(echo(stdin, stdout, stderr))


def _listener(_orig_host, _orig_port):
    """Handle a forwarded TCP/IP connection"""

    return echo


def _listener_non_async(_orig_host, _orig_port):
    """Non-async version of handler for a forwarded TCP/IP connection"""

    return _echo_non_async


def _unix_listener():
    """Handle a forwarded UNIX domain connection"""

    return echo


def _unix_listener_non_async():
    """Non-async version of handler for a forwarded UNIX domain connection"""

    return _echo_non_async


async def _pause(reader, writer):
    """Allow buffered data to build up and trigger a pause"""

    with track_calls('asyncssh.forward.SSHForwarder.pause_writing') as paused:
        await wait_for_condition(lambda: paused)

    await reader.read()
    writer.close()
    await maybe_wait_closed(writer)


async def _async_runtime_error(_reader, _writer):
    """Raise a runtime error"""

    raise RuntimeError('Async internal error')


_REQUEST = b'request\n'
_RESPONSE = b'a distinctly different response\n'


async def _reply(reader, writer):
    """Answer a request with a response which is not an echo of it"""

    await reader.readline()

    writer.write(_RESPONSE)
    await writer.drain()

    writer.close()
    await maybe_wait_closed(writer)


class _Recorder:
    """Mixin which records a tracker's lifecycle and forwarded bytes"""

    def __init__(self):
        self.events = []
        self.local = b''
        self.remote = b''
        self.lost = asyncio.Event()

    def connection_lost(self, exc):
        """Record the connection closing"""

        self.events.append(('lost', exc))
        self.lost.set()

    def forward_local_bytes(self, data):
        """Record bytes generated on the local host"""

        self.local += data

    def forward_remote_bytes(self, data):
        """Record bytes received over SSH"""

        self.remote += data

    def kinds(self):
        """Return the kinds of events recorded, in order"""

        return [event[0] for event in self.events]


class _PortRecorder(_Recorder, asyncssh.SSHPortForwardTracker):
    """Port tracker which records its lifecycle and forwarded bytes"""

    def connection_made(self, forwarder, orig_host, orig_port):
        """Record the new connection"""

        self.events.append(('made', forwarder, orig_host, orig_port))


class _PathRecorder(_Recorder, asyncssh.SSHPathForwardTracker):
    """Path tracker which records its lifecycle and forwarded bytes"""

    def connection_made(self, forwarder):
        """Record the new connection"""

        self.events.append(('made', forwarder))


class _PortCloser(_PortRecorder):
    """Port tracker which closes the forwarder as soon as it's made"""

    def connection_made(self, forwarder, orig_host, orig_port):
        """Record the new connection and close it"""

        super().connection_made(forwarder, orig_host, orig_port)
        forwarder.close()


class _PathCloser(_PathRecorder):
    """Path tracker which closes the forwarder as soon as it's made"""

    def connection_made(self, forwarder):
        """Record the new connection and close it"""

        super().connection_made(forwarder)
        forwarder.close()


class _Buggy:
    """Mixin whose byte and lost hooks record their use and then raise"""

    # pylint: disable=unused-argument

    hooks: Set[str] = set()

    def connection_lost(self, exc):
        """Record the hook and raise"""

        self.hooks.add('connection_lost')
        raise RuntimeError('lost boom')

    def forward_local_bytes(self, data):
        """Record the hook and raise"""

        self.hooks.add('forward_local_bytes')
        raise RuntimeError('local boom')

    def forward_remote_bytes(self, data):
        """Record the hook and raise"""

        self.hooks.add('forward_remote_bytes')
        raise RuntimeError('remote boom')


class _BuggyPort(_Buggy, asyncssh.SSHPortForwardTracker):
    """Port tracker whose hooks all raise"""

    def connection_made(self, forwarder, orig_host, orig_port):
        """Record the hook and raise"""

        self.hooks.add('connection_made')
        raise RuntimeError('made boom')


class _BuggyPath(_Buggy, asyncssh.SSHPathForwardTracker):
    """Path tracker whose hooks all raise"""

    def connection_made(self, forwarder):
        """Record the hook and raise"""

        self.hooks.add('connection_made')
        raise RuntimeError('made boom')


def _recording(cls):
    """Return a list of trackers and a factory which adds to it"""

    trackers = []

    def factory():
        """Create and record a new tracker"""

        tracker = cls()
        trackers.append(tracker)
        return tracker

    return trackers, factory


def _broken_factory():
    """Fail to return a tracker"""

    raise RuntimeError('factory boom')


class _EOFSession(asyncssh.SSHTCPSession):
    """TCP session which sends data and EOF as soon as it's opened"""

    def connection_made(self, chan):
        """Send data and EOF right after the open confirmation"""

        chan.write(_RESPONSE)
        chan.write_eof()


@contextlib.contextmanager
def _closed_port():
    """Reserve a local TCP port with nothing listening on it"""

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        yield sock.getsockname()[1]


class _ClientConn(asyncssh.SSHClientConnection):
    """Patched SSH client connection for unit testing"""

    async def make_global_request(self, request, *args):
        """Send a global request and wait for the response"""

        return await self._make_global_request(request, *args)


async def _sync_with_client(conn):
    """Wait for a client to process everything a server has sent so far

       This opens a connection which the client will reject. Everything
       the client sent prior to receiving this request will have also been
       received by the time this returns.

    """

    with contextlib.suppress(asyncssh.ChannelOpenError):
        await conn.open_connection('unknown', 65535)


async def _close_conn(conn):
    """Close a connection and wait for it to be cleaned up"""

    conn.abort()
    await conn.wait_closed()


@contextlib.contextmanager
def _close_during_listen(name):
    """Close the SSH connection while a listener is being opened

       This returns a list of the listeners which were opened.

    """

    async def _create_listener(conn, *args):
        """Open a listener and then close the SSH connection"""

        listener = await create_listener(conn, *args)
        listeners.append(listener)

        await _close_conn(conn)
        return listener

    target = 'asyncssh.connection.' + name
    create_listener = pkgutil.resolve_name(target)
    listeners: List[asyncssh.SSHListener] = []

    with patch(target, _create_listener):
        yield listeners


class _ClosingListener(asyncssh.SSHListener):
    """A listener returned after the SSH connection has closed"""

    closed = 0

    def close(self):
        """Record that this listener was closed"""

        _ClosingListener.closed += 1

    async def wait_closed(self):
        """Wait for the listener to close"""


class _EchoPortListener(asyncssh.SSHListener):
    """A TCP listener which opens a connection that echoes data"""

    def __init__(self, conn):
        super().__init__()

        self._conn = conn

        conn.create_task(self._open_connection())

    async def _open_connection(self):
        """Open a forwarded connection that echoes data"""

        # Make sure the client has set up the listener
        await _sync_with_client(self._conn)
        reader, writer = await self._conn.open_connection('open', 65535)
        await echo(reader, writer)

    def close(self):
        """Stop listening for new connections"""

    async def wait_closed(self):
        """Wait for the listener to close"""


class _EchoPathListener(asyncssh.SSHListener):
    """A UNIX domain listener which opens a connection that echoes data"""

    def __init__(self, conn):
        super().__init__()

        self._conn = conn

        conn.create_task(self._open_connection())

    async def _open_connection(self):
        """Open a forwarded connection that echoes data"""

        # Make sure the client has set up the listener
        await _sync_with_client(self._conn)
        reader, writer = await self._conn.open_unix_connection('open')
        await echo(reader, writer)

    def close(self):
        """Stop listening for new connections"""

    async def wait_closed(self):
        """Wait for the listener to close"""


class _TCPConnectionServer(Server):
    """Server for testing direct and forwarded TCP connections"""

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        """Handle a request to create a new connection"""

        if dest_port == 1:
            return False
        elif dest_port == 7:
            return (self._conn.create_tcp_channel(), echo)
        elif dest_port == 8:
            return _pause
        elif dest_port == 9:
            self._conn.close()
            return (self._conn.create_tcp_channel(), echo)
        elif dest_port == 10:
            return _async_runtime_error
        else:
            return True

    def server_requested(self, listen_host, listen_port):
        """Handle a request to create a new socket listener"""

        if listen_host == 'open':
            return _EchoPortListener(self._conn)
        else:
            return listen_host != 'fail'


class _TCPAsyncConnectionServer(_TCPConnectionServer):
    """Server for testing async direct and forwarded TCP connections"""

    async def server_requested(self, listen_host, listen_port):
        """Handle a request to create a new socket listener"""

        if listen_host == 'delay':
            # Wait for the client to queue more requests behind this one
            await _sync_with_client(self._conn)
            return False
        elif listen_host == 'close':
            await _close_conn(self._conn)
            return _ClosingListener()
        elif listen_host == 'open':
            return _EchoPortListener(self._conn)
        else:
            return listen_host != 'fail'


class _TCPAcceptHandlerServer(Server):
    """Server for testing forwarding accept handler"""

    async def server_requested(self, listen_host, listen_port):
        """Handle a request to create a new socket listener"""

        def accept_handler(_orig_host: str, _orig_port: int) -> bool:
            return True

        return accept_handler


class _UNIXConnectionServer(Server):
    """Server for testing direct and forwarded UNIX domain connections"""

    def unix_connection_requested(self, dest_path):
        """Handle a request to create a new UNIX domain connection"""

        if dest_path == '':
            return True
        elif dest_path == '/echo':
            return (self._conn.create_unix_channel(), echo)
        else:
            return False

    def unix_server_requested(self, listen_path):
        """Handle a request to create a new UNIX domain listener"""

        if listen_path == 'open':
            return _EchoPathListener(self._conn)
        else:
            return listen_path != 'fail'


class _UNIXAsyncConnectionServer(_UNIXConnectionServer):
    """Server for testing async direct and forwarded UNIX connections"""

    async def unix_server_requested(self, listen_path):
        """Handle a request to create a new UNIX domain listener"""

        if listen_path == 'close':
            await _close_conn(self._conn)
            return _ClosingListener()
        elif listen_path == 'open':
            return _EchoPathListener(self._conn)
        else:
            return listen_path != 'fail'


class _UpstreamForwardingServer(Server):
    """Server for testing forwarding between SSH connections"""

    def __init__(self, upstream_conn):
        super().__init__()

        self._upstream_conn = upstream_conn

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        """Handle a request to create a new connection"""

        return self._upstream_conn

    def unix_connection_requested(self, dest_path):
        """Handle a request to create a new UNIX domain connection"""

        return self._upstream_conn


class _CheckForwarding(ServerTestCase):
    """Utility functions for AsyncSSH forwarding unit tests"""

    async def _check_close_during_listen(self, name, coro_func, exc):
        """Check a listener is closed if the connection closes during setup"""

        # pylint: disable=protected-access

        with _close_during_listen(name) as listeners:
            async with self.connect() as conn:
                with self.assertRaises(exc):
                    await coro_func(conn)

            await wait_for_condition(lambda: listeners)
            listener = listeners[0]

            await wait_for_condition(lambda: not listener._conn)

            self.assertFalse(any(server.is_serving()
                                 for server in listener._servers))

        self.assertEqual(len(listeners), 1)

    async def _check_close_before_listen(self, coro_func):
        """Check a listener returned after the connection closes is closed"""

        _ClosingListener.closed = 0

        async with self.connect() as conn:
            with self.assertRaises((asyncssh.ChannelListenError,
                                    asyncssh.ConnectionLost)):
                await coro_func(conn)

        await wait_for_condition(lambda: _ClosingListener.closed)

    async def _check_echo_line(self, reader, writer, encoded=False):
        """Check if input lines are properly echoed back"""

        line: Any = str(id(self)) + '\n'

        if not encoded:
            line = line.encode('utf-8')

        # The first line may be sent before a forwarded connection is fully
        # open, but the second is always sent after that
        for _ in range(2):
            writer.write(line)
            await writer.drain()

            self.assertEqual((await reader.readline()), line)

        writer.close()
        await maybe_wait_closed(writer)

    async def _check_echo_block(self, reader, writer):
        """Check if a block of data is properly echoed back"""

        data = 4 * [1025*1024*b'\0']

        writer.writelines(data)
        await writer.drain()
        writer.write_eof()

        result = await reader.read()

        #await reader.channel.wait_closed()
        writer.close()

        self.assertEqual(b''.join(data), result)

    async def _check_local_connection(self, listen_port):
        """Open a local connection and test if an input line is echoed back"""

        reader, writer = await asyncio.open_connection('127.0.0.1',
                                                       listen_port)

        await self._check_echo_line(reader, writer)

    async def _check_local_unix_connection(self, listen_path):
        """Open a local connection and test if an input line is echoed back"""

        reader, writer = \
            await cast(Any, asyncio).open_unix_connection(listen_path)

        await self._check_echo_line(reader, writer)

    async def _check_reply(self, reader, writer):
        """Send a request and check the distinct reply to it"""

        writer.write(_REQUEST)
        await writer.drain()

        self.assertEqual((await reader.readline()), _RESPONSE)

        writer.close()
        await maybe_wait_closed(writer)

    async def _check_closed(self, reader, writer):
        """Check that a connection is closed without any data"""

        # Refused connections can take over two seconds to fail on Windows
        try:
            self.assertEqual((await asyncio.wait_for(reader.read(), 10)), b'')
        finally:
            writer.close()
            await maybe_wait_closed(writer)

    def _check_made_lost(self, trackers, exc=None):
        """Check that one tracker was made and then lost once"""

        self.assertEqual(len(trackers), 1)
        self.assertEqual(trackers[0].kinds(), ['made', 'lost'])
        self.assertIsInstance(trackers[0].events[0][1],
                              asyncssh.SSHForwarder)

        if exc is None:
            self.assertIsNone(trackers[0].events[1][1])
        else:
            self.assertIsInstance(trackers[0].events[1][1], exc)

        return trackers[0]


class _TestTCPForwarding(_CheckForwarding):
    """Unit tests for AsyncSSH TCP connection forwarding"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports TCP connection forwarding"""

        return await cls.create_server(
            _TCPConnectionServer, authorized_client_keys='authorized_keys')

    async def _check_connection(self, conn, dest_host='',
                                dest_port=7, **kwargs):
        """Open a connection and test if a block of data is echoed back"""

        reader, writer = await conn.open_connection(dest_host, dest_port,
                                                    *kwargs)

        await self._check_echo_block(reader, writer)

    @asynctest
    async def test_ssh_create_tunnel(self):
        """Test creating a tunneled SSH connection"""

        async with self.connect() as conn:
            conn2, _ = await conn.create_ssh_connection(
                None, self._server_addr, self._server_port)

            async with conn2:
                await self._check_connection(conn2)

    @asynctest
    async def test_ssh_connect_tunnel(self):
        """Test connecting a tunneled SSH connection"""

        async with self.connect() as conn:
            async with conn.connect_ssh(self._server_addr,
                                        self._server_port) as conn2:
                await self._check_connection(conn2)

    @asynctest
    async def test_ssh_connect_tunnel_string(self):
        """Test connecting a tunneled SSH connection via string"""

        async with self.connect(tunnel=f'{self._server_addr}:'
                                f'{self._server_port}') as conn:
            await self._check_connection(conn)

    @asynctest
    async def test_ssh_connect_tunnel_string_failed(self):
        """Test failed connection on a tunneled SSH connection via string"""

        with self.assertRaises(asyncssh.ChannelOpenError):
            await asyncssh.connect(
                '\xff', tunnel=f'{self._server_addr}:{self._server_port}')

    async def _check_tunnel_conns_closed(self, coro, exc, block=None):
        """Check that tunnel connections are closed after a failure

           If block is set, the named SSHClientConnection method blocks
           when called and the attempt is cancelled at that point.

        """

        conns = []
        orig_init = asyncssh.SSHClientConnection.__init__

        def _record_init(self, *args, **kwargs):
            orig_init(self, *args, **kwargs)
            conns.append(self)

        started = asyncio.Event()

        async def _block(self, *args, **kwargs):
            # pylint: disable=unused-argument

            started.set()
            await asyncio.Event().wait()

        with patch.object(asyncssh.SSHClientConnection, '__init__',
                          _record_init):
            if block:
                with patch.object(asyncssh.SSHClientConnection, block,
                                  _block):
                    task = asyncio.ensure_future(coro)
                    await started.wait()
                    task.cancel()

                    with self.assertRaises(asyncio.CancelledError):
                        await task
            else:
                with self.assertRaises(exc):
                    await coro

        try:
            self.assertTrue(conns)
            await wait_for_condition(lambda: all(conn.is_closed()
                                                 for conn in conns))
        finally:
            # Clean up any leaked connections so server shutdown works
            for conn in conns:
                conn.abort()

    @asynctest
    async def test_ssh_tunnel_later_hop_failed(self):
        """Test earlier tunnel hops being closed when a later hop fails"""

        hop = f'{self._server_addr}:{self._server_port}'

        await self._check_tunnel_conns_closed(
            asyncssh.connect(self._server_addr, self._server_port,
                             tunnel=f'{hop},\xff:{self._server_port}'),
            asyncssh.ChannelOpenError)

        await self._check_tunnel_conns_closed(
            asyncssh.listen(self._server_addr, 0, server_factory=Server,
                            server_host_keys=['skey'],
                            tunnel=f'{hop},\xff:{self._server_port}'),
            asyncssh.ChannelOpenError)

    @asynctest
    async def test_ssh_tunnel_later_hop_invalid_port(self):
        """Test an invalid port in a later hop before connecting to any hops"""

        hop = f'{self._server_addr}:{self._server_port}'

        with patch.object(asyncssh.SSHClientConnection, '__init__',
                          return_value=None) as init:
            with self.assertRaises(ValueError):
                await asyncssh.connect(self._server_addr, self._server_port,
                                       tunnel=f'{hop},localhost:xxx')

            init.assert_not_called()

    @asynctest
    async def test_ssh_tunnel_hop_order(self):
        """Test tunnel hops being connected to in the order they're listed"""

        hops = []
        orig_create_connection = asyncssh.SSHClientConnection.create_connection

        async def _record_hop(self, session_factory, host, port,
                              *args, **kwargs):
            hops.append((self.get_extra_info('username'),
                         self.get_extra_info('port'), port))

            return await orig_create_connection(self, session_factory,
                                                host, port, *args, **kwargs)

        servers = [await self.create_server(
            _TCPConnectionServer, authorized_client_keys='authorized_keys')
                for _ in range(3)]

        port1, port2, port3 = (server.get_port() for server in servers)
        target_port = self._server_port

        chain = [('user1', port1, port2), ('ckey', port2, port3),
                 ('user3', port3, target_port)]

        try:
            for config, sep, expected in (
                    ('', ',', chain),
                    ('', ' , ', chain),
                    (f'  ProxyJump user2@localhost:{port2},'
                     f'user3@localhost:{port3}\n', ',',
                     [('user2', port2, port3), ('user3', port3, port1)] +
                     chain)):
                with self.subTest(config=config, sep=sep):
                    write_file('.ssh/config', 'Host *\n'
                               '  User ckey\n'
                               'Host jump1\n'
                               '  Hostname localhost\n' + config, 'w')

                    tunnel = sep.join((f'user1@jump1:{port1}',
                                       f'localhost:{port2}',
                                       f'user3@localhost:{port3}'))

                    hops.clear()

                    with patch.object(asyncssh.SSHClientConnection,
                                      'create_connection', _record_hop):
                        async with self.connect(tunnel=tunnel):
                            pass

                    self.assertEqual(hops, expected)
        finally:
            for server in servers:
                server.close()

            os.remove('.ssh/config')

    @asynctest
    async def test_ssh_tunnel_token(self):
        """Test each host in a tunnel seeing only the hosts before it"""

        hops = [f'ckey@{self._server_addr}:{self._server_port}'] * 3

        write_file('.ssh/config', 'Match exec "echo [%j]"\n', 'w')

        try:
            with patch('asyncssh.config._exec', return_value=True) as mock_exec:
                async with self.connect(tunnel=' , '.join(hops)):
                    pass

            self.assertEqual([call.args[0] for call in
                              mock_exec.call_args_list],
                             [f'echo [{",".join(hops[:i])}]'
                              for i in (3, 2, 1, 0)])
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_ssh_tunnel_cancelled(self):
        """Test tunnel hops being closed when a connect is cancelled"""

        hop = f'{self._server_addr}:{self._server_port}'

        for desc, tunnel, method in (
                ('Connect via tunnel', hop, 'create_connection'),
                ('Connect to later hop', f'{hop},{hop}', 'create_connection'),
                ('Listen via tunnel', hop, 'create_server')):
            with self.subTest(desc):
                if method == 'create_server':
                    coro: Any = asyncssh.listen(
                        self._server_addr, 0, server_factory=Server,
                        server_host_keys=['skey'], tunnel=tunnel)
                else:
                    coro = asyncssh.connect(self._server_addr,
                                            self._server_port, tunnel=tunnel)

                await self._check_tunnel_conns_closed(coro, None, method)

    @asynctest
    async def test_proxy_jump(self):
        """Test connecting a tunneled SSH connection using ProxyJump"""

        write_file('.ssh/config', 'Host target\n'
                   '  Hostname localhost\n'
                   f'  Port {self._server_port}\n'
                   f'  ProxyJump localhost:{self._server_port}\n'
                   'IdentityFile ckey\n', 'w')

        try:
            async with self.connect(host='target', username='ckey'):
                pass
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_multiple(self):
        """Test connecting a tunneled SSH connection using ProxyJump"""

        write_file('.ssh/config', 'Host target\n'
                   '  Hostname localhost\n'
                   f'  Port {self._server_port}\n'
                   f'  ProxyJump localhost:{self._server_port},'
                   f'localhost:{self._server_port}\n'
                   'IdentityFile ckey\n', 'w')

        try:
            async with self.connect(host='target', username='ckey'):
                pass
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_encrypted_key(self):
        """Test ProxyJump with encrypted client key"""

        write_file('.ssh/config', 'Host *\n'
                   '  User ckey\n'
                   'Host target\n'
                   '  Hostname localhost\n'
                   f'  Port {self._server_port}\n'
                   f'  ProxyJump localhost:{self._server_port}\n'
                   '  IdentityFile ckey_encrypted\n', 'w')

        try:
            async with self.connect(host='target', username='ckey',
                                    client_keys='ckey_encrypted',
                                    passphrase='passphrase'):
                pass
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_encrypted_key_missing_passphrase(self):
        """Test ProxyJump with encrypted client key and missing passphrase"""

        write_file('.ssh/config', 'Host *\n'
                   '  User ckey\n'
                   'Host target\n'
                   '  Hostname localhost\n'
                   f'  Port {self._server_port}\n'
                   f'  ProxyJump localhost:{self._server_port}\n'
                   '  IdentityFile ckey_encrypted\n', 'w')

        try:
            with self.assertRaises(asyncssh.KeyImportError):
                await self.connect(host='target', username='ckey',
                                   client_keys='ckey_encrypted')
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_config(self):
        """Test ProxyJump to a host with config options"""

        jump_host = await self.create_server(
            _TCPConnectionServer, authorized_client_keys='authorized_keys')
        jump_port = jump_host.get_port()

        try:
            write_file('.ssh/config',
                       'Host jumphost\n'
                       '  Hostname localhost\n'
                       f'  Port {jump_port}\n'
                       'Match final host  target\n'
                       '  Hostname localhost\n'
                       f'  Port {self._server_port}\n'
                       '  ProxyJump jumphost\n', 'w')

            async with self.connect(host='target', username='ckey'):
                pass
        finally:
            jump_host.close()
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_nested(self):
        """Test ProxyJump to a host which also uses ProxyJump"""

        write_file('.ssh/config', 'Host target jump1 jump2\n'
                   '  Hostname localhost\n'
                   f'  Port {self._server_port}\n'
                   'Host target\n'
                   '  ProxyJump jump1\n'
                   'Host jump1\n'
                   '  ProxyJump jump2\n', 'w')

        try:
            async with self.connect(host='target', username='ckey'):
                pass

            with patch('asyncssh.connection._MAX_TUNNEL_DEPTH', 1):
                with self.assertRaises(asyncssh.ConfigParseError):
                    await self.connect(host='target', username='ckey')
        finally:
            os.remove('.ssh/config')

    @asynctest
    async def test_proxy_jump_loop(self):
        """Test hosts which use ProxyJump to connect through each other"""

        for config in ('Host *\n  ProxyJump jump\n',
                       'Host target\n  ProxyJump jump\n'
                       'Host jump\n  ProxyJump target\n'):
            with self.subTest(config=config):
                write_file('.ssh/config', config, 'w')

                try:
                    with self.assertRaises(asyncssh.ConfigParseError):
                        await self.connect(host='target', username='ckey')
                finally:
                    os.remove('.ssh/config')

    @asynctest
    async def test_ssh_connect_reverse_tunnel(self):
        """Test creating a tunneled reverse direction SSH connection"""

        server2 = await self.listen_reverse()
        listen_port = server2.sockets[0].getsockname()[1]

        async with self.connect() as conn:
            async with conn.connect_reverse_ssh('127.0.0.1', listen_port,
                                                server_factory=Server,
                                                server_host_keys=['skey']):
                pass

        server2.close()
        await server2.wait_closed()

    @asynctest
    async def test_ssh_listen_tunnel(self):
        """Test opening a tunneled SSH listener"""

        async with self.connect() as conn:
            async with conn.listen_ssh(port=0, server_factory=Server,
                                       server_host_keys=['skey']) as server:
                listen_port = server.get_port()

                self.assertEqual(server.get_addresses(), [('', listen_port)])

                async with asyncssh.connect('127.0.0.1', listen_port,
                                            known_hosts=(['skey.pub'], [], [])):
                    pass

    @asynctest
    async def test_ssh_listen_tunnel_string(self):
        """Test opening a tunneled SSH listener via string"""

        async with self.listen(
                tunnel=f'ckey@{self._server_addr}:{self._server_port}',
                server_factory=Server, server_host_keys=['skey']) as server:
            listen_port = server.get_port()

            async with asyncssh.connect('127.0.0.1', listen_port,
                                        known_hosts=(['skey.pub'], [], [])):
                pass

    @asynctest
    async def test_ssh_listen_tunnel_string_failed(self):
        """Test open failure on a tunneled SSH listener via string"""

        with self.assertRaises(asyncssh.ChannelListenError):
            await asyncssh.listen(
                '\xff', tunnel=f'{self._server_addr}:{self._server_port}',
                server_factory=Server, server_host_keys=['skey'])

    @asynctest
    async def test_ssh_listen_tunnel_default_port(self):
        """Test opening a tunneled SSH listener via string without port"""

        with patch('asyncssh.connection.DEFAULT_PORT', self._server_port):
            async with self.listen(tunnel='localhost', server_factory=Server,
                                   server_host_keys=['skey']) as server:
                listen_port = server.get_port()

                async with asyncssh.connect('127.0.0.1', listen_port,
                                            known_hosts=(['skey.pub'], [], [])):
                    pass

    @asynctest
    async def test_ssh_listen_reverse_tunnel(self):
        """Test creating a tunneled reverse direction SSH connection"""

        async with self.connect() as conn:
            async with conn.listen_reverse_ssh(port=0,
                                               known_hosts=(['skey.pub'],
                                                            [], [])) as server2:
                listen_port = server2.get_port()

                async with asyncssh.connect_reverse('127.0.0.1', listen_port,
                                                    server_factory=Server,
                                                    server_host_keys=['skey']):
                    pass

    @asynctest
    async def test_connection(self):
        """Test opening a remote connection"""

        async with self.connect() as conn:
            await self._check_connection(conn)

    @asynctest
    async def test_connection_close_after_open(self):
        """Test the SSH connection closing right after a remote open"""

        with patch('asyncssh.channel.SSHTCPChannel.process_open_confirmation',
                   close_after(asyncssh.SSHTCPChannel.
                               process_open_confirmation)):
            async with self.connect() as conn:
                with self.assertRaises(asyncssh.ChannelOpenError) as exc:
                    await conn.open_connection('', 7)

                self.assertEqual(exc.exception.code, OPEN_CONNECT_FAILED)

    @asynctest
    async def test_cancel_open(self):
        """Test the channel closing when a remote open is cancelled"""

        for method, after in (
                ('connection.SSHServerConnection._process_direct_tcpip_open',
                 False),
                ('channel.SSHTCPChannel.process_open_confirmation', True)):
            with self.subTest(method=method, after=after):
                async with self.connect() as conn:
                    await cancel_during(conn.open_connection('', 7),
                                        'asyncssh.' + method, after)

                    await wait_channels_closed(conn)

                    await self._check_connection(conn)

    @asynctest
    async def test_cancel_open_eof(self):
        """Test receiving data and EOF after a remote open is cancelled"""

        with patch.object(_TCPConnectionServer, 'connection_requested',
                          lambda *_: _EOFSession()):
            async with self.connect() as conn:
                await cancel_during(
                    conn.open_connection('', 7),
                    'asyncssh.connection.SSHServerConnection.'
                    '_process_direct_tcpip_open')

                await wait_channels_closed(conn)

                self.assertFalse(conn.is_closed())

    @asynctest
    async def test_already_open(self):
        """Test a failed connect not closing a channel which is already open"""

        async with self.connect() as conn:
            reader, writer = await conn.open_connection('', 7)

            with self.assertRaises(OSError):
                await writer.channel.connect(None, '', 7, '', 0)

            await self._check_echo_line(reader, writer)

    @asynctest
    async def test_open_error(self):
        """Test the channel closing when an error occurs in a remote open"""

        async with self.connect() as conn:
            with self.assertRaises(RuntimeError):
                await conn.create_connection(_broken_factory, '', 7)

            await wait_channels_closed(conn)

            await self._check_connection(conn)

    @asynctest
    async def test_connection_failure(self):
        """Test failure in opening a remote connection"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('', 0)

    @asynctest
    async def test_connection_rejected(self):
        """Test rejection in opening a remote connection"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('fail', 0)

    @asynctest
    async def test_connection_not_permitted(self):
        """Test permission denied in opening a remote connection"""

        ckey = asyncssh.read_private_key('ckey')
        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, ckey, ckey, ['ckey'],
                                extensions={'no-port-forwarding': ''})

        async with self.connect(username='ckey', client_keys=[(ckey, cert)],
                                agent_path=None) as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('', 7)

    @asynctest
    async def test_connection_not_permitted_open(self):
        """Test open permission denied in opening a remote connection"""

        async with self.connect(username='ckey', client_keys=['ckey'],
                                agent_path=None) as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('fail', 7)

    @asynctest
    async def test_connection_invalid_unicode(self):
        """Test opening a connection with invalid Unicode in host"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection(b'\xff', 0)

    @also_async
    @asynctest
    async def test_server(self):
        """Test creating a remote listener"""

        async with self.connect() as conn:
            listener = await conn.start_server(_listener, '', 0)
            await self._check_local_connection(listener.get_port())
            listener.close()
            listener.close()
            await listener.wait_closed()
            listener.close()

    @asynctest
    async def test_server_context_manager(self):
        """Test using a remote listener as a context manager"""

        async with self.connect() as conn:
            async with conn.start_server(_listener, '', 0) as listener:
                await self._check_local_connection(listener.get_port())

    @also_async
    @asynctest
    async def test_server_open(self):
        """Test creating a remote listener which uses open_connection"""

        def new_connection(reader, writer):
            """Handle a forwarded TCP/IP connection"""

            waiter.set_result((reader, writer))

        def handler_factory(_orig_host, _orig_port):
            """Handle all connections using new_connection"""

            return new_connection

        async with self.connect() as conn:
            waiter = self.loop.create_future()

            await conn.start_server(handler_factory, 'open', 0)

            reader, writer = await waiter
            await self._check_echo_line(reader, writer)

            # Clean up the listener during connection close

    @asynctest
    async def test_server_non_async(self):
        """Test creating a remote listener using non-async handler"""

        async with self.connect() as conn:
            async with conn.start_server(_listener_non_async,
                                         '', 0) as listener:
                await self._check_local_connection(listener.get_port())

    @also_async
    @asynctest
    async def test_server_failure(self):
        """Test failure in creating a remote listener"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.start_server(_listener, 'fail', 0)

    @asynctest
    async def test_forward_local_port(self):
        """Test forwarding of a local port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 7) as listener:
                await self._check_local_connection(listener.get_port())

    @asynctest
    async def test_forward_local_port_dynamic_retry(self):
        """Test retrying when a dynamic port is only partially available"""

        listen_ports = []

        async def _bind(conn, loop, protocol_factory, addrinfo, listen_port):
            """Report a port collision on the first attempt to bind"""

            listen_ports.append(listen_port)

            if len(listen_ports) == 1:
                raise OSError(errno.EADDRINUSE, 'Address already in use')

            return await _bind_tcp_local_listeners(
                conn, loop, protocol_factory, addrinfo, listen_port)

        async with self.connect() as conn:
            with patch('asyncssh.listener._bind_tcp_local_listeners', _bind):
                async with conn.forward_local_port('', 0, '', 7) as listener:
                    await self._check_local_connection(listener.get_port())

        # There may be more than one retry if a real port collision occurs
        self.assertGreaterEqual(len(listen_ports), 2)
        self.assertEqual(set(listen_ports), {0})

    @asynctest
    async def test_forward_local_port_dynamic_retry_exhausted(self):
        """Test giving up after repeated dynamic port collisions"""

        async def _bind(*_args):
            raise OSError(errno.EADDRINUSE, 'Address already in use')

        async with self.connect() as conn:
            with patch('asyncssh.listener._bind_tcp_local_listeners', _bind):
                with self.assertRaises(OSError):
                    await conn.forward_local_port('', 0, '', 7)

    @asynctest
    async def test_forward_local_disconnect_while_opening(self):
        """Test closing a peer opened after its local transport closes"""

        started = asyncio.Event()
        finish_open = asyncio.Event()

        async def open_channel(session_factory):
            started.set()
            await finish_open.wait()

            peer = session_factory()
            self.assertIsNotNone(peer)

        conn = Mock()

        def start_task(coro):
            conn.task = asyncio.create_task(coro)
            return conn.task

        conn.create_task.side_effect = start_task

        forwarder: SSHLocalForwarder = SSHLocalForwarder(conn, open_channel)

        transport = Mock()
        transport.get_extra_info.return_value = None

        forwarder.connection_made(transport)
        forwarder.forward()

        await started.wait()

        forwarder.connection_lost(None)
        finish_open.set()

        await conn.task
        forwarder.close()

    @asynctest
    async def test_forward_local_port_accept_handler(self):
        """Test forwarding of a local port with an accept handler"""

        def accept_handler(_orig_host: str, _orig_port: int) -> bool:
            return True

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 7,
                                               accept_handler) as listener:
                await self._check_local_connection(listener.get_port())

    @asynctest
    async def test_forward_local_port_accept_handler_denial(self):
        """Test forwarding of a local port with an accept handler denial"""

        async def accept_handler(_orig_host: str, _orig_port: int) -> bool:
            return False

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 7,
                                               accept_handler) as listener:
                listen_port = listener.get_port()

                reader, writer = await asyncio.open_connection('127.0.0.1',
                                                               listen_port)

                self.assertEqual((await reader.read()), b'')

                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_local_port_tracker(self):
        """Test trackers on a local port forward"""

        trackers, factory = _recording(_PortRecorder)

        async with self.connect() as conn:
            async with conn.forward_local_port(
                    '', 0, '', 7, tracker_factory=factory) as listener:
                for _ in range(2):
                    await self._check_local_connection(listener.get_port())

                for tracker in trackers:
                    await asyncio.wait_for(tracker.lost.wait(), 1)

        data = 2 * (str(id(self)) + '\n').encode('utf-8')

        self.assertEqual(len(trackers), 2)

        for tracker in trackers:
            self._check_made_lost([tracker])
            self.assertEqual(tracker.events[0][2], '127.0.0.1')
            self.assertIsInstance(tracker.events[0][3], int)
            self.assertEqual(tracker.local, data)
            self.assertEqual(tracker.remote, data)

    @asynctest
    async def test_local_port_denied(self):
        """Test a tracker on a local port forward which is denied"""

        async def accept_handler(_orig_host, _orig_port):
            """Reject all connections"""

            return False

        trackers, factory = _recording(_PortRecorder)

        async with self.connect() as conn:
            async with conn.forward_local_port(
                    '', 0, '', 7, accept_handler, factory) as listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.get_port())

                await self._check_closed(reader, writer)
                await asyncio.sleep(0.1)

        self._check_made_lost(trackers, asyncssh.ChannelOpenError)

    @asynctest
    async def test_local_port_close(self):
        """Test closing a local port forward from connection_made"""

        accept_handler = Mock()
        trackers, factory = _recording(_PortCloser)

        async with self.connect() as conn:
            async with conn.forward_local_port(
                    '', 0, '', 7, accept_handler, factory) as listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.get_port())

                await self._check_closed(reader, writer)
                await asyncio.sleep(0.1)

        self._check_made_lost(trackers)
        accept_handler.assert_not_called()

    @asynctest
    async def test_local_port_buggy(self):
        """Test a local port tracker whose hooks all raise"""

        _BuggyPort.hooks = set()

        async with self.connect() as conn:
            async with conn.forward_local_port(
                    '', 0, '', 7, tracker_factory=_BuggyPort) as listener:
                await self._check_local_connection(listener.get_port())
                await asyncio.sleep(0.1)

        self.assertEqual(_BuggyPort.hooks,
                         {'connection_made', 'connection_lost',
                          'forward_local_bytes', 'forward_remote_bytes'})

    @asynctest
    async def test_local_port_factory_error(self):
        """Test a local port tracker factory which raises"""

        async with self.connect() as conn:
            async with conn.forward_local_port(
                    '', 0, '', 7, tracker_factory=_broken_factory) as listener:
                await self._check_local_connection(listener.get_port())

    @asynctest
    async def test_local_port_already_closed(self):
        """Test a tracker isn't called if the client is already gone"""

        trackers, factory = _recording(_PortRecorder)

        conn = Mock()
        transport = Mock()
        transport.get_extra_info.return_value = None

        forwarder = SSHLocalPortForwarder(conn, Mock(), factory)
        forwarder.connection_made(transport)
        forwarder.connection_lost(None)

        self.assertEqual(trackers[0].events, [])
        conn.create_task.assert_not_called()

    @asynctest
    async def test_tracker_ssh_error(self):
        """Test a tracker reports an error which closed the SSH channel"""

        trackers, factory = _recording(_PathRecorder)
        exc = asyncssh.ConnectionLost('Connection lost')

        forwarder = SSHLocalPathForwarder(Mock(), Mock(), factory)

        with patch.object(forwarder, 'forward'):
            forwarder.connection_made(Mock())

        SSHForwarder(forwarder).connection_lost(exc)

        # Data which can no longer be delivered shouldn't be reported
        forwarder.write(b'data')
        self.assertEqual(trackers[0].remote, b'')

        # The transport reports a clean close after it is closed locally
        forwarder.connection_lost(None)

        self.assertEqual(trackers[0].events,
                         [('made', forwarder), ('lost', exc)])

    @asynctest
    async def test_remote_tracker_early_close(self):
        """Test a destination which closes before a remote forward is set up"""

        trackers, factory = _recording(_PortRecorder)
        exc = ConnectionResetError()

        async def connect(peer_factory):
            """Simulate a connection which is immediately reset"""

            peer = peer_factory()
            peer.connection_made(Mock())
            peer.connection_lost(exc)

            return SSHForwarder(peer)

        with self.assertRaises(asyncssh.ChannelOpenError):
            await forward_tracked_remote_port(factory, 'host', 1, connect)

        self.assertEqual(trackers[0].kinds(), ['made', 'lost'])
        self.assertEqual(trackers[0].events[0][2:], ('host', 1))
        self.assertIs(trackers[0].events[1][1], exc)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip UNIX domain socket tests on Windows')
    @asynctest
    async def test_forward_local_path_to_port(self):
        """Test forwarding of a local UNIX domain path to a remote TCP port"""

        async with self.connect() as conn:
            async with conn.forward_local_path_to_port('local', '', 7):
                await self._check_local_unix_connection('local')

        try_remove('local')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip UNIX domain socket tests on Windows')
    @asynctest
    async def test_forward_local_path_to_port_failure(self):
        """Test failure forwarding a local UNIX domain path to a TCP port"""

        open('local', 'w').close()

        async with self.connect() as conn:
            with self.assertRaises(OSError):
                await conn.forward_local_path_to_port('local', '', 7)

        try_remove('local')

    @asynctest
    async def test_forward_local_port_pause(self):
        """Test pause during forwarding of a local port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 8) as listener:
                listen_port = listener.get_port()

                reader, writer = await asyncio.open_connection('127.0.0.1',
                                                               listen_port)

                writer.write(4*1024*1024*b'\0')
                writer.write_eof()
                await reader.read()

                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_forward_local_port_failure(self):
        """Test failure in forwarding a local port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 65535) as listener:
                listen_port = listener.get_port()

                reader, writer = await asyncio.open_connection('127.0.0.1',
                                                               listen_port)

                self.assertEqual((await reader.read()), b'')

                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_forward_bind_error_ipv4(self):
        """Test error binding a local forwarding port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('0.0.0.0', 0, '', 7) as listener:
                with self.assertRaises(OSError):
                    await conn.forward_local_port('', listener.get_port(),
                                                  '', 7)

    @asynctest
    async def test_forward_bind_error_ipv6(self):
        """Test error binding a local forwarding port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('::', 0, '', 7) as listener:
                with self.assertRaises(OSError):
                    await conn.forward_local_port('', listener.get_port(),
                                                  '', 7)

    @asynctest
    async def test_forward_bind_error_specific_port(self):
        """Test error binding a specific local forwarding port twice"""

        sock = socket.socket()
        sock.bind(('', 0))
        listen_port = sock.getsockname()[1]
        sock.close()

        async with self.connect() as conn:
            async with conn.forward_local_port('', listen_port, '', 7):
                try:
                    listener = await conn.forward_local_port(
                        '', listen_port, '', 7)
                except OSError:
                    pass
                else: # pragma: no cover
                    listener.close()
                    await listener.wait_closed()
                    self.fail('Second bind of specific port succeeded')

    @asynctest
    async def test_forward_getaddrinfo_results(self):
        """Test handling of unusual results from getaddrinfo"""

        def _addrinfo(port, family=socket.AF_INET):
            """Return a getaddrinfo result entry"""

            return family, socket.SOCK_STREAM, 0, '', ('127.0.0.1', port)

        async def _getaddrinfo(*_args, **_kwargs):
            """Return a fixed set of getaddrinfo results"""

            return addrinfo

        loop = asyncio.get_event_loop()

        async with self.connect() as conn:
            with patch.object(loop, 'getaddrinfo', _getaddrinfo):
                with self.subTest('Unsupported family and duplicate address'):
                    addrinfo = [_addrinfo(0, 255), _addrinfo(0), _addrinfo(0)]

                    async with conn.forward_local_port(
                            '127.0.0.1', 0, '', 7) as listener:
                        self.assertNotEqual(listener.get_port(), 0)

                with self.subTest('Port out of range'):
                    addrinfo = [_addrinfo(65536)]

                    with self.assertRaises(OSError) as exc:
                        await conn.forward_local_port(
                            '127.0.0.1', 65536, '', 7)

                    self.assertEqual(exc.exception.errno, errno.EOVERFLOW)

                with self.subTest('No results'):
                    addrinfo = []

                    with self.assertRaises(OSError):
                        await conn.forward_local_port('127.0.0.1', 0, '', 7)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip UNIX domain socket tests on Windows')
    @asynctest
    async def test_forward_port_to_path_bind_error(self):
        """Test error binding a local port forwarding to remote path"""

        async with self.connect() as conn:
            async with conn.forward_local_port('0.0.0.0', 0, '', 7) as listener:
                with self.assertRaises(OSError):
                    await conn.forward_local_port_to_path(
                            '', listener.get_port(), '')

    @asynctest
    async def test_forward_connect_error(self):
        """Test error connecting a local forwarding port"""

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 1) as listener:
                listen_port = listener.get_port()

                reader, writer = await asyncio.open_connection('127.0.0.1',
                                                               listen_port)
                self.assertEqual((await reader.read()), b'')

                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_forward_immediate_eof(self):
        """Test getting EOF before forwarded connection is fully open"""

        async with self.connect() as conn:
            async with conn.forward_local_port('', 0, '', 7) as listener:
                listen_port = listener.get_port()

                with track_calls('asyncssh.forward.SSHForwarder.'
                                 'connection_lost') as closed:
                    _, writer = await asyncio.open_connection('127.0.0.1',
                                                              listen_port)

                    writer.close()
                    await maybe_wait_closed(writer)
                    await wait_for_condition(lambda: closed)

    @also_async
    @asynctest
    async def test_forward_remote_port(self):
        """Test forwarding of a remote port"""

        server = await asyncio.start_server(echo, None, 0,
                                            family=socket.AF_INET)
        server_port = server.sockets[0].getsockname()[1]

        async with self.connect() as conn:
            async with conn.forward_remote_port(
                    '', 0, '127.0.0.1', server_port) as listener:
                await self._check_local_connection(listener.get_port())

        server.close()
        await server.wait_closed()

    async def _disconnect_while_connecting(self, tracker_factory=None):
        """Disconnect SSH while a remote forward is still connecting"""

        connecting = asyncio.Event()
        finish_connect = asyncio.Event()
        dest_closed = self.loop.create_future()

        async def wait_eof(reader, writer):
            """Check that the forwarder closes the destination"""

            try:
                await asyncio.wait_for(reader.read(), 5)
                dest_closed.set_result(True)
            except asyncio.TimeoutError: # pragma: no cover
                dest_closed.set_result(False)
            finally:
                writer.close()

        async def create_connection(factory, host, port, **kwargs):
            """Delay connecting to the destination"""

            if port == server_port:
                connecting.set()
                await finish_connect.wait()

            return await orig_connect(factory, host, port, **kwargs)

        orig_connect = self.loop.create_connection

        server = await asyncio.start_server(wait_eof, '127.0.0.1', 0)
        server_port = server.sockets[0].getsockname()[1]

        with patch.object(self.loop, 'create_connection', create_connection):
            async with self.connect() as conn:
                listener = await conn.forward_remote_port(
                    '', 0, '127.0.0.1', server_port, tracker_factory)

                _, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.get_port())

                await asyncio.wait_for(connecting.wait(), 5)
                conn.abort()

            finish_connect.set()

            closed = await asyncio.wait_for(dest_closed, 10)

        writer.close()
        await maybe_wait_closed(writer)

        server.close()
        await server.wait_closed()

        self.assertTrue(closed)

    @asynctest
    async def test_disconnect_while_connecting(self):
        """Test closing a destination opened after SSH disconnects"""

        await self._disconnect_while_connecting()

    @asynctest
    async def test_tracker_disconnect_while_connecting(self):
        """Test a tracker when SSH disconnects while connecting"""

        trackers, factory = _recording(_PortRecorder)

        await self._disconnect_while_connecting(factory)
        await asyncio.wait_for(trackers[0].lost.wait(), 5)

        self._check_made_lost(trackers, asyncssh.ChannelOpenError)

    @also_async
    @unittest.skipIf(sys.platform == 'win32',
                     'skip UNIX domain socket tests on Windows')
    @asynctest
    async def test_forward_remote_port_to_path(self):
        """Test forwarding of a remote port to a local UNIX domain socket"""

        server = await cast(Any, asyncio).start_unix_server(echo, 'local')

        async with self.connect() as conn:
            async with conn.forward_remote_port_to_path(
                    '', 0, 'local') as listener:
                await self._check_local_connection(listener.get_port())

        server.close()
        await server.wait_closed()

        try_remove('local')

    async def _remote_port(self, handler, factory, client, dest_port=None):
        """Run a client over a tracked remote port forward to a handler"""

        server = await asyncio.start_server(handler, '127.0.0.1', 0)

        if dest_port is None:
            dest_port = server.sockets[0].getsockname()[1]

        async with self.connect() as conn:
            async with conn.forward_remote_port(
                    '', 0, '127.0.0.1', dest_port, factory) as listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.get_port())
                await client(reader, writer)
                await asyncio.sleep(0.1)

        server.close()
        await server.wait_closed()

    @asynctest
    async def test_remote_port_tracker(self):
        """Test a tracker on a remote port forward"""

        trackers, factory = _recording(_PortRecorder)

        await self._remote_port(echo, factory, self._check_echo_line)

        tracker = self._check_made_lost(trackers)
        self.assertEqual(tracker.events[0][2], '127.0.0.1')
        self.assertIsInstance(tracker.events[0][3], int)

    @asynctest
    async def test_remote_port_bytes(self):
        """Test tracker byte hooks on a remote port forward"""

        trackers, factory = _recording(_PortRecorder)

        await self._remote_port(_reply, factory, self._check_reply)

        self.assertEqual(trackers[0].remote, _REQUEST)
        self.assertEqual(trackers[0].local, _RESPONSE)

    @asynctest
    async def test_remote_port_refused(self):
        """Test a tracker on a remote port forward to a closed port"""

        trackers, factory = _recording(_PortRecorder)

        with _closed_port() as port:
            await self._remote_port(echo, factory, self._check_closed, port)

        tracker = self._check_made_lost(trackers, asyncssh.ChannelOpenError)
        self.assertEqual(tracker.events[1][1].code, OPEN_CONNECT_FAILED)

    @asynctest
    async def test_remote_port_refused_recovery(self):
        """Test that a refused remote forward leaves the connection usable"""

        trackers, factory = _recording(_PortRecorder)

        with _closed_port() as port:
            async with self.connect() as conn:
                async with conn.forward_remote_port(
                        '', 0, '127.0.0.1', port, factory) as listener:
                    reader, writer = await asyncio.open_connection(
                        '127.0.0.1', listener.get_port())

                    await self._check_closed(reader, writer)

                self._check_made_lost(trackers, asyncssh.ChannelOpenError)

                await self._check_connection(conn)

    @asynctest
    async def test_remote_port_close(self):
        """Test closing a remote port forward from connection_made"""

        dest_closed = asyncio.Event()

        async def wait_eof(reader, writer):
            """Wait for the forwarder to close the destination"""

            await reader.read()
            dest_closed.set()
            writer.close()

        trackers, factory = _recording(_PortCloser)

        await self._remote_port(wait_eof, factory, self._check_closed)
        await asyncio.wait_for(dest_closed.wait(), 1)

        self._check_made_lost(trackers)

    @asynctest
    async def test_remote_port_buggy(self):
        """Test a remote port tracker whose hooks all raise"""

        _BuggyPort.hooks = set()

        await self._remote_port(_reply, _BuggyPort, self._check_reply)

        self.assertEqual(_BuggyPort.hooks,
                         {'connection_made', 'connection_lost',
                          'forward_local_bytes', 'forward_remote_bytes'})

    @asynctest
    async def test_remote_port_factory_error(self):
        """Test a remote port tracker factory which raises"""

        await self._remote_port(echo, _broken_factory, self._check_echo_line)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip UNIX domain socket tests on Windows')
    @asynctest
    async def test_remote_port_to_path_tracker(self):
        """Test a tracker on a remote port forward to a UNIX socket"""

        trackers, factory = _recording(_PortRecorder)

        server = await cast(Any, asyncio).start_unix_server(_reply, 'local')

        async with self.connect() as conn:
            async with conn.forward_remote_port_to_path(
                    '', 0, 'local', factory) as listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.get_port())
                await self._check_reply(reader, writer)
                await asyncio.wait_for(trackers[0].lost.wait(), 1)

        server.close()
        await server.wait_closed()

        try_remove('local')

        tracker = self._check_made_lost(trackers)
        self.assertEqual(tracker.events[0][2], '127.0.0.1')
        self.assertEqual(tracker.remote, _REQUEST)
        self.assertEqual(tracker.local, _RESPONSE)

    @also_async
    @asynctest
    async def test_forward_remote_specific_port(self):
        """Test forwarding of a specific remote port"""

        server = await asyncio.start_server(echo, None, 0,
                                            family=socket.AF_INET)
        server_port = server.sockets[0].getsockname()[1]

        sock = socket.socket()
        sock.bind(('', 0))
        remote_port = sock.getsockname()[1]
        sock.close()

        async with self.connect() as conn:
            async with conn.forward_remote_port(
                    '', remote_port, '127.0.0.1', server_port) as listener:
                await self._check_local_connection(listener.get_port())

        server.close()
        await server.wait_closed()

    @asynctest
    async def test_forward_remote_port_extra_reply_data(self):
        """Test OpenSSH 6.8 workaround for extra data in listen reply"""

        def _report_response(self, result):
            """Add an extra uint32 to successful responses"""

            report_response(self, UInt32(0) if result is True else result)

        # pylint: disable-next=protected-access
        report_response = asyncssh.SSHServerConnection._report_global_response

        sock = socket.socket()
        sock.bind(('', 0))
        remote_port = sock.getsockname()[1]
        sock.close()

        with patch('asyncssh.connection.SSHServerConnection.'
                   '_report_global_response', _report_response):
            async with self.connect() as conn:
                async with conn.forward_remote_port(
                        '', remote_port, '', 7) as listener:
                    self.assertEqual(listener.get_port(), remote_port)

    @also_async
    @asynctest
    async def test_forward_remote_port_failure(self):
        """Test failure of forwarding a remote port"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port('', 65536, '', 0)

    @asynctest
    async def test_forward_remote_port_not_permitted(self):
        """Test permission denied in forwarding of a remote port"""

        ckey = asyncssh.read_private_key('ckey')
        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, ckey, ckey, ['ckey'],
                                extensions={'no-port-forwarding': ''})

        async with self.connect(username='ckey', client_keys=[(ckey, cert)],
                                agent_path=None) as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port('', 0, '', 0)

    @asynctest
    async def test_forward_remote_port_invalid_unicode(self):
        """Test TCP/IP forwarding with invalid Unicode in host"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port(b'\xff', 0, '', 0)

    @asynctest
    async def test_cancel_forward_remote_port_invalid_unicode(self):
        """Test canceling TCP/IP forwarding with invalid Unicode in host"""

        with patch('asyncssh.connection.SSHClientConnection', _ClientConn):
            async with self.connect() as conn:
                pkttype, _ = await conn.make_global_request(
                    b'cancel-tcpip-forward', String(b'\xff'), UInt32(0))

                self.assertEqual(pkttype, asyncssh.MSG_REQUEST_FAILURE)

    @asynctest
    async def test_cancel_forward_remote_port_not_found(self):
        """Test canceling TCP/IP forwarding which isn't active"""

        with patch('asyncssh.connection.SSHClientConnection', _ClientConn):
            async with self.connect() as conn:
                pkttype, _ = await conn.make_global_request(
                    b'cancel-tcpip-forward', String(''), UInt32(1))

                self.assertEqual(pkttype, asyncssh.MSG_REQUEST_FAILURE)

                listener = await conn.forward_remote_port('', 0, '', 0)
                listener.close()
                await listener.wait_closed()

    @asynctest
    async def test_upstream_forward_local_port(self):
        """Test upstream forwarding of a local port"""

        def upstream_server():
            """Return a server capable of forwarding between SSH connections"""

            return _UpstreamForwardingServer(upstream_conn)

        async with self.connect() as upstream_conn:
            upstream_listener = await self.create_server(upstream_server)
            upstream_port = upstream_listener.get_port()

            async with self.connect('127.0.0.1', upstream_port) as conn:
                async with conn.forward_local_port('', 0, '', 7) as listener:
                    await self._check_local_connection(listener.get_port())

            upstream_listener.close()

    @asynctest
    async def test_add_channel_after_close(self):
        """Test opening a connection after a close"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('', 9)

    @asynctest
    async def test_async_runtime_error(self):
        """Test runtime error in async listener"""

        async with self.connect() as conn:
            reader, _ = await conn.open_connection('', 10)
            with self.assertRaises(asyncssh.ConnectionLost):
                await reader.read()

    @asynctest
    async def test_multiple_global_requests(self):
        """Test sending multiple global requests in parallel"""

        async with self.connect() as conn:
            listeners = await asyncio.gather(
                conn.forward_remote_port('', 0, '', 7),
                conn.forward_remote_port('', 0, '', 7))

            for listener in listeners:
                listener.close()
                await listener.wait_closed()

    @asynctest
    async def test_listener_close_on_conn_close(self):
        """Test listener closes when connection closes"""

        async with self.connect() as conn:
            listener = await conn.forward_local_port('', 0, '', 80)
            await conn.open_connection('', 10)
            await listener.wait_closed()


    @asynctest
    async def test_conn_close_during_local_listen(self):
        """Test connection closing while a local port is being opened"""

        for coro_func in (
                lambda conn: conn.forward_local_port('', 0, '', 7),
                lambda conn: conn.forward_local_port_to_path('', 0, 'x')):
            await self._check_close_during_listen(
                'create_tcp_forward_listener', coro_func,
                asyncssh.ConnectionLost)

    @asynctest
    async def test_conn_close_during_remote_listen(self):
        """Test connection closing while a remote port is being opened"""

        async def _forward(conn):
            """Queue a second request behind the one being processed"""

            await asyncio.gather(conn.forward_remote_port('', 0, '', 7),
                                 conn.forward_remote_port('', 0, '', 7))

        await self._check_close_during_listen(
            'create_tcp_forward_listener', _forward,
            (asyncssh.ChannelListenError, asyncssh.ConnectionLost))


class _TestTCPForwardingAcceptHandler(_CheckForwarding):
    """Unit tests for TCP forwarding with accept handler"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports TCP connection forwarding"""

        return await cls.create_server(
            _TCPAcceptHandlerServer, authorized_client_keys='authorized_keys')

    @asynctest
    async def test_forward_remote_port_accept_handler(self):
        """Test forwarding of a remote port with accept handler"""

        server = await asyncio.start_server(echo, None, 0,
                                            family=socket.AF_INET)
        server_port = server.sockets[0].getsockname()[1]

        async with self.connect() as conn:
            async with conn.forward_remote_port(
                    '', 0, '127.0.0.1', server_port) as listener:
                await self._check_local_connection(listener.get_port())

        server.close()
        await server.wait_closed()


@add_async_tests(_TestTCPForwarding)
class _TestAsyncTCPForwarding(_CheckForwarding):
    """Unit tests for AsyncSSH TCP connection forwarding with async return"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports TCP connection forwarding"""

        return await cls.create_server(
            _TCPAsyncConnectionServer, authorized_client_keys='authorized_keys')

    @asynctest
    async def test_queued_global_requests(self):
        """Test many global requests queued behind a delayed request"""

        with patch('asyncssh.connection._MAX_QUEUED_GLOBAL_REQUESTS', 2000):
            async with self.connect() as conn:
                # pylint: disable=protected-access
                conn._send_global_request(b'tcpip-forward', String('delay'),
                                          UInt32(0))

                results = await asyncio.gather(
                    *(conn._make_global_request(b'unknown')
                      for _ in range(1500)))

                self.assertEqual({pkttype for pkttype, _ in results},
                                 {asyncssh.MSG_REQUEST_FAILURE})

                listener = await conn.forward_remote_port('', 0, '', 0)
                listener.close()
                await listener.wait_closed()

    @asynctest
    async def test_too_many_queued_global_requests(self):
        """Test exceeding the limit on queued global requests"""

        with patch('asyncssh.connection._MAX_QUEUED_GLOBAL_REQUESTS', 4):
            async with self.connect() as conn:
                # pylint: disable=protected-access
                conn._send_global_request(b'tcpip-forward', String('delay'),
                                          UInt32(0))

                for _ in range(4):
                    conn._send_global_request(b'unknown')

                await asyncio.wait_for(conn.wait_closed(), 5)

    @asynctest
    async def test_conn_close_before_remote_listen(self):
        """Test connection closing before a remote port is returned"""

        await self._check_close_before_listen(
            lambda conn: conn.forward_remote_port('close', 0, '', 7))


class _KeyOptionsServer(_TCPConnectionServer):
    """Server for testing authorized_keys forwarding options"""

    def server_requested(self, listen_host, listen_port):
        """Handle a request to create a new socket listener"""

        if not self._conn.check_key_permission('Custom'):
            return False

        return super().server_requested(listen_host, listen_port)


class _TestTCPForwardingKeyOptions(_CheckForwarding):
    """Unit tests for authorized_keys options limiting TCP forwarding"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with authorized_keys forwarding options"""

        with open('authorized_keys_opts', 'w') as auth_keys:
            for keyname, options in (
                    ('ckey', 'permitlisten="127.0.0.1:0",'
                             'PermitListen="LocalHost:*"'),
                    ('ckey_ecdsa', 'RESTRICT'),
                    ('rkey1', 'restrict,Port-Forwarding'),
                    ('rkey2', 'restrict,port-forwarding,custom')):
                if keyname.startswith('rkey'):
                    key = asyncssh.generate_private_key('ssh-ed25519')
                    key.write_private_key(keyname)
                    key.write_public_key(keyname + '.pub')

                with open(keyname + '.pub') as pub:
                    auth_keys.write(options + ' ' + pub.read())

        return await cls.create_server(
            _KeyOptionsServer, authorized_client_keys='authorized_keys_opts')

    def _connect_key(self, keyname):
        """Connect to the server using the specified client key"""

        return self.connect(username='ckey', client_keys=[keyname],
                            agent_path=None)

    @asynctest
    async def test_permitlisten(self):
        """Test remote listeners allowed by permitlisten"""

        async with self._connect_key('ckey') as conn:
            for listen_host in ('127.0.0.1', 'localhost'):
                with self.subTest(listen_host=listen_host):
                    listener = await conn.forward_remote_port(
                        listen_host, 0, '', 7)
                    listener.close()
                    await listener.wait_closed()

    @asynctest
    async def test_permitlisten_not_permitted(self):
        """Test remote listeners not allowed by permitlisten"""

        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()

        async with self._connect_key('ckey') as conn:
            for listen_host, listen_port in (('', 0), ('127.0.0.1', port)):
                with self.subTest(listen_host=listen_host,
                                  listen_port=listen_port):
                    with self.assertRaises(asyncssh.ChannelListenError):
                        await conn.forward_remote_port(
                            listen_host, listen_port, '', 7)

    @asynctest
    async def test_restrict(self):
        """Test restrict option disabling port forwarding"""

        async with self._connect_key('ckey_ecdsa') as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('', 7)

            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port('127.0.0.1', 0, '', 7)

    @asynctest
    async def test_restrict_permission_granted(self):
        """Test port forwarding granted again after restrict"""

        async with self._connect_key('rkey1') as conn:
            reader, writer = await conn.open_connection('', 7)
            await self._check_echo_line(reader, writer)

            # The server requires the non-standard "custom" permission
            # for remote listeners, which restrict also revokes
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port('127.0.0.1', 0, '', 7)

    @asynctest
    async def test_restrict_custom_permission_granted(self):
        """Test non-standard permission granted again after restrict"""

        async with self._connect_key('rkey2') as conn:
            listener = await conn.forward_remote_port('127.0.0.1', 0, '', 7)
            listener.close()
            await listener.wait_closed()


@unittest.skipIf(sys.platform == 'win32',
                 'skip UNIX domain socket tests on Windows')
class _TestUNIXForwarding(_CheckForwarding):
    """Unit tests for AsyncSSH UNIX connection forwarding"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports UNIX connection forwarding"""

        return await cls.create_server(
            _UNIXConnectionServer, authorized_client_keys='authorized_keys')

    async def _check_unix_connection(self, conn, dest_path='/echo', **kwargs):
        """Open a UNIX connection and test if an input line is echoed back"""

        reader, writer = await conn.open_unix_connection(dest_path,
                                                         encoding='utf-8',
                                                         *kwargs)

        await self._check_echo_line(reader, writer, encoded=True)

    @asynctest
    async def test_unix_connection(self):
        """Test opening a remote UNIX connection"""

        async with self.connect() as conn:
            await self._check_unix_connection(conn)

    @asynctest
    async def test_unix_connection_failure(self):
        """Test failure in opening a remote UNIX connection"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_unix_connection('')

    @asynctest
    async def test_unix_connection_rejected(self):
        """Test rejection in opening a remote UNIX connection"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_unix_connection('/fail')

    @asynctest
    async def test_unix_connection_not_permitted(self):
        """Test permission denied in opening a remote UNIX connection"""

        ckey = asyncssh.read_private_key('ckey')
        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, ckey, ckey, ['ckey'],
                                extensions={'no-port-forwarding': ''})

        async with self.connect(username='ckey', client_keys=[(ckey, cert)],
                                agent_path=None) as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_unix_connection('/echo')

    @asynctest
    async def test_unix_connection_invalid_unicode(self):
        """Test opening a UNIX connection with invalid Unicode in path"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_unix_connection(b'\xff')

    @also_async
    @asynctest
    async def test_unix_server(self):
        """Test creating a remote UNIX listener"""

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            listener = await conn.start_unix_server(_unix_listener, path)
            await self._check_local_unix_connection('echo')
            listener.close()
            listener.close()
            await listener.wait_closed()
            listener.close()

        try_remove('echo')

    @also_async
    @asynctest
    async def test_unix_server_open(self):
        """Test creating a UNIX listener which uses open_unix_connection"""

        def new_connection(reader, writer):
            """Handle a forwarded UNIX domain connection"""

            waiter.set_result((reader, writer))

        def handler_factory():
            """Handle all connections using new_connection"""

            return new_connection

        async with self.connect() as conn:
            waiter = self.loop.create_future()

            async with conn.start_unix_server(handler_factory, 'open'):
                reader, writer = await waiter
                await self._check_echo_line(reader, writer)

    @asynctest
    async def test_unix_server_non_async(self):
        """Test creating a remote UNIX listener using non-async handler"""

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            async with conn.start_unix_server(_unix_listener_non_async, path):
                await self._check_local_unix_connection('echo')

        try_remove('echo')

    @also_async
    @asynctest
    async def test_unix_server_failure(self):
        """Test failure in creating a remote UNIX listener"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.start_unix_server(_unix_listener, 'fail')

    @asynctest
    async def test_forward_local_path(self):
        """Test forwarding of a local UNIX domain path"""

        async with self.connect() as conn:
            async with conn.forward_local_path('local', '/echo'):
                await self._check_local_unix_connection('local')

        try_remove('local')

    async def _check_replace_listener(self, path, count, coro_func):
        """Check listeners are closed when their path is used again"""

        async def create_listener(*args):
            """Record the listeners which are created"""

            listener = await create_unix_forward_listener(*args)
            listeners.append(listener)
            return listener

        def get_serving():
            """Return which listeners are still open"""

            # pylint: disable=protected-access
            return [any(server.is_serving() for server in listener._servers)
                    for listener in listeners]

        listeners: List[Any] = []

        with patch('asyncssh.connection.create_unix_forward_listener',
                   create_listener):
            async with self.connect() as conn:
                await coro_func(conn)

                self.assertEqual(get_serving(), (count-1)*[False] + [True])
                await self._check_local_unix_connection(path)

            await wait_for_condition(lambda: not any(get_serving()))

        try_remove(path)

    @asynctest
    async def test_replace_local_path(self):
        """Test forwarding the same local path more than once"""

        async def forward_paths(conn):
            """Forward the same path one at a time and then all at once"""

            prev = await conn.forward_local_path('local', '/echo')
            await conn.forward_local_path('local', '/echo')

            # Closing a replaced listener shouldn't affect the current one
            prev.close()

            await asyncio.gather(*(conn.forward_local_path('local', '/echo')
                                   for _ in range(3)))

        await self._check_replace_listener('local', 5, forward_paths)

    @asynctest
    async def test_replace_remote_path(self):
        """Test forwarding the same remote path more than once"""

        async def forward_paths(conn):
            """Request forwarding of the same path"""

            for _ in range(3):
                await conn.forward_remote_path('echo', 'local')

        server = await cast(Any, asyncio).start_unix_server(echo, 'local')

        await self._check_replace_listener('echo', 3, forward_paths)

        server.close()
        await server.wait_closed()

        try_remove('local')

    async def _local_path(self, factory, client):
        """Run a client over a tracked local path forward"""

        async with self.connect() as conn:
            async with conn.forward_local_path('local', '/echo', factory):
                reader, writer = \
                    await cast(Any, asyncio).open_unix_connection('local')

                await client(reader, writer)
                await asyncio.sleep(0.1)

        try_remove('local')

    @asynctest
    async def test_local_path_tracker(self):
        """Test a tracker on a local path forward"""

        trackers, factory = _recording(_PathRecorder)

        await self._local_path(factory, self._check_echo_line)

        tracker = self._check_made_lost(trackers)
        self.assertEqual(len(tracker.events[0]), 2)

    @asynctest
    async def test_local_path_close(self):
        """Test closing a local path forward from connection_made"""

        trackers, factory = _recording(_PathCloser)

        with patch.object(SSHLocalPathForwarder, 'forward') as forward:
            await self._local_path(factory, self._check_closed)

        self._check_made_lost(trackers)
        forward.assert_not_called()

    @asynctest
    async def test_local_path_buggy(self):
        """Test a local path tracker whose hooks all raise"""

        _BuggyPath.hooks = set()

        await self._local_path(_BuggyPath, self._check_echo_line)

        self.assertEqual(_BuggyPath.hooks,
                         {'connection_made', 'connection_lost',
                          'forward_local_bytes', 'forward_remote_bytes'})

    @asynctest
    async def test_forward_local_port_to_path_accept_handler(self):
        """Test forwarding of port to UNIX path with accept handler"""

        def accept_handler(_orig_host: str, _orig_port: int) -> bool:
            return True

        async with self.connect() as conn:
            async with conn.forward_local_port_to_path(
                    '', 0, '/echo', accept_handler) as listener:
                await self._check_local_connection(listener.get_port())

    @asynctest
    async def test_forward_local_port_to_path_accept_handler_denial(self):
        """Test forwarding of port to UNIX path with accept handler denial"""

        async def accept_handler(_orig_host: str, _orig_port: int) -> bool:
            return False

        async with self.connect() as conn:
            async with conn.forward_local_port_to_path(
                    '', 0, '/echo', accept_handler) as listener:
                listen_port = listener.get_port()

                reader, writer = await asyncio.open_connection('127.0.0.1',
                                                               listen_port)

                self.assertEqual((await reader.read()), b'')

                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_forward_local_port_to_path(self):
        """Test forwarding of a local port to a remote UNIX domain socket"""

        async with self.connect() as conn:
            async with conn.forward_local_port_to_path('', 0,
                                                       '/echo') as listener:
                await self._check_local_connection(listener.get_port())

    @asynctest
    async def test_forward_specific_local_port_to_path(self):
        """Test forwarding of a specific local port to a UNIX domain socket"""

        sock = socket.socket()
        sock.bind(('', 0))
        listen_port = sock.getsockname()[1]
        sock.close()

        async with self.connect() as conn:
            async with conn.forward_local_port_to_path(
                    '', listen_port, '/echo') as listener:
                await self._check_local_connection(listener.get_port())

    @also_async
    @asynctest
    async def test_forward_remote_path(self):
        """Test forwarding of a remote UNIX domain path"""

        server = await cast(Any, asyncio).start_unix_server(echo, 'local')

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            async with conn.forward_remote_path(path, 'local'):
                await self._check_local_unix_connection('echo')

        server.close()
        await server.wait_closed()

        try_remove('echo')
        try_remove('local')

    @also_async
    @asynctest
    async def test_forward_remote_path_to_port(self):
        """Test forwarding of a remote UNIX domain path to a local TCP port"""

        server = await asyncio.start_server(echo, None, 0,
                                            family=socket.AF_INET)
        server_port = server.sockets[0].getsockname()[1]

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            async with conn.forward_remote_path_to_port(
                    path, '127.0.0.1', server_port):
                await self._check_local_unix_connection('echo')

        server.close()
        await server.wait_closed()

        try_remove('echo')

    async def _remote_path(self, dest, factory, client):
        """Run a client over a tracked remote path forward to dest"""

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            if isinstance(dest, int):
                listener = await conn.forward_remote_path_to_port(
                    path, '127.0.0.1', dest, factory)
            else:
                listener = await conn.forward_remote_path(path, dest, factory)

            async with listener:
                reader, writer = \
                    await cast(Any, asyncio).open_unix_connection('echo')

                await client(reader, writer)
                await asyncio.sleep(0.1)

        try_remove('echo')

    async def _remote_unix_path(self, handler, factory, client):
        """Run a client over a tracked remote path forward to a handler"""

        server = await cast(Any, asyncio).start_unix_server(handler, 'local')

        await self._remote_path('local', factory, client)

        server.close()
        await server.wait_closed()

        try_remove('local')

    @asynctest
    async def test_remote_path_tracker(self):
        """Test a tracker on a remote path forward"""

        trackers, factory = _recording(_PathRecorder)

        await self._remote_unix_path(echo, factory, self._check_echo_line)

        tracker = self._check_made_lost(trackers)
        self.assertEqual(len(tracker.events[0]), 2)

    @asynctest
    async def test_remote_path_bytes(self):
        """Test tracker byte hooks on a remote path forward"""

        trackers, factory = _recording(_PathRecorder)

        await self._remote_unix_path(_reply, factory, self._check_reply)

        self.assertEqual(trackers[0].remote, _REQUEST)
        self.assertEqual(trackers[0].local, _RESPONSE)

    @asynctest
    async def test_remote_path_refused(self):
        """Test a tracker on a remote path forward to a missing path"""

        trackers, factory = _recording(_PathRecorder)

        try_remove('missing')

        await self._remote_path('missing', factory, self._check_closed)

        tracker = self._check_made_lost(trackers, asyncssh.ChannelOpenError)
        self.assertEqual(tracker.events[1][1].code, OPEN_CONNECT_FAILED)

    @asynctest
    async def test_remote_path_close(self):
        """Test closing a remote path forward from connection_made"""

        dest_closed = asyncio.Event()

        async def wait_eof(reader, writer):
            """Wait for the forwarder to close the destination"""

            await reader.read()
            dest_closed.set()
            writer.close()

        trackers, factory = _recording(_PathCloser)

        await self._remote_unix_path(wait_eof, factory, self._check_closed)
        await asyncio.wait_for(dest_closed.wait(), 1)

        self._check_made_lost(trackers)

    @asynctest
    async def test_remote_path_buggy(self):
        """Test a remote path tracker whose hooks all raise"""

        _BuggyPath.hooks = set()

        await self._remote_unix_path(_reply, _BuggyPath, self._check_reply)

        self.assertEqual(_BuggyPath.hooks,
                         {'connection_made', 'connection_lost',
                          'forward_local_bytes', 'forward_remote_bytes'})

    @asynctest
    async def test_remote_path_to_port_tracker(self):
        """Test a tracker on a remote path forward to a TCP port"""

        trackers, factory = _recording(_PathRecorder)

        server = await asyncio.start_server(_reply, '127.0.0.1', 0)
        server_port = server.sockets[0].getsockname()[1]

        await self._remote_path(server_port, factory, self._check_reply)

        server.close()
        await server.wait_closed()

        tracker = self._check_made_lost(trackers)
        self.assertEqual(tracker.remote, _REQUEST)
        self.assertEqual(tracker.local, _RESPONSE)

    @asynctest
    async def test_remote_path_to_port_refused(self):
        """Test a tracker on a remote path forward to a closed port"""

        trackers, factory = _recording(_PathRecorder)

        with _closed_port() as port:
            await self._remote_path(port, factory, self._check_closed)

        self._check_made_lost(trackers, asyncssh.ChannelOpenError)

    @also_async
    @asynctest
    async def test_forward_remote_path_failure(self):
        """Test failure of forwarding a remote UNIX domain path"""

        open('echo', 'w').close()

        path = os.path.abspath('echo')

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_path(path, 'local')

        try_remove('echo')

    @asynctest
    async def test_forward_remote_path_not_permitted(self):
        """Test permission denied in forwarding a remote UNIX domain path"""

        ckey = asyncssh.read_private_key('ckey')
        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, ckey, ckey, ['ckey'],
                                extensions={'no-port-forwarding': ''})

        async with self.connect(username='ckey', client_keys=[(ckey, cert)],
                                agent_path=None) as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_path('', 'local')

    @asynctest
    async def test_forward_remote_path_invalid_unicode(self):
        """Test forwarding a UNIX domain path with invalid Unicode in it"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_path(b'\xff', 'local')

    @asynctest
    async def test_cancel_forward_remote_path_invalid_unicode(self):
        """Test canceling UNIX forwarding with invalid Unicode in path"""

        with patch('asyncssh.connection.SSHClientConnection', _ClientConn):
            async with self.connect() as conn:
                pkttype, _ = await conn.make_global_request(
                    b'cancel-streamlocal-forward@openssh.com', String(b'\xff'))

                self.assertEqual(pkttype, asyncssh.MSG_REQUEST_FAILURE)

    @asynctest
    async def test_cancel_forward_remote_path_not_found(self):
        """Test canceling UNIX forwarding which isn't active"""

        with patch('asyncssh.connection.SSHClientConnection', _ClientConn):
            async with self.connect() as conn:
                pkttype, _ = await conn.make_global_request(
                    b'cancel-streamlocal-forward@openssh.com',
                    String('missing'))

                self.assertEqual(pkttype, asyncssh.MSG_REQUEST_FAILURE)

                server = \
                    await cast(Any, asyncio).start_unix_server(echo, 'local')

                try:
                    async with conn.forward_remote_path(
                            os.path.abspath('echo'), 'local'):
                        await self._check_local_unix_connection('echo')
                finally:
                    server.close()
                    await server.wait_closed()
                    try_remove('echo')

    @asynctest
    async def test_upstream_forward_local_path(self):
        """Test upstream forwarding of a local path"""

        def upstream_server():
            """Return a server capable of forwarding between SSH connections"""

            return _UpstreamForwardingServer(upstream_conn)

        async with self.connect() as upstream_conn:
            upstream_listener = await self.create_server(upstream_server)
            upstream_port = upstream_listener.get_port()

            async with self.connect('127.0.0.1', upstream_port) as conn:
                async with conn.forward_local_path('local', '/echo'):
                    await self._check_local_unix_connection('local')

            upstream_listener.close()

    @asynctest
    async def test_conn_close_during_local_listen(self):
        """Test connection closing while a local path is being opened"""

        for coro_func in (
                lambda conn: conn.forward_local_path('local', '/echo'),
                lambda conn: conn.forward_local_path_to_port('local', '', 7)):
            await self._check_close_during_listen(
                'create_unix_forward_listener', coro_func,
                asyncssh.ConnectionLost)
            try_remove('local')

    @asynctest
    async def test_conn_close_during_remote_listen(self):
        """Test connection closing while a remote path is being opened"""

        await self._check_close_during_listen(
            'create_unix_forward_listener',
            lambda conn: conn.forward_remote_path('echo', 'local'),
            (asyncssh.ChannelListenError, asyncssh.ConnectionLost))
        try_remove('echo')


@unittest.skipIf(sys.platform == 'win32',
                 'skip UNIX domain socket tests on Windows')
@add_async_tests(_TestUNIXForwarding)
class _TestAsyncUNIXForwarding(_CheckForwarding):
    """Unit tests for AsyncSSH UNIX connection forwarding with async return"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports UNIX connection forwarding"""

        return await cls.create_server(
            _UNIXAsyncConnectionServer,
            authorized_client_keys='authorized_keys')

    @asynctest
    async def test_conn_close_before_remote_listen(self):
        """Test connection closing before a remote path is returned"""

        await self._check_close_before_listen(
            lambda conn: conn.forward_remote_path('close', 'local'))


class _TestSOCKSParsing(unittest.TestCase):
    """Unit tests for parsing of SOCKS requests"""

    def test_partial_messages(self):
        """Test parsing requests which arrive one byte at a time"""

        for msg, data, host, port in (
                ('SOCKSv4 IPv4', '040100077f00000100', '127.0.0.1', 7),
                ('SOCKSv4 hostname', '0401000700000001006c6f63616c686f737400',
                 'localhost', 7),
                ('SOCKSv5 IPv4', '050100050100017f0000010007',
                 '127.0.0.1', 7),
                ('SOCKSv5 hostname',
                 '05010005010003096c6f63616c686f73740007', 'localhost', 7),
                ('SOCKSv5 IPv6', '05010005010004' + 15*'00' + '010007',
                 '::1', 7)):
            with self.subTest(msg=msg):
                transport = Mock()
                transport.get_extra_info.side_effect = \
                    {'peername': ('127.0.0.1', 1234)}.get

                forwarder = SSHSOCKSForwarder(Mock(), Mock())
                forwarder.connection_made(transport)

                with patch.object(forwarder, 'forward') as forward:
                    request = codecs.decode(data, 'hex')

                    for i in range(len(request)):
                        forward.assert_not_called()
                        forwarder.data_received(request[i:i+1])

                    forward.assert_called_once_with(host, port,
                                                    '127.0.0.1', 1234)

    def test_parse_errors(self):
        """Test that no more data is parsed after a SOCKS error"""

        valid_socks4 = '040100077f00000100'
        valid_socks5 = '050100'

        for msg, data in (
                ('Bad version',          '0000' + valid_socks4),
                ('Bad SOCKSv4 command',  '0400' + valid_socks5),
                ('Bad SOCKSv5 auth',     '050101' + valid_socks5),
                ('Bad SOCKSv4 hostname', '040100010000000100ff00' +
                                         valid_socks4),
                ('SOCKSv4 name too long', '040100010000000100' +
                                          256 * 'ff')):
            with self.subTest(msg=msg):
                conn = Mock()
                transport = Mock()
                transport.get_extra_info.return_value = None

                forwarder = SSHSOCKSForwarder(conn, Mock())
                forwarder.connection_made(transport)

                # Feed the data in two parts to test partial messages
                request = codecs.decode(data, 'hex')
                forwarder.data_received(request[:10])
                forwarder.data_received(request[10:])

                # Data arriving after the error should also be ignored
                forwarder.data_received(codecs.decode(valid_socks4, 'hex') +
                                        b'\0')

                transport.close.assert_called_once()
                transport.write.assert_not_called()
                conn.create_task.assert_not_called()


class _TestSOCKSForwarding(_CheckForwarding):
    """Unit tests for AsyncSSH SOCKS dynamic port forwarding"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports TCP connection forwarding"""

        return await cls.create_server(
            _TCPConnectionServer, authorized_client_keys='authorized_keys')

    @asynctest
    async def test_conn_close_during_listen(self):
        """Test connection closing while a SOCKS listener is being opened"""

        await self._check_close_during_listen(
            'create_socks_listener',
            lambda conn: conn.forward_socks('', 0), asyncssh.ConnectionLost)

    async def _check_early_error(self, reader, writer, data):
        """Check errors in the initial SOCKS message"""

        writer.write(data)

        self.assertEqual((await reader.read()), b'')

    async def _check_socks5_error(self, reader, writer, data):
        """Check SOCKSv5 errors after auth"""

        writer.write(bytes((SOCKS5, 1, SOCKS5_AUTH_NONE)))
        self.assertEqual((await reader.readexactly(2)),
                         bytes((SOCKS5, SOCKS5_AUTH_NONE)))

        writer.write(data)

        self.assertEqual((await reader.read()), b'')

    async def _check_socks4_connect(self, reader, writer, data, result):
        """Check SOCKSv4 connect requests"""

        writer.write(data)

        response = await reader.readexactly(len(SOCKS4_OK_RESPONSE))
        self.assertEqual(response, SOCKS4_OK_RESPONSE)

        if result:
            await self._check_echo_line(reader, writer)
        else:
            self.assertEqual((await reader.read()), b'')

    async def _check_socks5_connect(self, reader, writer, data,
                                    addrtype, addrlen, result):
        """Check SOCKSv5 connect_requests"""

        writer.write(bytes((SOCKS5, 1, SOCKS5_AUTH_NONE)))
        self.assertEqual((await reader.readexactly(2)),
                         bytes((SOCKS5, SOCKS5_AUTH_NONE)))

        writer.write(data)

        expected = SOCKS5_OK_RESPONSE_HDR + bytes((addrtype,)) + \
                   (addrlen + 2) * b'\0'

        response = await reader.readexactly(len(expected))
        self.assertEqual(response, expected)

        if result:
            await self._check_echo_line(reader, writer)
        else:
            self.assertEqual((await reader.read()), b'')

    async def _check_socks(self, handler, listen_port, msg,
                           data, *args):
        """Unit test SOCKS dynamic port forwarding"""

        with self.subTest(msg=msg, data=data):
            data = codecs.decode(data, 'hex')

            reader, writer = await asyncio.open_connection('127.0.0.1',
                                                           listen_port)

            try:
                await handler(reader, writer, data, *args)
            finally:
                writer.close()
                await maybe_wait_closed(writer)

    @asynctest
    async def test_forward_socks(self):
        """Test dynamic port forwarding via SOCKS"""

        _socks_early_errors = [
            ('Bad version',               '0000'),
            ('Bad SOCKSv4 command',       '0400'),
            ('Bad SOCKSv4 Unicode data',  '040100010000000100ff00'),
            ('SOCKSv4 hostname too long', '040100010000000100' + 256 * 'ff'),
            ('Bad SOCKSv5 auth list',     '050101')
        ]

        _socks5_postauth_errors = [
            ('Bad command',      '05000001'),
            ('Bad address',      '05010000'),
            ('Bad Unicode data', '0501000301ff0007')
        ]

        _socks4_connects = [
            ('IPv4',          '040100077f00000100',                     True),
            ('Hostname',      '0401000700000001006c6f63616c686f737400', True),
            ('Rejected',      '04010001000000010000',                   False)
        ]

        _socks5_connects = [
            ('IPv4',     '050100017f0000010007',             1,  4, True),
            ('Hostname', '05010003096c6f63616c686f73740007', 1,  4, True),
            ('IPv6',     '05010004' + 15*'00' + '010007',    4, 16, True),
            ('Rejected', '05010003000001',                   1,  4, False)
        ]

        async with self.connect() as conn:
            async with  conn.forward_socks('', 0) as listener:
                listen_port = listener.get_port()

                for msg, data in _socks_early_errors:
                    await self._check_socks(self._check_early_error,
                                            listen_port, msg, data)

                for msg, data in _socks5_postauth_errors:
                    await self._check_socks(self._check_socks5_error,
                                            listen_port, msg, data)

                for msg, data, result in _socks4_connects:
                    await self._check_socks(self._check_socks4_connect,
                                            listen_port, msg, data, result)

                for msg, data, addrtype, addrlen, result in _socks5_connects:
                    await self._check_socks(self._check_socks5_connect,
                                            listen_port, msg, data,
                                            addrtype, addrlen, result)

    @asynctest
    async def test_forward_socks_specific_port(self):
        """Test dynamic forwarding on a specific port"""

        sock = socket.socket()
        sock.bind(('', 0))
        listen_port = sock.getsockname()[1]
        sock.close()

        async with self.connect() as conn:
            async with conn.forward_socks('', listen_port):
                pass

    @asynctest
    async def test_forward_bind_error_socks(self):
        """Test error binding a local dynamic forwarding port"""

        async with self.connect() as conn:
            async with conn.forward_socks('', 0) as listener:
                with self.assertRaises(OSError):
                    await conn.forward_socks('', listener.get_port())
