# Copyright (c) 2015-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Utility functions for unit tests"""

import asyncio
import binascii
import contextlib
import functools
import os
import pkgutil
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest

from typing import Any, Dict, List, Tuple
from unittest.mock import patch

from asyncssh import set_default_skip_rsa_key_validation
from asyncssh.gss import gss_available
from asyncssh.logging import logger
from asyncssh.misc import ChannelListenError, ConnectionLost, SignalReceived
from asyncssh.packet import Byte, String, UInt32, UInt64
from asyncssh.public_key import SSHKey, generate_private_key

from .gssapi_stub import Name, Credentials, MechType, RequirementFlag
from .gssapi_stub import SecurityContext


# pylint: disable=ungrouped-imports, unused-import

try:
    import bcrypt
    bcrypt_available = hasattr(bcrypt, 'kdf')
except ImportError: # pragma: no cover
    bcrypt_available = False

nc_available = bool(shutil.which('nc'))

try:
    import uvloop
    uvloop_available = True
except ImportError: # pragma: no cover
    uvloop_available = False

try:
    from asyncssh.crypto import X509Name
    x509_available = True
except ImportError: # pragma: no cover
    x509_available = False

# pylint: enable=ungrouped-imports, unused-import

if gss_available and sys.platform == 'win32': # pragma: cover only win32
    from .sspi_stub import SSPIAuth
else:
    SSPIAuth = None # type: ignore[assignment,misc]


_test_keys: Dict[Tuple[object, ...], SSHKey] = {}

set_default_skip_rsa_key_validation(True)


def asynctest(coro):
    """Decorator for async tests, for use with AsyncTestCase"""

    @functools.wraps(coro)
    def async_wrapper(self, *args, **kwargs):
        """Run a coroutine and wait for it to finish"""

        return self.loop.run_until_complete(coro(self, *args, **kwargs))

    return async_wrapper


def also_async(func):
    """Decorator for tests which should also be run on an async server

       Tests marked with this are added to other test classes using
       the :func:`add_async_tests` decorator.

    """

    func.also_async = True
    return func


def add_async_tests(base_cls):
    """Decorator to add the tests marked with also_async in another class

       This allows tests to be repeated against a server with async
       callbacks without repeating tests which don't depend on that.
       Only the marked tests are added. Decorators on the other class,
       such as those to skip tests, are not.

    """

    def decorator(cls):
        """Add marked tests to a class"""

        for name, func in vars(base_cls).items():
            if getattr(func, 'also_async', False):
                setattr(cls, name, func)

        return cls

    return decorator


def patch_getaddrinfo(cls):
    """Decorator for patching socket.getaddrinfo"""

    # pylint: disable=redefined-builtin

    cls.orig_getaddrinfo = socket.getaddrinfo

    hosts = {'testhost.test': '',
             'testcname.test': 'cname.test',
             'testcasecname.test': 'CName.test',
             'testdotcname.test': 'cname.test.',
             'cname.test': ''}

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        """Mock DNS lookup of server hostname"""

        try:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     hosts[host.removesuffix('.')], ('127.0.0.1', port))]
        except KeyError:
            return cls.orig_getaddrinfo(host, port, family, type, proto, flags)

    return patch('socket.getaddrinfo', getaddrinfo)(cls)


def patch_getnameinfo(cls):
    """Decorator for patching socket.getnameinfo"""

    def getnameinfo(sockaddr, flags):
        """Mock reverse DNS lookup of client address"""

        # pylint: disable=unused-argument

        return ('localhost', sockaddr[1])

    return patch('socket.getnameinfo', getnameinfo)(cls)


def patch_rdns(ptr_name, forward_addrs=()):
    """Decorator for patching reverse and forward DNS lookups

       The reverse lookup of any address returns ptr_name, or raises
       an error if ptr_name is `None`. The forward lookup of ptr_name
       returns forward_addrs. Lookups of other names are passed through.

    """

    orig_getaddrinfo = socket.getaddrinfo

    def getnameinfo(sockaddr, flags):
        """Mock reverse DNS lookup of client address"""

        # pylint: disable=unused-argument

        if ptr_name is None:
            raise socket.gaierror()

        return (ptr_name, str(sockaddr[1]))

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        """Mock forward DNS lookup of reverse DNS name"""

        # pylint: disable=redefined-builtin

        if host == ptr_name:
            if not forward_addrs:
                raise socket.gaierror()

            return [(socket.AF_INET, socket.SOCK_STREAM,
                     socket.IPPROTO_TCP, '', (addr, port))
                    for addr in forward_addrs]
        else:
            return orig_getaddrinfo(host, port, family, type, proto, flags)

    def decorator(func):
        """Apply reverse and forward DNS patches"""

        func = patch('socket.getaddrinfo', getaddrinfo)(func)
        return patch('socket.getnameinfo', getnameinfo)(func)

    return decorator


def patch_getnameinfo_error(cls):
    """Decorator for patching socket.getnameinfo to raise an error"""

    def getnameinfo_error(sockaddr, flags):
        """Mock failure of reverse DNS lookup of client address"""

        raise socket.gaierror()

    return patch('socket.getnameinfo', getnameinfo_error)(cls)


def patch_extra_kex(cls):
    """Decorator for skipping extra kex algs"""

    def skip_extra_kex_algs(self):
        """Don't send extra key exchange algorithms"""

        # pylint: disable=unused-argument

        return []

    return patch('asyncssh.connection.SSHConnection._get_extra_kex_algs',
                 skip_extra_kex_algs)(cls)


def patch_gss(cls):
    """Decorator for patching GSSAPI classes"""

    if not gss_available: # pragma: no cover
        return cls

    if sys.platform == 'win32': # pragma: cover only win32
        cls = patch('asyncssh.gss_win32.ClientAuth', SSPIAuth)(cls)
        cls = patch('asyncssh.gss_win32.ServerAuth', SSPIAuth)(cls)
    else:
        cls = patch('asyncssh.gss_unix.Name', Name)(cls)
        cls = patch('asyncssh.gss_unix.Credentials', Credentials)(cls)
        cls = patch('asyncssh.gss_unix.MechType', MechType)(cls)
        cls = patch('asyncssh.gss_unix.RequirementFlag', RequirementFlag)(cls)
        cls = patch('asyncssh.gss_unix.SecurityContext', SecurityContext)(cls)

    return cls


async def wait_for_condition(condition, timeout=5):
    """Wait for a condition to become true, failing after a timeout"""

    async def _poll():
        while not condition():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(_poll(), timeout)


@contextlib.contextmanager
def track_calls(target):
    """Return a list of the objects a method has been called on

       This can be used with wait_for_condition to wait for something
       to happen inside of AsyncSSH, rather than sleeping.

    """

    def _tracked(obj, *args, **kwargs):
        """Call the original method and record that it was called"""

        result = method(obj, *args, **kwargs)
        calls.append(obj)
        return result

    method = pkgutil.resolve_name(target)
    calls: List[Any] = []

    with patch(target, _tracked):
        yield calls


def close_after(method):
    """Return a channel method which also closes the SSH connection

       The connection is closed right after the original method returns,
       before any task that it woke up has a chance to run.

    """

    def _close_after(chan, *args):
        """Call the original method and then clean up the channel"""

        method(chan, *args)
        chan.process_connection_close(None)

    return _close_after


async def cancel_during(coro, target, after=False):
    """Run a coroutine, cancelling it when a method is called

       The coroutine is cancelled just before the original method runs,
       or just after it if after is set. In both cases, this is before
       any task that the method wakes up has a chance to run.

    """

    def _cancel(obj, *args, **kwargs):
        """Call the original method and cancel the coroutine"""

        if not after:
            task.cancel()

        result = method(obj, *args, **kwargs)

        if after:
            task.cancel()

        return result

    method = pkgutil.resolve_name(target)

    with patch(target, _cancel):
        task = asyncio.ensure_future(coro)
        await asyncio.wait([task])

    assert task.cancelled()


async def wait_channels_closed(conn):
    """Wait for all of the channels on a connection to close"""

    # pylint: disable-next=protected-access
    await wait_for_condition(lambda: not conn._channels)


async def sync_with_server(conn):
    """Wait for a server to process everything a client has sent so far

       This requests a listener which the server will refuse to open.
       Everything the server sent prior to receiving this request will
       have also been received by the time this returns.

    """

    with contextlib.suppress(ChannelListenError):
        await conn.start_unix_server(lambda: None, 'fail')


async def echo(stdin, stdout, stderr=None):
    """Echo data from stdin back to stdout and stderr (if open)"""

    try:
        while not stdin.at_eof():
            data = await stdin.read(65536)

            if data:
                stdout.write(data)

                if stderr:
                    stderr.write(data)

        await stdout.drain()

        if stderr:
            await stderr.drain()

        stdout.write_eof()
    except SignalReceived as exc:
        if exc.signal == 'ABRT':
            raise ConnectionLost('Abort') from None
        else:
            stdin.channel.exit_with_signal(exc.signal)
    except OSError:
        pass

    stdout.close()


def _encode_options(options):
    """Encode SSH certificate critical options and extensions"""

    return b''.join((String(k) + String(v) for k, v in options.items()))


def get_test_key(alg_name, key_id=0, **kwargs):
    """Generate or return a key with the requested parameters"""

    params = tuple((alg_name, key_id)) + tuple(kwargs.items())

    try:
        key = _test_keys[params]
    except KeyError:
        key = generate_private_key(alg_name, **kwargs)
        _test_keys[params] = key

    return key


def make_certificate(cert_version, cert_type, key, signing_key, principals,
                     key_id='name', valid_after=0,
                     valid_before=0xffffffffffffffff, options=None,
                     extensions=None, bad_signature=False):
    """Construct an SSH certificate"""

    keydata = key.encode_ssh_public()
    principals = b''.join(String(p) for p in principals)
    options = _encode_options(options) if options else b''
    extensions = _encode_options(extensions) if extensions else b''
    signing_keydata = b''.join((String(signing_key.algorithm),
                                signing_key.encode_ssh_public()))

    data = b''.join((String(cert_version), String(os.urandom(32)), keydata,
                     UInt64(0), UInt32(cert_type), String(key_id),
                     String(principals), UInt64(valid_after),
                     UInt64(valid_before), String(options),
                     String(extensions), String(''), String(signing_keydata)))

    if bad_signature:
        data += String('')
    else:
        data += String(signing_key.sign(data, signing_key.sig_algorithms[0]))

    return b''.join((cert_version.encode('ascii'), b' ',
                     binascii.b2a_base64(data)))


def start_ssh_agent(agent_dir=None):
    """Start an ssh-agent listening on 'agent' in the specified directory

       If no directory is specified, the current directory is used.

       The agent is started running a command which waits for this
       process to exit, so that the agent also exits if a test run is
       killed before it can stop the agent. Returns the agent process
       ID, or `None` if an agent couldn't be started.

    """

    try:
        proc: Any = subprocess.Popen(
            ['ssh-agent', '-a', 'agent', 'sh', '-c',
             'echo $SSH_AGENT_PID; exec cat >/dev/null'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=agent_dir)
    except OSError: # pragma: no cover
        return None

    try:
        pid = int(proc.stdout.readline())
    except ValueError: # pragma: no cover
        proc.stdin.close()
        proc.stdout.close()
        proc.wait()
        return None

    def _stop_ssh_agent():
        """Stop the agent and the command it is running"""

        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError: # pragma: no cover
            pass

        proc.stdin.close()
        proc.stdout.close()
        proc.wait()

    return pid, _stop_ssh_agent


def run(cmd):
    """Run a shell command and return the output"""

    try:
        return subprocess.check_output(cmd, shell=True,
                                       stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as exc: # pragma: no cover
        logger.error('Error running command: %s', cmd)
        logger.error(exc.output.decode())
        raise


try:
    openssh_key_algs = run('ssh -Q key').split()
except subprocess.CalledProcessError: # pragma: no cover
    openssh_key_algs = []


def try_remove(filename):
    """Try to remove a file, ignoring errors"""

    try:
        os.remove(filename)
    except OSError: # pragma: no cover
        pass


class ConnectionStub:
    """Stub class used to replace an SSHConnection object"""

    def __init__(self, peer, server):
        self._peer = peer
        self._server = server

        if peer:
            self._packet_queue: Any = asyncio.queues.Queue()
            self._queue_task = self.create_task(self._process_packets())
        else:
            self._packet_queue = None
            self._queue_task = None

        self._logger = logger.get_child(context='conn=99')

    @property
    def logger(self):
        """A logger associated with this connection"""

        return self._logger

    async def _run_task(self, coro):
        """Run an asynchronous task"""

        # pylint: disable=broad-exception-caught
        try:
            await coro
        except Exception as exc:
            if self._peer: # pragma: no branch
                self.queue_packet(exc)

            self.connection_lost(exc)

    def create_task(self, coro):
        """Create an asynchronous task"""

        return asyncio.ensure_future(self._run_task(coro))

    def is_client(self):
        """Return if this is a client connection"""

        return not self._server

    def is_server(self):
        """Return if this is a server connection"""

        return self._server

    def get_peer(self):
        """Return the peer of this connection"""

        return self._peer

    async def _process_packets(self):
        """Process the queue of incoming packets"""

        while True:
            data = await self._packet_queue.get()

            if data is None or isinstance(data, Exception):
                self._queue_task = None
                self.connection_lost(data)
                break

            await self.process_packet(data)

    def connection_lost(self, exc):
        """Handle the closing of a connection"""

        raise NotImplementedError

    def process_packet(self, data):
        """Process an incoming packet"""

        raise NotImplementedError

    def queue_packet(self, data):
        """Add an incoming packet to the queue"""

        self._packet_queue.put_nowait(data)

    def send_packet(self, pkttype, *args, **kwargs):
        """Send a packet to this connection's peer"""

        # pylint: disable=unused-argument

        if self._peer:
            self._peer.queue_packet(Byte(pkttype) + b''.join(args))

    def close(self):
        """Close the connection, stopping processing of incoming packets"""

        if self._peer:
            self._peer.queue_packet(None)
            self._peer = None

        if self._queue_task:
            self.queue_packet(None)
            self._queue_task = None


class TempDirTestCase(unittest.TestCase):
    """Unit test class which operates in a temporary directory"""

    _tempdir: Any = None

    @classmethod
    def setUpClass(cls):
        """Create temporary directory and set it as current directory"""

        cls._tempdir = tempfile.TemporaryDirectory()
        os.chdir(cls._tempdir.name)

    @classmethod
    def tearDownClass(cls):
        """Clean up temporary directory"""

        os.chdir('..')
        cls._tempdir.cleanup()


class AsyncTestCase(TempDirTestCase):
    """Unit test class which supports tests using asyncio"""

    loop: Any = None

    @classmethod
    def setUpClass(cls):
        """Set up event loop to run async tests and run async class setup"""

        super().setUpClass()

        if uvloop_available and os.environ.get('USE_UVLOOP'): # pragma: no cover
            cls.loop = uvloop.new_event_loop()
        else:
            cls.loop = asyncio.new_event_loop()

        try:
            cls.loop.run_until_complete(
                cls.asyncSetUpClass()) # type: ignore[attr-defined]
        except AttributeError:
            pass

    @classmethod
    def tearDownClass(cls):
        """Run async class teardown and close event loop"""

        try:
            cls.loop.run_until_complete(
                cls.asyncTearDownClass()) # type: ignore[attr-defined]
        except AttributeError:
            pass

        cls.loop.close()

        super().tearDownClass()

    def setUp(self):
        """Run async setup if any"""

        try:
            self.loop.run_until_complete(
                self.asyncSetUp()) # type: ignore[attr-defined]
        except AttributeError:
            pass

    def tearDown(self):
        """Run async teardown if any"""

        try:
            self.loop.run_until_complete(
                self.asyncTearDown()) # type: ignore[attr-defined]
        except AttributeError:
            pass
