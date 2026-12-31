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

"""Unit tests for AsyncSSH connection API"""

import asyncio
from collections import Counter
from copy import copy
import os
from pathlib import Path
import socket
import sys
from typing import Any, List
import unittest
from unittest.mock import patch

import asyncssh
from asyncssh.constants import MSG_IGNORE, MSG_DEBUG
from asyncssh.constants import MSG_SERVICE_REQUEST, MSG_SERVICE_ACCEPT
from asyncssh.constants import MSG_KEXINIT, MSG_NEWKEYS
from asyncssh.constants import MSG_KEX_FIRST, MSG_KEX_LAST
from asyncssh.constants import MSG_USERAUTH_REQUEST, MSG_USERAUTH_SUCCESS
from asyncssh.constants import MSG_USERAUTH_FAILURE, MSG_USERAUTH_BANNER
from asyncssh.constants import MSG_USERAUTH_FIRST
from asyncssh.constants import MSG_GLOBAL_REQUEST, MSG_REQUEST_SUCCESS
from asyncssh.constants import MSG_CHANNEL_OPEN, MSG_CHANNEL_OPEN_CONFIRMATION
from asyncssh.constants import MSG_CHANNEL_OPEN_FAILURE, MSG_CHANNEL_DATA
from asyncssh.constants import MSG_CHANNEL_EXTENDED_DATA
from asyncssh.compression import get_compression_algs
from asyncssh.connection import _SSHStartupLimiter, _expand_sig_algs
from asyncssh.connection import _get_auth_alg, _get_server_sig_algs
from asyncssh.connection import _prefer_pq_algs
from asyncssh.connection import _parse_max_startups, _parse_net_block_size
from asyncssh.connection import _parse_per_source_max_startups
from asyncssh.crypto import mldsa_available
from asyncssh.crypto.cipher import GCMCipher
from asyncssh.encryption import get_encryption_algs
from asyncssh.kex import get_kex_algs
from asyncssh.kex_dh import MSG_KEX_ECDH_INIT, MSG_KEX_ECDH_REPLY
from asyncssh.mac import _HMAC, _mac_handler, get_mac_algs
from asyncssh.packet import SSHPacket, Boolean, Byte, NameList, String
from asyncssh.packet import UInt32
from asyncssh.public_key import get_default_public_key_algs
from asyncssh.public_key import get_certificate_algs
from asyncssh.public_key import get_default_ca_signature_algs
from asyncssh.public_key import get_default_certificate_algs
from asyncssh.public_key import get_default_x509_certificate_algs
from asyncssh.rsa import RSAKey

from .server import Server, ServerTestCase

from .util import AsyncTestCase, asynctest, patch_extra_kex, patch_getaddrinfo
from .util import patch_getnameinfo, patch_gss, patch_rdns
from .util import get_test_key, gss_available, nc_available
from .util import sync_with_server, wait_for_condition
from .util import x509_available


class _CheckAlgsClientConnection(asyncssh.SSHClientConnection):
    """Test specification of encryption algorithms"""

    def get_enc_algs(self):
        """Return the selected encryption algorithms"""

        return self._enc_algs

    def get_server_host_key_algs(self):
        """Return the selected server host key algorithms"""

        return self._server_host_key_algs


class _SplitClientConnection(asyncssh.SSHClientConnection):
    """Test SSH messages being split into multiple packets"""

    def data_received(self, data, datatype=None):
        """Handle incoming data on the connection"""

        super().data_received(data[:3], datatype)
        super().data_received(data[3:6], datatype)
        super().data_received(data[6:9], datatype)
        super().data_received(data[9:], datatype)


class _ReplayKexClientConnection(asyncssh.SSHClientConnection):
    """Test starting SSH key exchange while it is in progress"""

    def replay_kex(self):
        """Replay last kexinit packet"""

        self.send_packet(MSG_KEXINIT, self._client_kexinit[1:])


class _KeepaliveClientConnection(asyncssh.SSHClientConnection):
    """Test handling of keepalive requests on client"""

    def _process_keepalive_at_openssh_dot_com_global_request(self, packet):
        """Process an incoming OpenSSH keepalive request"""

        super()._process_keepalive_at_openssh_dot_com_global_request(packet)
        self.disconnect(asyncssh.DISC_BY_APPLICATION, 'Keepalive')


class _KeepaliveClientConnectionFailure(asyncssh.SSHClientConnection):
    """Test handling of keepalive failures on client"""

    def _process_keepalive_at_openssh_dot_com_global_request(self, packet):
        """Ignore an incoming OpenSSH keepalive request"""


class _KeepaliveServerConnection(asyncssh.SSHServerConnection):
    """Test handling of keepalive requests on server"""

    def _process_keepalive_at_openssh_dot_com_global_request(self, packet):
        """Process an incoming OpenSSH keepalive request"""

        super()._process_keepalive_at_openssh_dot_com_global_request(packet)
        self.disconnect(asyncssh.DISC_BY_APPLICATION, 'Keepalive')


class _KeepaliveServerConnectionFailure(asyncssh.SSHServerConnection):
    """Test handling of keepalive failures on server"""

    def _process_keepalive_at_openssh_dot_com_global_request(self, packet):
        """Ignore an incoming OpenSSH keepalive request"""


class _VersionedServerConnection(asyncssh.SSHServerConnection):
    """Test alternate SSH server version lines"""

    def __init__(self, version, leading_text, newline, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self._version = version
        self._leading_text = leading_text
        self._newline = newline

    @classmethod
    def create(cls, version=b'SSH-2.0-AsyncSSH_Test',
               leading_text=b'', newline=b'\r\n'):
        """Return a connection factory which sends modified version lines"""

        return (lambda *args, **kwargs: cls(version, leading_text,
                                            newline, *args, **kwargs))

    def _send_version(self):
        """Start the SSH handshake"""

        self._server_version = self._version
        self._extra.update(server_version=self._version.decode('ascii'))
        self._send(self._leading_text + self._version + self._newline)


class _BadHostKeyServerConnection(asyncssh.SSHServerConnection):
    """Test returning invalid server host key"""

    def get_server_host_key(self):
        """Return the chosen server host key"""

        result: Any = copy(super().get_server_host_key())
        result.public_data = b'xxx'
        return result


class _MismatchHostKeyServerConnection(asyncssh.SSHServerConnection):
    """Test returning a host key which doesn't match the negotiated alg"""

    host_key_data = b''

    def get_server_host_key(self):
        """Return the chosen server host key"""

        result: Any = copy(super().get_server_host_key())
        result.public_data = self.host_key_data
        return result


class _MismatchSigAlgServerConnection(asyncssh.SSHServerConnection):
    """Test signing with an alg which doesn't match the negotiated alg"""

    def get_server_host_key(self):
        """Return the chosen server host key"""

        result: Any = copy(super().get_server_host_key())
        result.set_sig_algorithm(b'rsa-sha2-512')
        return result


class _ExtInfoServerConnection(asyncssh.SSHServerConnection):
    """Test adding an unrecognized extension in extension info"""

    def _send_ext_info(self):
        """Send extension information"""

        self._extensions_to_send[b'xxx'] = b''
        super()._send_ext_info()


class _BadSignatureServerConnection(asyncssh.SSHServerConnection):
    """Test returning a bad signature in host keys prove request"""

    def _process_hostkeys_prove_00_at_openssh_dot_com_global_request(
            self, packet):
        """Prove the server has private keys for all requested host keys"""

        self._report_global_response(String(b''))


class _ProveFailedServerConnection(asyncssh.SSHServerConnection):
    """Test returning failure in host keys prove request"""

    def _process_hostkeys_prove_00_at_openssh_dot_com_global_request(
            self, packet):
        """Prove the server has private keys for all requested host keys"""

        super()._process_hostkeys_prove_00_at_openssh_dot_com_global_request(
                SSHPacket(String(b'')))


class _DuplicateHostKeysServerConnection(asyncssh.SSHServerConnection):
    """Test sending a duplicate host key in host keys message"""

    mode = 'trusted'

    def send_server_host_keys(self):
        """Send list of available server host keys with a duplicate"""

        keys = list(self._all_server_host_keys.keys())
        plain_keys = [key for key in keys if b'-cert-' not in key[:40]]
        keys.append(plain_keys[-1] if self.mode == 'new' else plain_keys[0])

        self._send_global_request(b'hostkeys-00@openssh.com',
                                  *(String(key) for key in keys))


class _ProveClientConnection(asyncssh.SSHClientConnection):
    """Test requesting proof of a specific server host key"""

    async def prove_host_key(self, key_data):
        """Request proof of a server host key and return the signature"""

        pkttype, packet = await self._make_global_request(
            b'hostkeys-prove-00@openssh.com', String(key_data))

        assert pkttype == MSG_REQUEST_SUCCESS

        sig = packet.get_string()
        packet.check_end()

        return sig


class _ProveSHA512ServerConnection(asyncssh.SSHServerConnection):
    """Test always proving RSA host keys with rsa-sha2-512"""

    def _get_hostkeys_prove_key(self, keypair):
        """Return a host key set up to sign with rsa-sha2-512"""

        keypair = copy(keypair)
        keypair.set_sig_algorithm(b'rsa-sha2-512')
        return keypair


class _InvalidHostKeysServerConnection(asyncssh.SSHServerConnection):
    """Test sending an invalid host keys message"""

    def send_server_host_keys(self):
        """Send an invalid list of server host keys"""

        keys = [String(key) for key in self._all_server_host_keys.keys()]
        self._send_global_request(b'hostkeys-00@openssh.com', *keys,
                                  UInt32(1))


class _InvalidProveServerConnection(asyncssh.SSHServerConnection):
    """Test returning an invalid host keys prove response"""

    mode = 'short'

    def _process_hostkeys_prove_00_at_openssh_dot_com_global_request(
            self, packet):
        """Return an invalid response to a host keys prove request"""

        self._report_global_response(b'\0' if self.mode == 'short'
                                     else String(b'') + String(b''))


def _failing_get_mac(alg, key):
    """Replace HMAC class with FailingMAC"""

    class _FailingMAC(_HMAC):
        """Test error in MAC validation"""

        def verify(self, seq, packet, sig):
            """Verify the signature of a message"""

            return super().verify(seq, packet + b'\xff', sig)

    _, hash_size, args = _mac_handler[alg]
    return _FailingMAC(key, hash_size, *args)


def _feed_packet_data(conn, data):
    """Feed data directly into a connection's packet receive handlers"""

    # pylint: disable=protected-access

    conn._inpbuf += data

    while conn._inpbuf and conn._recv_handler():
        pass


async def _slow_connect(*_args, **_kwargs):
    """Simulate a really slow connect that ends up timing out"""

    await asyncio.sleep(5)


async def _open_raw(port):
    """Open a TCP connection and return the first line received"""

    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    line = await reader.readline()

    return reader, writer, line


class _FailingGCMCipher(GCMCipher):
    """Test error in GCM tag verification"""

    def verify_and_decrypt(self, header, data, mac):
        """Verify the signature of and decrypt a block of data"""

        return super().verify_and_decrypt(header, data + b'\xff', mac)


class _ValidateHostKeyClient(asyncssh.SSHClient):
    """Test server host key/CA validation callbacks"""

    def __init__(self, host_key=None, ca_key=None):
        self._host_key = \
            asyncssh.read_public_key(host_key) if host_key else None
        self._ca_key = \
            asyncssh.read_public_key(ca_key) if ca_key else None

    def validate_host_public_key(self, host, addr, port, key):
        """Return whether key is an authorized key for this host"""

        return key == self._host_key

    def validate_host_ca_key(self, host, addr, port, key):
        """Return whether key is an authorized CA key for this host"""

        return key == self._ca_key


class _PreAuthRequestClient(asyncssh.SSHClient):
    """Test sending a request prior to auth complete"""

    def __init__(self):
        self._conn: Any = None

    def connection_made(self, conn):
        """Save connection for use later"""

        self._conn = conn

    def password_auth_requested(self):
        """Attempt to execute a command before authentication is complete"""

        # pylint: disable=protected-access
        self._conn._auth_complete = True

        self._conn.send_packet(MSG_GLOBAL_REQUEST, String(b'\xff'),
                               Boolean(True))
        return 'pw'


class _InternalErrorClient(asyncssh.SSHClient):
    """Test of internal error exception handler"""

    def connection_made(self, conn):
        """Raise an error when a new connection is opened"""

        raise RuntimeError('Exception handler test')


class _ClientCleanupError(asyncssh.SSHClient):
    """Test of exception during client cleanup"""

    def connection_lost(self, exc):
        """Raise an error when a client is cleaned up"""

        raise RuntimeError('Exception in cleanup test')


class _ExcRecordingClient(asyncssh.SSHClient):
    """Client which records the exception which closed the connection"""

    def __init__(self):
        self.exc = None

    def connection_lost(self, exc):
        """Record the exception which closed the connection"""

        self.exc = exc


class _TunnelServer(Server):
    """Allow forwarding to test server host key request tunneling"""

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        """Handle a request to create a new connection"""

        return True


class _AbortServer(Server):
    """Server for testing connection abort during auth"""

    def begin_auth(self, username):
        """Abort the connection during auth"""

        self._conn.abort()
        return False


class _CloseDuringAuthServer(Server):
    """Server for testing connection close during long auth callback"""

    def __init__(self, auth_started):
        super().__init__()
        self._auth_started = auth_started

    def password_auth_supported(self):
        """Return that password auth is supported"""

        return True

    async def validate_password(self, username, password):
        """Wait for the client to close the connection"""

        self._auth_started.set()
        await asyncio.Event().wait()
        return False # pragma: no cover - closed before we get here


class _InternalErrorServer(Server):
    """Server for testing internal error during auth"""

    def debug_msg_received(self, msg, lang, always_display):
        """Process a debug message"""

        raise RuntimeError('Exception handler test')


class _InvalidAuthBannerServer(Server):
    """Server for testing invalid auth banner"""

    def begin_auth(self, username):
        """Send an invalid auth banner"""

        self._conn.send_auth_banner(b'\xff')
        return False


class _TrailingDataAuthBannerServer(Server):
    """Server for testing auth banner with data after the language tag"""

    def begin_auth(self, username):
        """Send an auth banner with extra data after the language tag"""

        self._conn.send_packet(MSG_USERAUTH_BANNER, String('banner'),
                               String('en'), b'\x00extra')
        return False


class _TruncatedAuthBannerServer(Server):
    """Server for testing auth banner without a language tag"""

    def begin_auth(self, username):
        """Send an auth banner which ends before the language tag"""

        self._conn.send_packet(MSG_USERAUTH_BANNER, String('banner'))
        return False


class _AuthBannerRecordingClient(asyncssh.SSHClient):
    """Client which records auth banner"""

    def __init__(self):
        self.auth_banner = None

    def auth_banner_received(self, msg, lang):
        """Record the client version reported in the auth banner"""

        self.auth_banner = msg


class _VersionReportingServer(Server):
    """Server for testing custom client version"""

    def begin_auth(self, username):
        """Report the client's version in the auth banner"""

        version = self._conn.get_extra_info('client_version')
        self._conn.send_auth_banner(version)
        return False


class _TestDefaultCallbacks(unittest.TestCase):
    """Unit test for default client, server, and session callbacks"""

    def test_client_defaults(self):
        """Test default client callbacks decline authentication"""

        client = asyncssh.SSHClient()

        self.assertIs(client.password_change_requested('', ''),
                      NotImplemented)
        self.assertIsNone(client.kbdint_challenge_received('', '', '', []))

    def test_server_defaults(self):
        """Test default server callbacks reject requests"""

        server = asyncssh.SSHServer()

        for method, args in (
                ('validate_password', ('user', 'pw')),
                ('change_password', ('user', 'pw', 'new_pw')),
                ('get_kbdint_challenge', ('user', '', '')),
                ('validate_kbdint_response', ('user', [])),
                ('session_requested', ()),
                ('connection_requested', ('host', 1, 'orig', 2)),
                ('server_requested', ('host', 1)),
                ('unix_connection_requested', ('path',)),
                ('unix_server_requested', ('path',)),
                ('tun_requested', (None,)),
                ('tap_requested', (None,))):
            with self.subTest(method=method):
                self.assertIs(getattr(server, method)(*args), False)

    def test_session_defaults(self):
        """Test default server session callbacks reject requests"""

        session = asyncssh.SSHServerSession()

        for method, args in (('shell_requested', ()),
                             ('exec_requested', ('cmd',)),
                             ('subsystem_requested', ('sftp',)),
                             ('break_received', (0,))):
            with self.subTest(method=method):
                self.assertIs(getattr(session, method)(*args), False)


@patch_gss
@patch('asyncssh.connection.SSHClientConnection', _CheckAlgsClientConnection)
class _TestConnection(ServerTestCase):
    """Unit tests for AsyncSSH connection API"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        def acceptor(conn):
            """Acceptor for SSH connections"""

            conn.logger.info('Acceptor called')

        return (await cls.create_server(_TunnelServer, gss_host=(),
                                        compression_algs='*',
                                        encryption_algs='*',
                                        kex_algs='*', mac_algs='*',
                                        acceptor=acceptor))

    async def get_server_host_key(self, **kwargs):
        """Get host key from the test server"""

        return (await asyncssh.get_server_host_key(self._server_addr,
                                                   self._server_port,
                                                   **kwargs))

    async def _check_version(self, *args, **kwargs):
        """Check alternate SSH server version lines"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _VersionedServerConnection.create(*args, **kwargs)):
            async with self.connect():
                pass

    @asynctest
    async def test_connect(self):
        """Test connecting with async context manager"""

        async with self.connect() as conn:
            pass

        self.assertTrue(conn.is_closed())

    @asynctest
    async def test_connect_sock(self):
        """Test connecting using an already-connected socket"""

        sock = socket.socket()
        await self.loop.sock_connect(sock, (self._server_addr,
                                            self._server_port))

        async with asyncssh.connect(sock=sock):
            pass

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_connect_non_tcp_sock(self):
        """Test connecting using a non-TCP socket"""

        sock1, sock2 = socket.socketpair()

        proc = await asyncio.create_subprocess_exec(
            'nc', str(self._server_addr), str(self._server_port),
            stdin=sock1, stdout=sock1, # type: ignore[arg-type]
            stderr=sock1) # type: ignore[arg-type]

        async with asyncssh.connect(
                self._server_addr, self._server_port, sock=sock2):
            pass

        await proc.wait()
        sock1.close()

    @asynctest
    async def test_run_client(self):
        """Test running an SSH client on an already-connected socket"""

        sock = socket.socket()
        await self.loop.sock_connect(sock, (self._server_addr,
                                            self._server_port))

        async with self.run_client(sock):
            pass

    @asynctest
    async def test_connect_encrypted_key(self):
        """Test connecting with encrypted client key and no passphrase"""

        async with self.connect(client_keys='ckey_encrypted',
                                ignore_encrypted=True):
            pass

        with self.assertRaises(asyncssh.KeyImportError):
            await self.connect(client_keys='ckey_encrypted')

        with open('config', 'w') as f:
            f.write('IdentityFile ckey_encrypted')

        async with self.connect(config='config'):
            pass

        with self.assertRaises(asyncssh.KeyImportError):
            await self.connect(config='config', ignore_encrypted=False)

    @asynctest
    async def test_connect_invalid_options_type(self):
        """Test connecting using options using incorrect type of options"""

        options = asyncssh.SSHServerConnectionOptions()

        with self.assertRaises(TypeError):
            await self.connect(options=options)

    @asynctest
    async def test_default_signature_algs(self):
        """Test default signature algorithms"""

        default_algs = list(_expand_sig_algs(get_default_public_key_algs()))
        x509_default_algs = _prefer_pq_algs(
            get_default_x509_certificate_algs() + default_algs)

        def no_ssh_com(algs):
            return [alg for alg in algs if not alg.endswith(b'@ssh.com')]

        for options_cls, hostbased_filter in (
                (asyncssh.SSHClientConnectionOptions, no_ssh_com),
                (asyncssh.SSHServerConnectionOptions, list)):
            with self.subTest(options=options_cls.__name__):
                options = options_cls(x509_trusted_certs=None)
                self.assertEqual(options.pubkey_signature_algs, default_algs)
                self.assertEqual(options.hostbased_signature_algs,
                                 hostbased_filter(default_algs))
                self.assertEqual(options.ca_signature_algs,
                                 get_default_ca_signature_algs())

                options = options_cls()
                self.assertEqual(options.pubkey_signature_algs,
                                 x509_default_algs)
                self.assertEqual(options.hostbased_signature_algs,
                                 hostbased_filter(x509_default_algs))

        self.assertIn(b'ssh-rsa-sha256@ssh.com', default_algs)

        options = asyncssh.SSHClientConnectionOptions(
            hostbased_signature_algs='+ssh-rsa-sha256@ssh.com')
        self.assertIn(b'ssh-rsa-sha256@ssh.com',
                      options.hostbased_signature_algs)
        self.assertNotIn(b'ssh-rsa-sha512@ssh.com',
                         options.hostbased_signature_algs)

    def test_signature_algs_cert_prefix(self):
        """Test adding and removing certificate signature algorithms"""

        cert_alg = b'rsa-sha2-256-cert-v01@openssh.com'

        for arg in ('pubkey_signature_algs', 'hostbased_signature_algs'):
            with self.subTest(arg=arg):
                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '-' + cert_alg.decode('ascii')})
                algs = getattr(options, arg)
                self.assertNotIn(cert_alg, algs)
                self.assertIn(b'rsa-sha2-256', algs)
                self.assertIn(b'rsa-sha2-512-cert-v01@openssh.com', algs)

                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '+ssh-rsa-cert-v01@openssh.com'})
                algs = getattr(options, arg)
                self.assertIn(b'ssh-rsa-cert-v01@openssh.com', algs)
                self.assertIn(cert_alg, algs)

    def test_signature_algs_plain_prefix(self):
        """Test prefixes on plain signature algorithms affecting certs"""

        ed25519_cert = b'ssh-ed25519-cert-v01@openssh.com'
        rsa_cert = b'ssh-rsa-cert-v01@openssh.com'

        for arg in ('pubkey_signature_algs', 'hostbased_signature_algs'):
            with self.subTest(arg=arg):
                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '-ssh-ed25519'})
                algs = getattr(options, arg)
                self.assertNotIn(b'ssh-ed25519', algs)
                self.assertNotIn(ed25519_cert, algs)
                self.assertIn(b'rsa-sha2-256-cert-v01@openssh.com', algs)

                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '+ssh-rsa'})
                algs = getattr(options, arg)
                self.assertEqual(algs[-2:], [rsa_cert, b'ssh-rsa'])
                self.assertIn(ed25519_cert, algs)

                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '^ssh-rsa'})
                algs = getattr(options, arg)
                self.assertEqual(algs[:2], [rsa_cert, b'ssh-rsa'])

                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '-ssh-ed25519,' + ed25519_cert.decode()})
                algs = getattr(options, arg)
                self.assertNotIn(b'ssh-ed25519', algs)
                self.assertNotIn(ed25519_cert, algs)

                options = asyncssh.SSHClientConnectionOptions(
                    **{arg: '-ssh-ed25519,' + rsa_cert.decode()})
                algs = getattr(options, arg)
                self.assertNotIn(b'ssh-ed25519', algs)
                self.assertIn(ed25519_cert, algs)

    def test_signature_algs_config(self):
        """Test signature algorithms set from config"""

        with open('config', 'w') as f:
            f.write('PubkeyAcceptedAlgorithms rsa-sha2-256,'
                    'ecdsa-sha2-nistp256-cert-v01@openssh.com\n'
                    'HostbasedAcceptedAlgorithms ssh-ed25519\n'
                    'CASignatureAlgorithms ecdsa-sha2-nistp256\n')

        for options_cls in (asyncssh.SSHClientConnectionOptions,
                            asyncssh.SSHServerConnectionOptions):
            with self.subTest(options=options_cls.__name__):
                options = options_cls(config='config')
                self.assertEqual(options.pubkey_signature_algs,
                                 [b'rsa-sha2-256',
                                  b'ecdsa-sha2-nistp256-cert-v01@openssh.com'])
                self.assertEqual(options.hostbased_signature_algs,
                                 [b'ssh-ed25519'])
                self.assertEqual(options.ca_signature_algs,
                                 [b'ecdsa-sha2-nistp256'])

    def test_signature_algs_precedence(self):
        """Test precedence of signature algorithm arguments and config"""

        with open('config', 'w') as f:
            f.write('PubkeyAcceptedAlgorithms rsa-sha2-256\n'
                    'HostbasedAcceptedAlgorithms rsa-sha2-512\n')

        for options_cls in (asyncssh.SSHClientConnectionOptions,
                            asyncssh.SSHServerConnectionOptions):
            with self.subTest(options=options_cls.__name__):
                options = options_cls(signature_algs=['ssh-ed25519'])
                self.assertEqual(options.pubkey_signature_algs,
                                 [b'ssh-ed25519'])
                self.assertEqual(options.hostbased_signature_algs,
                                 [b'ssh-ed25519'])

                options = options_cls(config='config',
                                      signature_algs=['ssh-ed25519'])
                self.assertEqual(options.pubkey_signature_algs,
                                 [b'rsa-sha2-256'])
                self.assertEqual(options.hostbased_signature_algs,
                                 [b'rsa-sha2-512'])

                options = options_cls(
                    config='config', signature_algs=['ssh-ed25519'],
                    pubkey_signature_algs=['ecdsa-sha2-nistp256'],
                    hostbased_signature_algs=['ecdsa-sha2-nistp384'])
                self.assertEqual(options.pubkey_signature_algs,
                                 [b'ecdsa-sha2-nistp256'])
                self.assertEqual(options.hostbased_signature_algs,
                                 [b'ecdsa-sha2-nistp384'])

    def test_invalid_ca_signature_alg(self):
        """Test invalid CA signature algorithm"""

        with self.assertRaises(ValueError):
            asyncssh.SSHClientConnectionOptions(
                ca_signature_algs=['ssh-rsa-cert-v01@openssh.com'])

    def test_expand_signature_algs(self):
        """Test implicit certificate signature algorithms"""

        self.assertEqual(_expand_sig_algs(
            [b'rsa-sha2-256', b'ecdsa-sha2-nistp256']),
            [b'rsa-sha2-256-cert-v01@openssh.com', b'rsa-sha2-256',
             b'ecdsa-sha2-nistp256-cert-v01@openssh.com',
             b'ecdsa-sha2-nistp256'])

        cert_only_algs = [b'rsa-sha2-256',
                          b'ecdsa-sha2-nistp256-cert-v01@openssh.com']

        self.assertEqual(_expand_sig_algs(cert_only_algs),
                         cert_only_algs)

    def test_webauthn_cert_auth_alg(self):
        """Test certificate algorithm sent with a WebAuthn signature"""

        cert_alg = b'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com'

        if cert_alg not in get_certificate_algs(): # pragma: no cover
            self.skipTest('security key certificates not available')

        class _CertKeyPair:
            """Stub key pair with an OpenSSH certificate"""

            has_cert = True
            has_x509_chain = False

        self.assertEqual(_get_auth_alg(
            _CertKeyPair(), # type: ignore[arg-type]
            b'webauthn-sk-ecdsa-sha2-nistp256@openssh.com'), cert_alg)

    def test_server_sig_algs(self):
        """Test signature algorithms advertised in server-sig-algs"""

        self.assertEqual(_get_server_sig_algs(
            [b'rsa-sha2-256-cert-v01@openssh.com', b'rsa-sha2-256',
             b'ssh-rsa-cert-v01@openssh.com', b'x509v3-ssh-rsa']),
            [b'rsa-sha2-256', b'ssh-rsa', b'x509v3-ssh-rsa'])

    @asynctest
    async def test_connect_invalid_option_name(self):
        """Test connecting using incorrect option name"""

        with self.assertRaises(TypeError):
            await self.connect(xxx=1)

    @asynctest
    async def test_connect_failure(self):
        """Test failure connecting"""

        with self.assertRaises(OSError):
            await asyncssh.connect('\xff')

    @asynctest
    async def test_connect_failure_without_agent(self):
        """Test failure connecting with SSH agent disabled"""

        with self.assertRaises(OSError):
            await asyncssh.connect('\xff', agent_path=None)

    @asynctest
    async def test_connect_timeout_exceeded(self):
        """Test connect timeout exceeded"""

        with self.assertRaises(asyncio.TimeoutError):
            with patch('asyncio.BaseEventLoop.create_connection',
                       _slow_connect):
                await asyncssh.connect('', connect_timeout=0.1)

    @asynctest
    async def test_connect_timeout_exceeded_string(self):
        """Test connect timeout exceeded with string value"""

        with self.assertRaises(asyncio.TimeoutError):
            with patch('asyncio.BaseEventLoop.create_connection',
                       _slow_connect):
                await asyncssh.connect('', connect_timeout='0m0.1s')

    @asynctest
    async def test_connect_timeout_exceeded_tunnel(self):
        """Test connect timeout exceeded"""

        with self.assertRaises(asyncio.TimeoutError):
            with patch('asyncio.BaseEventLoop.create_connection',
                       _slow_connect):
                await asyncssh.listen(server_host_keys=['skey'],
                                      tunnel='', connect_timeout=0.1)

    @asynctest
    async def test_invalid_connect_timeout(self):
        """Test invalid connect timeout"""

        with self.assertRaises(ValueError):
            await self.connect(connect_timeout=-1)

    @asynctest
    async def test_connect_tcp_keepalive_off(self):
        """Test connecting with TCP keepalive disabled"""

        async with self.connect(tcp_keepalive=False) as conn:
            sock = conn.get_extra_info('socket')
            self.assertEqual(bool(sock.getsockopt(socket.SOL_SOCKET,
                                                  socket.SO_KEEPALIVE)), False)

    @asynctest
    async def test_split_version(self):
        """Test version split across two packets"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _SplitClientConnection):
            async with self.connect():
                pass

    @asynctest
    async def test_version_1_99(self):
        """Test SSH server version 1.99"""

        await self._check_version(b'SSH-1.99-Test')

    @asynctest
    async def test_banner_before_version(self):
        """Test banner lines before SSH server version"""

        await self._check_version(leading_text=b'Banner 1\r\nBanner 2\r\n')

    @asynctest
    async def test_banner_line_too_long(self):
        """Test excessively long banner line"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self._check_version(leading_text=8192*b'*' + b'\r\n')

    @asynctest
    async def test_too_many_banner_lines(self):
        """Test too many banner lines"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self._check_version(leading_text=2048*b'Banner line\r\n')

    @asynctest
    async def test_version_without_cr(self):
        """Test SSH server version with LF instead of CRLF"""

        await self._check_version(newline=b'\n')

    @asynctest
    async def test_version_line_too_long(self):
        """Test excessively long version line"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self._check_version(newline=256*b'*' + b'\r\n')

    @asynctest
    async def test_unknown_version(self):
        """Test unknown SSH server version"""

        with self.assertRaises(asyncssh.ProtocolNotSupported):
            await self._check_version(b'SSH-1.0-Test')

    @asynctest
    async def test_no_server_host_keys(self):
        """Test starting a server with no host keys"""

        with self.assertRaises(ValueError):
            await asyncssh.create_server(Server, server_host_keys=[],
                                         gss_host=None)

    @asynctest
    async def test_duplicate_type_server_host_keys(self):
        """Test starting a server with duplicate host key types"""

        with self.assertRaises(ValueError):
            await asyncssh.listen(server_host_keys=['skey', 'skey'])

    @asynctest
    async def test_reserved_server_host_keys(self):
        """Test reserved host keys with host key sending enabled"""

        async with self.listen(server_host_keys=['skey', 'skey'],
                               send_server_host_keys=True):
            pass

    @asynctest
    async def test_server_host_key_signature_alg_per_connection(self):
        """Test connections on a listener using different RSA signature algs"""

        server_conns = []

        class _RecordingServer(Server):
            """Server which records its connections"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        async with self.listen(server_factory=_RecordingServer) as server:
            port = server.get_port()

            async with self.connect(port=port,
                                    known_hosts=(['skey.pub'], [], []),
                                    server_host_key_algs=['rsa-sha2-256']):
                async with self.connect(port=port,
                                        known_hosts=(['skey.pub'], [], []),
                                        server_host_key_algs=['rsa-sha2-512']):
                    self.assertEqual(
                        [conn.get_server_host_key().sig_algorithm
                         for conn in server_conns],
                        [b'rsa-sha2-256', b'rsa-sha2-512'])

    @asynctest
    async def test_get_server_host_key(self):
        """Test retrieving a server host key"""

        keylist = asyncssh.load_public_keys('skey.pub')
        key = await self.get_server_host_key()
        self.assertEqual(key, keylist[0])

    @asynctest
    async def test_get_server_host_key_tunnel(self):
        """Test retrieving a server host key while tunneling over SSH"""

        keylist = asyncssh.load_public_keys('skey.pub')

        async with self.connect() as conn:
            key = await self.get_server_host_key(tunnel=conn)

        self.assertEqual(key, keylist[0])

    @asynctest
    async def test_get_server_host_key_connect_failure(self):
        """Test failure connecting when retrieving a server host key"""

        with self.assertRaises(OSError):
            await asyncssh.get_server_host_key('\xff')

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_get_server_host_key_proxy(self):
        """Test retrieving a server host key using proxy command"""

        keylist = asyncssh.load_public_keys('skey.pub')
        proxy_command = ('nc', str(self._server_addr), str(self._server_port))

        key = await self.get_server_host_key(proxy_command=proxy_command)

        self.assertEqual(key, keylist[0])

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_proxy_command_in_config(self):
        """Test connecting using a proxy command from a config file"""

        with open('config', 'w') as f:
            f.write('ProxyCommand nc %h %p')

        async with self.connect(config='config'):
            pass

    @asynctest
    async def test_unsafe_remote_command_in_config(self):
        """Test unsafe user name substituted into remote command in config"""

        with open('config', 'w') as f:
            f.write('RemoteCommand echo %r')

        with self.assertRaises(asyncssh.ConfigParseError):
            await self.connect(username='u;id', config='config')

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_get_server_host_key_proxy_failure(self):
        """Test failure retrieving a server host key using proxy command"""

        # Leave out arguments to 'nc' to trigger a failure
        proxy_command = 'nc'

        with self.assertRaises((OSError, asyncssh.ConnectionLost)):
            await self.connect(proxy_command=proxy_command)

    @asynctest
    async def test_known_hosts_not_present(self):
        """Test connecting with default known hosts file not present"""

        try:
            os.rename(os.path.join('.ssh', 'known_hosts'),
                      os.path.join('.ssh', 'known_hosts.save'))

            with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                await self.connect()
        finally:
            os.rename(os.path.join('.ssh', 'known_hosts.save'),
                      os.path.join('.ssh', 'known_hosts'))

    def test_identity_file_none_in_config(self):
        """Test disabling default identity files in a config file"""

        with open('config_none', 'w', encoding='utf-8') as f:
            f.write('IdentityFile none\nForwardAgent yes\n')

        options = asyncssh.SSHClientConnectionOptions(
            config='config_none', agent_path='agent')

        self.assertEqual(options.client_keys, [])
        self.assertEqual(options.agent_path, 'agent')

        with open('config_none', 'a', encoding='utf-8') as f:
            f.write('IdentitiesOnly yes\n')

        options = asyncssh.SSHClientConnectionOptions(
            config='config_none', agent_path='agent')

        self.assertEqual(options.client_keys, [])
        self.assertIsNone(options.agent_path)
        self.assertEqual(options.agent_forward_path, 'agent')

    @unittest.skipIf(sys.platform == 'win32', 'skip chmod tests on Windows')
    @asynctest
    async def test_known_hosts_not_readable(self):
        """Test connecting with default known hosts file not readable"""

        try:
            os.chmod(os.path.join('.ssh', 'known_hosts'), 0)

            with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                await self.connect()
        finally:
            os.chmod(os.path.join('.ssh', 'known_hosts'), 0o644)

    @asynctest
    async def test_known_hosts_none(self):
        """Test connecting with known hosts checking disabled"""

        default_algs = get_default_x509_certificate_algs() + \
                       get_default_certificate_algs() + \
                       get_default_public_key_algs()

        async with self.connect(known_hosts=None) as conn:
            self.assertEqual(conn.get_server_host_key_algs(), default_algs)

    @asynctest
    async def test_known_hosts_none_in_config(self):
        """Test connecting with known hosts checking disabled in config file"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none')

        async with self.connect(config='config'):
            pass

    @asynctest
    async def test_known_hosts_missing_in_config(self):
        """Test skipping missing known hosts files listed in config file"""

        known_hosts = os.path.join('.ssh', 'known_hosts').replace('\\', '/')

        for config in (f'UserKnownHostsFile missing {known_hosts}\n',
                       f'UserKnownHostsFile {known_hosts} missing\n',
                       f'UserKnownHostsFile {known_hosts}\n'
                       'GlobalKnownHostsFile missing\n',
                       'UserKnownHostsFile missing\n'
                       f'GlobalKnownHostsFile {known_hosts}\n'):
            with self.subTest(config=config):
                with open('config', 'w') as f:
                    f.write(config)

                async with self.connect(config='config'):
                    pass

    @asynctest
    async def test_known_hosts_all_missing_in_config(self):
        """Test host key check with only missing files in config file"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile missing1 missing2\n')

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(config='config')

    @unittest.skipIf(sys.platform == 'win32', 'skip chmod tests on Windows')
    @asynctest
    async def test_known_hosts_not_readable_in_config(self):
        """Test unreadable known hosts file listed in config file"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile unreadable\n')

        Path('unreadable').touch(mode=0)

        try:
            with self.assertRaises(PermissionError):
                await self.connect(config='config')
        finally:
            os.remove('unreadable')

    @asynctest
    async def test_known_hosts_missing_argument(self):
        """Test missing known hosts files passed as an argument"""

        for known_hosts in ('missing', ['missing'],
                            [os.path.join('.ssh', 'known_hosts'), 'missing']):
            with self.subTest(known_hosts=known_hosts):
                with self.assertRaises(FileNotFoundError):
                    await self.connect(known_hosts=known_hosts)

    @asynctest
    async def test_known_hosts_none_without_x509(self):
        """Test connecting with known hosts checking and X.509 disabled"""

        non_x509_algs = get_default_certificate_algs() + \
                        get_default_public_key_algs()

        async with self.connect(known_hosts=None,
                                x509_trusted_certs=None) as conn:
            self.assertEqual(conn.get_server_host_key_algs(), non_x509_algs)

    @asynctest
    async def test_known_hosts_multiple_keys(self):
        """Test connecting with multiple trusted known hosts keys"""

        rsa_algs = [alg for alg in get_default_public_key_algs()
                    if b'rsa' in alg]

        async with self.connect(x509_trusted_certs=None,
                                known_hosts=(['skey.pub', 'skey.pub'],
                                             [], [])) as conn:
            self.assertEqual(conn.get_server_host_key_algs(), rsa_algs)

    @unittest.skipUnless(mldsa_available, 'mldsa not available')
    @asynctest
    async def test_known_hosts_prefer_post_quantum(self):
        """Test known post-quantum host keys being preferred"""

        keys = [asyncssh.generate_private_key(alg).convert_to_public()
                for alg in ('ecdsa-sha2-nistp256', 'ssh-mldsa87-p384')]

        async with self.connect(x509_trusted_certs=None,
                                known_hosts=(['skey.pub', *keys],
                                             [], [])) as conn:
            algs = conn.get_server_host_key_algs()

            self.assertEqual(algs[0], b'ssh-mldsa87-p384')
            self.assertEqual(algs[-1], b'ecdsa-sha2-nistp256')

    @unittest.skipUnless(mldsa_available and x509_available,
                         'mldsa or X.509 not available')
    @asynctest
    async def test_post_quantum_and_x509_host_keys(self):
        """Test selecting between post-quantum and X.509 host keys"""

        ca_key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        ca_cert = ca_key.generate_x509_ca_certificate(
            ca_key.convert_to_public(), 'CN=CA')

        x509_key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        x509_cert = ca_key.generate_x509_host_certificate(
            x509_key.convert_to_public(), 'CN=127.0.0.1', 'CN=CA',
            principals=['127.0.0.1'])

        hybrid_key = asyncssh.generate_private_key('ssh-mldsa87-p384')

        x509 = b'x509v3-ecdsa-sha2-nistp256'
        hybrid = b'ssh-mldsa87-p384'

        host_keys = {x509: (x509_key, x509_cert), hybrid: hybrid_key}

        for offered, trusted, expected in (
                ((hybrid,), (hybrid,), hybrid),
                ((hybrid,), (x509,), None),
                ((hybrid,), (hybrid, x509), hybrid),
                ((x509,), (hybrid,), None),
                ((x509,), (x509,), x509),
                ((x509,), (hybrid, x509), x509),
                ((hybrid, x509), (hybrid,), hybrid),
                ((hybrid, x509), (x509,), x509),
                ((hybrid, x509), (hybrid, x509), hybrid)):
            with self.subTest(offered=offered, trusted=trusted):
                known_keys = [hybrid_key.convert_to_public()] \
                    if hybrid in trusted else []
                trusted_certs = [ca_cert] if x509 in trusted else []

                async with asyncssh.listen(
                        '127.0.0.1', 0, server_factory=Server, gss_host=None,
                        server_host_keys=[host_keys[alg]
                                          for alg in offered]) as server:
                    connect = asyncssh.connect(
                        '127.0.0.1', server.get_port(), username='guest',
                        gss_host=None, known_hosts=(known_keys, [], []),
                        x509_trusted_certs=trusted_certs)

                    if expected:
                        async with connect as conn:
                            # pylint: disable-next=protected-access
                            self.assertEqual(conn._server_host_key_alg,
                                             expected)
                    else:
                        with self.assertRaises(asyncssh.DisconnectError):
                            await connect

    @asynctest
    async def test_known_hosts_no_sha1(self):
        """Test SHA-1 RSA not offered by default for a known RSA key"""

        async with self.connect(x509_trusted_certs=None,
                                known_hosts=(['skey.pub'], [], [])) as conn:
            self.assertNotIn(b'ssh-rsa', conn.get_server_host_key_algs())
            self.assertIn(b'rsa-sha2-256', conn.get_server_host_key_algs())

    @asynctest
    async def test_known_hosts_intersect(self):
        """Test server host key algorithms intersected with known_hosts"""

        async with self.connect(x509_trusted_certs=None,
                                known_hosts=(['skey.pub'], [], []),
                                server_host_key_algs=['ecdsa-sha2-nistp256',
                                                      'rsa-sha2-512']) as conn:
            self.assertEqual(conn.get_server_host_key_algs(),
                             [b'rsa-sha2-512'])

    @asynctest
    async def test_server_sha1_host_key_disabled(self):
        """Test server not offering SHA-1 RSA host key by default"""

        with self.assertRaises(asyncssh.KeyExchangeFailed):
            async with self.connect(known_hosts=None,
                                    server_host_key_algs=['ssh-rsa']):
                pass # pragma: no cover

    @asynctest
    async def test_known_hosts_ca(self):
        """Test connecting with a known hosts CA"""

        async with self.connect(known_hosts=([], ['skey.pub'], [])) as conn:
            self.assertEqual(conn.get_server_host_key_algs(),
                             _prefer_pq_algs(
                                 get_default_x509_certificate_algs() +
                                 get_default_certificate_algs()))

    @asynctest
    async def test_known_hosts_bytes(self):
        """Test connecting with known hosts passed in as bytes"""

        with open('skey.pub', 'rb') as f:
            skey = f.read()

        async with self.connect(known_hosts=([skey], [], [])):
            pass

    @asynctest
    async def test_known_hosts_keylist_file(self):
        """Test connecting with known hosts passed as a keylist file"""

        async with self.connect(known_hosts=('skey.pub', [], [])):
            pass

    @asynctest
    async def test_known_hosts_sshkeys(self):
        """Test connecting with known hosts passed in as SSHKeys"""

        keylist = asyncssh.load_public_keys('skey.pub')

        async with self.connect(known_hosts=(keylist, [], [])) as conn:
            self.assertEqual(conn.get_server_host_key(), keylist[0])

    @asynctest
    async def test_read_known_hosts(self):
        """Test connecting with known hosts object from read_known_hosts"""

        known_hosts = asyncssh.read_known_hosts('~/.ssh/known_hosts')

        async with self.connect(known_hosts=known_hosts):
            pass

    @asynctest
    async def test_read_known_hosts_filelist(self):
        """Test connecting with known hosts from read_known_hosts file list"""

        known_hosts = asyncssh.read_known_hosts(['~/.ssh/known_hosts'])

        async with self.connect(known_hosts=known_hosts):
            pass

    @asynctest
    async def test_import_known_hosts(self):
        """Test connecting with known hosts object from import_known_hosts"""

        known_hosts_path = os.path.join('.ssh', 'known_hosts')

        with open(known_hosts_path) as f:
            known_hosts = asyncssh.import_known_hosts(f.read())

        async with self.connect(known_hosts=known_hosts):
            pass

    @asynctest
    async def test_validate_host_ca_callback(self):
        """Test callback to validate server CA key"""

        def client_factory():
            """Return an SSHClient which can validate the server CA key"""

            return _ValidateHostKeyClient(ca_key='skey.pub')

        conn, _ = await self.create_connection(client_factory,
                                               known_hosts=([], [], []))

        async with conn:
            pass

    @asynctest
    async def test_untrusted_known_hosts_ca(self):
        """Test untrusted server CA key"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], ['ckey.pub'], []))

    @asynctest
    async def test_untrusted_host_key_callback(self):
        """Test callback to validate server host key returning failure"""

        def client_factory():
            """Return an SSHClient which can validate the server host key"""

            return _ValidateHostKeyClient(host_key='ckey.pub')

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.create_connection(client_factory,
                                         known_hosts=([], [], []))

    @asynctest
    async def test_untrusted_host_ca_callback(self):
        """Test callback to validate server CA key returning failure"""

        def client_factory():
            """Return an SSHClient which can validate the server CA key"""

            return _ValidateHostKeyClient(ca_key='ckey.pub')

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.create_connection(client_factory,
                                         known_hosts=([], [], []))

    @asynctest
    async def test_revoked_known_hosts_key(self):
        """Test revoked server host key"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=(['ckey.pub'], [], ['skey.pub']))

    @asynctest
    async def test_revoked_known_hosts_port(self):
        """Test server host key revoked for a specific port"""

        self._server.update(server_host_keys=['skey'])

        with open('skey.pub') as f:
            skey_pub = f.read()

        known_hosts = (f'@revoked [{self._server_addr}]:{self._server_port} '
                       f'{skey_pub}{self._server_addr} {skey_pub}')

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=known_hosts.encode())

    @asynctest
    async def test_revoked_known_hosts_ca(self):
        """Test revoked server CA key"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], ['ckey.pub'], ['skey.pub']))

    @asynctest
    async def test_revoked_known_hosts_key_in_cert(self):
        """Test revoked server host key in a certificate"""

        self._server.update(server_host_keys=['skey_cross'])

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], ['skey.pub'],
                                            ['skey_ecdsa.pub']))

    @asynctest
    async def test_empty_known_hosts(self):
        """Test empty known hosts list"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], []))

    @asynctest
    async def test_invalid_server_host_key(self):
        """Test invalid server host key"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _BadHostKeyServerConnection):
            with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                await self.connect()

    @asynctest
    async def test_mismatched_server_host_key(self):
        """Test server host key not matching negotiated algorithm"""

        host_keys: List[Any] = [
            asyncssh.read_public_key('skey_ecdsa.pub'),
            asyncssh.read_certificate('skey_ecdsa-cert.pub')]

        if x509_available: # pragma: no branch
            host_keys.append(asyncssh.load_keypairs('skey_x509_self')[0])

        for host_key in host_keys:
            with self.subTest(host_key=host_key.algorithm):
                _MismatchHostKeyServerConnection.host_key_data = \
                    host_key.public_data

                with patch('asyncssh.connection.SSHServerConnection',
                           _MismatchHostKeyServerConnection):
                    with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                        async with self.connect(
                                known_hosts=None,
                                server_host_key_algs=['rsa-sha2-256']):
                            pass # pragma: no cover

    @asynctest
    async def test_mismatched_server_host_key_sig_alg(self):
        """Test server host key signature not matching negotiated algorithm"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _MismatchSigAlgServerConnection):
            with self.assertRaises(asyncssh.KeyExchangeFailed):
                async with self.connect(server_host_key_algs=['rsa-sha2-256']):
                    pass # pragma: no cover

    @asynctest
    async def test_changing_server_host_key(self):
        """Test changing server host key"""

        self._server.update(server_host_keys=['skey_ecdsa'])

        async with self.connect(known_hosts=None):
            pass

        self._server.update(server_host_keys=['skey'])

        with self.assertRaises(asyncssh.KeyExchangeFailed):
            await self.connect(known_hosts=(['skey_ecdsa.pub'], [], []))

    @asynctest
    async def test_kex_algs(self):
        """Test connecting with different key exchange algorithms"""

        for kex_alg in get_kex_algs():
            kex = kex_alg.decode('ascii')

            if kex.startswith('gss-') and not gss_available: # pragma: no cover
                continue

            with self.subTest(kex_alg=kex):
                async with self.connect(kex_algs=[kex], gss_host='1'):
                    pass

    async def _connect_with_wrong_guess(self, **kwargs):
        """Connect with a client that sends a wrong first_kex_packet_follows
           guess, which the server must ignore"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEXINIT and not self._kex_complete:
                # Set first_kex_packet_follows and send a bogus guess
                packet = args[0][:-5] + Boolean(True) + args[0][-4:]
                self._client_kexinit = Byte(MSG_KEXINIT) + packet

                asyncssh.connection.SSHConnection.send_packet(
                    self, MSG_KEXINIT, packet)
                asyncssh.connection.SSHConnection.send_packet(
                    self, MSG_KEX_ECDH_INIT, String(b'bogus guess'))
            else:
                asyncssh.connection.SSHConnection.send_packet(
                    self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHClientConnection.send_packet',
                   send_packet):
            async with self.connect(**kwargs):
                pass

    @asynctest
    async def test_wrong_guess_negotiated_kex_matches(self):
        """Test ignoring a wrong guess when the negotiated kex matches it"""

        # The client's only kex alg is negotiated, but it isn't the
        # server's first choice, so the guess is wrong per RFC 4253
        await self._connect_with_wrong_guess(kex_algs=['ecdh-sha2-nistp256'])

    @asynctest
    async def test_wrong_guess_host_key_alg(self):
        """Test ignoring a wrong guess when only the host key alg differs"""

        server_kex = [alg for alg in get_kex_algs()
                      if not alg.startswith(b'gss-')][0].decode('ascii')

        self._server.update(server_host_keys=['skey'])

        # Same first kex alg on both sides, but the client's first host key
        # alg isn't the server's first choice, so the guess is wrong
        await self._connect_with_wrong_guess(
            kex_algs=[server_kex], server_host_key_algs=['rsa-sha2-512'])

    @asynctest
    async def test_duplicate_encryption_algs(self):
        """Test connecting with a duplicated encryption algorithm"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _CheckAlgsClientConnection):
            async with self.connect(
                    encryption_algs=['aes256-ctr', 'aes256-ctr']) as conn:
                self.assertEqual(conn.get_enc_algs(), [b'aes256-ctr'])

    @asynctest
    async def test_leading_encryption_alg(self):
        """Test adding a new first encryption algorithm"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _CheckAlgsClientConnection):
            async with self.connect(encryption_algs='^aes256-ctr') as conn:
                self.assertEqual(conn.get_enc_algs()[0], b'aes256-ctr')

    @asynctest
    async def test_trailing_encryption_alg(self):
        """Test adding a new last encryption algorithm"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _CheckAlgsClientConnection):
            async with self.connect(encryption_algs='+3des-cbc') as conn:
                self.assertEqual(conn.get_enc_algs()[-1], b'3des-cbc')

    @asynctest
    async def test_removing_encryption_alg(self):
        """Test removing an encryption algorithm"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _CheckAlgsClientConnection):
            async with self.connect(encryption_algs='-aes256-ctr') as conn:
                self.assertTrue(b'aes256-ctr' not in conn.get_enc_algs())

    @asynctest
    async def test_empty_kex_algs(self):
        """Test connecting with an empty list of key exchange algorithms"""

        with self.assertRaises(ValueError):
            await self.connect(kex_algs=[])

    @asynctest
    async def test_invalid_kex_alg(self):
        """Test connecting with invalid key exchange algorithm"""

        with self.assertRaises(ValueError):
            await self.connect(kex_algs=['xxx'])

    @asynctest
    async def test_invalid_kex_alg_str(self):
        """Test connecting with invalid key exchange algorithm pattern"""

        with self.assertRaises(ValueError):
            await self.connect(kex_algs='diffie-hallman-group14-sha1,xxx')

    @asynctest
    async def test_invalid_kex_alg_config(self):
        """Test connecting with invalid key exchange algorithm config"""

        with open('config', 'w') as f:
            f.write('KexAlgorithms diffie-hellman-group14-sha1,xxx')

        async with self.connect(config='config'):
            pass

    @asynctest
    async def test_unsupported_kex_alg(self):
        """Test connecting with unsupported key exchange algorithm"""

        def unsupported_kex_alg():
            """Patched version of get_kex_algs to test unsupported algorithm"""

            return [b'fail'] + get_kex_algs()

        with patch('asyncssh.connection.get_kex_algs', unsupported_kex_alg):
            with self.assertRaises(asyncssh.KeyExchangeFailed):
                await self.connect(kex_algs=['fail'])

    @asynctest
    async def test_unknown_ext_info(self):
        """Test receiving unknown extension information"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _ExtInfoServerConnection):
            async with self.connect():
                pass

    @asynctest
    async def test_ext_info_after_auth(self):
        """Test extension info after auth doesn't disable host-bound auth"""

        debug_received = asyncio.Event()

        class _DebugClient(asyncssh.SSHClient):
            """Client which reports when a debug message arrives"""

            def debug_msg_received(self, msg, lang, always_display):
                """Process a debug message"""

                debug_received.set()

        def send_newkeys(self, k, h):
            """Send empty extension info and a debug message on rekey"""

            first_kex = not self._session_id

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

            if not first_kex:
                self._extensions_to_send.clear()
                self._send_ext_info()
                self.send_debug('ext info sent')

        with patch('asyncssh.connection.SSHServerConnection.send_newkeys',
                   send_newkeys):
            conn, _ = await self.create_connection(_DebugClient,
                                                   rekey_bytes=1)

            async with conn:
                self.assertIsNotNone(conn.get_pubkey_hostbound_key())

                conn.send_debug('trigger rekey')
                await asyncio.wait_for(debug_received.wait(), 5)

                self.assertIsNotNone(conn.get_pubkey_hostbound_key())

    @asynctest
    async def test_server_ext_info(self):
        """Test receiving unsolicited extension information on server"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)
            self._send_ext_info()

        with patch('asyncssh.connection.SSHClientConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises((ConnectionError, asyncssh.ProtocolError)):
                await self.connect()

    @asynctest
    async def test_message_before_kexinit_strict_kex(self):
        """Test receiving a message before KEXINIT with strict_kex enabled"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEXINIT:
                self.send_packet(MSG_IGNORE, String(b''))

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHClientConnection.send_packet',
                   send_packet):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_message_during_kex_strict_kex(self):
        """Test receiving an unexpected message with strict_kex enabled"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEX_ECDH_REPLY:
                self.send_packet(MSG_IGNORE, String(b''))

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHServerConnection.send_packet',
                   send_packet):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_unknown_message_during_kex_strict_kex(self):
        """Test receiving an unknown message with strict_kex enabled"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEX_ECDH_REPLY:
                self.send_packet(MSG_KEX_LAST)

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHServerConnection.send_packet',
                   send_packet):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_encryption_algs(self):
        """Test connecting with different encryption algorithms"""

        for enc_alg in get_encryption_algs():
            enc = enc_alg.decode('ascii')
            with self.subTest(encryption_alg=enc):
                async with self.connect(encryption_algs=[enc]):
                    pass

    @asynctest
    async def test_empty_encryption_algs(self):
        """Test connecting with an empty list of encryption algorithms"""

        with self.assertRaises(ValueError):
            await self.connect(encryption_algs=[])

    @asynctest
    async def test_invalid_encryption_alg(self):
        """Test connecting with invalid encryption algorithm"""

        with self.assertRaises(ValueError):
            await self.connect(encryption_algs=['xxx'])

    @asynctest
    async def test_mac_algs(self):
        """Test connecting with different MAC algorithms"""

        for mac_alg in get_mac_algs():
            mac = mac_alg.decode('ascii')
            with self.subTest(mac_alg=mac):
                async with self.connect(encryption_algs=['aes128-ctr'],
                                        mac_algs=[mac]):
                    pass

    @asynctest
    async def test_mac_verify_error(self):
        """Test MAC validation failure"""

        with patch('asyncssh.encryption.get_mac', _failing_get_mac):
            with self.assertRaises(asyncssh.MACError):
                await self.connect(
                    encryption_algs=['aes128-ctr'],
                    mac_algs=['hmac-sha2-256-etm@openssh.com'])

    async def _check_discard(self, enc_alg, pktlen, mac_done):
        """Check that a corrupt packet consumes a fixed amount of data"""

        # pylint: disable=protected-access

        async with self.connect(encryption_algs=[enc_alg],
                                mac_algs=['hmac-sha2-256']) as conn:
            enc = conn._recv_encryption
            blocksize = conn._recv_blocksize
            total = 4 + conn._max_recv_pktlen + conn._recv_macsize

            conn._inpbuf = bytearray()
            conn._recv_handler = conn._recv_pkthdr

            header = os.urandom(blocksize)

            with patch.object(enc, 'decrypt_header',
                              return_value=(header, UInt32(pktlen))), \
                 patch.object(enc, 'compute_discard',
                              wraps=enc.compute_discard) as discard, \
                 patch.object(enc._cipher, 'decrypt',
                              wraps=enc._cipher.decrypt) as decrypt, \
                 patch.object(enc._mac, 'sign',
                              wraps=enc._mac.sign) as sign:
                _feed_packet_data(conn, header)
                _feed_packet_data(conn, os.urandom(total - blocksize - 1))
                discard.assert_not_called()

                with self.assertRaises(asyncssh.MACError):
                    _feed_packet_data(conn, b'\0')

                max_pktlen = 4 + conn._max_recv_pktlen
                processed = 4 + pktlen if mac_done else blocksize
                remaining = max_pktlen - processed
                mac_lens = (remaining,) if mac_done else (processed, remaining)

                discard.assert_called_once_with(conn._recv_seq, remaining,
                                                mac_lens)

                # Decryption and MAC work must total the same fixed
                # amount, in the same number of MAC operations,
                # whatever the decrypted packet length was

                decrypted = blocksize + sum(len(call.args[0]) for call in
                                            decrypt.call_args_list)
                mac_total = sum(len(call.args[1]) for call in
                                sign.call_args_list)

                self.assertEqual(decrypted, max_pktlen)
                self.assertEqual(mac_total, max_pktlen)
                self.assertEqual(sign.call_count, 2)

            conn.abort()

    @asynctest
    async def test_unauthenticated_length_discard(self):
        """Test discarding a packet with a bad unauthenticated length"""

        for enc_alg in ('aes128-cbc', '3des-cbc', 'aes128-ctr'):
            for pktlen in (0, 4, 29, 0x40001, 0xffffffff):
                with self.subTest(encryption_alg=enc_alg, pktlen=pktlen):
                    await self._check_discard(enc_alg, pktlen, False)

    @asynctest
    async def test_unauthenticated_length_mac_discard(self):
        """Test discarding a packet with a bad MAC after its length"""

        for enc_alg in ('aes128-cbc', '3des-cbc', 'aes128-ctr'):
            for pktlen in (28, 0x3fffc):
                with self.subTest(encryption_alg=enc_alg, pktlen=pktlen):
                    await self._check_discard(enc_alg, pktlen, True)

    @asynctest
    async def test_unauthenticated_length_mac_no_discard(self):
        """Test a bad MAC on a max size packet with nothing to discard"""

        # pylint: disable=protected-access

        async with self.connect(encryption_algs=['aes128-cbc'],
                                mac_algs=['hmac-sha2-256']) as conn:
            conn._max_recv_pktlen = 0x3fffc

            enc = conn._recv_encryption
            blocksize = conn._recv_blocksize
            total = 4 + conn._max_recv_pktlen + conn._recv_macsize

            conn._inpbuf = bytearray()
            conn._recv_handler = conn._recv_pkthdr

            header = os.urandom(blocksize)

            with patch.object(enc, 'decrypt_header',
                              return_value=(header, UInt32(0x3fffc))):
                _feed_packet_data(conn, header)
                _feed_packet_data(conn, os.urandom(total - blocksize - 1))

                with self.assertRaises(asyncssh.MACError):
                    _feed_packet_data(conn, b'\0')

                self.assertEqual(conn._inpbuf, b'')

            conn.abort()

    @asynctest
    async def test_authenticated_length_max_exceeded(self):
        """Test immediately rejecting a large authenticated length"""

        # pylint: disable=protected-access

        async with self.connect(
                encryption_algs=['aes128-ctr'],
                mac_algs=['hmac-sha2-256-etm@openssh.com']) as conn:
            enc = conn._recv_encryption

            conn._inpbuf = bytearray()
            conn._recv_handler = conn._recv_pkthdr

            header = os.urandom(conn._recv_blocksize)

            with patch.object(enc, 'decrypt_header',
                              return_value=(header, UInt32(0xffffffff))):
                with self.assertRaises(asyncssh.ProtocolError):
                    _feed_packet_data(conn, header)

            conn.abort()

    @asynctest
    async def test_gcm_verify_error(self):
        """Test GCM tag validation failure"""

        with patch('asyncssh.encryption.GCMCipher', _FailingGCMCipher):
            with self.assertRaises(asyncssh.MACError):
                await self.connect(encryption_algs=['aes128-gcm@openssh.com'])

    @asynctest
    async def test_empty_mac_algs(self):
        """Test connecting with an empty list of MAC algorithms"""

        with self.assertRaises(asyncssh.KeyExchangeFailed):
            await self.connect(encryption_algs=['aes128-ctr'], mac_algs=[])

    @asynctest
    async def test_empty_mac_algs_with_aead_cipher(self):
        """Test connecting with an empty list of MAC algs with AEAD cipher"""

        async with self.connect(
                encryption_algs=['chacha20-poly1305@openssh.com'],
                mac_algs=[]):
            pass

    @asynctest
    async def test_invalid_mac_alg(self):
        """Test connecting with invalid MAC algorithm"""

        with self.assertRaises(ValueError):
            await self.connect(mac_algs=['xxx'])

    @asynctest
    async def test_compression_algs(self):
        """Test connecting with different compression algorithms"""

        for cmp_alg in get_compression_algs():
            cmp = cmp_alg.decode('ascii')
            with self.subTest(cmp_alg=cmp):
                async with self.connect(compression_algs=[cmp]):
                    pass

    @asynctest
    async def test_no_compression(self):
        """Test connecting with compression disabled"""

        async with self.connect(compression_algs=None):
            pass

    @asynctest
    async def test_invalid_cmp_alg(self):
        """Test connecting with invalid compression algorithm"""

        with self.assertRaises(ValueError):
            await self.connect(compression_algs=['xxx'])

    @asynctest
    async def test_disconnect(self):
        """Test sending disconnect message"""

        conn = await self.connect()
        conn.disconnect(asyncssh.DISC_BY_APPLICATION, 'Closing')
        await conn.wait_closed()

    @asynctest
    async def test_invalid_disconnect(self):
        """Test sending disconnect message with invalid Unicode in it"""

        conn = await self.connect()
        conn.disconnect(asyncssh.DISC_BY_APPLICATION, b'\xff')
        await conn.wait_closed()

    @asynctest
    async def test_debug(self):
        """Test sending debug message"""

        async with self.connect() as conn:
            conn.send_debug('debug')

    @asynctest
    async def test_invalid_debug(self):
        """Test sending debug message with invalid Unicode in it"""

        conn = await self.connect()
        conn.send_debug(b'\xff')
        await conn.wait_closed()

    @asynctest
    async def test_service_request_before_kex_complete(self):
        """Test service request before kex is complete"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            self._kex_complete = True

            self.send_packet(MSG_SERVICE_REQUEST, String('ssh-userauth'))

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

        with patch('asyncssh.connection.SSHClientConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_service_accept_before_kex_complete(self):
        """Test service accept before kex is complete"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            self._kex_complete = True

            self.send_packet(MSG_SERVICE_ACCEPT, String('ssh-userauth'))

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

        with patch('asyncssh.connection.SSHServerConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_unexpected_service_name_in_request(self):
        """Test unexpected service name in service request"""

        conn = await self.connect()
        conn.send_packet(MSG_SERVICE_REQUEST, String('xxx'))
        await conn.wait_closed()

    @asynctest
    async def test_unexpected_service_name_in_accept(self):
        """Test unexpected service name in accept sent by server"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

            self.send_packet(MSG_SERVICE_ACCEPT, String('xxx'))

        with patch('asyncssh.connection.SSHServerConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises(asyncssh.ServiceNotAvailable):
                await self.connect()

    @asynctest
    async def test_service_accept_from_client(self):
        """Test service accept sent by client"""

        conn = await self.connect()
        conn.send_packet(MSG_SERVICE_ACCEPT, String('ssh-userauth'))
        await conn.wait_closed()

    @asynctest
    async def test_service_request_from_server(self):
        """Test service request sent by server"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

            self.send_packet(MSG_SERVICE_REQUEST, String('ssh-userauth'))

        with patch('asyncssh.connection.SSHServerConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_client_decompression_failure(self):
        """Test client decompression failure"""

        def send_packet(self, pkttype, *args, **kwargs):
            """Send an SSH packet"""

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

            if pkttype == MSG_USERAUTH_SUCCESS:
                self._compressor = None
                self.send_debug('Test')

        with patch('asyncssh.connection.SSHServerConnection.send_packet',
                   send_packet):
            await self.connect(compression_algs=['zlib@openssh.com'])

    @asynctest
    async def test_client_decompression_too_large(self):
        """Test client rejecting a packet which decompresses too large"""

        def send_packet(self, pkttype, *args, **kwargs):
            """Send an SSH packet"""

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

            if pkttype == MSG_USERAUTH_SUCCESS:
                asyncio.get_running_loop().call_soon(
                    self.send_packet, MSG_IGNORE, String(bytes(1024*1024)))

        with patch('asyncssh.connection.SSHServerConnection.send_packet',
                   send_packet):
            conn, client = await self.create_connection(
                _ExcRecordingClient, compression_algs=['zlib@openssh.com'])
            await conn.wait_closed()

        self.assertIsInstance(client.exc, asyncssh.CompressionError)

    @asynctest
    async def test_server_decompression_too_large(self):
        """Test server rejecting a packet which decompresses too large"""

        conn, client = await self.create_connection(
            _ExcRecordingClient, compression_algs=['zlib@openssh.com'])
        conn.send_packet(MSG_IGNORE, String(bytes(1024*1024)))
        await conn.wait_closed()

        self.assertIsInstance(client.exc, asyncssh.CompressionError)

    @asynctest
    async def test_packet_decode_error(self):
        """Test SSH packet decode error"""

        conn = await self.connect()
        conn.send_packet(MSG_DEBUG)
        await conn.wait_closed()

    @asynctest
    async def test_unknown_packet(self):
        """Test unknown SSH packet"""

        async with self.connect() as conn:
            conn.send_packet(0xff)
            await sync_with_server(conn)

    @asynctest
    async def test_client_keepalive(self):
        """Test sending keepalive from client"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _KeepaliveServerConnection):
            conn = await self.connect(keepalive_interval=0.1)
            await conn.wait_closed()

    @asynctest
    async def test_client_keepalive_string(self):
        """Test sending keepalive from client with string argument"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _KeepaliveServerConnection):
            conn = await self.connect(keepalive_interval='0.1s')
            await conn.wait_closed()

    @asynctest
    async def test_client_set_keepalive_interval(self):
        """Test sending keepalive interval with set_keepalive"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _KeepaliveServerConnection):
            conn = await self.connect()
            conn.set_keepalive('0m0.1s')
            await conn.wait_closed()

    @asynctest
    async def test_invalid_client_keepalive(self):
        """Test setting invalid keepalive from client"""

        with self.assertRaises(ValueError):
            await self.connect(keepalive_interval=-1)

    @asynctest
    async def test_client_set_invalid_keepalive_interval(self):
        """Test setting invalid keepalive interval with set_keepalive"""

        async with self.connect() as conn:
            with self.assertRaises(ValueError):
                conn.set_keepalive(interval=-1)

    @asynctest
    async def test_client_set_keepalive_count_max(self):
        """Test sending keepalive count max with set_keepalive"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _KeepaliveServerConnection):
            conn = await self.connect(keepalive_interval=0.1)
            conn.set_keepalive(count_max=10)
            await conn.wait_closed()

    @asynctest
    async def test_invalid_client_keepalive_count_max(self):
        """Test setting invalid keepalive count max from client"""

        with self.assertRaises(ValueError):
            await self.connect(keepalive_count_max=-1)

    @asynctest
    async def test_client_set_invalid_keepalive_count_max(self):
        """Test setting invalid keepalive count max with set_keepalive"""

        async with self.connect() as conn:
            with self.assertRaises(ValueError):
                conn.set_keepalive(count_max=-1)

    @asynctest
    async def test_client_keepalive_failure(self):
        """Test client keepalive failure"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _KeepaliveServerConnectionFailure):
            conn = await self.connect(keepalive_interval=0.1)
            await conn.wait_closed()

    @asynctest
    async def test_keepalive_partial_packet(self):
        """Test that a partial packet doesn't delay a keepalive failure"""

        conn = await self.connect(keepalive_interval=0.1,
                                  keepalive_count_max=1)

        # Slowly receive a packet which is never completed
        # pylint: disable=protected-access
        conn._inpbuf += conn._recv_blocksize * b'\0'
        conn._pktlen = 32768
        conn._recv_handler = conn._recv_packet

        for _ in range(100):
            if conn.is_closed():
                break

            conn.data_received(b'\0')
            await asyncio.sleep(0.02)

        closed = conn.is_closed()
        conn.abort()

        self.assertTrue(closed)

    @asynctest
    async def test_keepalive_other_packets(self):
        """Test that any packet from the peer counts as a response"""

        async with self.listen(keepalive_interval=0.2,
                               keepalive_count_max=1) as server:
            with patch('asyncssh.connection.SSHClientConnection',
                       _KeepaliveClientConnectionFailure):
                async with self.connect(port=server.get_port()) as conn:
                    for _ in range(5):
                        await asyncio.sleep(0.3)
                        conn.send_debug('test')

                    self.assertFalse(conn.is_closed())

    async def _check_rekey(self, **kwargs):
        """Check that sending data triggers re-keying"""

        def _rekeyed():
            """Send data and return whether new keys are in use"""

            conn.send_debug('test')

            # pylint: disable=protected-access
            return conn._recv_encryption is not recv_encryption

        async with self.connect(**kwargs) as conn:
            # pylint: disable=protected-access
            recv_encryption = conn._recv_encryption

            await wait_for_condition(_rekeyed)

    @asynctest
    async def test_rekey_bytes(self):
        """Test SSH re-keying with byte limit"""

        await self._check_rekey(rekey_bytes=1)

    @asynctest
    async def test_rekey_bytes_string(self):
        """Test SSH re-keying with string byte limit"""

        await self._check_rekey(rekey_bytes='1')

    @asynctest
    async def test_rekey_bytes_received(self):
        """Test SSH re-keying triggered by bytes received"""

        server_conns = []

        class _RecordingServer(Server):
            """Server which records its connections"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        async with self.listen(server_factory=_RecordingServer) as server:
            async with self.connect(port=server.get_port(),
                                    rekey_bytes=65536) as conn:
                # pylint: disable=protected-access
                recv_encryption = conn._recv_encryption

                for _ in range(32):
                    server_conns[0].send_debug(4096*'x')

                await wait_for_condition(
                    lambda: conn._recv_encryption is not recv_encryption)

    @asynctest
    async def test_rekey_before_auth(self):
        """Test rejecting key re-exchange before auth is complete"""

        for conn_type in ('Client', 'Server'):
            with self.subTest(sender=conn_type):
                def send_newkeys(self, k, h):
                    """Start another key exchange right after the first"""

                    first_kex = not self._session_id

                    asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

                    if first_kex: # pragma: no branch
                        self._send_kexinit()
                        self._kexinit_sent = True

                with patch(f'asyncssh.connection.SSH{conn_type}Connection.'
                           'send_newkeys', send_newkeys):
                    with self.assertRaises((ConnectionError,
                                            asyncssh.ProtocolError)):
                        async with self.connect():
                            pass # pragma: no cover

    @asynctest
    async def test_rekey_packets(self):
        """Test SSH re-keying triggered by packets sent and received"""

        server_conns = []

        class _RecordingServer(Server):
            """Server which records its connections"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        async with self.listen(server_factory=_RecordingServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                # pylint: disable=protected-access
                with patch('asyncssh.connection._MAX_REKEY_PACKETS', 16):
                    for sender, receiver in ((conn, server_conns[0]),
                                             (server_conns[0], conn)):
                        encryptions = (sender._recv_encryption,
                                       receiver._recv_encryption)

                        for _ in range(16):
                            sender.send_debug('x')

                        await wait_for_condition(
                            lambda sender=sender, receiver=receiver,
                                   encryptions=encryptions:
                            sender._recv_encryption is not encryptions[0] and
                            receiver._recv_encryption is not encryptions[1])

    async def _check_unsent_limit(self, start_rekey):
        """Check a connection closes with too much unsent data"""

        server_conns = []
        closed = asyncio.get_running_loop().create_future()

        class _RecordingServer(Server):
            """Server which records its connection and why it closed"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

            def connection_lost(self, exc):
                """Record why the connection closed"""

                super().connection_lost(exc)
                closed.set_result(exc)

        async def send_messages(conn):
            """Send messages until the connection is closed"""

            while not closed.done():
                for _ in range(10):
                    conn.send_debug(32768*'x')

                await asyncio.sleep(0)

        async with self.listen(server_factory=_RecordingServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                # pylint: disable=protected-access
                conn._transport.pause_reading()

                if start_rekey:
                    server_conns[0]._send_kexinit()
                    server_conns[0]._kexinit_sent = True

                with patch('asyncssh.connection._MAX_UNSENT_BYTES', 1048576):
                    await asyncio.wait_for(send_messages(server_conns[0]), 10)

                conn.abort()

        exc = closed.result()
        self.assertIsInstance(exc, asyncssh.ConnectionLost)
        self.assertEqual(exc.reason, 'Too much unsent data')

    @asynctest
    async def test_unsent_limit(self):
        """Test closing a connection when a peer stops reading"""

        await self._check_unsent_limit(False)

    @asynctest
    async def test_unsent_limit_rekey(self):
        """Test closing a connection when a peer stalls a re-key"""

        await self._check_unsent_limit(True)

    @asynctest
    async def test_unsent_limit_preauth(self):
        """Test closing a connection which doesn't read replies before auth"""

        class _PreauthServer(Server):
            """Server which stops sending and records why it closed"""

            def __init__(self):
                super().__init__()
                self._conn: Any = None

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                self._conn = conn

            def connection_lost(self, exc):
                """Record why the connection closed"""

                super().connection_lost(exc)
                closed.set_result(exc)

            def begin_auth(self, username):
                """Act as if the client isn't reading"""

                self._conn.pause_writing()
                return True

            def public_key_auth_supported(self):
                """Return that public key auth isn't supported"""

                return False

            def password_auth_supported(self):
                """Return that password auth is supported"""

                return True

        class _PreauthClient(asyncssh.SSHClient):
            """Client which sends unknown packets during auth"""

            def __init__(self):
                self._conn: Any = None

            def connection_made(self, conn):
                """Record the client connection"""

                self._conn = conn

            async def password_auth_requested(self):
                """Send unknown packets which each request a reply"""

                while not closed.done():
                    for _ in range(100):
                        self._conn.send_packet(MSG_KEX_FIRST - 1)

                    await asyncio.sleep(0)

        closed = asyncio.get_running_loop().create_future()

        async with self.listen(server_factory=_PreauthServer) as server:
            with self.assertRaises(asyncssh.DisconnectError):
                await asyncio.wait_for(
                    self.connect(port=server.get_port(), username='user',
                                 client_keys=None, agent_path=None,
                                 client_factory=_PreauthClient), 5)

        self.assertEqual(closed.result().reason, 'Too much unsent data')

    @asynctest
    async def test_receive_limit(self):
        """Test limiting data received while an async callback is running"""

        class _WaitingServer(Server):
            """Server which waits before allowing a client to log in"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

            async def begin_auth(self, username):
                """Wait for the client to send more data"""

                waiting.set()
                await release.wait()
                return False

        class _SendingClient(asyncssh.SSHClient):
            """Client which records its connection"""

            def connection_made(self, conn):
                """Record the client connection"""

                client_conns.append(conn)

        server_conns: List[Any] = []
        client_conns: List[Any] = []
        waiting = asyncio.Event()
        release = asyncio.Event()

        async with self.listen(server_factory=_WaitingServer) as server:
            task = asyncio.ensure_future(
                self.connect(port=server.get_port(), username='user',
                             client_factory=_SendingClient))

            await waiting.wait()

            for _ in range(500):
                client_conns[0].send_packet(MSG_IGNORE, String(32768*b'x'))

            # pylint: disable=protected-access
            await wait_for_condition(lambda: server_conns[0]._recv_held)
            await asyncio.sleep(0.1)

            self.assertLess(len(server_conns[0]._inpbuf), 1048576)

            release.set()

            async with await task as conn:
                await sync_with_server(conn)

            self.assertFalse(server_conns[0]._recv_held)

    async def _check_unsent_limit_client(self, **kwargs):
        """Check a client connection closes with too much unsent data"""

        class _RecordingServer(Server):
            """Server which records its connection"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        class _RecordingClient(asyncssh.SSHClient):
            """Client which records why its connection closed"""

            def connection_lost(self, exc):
                """Record why the connection closed"""

                closed.set_result(exc)

        async def send_messages(conn):
            """Send messages until the connection is closed"""

            while not closed.done():
                for _ in range(10):
                    conn.send_debug(32768*'x')

                await asyncio.sleep(0)

        server_conns: List[Any] = []
        closed = asyncio.get_running_loop().create_future()

        async with self.listen(server_factory=_RecordingServer) as server:
            port = server.get_port()

            if 'proxy_command' in kwargs:
                kwargs['proxy_command'] = ('nc', self._server_addr, str(port))

            async with self.connect(port=port, client_factory=_RecordingClient,
                                    **kwargs) as conn:
                # pylint: disable=protected-access
                server_conns[0]._transport.pause_reading()

                with patch('asyncssh.connection._MAX_UNSENT_BYTES', 1048576):
                    await asyncio.wait_for(send_messages(conn), 10)

            server_conns[0].abort()

        exc = closed.result()
        self.assertIsInstance(exc, asyncssh.ConnectionLost)
        self.assertEqual(exc.reason, 'Too much unsent data')

    @asynctest
    async def test_unsent_limit_tunnel(self):
        """Test closing a tunneled connection when a peer stops reading"""

        async with self.connect() as conn:
            await self._check_unsent_limit_client(tunnel=conn)

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_unsent_limit_proxy(self):
        """Test closing a proxied connection when a peer stops reading"""

        await self._check_unsent_limit_client(proxy_command=True)

    @asynctest
    async def test_unsent_limit_unimplemented(self):
        """Test the unsent data limit applies to unimplemented replies"""

        server_conns = []

        class _RecordingServer(Server):
            """Server which records its connection"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        async with self.listen(server_factory=_RecordingServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                # pylint: disable=protected-access
                server_conn = server_conns[0]
                server_conn.pause_writing()

                with patch('asyncssh.connection._MAX_UNSENT_BYTES', 65536):
                    for _ in range(500):
                        conn.send_packet(MSG_USERAUTH_FIRST + 142)

                    await asyncio.wait_for(server_conn.wait_closed(), 10)

    async def _check_deferred_order(self, rekey_bytes):
        """Check deferred packets are sent in order and in batches"""

        loop = asyncio.get_running_loop()
        done = loop.create_future()
        loop_passes = 0
        messages: List[str] = []
        sent: List[int] = []
        kexinits: List[int] = []

        class _DebugServer(Server):
            """Server which records debug messages"""

            def debug_msg_received(self, msg, lang, always_display):
                """Record a debug message"""

                messages.append(msg)

                if len(messages) == 501:
                    done.set_result(None)

        def send_packet(pkttype, *args):
            """Record which event loop pass messages were sent in"""

            if pkttype == MSG_DEBUG:
                sent.append(loop_passes)
            elif pkttype == MSG_KEXINIT:
                kexinits.append(len(sent))

            orig_send_packet(pkttype, *args)

        def count_passes():
            """Count passes of the event loop"""

            nonlocal loop_passes

            loop_passes += 1

            if not done.done():
                loop.call_soon(count_passes)

        async with self.listen(server_factory=_DebugServer) as server:
            async with self.connect(port=server.get_port(),
                                    rekey_bytes=rekey_bytes) as conn:
                # pylint: disable=protected-access
                orig_send_packet = conn._send_packet

                with patch.object(conn, '_send_packet', send_packet):
                    # Queue messages as if a key exchange was in progress
                    conn._kex_complete = False

                    for i in range(500):
                        conn.send_debug(str(i))

                    self.assertEqual(sent, [])

                    loop.call_soon(count_passes)

                    conn._kex_complete = True
                    conn._send_deferred_packets()

                    # This needs to wait for the messages already queued
                    conn.send_debug('500')

                    await asyncio.wait_for(done, 10)

                self.assertEqual(conn._deferred_bytes, 0)

        self.assertEqual(messages, [str(i) for i in range(501)])
        self.assertLessEqual(max(Counter(sent).values()), 50)

        return kexinits

    @asynctest
    async def test_deferred_order(self):
        """Test sending packets deferred by a key exchange"""

        kexinits = await self._check_deferred_order(1024*1024*1024)
        self.assertEqual(kexinits, [])

    @asynctest
    async def test_deferred_order_rekey(self):
        """Test key exchanges starting while deferred packets are sent"""

        kexinits = await self._check_deferred_order(4096)
        self.assertGreater(len(kexinits), 1)

    @asynctest
    async def test_deferred_error(self):
        """Test an error when sending deferred packets"""

        async with self.connect() as conn:
            # pylint: disable=protected-access
            conn.pause_writing()
            conn.send_debug('deferred')

            with patch.object(conn, '_send_packet',
                              side_effect=asyncssh.ProtocolError('error')):
                conn.resume_writing()
                await asyncio.wait_for(conn.wait_closed(), 10)

    @asynctest
    async def test_auth_while_deferred(self):
        """Test auth isn't blocked by deferred packets"""

        class _PausedServer(Server):
            """Server which can't send all of its data during auth"""

            def begin_auth(self, username):
                """Pause writing and queue a message"""

                server_conns.append(self._conn)
                self._conn.pause_writing()
                self._conn.send_debug('deferred')
                return super().begin_auth(username)

        class _DebugClient(asyncssh.SSHClient):
            """Client which records debug messages"""

            def debug_msg_received(self, msg, lang, always_display):
                """Record a debug message"""

                received.set_result(msg)

        server_conns: List[Any] = []
        received = asyncio.get_running_loop().create_future()

        async with self.listen(server_factory=_PausedServer) as server:
            async with self.connect(port=server.get_port(),
                                    client_factory=_DebugClient):
                self.assertFalse(received.done())

                server_conns[0].resume_writing()

                self.assertEqual(await asyncio.wait_for(received, 10),
                                 'deferred')

    @asynctest
    async def test_resume_writing(self):
        """Test data held while a peer isn't reading is sent in order"""

        async def handle_client(process):
            """Send small and large writes after the peer stops reading"""

            await process.stdin.readline()

            for i in range(2000):
                process.stdout.write(b'%d\n' % i)

            process.stdout.write(large)
            process.exit(0)

        large = os.urandom(1024*1024)
        expected = b''.join(b'%d\n' % i for i in range(2000)) + large

        async with self.listen(process_factory=handle_client,
                               encoding=None) as server:
            async with self.connect(port=server.get_port()) as conn:
                # pylint: disable=protected-access
                async with conn.create_process(encoding=None) as process:
                    process.stdin.write(b'\n')
                    conn._transport.pause_reading()
                    await asyncio.sleep(0.2)
                    conn._transport.resume_reading()

                    result = await process.wait()

        self.assertEqual(result.stdout, expected)
        self.assertEqual(result.exit_status, 0)

    @asynctest
    async def test_yield_receiving(self):
        """Test other tasks can run while many packets are received"""

        loop = asyncio.get_running_loop()
        done = loop.create_future()
        loop_passes = 0
        messages: List[Any] = []

        class _DebugServer(Server):
            """Server which records when it receives debug messages"""

            def debug_msg_received(self, msg, lang, always_display):
                """Record which event loop pass a message arrived in"""

                messages.append((msg, loop_passes))

                if len(messages) == 500:
                    done.set_result(None)

        def count_passes():
            """Count passes of the event loop"""

            nonlocal loop_passes

            loop_passes += 1

            if not done.done():
                loop.call_soon(count_passes)

        async with self.listen(server_factory=_DebugServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                data: List[bytes] = []

                with patch.object(conn, '_send', data.append):
                    for i in range(500):
                        conn.send_debug(str(i))

                loop.call_soon(count_passes)
                conn._send(b''.join(data)) # pylint: disable=protected-access

                await asyncio.wait_for(done, 10)

        self.assertEqual([msg for msg, _ in messages],
                         [str(i) for i in range(500)])

        counts = Counter(loop_pass for _, loop_pass in messages)
        self.assertLessEqual(max(counts.values()), 50)

    async def _check_debug_messages(self, send_messages):
        """Check debug messages sent to a server all arrive in order"""

        done = asyncio.get_running_loop().create_future()
        messages: List[str] = []
        server_conns: List[Any] = []

        class _DebugServer(Server):
            """Server which records its connection and debug messages"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

            def debug_msg_received(self, msg, lang, always_display):
                """Record a debug message"""

                messages.append(msg)

                if len(messages) == 500:
                    done.set_result(None)

        async with self.listen(server_factory=_DebugServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                send_messages(conn, server_conns[0])
                await asyncio.wait_for(done, 10)

        self.assertEqual(messages, [str(i) for i in range(500)])

    @asynctest
    async def test_data_received_while_yielded(self):
        """Test receiving data while letting other tasks run"""

        def send_messages(conn, server_conn):
            """Deliver more data after the server stops to let tasks run"""

            # pylint: disable=protected-access
            data: List[bytes] = []

            with patch.object(conn, '_send', data.append):
                for i in range(500):
                    conn.send_debug(str(i))

            split = len(data) // 2

            server_conn.data_received(b''.join(data[:split]))
            self.assertTrue(server_conn._recv_yielded)
            server_conn.data_received(b''.join(data[split:]))

        await self._check_debug_messages(send_messages)

    @asynctest
    async def test_resume_writing_while_yielded(self):
        """Test resuming writing again while letting other tasks run"""

        def send_messages(conn, _server_conn):
            """Pause and resume writing before queued packets are sent"""

            # pylint: disable=protected-access
            conn.pause_writing()

            for i in range(500):
                conn.send_debug(str(i))

            conn.resume_writing()
            self.assertTrue(conn._send_yielded)
            conn.pause_writing()
            conn.resume_writing()

        await self._check_debug_messages(send_messages)

    @asynctest
    async def test_close_while_receiving(self):
        """Test closing a connection while many packets are received"""

        class _ClosingServer(Server):
            """Server which closes after receiving some debug messages"""

            def debug_msg_received(self, msg, lang, always_display):
                """Close the connection after other messages are received"""

                messages.append(msg)

                if len(messages) == 10:
                    loop.call_soon(self._conn.abort)

        loop = asyncio.get_running_loop()
        messages: List[str] = []

        async with self.listen(server_factory=_ClosingServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                data: List[bytes] = []

                with patch.object(conn, '_send', data.append):
                    for i in range(500):
                        conn.send_debug(str(i))

                conn._send(b''.join(data)) # pylint: disable=protected-access

                await asyncio.wait_for(conn.wait_closed(), 10)

        self.assertGreaterEqual(len(messages), 10)
        self.assertLessEqual(len(messages), 50)

    async def _check_receive_before_close(self, **kwargs):
        """Check all data is received when a peer sends it and closes"""

        def handle_client(process):
            """Send many small packets and close the connection"""

            for i in range(2000):
                process.stdout.write(f'{i}\n')
                process.stderr.write(f'{i}\n')

            process.exit(0)
            close_when_sent(process.get_extra_info('connection'))

        def close_when_sent(conn):
            """Close the connection once everything has been sent"""

            # pylint: disable=protected-access
            if conn._deferred_packets:
                conn._loop.call_later(0.01, close_when_sent, conn)
            else:
                conn._loop.call_later(0.1, conn._transport.close)

        expected = ''.join(f'{i}\n' for i in range(2000))

        async with self.listen(process_factory=handle_client) as server:
            port = server.get_port()

            if 'proxy_command' in kwargs:
                kwargs['proxy_command'] = ('nc', self._server_addr, str(port))

            async with self.connect(port=port, **kwargs) as conn:
                result = await asyncio.wait_for(conn.run(), 10)

                self.assertEqual(result.stdout, expected)
                self.assertEqual(result.stderr, expected)
                self.assertEqual(result.exit_status, 0)

    @asynctest
    async def test_receive_before_close(self):
        """Test receiving many packets before a connection closes"""

        await self._check_receive_before_close()

    @asynctest
    async def test_receive_before_close_tunnel(self):
        """Test receiving many packets before a tunnel closes"""

        async with self.connect() as conn:
            await self._check_receive_before_close(tunnel=conn)

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_receive_before_close_proxy(self):
        """Test receiving many packets before a proxy command exits"""

        await self._check_receive_before_close(proxy_command=True)

    @asynctest
    async def test_yield_sending(self):
        """Test other tasks can run while queued data is sent"""

        loop = asyncio.get_running_loop()
        done = loop.create_future()
        loop_passes = 0
        packets: List[int] = []
        unsent: List[int] = []
        large = os.urandom(512*1024)

        async def handle_client(process):
            """Send data which needs many packets and then more data"""

            def send_packet(pkttype, *args, **kwargs):
                """Record which event loop pass data was sent in"""

                if pkttype in (MSG_CHANNEL_DATA, MSG_CHANNEL_EXTENDED_DATA):
                    packets.append(loop_passes)

                orig_send_packet(pkttype, *args, **kwargs)

            chan = process.channel
            orig_send_packet = chan.send_packet

            with patch.object(chan, 'send_packet', send_packet):
                process.stdout.write(large)
                process.stderr.write(b'err')
                process.stdout.write(b'more')

                unsent.append(chan.get_write_buffer_size())
                await process.stdout.drain()
                unsent.append(chan.get_write_buffer_size())

                process.stdout.write(large)
                process.exit(0)
                await process.wait_closed()

            done.set_result(None)

        def count_passes():
            """Count passes of the event loop"""

            nonlocal loop_passes

            loop_passes += 1

            if not done.done():
                loop.call_soon(count_passes)

        async with self.listen(process_factory=handle_client,
                               encoding=None, line_editor=False) as server:
            async with self.connect(port=server.get_port()) as conn:
                loop.call_soon(count_passes)

                result = await asyncio.wait_for(
                    conn.run(encoding=None, max_pktsize=1024), 10)

                await asyncio.wait_for(done, 10)

        self.assertEqual(result.stdout, large + b'more' + large)
        self.assertEqual(result.stderr, b'err')
        self.assertEqual(result.exit_status, 0)

        # Make sure draining waits for data which is still queued
        self.assertGreater(unsent[0], 256*1024)
        self.assertLessEqual(unsent[1], 64*1024)

        self.assertGreater(len(packets), 1024)
        self.assertLessEqual(max(Counter(packets).values()), 2*64)

    @asynctest
    async def test_close_while_sending(self):
        """Test closing a channel while queued data is sent"""

        async def handle_client(process):
            """Send data which needs many packets and abort the channel"""

            process.stdout.write(512*1024*b'x')
            process.channel.abort()

        async with self.listen(process_factory=handle_client,
                               encoding=None) as server:
            async with self.connect(port=server.get_port()) as conn:
                result = await asyncio.wait_for(
                    conn.run(encoding=None, max_pktsize=1024), 10)

                self.assertLess(len(result.stdout), 512*1024)

                # Make sure the connection still works
                result = await asyncio.wait_for(
                    conn.run(encoding=None, max_pktsize=1024), 10)

                self.assertLess(len(result.stdout), 512*1024)

    @asynctest
    async def test_rekey_small_block_cipher(self):
        """Test SSH re-keying limit for small block ciphers"""

        async with self.connect(encryption_algs=['3des-cbc'],
                                rekey_bytes='4G') as conn:
            # pylint: disable=protected-access
            self.assertEqual(conn._max_rekey_bytes_sent, 1 << 30)
            self.assertEqual(conn._max_rekey_bytes_recv, 1 << 30)

            with patch('asyncssh.connection._MAX_SMALL_BLOCK_REKEY_BYTES',
                       4096):
                conn._max_rekey_bytes_sent = 4096
                recv_encryption = conn._recv_encryption

                for _ in range(8):
                    conn.send_debug(1024*'x')

                await wait_for_condition(
                    lambda: conn._recv_encryption is not recv_encryption)

                self.assertEqual(conn._max_rekey_bytes_sent, 4096)

    @asynctest
    async def test_rekey_cipher_change(self):
        """Test SSH re-keying limit changing with negotiated cipher"""

        # pylint: disable=protected-access

        async def rekey(conn, enc_alg):
            """Re-key using a new encryption algorithm"""

            recv_encryption = conn._recv_encryption

            conn._enc_algs = [enc_alg]
            conn._send_kexinit()
            conn._kexinit_sent = True

            await wait_for_condition(
                lambda: conn._recv_encryption is not recv_encryption and
                conn._kex_complete)

        async with self.connect(encryption_algs=['aes128-ctr', '3des-cbc',
                                                 'chacha20-poly1305@openssh.com'],
                                rekey_bytes='4G') as conn:
            self.assertEqual(conn._max_rekey_bytes_sent, 1 << 36)
            self.assertEqual(conn._max_rekey_bytes_recv, 1 << 36)

            await rekey(conn, b'3des-cbc')

            self.assertEqual(conn._max_rekey_bytes_sent, 1 << 30)
            self.assertEqual(conn._max_rekey_bytes_recv, 1 << 30)

            await rekey(conn, b'chacha20-poly1305@openssh.com')

            self.assertIsNone(conn._max_rekey_bytes_sent)
            self.assertIsNone(conn._max_rekey_bytes_recv)

    @asynctest
    async def test_preauth_packet_limit(self):
        """Test reaching the packet limit before auth completes"""

        with patch('asyncssh.connection._MAX_REKEY_PACKETS', 2):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_preauth_byte_limit(self):
        """Test reaching the cipher byte limit before auth completes"""

        with patch('asyncssh.connection._MAX_SMALL_BLOCK_REKEY_BYTES', 64):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect(encryption_algs=['3des-cbc'])

    @asynctest
    async def test_max_startups(self):
        """Test refusing connections over the max startups limit"""

        async with self.listen(max_startups=1) as server:
            port = server.get_port()

            _, writer1, line = await _open_raw(port)
            self.assertTrue(line.startswith(b'SSH-'))

            reader2, writer2, line = await _open_raw(port)
            self.assertEqual(line, b'Not allowed at this time\r\n')
            self.assertEqual(await reader2.read(), b'')
            writer2.close()

            writer1.close()

            async def _open_when_slot_free():
                """Retry until the closed connection's slot is released"""

                while True:
                    _, writer, line = await _open_raw(port)

                    if line.startswith(b'SSH-'):
                        return writer

                    writer.close()
                    await asyncio.sleep(0.01)

            writer3 = await asyncio.wait_for(_open_when_slot_free(), 5)
            writer3.close()

    @asynctest
    async def test_max_startups_after_auth(self):
        """Test max startups slots being released after auth"""

        async with self.listen(max_startups=1) as server:
            port = server.get_port()

            async with self.connect(port=port):
                async with self.connect(port=port):
                    pass

    @asynctest
    async def test_per_source_max_startups(self):
        """Test refusing connections over the per-source limit"""

        async with self.listen(max_startups=None,
                               per_source_max_startups=1,
                               per_source_net_block_size=32) as server:
            port = server.get_port()

            _, writer1, line = await _open_raw(port)
            self.assertTrue(line.startswith(b'SSH-'))

            _, writer2, line = await _open_raw(port)
            self.assertEqual(line, b'Not allowed at this time\r\n')

            writer2.close()
            writer1.close()

    @asynctest
    async def test_max_startups_shared(self):
        """Test listeners sharing max startups through their options"""

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, max_startups=1)

        async with self.listen(options=options) as server1:
            async with self.listen(options=options) as server2:
                _, writer1, line = await _open_raw(server1.get_port())
                self.assertTrue(line.startswith(b'SSH-'))

                _, writer2, line = await _open_raw(server2.get_port())
                self.assertEqual(line, b'Not allowed at this time\r\n')

                writer2.close()
                writer1.close()

    @asynctest
    async def test_max_startups_update(self):
        """Test changing max startups on a running listener"""

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, max_startups=2)

        async with self.listen(options=options) as server1:
            async with self.listen(options=options) as server2:
                port1 = server1.get_port()
                port2 = server2.get_port()

                _, writer1, line = await _open_raw(port1)
                self.assertTrue(line.startswith(b'SSH-'))

                server1.update(max_startups=1)

                _, writer2, line = await _open_raw(port2)
                self.assertEqual(line, b'Not allowed at this time\r\n')
                writer2.close()

                server2.update(max_startups=3)

                _, writer3, line = await _open_raw(port1)
                self.assertTrue(line.startswith(b'SSH-'))

                _, writer4, line = await _open_raw(port2)
                self.assertTrue(line.startswith(b'SSH-'))

                _, writer5, line = await _open_raw(port1)
                self.assertEqual(line, b'Not allowed at this time\r\n')

                for writer in (writer1, writer3, writer4, writer5):
                    writer.close()

    @asynctest
    async def test_max_startups_unlimited(self):
        """Test disabling unauthenticated connection limits"""

        async with self.listen(max_startups=None) as server:
            port = server.get_port()

            writers = []

            for _ in range(3):
                _, writer, line = await _open_raw(port)
                self.assertTrue(line.startswith(b'SSH-'))
                writers.append(writer)

            for writer in writers:
                writer.close()

    def test_startup_limiter_options(self):
        """Test which options share a startup limiter"""

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, max_startups=5)
        limiter: Any = options.startup_limiter

        self.assertIs(asyncssh.SSHServerConnectionOptions(
            options).startup_limiter, limiter)

        self.assertIs(asyncssh.SSHServerConnectionOptions(
            options, reload=True, max_startups=3).startup_limiter, limiter)

        self.assertIsNot(asyncssh.SSHServerConnectionOptions(
            options, max_startups=6).startup_limiter, limiter)

        derived = asyncssh.SSHServerConnectionOptions(options)

        options.update(max_startups=7)
        self.assertIs(options.startup_limiter, limiter)
        self.assertIs(derived.startup_limiter, limiter)
        self.assertEqual(limiter.limits[0], (7, 100, 7))

        options.update(max_startups=None)
        self.assertIsNone(options.startup_limiter)

        options.update(max_startups=8)
        self.assertIsNot(options.startup_limiter, limiter)

    def test_startup_limiter(self):
        """Test random early drop of unauthenticated connections"""

        limiter = _SSHStartupLimiter(((2, 50, 4), None, (32, 128)))

        slots: List[Any] = [limiter.claim('') for _ in range(2)]
        self.assertTrue(all(slots))

        with patch('secrets.randbelow', return_value=50):
            slots.append(limiter.claim(''))
            self.assertIsNotNone(slots[-1])

        with patch('secrets.randbelow', return_value=74):
            self.assertIsNone(limiter.claim(''))

        with patch('secrets.randbelow', return_value=75):
            slots.append(limiter.claim(''))
            self.assertIsNotNone(slots[-1])

        self.assertIsNone(limiter.claim(''))

        for slot in slots:
            slot.release()
            slot.release()

        self.assertIsNotNone(limiter.claim(''))

        limiter = _SSHStartupLimiter(((1, 100, 2), None, (32, 128)))
        slot = limiter.claim('')
        self.assertIsNotNone(slot)
        self.assertIsNone(limiter.claim(''))

        limiter.set_limits(((2, 100, 2), None, (32, 128)))
        self.assertIsNotNone(limiter.claim(''))
        self.assertIsNone(limiter.claim(''))

        limiter.set_limits(((1, 100, 1), None, (32, 128)))
        slot.release() # type: ignore[union-attr]
        self.assertIsNone(limiter.claim(''))

    def test_per_source_startup_limiter(self):
        """Test limiting unauthenticated connections per source"""

        limiter = _SSHStartupLimiter((None, 1, (24, 64)))

        slot: Any = limiter.claim('10.0.0.1')
        self.assertIsNotNone(slot)
        self.assertIsNone(limiter.claim('10.0.0.2'))
        self.assertIsNone(limiter.claim('::ffff:10.0.0.3'))
        self.assertIsNotNone(limiter.claim('10.0.1.1'))
        self.assertIsNotNone(limiter.claim('fe80::1%lo0'))
        self.assertIsNone(limiter.claim('fe80::2'))
        self.assertIsNotNone(limiter.claim(''))
        self.assertIsNotNone(limiter.claim(''))

        slot.release()
        self.assertIsNotNone(limiter.claim('10.0.0.2'))

        limiter = _SSHStartupLimiter((None, 2, (32, 128)))

        slots: List[Any] = [limiter.claim('10.0.0.1') for _ in range(2)]
        self.assertIsNone(limiter.claim('10.0.0.1'))

        slots[0].release()
        self.assertIsNotNone(limiter.claim('10.0.0.1'))

    def test_startup_limit_parsing(self):
        """Test parsing unauthenticated connection limits"""

        for value, result in ((None, None), (5, (5, 100, 5)),
                              ('5', (5, 100, 5)),
                              ('10:30:100', (10, 30, 100))):
            with self.subTest(max_startups=value):
                self.assertEqual(_parse_max_startups(value), result)

        for value in (0, '0', 'x', '1:2', '5:30:4', '1:0:5', '1:101:5'):
            with self.subTest(max_startups=value):
                with self.assertRaises(ValueError):
                    _parse_max_startups(value)

        for value, result in ((None, None), (3, 3), ('3', 3)):
            with self.subTest(per_source_max_startups=value):
                self.assertEqual(
                    _parse_per_source_max_startups(value), result)

        for value in (0, 'x'):
            with self.subTest(per_source_max_startups=value):
                with self.assertRaises(ValueError):
                    _parse_per_source_max_startups(value)

        for value, result in ((24, (24, 128)), ('24', (24, 128)),
                              ('24:64', (24, 64)), ((16, 48), (16, 48))):
            with self.subTest(net_block_size=value):
                self.assertEqual(_parse_net_block_size(value), result)

        for value in ('x', '1:2:3', 33, '24:129', (1,)):
            with self.subTest(net_block_size=value):
                with self.assertRaises(ValueError):
                    _parse_net_block_size(value) # type: ignore[arg-type]

    @asynctest
    async def test_startup_limits_in_config(self):
        """Test setting unauthenticated connection limits in config"""

        with open('sshd_config', 'w') as f:
            f.write('MaxStartups 1\nPerSourceMaxStartups 1\n'
                    'PerSourceNetBlockSize 24:64\n')

        options: Any = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, config='sshd_config')

        self.assertEqual(options.startup_limiter.limits,
                         ((1, 100, 1), 1, (24, 64)))

    @asynctest
    async def test_rekey_crossing(self):
        """Test both sides starting a key re-exchange at the same time"""

        server_conns = []

        class _RecordingServer(Server):
            """Server which records its connections"""

            def connection_made(self, conn):
                """Record the server connection"""

                super().connection_made(conn)
                server_conns.append(conn)

        async with self.listen(server_factory=_RecordingServer) as server:
            async with self.connect(port=server.get_port()) as conn:
                # pylint: disable=protected-access
                conns = (conn, server_conns[0])
                recv_encryptions = [c._recv_encryption for c in conns]

                # Both KEXINITs are sent before either side gets a
                # chance to receive the other's
                for c in conns:
                    c._send_kexinit()
                    c._kexinit_sent = True

                await wait_for_condition(
                    lambda: all(c._recv_encryption is not enc and
                                c._kex_complete for c, enc in
                                zip(conns, recv_encryptions)))

                self.assertFalse(any(c.is_closed() for c in conns))

    @asynctest
    async def test_invalid_rekey_bytes(self):
        """Test invalid rekey bytes"""

        for desc, rekey_bytes in (
                ('Negative inteeger ', -1),
                ('Missing value', ''),
                ('Missing integer', 'k'),
                ('Invalid integer', '!'),
                ('Invalid integer', '!'),
                ('Invalid suffix', '1x')):
            with self.subTest(desc):
                with self.assertRaises(ValueError):
                    await self.connect(rekey_bytes=rekey_bytes)

    @asynctest
    async def test_rekey_seconds(self):
        """Test SSH re-keying with time limit"""

        await self._check_rekey(rekey_seconds=0.1)

    @asynctest
    async def test_rekey_seconds_string(self):
        """Test SSH re-keying with string time limit"""

        await self._check_rekey(rekey_seconds='0m0.1s')

    @asynctest
    async def test_rekey_time_disabled(self):
        """Test SSH re-keying by time being disabled"""

        async with self.connect(rekey_seconds=None):
            pass

    @asynctest
    async def test_invalid_rekey_seconds(self):
        """Test invalid rekey seconds"""

        for rekey_seconds in (-1, ''):
            with self.subTest(rekey_seconds=rekey_seconds):
                with self.assertRaises(ValueError):
                    await self.connect(rekey_seconds=rekey_seconds)

    @asynctest
    async def test_kex_in_progress(self):
        """Test starting SSH key exchange while it is in progress"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _ReplayKexClientConnection):
            conn = await self.connect()
            conn.replay_kex()
            conn.replay_kex()
            await conn.wait_closed()

    @asynctest
    async def test_request_during_rekey(self):
        """Test receiving a non-kex request during a key re-exchange"""

        def send_newkeys(self, k, h):
            """Send a global request before new keys during a rekey"""

            if self._session_id:
                self._kex_complete = True
                self.send_packet(MSG_GLOBAL_REQUEST, String('xxx'),
                                 Boolean(False))
                self._kex_complete = False

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

        with patch('asyncssh.connection.SSHClientConnection.send_newkeys',
                   send_newkeys):
            conn = await self.connect(rekey_bytes=1)
            conn.send_debug('test')
            await conn.wait_closed()

    @asynctest
    async def test_kexinit_during_rekey(self):
        """Test receiving a kexinit before new keys during a re-exchange"""

        def send_newkeys(self, k, h):
            """Send a kexinit before new keys during a rekey"""

            if self._session_id:
                self.send_packet(MSG_KEXINIT, self._client_kexinit[1:])

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

        with patch('asyncssh.connection.SSHClientConnection.send_newkeys',
                   send_newkeys):
            conn = await self.connect(rekey_bytes=1)
            conn.send_debug('test')
            await conn.wait_closed()

    @asynctest
    async def test_no_matching_kex_algs(self):
        """Test no matching key exchange algorithms"""

        conn = await self.connect()

        conn.send_packet(MSG_KEXINIT, os.urandom(16), NameList([b'xxx']),
                         NameList([]), NameList([]), NameList([]),
                         NameList([]), NameList([]), NameList([]),
                         NameList([]), NameList([]), NameList([]),
                         Boolean(False), UInt32(0))

        await conn.wait_closed()

    @asynctest
    async def test_no_matching_host_key_algs(self):
        """Test no matching server host key algorithms"""

        conn = await self.connect()

        conn.send_packet(MSG_KEXINIT, os.urandom(16),
                         NameList([b'ecdh-sha2-nistp521']),
                         NameList([b'xxx']), NameList([]), NameList([]),
                         NameList([]), NameList([]), NameList([]),
                         NameList([]), NameList([]), NameList([]),
                         Boolean(False), UInt32(0))

        await conn.wait_closed()

    @asynctest
    async def test_invalid_newkeys(self):
        """Test invalid new keys request"""

        conn = await self.connect()
        conn.send_packet(MSG_NEWKEYS)
        await conn.wait_closed()

    @asynctest
    async def test_kex_after_kex_complete(self):
        """Test kex request when kex not in progress"""

        conn = await self.connect()
        conn.send_packet(MSG_KEX_FIRST)
        await conn.wait_closed()

    @asynctest
    async def test_userauth_after_auth_complete(self):
        """Test userauth request when auth not in progress"""

        conn = await self.connect()
        conn.send_packet(MSG_USERAUTH_FIRST)
        await conn.wait_closed()

    @asynctest
    async def test_userauth_before_kex_complete(self):
        """Test receiving userauth before kex is complete"""

        def send_newkeys(self, k, h):
            """Finish a key exchange and send a new keys message"""

            self._kex_complete = True

            self.send_packet(MSG_USERAUTH_REQUEST, String('guest'),
                             String('ssh-connection'), String('none'))

            asyncssh.connection.SSHConnection.send_newkeys(self, k, h)

        with patch('asyncssh.connection.SSHClientConnection.send_newkeys',
                   send_newkeys):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect()

    @asynctest
    async def test_userauth_before_service_request(self):
        """Test receiving userauth before the userauth service request"""

        def send_service_request(self, service):
            """Send a userauth request before the service request"""

            self.send_packet(MSG_USERAUTH_REQUEST, String('guest'),
                             String('ssh-connection'), String('none'))

            orig_send_service_request(self, service)

        orig_send_service_request = \
            asyncssh.SSHClientConnection.send_service_request

        with patch('asyncssh.connection.SSHClientConnection.'
                   'send_service_request', send_service_request):
            with self.assertRaisesRegex(asyncssh.ProtocolError,
                                        'before service request'):
                await self.connect(username='guest')

    @asynctest
    async def test_invalid_userauth_service(self):
        """Test invalid service in userauth request"""

        conn = await self.connect()

        conn.send_packet(MSG_USERAUTH_REQUEST, String('guest'),
                         String('xxx'), String('none'))

        await conn.wait_closed()

    @asynctest
    async def test_no_local_username(self):
        """Test failure when local username can't be determined"""

        for exc in (ImportError, KeyError, OSError):
            with self.subTest(exc=exc.__name__):
                with patch('getpass.getuser', side_effect=exc):
                    with self.assertRaises(ValueError):
                        await self.connect()

    @asynctest
    async def test_invalid_username(self):
        """Test invalid username in userauth request"""

        conn = await self.connect()

        conn.send_packet(MSG_USERAUTH_REQUEST, String(b'\xff'),
                         String('ssh-connection'), String('none'))

        await conn.wait_closed()

    @asynctest
    async def test_username_too_long(self):
        """Test username being too long in userauth request"""

        with self.assertRaises(asyncssh.IllegalUserName):
            await self.connect(username=2048*'a')

    @asynctest
    async def test_extra_userauth_request(self):
        """Test userauth request after auth is complete"""

        async with self.connect() as conn:
            conn.send_packet(MSG_USERAUTH_REQUEST, String('guest'),
                             String('ssh-connection'), String('none'))
            await sync_with_server(conn)

    @asynctest
    async def test_late_userauth_request(self):
        """Test userauth request after auth is final"""

        async with self.connect() as conn:
            conn.send_packet(MSG_GLOBAL_REQUEST, String('xxx'),
                             Boolean(False))
            conn.send_packet(MSG_USERAUTH_REQUEST, String('guest'),
                             String('ssh-connection'), String('none'))
            await conn.wait_closed()

    @asynctest
    async def test_unexpected_userauth_success(self):
        """Test unexpected userauth success response"""

        conn = await self.connect()
        conn.send_packet(MSG_USERAUTH_SUCCESS)
        await conn.wait_closed()

    @asynctest
    async def test_unexpected_userauth_failure(self):
        """Test unexpected userauth failure response"""

        conn = await self.connect()
        conn.send_packet(MSG_USERAUTH_FAILURE, NameList([]), Boolean(False))
        await conn.wait_closed()

    @asynctest
    async def test_unexpected_userauth_banner(self):
        """Test unexpected userauth banner"""

        conn = await self.connect()
        conn.send_packet(MSG_USERAUTH_BANNER, String(''), String(''))
        await conn.wait_closed()

    @asynctest
    async def test_invalid_global_request(self):
        """Test invalid global request"""

        conn = await self.connect()
        conn.send_packet(MSG_GLOBAL_REQUEST, String(b'\xff'), Boolean(True))
        await conn.wait_closed()

    @asynctest
    async def test_unexpected_global_response(self):
        """Test unexpected global response"""

        conn = await self.connect()
        conn.send_packet(MSG_GLOBAL_REQUEST, String('xxx'), Boolean(True))
        await conn.wait_closed()

    @asynctest
    async def test_invalid_channel_open(self):
        """Test invalid channel open request"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN, String(b'\xff'),
                         UInt32(0), UInt32(1), UInt32(32768))

        await conn.wait_closed()

    @asynctest
    async def test_unknown_channel_type(self):
        """Test unknown channel open type"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN, String('xxx'),
                         UInt32(10), UInt32(1), UInt32(32768))

        await conn.wait_closed()

    @asynctest
    async def test_invalid_channel_open_confirmation_number(self):
        """Test invalid channel number in open confirmation"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN_CONFIRMATION, UInt32(0xff),
                         UInt32(0), UInt32(1), UInt32(32768))

        await conn.wait_closed()

    @asynctest
    async def test_invalid_channel_open_failure_number(self):
        """Test invalid channel number in open failure"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN_FAILURE, UInt32(0xff),
                         UInt32(0), String(''), String(''))

        await conn.wait_closed()

    @asynctest
    async def test_invalid_channel_open_failure_reason(self):
        """Test invalid reason in channel open failure"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN_FAILURE, UInt32(0),
                         UInt32(0), String(b'\xff'), String(''))

        await conn.wait_closed()

    @asynctest
    async def test_invalid_channel_open_failure_language(self):
        """Test invalid language in channel open failure"""

        conn = await self.connect()

        conn.send_packet(MSG_CHANNEL_OPEN_FAILURE, UInt32(0),
                         UInt32(0), String(''), String(b'\xff'))

        await conn.wait_closed()

    @asynctest
    async def test_missing_data_channel_number(self):
        """Test missing channel number in channel data message"""

        conn = await self.connect()
        conn.send_packet(MSG_CHANNEL_DATA)
        await conn.wait_closed()

    @asynctest
    async def test_invalid_data_channel_number(self):
        """Test invalid channel number in channel data message"""

        conn = await self.connect()
        conn.send_packet(MSG_CHANNEL_DATA, UInt32(99), String(''))
        await conn.wait_closed()

    @asynctest
    async def test_internal_error(self):
        """Test internal error in client callback"""

        with self.assertRaises(RuntimeError):
            await self.create_connection(_InternalErrorClient)

    @asynctest
    async def test_disconnect_error_in_task(self):
        """Test disconnect error raised in a connection task"""

        async def _fail_task():
            raise asyncssh.ProtocolError('Task error')

        async with self.connect() as conn:
            await conn.create_task(_fail_task())

            # Connection should be closed as soon as the task fails
            self.assertTrue(conn.is_closed())

            # Data received after the connection is closed is ignored
            with patch.object(conn, '_recv_handler') as recv_handler:
                conn.data_received(b'\0')
                recv_handler.assert_not_called()

    @asynctest
    async def test_client_cleanup_error(self):
        """Test error in client cleanup"""

        async with self.connect(client_factory=_ClientCleanupError):
            pass


@patch_extra_kex
class _TestConnectionNoStrictKex(ServerTestCase):
    """Unit tests for connection API with ext info and strict kex disabled"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return (await cls.create_server(_TunnelServer, gss_host=(),
                                        compression_algs='*',
                                        encryption_algs='*',
                                        kex_algs='*', mac_algs='*'))

    @asynctest
    async def test_skip_ext_info(self):
        """Test not requesting extension info from the server"""

        async with self.connect():
            pass

    @asynctest
    async def test_message_before_kexinit(self):
        """Test receiving a message before KEXINIT"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEXINIT:
                self.send_packet(MSG_IGNORE, String(b''))

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHClientConnection.send_packet',
                   send_packet):
            async with self.connect():
                pass

    @asynctest
    async def test_message_during_kex(self):
        """Test receiving an unexpected message in key exchange"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEX_ECDH_REPLY:
                self.send_packet(MSG_IGNORE, String(b''))

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHServerConnection.send_packet',
                   send_packet):
            async with self.connect():
                pass

    @asynctest
    async def test_sequence_wrap_during_kex(self):
        """Test sequence wrap during initial key exchange"""

        def send_packet(self, pkttype, *args, **kwargs):
            if pkttype == MSG_KEXINIT:
                if self._options.command == 'send':
                    self._send_seq = 0xfffffffe
                else:
                    self._recv_seq = 0xfffffffe

            asyncssh.connection.SSHConnection.send_packet(
                self, pkttype, *args, **kwargs)

        with patch('asyncssh.connection.SSHClientConnection.send_packet',
                   send_packet):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect(command='send')

            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect(command='recv')


class _TestConnectionHostKeysHandler(ServerTestCase):
    """Unit test for specifying a host keys handler"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return (await cls.create_server(
            server_host_keys=['skey', 'skey_ecdsa'],
            send_server_host_keys=True))

    async def _check_host_keys(self, host_keys, known_hosts, expected):
        """Check server host keys handler"""

        def host_keys_handler(*results):
            """Check reported host keys against expected value"""

            self.assertEqual([len(r) for r in results], expected)
            conn.close()

        async def async_host_keys_handler(*results):
            """Check async version of server host keys handler"""

            host_keys_handler(*results)

        self._server.update(server_host_keys=host_keys)

        conn = await self.connect(server_host_keys_handler=host_keys_handler,
                                  known_hosts=known_hosts)

        if expected is None:
            await sync_with_server(conn)
            conn.close()

        await conn.wait_closed()

        if expected:
            conn = await self.connect(
                server_host_keys_handler=async_host_keys_handler,
                known_hosts=known_hosts)

            await conn.wait_closed()


    @asynctest
    async def test_host_key_handler_disabled(self):
        """Test server host keys handler being disabled"""

        async with self.connect(known_hosts=(['skey.pub', 'skey_ecdsa.pub'],
                                             [], [])) as conn:
            await sync_with_server(conn)

    @asynctest
    async def test_host_key_added(self):
        """Test server host keys handler showing a key added"""

        await self._check_host_keys(['skey', 'skey_ecdsa'],
                                    [['skey'], [], []],
                                    [1, 0, 1, 0])

    @asynctest
    async def test_host_key_removed(self):
        """Test server host keys handler showing a key removed"""

        await self._check_host_keys(['skey'], [['skey', 'skey_ecdsa'], [], []],
                                    [0, 1, 1, 0])

    @asynctest
    async def test_host_key_revoked(self):
        """Test server host keys handler showing a key revoked"""

        await self._check_host_keys(['skey', 'skey_ecdsa'],
                                    [['skey'], [], ['skey_ecdsa']],
                                    [0, 0, 1, 1])

    @asynctest
    async def test_no_trusted_hosts(self):
        """Test server host keys handler is disabled due to no trusted hosts"""

        await self._check_host_keys(['skey'], None, None)

    @asynctest
    async def test_host_key_bad_signature(self):
        """Test server host keys handler getting back a bad signature"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _BadSignatureServerConnection):
            await self._check_host_keys(['skey', 'skey_ecdsa'],
                                        [['skey'], [], []],
                                        [0, 0, 1, 0])

    async def _check_prove_sig_alg(self, host_keys, known_hosts,
                                   host_key_algs, expected_alg):
        """Check the signature algorithm used to prove an RSA host key"""

        def host_keys_handler(added, *_results):
            """Record host keys added"""

            added_keys.extend(added)
            conn.close()

        def _verify_ssh(key, data, sig_algorithm, packet):
            """Record RSA signature algorithms being verified"""

            sig_algs.append(sig_algorithm)
            return orig_verify_ssh(key, data, sig_algorithm, packet)

        added_keys: List[Any] = []
        sig_algs: List[Any] = []
        orig_verify_ssh = RSAKey.verify_ssh

        get_test_key('ssh-rsa', 2).write_private_key('skey_rsa2')
        get_test_key('ssh-rsa', 3).write_private_key('skey_rsa3')

        self._server.update(server_host_keys=host_keys)

        with patch.object(RSAKey, 'verify_ssh', _verify_ssh):
            conn = await self.connect(
                server_host_keys_handler=host_keys_handler,
                known_hosts=known_hosts, server_host_key_algs=host_key_algs)

            await conn.wait_closed()

        self.assertEqual(len(added_keys), 1 if expected_alg else 0)

        if expected_alg:
            # The last RSA signature verified is the one proving the new key
            self.assertEqual(sig_algs[-1], expected_alg)

    @asynctest
    async def test_host_key_prove_sig_alg(self):
        """Test signature algorithms used to prove RSA host keys"""

        # Trusting skey_rsa3 lets RSA algorithms be offered along with
        # ECDSA when the negotiated host key is ECDSA
        for desc, host_keys, known_hosts, host_key_algs, expected_alg in (
                ('Client offers rsa-sha2-512', ['skey_ecdsa', 'skey'],
                 ['skey_ecdsa', 'skey_rsa3'],
                 ['ecdsa-sha2-nistp256', 'rsa-sha2-256', 'rsa-sha2-512'],
                 b'rsa-sha2-512'),
                ('Client offers rsa-sha2-256', ['skey_ecdsa', 'skey'],
                 ['skey_ecdsa', 'skey_rsa3'],
                 ['ecdsa-sha2-nistp256', 'rsa-sha2-256'],
                 b'rsa-sha2-256'),
                ('Client offers no RSA SHA-2', ['skey_ecdsa', 'skey'],
                 ['skey_ecdsa'], ['ecdsa-sha2-nistp256'], b'ssh-rsa'),
                ('Negotiated RSA algorithm', ['skey', 'skey_rsa2'],
                 ['skey'], ['rsa-sha2-256', 'rsa-sha2-512'],
                 b'rsa-sha2-256')):
            with self.subTest(desc):
                await self._check_prove_sig_alg(
                    host_keys, [known_hosts, [], []], host_key_algs,
                    expected_alg)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    @asynctest
    async def test_host_key_prove_x509(self):
        """Test proving an X.509 RSA host key"""

        rsa_key = get_test_key('ssh-rsa', 2)
        rsa_cert = rsa_key.generate_x509_host_certificate(rsa_key, 'OU=host')
        x509_key = asyncssh.load_keypairs([(rsa_key, rsa_cert)])[0]

        self._server.update(server_host_keys=['skey', x509_key])

        with patch('asyncssh.connection.SSHClientConnection',
                   _ProveClientConnection):
            async with self.connect(
                    known_hosts=(['skey'], [], []),
                    server_host_key_algs=['rsa-sha2-512']) as conn:
                sig = await conn.prove_host_key(x509_key.public_data)

        # X.509 RSA host keys keep signing with their own algorithm
        self.assertEqual(SSHPacket(sig).get_string(), b'ssh-rsa')

    @asynctest
    async def test_host_key_prove_sig_alg_mismatch(self):
        """Test RSA host key proof not using the negotiated algorithm"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _ProveSHA512ServerConnection):
            await self._check_prove_sig_alg(
                ['skey', 'skey_rsa2'], [['skey'], [], []],
                ['rsa-sha2-256', 'rsa-sha2-512'], None)

    @asynctest
    async def test_host_key_bad_rsa_signature(self):
        """Test RSA host key proof with a malformed signature"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _BadSignatureServerConnection):
            await self._check_prove_sig_alg(
                ['skey', 'skey_rsa2'], [['skey'], [], []],
                ['rsa-sha2-256', 'rsa-sha2-512'], None)

    async def _check_host_keys_ignored(self, server_conn, mode=None):
        """Check server host keys message being ignored"""

        def host_keys_handler(*_results): # pragma: no cover
            """Server host keys handler which shouldn't be called"""

            nonlocal called # type: ignore[misc]
            called = True

        called = False
        self._server.update(server_host_keys=['skey', 'skey_ecdsa'])

        with patch('asyncssh.connection.SSHServerConnection', server_conn), \
                patch.object(server_conn, 'mode', mode, create=True):
            async with self.connect(server_host_keys_handler=host_keys_handler,
                                    known_hosts=([['skey'], [], []])) as conn:
                # Sync once for the message listing the host keys and again
                # for the response to any request to prove ownership of them
                await sync_with_server(conn)
                await sync_with_server(conn)

                self.assertFalse(called)
                self.assertFalse(conn.is_closed())

                async with conn.forward_local_port('', 0, '', 0):
                    pass

    @asynctest
    async def test_host_key_duplicate(self):
        """Test server host keys message with a duplicate key"""

        for mode in ('trusted', 'new'):
            with self.subTest(mode=mode):
                await self._check_host_keys_ignored(
                    _DuplicateHostKeysServerConnection, mode)

    @asynctest
    async def test_host_key_invalid_message(self):
        """Test invalid server host keys message"""

        await self._check_host_keys_ignored(_InvalidHostKeysServerConnection)

    @asynctest
    async def test_host_key_invalid_prove_response(self):
        """Test invalid server host keys prove response"""

        for mode in ('short', 'long'):
            with self.subTest(mode=mode):
                await self._check_host_keys_ignored(
                    _InvalidProveServerConnection, mode)

    @asynctest
    async def test_host_key_prove_failed(self):
        """Test server host keys handler getting back a prove failure"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _ProveFailedServerConnection):
            await self._check_host_keys(['skey', 'skey_ecdsa'],
                                        [['skey'], [], []],
                                        [0, 0, 1, 0])


class _TestConnectionListenSock(ServerTestCase):
    """Unit test for specifying a listen socket"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        sock = socket.socket()
        sock.bind(('', 0))

        return await cls.create_server(_TunnelServer, sock=sock)

    @asynctest
    async def test_connect(self):
        """Test specifying explicit listen sock"""

        with self.assertLogs(level='INFO'):
            async with self.connect():
                pass


class _TestConnectionEmptyServerMACAlgs(ServerTestCase):
    """Unit test server with empty list of MAC algs and AEAD cipher"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return await cls.create_server(
            _TunnelServer, encryption_algs=['chacha20-poly1305@openssh.com'],
            mac_algs=[])

    @asynctest
    async def test_connect(self):
        """Test connecting to server advertising empty MAC algs"""

        async with self.connect():
            pass


class _TestConnectionAsyncAcceptor(ServerTestCase):
    """Unit test for async acceptor"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        async def acceptor(conn):
            """Async acceptor for SSH connections"""

            conn.logger.info('Acceptor called')

        return (await cls.create_server(_TunnelServer, gss_host=(),
                                        acceptor=acceptor))

    @asynctest
    async def test_connect(self):
        """Test acceptor"""

        with self.assertLogs(level='INFO'):
            async with self.connect():
                pass

@patch_gss
class _TestConnectionServerCerts(ServerTestCase):
    """Unit tests for AsyncSSH server using server_certs argument"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return (await cls.create_server(_TunnelServer, gss_host=(),
                                        compression_algs='*',
                                        encryption_algs='*',
                                        kex_algs='*', mac_algs='*',
                                        server_host_keys='skey',
                                        server_host_certs='skey-cert.pub'))

    @asynctest
    async def test_connect(self):
        """Test connecting with async context manager"""

        async with self.connect(known_hosts=([], ['skey.pub'], [])):
            pass


class _TestConnectionReverse(ServerTestCase):
    """Unit test for reverse direction connections"""

    @classmethod
    async def start_server(cls):
        """Start an SSH listener which opens SSH client connections"""

        def acceptor(conn):
            """Acceptor for reverse-direction SSH connections"""

            conn.logger.info('Reverse acceptor called')

        return await cls.listen_reverse(acceptor=acceptor)

    @asynctest
    async def test_connect_reverse(self):
        """Test reverse direction SSH connection"""

        with self.assertLogs(level='INFO'):
            async with self.connect_reverse():
                pass

    @asynctest
    async def test_connect_reverse_sock(self):
        """Test reverse connection using an already-connected socket"""

        sock = socket.socket()
        await self.loop.sock_connect(sock, (self._server_addr,
                                            self._server_port))

        async with self.connect_reverse(sock=sock):
            pass

    @asynctest
    async def test_run_server(self):
        """Test running an SSH server on an already-connected socket"""

        sock = socket.socket()
        await self.loop.sock_connect(sock, (self._server_addr,
                                            self._server_port))

        async with self.run_server(sock):
            pass

    @asynctest
    async def test_reverse_send_server_host_keys(self):
        """Test sending server host keys on reverse direction connections"""

        def host_keys_handler(*results):
            """Record host keys reported by the server"""

            reports.append([len(r) for r in results])

        reports: List[Any] = []

        listener = await self.listen_reverse(
            server_host_keys_handler=host_keys_handler)

        async with listener:
            port = listener.get_port()

            for desc in ('connect_reverse', 'run_server'):
                with self.subTest(desc):
                    reports.clear()

                    options = asyncssh.SSHServerConnectionOptions(
                        server_factory=Server, send_server_host_keys=True,
                        server_host_keys=['skey', 'skey_ecdsa'])

                    if desc == 'connect_reverse':
                        conn = await asyncssh.connect_reverse(
                            self._server_addr, port, options=options)
                    else:
                        sock = socket.socket()
                        await self.loop.sock_connect(
                            sock, (self._server_addr, port))
                        conn = await asyncssh.run_server(sock, options=options)

                    async with conn:
                        await wait_for_condition(lambda: reports)

                    self.assertEqual(reports, [[1, 0, 1, 0]])

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_connect_reverse_proxy(self):
        """Test reverse direction SSH connection with proxy command"""

        proxy_command = ('nc', str(self._server_addr), str(self._server_port))

        async with self.connect_reverse(proxy_command=proxy_command):
            pass

    @asynctest
    async def test_connect_reverse_options(self):
        """Test reverse direction SSH connection with options"""

        async with self.connect_reverse(passphrase=None):
            pass

    @asynctest
    async def test_connect_reverse_no_server_host_keys(self):
        """Test starting a reverse direction connection with no host keys"""

        with self.assertRaises(ValueError):
            await self.connect_reverse(server_host_keys=[])


class _TestConnectionReverseAsyncAcceptor(ServerTestCase):
    """Unit test for reverse direction connections with async acceptor"""

    @classmethod
    async def start_server(cls):
        """Start an SSH listener which opens SSH client connections"""

        async def acceptor(conn):
            """Acceptor for reverse-direction SSH connections"""

            conn.logger.info('async acceptor called')

        return await cls.listen_reverse(acceptor=acceptor)

    @asynctest
    async def test_connect_reverse_async_acceptor(self):
        """Test reverse direction SSH connection with async acceptor"""

        with self.assertLogs(level='INFO'):
            async with self.connect_reverse():
                pass


class _TestConnectionReverseFailed(ServerTestCase):
    """Unit test for reverse direction connection failure"""

    @classmethod
    async def start_server(cls):
        """Start an SSH listener which opens SSH client connections"""

        def err_handler(conn, _exc):
            """Error handler for failed SSH handshake"""

            conn.logger.info('Error handler called')

        return (await cls.listen_reverse(username='user',
                                         error_handler=err_handler))

    @asynctest
    async def test_connect_failed(self):
        """Test starting a reverse direction connection which fails"""

        with self.assertLogs(level='INFO'):
            with self.assertRaises(asyncssh.ConnectionLost):
                await self.connect_reverse(authorized_client_keys=[])


class _TestConnectionKeepalive(ServerTestCase):
    """Unit test for keepalive"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends keepalive messages"""

        return await cls.create_server(keepalive_interval=0.1,
                                       keepalive_count_max=3)

    @asynctest
    async def test_server_keepalive(self):
        """Test sending keepalive"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _KeepaliveClientConnection):
            conn = await self.connect()
            await conn.wait_closed()


    @asynctest
    async def test_server_keepalive_failure(self):
        """Test server keepalive failure"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _KeepaliveClientConnectionFailure):
            conn = await self.connect()
            await conn.wait_closed()


class _TestConnectionAbort(ServerTestCase):
    """Unit test for connection abort"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which aborts connections during auth"""

        return await cls.create_server(_AbortServer)

    @asynctest
    async def test_abort(self):
        """Test connection abort"""

        with self.assertRaises(asyncssh.ConnectionLost):
            await self.connect()


class _TestDuringAuth(ServerTestCase):
    """Unit test for operations during auth"""

    _auth_started: Any = None

    @classmethod
    async def start_server(cls):
        """Start an SSH server which aborts connections during auth"""

        cls._auth_started = asyncio.Event()

        def server_factory():
            """Return an SSH server which never completes auth"""

            return _CloseDuringAuthServer(cls._auth_started)

        return await cls.create_server(server_factory)

    @asynctest
    async def test_close_during_auth(self):
        """Test connection close during long auth callback"""

        task = asyncio.ensure_future(self.connect(username='user',
                                                  password=''))

        await asyncio.wait_for(self._auth_started.wait(), 30)
        task.cancel()

        with self.assertRaises(asyncio.CancelledError):
            await task

    @asynctest
    async def test_request_during_auth(self):
        """Test sending a request prior to auth complete"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self.create_connection(_PreAuthRequestClient, username='user',
                                         compression_algs=['none'])


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestServerX509Self(ServerTestCase):
    """Unit test for server with self-signed X.509 host certificate"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a self-signed X.509 host certificate"""

        return await cls.create_server(server_host_keys=['skey_x509_self'])

    @asynctest
    async def test_connect_x509_self(self):
        """Test connecting with X.509 self-signed certificate"""

        async with self.connect():
            pass

    @asynctest
    async def test_connect_x509_untrusted_self(self):
        """Test connecting with untrusted X.509 self-signed certificate"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(x509_trusted_certs='root_ca_cert.pem')

    @asynctest
    async def test_connect_x509_revoked_self(self):
        """Test connecting with revoked X.509 self-signed certificate"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], [], ['root_ca_cert.pem'],
                                            ['skey_x509_self.pem'], [], []))

    @asynctest
    async def test_connect_x509_trusted_subject(self):
        """Test connecting to server with trusted X.509 subject name"""

        async with self.connect(known_hosts=([], [], [], [], [],
                                             ['OU=name'], ['OU=name1']),
                                x509_trusted_certs=['skey_x509_self.pem']):
            pass

    @asynctest
    async def test_connect_x509_untrusted_subject(self):
        """Test connecting to server with untrusted X.509 subject name"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], [], [], [],
                                            ['OU=name1'], []),
                               x509_trusted_certs=['skey_x509_self.pem'])

    @asynctest
    async def test_connect_x509_revoked_subject(self):
        """Test connecting to server with revoked X.509 subject name"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], [], [], [],
                                            [], ['OU=name']),
                               x509_trusted_certs=['skey_x509_self.pem'])

    @asynctest
    async def test_connect_x509_disabled(self):
        """Test connecting to X.509 server with X.509 disabled"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], [], [], [],
                                            ['OU=name'], []),
                               x509_trusted_certs=None)

    @unittest.skipIf(sys.platform == 'win32', 'skip chmod tests on Windows')
    @asynctest
    async def test_trusted_x509_certs_not_readable(self):
        """Test connecting with default trusted X509 cert file not readable"""

        try:
            os.chmod(os.path.join('.ssh', 'ca-bundle.crt'), 0)

            with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                await self.connect()
        finally:
            os.chmod(os.path.join('.ssh', 'ca-bundle.crt'), 0o644)


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestServerX509Chain(ServerTestCase):
    """Unit test for server with X.509 host certificate chain"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with an X.509 host certificate chain"""

        return await cls.create_server(server_host_keys=['skey_x509_chain'])

    @asynctest
    async def test_connect_x509_chain(self):
        """Test connecting with X.509 certificate chain"""

        async with self.connect(x509_trusted_certs='root_ca_cert.pem'):
            pass

    @asynctest
    async def test_connect_x509_chain_cert_path(self):
        """Test connecting with X.509 certificate and certificate path"""

        async with self.connect(x509_trusted_cert_paths=['cert_path'],
                                known_hosts=b'\n'):
            pass

    @asynctest
    async def test_connect_x509_untrusted_root(self):
        """Test connecting to server with untrusted X.509 root CA"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect()

    @asynctest
    async def test_connect_x509_untrusted_root_cert_path(self):
        """Test connecting to server with untrusted X.509 root CA"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=b'\n')

    @asynctest
    async def test_connect_x509_revoked_intermediate(self):
        """Test connecting to server with revoked X.509 intermediate CA"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], [], [], ['root_ca_cert.pem'],
                                            ['int_ca_cert.pem'], [], []))

    @asynctest
    async def test_connect_x509_openssh_known_hosts_trusted(self):
        """Test connecting with OpenSSH cert in known hosts trusted list"""

        with self.assertRaises(ValueError):
            await self.connect(known_hosts=[[], [], [], 'skey-cert.pub',
                                            [], [], []])

    @asynctest
    async def test_connect_x509_openssh_known_hosts_revoked(self):
        """Test connecting with OpenSSH cert in known hosts revoked list"""

        with self.assertRaises(ValueError):
            await self.connect(known_hosts=[[], [], [], [], 'skey-cert.pub',
                                            [], []])

    @asynctest
    async def test_connect_x509_openssh_x509_trusted(self):
        """Test connecting with OpenSSH cert in X.509 trusted certs list"""

        with self.assertRaises(ValueError):
            await self.connect(x509_trusted_certs='skey-cert.pub')

    @asynctest
    async def test_invalid_x509_path(self):
        """Test passing in invalid trusted X.509 certificate path"""

        with self.assertRaises(ValueError):
            await self.connect(x509_trusted_cert_paths='xxx')


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestServerNoHostKey(ServerTestCase):
    """Unit test for server with no server host key"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sets no server host keys"""

        return await cls.create_server(server_host_keys=None, gss_host='1')

    @asynctest
    async def test_gss_with_no_host_key(self):
        """Test GSS key exchange with no server host key specified"""

        async with self.connect(known_hosts=b'\n', gss_host='1',
                                x509_trusted_certs=None,
                                x509_trusted_cert_paths=None):
            pass

    @asynctest
    async def test_dh_with_no_host_key(self):
        """Test failure of DH key exchange with no server host key specified"""

        with self.assertRaises(asyncssh.KeyExchangeFailed):
            await self.connect()


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestServerNoHostKeyAgent(ServerTestCase):
    """Unit tests for ssh-agent use when server has no host key"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with no host key which allows agent use"""

        async def process_handler(process):
            """Report the number of keys in the forwarded agent"""

            conn = process.channel.get_connection()

            async with asyncssh.connect_agent(conn) as agent:
                process.stdout.write(f'{len(await agent.get_keys())}\n')

            process.exit(0)

        return await cls.create_server(
            server_host_keys=None, gss_host='1',
            authorized_client_keys='authorized_keys',
            process_factory=process_handler)

    @asynctest
    async def test_agent_with_no_host_key(self):
        """Test agent auth and forwarding with no server host key"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with self.connect(known_hosts=b'\n', gss_host='1',
                                x509_trusted_certs=None,
                                x509_trusted_cert_paths=None,
                                username='ckey', preferred_auth='publickey',
                                agent_forwarding=True) as conn:
            self.assertIsNone(conn.get_pubkey_hostbound_key())

            result = await conn.run()
            self.assertEqual(result.stdout, '3\n')


@patch('asyncssh.connection.SSHClientConnection', _CheckAlgsClientConnection)
class _TestServerWithoutCert(ServerTestCase):
    """Unit tests with a server that advertises a host key instead of a cert"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return await cls.create_server(server_host_keys=[('skey', None)])

    @asynctest
    async def test_validate_host_key_callback(self):
        """Test callback to validate server host key"""

        def client_factory():
            """Return an SSHClient which can validate the server host key"""

            return _ValidateHostKeyClient(host_key='skey.pub')

        conn, _ = await self.create_connection(client_factory,
                                               known_hosts=([], [], []))

        async with conn:
            pass

    @asynctest
    async def test_validate_host_key_callback_with_algs(self):
        """Test callback to validate server host key with alg list"""

        def client_factory():
            """Return an SSHClient which can validate the server host key"""

            return _ValidateHostKeyClient(host_key='skey.pub')

        conn, _ = await self.create_connection(
            client_factory, known_hosts=([], [], []),
            server_host_key_algs=['rsa-sha2-256'])

        async with conn:
            pass

    @asynctest
    async def test_default_server_host_keys(self):
        """Test validation with default server host key algs"""

        def client_factory():
            """Return an SSHClient which can validate the server host key"""

            return _ValidateHostKeyClient(host_key='skey.pub')

        default_algs = get_default_x509_certificate_algs() + \
                       get_default_certificate_algs() + \
                       get_default_public_key_algs()

        conn, _ = await self.create_connection(client_factory,
                                               known_hosts=([], [], []),
                                               server_host_key_algs='default')

        async with conn:
            self.assertEqual(conn.get_server_host_key_algs(), default_algs)

    @asynctest
    async def test_untrusted_known_hosts_key(self):
        """Test untrusted server host key"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=(['ckey.pub'], [], []))

    @asynctest
    async def test_known_hosts_none_with_key(self):
        """Test disabled known hosts checking with server host key"""

        async with self.connect(known_hosts=None):
            pass


class _TestHostKeyAlias(ServerTestCase):
    """Unit test for HostKeyAlias"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        skey = asyncssh.read_private_key('skey')
        skey_cert = skey.generate_host_certificate(
            skey, 'name', principals=['certifiedfakehost'])
        skey_cert.write_certificate('skey-cert.pub')

        return await cls.create_server(server_host_keys=['skey'])

    @classmethod
    async def asyncSetUpClass(cls):
        """Set up keys, custom host cert, and suitable known_hosts"""

        await super().asyncSetUpClass()

        skey_str = Path('skey.pub').read_text()

        Path('.ssh/known_hosts').write_text(
            f"fakehost {skey_str}"
            f"@cert-authority certifiedfakehost {skey_str}")

        Path('.ssh/config').write_text(
            'Host server-with-key-config\n'
            '  Hostname 127.0.0.1\n'
            '  HostKeyAlias fakehost\n'
            '\n'
            'Host server-with-cert-config\n'
            '  Hostname 127.0.0.1\n'
            '  HostKeyAlias certifiedfakehost\n')

    @asynctest
    async def test_host_key_mismatch(self):
        """Test host key mismatch"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect()

    @asynctest
    async def test_host_key_unknown(self):
        """Test unknown host key alias"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(host_key_alias='unknown')

    @asynctest
    async def test_host_key_match(self):
        """Test host key match"""

        async with self.connect(host_key_alias='fakehost'):
            pass

    @asynctest
    async def test_host_cert_match(self):
        """Test host cert match"""

        async with self.connect(host_key_alias='certifiedfakehost'):
            pass

    @asynctest
    async def test_host_key_match_config(self):
        """Test host key match using HostKeyAlias in config file"""

        async with self.connect('server-with-key-config'):
            pass

    @asynctest
    async def test_host_cert_match_config(self):
        """Test host cert match using HostKeyAlias in config file"""

        async with self.connect('server-with-cert-config'):
            pass

    @asynctest
    async def test_host_key_alias_case(self):
        """Test host key and cert match with mixed-case HostKeyAlias"""

        async with self.connect(host_key_alias='FakeHost'):
            pass

        async with self.connect(host_key_alias='CertifiedFakeHost'):
            pass

    @asynctest
    async def test_host_case_config(self):
        """Test mixed-case host matching Host in config file"""

        async with self.connect('Server-With-Key-Config'):
            pass


class _TestServerInternalError(ServerTestCase):
    """Unit test for server internal error during auth"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which raises an error during auth"""

        return await cls.create_server(_InternalErrorServer)

    @asynctest
    async def test_server_internal_error(self):
        """Test server internal error during auth"""

        with self.assertRaises(asyncssh.ChannelOpenError):
            conn = await self.connect()
            conn.send_debug('Test')
            await conn.run()


class _TestInvalidAuthBanner(ServerTestCase):
    """Unit test for invalid auth banner"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends invalid auth banner"""

        return await cls.create_server(_InvalidAuthBannerServer)

    @asynctest
    async def test_invalid_auth_banner(self):
        """Test server sending invalid UTF-8 in auth banner"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self.connect()

    @asynctest
    async def test_invalid_auth_banner_error_handler(self):
        """Test error handler for invalid UTF-8 in auth banner"""

        for errors in ('ignore', 'replace', 'backslashreplace',
                       'surrogateescape'):
            conn, client = \
                await self.create_connection(_AuthBannerRecordingClient,
                                             utf8_decode_errors=errors)

            async with conn:
                self.assertEqual(client.auth_banner,
                                 b'\xff'.decode('utf-8', errors))


class _TestTrailingDataAuthBanner(ServerTestCase):
    """Unit test for auth banner with data after the language tag"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends an auth banner with extra data"""

        return await cls.create_server(_TrailingDataAuthBannerServer)

    @asynctest
    async def test_trailing_data_auth_banner(self):
        """Test server sending data after the language tag in auth banner"""

        conn, client = await self.create_connection(_AuthBannerRecordingClient)

        async with conn:
            self.assertEqual(client.auth_banner, 'banner')


class _TestTruncatedAuthBanner(ServerTestCase):
    """Unit test for auth banner without a language tag"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends a truncated auth banner"""

        return await cls.create_server(_TruncatedAuthBannerServer)

    @asynctest
    async def test_truncated_auth_banner(self):
        """Test server sending an auth banner without a language tag"""

        with self.assertRaises(asyncssh.ProtocolError):
            await self.connect()


class _TestExpiredServerHostCertificate(ServerTestCase):
    """Unit tests for expired server host certificate"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with an expired host certificate"""

        return await cls.create_server(server_host_keys=['exp_skey'])

    @asynctest
    async def test_expired_server_host_cert(self):
        """Test expired server host certificate"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(known_hosts=([], ['skey.pub'], []))

    @asynctest
    async def test_known_hosts_none_with_expired_cert(self):
        """Test disabled known hosts checking with expired host certificate"""

        async with self.connect(known_hosts=None):
            pass


class _TestSHA1ServerHostCertificate(ServerTestCase):
    """Unit tests for server host certificate signed with SHA-1 RSA"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a SHA-1 RSA signed host certificate"""

        skey = asyncssh.read_private_key('skey')
        cert = skey.generate_host_certificate(
            skey, 'name', principals=['127.0.0.1', 'localhost'],
            sig_alg='ssh-rsa')

        return await cls.create_server(server_host_keys=[(skey, cert)])

    @asynctest
    async def test_sha1_host_cert_rejected(self):
        """Test SHA-1 RSA CA signature rejected by default"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            async with self.connect(known_hosts=([], ['skey.pub'], [])):
                pass # pragma: no cover

    @asynctest
    async def test_sha1_host_cert_allowed(self):
        """Test SHA-1 RSA CA signature allowed when enabled"""

        async with self.connect(known_hosts=([], ['skey.pub'], []),
                                ca_signature_algs=['ssh-rsa']):
            pass


class _TestNoPrincipalsServerHostCertificate(ServerTestCase):
    """Unit tests for server host certificate with no principals"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a host certificate with no principals"""

        skey = asyncssh.read_private_key('skey')
        cert = skey.generate_host_certificate(skey, 'name')

        return await cls.create_server(server_host_keys=[(skey, cert)])

    @asynctest
    async def test_no_principals_host_cert(self):
        """Test host certificate with no principals being rejected"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            async with self.connect(known_hosts=([], ['skey.pub'], [])):
                pass # pragma: no cover


class _TestWildcardServerHostCertificate(ServerTestCase):
    """Unit tests for server host certificate with wildcard principals"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a wildcard host certificate"""

        skey = asyncssh.read_private_key('skey')
        cert = skey.generate_host_certificate(
            skey, 'name', principals=['nomatch', '127.0.*'])

        return await cls.create_server(server_host_keys=[(skey, cert)])

    @asynctest
    async def test_wildcard_host_cert(self):
        """Test host certificate with a wildcard principal"""

        async with self.connect(known_hosts=([], ['skey.pub'], [])):
            pass


async def _wait_for_eof(process):
    """Keep a session open until the client sends EOF"""

    await process.stdin.read()
    process.exit(0)


class _TestMaxSessions(ServerTestCase):
    """Unit tests for limiting open sessions on a connection"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which allows two open sessions"""

        return await cls.create_server(process_factory=_wait_for_eof,
                                       max_sessions=2)

    @staticmethod
    async def _close_process(process):
        """Close a session opened by a test"""

        process.stdin.write_eof()
        await process.wait_closed()

    @asynctest
    async def test_max_sessions(self):
        """Test refusing a session when too many are open"""

        async with self.connect() as conn:
            process1 = await conn.create_process()
            process2 = await conn.create_process()

            with self.assertRaises(asyncssh.ChannelOpenError) as exc:
                await conn.create_process()

            self.assertEqual(exc.exception.code,
                             asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED)

            await self._close_process(process1)

            process3 = await conn.create_process()

            await self._close_process(process2)
            await self._close_process(process3)

    @asynctest
    async def test_sequential_sessions(self):
        """Test opening sessions one after another at the limit"""

        async with self.listen(process_factory=_wait_for_eof,
                               max_sessions=1) as server:
            async with self.connect(port=server.get_port()) as conn:
                for _ in range(20):
                    await self._close_process(await conn.create_process())

    @asynctest
    async def test_close_and_reopen(self):
        """Test reopening a session right after closing one at the limit"""

        async with self.listen(process_factory=_wait_for_eof,
                               max_sessions=1) as server:
            async with self.connect(port=server.get_port()) as conn:
                process1 = await conn.create_process()

                # The close and the new open reach the server together
                process1.close()
                process2 = await conn.create_process()

                await self._close_process(process2)

    @asynctest
    async def test_max_sessions_zero(self):
        """Test refusing all sessions"""

        async with self.listen(process_factory=_wait_for_eof,
                               max_sessions=0) as server:
            async with self.connect(port=server.get_port()) as conn:
                with self.assertRaises(asyncssh.ChannelOpenError):
                    await conn.create_process()

    @asynctest
    async def test_max_sessions_disabled(self):
        """Test disabling the limit on open sessions"""

        async with self.listen(process_factory=_wait_for_eof,
                               max_sessions=None) as server:
            async with self.connect(port=server.get_port()) as conn:
                processes = [await conn.create_process() for _ in range(12)]

                for process in processes:
                    await self._close_process(process)

    @asynctest
    async def test_max_sessions_in_config(self):
        """Test setting the limit on open sessions in config"""

        with open('sshd_config', 'w') as f:
            f.write('MaxSessions 3\n')

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, config='sshd_config')

        self.assertEqual(options.max_sessions, 3)

    def test_invalid_max_sessions(self):
        """Test an invalid limit on open sessions"""

        with self.assertRaises(ValueError):
            asyncssh.SSHServerConnectionOptions(
                server_host_keys=['skey'], gss_host=None, max_sessions=-1)


class _TestServerHostKeyAlgs(ServerTestCase):
    """Unit tests for server host key algorithm filtering"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with explicit host key algorithms"""

        return await cls.create_server(
            server_host_keys=['skey'],
            server_host_key_algs=['ssh-rsa', 'rsa-sha2-256'])

    @asynctest
    async def test_sha1_host_key_enabled(self):
        """Test SHA-1 RSA host key explicitly enabled on both sides"""

        async with self.connect(known_hosts=(['skey.pub'], [], []),
                                server_host_key_algs=['ssh-rsa']):
            pass

    @asynctest
    async def test_host_key_alg_filtered(self):
        """Test host key algorithm not in server's list"""

        with self.assertRaises(asyncssh.KeyExchangeFailed):
            async with self.connect(known_hosts=None,
                                    server_host_key_algs=['rsa-sha2-512']):
                pass # pragma: no cover

    def test_no_allowed_host_key_algs(self):
        """Test no server host keys matching allowed algorithms"""

        with self.assertRaises(ValueError):
            asyncssh.SSHServerConnectionOptions(
                server_host_keys=['skey'],
                server_host_key_algs=['ecdsa-sha2-nistp256'])

    def test_host_key_algs_config(self):
        """Test server host key algorithms set from config"""

        with open('sshd_config_hostkeyalgs', 'w') as f:
            f.write('HostKeyAlgorithms rsa-sha2-512\n')

        options = asyncssh.SSHServerConnectionOptions(
            config='sshd_config_hostkeyalgs', server_host_keys=['skey'])

        self.assertEqual(list(options.server_host_keys), [b'rsa-sha2-512'])

    def test_default_host_key_algs(self):
        """Test default server host key algorithms omit SHA-1 RSA"""

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'])

        self.assertNotIn(b'ssh-rsa', options.server_host_keys)
        self.assertIn(b'rsa-sha2-256', options.server_host_keys)


class _TestCustomClientVersion(ServerTestCase):
    """Unit test for custom SSH client version"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends client version in auth banner"""

        return await cls.create_server(_VersionReportingServer)

    async def _check_client_version(self, version):
        """Check custom client version"""

        conn, client = \
            await self.create_connection(_AuthBannerRecordingClient,
                                         client_version=version)

        async with conn:
            self.assertEqual(client.auth_banner, 'SSH-2.0-custom')

    @asynctest
    async def test_custom_client_version(self):
        """Test custom client version"""

        await self._check_client_version('custom')

    @asynctest
    async def test_custom_client_version_bytes(self):
        """Test custom client version set as bytes"""

        await self._check_client_version(b'custom')

    @asynctest
    async def test_long_client_version(self):
        """Test client version which is too long"""

        with self.assertRaises(ValueError):
            await self.connect(client_version=246*'a')

    @asynctest
    async def test_nonprintable_client_version(self):
        """Test client version with non-printable character"""

        with self.assertRaises(ValueError):
            await self.connect(client_version='xxx\0')


class _TestCustomServerVersion(ServerTestCase):
    """Unit test for custom SSH server version"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends a custom version"""

        return await cls.create_server(server_version='custom')

    @asynctest
    async def test_custom_server_version(self):
        """Test custom server version"""

        async with self.connect() as conn:
            version = conn.get_extra_info('server_version')
            self.assertEqual(version, 'SSH-2.0-custom')

    @asynctest
    async def test_long_server_version(self):
        """Test server version which is too long"""

        with self.assertRaises(ValueError):
            await self.create_server(server_version=246*'a')

    @asynctest
    async def test_nonprintable_server_version(self):
        """Test server version with non-printable character"""

        with self.assertRaises(ValueError):
            await self.create_server(server_version='xxx\0')


class _TestCiscoServerVersion(ServerTestCase):
    """Unit test for Cisco SSH server workaround"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which reports a Cisco version"""

        def send_empty_ignore(conn):
            """Send an ignore message without its data field"""

            conn.send_packet(MSG_IGNORE)

        return await cls.create_server(server_version='Cisco-1.25',
                                       acceptor=send_empty_ignore)

    @asynctest
    async def test_empty_ignore(self):
        """Test receiving an ignore message with no data"""

        async with self.connect() as conn:
            await sync_with_server(conn)


@patch_getnameinfo
class _TestReverseDNS(ServerTestCase):
    """Unit test for reverse DNS lookup of client address"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which sends a custom version"""

        with open('config', 'w') as f:
            f.write('Match host localhost\nPubkeyAuthentication no')

        return await cls.create_server(
            authorized_client_keys='authorized_keys', rdns_lookup=True,
            config='config')

    @asynctest
    async def test_reverse_dns(self):
        """Test reverse DNS of the client address"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey')


class _TestVerifiedReverseDNS(ServerTestCase):
    """Unit tests for verification of reverse DNS lookups"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which restricts the client's location"""

        with open('ckey.pub') as ckey_pub:
            ckey_pub_data = ckey_pub.read()

        with open('authorized_keys_from', 'w') as auth_keys:
            auth_keys.write('from="*.corp.test,10.1.2.*" ' + ckey_pub_data)

        return await cls.create_server(
            authorized_client_keys='authorized_keys_from', rdns_lookup=True)

    @patch_rdns('good.corp.test', ['127.0.0.1'])
    @asynctest
    async def test_verified_rdns(self):
        """Test reverse DNS name which maps back to the client address"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass

    @patch_rdns('GOOD.Corp.Test', ['127.0.0.1'])
    @asynctest
    async def test_verified_rdns_mixed_case(self):
        """Test reverse DNS name with mixed case"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass

    @patch_rdns('bad.corp.test', ['10.9.9.9'])
    @asynctest
    async def test_unverified_rdns(self):
        """Test reverse DNS name which doesn't map back"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey')

    @patch_rdns('bad.corp.test')
    @asynctest
    async def test_unresolvable_rdns(self):
        """Test reverse DNS name which doesn't resolve"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey')

    @patch_rdns('10.1.2.3')
    @asynctest
    async def test_numeric_rdns(self):
        """Test reverse DNS name which looks like an IP address"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey')

    @patch_rdns(None)
    @asynctest
    async def test_rdns_error(self):
        """Test reverse DNS lookup failure"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey')


class _StubServerConnection:
    """Stub connection for testing reverse DNS verification directly"""

    # pylint: disable=protected-access

    _resolve_peer_host: Any = \
        asyncssh.connection.SSHServerConnection._resolve_peer_host

    def __init__(self, peer_addr):
        self._loop = asyncio.get_event_loop()
        self._peer_addr = peer_addr
        self._peer_port = 22
        self._verified_peer_host = None
        self.logger = asyncssh.logging.logger

    def get_extra_info(self, name):
        """Return the peer address"""

        # pylint: disable=unused-argument

        return (self._peer_addr, self._peer_port)


_STUB_PTR_NAMES = {'10.1.2.3': 'host.corp.test',
                   '2001:db8::5': 'host6.corp.test'}

_STUB_FORWARD_ADDRS = {('host.corp.test', socket.AF_INET): '10.1.2.3',
                       ('host6.corp.test', socket.AF_INET6): '2001:db8::5'}


def _stub_getnameinfo(sockaddr, flags):
    """Return a name only for addresses with a stub PTR record"""

    # pylint: disable=unused-argument

    try:
        return (_STUB_PTR_NAMES[sockaddr[0]], str(sockaddr[1]))
    except KeyError:
        raise socket.gaierror() from None


def _stub_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    """Return an address only for names with a stub forward record"""

    # pylint: disable=redefined-builtin,unused-argument

    try:
        addr = _STUB_FORWARD_ADDRS[host, family]
    except KeyError:
        raise socket.gaierror() from None

    sockaddr = (addr, port) if family == socket.AF_INET else (addr, port, 0, 0)

    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', sockaddr)]


@patch('socket.getnameinfo', _stub_getnameinfo)
@patch('socket.getaddrinfo', _stub_getaddrinfo)
class _TestResolvePeerHost(AsyncTestCase):
    """Unit tests for reverse DNS verification of unusual peer addresses"""

    # pylint: disable=protected-access

    @asynctest
    async def test_ipv4_mapped_peer(self):
        """Test reverse DNS verification of an IPv4-mapped peer address"""

        conn = _StubServerConnection('::ffff:10.1.2.3')
        self.assertEqual(await conn._resolve_peer_host(), 'host.corp.test')

    @asynctest
    async def test_ipv6_peer(self):
        """Test reverse DNS verification of an IPv6 peer address"""

        conn = _StubServerConnection('2001:db8::5')
        self.assertEqual(await conn._resolve_peer_host(), 'host6.corp.test')

    @asynctest
    async def test_peer_without_ptr(self):
        """Test reverse DNS verification of a peer with no PTR record"""

        conn = _StubServerConnection('10.9.9.9')
        self.assertEqual(await conn._resolve_peer_host(), '')

    @asynctest
    async def test_cached_result(self):
        """Test that the result of reverse DNS verification is cached"""

        conn = _StubServerConnection('10.1.2.3')
        self.assertEqual(await conn._resolve_peer_host(), 'host.corp.test')

        with patch('socket.getnameinfo', side_effect=socket.gaierror):
            self.assertEqual(await conn._resolve_peer_host(),
                             'host.corp.test')

    @asynctest
    async def test_non_ip_peer(self):
        """Test reverse DNS verification with a non-IP peer address"""

        conn = _StubServerConnection('')
        self.assertEqual(await conn._resolve_peer_host(), '')


class _TestListenerContextManager(ServerTestCase):
    """Test using an SSH listener as a context manager"""

    @classmethod
    async def start_server(cls):
        """Defer starting the SSH server to the test"""

    @asynctest
    async def test_ssh_listen_context_manager(self):
        """Test using an SSH listener as a context manager"""

        async with self.listen() as server:
            listen_port = server.get_port()

            async with asyncssh.connect('127.0.0.1', listen_port,
                                        known_hosts=(['skey.pub'], [], [])):
                pass


@patch_getaddrinfo
class _TestCanonicalizeHost(ServerTestCase):
    """Test hostname canonicalization"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return await cls.create_server(_TunnelServer)

    @asynctest
    async def test_canonicalize(self):
        """Test hostname canonicalization"""

        async with self.connect('testhost', known_hosts=None,
                                canonicalize_hostname=True,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testhost.test')

    @asynctest
    async def test_canonicalize_keeps_config(self):
        """Test config for the original host after canonicalization"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none\n'
                    'CanonicalizeHostname yes\n'
                    'CanonicalDomains test\n'
                    'Host alias\n'
                    '  Hostname testhost\n'
                    '  User guest\n'
                    f'  Port {self._server_port}\n'
                    'Host *.test\n'
                    '  User user2\n'
                    '  ServerAliveInterval 30\n')

        options = asyncssh.SSHClientConnectionOptions(config='config',
                                                      host='alias')

        for desc, kwargs in (('Config argument', {'config': 'config'}),
                             ('Options argument', {'options': options})):
            with self.subTest(desc):
                async with asyncssh.connect('alias', client_keys=None,
                                            **kwargs) as conn:
                    self.assertEqual(conn.get_extra_info('host'),
                                     'testhost.test')
                    self.assertEqual(conn.get_extra_info('port'),
                                     self._server_port)
                    self.assertEqual(conn.get_extra_info('username'), 'guest')

    @asynctest
    async def test_match_final_host(self):
        """Test a match block for a host name set later in a config"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none\n'
                    'Match final host testhost.test\n'
                    f'  Port {self._server_port}\n'
                    'Host alias\n'
                    '  Hostname testhost.test\n')

        options = asyncssh.SSHClientConnectionOptions(config='config',
                                                      host='alias')

        for desc, kwargs in (('Config argument', {'config': 'config'}),
                             ('Options argument', {'options': options})):
            with self.subTest(desc):
                async with asyncssh.connect('alias', client_keys='ckey',
                                            **kwargs) as conn:
                    self.assertEqual(conn.get_extra_info('port'),
                                     self._server_port)

    @asynctest
    async def test_canonicalize_max_dots(self):
        """Test hostname canonicalization exceeding max_dots"""

        async with self.connect('testhost.test', known_hosts=None,
                                canonicalize_hostname=True,
                                canonicalize_max_dots=0,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testhost.test')

    @asynctest
    async def test_canonicalize_host_unchanged(self):
        """Test parsing config again when canonicalization changes nothing"""

        for desc, canon_config in (
                ('No domains', ''),
                ('Exceeds max dots', 'CanonicalDomains test\n'
                                     'CanonicalizeMaxDots 0\n'),
                ('Not found', 'CanonicalDomains xxx\n')):
            with self.subTest(desc):
                with open('config', 'w') as f:
                    f.write('UserKnownHostsFile none\n'
                            'CanonicalizeHostname yes\n'
                            f'{canon_config}'
                            'Host alias\n'
                            '  Hostname testhost.test\n'
                            'Host *.test\n'
                            '  User guest\n'
                            'Match canonical\n'
                            f'  Port {self._server_port}\n')

                async with asyncssh.connect('alias', config='config',
                                            client_keys=None) as conn:
                    self.assertEqual(conn.get_extra_info('host'),
                                     'testhost.test')
                    self.assertEqual(conn.get_extra_info('username'), 'guest')
                    self.assertEqual(conn.get_extra_info('port'),
                                     self._server_port)

    @asynctest
    async def test_canonicalize_fully_qualified(self):
        """Test hostname canonicalization with a trailing dot in Hostname"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none\n'
                    'Hostname localhost.\n')

        async with self.connect('testhost', config='config',
                                canonicalize_hostname=True,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'localhost.')

    @asynctest
    async def test_canonicalize_ip_address(self):
        """Test hostname canonicalization with IP address"""

        async with self.connect('127.0.0.1', known_hosts=None,
                                canonicalize_hostname=True,
                                canonicalize_max_dots=3,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), '127.0.0.1')

    @asynctest
    async def test_canonicalize_proxy(self):
        """Test hostname canonicalization with proxy"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none\n')

        async with self.connect('testhost', config='config',
                                tunnel=f'localhost:{self._server_port}',
                                canonicalize_hostname=True,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testhost.test')

    @asynctest
    async def test_canonicalize_always(self):
        """Test hostname canonicalization for all connections"""

        with open('config', 'w') as f:
            f.write('UserKnownHostsFile none\n')

        async with self.connect('testhost', config='config',
                                tunnel=f'localhost:{self._server_port}',
                                canonicalize_hostname='always',
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testhost.test')

    @asynctest
    async def test_canonicalize_failure(self):
        """Test hostname canonicalization failure"""

        with self.assertRaises(socket.gaierror):
            await self.connect('unknown', known_hosts=(['skey.pub'], [], []),
                               canonicalize_hostname=True,
                               canonical_domains=['test'])

    @asynctest
    async def test_canonicalize_failed_no_fallback(self):
        """Test hostname canonicalization"""

        with self.assertRaises(OSError):
            await self.connect('unknown', known_hosts=(['skey.pub'], [], []),
                               canonicalize_hostname=True,
                               canonical_domains=['test'],
                               canonicalize_fallback_local=False)

    @asynctest
    async def test_cname_returned(self):
        """Test hostname canonicalization with cname returned"""

        async with self.connect('testcname',
                                known_hosts=(['skey.pub'], [], []),
                                canonicalize_hostname=True,
                                canonical_domains=['test'],
                                canonicalize_permitted_cnames= \
                                    [('*.test', '*.test')]) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'cname.test')

    @asynctest
    async def test_cname_not_returned(self):
        """Test hostname canonicalization with cname not returned"""

        async with self.connect('testcname',
                                known_hosts=(['skey.pub'], [], []),
                                canonicalize_hostname=True,
                                canonical_domains=['test'],
                                canonicalize_permitted_cnames= \
                                    ['*.xxx:*.test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testcname.test')

    @asynctest
    async def test_canonicalize_case(self):
        """Test hostname canonicalization of a mixed-case host"""

        async with self.connect('TestHost', known_hosts=None,
                                canonicalize_hostname=True,
                                canonical_domains=['test']) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'testhost.test')

    @asynctest
    async def test_cname_case(self):
        """Test hostname canonicalization with a mixed-case cname"""

        async with self.connect('TestCaseCName',
                                known_hosts=(['skey.pub'], [], []),
                                canonicalize_hostname=True,
                                canonical_domains=['test'],
                                canonicalize_permitted_cnames= \
                                    [('*.Test', '*.test,!cname.test')]) as conn:
            self.assertEqual(conn.get_extra_info('host'),
                             'testcasecname.test')

    @asynctest
    async def test_cname_pattern_case(self):
        """Test hostname canonicalization with mixed-case cname patterns"""

        async with self.connect('testcasecname',
                                known_hosts=(['skey.pub'], [], []),
                                canonicalize_hostname=True,
                                canonical_domains=['test'],
                                canonicalize_permitted_cnames= \
                                    [('*.TEST', 'CName.TEST')]) as conn:
            self.assertEqual(conn.get_extra_info('host'), 'cname.test')

    @asynctest
    async def test_canonical_domain_case(self):
        """Test hostname canonicalization with a mixed-case domain"""

        for host_pat, result in (('*.Test', 'cname.test'),
                                 ('*,!testcname.test', 'testcname.test')):
            with self.subTest(host_pat=host_pat):
                async with self.connect('testcname',
                                        known_hosts=(['skey.pub'], [], []),
                                        canonicalize_hostname=True,
                                        canonical_domains=['Test'],
                                        canonicalize_permitted_cnames= \
                                            [(host_pat, '*.test')]) as conn:
                    self.assertEqual(conn.get_extra_info('host'), result)

    @asynctest
    async def test_canonicalize_trailing_dot(self):
        """Test hostname canonicalization with trailing dots"""

        for host, domain, host_pat, cname_pat, result in (
                ('testhost', 'test.', '*', '*', 'testhost.test'),
                ('testcname', 'test.', '*.test', '*.test', 'cname.test'),
                ('testcname', 'test.', '*,!testcname.test', '*',
                 'testcname.test'),
                ('testdotcname', 'test', '*', '*.test', 'cname.test'),
                ('testdotcname', 'test', '*', '*,!cname.test',
                 'testdotcname.test')):
            with self.subTest(host=host, domain=domain,
                              host_pat=host_pat, cname_pat=cname_pat):
                async with self.connect(host,
                                        known_hosts=(['skey.pub'], [], []),
                                        canonicalize_hostname=True,
                                        canonical_domains=[domain],
                                        canonicalize_permitted_cnames= \
                                            [(host_pat, cname_pat)]) as conn:
                    self.assertEqual(conn.get_extra_info('host'), result)

    @asynctest
    async def test_bad_cname_rules(self):
        """Test hostname canonicalization with bad cname rules"""

        with self.assertRaises(ValueError):
            await self.connect('testcname',
                               known_hosts=(['skey.pub'], [], []),
                               canonicalize_hostname=True,
                               canonical_domains=['test'],
                               canonicalize_permitted_cnames= \
                                   ['*.xxx:*.test:*.xxx'])
