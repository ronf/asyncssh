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

"""Unit tests for AsyncSSH connection authentication"""

import asyncio
import os
import shutil
import socket
import sys
from typing import Any, List
import unittest

from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import UnsupportedAlgorithm

import asyncssh
from asyncssh.connection import _rsa_size_allowed, _verify_auth_sig
from asyncssh.constants import MSG_CHANNEL_OPEN
from asyncssh.crypto import mldsa_available, mlkem_available
from asyncssh.crypto import sntrup_available
from asyncssh.misc import async_context_manager, write_file
from asyncssh.packet import String, UInt32
from asyncssh.public_key import CERT_TYPE_USER, CERT_TYPE_HOST

from .keysign_stub import create_subprocess_exec_stub
from .server import Server, ServerTestCase
from .util import add_async_tests, also_async, asynctest
from .util import gss_available, patch_getnameinfo
from .util import patch_getnameinfo_error, patch_gss, patch_rdns
from .util import make_certificate, nc_available, x509_available


class _FailValidateHostSSHServerConnection(asyncssh.SSHServerConnection):
    """Test error in validating host key signature"""

    async def validate_host_based_auth(self, username, alg, key_data,
                                       client_host, client_username, msg,
                                       signature):
        """Validate host based authentication for the specified host and user"""

        return await super().validate_host_based_auth(username, alg, key_data,
                                                      client_host,
                                                      client_username,
                                                      msg + b'\xff', signature)


class _BadAlgClientConnection(asyncssh.SSHClientConnection):
    """Test sending an algorithm which doesn't match the key or signature"""

    bad_alg = b''

    async def public_key_auth_requested(self):
        """Return a client key to authenticate with"""

        key = await super().public_key_auth_requested()

        if key:
            key.algorithm = self.bad_alg

        return key

    async def host_based_auth_requested(self):
        """Return a host key, host, and user to authenticate with"""

        key, host, user = await super().host_based_auth_requested()

        if key:
            key.algorithm = self.bad_alg

        return key, host, user


class _RecordAlgClientConnection(asyncssh.SSHClientConnection):
    """Record the algorithms sent in key-based auth requests"""

    algs: List[bytes] = []

    async def public_key_auth_requested(self):
        """Return a client key to authenticate with"""

        key = await super().public_key_auth_requested()

        if key: # pragma: no branch
            self.algs.append(key.algorithm)

        return key

    async def host_based_auth_requested(self):
        """Return a host key, host, and user to authenticate with"""

        key, host, user = await super().host_based_auth_requested()

        if key: # pragma: no branch
            self.algs.append(key.algorithm)

        return key, host, user


class _Pre78ServerConnection(asyncssh.SSHServerConnection):
    """Test a server which doesn't accept RSA SHA-2 certificate algorithms"""

    async def validate_public_key(self, username, alg, key_data, msg,
                                  signature):
        """Reject RSA SHA-2 certificate algorithms"""

        if alg in (b'rsa-sha2-256-cert-v01@openssh.com',
                   b'rsa-sha2-512-cert-v01@openssh.com'):
            return False

        return await super().validate_public_key(username, alg, key_data,
                                                 msg, signature)


class _AsyncGSSServer(asyncssh.SSHServer):
    """Server for testing async GSS authentication"""

    # pylint: disable=useless-parent-delegation

    async def validate_gss_principal(self, username, user_principal,
                                     host_principal):
        """Return whether password is valid for this user"""

        return super().validate_gss_principal(username, user_principal,
                                              host_principal)


class _NullServer(Server):
    """Server for testing disabled auth"""

    async def begin_auth(self, username):
        """Handle client authentication request"""

        return False

    async def auth_completed(self):
        """Handle client authentication request"""


class _AuthCompletedServer(Server):
    """Server for testing an async auth_completed callback"""

    def __init__(self, events, release, action):
        super().__init__()

        self._events = events
        self._release = release
        self._action = action

    def password_auth_supported(self):
        """Enable password authentication"""

        return True

    def validate_password(self, username, password):
        """Accept all passwords"""

        return True

    async def auth_completed(self):
        """Block until the test allows this callback to finish"""

        self._events.append('auth_started')

        if self._action:
            await self._action(self._conn)

        await self._release.wait()
        self._events.append('auth_finished')

    def session_requested(self):
        """Handle a request to open a session"""

        self._events.append('session')
        return lambda stdin, stdout, stderr: stdout.channel.exit(0)

    def server_requested(self, listen_host, listen_port):
        """Handle a request to create a listener"""

        self._events.append('forward')
        return True


class _HostBasedServer(Server):
    """Server for testing host-based authentication"""

    def __init__(self, host_key=None, ca_key=None):
        super().__init__()

        self._host_key = \
            asyncssh.read_public_key(host_key) if host_key else None
        self._ca_key = \
            asyncssh.read_public_key(ca_key) if ca_key else None

    def host_based_auth_supported(self):
        """Return whether or not host based authentication is supported"""

        return True

    def validate_host_public_key(self, client_host, client_addr,
                                 client_port, key):
        """Return whether key is an authorized key for this host"""

        return key == self._host_key

    def validate_host_ca_key(self, client_host, client_addr, client_port, key):
        """Return whether key is an authorized CA key for this host"""

        return key == self._ca_key

    def validate_host_based_user(self, username, client_host, client_username):
        """Return whether remote host and user is authorized for this user"""

        return client_username == 'user'


class _AsyncHostBasedServer(Server):
    """Server for testing async host-based authentication"""

    # pylint: disable=useless-parent-delegation

    async def validate_host_based_user(self, username, client_host,
                                       client_username):
        """Return whether remote host and user is authorized for this user"""

        return super().validate_host_based_user(username, client_host,
                                                client_username)


class _InvalidUsernameClientConnection(asyncssh.connection.SSHClientConnection):
    """Test sending a client username with invalid Unicode to the server"""

    async def host_based_auth_requested(self):
        """Return a host key pair, host, and user to authenticate with"""

        keypair, host, _ = await super().host_based_auth_requested()

        return keypair, host, b'\xff'


class _ChangingClientHostConnection(asyncssh.connection.SSHClientConnection):
    """Test claiming a different client host on each host-based attempt"""

    _host_attempt = 0

    async def host_based_auth_requested(self):
        """Return a host key pair, host, and user to authenticate with"""

        keypair, _, user = await super().host_based_auth_requested()

        self._host_attempt += 1
        return keypair, f'host{self._host_attempt}', user


class _PublicKeyClient(asyncssh.SSHClient):
    """Test client public key authentication"""

    def __init__(self, keylist, wait_closed=False):
        self._keylist = keylist
        self._wait_closed = wait_closed
        self._closed = asyncio.Event()

    def connection_lost(self, exc):
        """Called when a connection is closed"""

        self._closed.set()

    async def public_key_auth_requested(self):
        """Return a public key to authenticate with"""

        if self._wait_closed:
            await self._closed.wait()

        return self._keylist.pop(0) if self._keylist else None


class _AsyncPublicKeyClient(_PublicKeyClient):
    """Test async client public key authentication"""

    async def public_key_auth_requested(self):
        """Return a public key to authenticate with"""

        return await super().public_key_auth_requested()


class _PublicKeyServer(Server):
    """Server for testing public key authentication"""

    def __init__(self, client_keys=(), authorized_keys=None,
                 wait_closed=False):
        super().__init__()
        self._client_keys = client_keys
        self._authorized_keys = authorized_keys
        self._wait_closed = wait_closed
        self._closed = asyncio.Event()

    def connection_made(self, conn):
        """Called when a connection is made"""

        super().connection_made(conn)
        conn.send_auth_banner('auth banner')

    def connection_lost(self, exc):
        """Called when a connection is closed"""

        self._closed.set()

    async def begin_auth(self, username):
        """Handle client authentication request"""

        if self._authorized_keys:
            self._conn.set_authorized_keys(self._authorized_keys)
        else:
            self._client_keys = asyncssh.load_public_keys(self._client_keys)

        if self._wait_closed:
            await self._closed.wait()

        return True

    def public_key_auth_supported(self):
        """Return whether or not public key authentication is supported"""

        return True

    def validate_public_key(self, username, key):
        """Return whether key is an authorized client key for this user"""

        return key in self._client_keys

    def validate_ca_key(self, username, key):
        """Return whether key is an authorized CA key for this user"""

        return key in self._client_keys


class _AsyncPublicKeyServer(_PublicKeyServer):
    """Server for testing async public key authentication"""

    # pylint: disable=useless-parent-delegation

    async def begin_auth(self, username):
        """Handle client authentication request"""

        return await super().begin_auth(username)

    async def validate_public_key(self, username, key):
        """Return whether key is an authorized client key for this user"""

        return super().validate_public_key(username, key)

    async def validate_ca_key(self, username, key):
        """Return whether key is an authorized CA key for this user"""

        return super().validate_ca_key(username, key)


class _PasswordClient(asyncssh.SSHClient):
    """Test client password authentication"""

    def __init__(self, password, old_password, new_password):
        self._password = password
        self._old_password = old_password
        self._new_password = new_password

    def password_auth_requested(self):
        """Return a password to authenticate with"""

        if self._password:
            result = self._password
            self._password = None
            return result
        else:
            return None

    def password_change_requested(self, prompt, lang):
        """Change the client's password"""

        return self._old_password, self._new_password


class _AsyncPasswordClient(_PasswordClient):
    """Test async client password authentication"""

    # pylint: disable=useless-parent-delegation

    async def password_auth_requested(self):
        """Return a password to authenticate with"""

        return super().password_auth_requested()

    async def password_change_requested(self, prompt, lang):
        """Change the client's password"""

        return super().password_change_requested(prompt, lang)


class _PasswordServer(Server):
    """Server for testing password authentication"""

    def password_auth_supported(self):
        """Enable password authentication"""

        return True

    def validate_password(self, username, password):
        """Accept password of pw, trigger password change on oldpw"""

        if password == 'oldpw':
            raise asyncssh.PasswordChangeRequired('Password change required')
        else:
            return password == 'pw'

    def change_password(self, username, old_password, new_password):
        """Only allow password change from password oldpw"""

        return old_password == 'oldpw'


class _AsyncPasswordServer(_PasswordServer):
    """Server for testing async password authentication"""

    # pylint: disable=useless-parent-delegation

    async def validate_password(self, username, password):
        """Return whether password is valid for this user"""

        return super().validate_password(username, password)

    async def change_password(self, username, old_password, new_password):
        """Handle a request to change a user's password"""

        return super().change_password(username, old_password, new_password)


class _KbdintClient(asyncssh.SSHClient):
    """Test keyboard-interactive client auth"""

    def __init__(self, responses):
        self._responses = responses

    def kbdint_auth_requested(self):
        """Return the list of supported keyboard-interactive auth methods"""

        return '' if self._responses else None

    def kbdint_challenge_received(self, name, instructions, lang, prompts):
        """Return responses to a keyboard-interactive auth challenge"""

        if not prompts:
            return []
        elif self._responses:
            result = self._responses
            self._responses = None
            return result
        else:
            return None


class _AsyncKbdintClient(_KbdintClient):
    """Test keyboard-interactive client auth"""

    # pylint: disable=useless-parent-delegation

    async def kbdint_auth_requested(self):
        """Return the list of supported keyboard-interactive auth methods"""

        return super().kbdint_auth_requested()

    async def kbdint_challenge_received(self, name, instructions,
                                        lang, prompts):
        """Return responses to a keyboard-interactive auth challenge"""

        return super().kbdint_challenge_received(name, instructions,
                                                 lang, prompts)


class _KbdintServer(Server):
    """Server for testing keyboard-interactive authentication"""

    def __init__(self):
        super().__init__()
        self._kbdint_round = 0

    def kbdint_auth_supported(self):
        """Enable keyboard-interactive authentication"""

        return True

    def get_kbdint_challenge(self, username, lang, submethods):
        """Return an initial challenge with only instructions"""

        return '', 'instructions', '', []

    def validate_kbdint_response(self, username, responses):
        """Return a password challenge after the instructions"""

        if self._kbdint_round == 0:
            if username == 'none':
                result: Any = ('', '', '', [])
            elif username == 'pw':
                result = ('', '', '', [('Password:', False)])
            elif username == 'pc':
                result = ('', '', '', [('Passcode:', False)])
            elif username == 'multi':
                result = ('', '', '', [('Prompt1:', True), ('Prompt2', True)])
            else:
                result = ('', '', '', [('Other Challenge:', False)])
        else:
            if responses in ([], ['kbdint'], ['1', '2']):
                result = True
            else:
                result = ('', '', '', [('Second Challenge:', True)])

        self._kbdint_round += 1
        return result


class _AsyncKbdintServer(_KbdintServer):
    """Server for testing async keyboard-interactive authentication"""

    # pylint: disable=useless-parent-delegation

    async def get_kbdint_challenge(self, username, lang, submethods):
        """Return a keyboard-interactive auth challenge"""

        return super().get_kbdint_challenge(username, lang, submethods)

    async def validate_kbdint_response(self, username, responses):
        """Return whether the keyboard-interactive response is valid
           for this user"""

        return super().validate_kbdint_response(username, responses)


class _UnknownAuthClientConnection(asyncssh.connection.SSHClientConnection):
    """Test getting back an unknown auth method from the SSH server"""

    def try_next_auth(self, *, next_method=False):
        """Attempt client authentication using an unknown method"""

        self._auth_methods = [b'unknown'] + self._auth_methods
        super().try_next_auth(next_method=next_method)


class _TestNullAuth(ServerTestCase):
    """Unit tests for testing disabled authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports disabled authentication"""

        return await cls.create_server(_NullServer)

    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port)

        self.assertEqual(auth_methods, ['none'])

    @asynctest
    async def test_disabled_auth(self):
        """Test disabled authentication"""

        async with self.connect(username='user'):
            pass

    @asynctest
    async def test_disabled_trivial_auth(self):
        """Test disabling trivial auth with no authentication"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', disable_trivial_auth=True)


class _TestAsyncAuthCompleted(ServerTestCase):
    """Unit tests for an async auth_completed callback"""

    _events: List[str] = []
    _release: Any = None
    _action: Any = None

    @classmethod
    async def start_server(cls):
        """Start an SSH server with an async auth_completed callback"""

        return await cls.create_server(
            lambda: _AuthCompletedServer(cls._events, cls._release,
                                         cls._action),
            compression_algs=['none', 'zlib@openssh.com'])

    @classmethod
    def _prepare(cls, action=None):
        """Reset the state used by the server callbacks"""

        cls._events = []
        cls._release = asyncio.Event()
        cls._action = staticmethod(action) if action else None

    def _connect(self, **kwargs):
        """Connect using password authentication"""

        return self.connect(username='user', password='pw', client_keys=None,
                            agent_path=None, **kwargs)

    async def _check_order(self, **kwargs):
        """Check that requests are held until auth_completed finishes"""

        async with self._connect(**kwargs) as conn:
            session = asyncio.ensure_future(conn.run())
            await asyncio.sleep(0)
            forward = asyncio.ensure_future(conn.forward_remote_port(
                '127.0.0.1', 0, '127.0.0.1', 1))

            await asyncio.sleep(0.1)
            self.assertEqual(self._events, ['auth_started'])

            self._release.set()

            result = await asyncio.wait_for(session, 5)
            self.assertEqual(result.exit_status, 0)

            listener = await asyncio.wait_for(forward, 5)
            listener.close()

        self.assertEqual(self._events, ['auth_started', 'auth_finished',
                                        'session', 'forward'])

    @asynctest
    async def test_requests_held(self):
        """Test requests being held until auth_completed finishes"""

        self._prepare()
        await self._check_order()

    @asynctest
    async def test_requests_held_compression(self):
        """Test requests being held with delayed compression enabled"""

        self._prepare()
        await self._check_order(compression_algs=['zlib@openssh.com'])

    @asynctest
    async def test_request_in_callback(self):
        """Test auth_completed making a request to the client"""

        async def action(conn):
            """Attempt to open a connection which the client rejects"""

            with self.assertRaises(asyncssh.ChannelOpenError):
                await asyncio.wait_for(conn.create_connection(
                    asyncssh.SSHTCPSession, '127.0.0.1', 1), 5)

        self._prepare(action)
        await self._check_order()

    @asynctest
    async def test_callback_failure(self):
        """Test held requests not being processed if auth_completed fails"""

        async def action(_conn):
            """Wait for the test to send a request and then fail"""

            await self._release.wait()
            raise ValueError('auth_completed failure')

        self._prepare(action)

        async with self._connect() as conn:
            session = asyncio.ensure_future(conn.run())
            await asyncio.sleep(0.1)
            self._release.set()

            with self.assertRaises((asyncssh.Error, OSError)):
                await asyncio.wait_for(session, 5)

        self.assertEqual(self._events, ['auth_started'])

    @asynctest
    async def test_close_in_callback(self):
        """Test held requests not being processed after a close"""

        self._prepare()

        async with self._connect() as conn:
            session = asyncio.ensure_future(conn.run())
            await asyncio.sleep(0.1)
            conn.abort()

            with self.assertRaises((asyncssh.Error, OSError)):
                await asyncio.wait_for(session, 5)

        await asyncio.sleep(0.1)
        self._release.set()
        await asyncio.sleep(0.1)

        self.assertEqual(self._events, ['auth_started', 'auth_finished'])

    @asynctest
    async def test_too_many_held_requests(self):
        """Test exceeding the limit on held requests"""

        self._prepare()

        with patch('asyncssh.connection._MAX_HELD_REQUESTS', 4):
            async with self._connect() as conn:
                for _ in range(5):
                    # pylint: disable=protected-access
                    conn._send_global_request(b'unknown')

                await asyncio.wait_for(conn.wait_closed(), 5)

        self._release.set()

    @asynctest
    async def test_malformed_held_request(self):
        """Test a malformed request being held"""

        self._prepare()

        async with self._connect() as conn:
            conn.send_packet(MSG_CHANNEL_OPEN,
                             String('session'), UInt32(0))
            await asyncio.sleep(0.1)
            self.assertFalse(conn.is_closed())

            self._release.set()
            await asyncio.wait_for(conn.wait_closed(), 5)


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestGSSAuth(ServerTestCase):
    """Unit tests for GSS authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports GSS authentication"""

        return await cls.create_server(_AsyncGSSServer, gss_host='1')

    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port)

        self.assertEqual(auth_methods, ['gssapi-with-mic'])

    @asynctest
    async def test_gss_kex_auth(self):
        """Test GSS key exchange authentication"""

        async with self.connect(kex_algs=['gss-gex-sha256'],
                                username='user', gss_host='1'):
            pass

    @asynctest
    async def test_gss_kex_auth_wrong_user(self):
        """Test GSS key exchange auth for a user not matching the principal"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(kex_algs=['gss-gex-sha256'],
                               username='user1', gss_host='1',
                               preferred_auth='gssapi-keyex')

    @unittest.skipUnless(mlkem_available or sntrup_available,
                         'post-quantum key exchange not available')
    @asynctest
    async def test_gss_kex_order(self):
        """Test when GSS key exchange is preferred over post-quantum"""

        no_hosts: Any = ([], [], [])

        for testname, kwargs, gss_first in (
                ('Trusted host key', {}, False),
                ('Host key checking disabled', {'known_hosts': None}, False),
                ('No trusted host key', {'known_hosts': no_hosts}, True),
                ('No trusted host key, default order',
                 {'known_hosts': no_hosts, 'kex_algs': 'default'}, True),
                ('No trusted host key, algorithm removed',
                 {'known_hosts': no_hosts,
                  'kex_algs': '-diffie-hellman-group14-sha1'}, True)):
            with self.subTest(testname):
                # This auth method only works after a GSS key exchange
                connect = self.connect(username='user', gss_host='1',
                                       preferred_auth='gssapi-keyex', **kwargs)

                if gss_first:
                    async with connect:
                        pass
                else:
                    with self.assertRaises(asyncssh.PermissionDenied):
                        await connect

    @unittest.skipUnless(mlkem_available or sntrup_available,
                         'post-quantum key exchange not available')
    @asynctest
    async def test_gss_kex_explicit_order(self):
        """Test an explicit key exchange order isn't changed"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(username='user', gss_host='1',
                               known_hosts=([], [], []),
                               kex_algs='mlkem*,sntrup*,gss-*')

    @asynctest
    async def test_gss_kex_auth_multiple_rounds(self):
        """Test GSS key exchange auth after multiple GSS token exchanges"""

        for kex_alg in ('gss-gex-sha256', 'gss-group14-sha256'):
            with self.subTest(kex_alg=kex_alg):
                async with self.connect(kex_algs=[kex_alg], username='user',
                                        gss_host='3',
                                        preferred_auth='gssapi-keyex'):
                    pass

    @asynctest
    async def test_gss_mic_auth(self):
        """Test GSS MIC authentication"""

        async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                username='user', gss_host='1'):
            pass

    @asynctest
    async def test_gss_mic_auth_sign_error(self):
        """Test GSS MIC authentication signing failure"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(kex_algs=['ecdh-sha2-nistp256'],
                               username='user', gss_host='1,sign_error')

    @asynctest
    async def test_gss_mic_auth_verify_error(self):
        """Test GSS MIC authentication signature verification failure"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(kex_algs=['ecdh-sha2-nistp256'],
                               username='user', gss_host='1,verify_error')

    @asynctest
    async def test_gss_delegate(self):
        """Test GSS credential delegation"""

        async with self.connect(username='user', gss_host='1',
                                gss_delegate_creds=True):
            pass

    @asynctest
    async def test_gss_kex_disabled(self):
        """Test GSS key exchange being disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host=(), gss_kex=False,
                               preferred_auth='gssapi-keyex')

    @asynctest
    async def test_gss_auth_disabled(self):
        """Test GSS authentication being disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host=(), gss_auth=False)

    @asynctest
    async def test_gss_auth_unavailable(self):
        """Test GSS authentication being unavailable"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user1', gss_host=())

    @asynctest
    async def test_gss_client_error(self):
        """Test GSS client error"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(gss_host='1,init_error', username='user')

    @asynctest
    async def test_disabled_trivial_gss_kex_auth(self):
        """Test disabling trivial auth with GSS key exchange authentication"""

        async with self.connect(kex_algs=['gss-gex-sha256'],
                                username='user', gss_host='1',
                                disable_trivial_auth=True):
            pass

    @asynctest
    async def test_disabled_trivial_gss_mic_auth(self):
        """Test disabling trivial auth with GSS MIC authentication"""

        async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                username='user', gss_host='1',
                                disable_trivial_auth=True):
            pass

    @unittest.skipUnless(sys.platform == 'win32',
                         'GSS client with store should fail on Windows')
    @asynctest
    async def test_gss_client_store_unavailable(self): # pragma: cover only win32
        """Test GSS client store being unavailable on Windows"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host='1', gss_store='a')


@unittest.skipUnless(gss_available, 'GSS not available')
@unittest.skipIf(sys.platform == 'win32', 'skip GSS store test on Windows')
@patch_gss
class _TestGSSAuthStore(ServerTestCase):
    """Unit tests for GSS authentication with custom store"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports a GSS store"""

        return await cls.create_server(_AsyncGSSServer, gss_host='1',
                                       gss_store='a')

    @asynctest
    async def test_gss_mic_auth_store(self):
        """Test GSS MIC authentication with GSS store set"""

        async with self.connect(username='user', gss_host='1', gss_store='a'):
            pass


@unittest.skipUnless(gss_available, 'GSS not available')
@unittest.skipUnless(sys.platform == 'win32',
                     'GSS server with store should fail on Windows')
@patch_gss
class _TestGSSAuthStoreWindows(ServerTestCase):
    """Unit tests for GSS server with store on windows"""

    @classmethod
    async def start_server(cls): # pragma: cover only win32
        """Start an SSH server which supports a GSS store"""

        return await cls.create_server(_AsyncGSSServer, gss_host='1',
                                       gss_store='a')

    @asynctest
    async def test_gss_mic_auth_store(self): # pragma: cover only win32
        """Test GSS MIC authentication with GSS store set"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host='1')


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestGSSServerAuthDisabled(ServerTestCase):
    """Unit tests with GSS key exchange and auth disabled on server"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with GSS key exchange and auth disabled"""

        return await cls.create_server(gss_host='1', gss_kex=False,
                                       gss_auth=False)

    @asynctest
    async def test_gss_kex_unavailable(self):
        """Test GSS key exchange being unavailable"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host=(),
                               preferred_auth='gssapi-keyex')

    @asynctest
    async def test_gss_auth_unavailable(self):
        """Test GSS authentication being unavailable"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', gss_host=(),
                               preferred_auth='gssapi-with-mic')



@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestGSSServerError(ServerTestCase):
    """Unit tests for GSS server error"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which raises an error on GSS authentication"""

        return await cls.create_server(gss_host='1,init_error')

    @asynctest
    async def test_gss_server_error(self):
        """Test GSS error on server"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user')


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestGSSFQDN(ServerTestCase):
    """Unit tests for GSS FQDN lookup"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which raises an error on GSS authentication"""

        def mock_gethostname():
            """Return a non-fully-qualified hostname"""

            return 'host'

        def mock_getfqdn():
            """Confirm getfqdn is called on relative hostnames"""

            return '1'

        with patch('socket.gethostname', mock_gethostname):
            with patch('socket.getfqdn', mock_getfqdn):
                return await cls.create_server(gss_host=())

    @asynctest
    async def test_gss_fqdn_lookup(self):
        """Test GSS FQDN lookup"""

        async with self.connect(username='user', gss_host=()):
            pass


@patch_getnameinfo
class _TestHostBasedAuth(ServerTestCase):
    """Unit tests for host-based authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts',
            rdns_lookup=True)

    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port, username='user')

        self.assertEqual(auth_methods, ['hostbased'])

    @unittest.skipUnless(nc_available, 'Netcat not available')
    @asynctest
    async def test_get_server_auth_methods_no_sockname(self):
        """Test getting auth methods from the test server"""

        proxy_command = ('nc', str(self._server_addr), str(self._server_port))

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               proxy_command=proxy_command)

    @asynctest
    async def test_client_host_auth(self):
        """Test connecting with host-based authentication"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user'):
            pass

    @asynctest
    async def test_client_host_auth_disabled(self):
        """Test connecting with host-based authentication disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               client_username='user', host_based_auth=False)

    @asynctest
    async def test_client_host_key_bytes(self):
        """Test client host key passed in as bytes"""

        with open('skey', 'rb') as f:
            skey = f.read()

        async with self.connect(username='user', client_host_keys=[skey],
                                client_username='user'):
            pass

    @asynctest
    async def test_client_host_key_sshkey(self):
        """Test client host key passed in as an SSHKey"""

        skey = asyncssh.read_private_key('skey')

        async with self.connect(username='user', client_host_keys=[skey],
                                client_username='user'):
            pass

    @asynctest
    async def test_client_host_key_keypairs(self):
        """Test client host keys passed in as a list of SSHKeyPairs"""

        keys = asyncssh.load_keypairs('skey')

        async with self.connect(username='user', client_host_keys=keys,
                                client_username='user'):
            pass

    @asynctest
    async def test_client_host_signature_algs(self):
        """Test host based authentication with specific signature algorithms"""

        for alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            async with self.connect(username='user', client_host_keys='skey',
                                    client_username='user',
                                    signature_algs=[alg]):
                pass

    @asynctest
    async def test_shared_client_host_key_signature_alg(self):
        """Test that signing doesn't change a shared client host key"""

        skey = asyncssh.load_keypairs('skey')[0]
        sig_algorithm = skey.sig_algorithm

        for alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            async with self.connect(username='user', client_host_keys=[skey],
                                    client_username='user',
                                    signature_algs=[alg]):
                self.assertEqual(skey.sig_algorithm, sig_algorithm)

    @asynctest
    async def test_no_server_signature_algs(self):
        """Test a server which doesn't advertise signature algorithms"""

        def skip_ext_info(self):
            """Don't send extension information"""

            # pylint: disable=unused-argument

            return []

        skey = asyncssh.read_private_key('skey')
        _RecordAlgClientConnection.algs = []

        # Without server-sig-algs, the first allowed algorithm is tried
        with patch('asyncssh.connection.SSHConnection._get_extra_kex_algs',
                   skip_ext_info):
            with patch('asyncssh.connection.SSHClientConnection',
                       _RecordAlgClientConnection):
                async with self.connect(username='user',
                                        client_host_keys=[skey],
                                        client_username='user'):
                    pass

        self.assertEqual(_RecordAlgClientConnection.algs, [b'rsa-sha2-256'])

    @asynctest
    async def test_untrusted_client_host_key(self):
        """Test untrusted client host key"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='ckey',
                               client_username='user')

    @asynctest
    async def test_missing_cert(self):
        """Test missing client host certificate"""

        with self.assertRaises(OSError):
            await self.connect(username='user',
                               client_host_keys=[('skey', 'xxx')],
                               client_username='user')

    @asynctest
    async def test_invalid_client_host_signature(self):
        """Test invalid client host signature"""

        with patch('asyncssh.connection.SSHServerConnection',
                   _FailValidateHostSSHServerConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='user', client_host_keys='skey',
                                   client_username='user')

    @asynctest
    async def test_mismatched_client_host_alg(self):
        """Test client host key not matching the requested algorithm"""

        skey = asyncssh.read_private_key('skey')

        for alg in (b'rsa-sha2-512', b'ecdsa-sha2-nistp256'):
            with self.subTest(alg=alg):
                _BadAlgClientConnection.bad_alg = alg

                # Limit the client to a single attempt, since a retry
                # with a different signature algorithm could match
                with patch('asyncssh.connection.SSHClientConnection',
                           _BadAlgClientConnection):
                    with self.assertRaises(asyncssh.PermissionDenied):
                        async with self.connect(
                                username='user', client_host_keys=[skey],
                                client_username='user',
                                hostbased_signature_algs=['rsa-sha2-256']):
                            pass # pragma: no cover

    @asynctest
    async def test_sha1_host_based_auth_rejected(self):
        """Test SHA-1 RSA host-based auth signature rejected by default"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='user', client_host_keys='skey',
                                    client_username='user',
                                    signature_algs=['ssh-rsa']):
                pass # pragma: no cover

    @asynctest
    async def test_client_host_trailing_dot(self):
        """Test stripping of trailing dot from client host"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_host='localhost.',
                                client_username='user'):
            pass

    @asynctest
    async def test_mismatched_client_host(self):
        """Test ignoring of mismatched client host due to canonicalization"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_host='xxx', client_username='user'):
            pass

    @asynctest
    async def test_mismatched_client_username(self):
        """Test mismatched client username"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               client_username='xxx')

    @asynctest
    async def test_invalid_client_username(self):
        """Test invalid client username"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _InvalidUsernameClientConnection):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect(username='user', client_host_keys='skey')

    @asynctest
    async def test_expired_cert(self):
        """Test expired certificate"""

        ckey = asyncssh.read_private_key('ckey')
        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_HOST, ckey, skey, ['localhost'],
                                valid_before=1)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys=[(ckey, cert)],
                               client_username='user')

    @asynctest
    async def test_untrusted_ca(self):
        """Test untrusted CA"""

        ckey = asyncssh.read_private_key('ckey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_HOST, ckey, ckey, ['localhost'])

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys=[(ckey, cert)],
                               client_username='user')

    @asynctest
    async def test_disabled_trivial_client_host_auth(self):
        """Test disabling trivial auth with host-based authentication"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               client_username='user',
                               disable_trivial_auth=True)


class _TestHostBasedAuthNoRDNS(ServerTestCase):
    """Unit tests for host-based authentication with no reverse DNS"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts',
            rdns_lookup=True)

    @patch_getnameinfo_error
    @asynctest
    async def test_client_host_auth_no_rdns(self):
        """Test connecting with host-based authentication with no RDNS"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user'):
            pass


class _ResolvedHostBasedServer(_HostBasedServer):
    """Server for testing the client host passed to host-based auth"""

    def validate_host_based_user(self, username, client_host, client_username):
        """Return whether remote host and user is authorized for this user"""

        return client_host == 'localhost' and client_username == 'user'


class _TestHostBasedAuthVerifiedRDNS(ServerTestCase):
    """Unit tests for host-based authentication with verified reverse DNS"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _ResolvedHostBasedServer, known_client_hosts='known_hosts',
            rdns_lookup=True)

    @patch_rdns('localhost', ['127.0.0.1'])
    @asynctest
    async def test_verified_rdns(self):
        """Test reverse DNS name which maps back to the client address"""

        async with self.connect(username='user',
                                client_host_keys=[('skey', None)],
                                client_host='xxx', client_username='user'):
            pass

    @patch_rdns('localhost', ['10.9.9.9'])
    @asynctest
    async def test_unverified_rdns(self):
        """Test reverse DNS name which doesn't map back"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user',
                               client_host_keys=[('skey', None)],
                               client_host='localhost', client_username='user')


@patch_getnameinfo
class _TestHostBasedAuthRDNSDisabled(ServerTestCase):
    """Unit tests for host-based authentication with reverse DNS disabled"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts')

    @asynctest
    async def test_client_host_name_ignored(self):
        """Test that client host name isn't used without rdns_lookup"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user',
                               client_host_keys=[('skey', None)],
                               client_host='localhost', client_username='user')

    async def _check_client_host_lookups(self, client_host_keys,
                                         expected, error=None):
        """Check the number of client host lookups when auth fails"""

        with patch('socket.getnameinfo', side_effect=error,
                   return_value=('localhost', '0')) as getnameinfo:
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='user', client_username='user',
                                   client_host_keys=client_host_keys)

        self.assertEqual(getnameinfo.call_count, expected)

    @asynctest
    async def test_client_host_lookup_once(self):
        """Test client host lookup not being repeated for each attempt"""

        await self._check_client_host_lookups('ckey', 1)

    @asynctest
    async def test_client_host_lookup_failed_once(self):
        """Test failed client host lookup not being repeated"""

        await self._check_client_host_lookups('ckey', 1, socket.gaierror())

    @asynctest
    async def test_client_host_lookup_no_keys(self):
        """Test client host lookup not being done without a host key"""

        await self._check_client_host_lookups([], 0)


@patch_getnameinfo
class _TestCallbackHostBasedAuth(ServerTestCase):
    """Unit tests for host-based authentication using callback"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        def server_factory():
            """Return an SSHServer which can validate the client host key"""

            return _HostBasedServer(host_key='skey.pub', ca_key='skey.pub')

        return await cls.create_server(server_factory)

    @asynctest
    async def test_validate_client_host_callback(self):
        """Test using callback to validate client host key"""

        async with self.connect(username='user',
                                client_host_keys=[('skey', None)],
                                client_username='user'):
            pass

    @asynctest
    async def test_validate_client_host_ca_callback(self):
        """Test using callback to validate client host CA key"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user'):
            pass

    @asynctest
    async def test_untrusted_client_host_callback(self):
        """Test callback to validate client host key returning failure"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user',
                               client_host_keys=[('ckey', None)],
                               client_username='user')

    @asynctest
    async def test_untrusted_client_host_ca_callback(self):
        """Test callback to validate client host CA key returning failure"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='ckey',
                               client_username='user')


@patch_getnameinfo
class _TestKeysignHostBasedAuth(ServerTestCase):
    """Unit tests for host-based authentication using ssh-keysign"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts=(['skey_ecdsa.pub'], [], []))

    @async_context_manager
    async def _connect_keysign(self, client_host_keysign=True,
                               client_host_keys=None, keysign_dirs=('.',)):
        """Open a connection to test host-based auth using ssh-keysign"""

        with patch('asyncio.create_subprocess_exec',
                   create_subprocess_exec_stub):
            with patch('asyncssh.keysign._DEFAULT_KEYSIGN_DIRS', keysign_dirs):
                with patch('asyncssh.public_key._DEFAULT_HOST_KEY_DIRS', ['.']):
                    with patch('asyncssh.public_key._DEFAULT_HOST_KEY_FILES',
                               ['skey_ecdsa', 'xxx']):
                        return await self.connect(
                            username='user',
                            client_host_keysign=client_host_keysign,
                            client_host_keys=client_host_keys,
                            client_username='user')

    @asynctest
    async def test_keysign(self):
        """Test host-based authentication using ssh-keysign"""

        async with self._connect_keysign():
            pass

    @asynctest
    async def test_explciit_keysign(self):
        """Test ssh-keysign with an explicit path"""

        async with self._connect_keysign(client_host_keysign='.'):
            pass

    @asynctest
    async def test_keysign_explicit_host_keys(self):
        """Test ssh-keysign with explicit host public keys"""

        async with self._connect_keysign(client_host_keys='skey_ecdsa.pub'):
            pass

    @asynctest
    async def test_invalid_keysign_response(self):
        """Test invalid ssh-keysign response"""

        with patch('asyncssh.keysign.KEYSIGN_VERSION', 0):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self._connect_keysign()

    @asynctest
    async def test_keysign_error(self):
        """Test ssh-keysign error response"""

        with patch('asyncssh.keysign.KEYSIGN_VERSION', 1):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self._connect_keysign()

    @asynctest
    async def test_invalid_keysign_version(self):
        """Test invalid version in ssh-keysign request"""

        with patch('asyncssh.keysign.KEYSIGN_VERSION', 99):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self._connect_keysign()

    @asynctest
    async def test_keysign_not_found(self):
        """Test ssh-keysign executable not being found"""

        with self.assertRaises(ValueError):
            await self._connect_keysign(keysign_dirs=())

    @asynctest
    async def test_explicit_keysign_not_found(self):
        """Test explicit ssh-keysign executable not being found"""

        with self.assertRaises(ValueError):
            await self._connect_keysign(client_host_keysign='xxx')

    @asynctest
    async def test_keysign_dir_not_present(self):
        """Test ssh-keysign executable not in a keysign dir"""

        with self.assertRaises(ValueError):
            await self._connect_keysign(keysign_dirs=('xxx',))


@patch_getnameinfo
class _TestHostBasedAsyncServerAuth(_TestHostBasedAuth):
    """Unit tests for host-based authentication with async server callbacks"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports async host-based auth"""

        return await cls.create_server(_AsyncHostBasedServer,
                                       known_client_hosts='known_hosts',
                                       trust_client_host=True)

    @asynctest
    async def test_mismatched_client_host(self):
        """Test mismatch of trusted client host"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               client_host='xxx', client_username='user')


class _TrustedHostServer(_HostBasedServer):
    """Server for testing which trusted client host is authorized"""

    def validate_host_based_user(self, username, client_host, client_username):
        """Return whether remote host and user is authorized for this user"""

        return client_host == 'host2' and client_username == 'user'


@patch_getnameinfo
class _TestHostBasedAuthTrustedHostChange(ServerTestCase):
    """Unit tests for changing the trusted client host between attempts"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which trusts client-provided host names"""

        with open('skey.pub') as f:
            skey_pub = f.read()

        with open('ckey.pub') as f:
            ckey_pub = f.read()

        known_client_hosts = asyncssh.import_known_hosts(
            f'host1 {skey_pub}host2 {ckey_pub}')

        return await cls.create_server(_TrustedHostServer,
                                       known_client_hosts=known_client_hosts,
                                       trust_client_host=True)

    @asynctest
    async def test_trusted_host(self):
        """Test authenticating with the key of the authorized host"""

        async with self.connect(username='user', client_host_keys='ckey',
                                client_host='host2', client_username='user'):
            pass

    @asynctest
    async def test_trusted_host_case(self):
        """Test a mixed-case trusted client host is lowercased"""

        async with self.connect(username='user', client_host_keys='ckey',
                                client_host='Host2', client_username='user'):
            pass

    @asynctest
    async def test_trusted_host_change(self):
        """Test trust in one host's key not carrying over to another host"""

        skey = asyncssh.read_private_key('skey')

        with patch('asyncssh.connection.SSHClientConnection',
                   _ChangingClientHostConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with self.connect(username='user',
                                        client_host_keys=[skey, skey],
                                        client_username='user'):
                    pass # pragma: no cover


@patch_getnameinfo
class _TestKeysignRSAHostBasedAuth(ServerTestCase):
    """Unit tests for host-based auth using ssh-keysign with an RSA key"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which only accepts RSA SHA-512 host keys"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts=(['skey.pub'], [], []),
            hostbased_signature_algs=['rsa-sha2-512'])

    @asynctest
    async def test_keysign_rsa_sha512(self):
        """Test ssh-keysign RSA signature using an algorithm besides the first"""

        _RecordAlgClientConnection.algs = []

        with patch('asyncio.create_subprocess_exec',
                   create_subprocess_exec_stub):
            with patch('asyncssh.connection.SSHClientConnection',
                       _RecordAlgClientConnection):
                async with self.connect(username='user',
                                        client_host_keysign='.',
                                        client_host_keys='skey.pub',
                                        client_username='user'):
                    pass

        self.assertEqual(_RecordAlgClientConnection.algs[-1],
                         b'rsa-sha2-512')


@patch_getnameinfo
class _TestLimitedHostBasedSignatureAlgs(ServerTestCase):
    """Unit tests for limited host key signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts',
            signature_algs=['ssh-rsa', 'rsa-sha2-512'], rdns_lookup=True)

    @asynctest
    async def test_mismatched_host_signature_algs(self):
        """Test mismatched host key signature algorithms"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_host_keys='skey',
                               client_username='user',
                               signature_algs=['rsa-sha2-256'])

    @asynctest
    async def test_host_key_alg_not_allowed(self):
        """Test host key algorithm not allowed by the server"""

        _BadAlgClientConnection.bad_alg = b'rsa-sha2-256'

        with patch('asyncssh.connection.SSHClientConnection',
                   _BadAlgClientConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with self.connect(username='ckey',
                                        client_host_keys='skey',
                                        client_username='user'):
                    pass # pragma: no cover

    @asynctest
    async def test_host_signature_alg_no_server_sig_algs(self):
        """Test SHA-1 host signature when server-sig-algs isn't sent"""

        def skip_ext_info(self):
            """Don't send extension information"""

            # pylint: disable=unused-argument

            return []

        with patch('asyncssh.connection.SSHConnection._get_extra_kex_algs',
                   skip_ext_info):
            try:
                async with self.connect(username='ckey',
                                        client_host_keys='skey',
                                        client_username='user',
                                        hostbased_signature_algs=['ssh-rsa']):
                    pass
            except UnsupportedAlgorithm: # pragma: no cover
                pass

    @asynctest
    async def test_host_signature_alg_fallback(self):
        """Test fall back to default host key signature algorithm"""

        try:
            async with self.connect(username='ckey', client_host_keys='skey',
                                    client_username='user',
                                    signature_algs=['rsa-sha2-256', 'ssh-rsa']):
                pass
        except UnsupportedAlgorithm: # pragma: no cover
            pass


@patch_getnameinfo
class _TestSplitHostBasedSignatureAlgs(ServerTestCase):
    """Unit tests for separate host-based signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based authentication"""

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts',
            pubkey_signature_algs=['rsa-sha2-512'],
            hostbased_signature_algs=['rsa-sha2-256'], rdns_lookup=True)

    @asynctest
    async def test_host_based_alg_not_in_server_sig_algs(self):
        """Test host-based auth with an alg not in server-sig-algs"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user'):
            pass

    @asynctest
    async def test_host_based_alg_order(self):
        """Test host-based algorithms tried in the configured order"""

        skey = asyncssh.read_private_key('skey')

        # The server only accepts rsa-sha2-256 for host-based auth,
        # but advertises only rsa-sha2-512 in server-sig-algs
        for client_algs, expected_algs in (
                (['rsa-sha2-512', 'rsa-sha2-256'],
                 [b'rsa-sha2-512', b'rsa-sha2-256']),
                (['rsa-sha2-256', 'rsa-sha2-512'],
                 [b'rsa-sha2-256'])):
            with self.subTest(client_algs=client_algs):
                _RecordAlgClientConnection.algs = []

                with patch('asyncssh.connection.SSHClientConnection',
                           _RecordAlgClientConnection):
                    async with self.connect(
                            username='user', client_host_keys=[skey],
                            client_username='user',
                            hostbased_signature_algs=client_algs):
                        pass

                self.assertEqual(_RecordAlgClientConnection.algs,
                                 expected_algs)

    @asynctest
    async def test_host_based_pubkey_alg_not_allowed(self):
        """Test host-based auth with only the public key alg allowed"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='user', client_host_keys='skey',
                               client_username='user',
                               hostbased_signature_algs=['rsa-sha2-512'])

    @asynctest
    async def test_host_based_signature_algs_override(self):
        """Test host-based algs taking precedence over signature_algs"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user',
                                signature_algs=['rsa-sha2-512'],
                                hostbased_signature_algs=['rsa-sha2-256']):
            pass


class _TestSplitPublicKeySignatureAlgs(ServerTestCase):
    """Unit tests for separate public key signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            pubkey_signature_algs=['rsa-sha2-512'],
            hostbased_signature_algs=['rsa-sha2-256'])

    @asynctest
    async def test_public_key_split_algs(self):
        """Test public key auth with separate host-based algs"""

        async with self.connect(username='ckey', client_keys='ckey',
                                agent_path=None,
                                hostbased_signature_algs=['rsa-sha2-256']):
            pass

    @asynctest
    async def test_public_key_hostbased_alg_not_allowed(self):
        """Test public key auth with only the host-based alg allowed"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey',
                               agent_path=None,
                               pubkey_signature_algs=['rsa-sha2-256'])


class _TestPublicKeyAuth(ServerTestCase):
    """Unit tests for public key authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys')

    @async_context_manager
    async def _connect_publickey(self, keylist, test_async=False):
        """Open a connection to test public key auth"""

        def client_factory():
            """Return an SSHClient to use to do public key auth"""

            cls = _AsyncPublicKeyClient if test_async else _PublicKeyClient
            return cls(keylist)

        conn, _ = await self.create_connection(client_factory, username='ckey',
                                               client_keys=None)

        return conn

    @also_async
    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port)

        self.assertEqual(auth_methods, ['publickey'])

    @asynctest
    async def test_encrypted_client_key(self):
        """Test public key auth with encrypted client key"""

        async with self.connect(username='ckey', client_keys='ckey_encrypted',
                                passphrase='passphrase'):
            pass

    @asynctest
    async def test_encrypted_client_key_callable(self):
        """Test public key auth with callable passphrase"""

        def _passphrase(filename):
            self.assertEqual(filename, 'ckey_encrypted')
            return 'passphrase'

        async with self.connect(username='ckey', client_keys='ckey_encrypted',
                                agent_path=None, passphrase=_passphrase):
            pass

    @asynctest
    async def test_encrypted_client_key_awaitable(self):
        """Test public key auth with awaitable passphrase"""

        async def _passphrase(filename):
            self.assertEqual(filename, 'ckey_encrypted')
            return 'passphrase'

        async with self.connect(username='ckey', client_keys='ckey_encrypted',
                                agent_path=None,passphrase=_passphrase):
            pass

    @asynctest
    async def test_encrypted_client_key_list_callable(self):
        """Test public key auth with callable passphrase"""

        def _passphrase(filename):
            self.assertEqual(filename, 'ckey_encrypted')
            return 'passphrase'

        async with self.connect(username='ckey',
                                client_keys=['ckey_encrypted'],
                                agent_path=None, passphrase=_passphrase):
            pass

    @asynctest
    async def test_encrypted_client_key_list_awaitable(self):
        """Test public key auth with awaitable passphrase"""

        async def _passphrase(filename):
            self.assertEqual(filename, 'ckey_encrypted')
            return 'passphrase'

        async with self.connect(username='ckey',
                                client_keys=['ckey_encrypted'],
                                agent_path=None, passphrase=_passphrase):
            pass

    @asynctest
    async def test_encrypted_client_key_callable_no_public(self):
        """Test callable passphrase on keys without a public key available"""

        def _passphrase(filename):
            self.assertEqual(filename, expected_filename)
            return 'passphrase'

        async def _async_passphrase(filename):
            return _passphrase(filename)

        ckey = asyncssh.read_private_key('ckey')

        for fmt in ('pkcs1-pem', 'pkcs8-pem', 'openssh'):
            keydata = ckey.export_private_key(fmt, passphrase='passphrase')

            with open('ckey_no_public', 'wb') as f:
                f.write(keydata)

            for client_key, expected_filename in (
                    ('ckey_no_public', 'ckey_no_public'), (keydata, '')):
                for passphrase in (_passphrase, _async_passphrase):
                    with self.subTest(format=fmt, filename=expected_filename,
                                      passphrase=passphrase.__name__):
                        async with self.connect(username='ckey',
                                                client_keys=[client_key],
                                                agent_path=None,
                                                passphrase=passphrase):
                            pass

    @asynctest
    async def test_encrypted_default_client_key_callable(self):
        """Test callable passphrase on default client keys"""

        def _passphrase(filename):
            self.assertEqual(os.path.basename(filename), 'id_rsa')
            return 'passphrase'

        async def _async_passphrase(filename):
            return _passphrase(filename)

        for passphrase in (_passphrase, _async_passphrase):
            with self.subTest(passphrase=passphrase.__name__):
                with patch('asyncssh.public_key._DEFAULT_KEY_FILES',
                           (('id_rsa', True),)):
                    async with self.connect(username='ckey', agent_path=None,
                                            passphrase=passphrase):
                        pass

    @asynctest
    async def test_encrypted_client_key_bad_passphrase(self):
        """Test wrong passphrase for encrypted client key"""

        with self.assertRaises(asyncssh.KeyEncryptionError):
            await self.connect(username='ckey', client_keys='ckey_encrypted',
                               agent_path=None, passphrase='xxx')

    @asynctest
    async def test_encrypted_client_key_missing_passphrase(self):
        """Test missing passphrase for encrypted client key"""

        with self.assertRaises(asyncssh.KeyImportError):
            await self.connect(username='ckey', client_keys='ckey_encrypted')

    @also_async
    @asynctest
    async def test_client_certs(self):
        """Test trusted client certificate via client_certs"""

        async with self.connect(username='ckey', client_keys='ckey',
                                client_certs='ckey-cert.pub'):
            pass

    @asynctest
    async def test_rsa_cert_legacy_alg(self):
        """Test RSA certificate with legacy algorithm and SHA-2 signature"""

        for sig_alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            with self.subTest(sig_alg=sig_alg):
                _BadAlgClientConnection.bad_alg = \
                    b'ssh-rsa-cert-v01@openssh.com'

                with patch('asyncssh.connection.SSHClientConnection',
                           _BadAlgClientConnection):
                    async with self.connect(username='ckey',
                                            client_keys='ckey',
                                            client_certs='ckey-cert.pub',
                                            signature_algs=[sig_alg]):
                        pass

    @asynctest
    async def test_sha1_public_key_auth_rejected(self):
        """Test SHA-1 RSA public key auth signature rejected by default"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey', client_keys='ckey',
                                    agent_path=None,
                                    signature_algs=['ssh-rsa']):
                pass # pragma: no cover

    @asynctest
    async def test_sha1_ca_signature_rejected(self):
        """Test SHA-1 RSA CA signature rejected by default"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name',
                                              principals=['ckey'],
                                              sig_alg='ssh-rsa')

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey',
                                    client_keys=[(key, cert)],
                                    agent_path=None):
                pass # pragma: no cover

    @asynctest
    async def test_legacy_rsa_cert_fallback(self):
        """Test falling back to the legacy RSA certificate algorithm"""

        _RecordAlgClientConnection.algs = []

        with patch('asyncssh.connection.SSHServerConnection',
                   _Pre78ServerConnection):
            with patch('asyncssh.connection.SSHClientConnection',
                       _RecordAlgClientConnection):
                async with self.connect(username='ckey', client_keys='ckey',
                                        client_certs='ckey-cert.pub',
                                        agent_path=None,
                                        signature_algs=['rsa-sha2-256']):
                    pass

        self.assertEqual(_RecordAlgClientConnection.algs,
                         [b'rsa-sha2-256-cert-v01@openssh.com',
                          b'ssh-rsa-cert-v01@openssh.com'])

    @asynctest
    async def test_mismatched_client_key_alg(self):
        """Test client key not matching the requested algorithm"""

        ckey = asyncssh.read_private_key('ckey')

        for alg, certs in ((b'rsa-sha2-512', ()),
                           (b'ecdsa-sha2-nistp256', ()),
                           (b'rsa-sha2-512-cert-v01@openssh.com',
                            'ckey-cert.pub'),
                           (b'ecdsa-sha2-nistp256-cert-v01@openssh.com',
                            'ckey-cert.pub')):
            with self.subTest(alg=alg):
                _BadAlgClientConnection.bad_alg = alg

                with patch('asyncssh.connection.SSHClientConnection',
                           _BadAlgClientConnection):
                    with self.assertRaises(asyncssh.PermissionDenied):
                        async with self.connect(
                                username='ckey', client_keys=[ckey],
                                client_certs=certs, agent_path=None,
                                signature_algs=['rsa-sha2-256']):
                            pass # pragma: no cover

    @asynctest
    async def test_invalid_client_key_signature(self):
        """Test client key signature which can't be decoded"""

        key = asyncssh.read_public_key('ckey.pub')

        self.assertFalse(_verify_auth_sig(
            key, b'rsa-sha2-256', [b'rsa-sha2-256'], b'', b''))

    @also_async
    @asynctest
    async def test_agent_auth(self):
        """Test connecting with ssh-agent authentication"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with self.connect(username='ckey'):
            pass

    @asynctest
    async def test_agent_auth_pubkey_settings(self):
        """Test ssh-agent auth with unbound and host-bound settings"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        for setting in ('unbound', 'host-bound'):
            with self.subTest(setting=setting):
                async with self.connect(username='ckey',
                                        public_key_auth=setting):
                    pass

        with self.assertRaises(ValueError):
            await self.connect(username='ckey', public_key_auth='xxx')

    @asynctest
    async def test_hostbound_auth(self):
        """Test host-bound public key auth settings"""

        for setting, hostbound in ((True, True), ('host-bound', True),
                                   ('unbound', False)):
            with self.subTest(setting=setting):
                async with self.connect(username='ckey', client_keys='ckey',
                                        agent_path=None,
                                        public_key_auth=setting) as conn:
                    self.assertEqual(
                        conn.get_pubkey_hostbound_key() is not None,
                        hostbound)

    @asynctest
    async def test_hostbound_auth_wrong_host_key(self):
        """Test host-bound public key auth with the wrong host key"""

        with patch('asyncssh.connection.SSHClientConnection.'
                   'get_pubkey_hostbound_key', return_value=b'xxx'):
            with self.assertRaises(asyncssh.ProtocolError):
                await self.connect(username='ckey', client_keys='ckey',
                                   agent_path=None)

    @asynctest
    async def test_agent_identities(self):
        """Test connecting with ssh-agent auth with specific identities"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        ckey = asyncssh.read_private_key('ckey')
        ckey.write_private_key('ckey.pem', 'pkcs8-pem')

        ckey_cert = asyncssh.read_certificate('ckey-cert.pub')
        ckey_ecdsa = asyncssh.read_public_key('ckey_ecdsa.pub')

        for pubkey in ('ckey-cert.pub', 'ckey_ecdsa.pub', 'ckey.pem',
                       ckey_cert, ckey_ecdsa, ckey_ecdsa.public_data):
            async with self.connect(username='ckey', agent_identities=pubkey):
                pass

    @asynctest
    async def test_agent_identities_config(self):
        """Test connecting with ssh-agent auth and IdentitiesOnly config"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        write_file('ckey_err', b'')

        write_file('config', 'IdentitiesOnly True\n'
                   'IdentityFile ckey-cert.pub\n'
                   'IdentityFile ckey_ecdsa.pub\n'
                   'IdentityFile ckey_err\n', 'w')

        async with self.connect(username='ckey', config='config'):
            pass

    @asynctest
    async def test_agent_identities_config_default_keys(self):
        """Test connecting with ssh-agent auth and default IdentitiesOnly"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        write_file('config', 'IdentitiesOnly True\n', 'w')

        async with self.connect(username='ckey', config='config'):
            pass

    @asynctest
    async def test_agent_identities_config_empty_client_keys(self):
        """Test IdentitiesOnly allowing default keys with empty client keys"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        write_file('config', 'IdentitiesOnly True\n', 'w')

        async with self.connect(username='ckey', config='config',
                                client_keys=[]):
            pass

        options = asyncssh.SSHClientConnectionOptions(
            config='config', client_keys=[], agent_path='agent')

        self.assertEqual(options.agent_path, 'agent')
        self.assertTrue(options.agent_identities)

    @asynctest
    async def test_agent_identities_config_none_usable(self):
        """Test ssh-agent keys aren't used when IdentitiesOnly matches none"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        ckey = asyncssh.read_private_key('ckey')
        ckey.write_private_key('ckey_encrypted.pem', 'pkcs8-pem',
                               passphrase='passphrase')

        for desc, config, home in (
                ('No default keys', '', 'xxx'),
                ('Encrypted key', 'IdentityFile ckey_encrypted.pem\n', '.'),
                ('No identity file', 'IdentityFile none\n', '.')):
            with self.subTest(desc):
                write_file('config', 'IdentitiesOnly True\n' + config, 'w')

                with patch.dict(os.environ, HOME=home, USERPROFILE=home):
                    with self.assertRaises(asyncssh.PermissionDenied):
                        async with self.connect(
                                username='ckey', config='config',
                                known_hosts='.ssh/known_hosts'):
                            pass # pragma: no cover

    @asynctest
    async def test_agent_signature_algs(self):
        """Test ssh-agent keys with specific signature algorithms"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        for alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            async with self.connect(username='ckey', signature_algs=[alg]):
                pass

    @asynctest
    async def test_agent_auth_failure(self):
        """Test failure connecting with ssh-agent authentication"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        with patch.dict(os.environ, HOME='xxx'):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='ckey', agent_path='xxx',
                                   known_hosts='.ssh/known_hosts')

    @asynctest
    async def test_agent_auth_unset(self):
        """Test connecting with no local keys and no ssh-agent configured"""

        with patch.dict(os.environ, HOME='xxx', USERPROFILE='xxx',
                        SSH_AUTH_SOCK=''):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='ckey',
                                   known_hosts='.ssh/known_hosts')

    @asynctest
    async def test_agent_disabled(self):
        """Test an ssh-agent isn't contacted when it is disabled"""

        write_file('config', 'IdentityAgent none\n', 'w')

        for desc, kwargs, opened in (
                ('Default agent', {}, True),
                ('Agent path of None', {'agent_path': None}, False),
                ('Identity agent of none', {'config': 'config'}, False)):
            with self.subTest(desc):
                with patch.dict(os.environ, HOME='xxx', USERPROFILE='xxx',
                                SSH_AUTH_SOCK=''), \
                        patch('asyncssh.agent.open_agent',
                              side_effect=OSError) as open_agent:
                    with self.assertRaises(asyncssh.PermissionDenied):
                        await self.connect(username='ckey',
                                           known_hosts='.ssh/known_hosts',
                                           **kwargs)

                self.assertEqual(open_agent.called, opened)

    @also_async
    @asynctest
    async def test_public_key_auth(self):
        """Test connecting with public key authentication"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass

    @asynctest
    async def test_public_key_alg_order(self):
        """Test public key algorithm chosen in the configured order"""

        ckey = asyncssh.read_private_key('ckey')

        for client_algs in (['rsa-sha2-512', 'rsa-sha2-256'],
                            ['rsa-sha2-256', 'rsa-sha2-512']):
            with self.subTest(client_algs=client_algs):
                _RecordAlgClientConnection.algs = []

                with patch('asyncssh.connection.SSHClientConnection',
                           _RecordAlgClientConnection):
                    async with self.connect(
                            username='ckey', client_keys=[ckey],
                            agent_path=None,
                            pubkey_signature_algs=client_algs):
                        pass

                self.assertEqual(_RecordAlgClientConnection.algs,
                                 [client_algs[0].encode('ascii')])

    @unittest.skipUnless(hasattr(asyncio, 'eager_task_factory'),
                         'Eager task factory not available')
    @asynctest # pragma: cover py312 and later
    async def test_public_key_auth_after_disabled_gss_eager(self):
        """Test eager public key authentication after skipping GSS methods"""

        loop = asyncio.get_running_loop()
        task_factory = loop.get_task_factory()

        try:
            for eager in (False, True):
                loop.set_task_factory(asyncio.eager_task_factory
                                      if eager else None)

                for methods in ([], [b'gssapi-keyex'], [b'gssapi-with-mic'],
                                [b'gssapi-keyex', b'gssapi-with-mic']):
                    with self.subTest(eager=eager, methods=methods):
                        with patch('asyncssh.connection.'
                                   'get_supported_server_auth_methods',
                                   return_value=methods + [b'publickey']):
                            async with self.connect(
                                    username='ckey', client_keys='ckey',
                                    agent_path=None, gss_kex=False,
                                    gss_auth=False, connect_timeout=10):
                                pass
        finally:
            loop.set_task_factory(task_factory)

    @asynctest
    async def test_public_key_auth_disabled(self):
        """Test connecting with public key authentication disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey',
                               public_key_auth=False)

    @asynctest
    async def test_public_key_auth_not_preferred(self):
        """Test public key authentication not being in preferred auth list"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey',
                               preferred_auth='password')

    @asynctest
    async def test_public_key_signature_algs(self):
        """Test public key authentication with specific signature algorithms"""

        for alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            async with self.connect(username='ckey', agent_path=None,
                                    client_keys='ckey', signature_algs=[alg]):
                pass

    @asynctest
    async def test_shared_client_key_signature_alg(self):
        """Test that signing doesn't change a shared client key"""

        ckey = asyncssh.load_keypairs('ckey')[0]
        sig_algorithm = ckey.sig_algorithm

        for alg in ('rsa-sha2-256', 'rsa-sha2-512'):
            async with self.connect(username='ckey', agent_path=None,
                                    client_keys=[ckey], signature_algs=[alg]):
                self.assertEqual(ckey.sig_algorithm, sig_algorithm)

    @asynctest
    async def test_no_server_signature_algs(self):
        """Test a server which doesn't advertise signature algorithms"""

        def skip_ext_info(self):
            """Don't send extension information"""

            # pylint: disable=unused-argument

            return []

        ckey = asyncssh.read_private_key('ckey')
        _RecordAlgClientConnection.algs = []

        # Without server-sig-algs, the first allowed algorithm is tried
        with patch('asyncssh.connection.SSHConnection._get_extra_kex_algs',
                   skip_ext_info):
            with patch('asyncssh.connection.SSHClientConnection',
                       _RecordAlgClientConnection):
                async with self.connect(username='ckey', client_keys=[ckey],
                                        agent_path=None):
                    pass

        self.assertEqual(_RecordAlgClientConnection.algs, [b'rsa-sha2-256'])

    @asynctest
    async def test_empty_server_signature_algs(self):
        """Test a server which sends an empty server-sig-algs list"""

        ckey = asyncssh.read_private_key('ckey')
        _RecordAlgClientConnection.algs = []

        with patch('asyncssh.connection._get_server_sig_algs',
                   return_value=[]):
            with patch('asyncssh.connection.SSHClientConnection',
                       _RecordAlgClientConnection):
                async with self.connect(username='ckey', client_keys=[ckey],
                                        agent_path=None):
                    pass

        self.assertEqual(_RecordAlgClientConnection.algs, [b'rsa-sha2-256'])

    @asynctest
    async def test_default_public_key_auth(self):
        """Test connecting with default public key authentication"""

        async with self.connect(username='ckey', agent_path=None):
            pass

    @asynctest
    async def test_invalid_default_key(self):
        """Test connecting with invalid default client key"""

        key_path = os.path.join('.ssh', 'id_dsa')
        with open(key_path, 'w') as f:
            f.write('-----XXX-----')

        with self.assertRaises(asyncssh.KeyImportError):
            await self.connect(username='ckey', agent_path=None)

        os.remove(key_path)

    @asynctest
    async def test_client_key_bytes(self):
        """Test client key passed in as bytes"""

        with open('ckey', 'rb') as f:
            ckey = f.read()

        async with self.connect(username='ckey', client_keys=[ckey]):
            pass

    @asynctest
    async def test_client_key_sshkey(self):
        """Test client key passed in as an SSHKey"""

        ckey = asyncssh.read_private_key('ckey')

        async with self.connect(username='ckey', client_keys=[ckey]):
            pass

    @asynctest
    async def test_client_key_keypairs(self):
        """Test client keys passed in as a list of SSHKeyPairs"""

        keys = asyncssh.load_keypairs('ckey')

        async with self.connect(username='ckey', client_keys=keys):
            pass

    @asynctest
    async def test_client_key_agent_keypairs(self):
        """Test client keys passed in as a list of SSHAgentKeyPairs"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with asyncssh.connect_agent() as agent:
            for key in await agent.get_keys():
                async with self.connect(username='ckey', client_keys=[key]):
                    pass

    @asynctest
    async def test_keypair_with_replaced_cert(self):
        """Test connecting with a keypair with replaced cert"""

        ckey = asyncssh.load_keypairs(['ckey'])[0]

        async with self.connect(username='ckey',
                                client_keys=[(ckey, 'ckey-cert.pub')]):
            pass

    @asynctest
    async def test_agent_keypair_with_replaced_cert(self):
        """Test connecting with an agent key with replaced cert"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with asyncssh.connect_agent() as agent:
            ckey = (await agent.get_keys())[2]

            async with self.connect(username='ckey',
                                    client_keys=[(ckey, 'ckey-cert.pub')]):
                pass

    @also_async
    @asynctest
    async def test_untrusted_client_key(self):
        """Test untrusted client key"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='skey',
                               agent_path=None)

    @also_async
    @asynctest
    async def test_missing_cert(self):
        """Test missing client certificate"""

        with self.assertRaises(OSError):
            await self.connect(username='ckey', client_keys=[('ckey', 'xxx')])

    @also_async
    @asynctest
    async def test_expired_cert(self):
        """Test expired certificate"""

        ckey = asyncssh.read_private_key('ckey')
        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, skey, ckey, ['ckey'],
                                valid_before=1)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[(skey, cert)],
                               agent_path=None)

    @asynctest
    async def test_allowed_address(self):
        """Test allowed address in certificate"""

        ckey = asyncssh.read_private_key('ckey')
        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, skey, ckey, ['ckey'],
                                options={'source-address':
                                         String('0.0.0.0/0,::/0')})

        async with self.connect(username='ckey', client_keys=[(skey, cert)]):
            pass

    @asynctest
    async def test_disallowed_address(self):
        """Test disallowed address in certificate"""

        ckey = asyncssh.read_private_key('ckey')
        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, skey, ckey, ['ckey'],
                                options={'source-address': String('0.0.0.0')})

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[(skey, cert)],
                               agent_path=None)

    @also_async
    @asynctest
    async def test_untrusted_ca(self):
        """Test untrusted CA"""

        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, skey, skey, ['skey'])

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[(skey, cert)],
                               agent_path=None)

    @also_async
    @asynctest
    async def test_mismatched_ca(self):
        """Test mismatched CA"""

        ckey = asyncssh.read_private_key('ckey')
        skey = asyncssh.read_private_key('skey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, skey, skey, ['skey'])

        with self.assertRaises(ValueError):
            await self.connect(username='ckey', client_keys=[(ckey, cert)])

    @asynctest
    async def test_callback(self):
        """Test connecting with public key authentication using callback"""

        async with self._connect_publickey(['ckey'], test_async=True):
            pass

    @asynctest
    async def test_callback_sshkeypair(self):
        """Test client key passed in as an SSHKeyPair by callback"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with asyncssh.connect_agent() as agent:
            keylist = await agent.get_keys()

            async with self._connect_publickey(keylist):
                pass

    @asynctest
    async def test_callback_untrusted_client_key(self):
        """Test failure connecting with public key authentication callback"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_publickey(['skey'])

    @also_async
    @asynctest
    async def test_unknown_auth(self):
        """Test server returning an unknown auth method before public key"""

        with patch('asyncssh.connection.SSHClientConnection',
                   _UnknownAuthClientConnection):
            async with self.connect(username='ckey', client_keys='ckey',
                                    agent_path=None):
                pass

    @also_async
    @asynctest
    async def test_disabled_trivial_public_key_auth(self):
        """Test disabling trivial auth with public key authentication"""

        async with self.connect(username='ckey', agent_path=None,
                                disable_trivial_auth=True):
            pass


@add_async_tests(_TestPublicKeyAuth)
class _TestPublicKeyAsyncServerAuth(ServerTestCase):
    """Unit tests for public key authentication with async server callbacks"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports async public key auth"""

        def server_factory():
            """Return an SSH server which trusts specific client keys"""

            return _AsyncPublicKeyServer(client_keys=['ckey.pub',
                                                      'ckey_ecdsa.pub'])

        return await cls.create_server(server_factory)


class _TestLimitedPublicKeySignatureAlgs(ServerTestCase):
    """Unit tests for limited public key signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            signature_algs=['ssh-rsa', 'rsa-sha2-512'])

    @asynctest
    async def test_mismatched_client_signature_algs(self):
        """Test mismatched client key signature algorithms"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='ckey',
                               signature_algs=['rsa-sha2-256'])

    @asynctest
    async def test_client_key_alg_not_allowed(self):
        """Test client key algorithm not allowed by the server"""

        _BadAlgClientConnection.bad_alg = b'rsa-sha2-256'

        with patch('asyncssh.connection.SSHClientConnection',
                   _BadAlgClientConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with self.connect(username='ckey', client_keys='ckey',
                                        agent_path=None):
                    pass # pragma: no cover


class _TestCertOnlySignatureAlgs(ServerTestCase):
    """Unit tests for a server only accepting RSA certificates"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            signature_algs=['rsa-sha2-256-cert-v01@openssh.com'])

    @asynctest
    async def test_plain_key_rejected(self):
        """Test plain key rejected when only certificates are allowed"""

        ckey = asyncssh.read_private_key('ckey')

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey', client_keys=[ckey],
                                    agent_path=None):
                pass # pragma: no cover

    @asynctest
    async def test_cert_accepted(self):
        """Test certificate accepted when only certificates are allowed"""

        _RecordAlgClientConnection.algs = []

        with patch('asyncssh.connection.SSHClientConnection',
                   _RecordAlgClientConnection):
            async with self.connect(username='ckey', client_keys='ckey',
                                    client_certs='ckey-cert.pub',
                                    agent_path=None):
                pass

        self.assertEqual(_RecordAlgClientConnection.algs,
                         [b'rsa-sha2-256-cert-v01@openssh.com'])

    @asynctest
    async def test_client_cert_only(self):
        """Test client only allowing certificates"""

        ckey = asyncssh.read_private_key('ckey')

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(
                    username='ckey', client_keys=[ckey], agent_path=None,
                    signature_algs=['rsa-sha2-256-cert-v01@openssh.com']):
                pass # pragma: no cover

        async with self.connect(
                username='ckey', client_keys='ckey',
                client_certs='ckey-cert.pub', agent_path=None,
                signature_algs=['rsa-sha2-256-cert-v01@openssh.com']):
            pass


class _TestLegacyRSACertSignatureAlgs(ServerTestCase):
    """Unit tests for receiving the legacy RSA certificate algorithm"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            signature_algs=['rsa-sha2-256-cert-v01@openssh.com',
                            'rsa-sha2-512'])

    @asynctest
    async def test_legacy_rsa_cert_alg(self):
        """Test legacy RSA cert algorithm with an allowed SHA-2 signature"""

        _BadAlgClientConnection.bad_alg = b'ssh-rsa-cert-v01@openssh.com'

        with patch('asyncssh.connection.SSHClientConnection',
                   _BadAlgClientConnection):
            async with self.connect(username='ckey', client_keys='ckey',
                                    client_certs='ckey-cert.pub',
                                    agent_path=None,
                                    signature_algs=['rsa-sha2-256']):
                pass

    @asynctest
    async def test_legacy_rsa_cert_alg_not_allowed(self):
        """Test legacy RSA cert algorithm with a disallowed signature"""

        _BadAlgClientConnection.bad_alg = b'ssh-rsa-cert-v01@openssh.com'

        with patch('asyncssh.connection.SSHClientConnection',
                   _BadAlgClientConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with self.connect(username='ckey', client_keys='ckey',
                                        client_certs='ckey-cert.pub',
                                        agent_path=None,
                                        signature_algs=['rsa-sha2-512']):
                    pass # pragma: no cover


class _TestCASignatureAlgs(ServerTestCase):
    """Unit tests for a server only accepting SHA-1 RSA CA signatures"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            ca_signature_algs=['ssh-rsa'])

    @asynctest
    async def test_ca_signature_alg(self):
        """Test client certificate with an allowed CA signature algorithm"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name',
                                              principals=['ckey'],
                                              sig_alg='ssh-rsa')

        async with self.connect(username='ckey', client_keys=[(key, cert)],
                                agent_path=None):
            pass

    @asynctest
    async def test_ca_signature_alg_not_allowed(self):
        """Test client certificate with a disallowed CA signature algorithm"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name',
                                              principals=['ckey'])

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey',
                                    client_keys=[(key, cert)],
                                    agent_path=None):
                pass # pragma: no cover


class _TestMatchPublicKeyAlgs(ServerTestCase):
    """Unit tests for per-user public key and CA signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with per-user signature algorithms"""

        with open('server_config', 'w') as f:
            f.write('Match user ckey\n'
                    '  PubkeyAcceptedAlgorithms rsa-sha2-512\n'
                    '  CASignatureAlgorithms ssh-rsa\n')

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            config='server_config')

    @asynctest
    async def test_match_pubkey_alg(self):
        """Test public key auth with a per-user allowed algorithm"""

        async with self.connect(username='ckey', client_keys='ckey',
                                agent_path=None,
                                pubkey_signature_algs=['rsa-sha2-512']):
            pass

    @asynctest
    async def test_match_pubkey_alg_not_allowed(self):
        """Test public key auth with a per-user disallowed algorithm"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey', client_keys='ckey',
                                    agent_path=None,
                                    pubkey_signature_algs=['rsa-sha2-256']):
                pass # pragma: no cover

    @asynctest
    async def test_match_ca_signature_alg_not_allowed(self):
        """Test client certificate with a per-user disallowed CA sig alg"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name',
                                              principals=['ckey'])

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey',
                                    client_keys=[(key, cert)],
                                    agent_path=None):
                pass # pragma: no cover


@patch_getnameinfo
class _TestMatchHostBasedAlgs(ServerTestCase):
    """Unit tests for per-user host-based signature algorithms"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with per-user host-based algorithms"""

        with open('server_config', 'w') as f:
            f.write('Match user user\n'
                    '  HostbasedAcceptedAlgorithms rsa-sha2-512\n')

        return await cls.create_server(
            _HostBasedServer, known_client_hosts='known_hosts',
            config='server_config')

    @asynctest
    async def test_match_host_based_alg(self):
        """Test host-based auth with a per-user allowed algorithm"""

        async with self.connect(username='user', client_host_keys='skey',
                                client_username='user',
                                hostbased_signature_algs=['rsa-sha2-512']):
            pass

    @asynctest
    async def test_match_host_based_alg_not_allowed(self):
        """Test host-based auth with a per-user disallowed algorithm"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(
                    username='user', client_host_keys='skey',
                    client_username='user',
                    hostbased_signature_algs=['rsa-sha2-256']):
                pass # pragma: no cover


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestMatchGSSAuthDisabled(ServerTestCase):
    """Unit tests for GSS authentication disabled for a user"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with GSS auth disabled for a user"""

        with open('server_config', 'w') as f:
            f.write('Match user user\n'
                    '  GSSAPIAuthentication no\n')

        return await cls.create_server(gss_host='1', config='server_config')

    @asynctest
    async def test_match_gss_kex_auth_disabled(self):
        """Test GSS key exchange auth disabled for a user"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(kex_algs=['gss-gex-sha256'],
                                    username='user', gss_host='1',
                                    preferred_auth='gssapi-keyex'):
                pass # pragma: no cover

    @asynctest
    async def test_match_gss_mic_auth_disabled(self):
        """Test GSS MIC auth disabled for a user"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                    username='user', gss_host='1',
                                    preferred_auth='gssapi-with-mic'):
                pass # pragma: no cover


@unittest.skipUnless(gss_available, 'GSS not available')
@patch_gss
class _TestMatchGSSAuthEnabled(ServerTestCase):
    """Unit tests for GSS authentication enabled only for a user"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with GSS auth enabled only for a user"""

        with open('server_config', 'w') as f:
            f.write('GSSAPIAuthentication no\n'
                    'Match user user\n'
                    '  GSSAPIAuthentication yes\n')

        return await cls.create_server(gss_host='1', config='server_config')

    @asynctest
    async def test_match_gss_kex_auth_enabled(self):
        """Test GSS key exchange auth enabled for a user"""

        async with self.connect(kex_algs=['gss-gex-sha256'], username='user',
                                gss_host='1', preferred_auth='gssapi-keyex'):
            pass

    @asynctest
    async def test_match_gss_kex_auth_without_gss_kex(self):
        """Test GSS key exchange auth unavailable without GSS kex"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                    username='user', gss_host='1',
                                    preferred_auth='gssapi-keyex'):
                pass # pragma: no cover

    @asynctest
    async def test_match_gss_mic_auth_enabled(self):
        """Test GSS MIC auth enabled for a user"""

        async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                username='user', gss_host='1',
                                preferred_auth='gssapi-with-mic'):
            pass

    @asynctest
    async def test_match_gss_auth_other_user(self):
        """Test GSS auth disabled for a user not matched"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(kex_algs=['ecdh-sha2-nistp256'],
                                    username='other', gss_host='1',
                                    preferred_auth='gssapi-with-mic'):
                pass # pragma: no cover


class _TestSetAuthorizedKeys(ServerTestCase):
    """Unit tests for public key authentication with set_authorized_keys"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        def server_factory():
            """Return an SSH server which calls set_authorized_keys"""

            return _PublicKeyServer(authorized_keys='authorized_keys')

        return await cls.create_server(server_factory)

    @asynctest
    async def test_set_authorized_keys(self):
        """Test set_authorized_keys method on server"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass

    @asynctest
    async def test_cert_principals(self):
        """Test certificate principals check"""

        ckey = asyncssh.read_private_key('ckey')

        cert = make_certificate('ssh-rsa-cert-v01@openssh.com',
                                CERT_TYPE_USER, ckey, ckey, ['ckey'])

        async with self.connect(username='ckey', client_keys=[(ckey, cert)]):
            pass


class _CheckCertPrincipals:
    """Common code for testing user certificate principals"""

    # pylint: disable=no-member

    connect: Any
    assertRaises: Any

    async def _connect_cert(self, principals):
        """Connect using a user certificate with the given principals"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name',
                                              principals=principals)

        return await self.connect(username='ckey', client_keys=[(key, cert)],
                                  agent_path=None)

    @asynctest
    async def test_cert_principal(self):
        """Test user certificate with a matching principal"""

        async with await self._connect_cert(['ckey']):
            pass

    @asynctest
    async def test_cert_no_principals(self):
        """Test user certificate with no principals being rejected"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with await self._connect_cert(()):
                pass # pragma: no cover


class _TestCertAuthorityPrincipals(_CheckCertPrincipals, ServerTestCase):
    """Unit tests for cert-authority without a principals option"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a cert-authority entry"""

        def server_factory():
            """Return an SSH server with a cert-authority entry"""

            with open('ckey.pub') as f:
                authorized_keys = asyncssh.import_authorized_keys(
                    'cert-authority ' + f.read())

            return _PublicKeyServer(authorized_keys=authorized_keys)

        return await cls.create_server(server_factory)


class _TestCertAuthorityCommand(ServerTestCase):
    """Unit tests for cert-authority with a command option"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a command in a cert-authority entry"""

        def server_factory():
            """Return an SSH server with a command in a cert-authority entry"""

            with open('ckey.pub') as f:
                authorized_keys = asyncssh.import_authorized_keys(
                    'cert-authority,command="allowed" ' + f.read())

            return _PublicKeyServer(authorized_keys=authorized_keys)

        return await cls.create_server(server_factory)

    async def _connect_cert(self, force_command):
        """Connect using a user certificate with the given forced command"""

        ckey = asyncssh.read_private_key('ckey')
        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = ckey.generate_user_certificate(key, 'name', principals=['ckey'],
                                              force_command=force_command)

        return await self.connect(username='ckey', client_keys=[(key, cert)],
                                  agent_path=None)

    @asynctest
    async def test_command_match(self):
        """Test certificate with an identical or no forced command"""

        for force_command in (None, 'allowed'):
            with self.subTest(force_command=force_command):
                async with await self._connect_cert(force_command):
                    pass

    @asynctest
    async def test_command_mismatch(self):
        """Test certificate with a different forced command being rejected"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with await self._connect_cert('other'):
                pass # pragma: no cover


class _TestValidateCAKeyPrincipals(_CheckCertPrincipals, ServerTestCase):
    """Unit tests for user certificate principals with validate_ca_key"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which validates CA keys"""

        def server_factory():
            """Return an SSH server which validates CA keys"""

            return _PublicKeyServer(client_keys=['ckey.pub'])

        return await cls.create_server(server_factory)


class _TestPreloadedAuthorizedKeys(ServerTestCase):
    """Unit tests for authentication with pre-loaded authorized keys"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        def server_factory():
            """Return an SSH server which calls set_authorized_keys"""

            authorized_keys = asyncssh.read_authorized_keys('authorized_keys')
            return _PublicKeyServer(authorized_keys=authorized_keys)

        return await cls.create_server(server_factory)

    @asynctest
    async def test_pre_loaded_authorized_keys(self):
        """Test pre-loaded authorized keys file"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass


class _TestPreloadedAuthorizedKeysFileList(ServerTestCase):
    """Unit tests with pre-loaded authorized keys file list"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        def server_factory():
            """Return an SSH server which calls set_authorized_keys"""

            authorized_keys = asyncssh.read_authorized_keys(['authorized_keys'])
            return _PublicKeyServer(authorized_keys=authorized_keys)

        return await cls.create_server(server_factory)

    @asynctest
    async def test_pre_loaded_authorized_keys(self):
        """Test pre-loaded authorized keys file list"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass


class _TestAuthorizedKeysFileUserToken(ServerTestCase):
    """Unit tests for a server config AuthorizedKeysFile with %u"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a per-user AuthorizedKeysFile"""

        os.mkdir('user_keys')
        os.mkdir(os.path.join('user_keys', 'ckey'))
        shutil.copy('authorized_keys',
                    os.path.join('user_keys', 'ckey', 'authorized_keys'))

        keys_path = Path('user_keys').resolve().as_posix()

        with open('server_config', 'w') as f:
            f.write(f'AuthorizedKeysFile {keys_path}/%u/authorized_keys\n')

        return await cls.create_server(Server, config='server_config')

    @asynctest
    async def test_user_token(self):
        """Test public key auth with a per-user AuthorizedKeysFile"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestX509Auth(ServerTestCase):
    """Unit tests for X.509 certificate authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys_x509')

    @asynctest
    async def test_x509_self(self):
        """Test connecting with X.509 self-signed certificate"""

        async with self.connect(username='ckey',
                                client_keys=['ckey_x509_self']):
            pass

    @asynctest
    async def test_mismatched_x509_alg(self):
        """Test X.509 certificate not matching the requested algorithm"""

        _BadAlgClientConnection.bad_alg = b'x509v3-rsa2048-sha256'

        with patch('asyncssh.connection.SSHClientConnection',
                   _BadAlgClientConnection):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with self.connect(username='ckey',
                                        client_keys=['ckey_x509_self']):
                    pass # pragma: no cover

    @asynctest
    async def test_x509_chain(self):
        """Test connecting with X.509 certificate chain"""

        async with self.connect(username='ckey',
                                client_keys=['ckey_x509_chain']):
            pass

    @asynctest
    async def test_keypair_with_x509_cert(self):
        """Test connecting with a keypair with replaced X.509 cert"""

        ckey = asyncssh.load_keypairs(['ckey'])[0]

        async with self.connect(username='ckey',
                                client_keys=[(ckey, 'ckey_x509_chain')]):
            pass

    @asynctest
    async def test_agent_keypair_with_x509_cert(self):
        """Test connecting with an agent key with replaced X.509 cert"""

        if not self.agent_available(): # pragma: no cover
            self.skipTest('ssh-agent not available')

        async with asyncssh.connect_agent() as agent:
            ckey = (await agent.get_keys())[2]

            async with self.connect(username='ckey',
                                    client_keys=[(ckey, 'ckey_x509_chain')]):
                pass

    @asynctest
    async def test_x509_incomplete_chain(self):
        """Test connecting with incomplete X.509 certificate chain"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[('ckey_x509_chain',
                                             'ckey_x509_partial.pem')])

    @asynctest
    async def test_x509_untrusted_cert(self):
        """Test connecting with untrusted X.509 certificate chain"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=['skey_x509_chain'])

    @asynctest
    async def test_disabled_trivial_x509_auth(self):
        """Test disabling trivial auth with X.509 certificate authentication"""

        async with self.connect(username='ckey',
                                client_keys=['ckey_x509_self'],
                                disable_trivial_auth=True):
            pass


@unittest.skipUnless(x509_available and mldsa_available,
                     'X.509 ML-DSA not available')
class _TestX509MLDSAAuth(ServerTestCase):
    """Unit tests for ML-DSA X.509 user and host certificates"""

    _client_keys: Any

    @classmethod
    async def start_server(cls):
        """Start an SSH server with an ML-DSA X.509 host certificate"""

        ca_key = asyncssh.generate_private_key('ssh-mldsa-65')
        ca_cert = ca_key.generate_x509_ca_certificate(ca_key, 'OU=mldsa root')
        ca_cert.write_certificate('mldsa_root.pem', 'pem')

        cls._client_keys = {}

        for alg in ('ssh-mldsa-44', 'ssh-mldsa-65', 'ssh-mldsa-87'):
            key = asyncssh.generate_private_key(alg)
            cert = ca_key.generate_x509_user_certificate(
                key, 'OU=mldsa user', 'OU=mldsa root', principals=['ckey'])

            cls._client_keys[alg] = (key, cert)

        skey = asyncssh.generate_private_key('ssh-mldsa-44')
        skey_cert = ca_key.generate_x509_host_certificate(
            skey, 'OU=mldsa host', 'OU=mldsa root', principals=['127.0.0.1'])

        with open('authorized_keys_x509_mldsa', 'w') as f:
            f.write('cert-authority,principals="ckey" ' +
                    ca_cert.export_certificate().decode('ascii'))

        # X.509 ML-DSA signature algorithms are disabled by default
        return await cls.create_server(
            _PublicKeyServer, server_host_keys=[(skey, skey_cert)],
            authorized_client_keys='authorized_keys_x509_mldsa',
            pubkey_signature_algs='+x509v3-mldsa-44,x509v3-mldsa-65,'
                                  'x509v3-mldsa-87')

    @asynctest
    async def test_mldsa_x509_auth(self):
        """Test ML-DSA X.509 user and host certificate authentication"""

        for alg, (key, cert) in self._client_keys.items():
            x509_alg = 'x509v3-' + alg[4:]

            # Limiting the algorithms to their X.509 versions makes
            # success here mean both X.509 signatures were verified

            with self.subTest(alg=x509_alg):
                async with self.connect(
                        username='ckey', client_keys=[(key, cert)],
                        known_hosts=([], [], [], ['mldsa_root.pem'],
                                     [], [], []),
                        server_host_key_algs=['x509v3-mldsa-44'],
                        pubkey_signature_algs=[x509_alg]):
                    pass

    @asynctest
    async def test_mldsa_x509_untrusted_host(self):
        """Test ML-DSA X.509 host certificate from an untrusted CA"""

        key, cert = self._client_keys['ssh-mldsa-44']

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(username='ckey', client_keys=[(key, cert)],
                               known_hosts=([], [], [], [], [], [], []),
                               server_host_key_algs=['x509v3-mldsa-44'])

    @asynctest
    async def test_mldsa_x509_untrusted_user(self):
        """Test ML-DSA X.509 user certificate from an untrusted CA"""

        key = asyncssh.generate_private_key('ssh-mldsa-44')
        cert = key.generate_x509_user_certificate(key, 'OU=mldsa user',
                                                  principals=['ckey'])

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[(key, cert)],
                               known_hosts=([], [], [], ['mldsa_root.pem'],
                                            [], [], []),
                               server_host_key_algs=['x509v3-mldsa-44'])


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestX509AuthDisabled(ServerTestCase):
    """Unit tests for disabled X.509 certificate authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which doesn't support X.509 authentication"""

        return await cls.create_server(
            _PublicKeyServer, x509_trusted_certs=None,
            authorized_client_keys='authorized_keys')

    @asynctest
    async def test_failed_x509_auth(self):
        """Test connect failure with X.509 certificate"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=['ckey_x509_self'],
                               signature_algs=['x509v3-ssh-rsa'])

    @asynctest
    async def test_non_x509(self):
        """Test connecting without an X.509 certificate"""

        async with self.connect(username='ckey', client_keys=['ckey']):
            pass


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestX509Subject(ServerTestCase):
    """Unit tests for X.509 certificate authentication by subject name"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        authorized_keys = asyncssh.import_authorized_keys(
            'x509v3-ssh-rsa subject=OU=name\n')

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys=authorized_keys,
            x509_trusted_certs=['ckey_x509_self.pub'])

    @asynctest
    async def test_x509_subject(self):
        """Test authenticating X.509 certificate by subject name"""

        async with self.connect(username='ckey',
                                client_keys=['ckey_x509_self']):
            pass


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestX509Untrusted(ServerTestCase):
    """Unit tests for X.509 authentication with no trusted certificates"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        return await cls.create_server(_PublicKeyServer,
                                       authorized_client_keys=None)

    @asynctest
    async def test_x509_untrusted(self):
        """Test untrusted X.509 self-signed certificate"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=['ckey_x509_self'])


@unittest.skipUnless(x509_available, 'X.509 not available')
@patch_getnameinfo
class _TestX509KnownClientHosts(ServerTestCase):
    """Unit tests for X.509 certificates trusted in known client hosts"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports host-based and X.509 auth"""

        with open('ckey_x509_self.pub') as f:
            known_client_hosts = asyncssh.import_known_hosts('* ' + f.read())

        authorized_keys = asyncssh.import_authorized_keys(
            'x509v3-ssh-rsa subject=OU=name\n')

        return await cls.create_server(
            _HostBasedServer, known_client_hosts=known_client_hosts,
            authorized_client_keys=authorized_keys, x509_trusted_certs=[])

    @asynctest
    async def test_known_client_host_cert_not_trusted_for_user(self):
        """Test known client host X.509 cert isn't trusted for user auth"""

        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(username='ckey', client_host_keys='skey',
                                    client_username='user',
                                    client_keys=['ckey_x509_self']):
                pass # pragma: no cover


@unittest.skipUnless(x509_available, 'X.509 not available')
class _TestX509Disabled(ServerTestCase):
    """Unit tests for X.509 authentication with server support disabled"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with X.509 authentication disabled"""

        return await cls.create_server(_PublicKeyServer, x509_purposes=None)

    @asynctest
    async def test_x509_disabled(self):
        """Test X.509 client certificate with server support disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys='skey_x509_self')


class _BadPasswordClient(asyncssh.SSHClient):
    """Test client which keeps sending a bad password"""

    def __init__(self):
        self.attempts = 0

    def password_auth_requested(self):
        """Return a bad password, stopping after 10 attempts"""

        self.attempts += 1
        return 'bad' if self.attempts <= 10 else None


class _TestMaxAuthTries(ServerTestCase):
    """Unit tests for limiting failed authentication attempts"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which allows one failed auth attempt"""

        return await cls.create_server(_PasswordServer, max_auth_tries=1)

    @asynctest
    async def test_max_auth_tries(self):
        """Test closing a connection after too many failed auth attempts"""

        with self.assertRaises(asyncssh.PermissionDenied) as exc:
            await self.create_connection(_BadPasswordClient, username='pw',
                                         client_keys=None, kbdint_auth=False)

        self.assertEqual(exc.exception.reason,
                         'Too many authentication failures')

    @asynctest
    async def test_initial_none_not_counted(self):
        """Test that the initial none auth request isn't counted"""

        async with self.connect(username='pw', password='pw',
                                client_keys=None, kbdint_auth=False):
            pass

    @asynctest
    async def test_max_auth_tries_disabled(self):
        """Test disabling the limit on failed auth attempts"""

        async with self.listen(server_factory=_PasswordServer,
                               max_auth_tries=None) as server:
            with self.assertRaises(asyncssh.PermissionDenied) as exc:
                await self.create_connection(
                    _BadPasswordClient, port=server.get_port(),
                    username='pw', client_keys=None, kbdint_auth=False)

            self.assertNotEqual(exc.exception.reason,
                                'Too many authentication failures')

    @asynctest
    async def test_max_auth_tries_in_config(self):
        """Test setting the limit on failed auth attempts in config"""

        with open('sshd_config', 'w') as f:
            f.write('MaxAuthTries 3\n')

        options = asyncssh.SSHServerConnectionOptions(
            server_host_keys=['skey'], gss_host=None, config='sshd_config')

        self.assertEqual(options.max_auth_tries, 3)

    def test_invalid_max_auth_tries(self):
        """Test an invalid limit on failed auth attempts"""

        with self.assertRaises(ValueError):
            asyncssh.SSHServerConnectionOptions(
                server_host_keys=['skey'], gss_host=None, max_auth_tries=0)


class _TestServerConfigLimits(ServerTestCase):
    """Unit tests for refusing users and small RSA keys in server config"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which limits some of its users"""

        write_file('sshd_config', 'Match user refused\n'
                   '  RefuseConnection yes\n'
                   'Match user ckey\n'
                   '  RequiredRSASize 3072\n', 'w')

        return await cls.create_server(
            _PublicKeyServer, config='sshd_config',
            authorized_client_keys='authorized_keys')

    @asynctest
    async def test_refuse_connection(self):
        """Test refusing a connection based on the user"""

        with self.assertRaises(asyncssh.PermissionDenied) as exc:
            await self.connect(username='refused', client_keys='ckey_ecdsa')

        self.assertEqual(exc.exception.reason, 'Connection refused')

    @asynctest
    async def test_required_rsa_size(self):
        """Test the server rejecting RSA keys which are too small"""

        for key in ('ckey', [('ckey', 'ckey-cert.pub')]):
            with self.subTest(key=key):
                with self.assertRaises(asyncssh.PermissionDenied):
                    await self.connect(username='ckey', client_keys=key,
                                       agent_path=None)

        async with self.connect(username='ckey', client_keys='ckey_ecdsa'):
            pass

    @asynctest
    async def test_required_rsa_size_ca(self):
        """Test the server rejecting a small RSA CA key"""

        key = asyncssh.generate_private_key('ecdsa-sha2-nistp256')
        cert = make_certificate('ecdsa-sha2-nistp256-cert-v01@openssh.com',
                                CERT_TYPE_USER, key,
                                asyncssh.read_private_key('ckey'), ['ckey'])

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[(key, cert)],
                               agent_path=None)


class _TestRequiredRSASize(ServerTestCase):
    """Unit tests for limiting the size of RSA keys used by a client"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports multiple host key types"""

        return await cls.create_server(
            _HostBasedServer, server_host_keys=['skey', 'skey_ecdsa'],
            known_client_hosts='known_hosts', trust_client_host=True,
            authorized_client_keys='authorized_keys')

    async def _connect(self, size, **kwargs):
        """Connect to the server with a required RSA key size"""

        write_file('ssh_config', f'RequiredRSASize {size}\n', 'w')
        kwargs.setdefault('username', 'ckey')

        async with self.connect(config='ssh_config', agent_path=None,
                                **kwargs):
            pass

    @asynctest
    async def test_client_host_key(self):
        """Test the client rejecting a small RSA server host key"""

        trusted: Any = (['skey.pub'], [], [])

        for known_hosts in (trusted, None):
            with self.subTest(known_hosts=known_hosts):
                args = {'known_hosts': known_hosts, 'client_keys': 'ckey',
                        'server_host_key_algs': ['rsa-sha2-256']}

                await self._connect(2048, **args)

                with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                    await self._connect(3072, **args)

    @asynctest
    async def test_client_key(self):
        """Test the client skipping small RSA client keys"""

        args: Any = {'known_hosts': (['skey_ecdsa.pub'], [], [])}

        await self._connect(2048, client_keys='ckey', **args)
        await self._connect(3072, client_keys=['ckey', 'ckey_ecdsa'], **args)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect(3072, client_keys='ckey', **args)

    @asynctest
    async def test_client_host_based(self):
        """Test the client skipping small RSA keys in host-based auth"""

        args: Any = {'known_hosts': (['skey_ecdsa.pub'], [], []),
                     'username': 'user', 'client_keys': None,
                     'client_host_keys': 'skey', 'client_host': '127.0.0.1',
                     'client_username': 'user'}

        await self._connect(2048, **args)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect(3072, **args)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_x509(self):
        """Test checking the RSA key size in an X.509 certificate"""

        key = asyncssh.read_private_key('ckey')
        cert = key.generate_x509_user_certificate(key, 'OU=name')

        keypair = asyncssh.load_keypairs([(key, cert)])[0]

        self.assertEqual(keypair.algorithm, b'x509v3-ssh-rsa')
        self.assertTrue(_rsa_size_allowed(keypair.public_data, 2048))
        self.assertFalse(_rsa_size_allowed(keypair.public_data, 3072))

    def test_unknown_key(self):
        """Test that keys of an unknown type are left to other checks"""

        self.assertTrue(_rsa_size_allowed(String('xxx'), 3072))

    @asynctest
    async def test_server_host_key(self):
        """Test the server skipping its own small RSA host keys"""

        write_file('sshd_config', 'RequiredRSASize 3072\n', 'w')

        def get_options(keys):
            """Return server options with a required RSA key size"""

            return asyncssh.SSHServerConnectionOptions(
                server_host_keys=keys, gss_host=None, config='sshd_config')

        options = get_options(['skey', 'skey_ecdsa'])

        self.assertIn(b'ecdsa-sha2-nistp256', options.server_host_keys)
        self.assertNotIn(b'rsa-sha2-256', options.server_host_keys)

        with self.assertRaises(ValueError):
            get_options(['skey'])


class _TestPasswordAuth(ServerTestCase):
    """Unit tests for password authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports password authentication"""

        return await cls.create_server(_PasswordServer)

    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port, username='pw')

        self.assertEqual(auth_methods, ['keyboard-interactive', 'password'])

    @async_context_manager
    async def _connect_password(self, username, password, old_password='',
                                new_password='', disable_trivial_auth=False,
                                test_async=False):
        """Open a connection to test password authentication"""

        def client_factory():
            """Return an SSHClient to use to do password change"""

            cls = _AsyncPasswordClient if test_async else _PasswordClient
            return cls(password, old_password, new_password)

        conn, _ = await self.create_connection(
            client_factory, username=username, client_keys=None,
            disable_trivial_auth=disable_trivial_auth)

        return conn

    @asynctest
    async def test_password_auth(self):
        """Test connecting with password authentication"""

        async with self.connect(username='pw', password='pw', client_keys=None):
            pass

    @asynctest
    async def test_password_auth_callable(self):
        """Test connecting with a callable for password authentication"""

        async with self.connect(username='pw', password=lambda: 'pw',
                                client_keys=None):
            pass

    @asynctest
    async def test_password_auth_async_callable(self):
        """Test connecting with an async callable for password authentication"""

        async def get_password():
            return 'pw'

        async with self.connect(username='pw', password=get_password,
                                client_keys=None):
            pass

    @asynctest
    async def test_password_auth_awaitable(self):
        """Test connecting with an awaitable for password authentication"""

        async def get_password():
            return 'pw'

        async with self.connect(username='pw', password=get_password(),
                                client_keys=None):
            pass

    @asynctest
    async def test_password_auth_disabled(self):
        """Test connecting with password authentication disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='pw', password='kbdint',
                               password_auth=False, preferred_auth='password')

    @asynctest
    async def test_password_auth_failure(self):
        """Test failure connecting with password authentication"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='pw', password='badpw',
                               client_keys=None)

    @asynctest
    async def test_password_auth_callback(self):
        """Test connecting with password authentication callback"""

        async with self._connect_password('pw', 'pw', test_async=True):
            pass

    @asynctest
    async def test_password_auth_callback_failure(self):
        """Test failure connecting with password authentication callback"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_password('pw', 'badpw')

    @asynctest
    async def test_password_change(self):
        """Test password change"""

        async with self._connect_password('pw', 'oldpw', 'oldpw', 'pw',
                                          test_async=True):
            pass

    @asynctest
    async def test_password_change_failure(self):
        """Test failure of password change"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_password('pw', 'oldpw', 'badpw', 'pw')

    @asynctest
    async def test_disabled_trivial_password_auth(self):
        """Test disabling trivial auth with password authentication"""

        async with self.connect(username='pw', password='pw',
                                client_keys=None, disable_trivial_auth=True):
            pass

    @asynctest
    async def test_disabled_trivial_password_change(self):
        """Test disabling trivial auth with password change"""

        async with self._connect_password('pw', 'oldpw', 'oldpw', 'pw',
                                          disable_trivial_auth=True):
            pass


class _TestPasswordAsyncServerAuth(_TestPasswordAuth):
    """Unit tests for password authentication with async server callbacks"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports async password authentication"""

        return await cls.create_server(_AsyncPasswordServer)


class _TestKbdintAuth(ServerTestCase):
    """Unit tests for keyboard-interactive authentication"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports keyboard-interactive auth"""

        return await cls.create_server(_KbdintServer)

    @asynctest
    async def test_get_server_auth_methods(self):
        """Test getting auth methods from the test server"""

        auth_methods = await asyncssh.get_server_auth_methods(
            self._server_addr, self._server_port, username='none')

        self.assertEqual(auth_methods, ['keyboard-interactive'])

    @async_context_manager
    async def _connect_kbdint(self, username, responses, test_async=False):
        """Open a connection to test keyboard-interactive auth"""

        def client_factory():
            """Return an SSHClient to use to do keyboard-interactive auth"""

            cls = _AsyncKbdintClient if test_async else _KbdintClient
            return cls(responses)

        conn, _ = await self.create_connection(client_factory,
                                               username=username,
                                               client_keys=None)

        return conn

    @asynctest
    async def test_kbdint_auth_no_prompts(self):
        """Test keyboard-interactive authentication with no prompts"""

        async with self.connect(username='none', password='kbdint',
                                client_keys=None):
            pass

    @asynctest
    async def test_kbdint_auth_password(self):
        """Test keyboard-interactive authentication via password"""

        async with self.connect(username='pw', password='kbdint',
                                client_keys=None):
            pass

    @asynctest
    async def test_kbdint_auth_passcode(self):
        """Test keyboard-interactive authentication via passcode"""

        async with self.connect(username='pc', password='kbdint',
                                client_keys=None):
            pass

    @asynctest
    async def test_kbdint_auth_not_password(self):
        """Test keyboard-interactive authentication other than password"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='kbdint', password='kbdint',
                               client_keys=None)

    @asynctest
    async def test_kbdint_auth_multi_not_password(self):
        """Test keyboard-interactive authentication with multiple prompts"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='multi', password='kbdint',
                               client_keys=None)

    @asynctest
    async def test_kbdint_auth_disabled(self):
        """Test connecting with keyboard-interactive authentication disabled"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='pw', password='kbdint',
                               kbdint_auth=False)

    @asynctest
    async def test_kbdint_auth_failure(self):
        """Test failure connecting with keyboard-interactive authentication"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='kbdint', password='badpw',
                               client_keys=None)

    @asynctest
    async def test_kbdint_auth_callback(self):
        """Test keyboard-interactive auth callback"""

        async with self._connect_kbdint('kbdint', ['kbdint'], test_async=True):
            pass

    @asynctest
    async def test_kbdint_auth_callback_multi(self):
        """Test keyboard-interactive auth callback with multiple challenges"""

        async with self._connect_kbdint('multi', ['1', '2'], test_async=True):
            pass

    @asynctest
    async def test_kbdint_auth_callback_failure(self):
        """Test failure connecting with keyboard-interactive auth callback"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_kbdint('kbdint', ['badpw'])

    @asynctest
    async def test_disabled_trivial_kbdint_auth(self):
        """Test disabled trivial auth with keyboard-interactive auth"""

        async with self.connect(username='pw', password='kbdint',
                                client_keys=None, disable_trivial_auth=True):
            pass

    @asynctest
    async def test_disabled_trivial_kbdint_no_prompts(self):
        """Test disabled trivial auth with no keyboard-interactive prompts"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='none', password='kbdint',
                               client_keys=None, disable_trivial_auth=True)


class _TestKbdintAsyncServerAuth(_TestKbdintAuth):
    """Unit tests for keyboard-interactive auth with async server callbacks"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports async kbd-int auth"""

        return await cls.create_server(_AsyncKbdintServer)


class _TestKbdintPasswordServerAuth(ServerTestCase):
    """Unit tests for keyboard-interactive auth with server password auth"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports server password auth"""

        return await cls.create_server(_PasswordServer)

    @async_context_manager
    async def _connect_kbdint(self, username, responses):
        """Open a connection to test keyboard-interactive auth"""

        def client_factory():
            """Return an SSHClient to use to do keyboard-interactive auth"""

            return _KbdintClient(responses)

        conn, _ = await self.create_connection(client_factory,
                                               username=username,
                                               client_keys=None)

        return conn

    @asynctest
    async def test_kbdint_password_auth(self):
        """Test keyboard-interactive server password authentication"""

        async with self._connect_kbdint('pw', ['pw']):
            pass

    @asynctest
    async def test_kbdint_password_auth_multiple_responses(self):
        """Test multiple responses to server password authentication"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_kbdint('pw', ['xxx', 'yyy'])

    @asynctest
    async def test_kbdint_password_change(self):
        """Test keyboard-interactive server password change"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self._connect_kbdint('pw', ['oldpw'])


class _TestClientLoginTimeout(ServerTestCase):
    """Unit test for client login timeout"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports public key authentication"""

        def server_factory():
            """Return an SSHServer that never starts auth"""

            return _PublicKeyServer(wait_closed=True)

        return await cls.create_server(
            server_factory, authorized_client_keys='authorized_keys')

    @asynctest
    async def test_client_login_timeout_exceeded(self):
        """Test client login timeout exceeded"""

        with self.assertRaises(asyncssh.ConnectionLost):
            await self.connect(username='ckey', client_keys='ckey',
                               login_timeout=0.2)

    @asynctest
    async def test_client_login_timeout_exceeded_string(self):
        """Test client login timeout exceeded with string value"""

        with self.assertRaises(asyncssh.ConnectionLost):
            await self.connect(username='ckey', client_keys='ckey',
                               login_timeout='0m0.2s')

    @asynctest
    async def test_invalid_client_login_timeout(self):
        """Test invalid client login timeout"""

        with self.assertRaises(ValueError):
            await self.connect(login_timeout=-1)


class _TestServerLoginTimeoutExceeded(ServerTestCase):
    """Unit test for server login timeout"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with a short login timeout"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            login_timeout=0.2)

    @asynctest
    async def test_server_login_timeout_exceeded(self):
        """Test server login timeout exceeded"""

        def client_factory():
            """Return an SSHClient that never provides a key"""

            return _PublicKeyClient(['ckey'], wait_closed=True)

        with self.assertRaises(asyncssh.ConnectionLost):
            await self.create_connection(client_factory, username='ckey',
                                         client_keys=None)


class _TestServerLoginTimeoutDisabled(ServerTestCase):
    """Unit test for disabled server login timeout"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server with no login timeout"""

        return await cls.create_server(
            _PublicKeyServer, authorized_client_keys='authorized_keys',
            login_timeout=None)

    @asynctest
    async def test_server_login_timeout_disabled(self):
        """Test with login timeout disabled"""

        async with self.connect(username='ckey', client_keys='ckey'):
            pass
