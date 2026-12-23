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

"""Unit tests for AsyncSSH ssh-agent client"""

import asyncio
import functools
import os
from pathlib import Path
import time
from typing import Any, Dict, Optional, cast
import unittest
from unittest.mock import patch

import asyncssh

from asyncssh.agent import SSHAgentBindForwarder, encode_session_bind
from asyncssh.agent import SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_EXTENSION
from asyncssh.agent import SSH_AGENTC_ADD_ID_CONSTRAINED
from asyncssh.agent import SSH_AGENTC_REMOVE_IDENTITY
from asyncssh.agent import SSH_AGENT_CONSTRAIN_LIFETIME
from asyncssh.agent import SSH_AGENT_SUCCESS, SSH_AGENT_FAILURE
from asyncssh.agent import SSH_AGENT_IDENTITIES_ANSWER
from asyncssh.agent import SSH_AGENT_EXTENSION_FAILURE
from asyncssh.agent import SSH_AGENT_EXTENSION_RESPONSE
from asyncssh.crypto import ed25519_available, mldsa_available
from asyncssh.forward import SSHForwarder
from asyncssh.packet import Byte, String, UInt32, SSHPacket
from asyncssh.public_key import get_signature_alg

from .sk_stub import sk_available, patch_sk
from .util import AsyncTestCase, asynctest, get_test_key, try_remove
from .util import openssh_key_algs, start_ssh_agent, x509_available


_agent_mldsa44_ed25519 = (mldsa_available and ed25519_available and
                          b'ssh-mldsa44-ed25519-cert' in openssh_key_algs)

_agent_mldsa87_p384 = (mldsa_available and
                       b'ssh-mldsa87-p384-cert' in openssh_key_algs)


def agent_test(func):
    """Decorator for running SSH agent tests"""

    @asynctest
    @functools.wraps(func)
    async def agent_wrapper(self):
        """Run a test after connecting to an SSH agent"""

        async with asyncssh.connect_agent() as agent:
            await agent.remove_all()
            await func(self, agent)

    return agent_wrapper


class _Agent:
    """Mock SSH agent for testing error cases"""

    def __init__(self, response):
        self._response = b'' if response is None else String(response)
        self._path = None
        self._server: Any = None

    async def start(self, path):
        """Start a new mock SSH agent"""

        self._path = path

        self._server = \
            await cast(Any, asyncio).start_unix_server(
                self.process_request, path)

    async def process_request(self, reader, writer):
        """Process a request sent to the mock SSH agent"""

        await reader.readexactly(4)
        writer.write(self._response)
        writer.close()

    async def stop(self):
        """Shut down the mock SSH agent"""

        self._server.close()
        await self._server.wait_closed()

        try_remove(self._path)


class _RecordingAgent:
    """Mock SSH agent which records requests and reports success"""

    def __init__(self):
        self.requests = []
        self._path = None
        self._server: Any = None

    async def start(self, path):
        """Start a new recording SSH agent"""

        self._path = path

        self._server = \
            await cast(Any, asyncio).start_unix_server(
                self.process_requests, path)

    async def process_requests(self, reader, writer):
        """Record requests sent to the mock SSH agent"""

        try:
            while True:
                length = int.from_bytes(await reader.readexactly(4), 'big')
                self.requests.append(await reader.readexactly(length))
                writer.write(String(Byte(SSH_AGENT_SUCCESS)))
        except asyncio.IncompleteReadError:
            pass

        writer.close()

    async def stop(self):
        """Shut down the mock SSH agent"""

        self._server.close()
        await self._server.wait_closed()

        try_remove(self._path)


def _get_sk_algs():
    """Return the security key algorithms to test"""

    algs = ['sk-ecdsa-sha2-nistp256@openssh.com']

    if mldsa_available: # pragma: no branch
        algs.append('sk-mldsa44@openssh.com')

    return algs


class _TestAgent(AsyncTestCase):
    """Unit tests for AsyncSSH API"""

    _agent_pid = None
    _public_keys: Dict[str, asyncssh.SSHKey] = {}

    @staticmethod
    def set_askpass(status):
        """Set return status for ssh-askpass"""

        with open('ssh-askpass', 'w') as f:
            f.write(f'#!/bin/sh\nexit {status}\n')
            os.chmod('ssh-askpass', 0o755)

    # Pylint doesn't like mixed case method names, but this was chosen to
    # match the convention used in the unittest module.

    # pylint: disable=invalid-name

    @classmethod
    async def asyncSetUpClass(cls):
        """Set up keys and an SSH server for the tests to use"""

        os.environ['DISPLAY'] = ' '
        os.environ['HOME'] = '.'
        os.environ['SSH_ASKPASS'] = os.path.join(os.getcwd(), 'ssh-askpass')

        agent = start_ssh_agent()

        if agent is None: # pragma: no cover
            return

        cls._agent_pid, stop_agent = agent
        cls.addClassCleanup(stop_agent)

        os.environ['SSH_AUTH_SOCK'] = 'agent'

    def setUp(self):
        """Skip unit tests if we couldn't start an agent"""

        if not self._agent_pid: # pragma: no cover
            self.skipTest('ssh-agent not available')

    # pylint: enable=invalid-name

    @agent_test
    async def test_connection(self, agent):
        """Test opening a connection to the agent"""

        self.assertIsNotNone(agent)

    @asynctest
    async def test_connection_failed(self):
        """Test failure in opening a connection to the agent"""

        with self.assertRaises(OSError):
            await asyncssh.connect_agent('xxx')

    @asynctest
    async def test_no_auth_sock(self):
        """Test failure when no auth sock is set"""

        del os.environ['SSH_AUTH_SOCK']

        with self.assertRaises(OSError):
            await asyncssh.connect_agent()

        os.environ['SSH_AUTH_SOCK'] = 'agent'

    @agent_test
    async def test_get_keys(self, agent):
        """Test getting keys from the agent"""

        keys = await agent.get_keys()
        self.assertEqual(len(keys), len(self._public_keys))

    @agent_test
    async def test_sign(self, agent):
        """Test signing a block of data using the agent"""

        algs = ['ssh-rsa', 'ecdsa-sha2-nistp256']

        if ed25519_available: # pragma: no branch
            algs.append('ssh-ed25519')

        if _agent_mldsa44_ed25519: # pragma: no cover
            algs.append('ssh-mldsa44-ed25519')

        if _agent_mldsa87_p384: # pragma: no cover
            algs.append('ssh-mldsa87-p384')

        for alg_name in algs:
            key = get_test_key(alg_name)
            pubkey = key.convert_to_public()
            cert = key.generate_user_certificate(key, 'name')

            await agent.add_keys([(key, cert)])
            agent_keys = await agent.get_keys()

            for agent_key in agent_keys:
                agent_key.set_sig_algorithm(agent_key.sig_algorithms[0])
                sig = await agent_key.sign_async(b'test')
                self.assertTrue(pubkey.verify(b'test', sig))

            await agent.remove_keys(agent_keys)

    @agent_test
    async def test_rsa_sig_algs(self, agent):
        """Test RSA signature algorithms with plain keys and certificates

           RSA signatures are deterministic, so the signature returned
           by the agent should exactly match one generated locally,
           confirming that both the signature algorithm name and the
           hash used to compute the signature are correct.

        """

        key = get_test_key('ssh-rsa')
        certs = [None, key.generate_user_certificate(key, 'name')]

        if x509_available: # pragma: no branch
            certs.append(key.generate_x509_user_certificate(key, 'OU=name'))

        await agent.add_keys([key])
        agent_key = (await agent.get_keys())[0]

        for cert in certs:
            local_keypair = asyncssh.load_keypairs([(key, cert)])[0]
            agent_keypair: Any = \
                asyncssh.load_keypairs([(agent_key, cert)])[0]

            for alg in agent_keypair.host_key_algorithms:
                with self.subTest(alg=alg):
                    local_keypair.set_sig_algorithm(alg)
                    agent_keypair.set_sig_algorithm(alg)

                    self.assertEqual(agent_keypair.algorithm,
                                     local_keypair.algorithm)
                    self.assertEqual(agent_keypair.public_data,
                                     local_keypair.public_data)

                    local_sig = local_keypair.sign(b'test')
                    agent_sig = await agent_keypair.sign_async(b'test')

                    self.assertEqual(SSHPacket(agent_sig).get_string(),
                                     get_signature_alg(alg))
                    self.assertEqual(agent_sig, local_sig)

    @agent_test
    async def test_set_certificate(self, agent):
        """Test setting certificate on an existing keypair"""

        key = get_test_key('ssh-rsa')
        cert = key.generate_user_certificate(key, 'name')

        key2 = get_test_key('ssh-rsa', 1)
        cert2 = key.generate_user_certificate(key2, 'name')

        await agent.add_keys([key])
        agent_key = (await agent.get_keys())[0]

        agent_key.set_certificate(cert)
        self.assertEqual(agent_key.public_data, cert.public_data)

        with self.assertRaises(ValueError):
            asyncssh.load_keypairs([(agent_key, cert2)])

        agent_key = (await agent.get_keys())[0]
        agent_key = asyncssh.load_keypairs([(agent_key, cert)])[0]
        self.assertEqual(agent_key.public_data, cert.public_data)

        with self.assertRaises(ValueError):
            asyncssh.load_keypairs([(agent_key, cert2)])

    @agent_test
    async def test_reconnect(self, agent):
        """Test reconnecting to the agent after closing it"""

        key = get_test_key('ecdsa-sha2-nistp256')
        pubkey = key.convert_to_public()

        async with agent:
            await agent.add_keys([key])
            agent_keys = await agent.get_keys()

        for agent_key in agent_keys:
            sig = await agent_key.sign_async(b'test')
            self.assertTrue(pubkey.verify(b'test', sig))

    @agent_test
    async def test_add_remove_keys(self, agent):
        """Test adding and removing keys"""

        await agent.add_keys()
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 0)

        key = get_test_key('ssh-rsa')
        await agent.add_keys([key])
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 1)

        await agent.remove_keys(agent_keys)
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 0)

        await agent.add_keys([key])
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 1)

        await agent_keys[0].remove()
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 0)

        await agent.add_keys([key], lifetime=1)
        agent_keys = await agent.get_keys()
        self.assertEqual(len(agent_keys), 1)

        async def _wait_for_expiry():
            """Wait for the agent to remove the key"""

            while await agent.get_keys():
                await asyncio.sleep(0.05)

        await asyncio.wait_for(_wait_for_expiry(), 5)

    @agent_test
    async def test_add_nonlocal(self, agent):
        """Test failure when adding a non-local key to an agent"""

        key = get_test_key('ssh-rsa')

        async with agent:
            await agent.add_keys([key])
            agent_keys = await agent.get_keys()

            with self.assertRaises(asyncssh.KeyImportError):
                await agent.add_keys(agent_keys)

    @agent_test
    async def test_add_keys_failure(self, agent):
        """Test failure adding keys to the agent"""

        os.mkdir('.ssh', 0o700)
        key = get_test_key('ssh-rsa')
        key.write_private_key(Path('.ssh', 'id_rsa'))

        try:
            mock_agent = _Agent(Byte(SSH_AGENT_FAILURE))
            await mock_agent.start('mock_agent')

            async with asyncssh.connect_agent('mock_agent') as agent:
                async with agent:
                    await agent.add_keys()

                async with agent:
                    with self.assertRaises(ValueError):
                        await agent.add_keys([key])
        finally:
            await mock_agent.stop()
            os.remove(os.path.join('.ssh', 'id_rsa'))
            os.rmdir('.ssh')

    async def _get_lifetimes(self, *args, **kwargs):
        """Return the algorithms and lifetimes of keys added to an agent"""

        mock_agent = _RecordingAgent()
        await mock_agent.start('mock_agent')

        try:
            async with asyncssh.connect_agent('mock_agent') as agent:
                await agent.add_keys(*args, **kwargs)
        finally:
            await mock_agent.stop()

        result: Dict[bytes, Optional[int]] = {}

        for request in mock_agent.requests:
            packet = SSHPacket(request)
            msgtype = packet.get_byte()
            algorithm = packet.get_string()

            if msgtype == SSH_AGENTC_ADD_ID_CONSTRAINED:
                self.assertEqual(request[-5], SSH_AGENT_CONSTRAIN_LIFETIME)
                result[algorithm] = int.from_bytes(request[-4:], 'big')
            else:
                self.assertEqual(msgtype, SSH_AGENTC_ADD_IDENTITY)
                result[algorithm] = None

        return result

    @asynctest
    async def test_add_expiring_certs(self):
        """Test the lifetime set when adding certificates to an agent"""

        def _openssh_cert(**kwargs):
            """Generate an OpenSSH certificate"""

            return key.generate_user_certificate(key, 'name', **kwargs)

        def _x509_cert(**kwargs):
            """Generate an X.509 certificate"""

            return key.generate_x509_user_certificate(key, 'OU=name', **kwargs)

        key = get_test_key('ecdsa-sha2-nistp256')
        now = int(time.time())

        cert_types = [_openssh_cert]

        if x509_available: # pragma: no branch
            cert_types.append(_x509_cert)

        for generate in cert_types:
            for offset, lifetime, expire_certs, plain, expected in (
                    (3600, None, True, None, 3900),
                    (3600, 0, True, None, 3900),
                    (3600, 60, True, 60, 60),
                    (3600, 7200, True, 7200, 3900),
                    (3600, None, False, None, None),
                    (3600, 7200, False, 7200, 7200),
                    (-60, None, True, None, 240),
                    (-299, None, True, None, 1),
                    (-300, None, False, None, None),
                    (2**32, None, True, None, 2**31 - 1),
                    (None, None, True, None, None),
                    (None, 60, True, 60, 60)):
                with self.subTest(cert_type=generate.__name__, offset=offset,
                                  lifetime=lifetime,
                                  expire_certs=expire_certs):
                    cert = generate() if offset is None else \
                        generate(valid_before=now + offset)

                    with patch('time.time', return_value=now):
                        result = await self._get_lifetimes(
                            [(key, cert)], lifetime=lifetime,
                            expire_certs=expire_certs)

                    cert_alg = asyncssh.load_keypairs([(key, cert)])[0]

                    self.assertEqual(result, {key.algorithm: plain,
                                              cert_alg.algorithm: expected})

    @asynctest
    async def test_add_x509_chain_expiry(self):
        """Test only the first certificate in a chain setting the lifetime"""

        if not x509_available: # pragma: no cover
            self.skipTest('X.509 not available')

        key = get_test_key('ecdsa-sha2-nistp256')
        ca_key = get_test_key('ecdsa-sha2-nistp256', 1)
        now = int(time.time())

        ca_cert = ca_key.generate_x509_ca_certificate(
            ca_key, 'OU=ca', valid_before=now + 60)
        cert = ca_key.generate_x509_user_certificate(
            key, 'OU=name', 'OU=ca', valid_before=now + 3600)

        with patch('time.time', return_value=now):
            result = await self._get_lifetimes([(key, [cert, ca_cert])])

        self.assertEqual(result, {key.algorithm: None,
                                  b'x509v3-' + key.algorithm: 3900})

    @asynctest
    async def test_add_expired_certs(self):
        """Test adding certificates which have already expired"""

        key = get_test_key('ecdsa-sha2-nistp256')
        cert = key.generate_user_certificate(
            key, 'name', valid_before=int(time.time()) - 3600)

        mock_agent = _RecordingAgent()
        await mock_agent.start('mock_agent')

        try:
            async with asyncssh.connect_agent('mock_agent') as agent:
                with self.assertRaises(ValueError):
                    await agent.add_keys([(key, cert)])
        finally:
            await mock_agent.stop()

        self.assertEqual(mock_agent.requests, [])

        os.mkdir('.ssh', 0o700)

        try:
            key.write_private_key(Path('.ssh', 'id_ecdsa'))
            cert.write_certificate(Path('.ssh', 'id_ecdsa-cert.pub'))

            self.assertEqual(await self._get_lifetimes(),
                             {key.algorithm: None})

            self.assertEqual(await self._get_lifetimes(expire_certs=False),
                             {key.algorithm: None, cert.algorithm: None})
        finally:
            os.remove(os.path.join('.ssh', 'id_ecdsa'))
            os.remove(os.path.join('.ssh', 'id_ecdsa-cert.pub'))
            os.rmdir('.ssh')

    @agent_test
    async def test_cert_expiry(self, agent):
        """Test an agent deleting a certificate after it expires"""

        key = get_test_key('ecdsa-sha2-nistp256')
        cert = key.generate_user_certificate(
            key, 'name', valid_before=int(time.time()) - 298)

        await agent.add_keys([(key, cert)])

        async def _wait_for_expiry():
            """Wait for the agent to remove the certificate"""

            while len(await agent.get_keys()) > 1:
                await asyncio.sleep(0.05)

        await asyncio.wait_for(_wait_for_expiry(), 5)

        agent_keys = await agent.get_keys()
        self.assertEqual([agent_key.algorithm for agent_key in agent_keys],
                         [key.algorithm])

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    @asynctest
    async def test_add_sk_keys(self):
        """Test adding U2F security keys"""

        for alg_name in _get_sk_algs():
            with self.subTest(alg_name=alg_name):
                key = get_test_key(alg_name)
                cert = key.generate_user_certificate(key, 'test')

                mock_agent = _Agent(Byte(SSH_AGENT_SUCCESS))
                await mock_agent.start('mock_agent')

                async with asyncssh.connect_agent('mock_agent') as agent:
                    for keypair in asyncssh.load_keypairs([key, (key, cert)]):
                        async with agent:
                            self.assertIsNone(
                                await cast(Any, agent).add_keys([keypair]))

                    with self.assertRaises(asyncssh.KeyExportError):
                        await agent.add_keys([key.convert_to_public()])

                await mock_agent.stop()

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    @asynctest
    async def test_get_sk_keys(self):
        """Test getting U2F security keys"""

        for alg_name in _get_sk_algs():
            with self.subTest(alg_name=alg_name):
                key = get_test_key(alg_name)
                cert = key.generate_user_certificate(key, 'test')

                mock_agent = _Agent(Byte(SSH_AGENT_IDENTITIES_ANSWER) +
                                    UInt32(2) + String(key.public_data) +
                                    String('') +
                                    String(cert.public_data) + String(''))

                await mock_agent.start('mock_agent')

                async with asyncssh.connect_agent('mock_agent') as agent:
                    await agent.get_keys()

                await mock_agent.stop()

    @asynctest
    async def test_get_certs(self):
        """Test getting keys with OpenSSH certificates"""

        algs = ['ecdsa-sha2-nistp256']

        if mldsa_available: # pragma: no branch
            algs.extend(['ssh-mldsa-44', 'ssh-mldsa87-p384'])

            if ed25519_available: # pragma: no branch
                algs.append('ssh-mldsa44-ed25519')

        for alg_name in algs:
            with self.subTest(alg_name=alg_name):
                key = get_test_key(alg_name)
                cert = key.generate_user_certificate(key, 'test')

                mock_agent = _Agent(Byte(SSH_AGENT_IDENTITIES_ANSWER) +
                                    UInt32(2) + String(key.public_data) +
                                    String('') + String(cert.public_data) +
                                    String(''))

                await mock_agent.start('mock_agent')

                async with asyncssh.connect_agent('mock_agent') as agent:
                    plain_key, cert_key = await agent.get_keys()

                await mock_agent.stop()

                self.assertFalse(plain_key.has_cert)
                self.assertEqual(plain_key.sig_algorithm, key.algorithm)

                self.assertTrue(cert_key.has_cert)
                self.assertEqual(cert_key.algorithm, cert.algorithm)
                self.assertEqual(cert_key.sig_algorithms, (key.algorithm,))
                self.assertEqual(cert_key.host_key_algorithms,
                                 (cert.algorithm,))

    @unittest.skipUnless(x509_available, 'X.509 not available')
    @asynctest
    async def test_add_x509_keys(self):
        """Test adding a key with an X.509 certificate"""

        key = get_test_key('ecdsa-sha2-nistp256')
        cert = key.generate_x509_user_certificate(key, 'OU=name')
        x509_keypair = asyncssh.load_keypairs([(key, cert)])[0]

        mock_agent = _RecordingAgent()
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            await agent.add_keys([(key, cert)])

        await mock_agent.stop()

        # The plain key is added before the X.509 identity, and the
        # X.509 certificate follows the private key, as in PKIX-SSH
        plain_request, x509_request = mock_agent.requests

        packet = SSHPacket(plain_request)
        self.assertEqual(packet.get_byte(), SSH_AGENTC_ADD_IDENTITY)
        self.assertEqual(packet.get_string(), key.algorithm)

        packet = SSHPacket(x509_request)
        self.assertEqual(packet.get_byte(), SSH_AGENTC_ADD_IDENTITY)
        self.assertEqual(packet.get_string(), x509_keypair.algorithm)
        self.assertEqual(key.make_private(key.decode_ssh_private(packet)),
                         key)
        self.assertEqual(packet.get_string(), x509_keypair.public_data)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    @asynctest
    async def test_get_x509_keys(self):
        """Test getting X.509 identities reported as DER certificates"""

        key = get_test_key('ecdsa-sha2-nistp256')
        cert = key.generate_x509_user_certificate(key, 'OU=name')

        mock_agent = _Agent(Byte(SSH_AGENT_IDENTITIES_ANSWER) + UInt32(2) +
                            String(cert.export_certificate('der')) +
                            String('x509') + String(b'\x30\x00') +
                            String('invalid'))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            agent_keys = await agent.get_keys()

        await mock_agent.stop()

        self.assertEqual(len(agent_keys), 1)

        agent_key = agent_keys[0]
        self.assertTrue(agent_key.has_x509_chain)
        self.assertEqual(agent_key.algorithm, b'x509v3-ecdsa-sha2-nistp256')
        self.assertEqual(agent_key.key_public_data, key.public_data)
        self.assertEqual(agent_key.get_comment(), 'x509')

    @asynctest
    async def test_get_x509_keys_unavailable(self):
        """Test getting X.509 identities when X.509 isn't available"""

        key = get_test_key('ecdsa-sha2-nistp256')

        mock_agent = _Agent(Byte(SSH_AGENT_IDENTITIES_ANSWER) + UInt32(2) +
                            String(b'\x30\x03\x02\x01\x00') +
                            String('x509') + String(key.public_data) +
                            String('plain'))
        await mock_agent.start('mock_agent')

        with patch('asyncssh.public_key._x509_available', False):
            async with asyncssh.connect_agent('mock_agent') as agent:
                agent_keys = await agent.get_keys()

        await mock_agent.stop()

        self.assertEqual([agent_key.public_data for agent_key in agent_keys],
                         [key.public_data])

    @unittest.skipUnless(x509_available, 'X.509 not available')
    @asynctest
    async def test_remove_x509_keys(self):
        """Test removing an X.509 identity using its plain key"""

        key = get_test_key('ecdsa-sha2-nistp256')
        cert = key.generate_x509_user_certificate(key, 'OU=name')
        x509_keypair = asyncssh.load_keypairs([(key, cert)])[0]

        mock_agent = _RecordingAgent()
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            await agent.remove_keys([x509_keypair])

        await mock_agent.stop()

        self.assertEqual(mock_agent.requests,
                         [Byte(SSH_AGENTC_REMOVE_IDENTITY) +
                          String(key.public_data)])

    @asynctest
    async def test_add_remove_smartcard_keys(self):
        """Test adding and removing smart card keys"""

        mock_agent = _Agent(Byte(SSH_AGENT_SUCCESS))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            result = \
                await cast(Any, agent).add_smartcard_keys('provider')
            self.assertIsNone(result)

        await mock_agent.stop()

        mock_agent = _Agent(Byte(SSH_AGENT_SUCCESS))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            result = \
                await cast(Any, agent).remove_smartcard_keys('provider')
            self.assertIsNone(result)

        await mock_agent.stop()

    @agent_test
    async def test_confirm(self, agent):
        """Test confirmation of key"""

        key = get_test_key('ecdsa-sha2-nistp256')
        pubkey = key.convert_to_public()

        await agent.add_keys([key], confirm=True)
        agent_keys = await agent.get_keys()

        self.set_askpass(1)

        for agent_key in agent_keys:
            with self.assertRaises(ValueError):
                sig = await agent_key.sign_async(b'test')

        self.set_askpass(0)

        for agent_key in agent_keys:
            sig = await agent_key.sign_async(b'test')
            self.assertTrue(pubkey.verify(b'test', sig))

    @agent_test
    async def test_lock(self, agent):
        """Test lock and unlock"""

        key = get_test_key('ecdsa-sha2-nistp256')
        pubkey = key.convert_to_public()

        await agent.add_keys([key])
        agent_keys = await agent.get_keys()

        await agent.lock('passphrase')

        for agent_key in agent_keys:
            with self.assertRaises(ValueError):
                await agent_key.sign_async(b'test')

        await agent.unlock('passphrase')

        for agent_key in agent_keys:
            sig = await agent_key.sign_async(b'test')
            self.assertTrue(pubkey.verify(b'test', sig))

    @asynctest
    async def test_query_extensions(self):
        """Test query of supported extensions"""

        mock_agent = _Agent(Byte(SSH_AGENT_SUCCESS) + String('xxx'))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            extensions = await agent.query_extensions()
            self.assertEqual(extensions, ['xxx'])

        await mock_agent.stop()

        mock_agent = _Agent(Byte(SSH_AGENT_EXTENSION_RESPONSE) +
                            String('query') + String('xxx'))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            extensions = await agent.query_extensions()
            self.assertEqual(extensions, ['xxx'])

        await mock_agent.stop()

        mock_agent = _Agent(Byte(SSH_AGENT_EXTENSION_RESPONSE) +
                            String('xxx'))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            with self.assertRaises(ValueError):
                await agent.query_extensions()

        await mock_agent.stop()

        mock_agent = _Agent(Byte(SSH_AGENT_SUCCESS) + String(b'\xff'))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            with self.assertRaises(ValueError):
                await agent.query_extensions()

        await mock_agent.stop()

        mock_agent = _Agent(Byte(SSH_AGENT_FAILURE))
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            extensions = await agent.query_extensions()
            self.assertEqual(extensions, [])

        await mock_agent.stop()

        mock_agent = _Agent(b'\xff')
        await mock_agent.start('mock_agent')

        async with asyncssh.connect_agent('mock_agent') as agent:
            with self.assertRaises(ValueError):
                await agent.query_extensions()

        await mock_agent.stop()

    @agent_test
    async def test_bind_session(self, agent):
        """Test binding an agent connection to a session"""

        if 'session-bind@openssh.com' not in \
                await agent.query_extensions(): # pragma: no cover
            self.skipTest('ssh-agent does not support session binding')

        host_key = get_test_key('ssh-ed25519')
        session_id = os.urandom(32)
        sig = host_key.sign(session_id, b'ssh-ed25519')

        await agent.bind_session(host_key.public_data, session_id, sig)

        with self.assertRaises(ValueError):
            await agent.bind_session(host_key.public_data,
                                     os.urandom(32), sig)

    @asynctest
    async def test_bind_session_errors(self):
        """Test session bind error responses"""

        for response in (Byte(SSH_AGENT_FAILURE),
                         Byte(SSH_AGENT_EXTENSION_FAILURE), b'\xff'):
            with self.subTest(response=response):
                mock_agent = _Agent(response)
                await mock_agent.start('mock_agent')

                async with asyncssh.connect_agent('mock_agent') as agent:
                    with self.assertRaises(ValueError):
                        await agent.bind_session(b'', b'', b'')

                await mock_agent.stop()

    def test_bind_forwarder(self):
        """Test session-bind response handling on forwarded connections"""

        class _Transport:
            """Stub transport which records data written to it"""

            def __init__(self):
                self.data = b''

            def write(self, data):
                """Record data written to the agent"""

                self.data += data

            def get_extra_info(self, name, default=None):
                """Return extra info about this transport"""

                # pylint: disable=unused-argument

                return default

        class _Peer(SSHForwarder):
            """Stub peer which records data forwarded to it"""

            def __init__(self):
                super().__init__()
                self.data = b''

            def write(self, data):
                """Record data forwarded to the peer"""

                self.data += data

        bind_request = encode_session_bind(b'key', b'sid', b'sig', True)
        bind_response = String(Byte(SSH_AGENT_SUCCESS))

        for chunks in ((bind_response,),
                       (bind_response[:2], bind_response[2:]),
                       (bind_response[:4], bind_response[4:] + b'abc'),
                       (bind_response, b'abc')):
            with self.subTest(chunks=chunks):
                transport = _Transport()
                forwarder = SSHAgentBindForwarder(bind_request)
                peer = _Peer()
                forwarder.set_peer(peer)
                forwarder.connection_made(transport) # type: ignore[arg-type]

                self.assertEqual(transport.data,
                                 String(Byte(SSH_AGENTC_EXTENSION) +
                                        String('session-bind@openssh.com') +
                                        bind_request))

                for chunk in chunks:
                    forwarder.data_received(chunk)

                self.assertEqual(peer.data,
                                 b'abc' if len(b''.join(chunks)) >
                                 len(bind_response) else b'')

    @agent_test
    async def test_unknown_key(self, agent):
        """Test failure when signing with an unknown key"""

        key = get_test_key('ssh-rsa')

        with self.assertRaises(ValueError):
            await agent.sign(key.public_data, b'test')

    @agent_test
    async def test_double_close(self, agent):
        """Test calling close more than once on the agent"""

        self.assertIsNotNone(agent)
        agent.close()

    @asynctest
    async def test_errors(self):
        """Test getting error responses from SSH agent"""

        key = get_test_key('ssh-rsa')
        keypair = asyncssh.load_keypairs(key)[0]

        for response in (None, b'', Byte(SSH_AGENT_FAILURE), b'\xff'):
            mock_agent = _Agent(response)
            await mock_agent.start('mock_agent')

            async with asyncssh.connect_agent('mock_agent') as agent:
                for request in (agent.get_keys(),
                                agent.sign(b'xxx', b'test'),
                                agent.add_keys([key]),
                                agent.add_smartcard_keys('xxx'),
                                agent.remove_keys([keypair]),
                                agent.remove_smartcard_keys('xxx'),
                                agent.remove_all(),
                                agent.lock('passphrase'),
                                agent.unlock('passphrase')):
                    async with agent:
                        with self.assertRaises(ValueError):
                            await request

            await mock_agent.stop()
