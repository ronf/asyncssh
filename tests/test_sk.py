# Copyright (c) 2019-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for AsyncSSH security key support"""

from base64 import urlsafe_b64encode
from hashlib import sha256
from typing import Any, Dict
import unittest
from unittest.mock import patch

import asyncssh
from asyncssh.connection import _verify_auth_sig
from asyncssh.crypto import mldsa_available
from asyncssh.packet import Byte, String, UInt32, SSHPacket
from asyncssh.public_key import get_signature_alg

from .server import ServerTestCase
from .sk_stub import sk_available, stub_sk, unstub_sk, patch_sk, sk_error
from .sk_stub import sk_user_verified, CredentialManagement
from .util import TempDirTestCase, asynctest, get_test_key


_SK_MLDSA_ALGS = ('sk-mldsa44@openssh.com', 'sk-mldsa65@openssh.com',
                  'sk-mldsa87@openssh.com')


class _WebAuthnCertClientConnection(asyncssh.SSHClientConnection):
    """Test sending the WebAuthn certificate algorithm"""

    async def public_key_auth_requested(self):
        """Return a client key to authenticate with"""

        key: Any = await super().public_key_auth_requested()

        webauthn_cert_alg = b'webauthn-' + key.algorithm

        key.set_sig_algorithm(get_signature_alg(webauthn_cert_alg))
        key.algorithm = webauthn_cert_alg

        return key


class _CheckSKAuth(ServerTestCase):
    """Common code for testing security key authentication"""

    _sk_devs = [2]
    _sk_alg = 'sk-ssh-ed25519@openssh.com'
    _sk_resident = False
    _sk_touch_required = True
    _sk_auth_touch_required = True
    _sk_auth_verify_required = False
    _sk_use_webauthn = False
    _sk_cert = False
    _sk_host = False

    _privkey: asyncssh.SSHKey

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports security key authentication"""

        cls.addClassCleanup(unstub_sk, *stub_sk(cls._sk_devs,
                                                cls._sk_use_webauthn))

        cls._privkey = get_test_key(
            cls._sk_alg, cls._sk_use_webauthn, resident=cls._sk_resident,
            touch_required=cls._sk_touch_required)

        if cls._sk_host:
            if cls._sk_cert:
                cert = cls._privkey.generate_host_certificate(
                    cls._privkey, 'localhost', principals=['127.0.0.1'])

                key: Any = (cls._privkey, cert)
            else:
                key = cls._privkey

            return await cls.create_server(server_host_keys=[key])
        else:
            options = []

            if cls._sk_cert:
                options.append('cert-authority')

            if not cls._sk_auth_touch_required:
                options.append('no-touch-required')

            if cls._sk_auth_verify_required:
                options.append('verify-required')

            auth_keys = asyncssh.import_authorized_keys(
                ','.join(options) + (' ' if options else '') +
                cls._privkey.export_public_key().decode('utf-8'))

            return await cls.create_server(authorized_client_keys=auth_keys)


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthKeyNotFound(ServerTestCase):
    """Unit tests for security key authentication with no key found"""

    @patch_sk([])
    @asynctest
    async def test_enroll_key_not_found(self):
        """Test generating key with no security key found"""

        with self.assertRaises(ValueError):
            asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com')


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthCTAP1(_CheckSKAuth):
    """Unit tests for security key authentication with CTAP version 1"""

    _sk_devs = [1]
    _sk_alg = 'sk-ecdsa-sha2-nistp256@openssh.com'

    @asynctest
    async def test_auth(self):
        """Test authenticating with a CTAP 1 security key"""

        async with self.connect(username='ckey', client_keys=[self._privkey]):
            pass

    @asynctest
    async def test_sk_unsupported_alg(self):
        """Test unsupported security key algorithm"""

        with self.assertRaises(ValueError):
            asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com')

    @asynctest
    async def test_sk_unsupported_curve(self):
        """Test unsupported security key curve"""

        with self.assertRaises(ValueError):
            asyncssh.generate_private_key('sk-ecdsa-sha2-nistp384@openssh.com')

    @asynctest
    async def test_enroll_ctap1_error(self):
        """Test generating key returning a CTAP 1 error"""

        with sk_error('err'):
            with self.assertRaises(ValueError):
                asyncssh.generate_private_key(self._sk_alg)

    @asynctest
    async def test_auth_ctap1_error(self):
        """Test security key returning a CTAP 1 error"""

        with sk_error('err'):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='ckey',
                                   client_keys=[self._privkey])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthCTAP2(_CheckSKAuth):
    """Unit tests for security key authentication with CTAP version 2"""

    _sk_devs = [2]

    @asynctest
    async def test_auth(self):
        """Test authenticating with a CTAP 2 security key"""

        async with self.connect(username='ckey', client_keys=[self._privkey]):
            pass

    @asynctest
    async def test_enroll_without_pin(self):
        """Test generating key without a PIN"""

        key = get_test_key('sk-ssh-ed25519@openssh.com')

        self.assertIsNotNone(key)

    @asynctest
    async def test_enroll_with_pin(self):
        """Test generating key with a PIN"""

        key = get_test_key('sk-ssh-ed25519@openssh.com', pin=b'123456')

        self.assertIsNotNone(key)

    @asynctest
    async def test_enroll_ctap2_error(self):
        """Test generating key returning a CTAP 2 error"""

        with sk_error('err'):
            with self.assertRaises(ValueError):
                asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com')

    @asynctest
    async def test_auth_ctap2_error(self):
        """Test security key returning a CTAP 2 error"""

        with sk_error('err'):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='ckey',
                                   client_keys=[self._privkey])

    @asynctest
    async def test_enroll_pin_invalid(self):
        """Test generating key while providing invalid PIN"""

        with sk_error('badpin'):
            with self.assertRaises(ValueError):
                asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com',
                                              pin=b'123456')

    @asynctest
    async def test_enroll_pin_required(self):
        """Test generating key without providing a required PIN"""

        with sk_error('pinreq'):
            with self.assertRaises(ValueError):
                asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com')


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthWebAuthN(_CheckSKAuth):
    """Unit tests for security key authentication with WebAuthN"""

    _sk_alg = 'sk-ecdsa-sha2-nistp256@openssh.com'
    _sk_use_webauthn = True

    @asynctest
    async def test_auth(self):
        """Test authenticating with the Windows WebAuthN API"""

        async with self.connect(username='ckey', client_keys=[self._privkey]):
            pass


class _TestSKAuthWebAuthNP384(_TestSKAuthWebAuthN):
    """Unit tests for P-384 security key authentication with WebAuthN"""

    _sk_alg = 'sk-ecdsa-sha2-nistp384@openssh.com'


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthP384(_CheckSKAuth):
    """Unit tests for security key authentication with P-384"""

    _sk_alg = 'sk-ecdsa-sha2-nistp384@openssh.com'
    _sk_resident = True

    @asynctest
    async def test_auth(self):
        """Test authenticating with a P-384 security key"""

        async with self.connect(username='ckey', client_keys=[self._privkey]):
            pass

    @asynctest
    async def test_auth_resident(self):
        """Test authenticating with a P-384 resident key"""

        keys = asyncssh.load_resident_keys('123456')

        self.assertEqual([key.public_data for key in keys],
                         [self._privkey.public_data])

        async with self.connect(username='ckey', client_keys=keys):
            pass


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthMultipleKeys(_CheckSKAuth):
    """Unit tests for security key authentication with multiple keys"""

    _sk_devs = [2, 1]

    @asynctest
    async def test_auth_cred_not_found(self):
        """Test authenticating with security credential not found"""

        with sk_error('nocred'):
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect(username='ckey',
                                   client_keys=[self._privkey])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthResidentKeys(_CheckSKAuth):
    """Unit tests for loading resident keys"""

    _sk_resident = True

    @asynctest
    async def test_load_resident(self):
        """Test loading resident keys"""

        keys = asyncssh.load_resident_keys('123456')

        async with self.connect(username='ckey', client_keys=[keys[0]]):
            pass

    @asynctest
    async def test_load_resident_pin_permission(self):
        """Test permission to read resident keys is requested and required"""

        sk_client_pin: Any = asyncssh.sk.ClientPin
        get_pin_token = sk_client_pin.get_pin_token

        def get_default_pin_token(self, pin, _permissions):
            """Return a PIN token without requesting any permissions"""

            return get_pin_token(self, pin)

        keys = asyncssh.load_resident_keys('123456')

        self.assertEqual([key.public_data for key in keys],
                         [self._privkey.public_data])

        with patch.object(sk_client_pin, 'get_pin_token',
                          get_default_pin_token):
            with self.assertRaises(asyncssh.KeyImportError):
                asyncssh.load_resident_keys('123456')

    @asynctest
    async def test_load_resident_user_match(self):
        """Test loading resident keys matching a specific user"""

        keys = asyncssh.load_resident_keys('123456', user='AsyncSSH')

        async with self.connect(username='ckey', client_keys=[keys[0]]):
            pass

    @asynctest
    async def test_load_resident_user_match_no_connect(self):
        """Test loading resident keys for a specific user without connecting"""

        self.assertIsNotNone(asyncssh.load_resident_keys('123456',
                                                         user='AsyncSSH'))

    @asynctest
    async def test_load_resident_no_match(self):
        """Test loading resident keys with no user match"""

        self.assertEqual(asyncssh.load_resident_keys('123456',
                                                     user='xxx'), [])

    @asynctest
    async def test_load_resident_unsupported_alg(self):
        """Test skipping resident keys with an unsupported algorithm"""

        dev: Any = next(asyncssh.sk.CtapHidDevice.list_devices())
        cred = dev.resident_keys[0]
        public_key_id = CredentialManagement.RESULT.PUBLIC_KEY

        rsa_cred = {**cred, public_key_id: {3: -257, -1: b'n', -2: b'e'}}
        es512_cred = {**cred, public_key_id: {3: -36, -2: b'x', -3: b'y'}}

        with patch.object(dev, 'resident_keys', [rsa_cred, es512_cred, cred]):
            keys = asyncssh.load_resident_keys('123456')

        self.assertEqual([key.public_data for key in keys],
                         [self._privkey.public_data])

    @asynctest
    async def test_no_resident_keys(self):
        """Test retrieving empty list of resident keys"""

        with sk_error('nocred'):
            self.assertEqual(asyncssh.load_resident_keys('123456'), [])

    @asynctest
    async def test_load_resident_ctap2_error(self):
        """Test getting resident keys returning a CTAP 2 error"""

        with sk_error('err'):
            with self.assertRaises(asyncssh.KeyImportError):
                asyncssh.load_resident_keys('123456')

    @asynctest
    async def test_load_resident_pin_invalid(self):
        """Test getting resident keys while providing invalid PIN"""

        with sk_error('badpin'):
            with self.assertRaises(ValueError):
                asyncssh.load_resident_keys('123456')

    @asynctest
    async def test_pin_not_set(self):
        """Test getting resident keys from a key with no configured PIN"""

        with sk_error('nopin'):
            with self.assertRaises(ValueError):
                asyncssh.load_resident_keys('123456')


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthTouchNotRequired(_CheckSKAuth):
    """Unit tests for security key authentication without touch"""

    _sk_touch_required = False
    _sk_auth_touch_required = False

    @asynctest
    async def test_auth_without_touch(self):
        """Test authenticating with a security key without touch"""

        async with self.connect(username='ckey', client_keys=[self._privkey]):
            pass


@unittest.skipUnless(sk_available and mldsa_available,
                     'security key ML-DSA support not available')
class _TestSKMLDSAAuth(ServerTestCase):
    """Unit tests for ML-DSA security key authentication"""

    _privkeys: Dict[str, Any] = {}

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports ML-DSA security keys"""

        cls.addClassCleanup(unstub_sk, *stub_sk([2]))

        cls._privkeys = {alg: asyncssh.generate_private_key(alg, resident=True)
                         for alg in _SK_MLDSA_ALGS}

        auth_keys = []

        for key in cls._privkeys.values():
            pubkey = key.export_public_key().decode('ascii')
            auth_keys.extend([pubkey, 'cert-authority ' + pubkey])

        # ML-DSA security key algorithms are disabled by default
        return await cls.create_server(
            server_host_keys=['skey', *cls._privkeys.values()],
            authorized_client_keys=asyncssh.import_authorized_keys(
                ''.join(auth_keys)),
            pubkey_signature_algs='+' + ','.join(_SK_MLDSA_ALGS),
            ca_signature_algs='+' + ','.join(_SK_MLDSA_ALGS))

    async def _check_auth(self, alg, client_key):
        """Check host and client authentication with an ML-DSA algorithm"""

        host_key = self._privkeys[alg]

        async with self.connect(username='ckey', client_keys=[client_key],
                                known_hosts=([host_key.convert_to_public()],
                                             [], []),
                                server_host_key_algs=[alg],
                                pubkey_signature_algs=[alg]) as conn:
            self.assertEqual(conn.get_server_host_key().public_data,
                             host_key.public_data)

    @asynctest
    async def test_auth(self):
        """Test authenticating with ML-DSA security keys"""

        for alg, key in self._privkeys.items():
            with self.subTest(alg=alg):
                await self._check_auth(alg, key)

    @asynctest
    async def test_cert_auth(self):
        """Test authenticating with ML-DSA security key certificates"""

        for alg, key in self._privkeys.items():
            cert = key.generate_user_certificate(key, 'name',
                                                 principals='ckey')

            with self.subTest(alg=alg):
                await self._check_auth(alg, (key, cert))

    @asynctest
    async def test_load_resident(self):
        """Test loading resident ML-DSA security keys"""

        keys = asyncssh.load_resident_keys('123456')

        self.assertEqual([key.get_algorithm() for key in keys],
                         list(_SK_MLDSA_ALGS))

        for key in keys:
            with self.subTest(alg=key.get_algorithm()):
                await self._check_auth(key.get_algorithm(), key)

    @asynctest
    async def test_disabled_by_default(self):
        """Test ML-DSA security keys aren't used by default"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=list(self._privkeys.values()))

    def test_agent_cert_private(self):
        """Test encoding certificate private keys for an agent"""

        # OpenSSH leaves out the public key for ML-DSA, but not Ed25519
        for key in self._privkeys.values():
            with self.subTest(alg=key.get_algorithm()):
                packet = SSHPacket(key.encode_ssh_private())
                packet.get_string()

                self.assertEqual(key.encode_agent_cert_private(),
                                 packet.get_remaining_payload())

        key = get_test_key('sk-ssh-ed25519@openssh.com')
        self.assertEqual(key.encode_agent_cert_private(),
                         key.encode_ssh_private())

    def test_flags_required(self):
        """Test checking of user presence and verification flags"""

        for alg, key in self._privkeys.items():
            sig_alg = alg.encode()

            with self.subTest(alg=alg):
                pubkey: Any = key.convert_to_public()
                sig = key.sign(b'data', sig_alg)

                self.assertTrue(pubkey.verify(b'data', sig))
                self.assertFalse(pubkey.verify(b'xxx', sig))

                pubkey.set_verify_required(True)
                self.assertFalse(pubkey.verify(b'data', sig))

                with sk_user_verified():
                    sig = key.sign(b'data', sig_alg)

                self.assertTrue(pubkey.verify(b'data', sig))

                # Clear the user presence flag
                sig = sig[:-5] + Byte(sig[-5] & ~1) + sig[-4:]
                self.assertFalse(pubkey.verify(b'data', sig))

                with self.assertRaises(ValueError):
                    pubkey.sign(b'data', sig_alg)


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKCertAuthWebAuthn(_CheckSKAuth):
    """Unit tests for WebAuthn certificate authentication"""

    _sk_alg = 'sk-ecdsa-sha2-nistp256@openssh.com'
    _sk_cert = True

    async def _check_auth(self, **kwargs):
        """Authenticate using the WebAuthn certificate algorithm"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', **kwargs)

        with patch('asyncssh.connection.SSHClientConnection',
                   _WebAuthnCertClientConnection):
            async with self.connect(username='ckey',
                                    client_keys=[(self._privkey, cert)]):
                pass

    @asynctest
    async def test_cert_auth(self):
        """Test authenticating with the WebAuthn certificate algorithm"""

        await self._check_auth()

    @asynctest
    async def test_cert_auth_webauthn_ca_signature(self):
        """Test a certificate with a WebAuthn CA signature"""

        await self._check_auth(sig_alg='webauthn-' + self._sk_alg)


class _TestSKCertAuthWebAuthnP384(_TestSKCertAuthWebAuthn):
    """Unit tests for WebAuthn certificate authentication with P-384"""

    _sk_alg = 'sk-ecdsa-sha2-nistp384@openssh.com'


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestWebAuthnVerify(TempDirTestCase):
    """Unit tests for verifying WebAuthn signatures"""

    _curve = b'nistp256'
    _data = b'data'
    _app = 'example.com'
    _origin = b'https://example.com'

    _ecdsa_alg: bytes
    _sk_alg: bytes
    _sk_cert_alg: bytes
    _webauthn_alg: bytes
    _webauthn_cert_alg: bytes

    _privkey: asyncssh.SSHKey
    _pubkey: asyncssh.SSHKey

    @classmethod
    def setUpClass(cls):
        """Create a software key to make WebAuthn signatures with"""

        super().setUpClass()

        cls._ecdsa_alg = b'ecdsa-sha2-' + cls._curve
        cls._sk_alg = b'sk-' + cls._ecdsa_alg + b'@openssh.com'
        cls._sk_cert_alg = b'sk-' + cls._ecdsa_alg + b'-cert-v01@openssh.com'
        cls._webauthn_alg = b'webauthn-' + cls._sk_alg
        cls._webauthn_cert_alg = b'webauthn-' + cls._sk_cert_alg

        cls._privkey = asyncssh.generate_private_key(cls._ecdsa_alg.decode())

        packet = SSHPacket(cls._privkey.public_data)
        packet.get_string()

        cls._pubkey = asyncssh.public_key.decode_ssh_public_key(
            String(cls._sk_alg) + packet.get_remaining_payload() +
            String(cls._app))

    def _sign(self, origin=_origin, sent_origin=None, flags=1,
              extensions=b'', sent_extensions=None, alg=None):
        """Return a WebAuthn signature"""

        if alg is None:
            alg = self._webauthn_alg

        if sent_origin is None:
            sent_origin = origin

        if sent_extensions is None:
            sent_extensions = extensions

        client_data = b'{"type":"webauthn.get","challenge":"' + \
            urlsafe_b64encode(self._data).rstrip(b'=') + b'","origin":"' + \
            origin + b'","crossOrigin":false}'

        sig = SSHPacket(self._privkey.sign(
            sha256(self._app.encode()).digest() + Byte(flags) + UInt32(1) +
            extensions + sha256(client_data).digest(),
            self._ecdsa_alg))
        sig.get_string()

        return String(alg) + String(sig.get_string()) + Byte(flags) + \
            UInt32(1) + String(sent_origin) + String(client_data) + \
            String(sent_extensions)

    def _verify(self, **kwargs):
        """Return whether a WebAuthn signature is valid"""

        return self._pubkey.verify(self._data, self._sign(**kwargs))

    def test_origin(self):
        """Test origin which differs from the application"""

        self.assertTrue(self._verify())
        self.assertTrue(self._verify(origin=self._app.encode()))

    def test_origin_mismatch(self):
        """Test origin which doesn't match the client data"""

        self.assertFalse(self._verify(sent_origin=b'https://example.org'))

    def test_origin_with_quote(self):
        """Test origin containing a quote"""

        self.assertFalse(self._verify(origin=b'x","y":"z'))

    def test_extensions(self):
        """Test signature with extension data"""

        self.assertTrue(self._verify(flags=0x81, extensions=b'ext'))

    def test_extensions_modified(self):
        """Test extension data which doesn't match what was signed"""

        self.assertFalse(self._verify(flags=0x81, extensions=b'ext',
                                      sent_extensions=b'xxx'))

    def test_extensions_flag_mismatch(self):
        """Test extension data flag which doesn't match the extensions"""

        self.assertFalse(self._verify(extensions=b'ext'))
        self.assertFalse(self._verify(flags=0x81))

    def test_attested_credential_data(self):
        """Test attested credential data flag, which isn't allowed"""

        self.assertFalse(self._verify(flags=0x41))

    def test_cert_signature_label(self):
        """Test signature labeled with the WebAuthn certificate algorithm"""

        sig = self._sign(alg=self._webauthn_cert_alg)

        for alg, result in ((self._webauthn_cert_alg, True),
                            (self._sk_cert_alg, False),
                            (self._webauthn_alg, False)):
            with self.subTest(alg=alg):
                self.assertEqual(_verify_auth_sig(
                    self._pubkey, alg, [alg], self._data, sig), result)

    def test_cert_algorithm_signature_only(self):
        """Test WebAuthn algorithm isn't accepted as a certificate type"""

        with self.assertRaises(asyncssh.KeyImportError):
            asyncssh.public_key.decode_ssh_certificate(
                String(self._webauthn_cert_alg))


class _TestWebAuthnVerifyP384(_TestWebAuthnVerify):
    """Unit tests for verifying WebAuthn signatures with P-384"""

    _curve = b'nistp384'


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthTouchRequiredECDSA(_CheckSKAuth):
    """Unit tests for security key authentication failing without touch"""

    _sk_alg = 'sk-ecdsa-sha2-nistp256@openssh.com'
    _sk_touch_required = False
    _sk_auth_touch_required = True

    @asynctest
    async def test_auth_touch_required(self):
        """Test auth failing with a security key not providing touch"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[self._privkey])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKCertAuthTouchNotRequired(_CheckSKAuth):
    """Unit tests for security key cert authentication without touch"""

    _sk_touch_required = False
    _sk_auth_touch_required = False
    _sk_cert = True

    @asynctest
    async def test_cert_auth_cert_touch_not_required(self):
        """Test authenticating with a security key cert not requiring touch"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', touch_required=False)

        async with self.connect(username='ckey',
                                client_keys=[(self._privkey, cert)]):
            pass

    @asynctest
    async def test_cert_auth_cert_touch_required(self):
        """Test cert auth failing with a security key cert requiring touch"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', touch_required=True)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[(self._privkey, cert)])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKCertAuthTouchRequired(_CheckSKAuth):
    """Unit tests for security key cert authentication failing without touch"""

    _sk_touch_required = False
    _sk_auth_touch_required = True
    _sk_cert = True

    @asynctest
    async def test_cert_auth_touch_required(self):
        """Test cert auth failing with a security key requiring touch"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', touch_required=False)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[(self._privkey, cert)])

    @asynctest
    async def test_cert_auth_cert_touch_required(self):
        """Test cert auth failing with a security key cert requiring touch"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', touch_required=True)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[(self._privkey, cert)])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKAuthVerifyRequired(_CheckSKAuth):
    """Unit tests for security key authentication requiring verification"""

    _sk_alg = 'sk-ecdsa-sha2-nistp256@openssh.com'
    _sk_auth_verify_required = True

    @asynctest
    async def test_auth_user_verified(self):
        """Test authenticating with a security key verifying the user"""

        with sk_user_verified():
            async with self.connect(username='ckey',
                                    client_keys=[self._privkey]):
                pass

    @asynctest
    async def test_auth_verify_required(self):
        """Test auth failing with a security key not verifying the user"""

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey', client_keys=[self._privkey])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKCertAuthVerifyNotRequired(_CheckSKAuth):
    """Unit tests for security key cert authentication verifying the user"""

    _sk_cert = True

    @asynctest
    async def test_cert_auth_cert_verify_not_required(self):
        """Test cert auth with a cert not requiring user verification"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey')

        async with self.connect(username='ckey',
                                client_keys=[(self._privkey, cert)]):
            pass

    @asynctest
    async def test_cert_auth_cert_user_verified(self):
        """Test cert auth with a cert requiring user verification"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', verify_required=True)

        with sk_user_verified():
            async with self.connect(username='ckey',
                                    client_keys=[(self._privkey, cert)]):
                pass

    @asynctest
    async def test_cert_auth_cert_verify_required(self):
        """Test cert auth failing with a cert requiring user verification"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey', verify_required=True)

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[(self._privkey, cert)])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKCertAuthVerifyRequired(_CheckSKAuth):
    """Unit tests for security key cert auth requiring verification"""

    _sk_cert = True
    _sk_auth_verify_required = True

    @asynctest
    async def test_cert_auth_user_verified(self):
        """Test cert auth with authorized_keys requiring verification"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey')

        with sk_user_verified():
            async with self.connect(username='ckey',
                                    client_keys=[(self._privkey, cert)]):
                pass

    @asynctest
    async def test_cert_auth_verify_required(self):
        """Test cert auth failing without required user verification"""

        cert = self._privkey.generate_user_certificate(
            self._privkey, 'name', principals='ckey')

        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(username='ckey',
                               client_keys=[(self._privkey, cert)])


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKHostAuth(_CheckSKAuth):
    """Unit tests for security key host authentication"""

    _sk_host = True

    @asynctest
    async def test_sk_host_auth(self):
        """Test a server using a security key as a host key"""

        pubkey = self._privkey.convert_to_public()

        async with self.connect(known_hosts=([pubkey], [], [])):
            pass


@unittest.skipUnless(sk_available, 'security key support not available')
class _TestSKHostCertAuth(_CheckSKAuth):
    """Unit tests for security key host cert authentication"""

    _sk_cert = True
    _sk_host = True

    @asynctest
    async def test_sk_host_auth(self):
        """Test a server host using a security key host certificate"""

        pubkey = self._privkey.convert_to_public()

        async with self.connect(known_hosts=([pubkey], [pubkey], [])):
            pass
