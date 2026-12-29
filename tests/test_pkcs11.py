# Copyright (c) 2020-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for AsyncSSH PKCS#11 security token support"""

import copy
import gc
import unittest

import asyncssh
from asyncssh import pkcs11

from .pkcs11_stub import PKCS11Lib, pkcs11_available
from .pkcs11_stub import get_pkcs11_public_keys, get_pkcs11_certs
from .pkcs11_stub import stub_pkcs11, unstub_pkcs11
from .server import ServerTestCase
from .util import asynctest

if pkcs11_available: # pragma: no branch
    from pkcs11 import Attribute, KeyType
    from pkcs11.exceptions import PinIncorrect, UserNotLoggedIn


class _CheckPKCS11Auth(ServerTestCase):
    """Common code for testing security key authentication"""

    _certs_available = False

    _pkcs11_tokens = [
        ('Token 1', b'1234', [('ssh-rsa',             'RSA key'),
                              ('ecdsa-sha2-nistp256', 'EC key 1')]),
        ('Token 2', b'5678', [('ecdsa-sha2-nistp384', 'EC key 2'),
                              ('ssh-ed25519',         'Ed25519 key'),
                              ('ssh-ed448',           'Ed448 key')])
    ]

    @classmethod
    async def start_server(cls):
        """Start an SSH server which supports security key authentication"""

        cls.addClassCleanup(unstub_pkcs11, stub_pkcs11(cls._pkcs11_tokens))

        pubkeys = get_pkcs11_public_keys()
        certs = get_pkcs11_certs()
        cls._certs_available = bool(certs)

        for cert in certs:
            cert.append_certificate('auth_keys')

        for key in pubkeys:
            key.append_public_key('auth_keys')

        if pubkeys:
            ca_key = asyncssh.read_private_key('ckey')

            cert = ca_key.generate_user_certificate(pubkeys[0], 'name',
                                                    principals=['ckey'])

            with open('auth_keys', 'a') as auth_keys:
                auth_keys.write('cert-authority ')

            ca_key.append_public_key('auth_keys')
            cert.write_certificate('pkcs11_cert.pub')

        client_keys = 'auth_keys' if cls._pkcs11_tokens else ()

        return await cls.create_server(authorized_client_keys=client_keys,
                                       x509_trusted_certs=certs)


@unittest.skipUnless(pkcs11_available, 'pkcs11 support not available')
class _TestPKCS11TokenNotFound(_CheckPKCS11Auth):
    """Unit tests for PKCS#11 authentication with no token found"""

    _pkcs11_tokens = []

    @asynctest
    async def test_key_not_found(self):
        """Test PKCS#11 with no token found"""

        self.assertEqual(asyncssh.load_pkcs11_keys('xxx'), [])


@unittest.skipUnless(pkcs11_available, 'pkcs11 support not available')
class _TestPKCS11Auth(_CheckPKCS11Auth):
    """Unit tests for PKCS#11 authentication"""

    @asynctest
    async def test_load_keys(self):
        """Test loading keys and certs from PKCS#11 tokens"""

        keys = asyncssh.load_pkcs11_keys('xxx')
        self.assertEqual(len(keys), 10 if self._certs_available else 5)

    @asynctest
    async def test_load_keys_without_certs(self):
        """Test loading keys without certs from PKCS#11 tokens"""

        keys = asyncssh.load_pkcs11_keys('xxx', load_certs=False)
        self.assertEqual(len(keys), 5)

    @asynctest
    async def test_match_token_label(self):
        """Test matching on PKCS#11 token label"""

        keys = asyncssh.load_pkcs11_keys('xxx', token_label='Token 2')
        self.assertEqual(len(keys), 6 if self._certs_available else 3)

    @asynctest
    async def test_match_token_serial(self):
        """Test matching on PKCS#11 token serial number"""

        keys = asyncssh.load_pkcs11_keys('xxx', token_serial='1234')
        self.assertEqual(len(keys), 4 if self._certs_available else 2)

    @asynctest
    async def test_match_token_serial_bytes(self):
        """Test matching on PKCS#11 token serial number as bytes"""

        keys = asyncssh.load_pkcs11_keys('xxx', token_serial=b'1234')
        self.assertEqual(len(keys), 4 if self._certs_available else 2)

    @asynctest
    async def test_match_key_label(self):
        """Test matching on PKCS#11 key label"""

        keys = asyncssh.load_pkcs11_keys('xxx', key_label='EC key 2')
        self.assertEqual(len(keys), 2 if self._certs_available else 1)

    @asynctest
    async def test_match_key_id(self):
        """Test matching on PKCS#11 key id"""

        keys = asyncssh.load_pkcs11_keys('xxx', key_id='02')
        self.assertEqual(len(keys), 4 if self._certs_available else 2)

    @asynctest
    async def test_match_key_id_bytes(self):
        """Test matching on PKCS#11 key id as bytes"""

        keys = asyncssh.load_pkcs11_keys('xxx', key_id=b'\x02')
        self.assertEqual(len(keys), 4 if self._certs_available else 2)

    def test_copy_keys(self):
        """Test that copied keys hold their own session reference"""

        gc.collect()
        self.assertEqual(pkcs11.SSHPKCS11Session.session_count(), 0)

        keys = asyncssh.load_pkcs11_keys('xxx')

        copies = [copy.copy(key) for key in keys]
        del copies

        self.assertGreater(pkcs11.SSHPKCS11Session.session_count(), 0)

        del keys
        gc.collect()
        self.assertEqual(pkcs11.SSHPKCS11Session.session_count(), 0)

    @asynctest
    async def test_pkcs11_auth(self):
        """Test authenticating with PKCS#11 token"""

        async with self.connect(username='ckey', pkcs11_provider='xxx'):
            pass

    @asynctest
    async def test_pkcs11_load_keys(self):
        """Test authenticating with explicitly loaded PKCS#11 keys"""

        for key in asyncssh.load_pkcs11_keys('xxx'):
            for alg in key.sig_algorithms:
                sig_alg = alg.decode('ascii')

                # Disable unit tests that involve SHA-1 hashes
                if sig_alg in ('ssh-rsa', 'x509v3-ssh-rsa'):
                    continue

                with self.subTest(key=key.get_comment(), sig_alg=sig_alg):
                    async with self.connect(
                            username='ckey', pkcs11_provider='xxx',
                            client_keys=[key], signature_algs=[sig_alg]):
                        pass

    @asynctest
    async def test_pkcs11_with_replaced_cert(self):
        """Test authenticating with a PKCS#11 key with replaced cert"""

        ckey = asyncssh.load_pkcs11_keys('xxx')[1]

        async with self.connect(username='ckey', pkcs11_provider='xxx',
                                client_keys=[(ckey, 'pkcs11_cert.pub')]):
            pass


@unittest.skipUnless(pkcs11_available, 'pkcs11 support not available')
class _TestPKCS11PublicKey(_CheckPKCS11Auth):
    """Unit tests for getting public keys from PKCS#11 tokens"""

    _key_names = ['RSA key', 'EC key 1', 'EC key 2',
                  'Ed25519 key', 'Ed448 key']
    _other_names = [name for name in _key_names if name != 'EC key 1']

    def setUp(self):
        """Undo changes made to the tokens by other tests"""

        super().setUp()

        # Make sure sessions with the old tokens are closed
        gc.collect()

        PKCS11Lib.init_tokens(self._pkcs11_tokens)

    def _check_keys(self, expected):
        """Check which keys can be loaded, and return them"""

        keys = asyncssh.load_pkcs11_keys('xxx', load_certs=False)
        self.assertEqual([key.get_comment() for key in keys], expected)

        return keys

    @asynctest
    async def test_separate_public_keys(self):
        """Test tokens with public keys only in separate objects"""

        for token, (_, _, keys) in zip(PKCS11Lib.tokens, self._pkcs11_tokens):
            token.pubkey_objs[:] = [token.get_key(name).split_public()
                                    for _, name in keys]

        for key in self._check_keys(self._key_names):
            with self.subTest(key=key.get_comment()):
                async with self.connect(username='ckey', client_keys=[key]):
                    pass

    def test_missing_public_key(self):
        """Test skipping a key with no public key"""

        token = PKCS11Lib.tokens[0]
        token.get_key('RSA key').split_public()

        self._check_keys(self._key_names[1:])

    def test_ambiguous_public_key(self):
        """Test skipping a key with more than one matching public key"""

        token = PKCS11Lib.tokens[0]
        ec_pub = token.get_key('EC key 1').split_public()
        token.pubkey_objs[:] = [ec_pub, ec_pub]

        self._check_keys(self._other_names)

    def test_missing_key_id(self):
        """Test skipping a key with no public key or key ID"""

        token = PKCS11Lib.tokens[0]
        key = token.get_key('EC key 1')
        key.id = b''
        token.pubkey_objs[:] = [key.split_public()]

        self._check_keys(self._other_names)

    def test_invalid_public_key(self):
        """Test skipping a key with an invalid public key"""

        key = PKCS11Lib.tokens[0].get_key('EC key 1')
        # pylint: disable-next=possibly-used-before-assignment
        key.set_public_attr(Attribute.EC_POINT, b'\x04\x01\x00')

        self._check_keys(self._other_names)

    def test_invalid_separate_public_key(self):
        """Test skipping a key with an invalid separate public key"""

        token = PKCS11Lib.tokens[0]
        key = token.get_key('EC key 1')
        key.set_public_attr(Attribute.EC_POINT, b'\x04\x01\x00')
        token.pubkey_objs[:] = [key.split_public()]

        self._check_keys(self._other_names)

    def test_unsupported_key_type(self):
        """Test skipping a key with an unsupported key type"""

        # pylint: disable-next=possibly-used-before-assignment
        PKCS11Lib.tokens[0].get_key('EC key 1').key_type = KeyType.DSA

        self._check_keys(self._other_names)

    def test_eddsa_public_key_formats(self):
        """Test the forms of EdDSA curves and public keys used by tokens"""

        expected = [key.public_data for key in
                    self._check_keys(self._key_names)]

        for name, params in (('Ed25519 key', b'\x13\x0cedwards25519'),
                             ('Ed448 key', b'\x13\x0aedwards448')):
            key = PKCS11Lib.tokens[1].get_key(name)
            key.set_public_attr(Attribute.EC_PARAMS, params)
            key.set_public_attr(Attribute.EC_POINT,
                                key[Attribute.EC_POINT][2:])

        self.assertEqual([key.public_data for key in
                          self._check_keys(self._key_names)], expected)

    def test_unknown_eddsa_curve(self):
        """Test skipping an EdDSA key with an unknown curve"""

        key = PKCS11Lib.tokens[1].get_key('Ed448 key')
        key.set_public_attr(Attribute.EC_PARAMS, b'\x13\x01x')

        self._check_keys(self._key_names[:-1])

    @asynctest
    async def test_always_authenticate(self):
        """Test a key which needs the PIN for every signature"""

        PKCS11Lib.tokens[0].get_key('EC key 1').set_always_auth('1234')

        for _ in range(2):
            async with self.connect(username='ckey', pkcs11_provider='xxx',
                                    pkcs11_pin='1234',
                                    signature_algs=['ecdsa-sha2-nistp256']):
                pass

    def test_always_authenticate_without_pin(self):
        """Test a key which needs the PIN when no PIN was provided"""

        PKCS11Lib.tokens[0].get_key('EC key 1').set_always_auth('1234')

        key, = asyncssh.load_pkcs11_keys('xxx', key_label='EC key 1',
                                         load_certs=False)

        # pylint: disable-next=possibly-used-before-assignment
        with self.assertRaises(UserNotLoggedIn):
            key.sign(b'data')

    def test_always_authenticate_pin_changed(self):
        """Test that a PIN which is no longer valid is only tried once"""

        priv = PKCS11Lib.tokens[0].get_key('EC key 1')
        priv.set_always_auth('5678')

        key, = asyncssh.load_pkcs11_keys('xxx', '1234', key_label='EC key 1',
                                         load_certs=False)

        # pylint: disable-next=possibly-used-before-assignment
        with self.assertRaises(PinIncorrect):
            key.sign(b'data')

        with self.assertRaises(UserNotLoggedIn):
            key.sign(b'data')

        self.assertEqual(priv.pin_failures, 1)
