# Copyright (c) 2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for SSHSIG creation and validation"""

import hashlib
import os
import unittest

from typing import Any, Tuple

import asyncssh

from asyncssh.crypto import ed25519_available, mldsa_available
from asyncssh.packet import String, UInt32

from .sk_stub import sk_available, patch_sk, sk_user_verified
from .util import TempDirTestCase, get_test_key, x509_available


_CertKeyPair = Tuple[asyncssh.SSHKey, asyncssh.SSHCertificate]

_SK_MLDSA_ALGS = ('sk-mldsa44@openssh.com', 'sk-mldsa65@openssh.com',
                  'sk-mldsa87@openssh.com')


def _get_sk_algs():
    """Return the security key algorithms to test"""

    algs = ['sk-ecdsa-sha2-nistp256@openssh.com']

    if ed25519_available: # pragma: no branch
        algs.append('sk-ssh-ed25519@openssh.com')

    if mldsa_available: # pragma: no branch
        algs.extend(_SK_MLDSA_ALGS)

    return algs


class _TestSSHSIG(TempDirTestCase):
    """Unit tests for sshsig module"""

    _rsa_keypair: asyncssh.SSHKey
    _ecdsa_keypair: asyncssh.SSHKey
    _missing_keypair: asyncssh.SSHKey
    _good_cert_keypair: _CertKeyPair
    _bad_cert_keypair: _CertKeyPair
    _empty_cert_keypair: _CertKeyPair
    _user_cert_keypair: _CertKeyPair
    _host_cert_keypair: _CertKeyPair
    _force_cmd_cert_keypair: _CertKeyPair
    _source_addr_cert_keypair: _CertKeyPair
    _verify_cert_keypair: _CertKeyPair
    _ca_key: asyncssh.SSHKey

    @classmethod
    def setUpClass(cls):
        """Create public keys needed for test"""

        super().setUpClass()

        rsa_key = get_test_key('ssh-rsa', 0)
        ecdsa_key = get_test_key('ecdsa-sha2-nistp256', 0)
        missing_key = get_test_key('ssh-rsa', 1)
        ca_key = get_test_key('ecdsa-sha2-nistp256', 1)

        good_cert = ca_key.generate_user_certificate(
            rsa_key, 'id', principals=['principal'])

        bad_cert = ca_key.generate_user_certificate(
            ecdsa_key, 'id', principals=['principal'], valid_before='-1d')

        empty_cert = ca_key.generate_user_certificate(ecdsa_key, 'id')

        user_cert = ca_key.generate_user_certificate(
            ecdsa_key, 'id', principals=['principal'])

        host_cert = ca_key.generate_host_certificate(
            ecdsa_key, 'id', principals=['principal'])

        force_cmd_cert = ca_key.generate_user_certificate(
            ecdsa_key, 'id', principals=['principal'], force_command='ls')

        source_addr_cert = ca_key.generate_user_certificate(
            ecdsa_key, 'id', principals=['principal'],
            source_address=['127.0.0.1'])

        verify_cert = ca_key.generate_user_certificate(
            ecdsa_key, 'id', principals=['principal'], verify_required=True)

        cls._rsa_keypair = rsa_key
        cls._ecdsa_keypair = ecdsa_key
        cls._missing_keypair = missing_key
        cls._good_cert_keypair = (rsa_key, good_cert)
        cls._bad_cert_keypair = (ecdsa_key, bad_cert)
        cls._empty_cert_keypair = (ecdsa_key, empty_cert)
        cls._user_cert_keypair = (ecdsa_key, user_cert)
        cls._host_cert_keypair = (ecdsa_key, host_cert)
        cls._force_cmd_cert_keypair = (ecdsa_key, force_cmd_cert)
        cls._source_addr_cert_keypair = (ecdsa_key, source_addr_cert)
        cls._verify_cert_keypair = (ecdsa_key, verify_cert)
        cls._ca_key = ca_key

    @staticmethod
    def _build_signers(signers):
        """Build and import a list of allowed signers"""

        allowed_signers = '# Comment\n\n'

        for principals, options, keypair in signers:
            options = options + ' ' if options else ''

            if isinstance(keypair, tuple):
                pubkey = keypair[1].signing_key
            else:
                pubkey = keypair.convert_to_public()

            allowed_signers += (principals + ' ' + options +
                                pubkey.export_public_key().decode())

        return allowed_signers

    def _check_sshsig(self, keypair, hash_name='sha512', is_hashed=False,
                      raw=False, data_file=False, sig_file=False,
                      signers_type='file'):
        """Create and verify an SSHSIG signature"""

        data: Any = os.urandom(256)

        if is_hashed:
            data = hashlib.new(hash_name).digest()
        elif data_file:
            with open('data', 'wb') as f:
                f.write(data)

            data = 'data'

        sig: Any = asyncssh.create_sshsig(keypair, data, is_hashed=is_hashed,
                                          hash_name=hash_name, raw=raw)

        if sig_file:
            with open('sig', 'wb') as f:
                f.write(sig)

            sig = 'sig'

        options = 'cert-authority' if isinstance(keypair, tuple) else ''
        signers = self._build_signers([('*', options, keypair)])

        if signers_type == 'object':
            signers = asyncssh.import_allowed_signers(signers)
        else:
            with open('signers', 'w') as f:
                f.write(signers)

            signers = ['signers'] if signers_type == 'list' else 'signers'

        self.assertTrue(asyncssh.validate_sshsig(data, sig, 'principal',
                                                 signers, is_hashed=is_hashed))

    def test_allowed_signers_match(self):
        """Test matching against allowed signers"""

        tests: Tuple[Any, ...] = (
            ((('*', None, self._rsa_keypair),
              ('*', None, self._ecdsa_keypair),
              ('*', 'cert-authority', self._good_cert_keypair)),
             (('Match RSA key', self._rsa_keypair,
               'principal', 'file', True),
              ('Match ECDSA key', self._ecdsa_keypair,
               'principal', 'file', True),
              ('Match CA key', self._good_cert_keypair,
               'principal', 'file', True),
              ('No match', self._missing_keypair,
               'principal', 'file', False))),
            ((('principal*,!principal1', None, self._rsa_keypair),),
             (('Match principal', self._rsa_keypair,
               'principal', 'file', True),
              ('Exclude principal', self._rsa_keypair,
               'principal1', 'file', False))),
            ((('*', 'namespaces="file*,!file1"', self._rsa_keypair),),
             (('Match namespace', self._rsa_keypair,
               'principal', 'file', True),
              ('Exclude namespace', self._rsa_keypair,
               'principal', 'file1', False))),
            ((('*', 'valid-after=19700101Z,valid-before=29990101Z',
               self._rsa_keypair),),
             (('Match valid before/after', self._rsa_keypair,
               'principal', 'file', True),)),
            ((('*', 'valid-after=29990101Z', self._rsa_keypair),),
             (('Fail valid after', self._rsa_keypair,
               'principal', 'file', False),)),
            ((('*', 'valid-before=19700101Z', self._rsa_keypair),),
             (('Fail valid-before', self._rsa_keypair,
               'principal', 'file', False),)),
            ((('*', 'Namespaces="file1"', self._rsa_keypair),),
             (('Fail uppercase namespaces', self._rsa_keypair,
               'principal', 'file', False),)),
            ((('*', 'VALID-BEFORE=19700101Z', self._rsa_keypair),),
             (('Fail uppercase valid-before', self._rsa_keypair,
               'principal', 'file', False),))
        )

        for signers, matches in tests:
            allowed_signers = asyncssh.import_allowed_signers(
                self._build_signers(signers))

            for (msg, keypair, principal, namespace, match) in matches:
                with self.subTest(msg):
                    ca = isinstance(keypair, tuple)
                    pubkey = keypair[1].signing_key if ca else \
                             keypair.convert_to_public()
                    result = allowed_signers.validate(
                        pubkey, principal, namespace, ca)

                    self.assertEqual(result, match)

    def test_allowed_signers_errors(self):
        """Test various allowed signers key parsing errors"""

        tests = (
            ('No valid entries', '\n'),
            ('Missing end quote', '* xxx="a\n'),
            ('Data after quoted value', '* xxx="a"b\n'),
            ('Missing key', '*\n'),
            ('Bad key', '* xxx\n'),
            ('Unbalanced quote', '* xxx"\n'),
            ('Trailing backslash', '* xxx\\\n'),
            ('Missing option name', '* =xxx\n')
        )

        for msg, data in tests:
            with self.subTest(msg):
                with self.assertRaises(ValueError):
                    asyncssh.import_allowed_signers(data)

    def test_allowed_signers_bad_options(self):
        """Test allowed signers options which OpenSSH rejects"""

        tests = (
            ('Misspelled namespaces', 'namespace="file"'),
            ('Misspelled valid-before', 'valid_before=29990101Z'),
            ('Unknown option', 'xxx="a"'),
            ('Unknown flag', 'xxx'),
            ('Unknown flag then value', 'xxx,xxx="a"'),
            ('Namespaces without value', 'namespaces'),
            ('Valid-after without value', 'valid-after'),
            ('Cert-authority with value', 'cert-authority="a"'),
            ('Touch-required with value', 'touch-required="a"'),
            ('Misspelled no-verify-required', 'not-verify-required'),
            ('Duplicate namespaces', 'namespaces="file",namespaces="git"'),
            ('Duplicate valid-before',
             'valid-before=29990101Z,valid-before=19700101Z'),
            ('Duplicate option with different case',
             'valid-after=19700101Z,VALID-AFTER=29990101Z'),
            ('Bad option after good ones',
             'cert-authority,namespaces="file",valid_after=19700101Z'),
            ('Malformed valid-before', 'valid-before=202612241'),
            ('Overlong valid-before', 'valid-before=202612241230450'),
            ('Valid-before with only a few digits', 'valid-before=3600')
        )

        for msg, options in tests:
            with self.subTest(msg):
                with self.assertRaises(ValueError):
                    asyncssh.import_allowed_signers(self._build_signers(
                        [('*', options, self._rsa_keypair)]))

        signers = self._build_signers(
            [('*', 'cert-authority,CERT-AUTHORITY,Namespaces="file"',
              self._good_cert_keypair)])

        self.assertIsNotNone(asyncssh.import_allowed_signers(signers))

    def test_allowed_signers_skip_unsupported_key(self):
        """Test allowed signers lines with an unsupported key are skipped"""

        good = self._build_signers([('*', '', self._rsa_keypair)])

        for msg, line in (
                ('Unknown key type', '* ssh-xxx AAAAB3NzaC1\n'),
                ('Bad key data', '* ssh-rsa !!!\n'),
                ('Option and unknown key type',
                 '* namespaces="file" ssh-xxx AAAAB3NzaC1\n'),
                ('Bad option and unknown key type',
                 '* xxx="a" ssh-xxx AAAAB3NzaC1\n'),
                ('Bad flag then value and unknown key type',
                 '* xxx,xxx="a" ssh-xxx AAAAB3NzaC1\n')):
            with self.subTest(msg):
                signers = asyncssh.import_allowed_signers(line + good)

                self.assertTrue(signers.validate(
                    self._rsa_keypair.convert_to_public(),
                    'principal', 'file'))

    def test_sshsig_create_errors(self):
        """Test SSHSIG create errors"""

        tests: Tuple[Tuple[str, Any], ...] = (
            ('Unsupported hash', {'hash_name': 'xxx'}),
            ('Empty namespace value', {'namespace': ''}),
            ('Incorrect hash size', {'is_hashed': True}),
            ('No signing key specified', {'key': []}),
            ('Host certificate', {'key': self._host_cert_keypair})
        )

        for msg, kwargs in tests:
            with self.subTest(msg):
                with self.assertRaises(ValueError):
                    if 'key' in kwargs:
                        asyncssh.create_sshsig(data=b'', **kwargs)
                    else:
                        asyncssh.create_sshsig(self._rsa_keypair,
                                               b'', **kwargs)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_sshsig_x509_cert(self):
        """Test SSHSIG create error with an X.509 certificate"""

        key = self._rsa_keypair
        cert = key.generate_x509_user_certificate(key, 'OU=name')

        with self.assertRaises(ValueError):
            asyncssh.create_sshsig((key, cert), b'')

    def test_sshsig_namespace(self):
        """Test SSHSIG namespace matching"""

        sig = asyncssh.create_sshsig(self._rsa_keypair, b'data',
                                     namespace='git')
        signers = self._build_signers([('*', '', self._rsa_keypair)]).encode()

        for msg, kwargs, result in (
                ('Default namespace', {}, False),
                ('Matching namespace', {'namespace': 'git'}, True),
                ('Mismatched namespace', {'namespace': 'file'}, False),
                ('Namespace case mismatch', {'namespace': 'Git'}, False),
                ('Namespace pattern', {'namespace': 'g*'}, False),
                ('Any namespace', {'namespace': None}, True)):
            with self.subTest(msg):
                self.assertEqual(asyncssh.validate_sshsig(
                    b'data', sig, 'principal', signers, **kwargs), result)

    def test_sshsig_any_namespace_signers(self):
        """Test allowed signers namespaces with any namespace accepted"""

        sig = asyncssh.create_sshsig(self._rsa_keypair, b'data',
                                     namespace='git')
        signers = self._build_signers(
            [('*', 'namespaces="file"', self._rsa_keypair)]).encode()

        self.assertFalse(asyncssh.validate_sshsig(
            b'data', sig, 'principal', signers, namespace=None))

    def test_sshsig_signature_errors(self):
        """Test SSHSIG signature errors"""

        tests = (
            ('No signature header', b'xxx'),
            ('Incomplete signature header', b'-'),
            ('Bad signature header', b'-----BEGIN XXX-----\n'),
            ('Missing signature footer', b'-----BEGIN SSH SIGNATURE-----\n'),
            ('Bad base64 data', b'-----BEGIN SSH SIGNATURE-----\nXXX\n'
                                b'-----END SSH SIGNATURE-----\n'),
            ('Bad SSHSIG magic', b'XXXSIG'),
            ('Missing SSHSIG version', b'SSHSIG'),
            ('Bad SSHSIG version', b'SSHSIG' + UInt32(2)),
            ('Bad public key', b'SSHSIG' + UInt32(1) + String(b'xxx')),
            ('Bad namespace', b'SSHSIG' + UInt32(1) +
                 String(self._rsa_keypair.public_data) + String(b'\xff')),
            ('Bad signature', b'SSHSIG' + UInt32(1) +
                 String(self._rsa_keypair.public_data) + String('file') +
                 String(b'') + String(b'sha256') + String(b'')),
        )

        for msg, sig in tests:
            with self.subTest(msg):
                self.assertFalse(asyncssh.validate_sshsig(b'', sig, '', b''))

        unsupported_hash = b'SSHSIG' + UInt32(1) + \
            String(self._rsa_keypair.public_data) + String('file') + \
            String(b'') + String(b'xxx') + String(b'')

        empty_namespace = b'SSHSIG' + UInt32(1) + \
            String(self._rsa_keypair.public_data) + String('') + \
            String(b'') + String(b'sha256') + String(b'')

        for msg, sig, kwargs in (
                ('Unsupported hash', unsupported_hash, {}),
                ('Empty namespace', empty_namespace, {'namespace': None}),
                ('Incorrect hash size',
                 asyncssh.create_sshsig(self._rsa_keypair, b''),
                 {'is_hashed': True})):
            with self.subTest(msg):
                self.assertFalse(asyncssh.validate_sshsig(
                    b'', sig, '', b'', **kwargs))

    def test_sshsig_validate_errors(self):
        """Test SSHSIG validate errors"""

        tests = (
            ('Mismatched principal', 'xxx', self._rsa_keypair),
            ('Mismatched CA principal', 'xxx', self._good_cert_keypair),
            ('Expired certificate', 'principal', self._bad_cert_keypair),
            ('Empty certificate principals', 'principal',
             self._empty_cert_keypair),
            ('Certificate force-command', 'principal',
             self._force_cmd_cert_keypair),
            ('Certificate source-address', 'principal',
             self._source_addr_cert_keypair)
        )

        data = os.urandom(256)

        allowed_signers = self._build_signers(
            (('principal', None, self._rsa_keypair),
             ('principal', 'cert-authority', self._good_cert_keypair)))

        for msg, principal, keypair in tests:
            with self.subTest(msg):
                sig = asyncssh.create_sshsig(keypair, data)
                self.assertFalse(asyncssh.validate_sshsig(
                    data, sig, principal, allowed_signers.encode()))

    def test_sshsig_rsa_sig_algorithms(self):
        """Test SSHSIG validation of RSA signature algorithms"""

        data = os.urandom(256)

        data_to_sign = (b'SSHSIG' + String('file') + String(b'') +
                        String(b'sha512') + String(hashlib.sha512(data).digest()))

        allowed_signers = self._build_signers(
            (('principal', None, self._rsa_keypair),))

        for sig_alg in sorted(self._rsa_keypair.all_sig_algorithms):
            with self.subTest(sig_alg=sig_alg):
                sig = (b'SSHSIG' + UInt32(1) +
                       String(self._rsa_keypair.public_data) +
                       String('file') + String(b'') + String(b'sha512') +
                       String(self._rsa_keypair.sign(data_to_sign, sig_alg)))

                self.assertEqual(
                    asyncssh.validate_sshsig(data, sig, 'principal',
                                             allowed_signers.encode()),
                    sig_alg in (b'rsa-sha2-256', b'rsa-sha2-512'))

    def test_sshsig_ca_signature_alg(self):
        """Test SSHSIG validation checking the CA signature algorithm"""

        data = os.urandom(256)
        rsa_key, _ = self._good_cert_keypair

        for sig_alg, result in (('rsa-sha2-256', True), ('ssh-rsa', False)):
            with self.subTest(sig_alg=sig_alg):
                cert = rsa_key.generate_user_certificate(
                    rsa_key, 'id', principals=['principal'], sig_alg=sig_alg)
                keypair = (rsa_key, cert)

                allowed_signers = self._build_signers(
                    (('principal', 'cert-authority', keypair),))

                sig = asyncssh.create_sshsig(keypair, data)

                self.assertEqual(asyncssh.validate_sshsig(
                    data, sig, 'principal', allowed_signers.encode()), result)

    def test_sshsig_host_cert(self):
        """Test SSHSIG validation rejecting a host certificate"""

        data = os.urandom(256)

        _, user_cert = self._user_cert_keypair
        _, host_cert = self._host_cert_keypair

        allowed_signers = self._build_signers(
            (('principal', 'cert-authority', self._user_cert_keypair),))

        sig = asyncssh.create_sshsig(self._user_cert_keypair, data, raw=True)

        self.assertTrue(asyncssh.validate_sshsig(
            data, sig, 'principal', allowed_signers.encode()))

        # The signed data doesn't cover the certificate, so swapping in a
        # host certificate for the same key leaves the signature valid
        sig = sig.replace(String(user_cert.public_data),
                          String(host_cert.public_data))

        self.assertFalse(asyncssh.validate_sshsig(
            data, sig, 'principal', allowed_signers.encode()))

    def test_sshsig_verify_required_non_sk(self):
        """Test SSHSIG cert requiring verification with a non-SK key"""

        self._check_sshsig(self._verify_cert_keypair)

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    def test_sshsig_verify_required(self):
        """Test SSHSIG cert requiring user verification with an SK key"""

        data = os.urandom(256)

        for alg_name in _get_sk_algs():
            sk_key = get_test_key(alg_name)

            for verify_required in (False, True):
                cert = self._ca_key.generate_user_certificate(
                    sk_key, 'id', principals=['principal'],
                    verify_required=verify_required)

                keypair = (sk_key, cert)

                allowed_signers = self._build_signers(
                    (('principal', 'cert-authority', keypair),)).encode()

                for user_verified in (False, True):
                    with self.subTest(alg_name=alg_name,
                                      verify_required=verify_required,
                                      user_verified=user_verified):
                        if user_verified:
                            with sk_user_verified():
                                sig = asyncssh.create_sshsig(keypair, data)
                        else:
                            sig = asyncssh.create_sshsig(keypair, data)

                        self.assertEqual(asyncssh.validate_sshsig(
                            data, sig, 'principal', allowed_signers),
                            user_verified or not verify_required)

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    def test_sshsig_sk(self):
        """Test SSHSIG signatures made with security keys"""

        for alg_name in _get_sk_algs():
            with self.subTest(alg_name=alg_name):
                sk_key = get_test_key(alg_name)

                cert = self._ca_key.generate_user_certificate(
                    sk_key, 'id', principals=['principal'])

                self._check_sshsig(sk_key)
                self._check_sshsig((sk_key, cert))

                sig = asyncssh.create_sshsig(sk_key, b'data')

                for signer, data, result in (
                        (sk_key, b'data', True),
                        (sk_key, b'xxx', False),
                        (self._ecdsa_keypair, b'data', False)):
                    signers = self._build_signers((('principal', '', signer),))

                    self.assertEqual(asyncssh.validate_sshsig(
                        data, sig, 'principal', signers.encode()), result)

    @unittest.skipUnless(sk_available and mldsa_available,
                         'security key ML-DSA support not available')
    @patch_sk([2])
    def test_sshsig_sk_mldsa_ca(self):
        """Test SSHSIG cert signed by a CA algorithm disabled by default"""

        for alg_name in _SK_MLDSA_ALGS:
            with self.subTest(alg_name=alg_name):
                ca_key = get_test_key(alg_name)

                cert = ca_key.generate_user_certificate(
                    self._ecdsa_keypair, 'id', principals=['principal'])

                keypair = (self._ecdsa_keypair, cert)

                signers = self._build_signers(
                    (('principal', 'cert-authority', keypair),))

                sig = asyncssh.create_sshsig(keypair, b'data')

                self.assertFalse(asyncssh.validate_sshsig(
                    b'data', sig, 'principal', signers.encode()))

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    def test_allowed_signers_sk_options(self):
        """Test allowed signers options for security keys"""

        tests = (
            ('', False, False),
            ('touch-required', True, False),
            ('verify-required', False, True),
            ('Touch-Required,VERIFY-REQUIRED', True, True),
            ('no-touch-required,no-verify-required', False, False),
            ('touch-required,no-touch-required', False, False),
            ('no-verify-required,verify-required', False, True))

        data = os.urandom(256)

        for alg in ('sk-ssh-ed25519@openssh.com',
                    'sk-ecdsa-sha2-nistp256@openssh.com'):
            for touched in (False, True):
                sk_key = asyncssh.generate_private_key(
                    alg, touch_required=touched)

                cert = self._ca_key.generate_user_certificate(
                    sk_key, 'id', principals=['principal'])

                for keypair, ca in ((sk_key, ''),
                                    ((sk_key, cert), 'cert-authority')):
                    sig = asyncssh.create_sshsig(keypair, data)

                    with sk_user_verified():
                        verified_sig = asyncssh.create_sshsig(keypair, data)

                    for options, need_touch, need_verify in tests:
                        signers = self._build_signers(
                            (('principal',
                              ','.join(filter(None, (ca, options))),
                              keypair),)).encode()

                        for verified in (False, True):
                            with self.subTest(alg=alg, ca=ca, options=options,
                                              touched=touched,
                                              verified=verified):
                                self.assertEqual(
                                    asyncssh.validate_sshsig(
                                        data, verified_sig if verified
                                        else sig, 'principal', signers),
                                    (touched or not need_touch) and
                                    (verified or not need_verify))

    @unittest.skipUnless(sk_available, 'security key support not available')
    @patch_sk([2])
    def test_allowed_signers_sk_multiple_entries(self):
        """Test a later entry allowing what an earlier one doesn't"""

        sk_key = asyncssh.generate_private_key('sk-ssh-ed25519@openssh.com',
                                               touch_required=False)

        data = os.urandom(256)
        sig = asyncssh.create_sshsig(sk_key, data)

        for options, valid in (('verify-required', False), ('', True)):
            with self.subTest(options=options):
                signers = self._build_signers(
                    (('principal', 'touch-required', sk_key),
                     ('principal', options, sk_key))).encode()

                self.assertEqual(asyncssh.validate_sshsig(
                    data, sig, 'principal', signers), valid)

    def test_allowed_signers_sk_options_non_sk(self):
        """Test security key options being ignored on other keys"""

        data = os.urandom(256)
        sig = asyncssh.create_sshsig(self._ecdsa_keypair, data)

        signers = self._build_signers(
            (('principal', 'touch-required,verify-required',
              self._ecdsa_keypair),)).encode()

        self.assertTrue(asyncssh.validate_sshsig(
            data, sig, 'principal', signers))

    def test_sshsig(self):
        """Test creating and verifying SSHSIG signatures"""

        for hash_name in ('sha256', 'sha512'):
            self._check_sshsig(self._rsa_keypair, hash_name=hash_name)

        self._check_sshsig(self._ecdsa_keypair)
        self._check_sshsig(self._good_cert_keypair)
        self._check_sshsig(self._rsa_keypair, is_hashed=True)
        self._check_sshsig(self._rsa_keypair, raw=True)
        self._check_sshsig(self._rsa_keypair, data_file=True)
        self._check_sshsig(self._rsa_keypair, sig_file=True)
        self._check_sshsig(self._rsa_keypair, signers_type='list')
        self._check_sshsig(self._rsa_keypair, signers_type='object')
