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

"""Unit tests for matching against authorized_keys file"""

from typing import Any, List
import unittest

import asyncssh

from .util import TempDirTestCase, get_test_key, x509_available


class _TestAuthorizedKeys(TempDirTestCase):
    """Unit tests for auth_keys module"""

    keylist: List[str] = []
    imported_keylist: List[asyncssh.SSHKey] = []

    certlist: List[str] = []
    imported_certlist: List[Any] = []

    @classmethod
    def setUpClass(cls):
        """Create public keys needed for test"""

        super().setUpClass()

        for i in range(3):
            key = get_test_key('ssh-rsa', i)
            cls.keylist.append(key.export_public_key().decode('ascii'))
            cls.imported_keylist.append(key.convert_to_public())

            if x509_available: # pragma: no branch
                subject = f'CN=cert{i}'
                cert = key.generate_x509_user_certificate(key, subject)
                cls.certlist.append(cert.export_certificate().decode('ascii'))
                cls.imported_certlist.append(cert)

    def build_keys(self, keys, x509=False, from_file=False):
        """Build and import a list of authorized keys"""

        auth_keys = '# Comment line\n   # Comment line with whitespace\n\n'

        for options in keys:
            options = options + ' ' if options else ''
            keynum = 1 if 'cert-authority' in options else 0
            key_or_cert = (self.certlist if x509 else self.keylist)[keynum]

            auth_keys += options + key_or_cert

        if from_file:
            with open('authorized_keys', 'w') as f:
                f.write(auth_keys)

            return asyncssh.read_authorized_keys('authorized_keys')
        else:
            return asyncssh.import_authorized_keys(auth_keys)

    def match_keys(self, tests, x509=False):
        """Match against authorized keys"""

        for keys, matches in tests:
            auth_keys = self.build_keys(keys, x509)
            for (msg, keynum, client_host, \
                    client_addr, cert_principals, match) in matches:
                with self.subTest(msg, x509=x509):
                    if x509:
                        result, trusted_cert = auth_keys.validate_x509(
                            self.imported_certlist[keynum], client_host,
                            client_addr)
                        if (trusted_cert and trusted_cert.subject !=
                                self.imported_certlist[keynum].subject):
                            result = None
                    else:
                        result = auth_keys.validate(
                            self.imported_keylist[keynum], client_host,
                            client_addr, cert_principals, keynum == 1)

                    self.assertEqual(result is not None, match)

    def test_matches(self):
        """Test authorized keys matching"""

        tests = (
            ((None, 'cert-authority'),
             (('Match key or cert', 0, '1.2.3.4', '1.2.3.4', None, True),
              ('Match CA key or cert', 1, '1.2.3.4', '1.2.3.4', None, True),
              ('No match', 2, '1.2.3.4', '1.2.3.4', None, False))),
            (('from="1.2.3.4"',),
             (('Match IP', 0, '1.2.3.4', '1.2.3.4', None, True),)),
            (('From="1.2.3.4"',),
             (('Match uppercase from', 0, '1.2.3.4', '1.2.3.4', None, True),
              ('Exclude uppercase from', 0, '1.2.3.5', '1.2.3.5',
               None, False))),
            (('expiry-time="29990101Z"',),
             (('Match before expiry time', 0, '1.2.3.4', '1.2.3.4',
               None, True),)),
            (('Expiry-Time="19700102",expiry-time="29990101Z"',),
             (('Exclude after expiry time', 0, '1.2.3.4', '1.2.3.4',
               None, False),)),
            (('from="1.2.3.0/24,!1.2.3.5"',),
             (('Match subnet', 0, '1.2.3.4', '1.2.3.4', None, True),
              ('Exclude IP', 0, '1.2.3.5', '1.2.3.5', None, False))),
            (('from="localhost*"',),
             (('Match host name', 0, 'localhost', '127.0.0.1', None, True),)),
            (('from="LOCAL*,!LOCALHOST"',),
             (('Match host name case', 0, 'localdomain', '127.0.0.1',
               None, True),
              ('Exclude host name case', 0, 'localhost', '127.0.0.1',
               None, False))),
            (('from="1.2.3.*,!1.2.3.5*"',),
             (('Match host pattern', 0, '1.2.3.4', '1.2.3.4', None, True),
              ('Exclude host pattern', 0, '1.2.3.5', '1.2.3.5',
               None, False))),
            (('principals="cert*,!cert1"',),
             (('Match principal', 0, '1.2.3.4', '1.2.3.4',
               ['cert0'], True),)),
            (('principals="Cert*"',),
             (('Principal case', 0, '1.2.3.4', '1.2.3.4',
               ['cert0'], False),)),
            (('cert-authority,principals="cert*,!cert1"',),
             (('Exclude principal', 1, '1.2.3.4', '1.2.3.4',
               ['cert1'], False),))
        )

        self.match_keys(tests)

        if x509_available: # pragma: no branch
            self.match_keys(tests, x509=True)

    def test_options(self):
        """Test authorized keys returned option values"""

        tests = (
            ('Command', 'command="ls abc"', {'command': 'ls abc'}),
            ('PermitOpen', 'permitopen="xxx:123"',
             {'permitopen': {('xxx', 123)}}),
            ('PermitOpen IPv6 address', 'permitopen="[fe80::1]:123"',
             {'permitopen': {('fe80::1', 123)}}),
            ('PermitOpen wildcard port', 'permitopen="xxx:*"',
             {'permitopen': {('xxx', None)}}),
            ('PermitListen', 'permitlisten="Host:123"',
             {'permitlisten': {('host', 123)}}),
            ('PermitListen bare port', 'permitlisten="123"',
             {'permitlisten': {('*', 123)}}),
            ('PermitListen IPv6 address', 'permitlisten="[::1]:*"',
             {'permitlisten': {('::1', None)}}),
            ('Expiry time', 'expiry-time="20300101Z",expiry-time="20400101Z"',
             {'expiry-time': 1893456000}),
            ('Uppercase option names', 'COMMAND="ls",No-Pty',
             {'command': 'ls', 'no-pty': True}),
            ('Restrict', 'restrict',
             {'restrict': True, 'no-agent-forwarding': True,
              'no-port-forwarding': True, 'no-pty': True,
              'no-user-rc': True, 'no-x11-forwarding': True}),
            ('Restrict with permissions granted', 'restrict,pty,X11-Forwarding',
             {'restrict': True, 'no-agent-forwarding': True,
              'no-port-forwarding': True, 'pty': True,
              'no-user-rc': True, 'x11-forwarding': True}),
            ('Permission granted before restrict', 'pty,restrict',
             {'restrict': True, 'no-agent-forwarding': True,
              'no-port-forwarding': True, 'no-pty': True,
              'no-user-rc': True, 'no-x11-forwarding': True}),
            ('Permission revoked then granted', 'no-pty,pty', {'pty': True}),
            ('Permission granted then revoked', 'pty,no-pty', {'no-pty': True}),
            ('Touch not required then required',
             'no-touch-required,Touch-Required', {'touch-required': True}),
            ('Touch required then not required',
             'touch-required,no-touch-required', {'no-touch-required': True}),
            ('Verify required then not required',
             'verify-required,No-Verify-Required',
             {'no-verify-required': True}),
            ('Verify not required then required',
             'no-verify-required,verify-required', {'verify-required': True}),
            ('Security key options with restrict',
             'no-touch-required,verify-required,restrict',
             {'no-touch-required': True, 'verify-required': True,
              'restrict': True, 'no-agent-forwarding': True,
              'no-port-forwarding': True, 'no-pty': True,
              'no-user-rc': True, 'no-x11-forwarding': True}),
            ('Unknown option', 'foo=abc,foo=def', {'foo': ['abc', 'def']}),
            ('Escaped value', 'environment="FOO=\\"xxx\\""',
             {'environment': {'FOO': '"xxx"'}}),
            ('Backslash not before quote',
             r'command="printf a\nb C:\tools\\run"',
             {'command': r'printf a\nb C:\tools\\run'}),
            ('Backslash in environment value',
             r'environment="PATH=C:\bin;D:\x"',
             {'environment': {'PATH': r'C:\bin;D:\x'}}),
            ('Backslashes before escaped quote', r'command="echo \\\"x\""',
             {'command': r'echo \\"x"'})
        )

        for msg, options, expected in tests:
            with self.subTest(msg):
                auth_keys = self.build_keys([options])
                result = auth_keys.validate(self.imported_keylist[0],
                                            '1.2.3.4', None, False)
                self.assertEqual(result, expected)

    def test_cert_command(self):
        """Test matching command option against certificate forced command"""

        tests = (
            ('No commands', ('cert-authority',), None, 0),
            ('Only certificate command', ('cert-authority',), 'cmd1', 0),
            ('Only entry command',
             ('cert-authority,command="cmd1"',), None, 0),
            ('Identical commands',
             ('cert-authority,command="cmd1"',), 'cmd1', 0),
            ('Different commands',
             ('cert-authority,command="cmd1"',), 'cmd2', None),
            ('Different case',
             ('cert-authority,command="cmd1"',), 'CMD1', None),
            ('Empty certificate command',
             ('cert-authority,command="cmd1"',), '', None),
            ('Empty entry command',
             ('cert-authority,command=""',), 'cmd1', None),
            ('Match in later entry',
             ('cert-authority,command="cmd1"',
              'cert-authority,command="cmd2"'), 'cmd2', 1)
        )

        for msg, keys, cert_command, match in tests:
            with self.subTest(msg):
                auth_keys = self.build_keys(keys)
                result = auth_keys.validate(self.imported_keylist[1],
                                            '1.2.3.4', '1.2.3.4', ca=True,
                                            cert_command=cert_command)

                if match is None:
                    self.assertIsNone(result)
                else:
                    expected = self.build_keys([keys[match]]).validate(
                        self.imported_keylist[1], '1.2.3.4', '1.2.3.4',
                        ca=True)

                    self.assertIsNotNone(result)
                    self.assertEqual(result, expected)

    def test_escaped_quotes_before_restriction(self):
        """Test options after a value with an escaped quote are enforced"""

        auth_keys = self.build_keys([r'command="a\\"b",from="1.2.3.4",'
                                     r'environment="X=c\\"d"'])

        for client_addr, match in (('1.2.3.4', True), ('1.2.3.5', False)):
            with self.subTest(client_addr=client_addr):
                result = auth_keys.validate(self.imported_keylist[0],
                                            client_addr, client_addr)
                self.assertEqual(result is not None, match)

    def test_file(self):
        """Test reading authorized keys from file"""

        self.build_keys([None], from_file=True)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_subject_match(self):
        """Test match on X.509 subject name"""

        auth_keys = asyncssh.import_authorized_keys(
            'x509v3-ssh-rsa subject=CN=cert0\n')
        result, _ = auth_keys.validate_x509(
            self.imported_certlist[0], '1.2.3.4', '1.2.3.4')
        self.assertIsNotNone(result)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_subject_option_match(self):
        """Test match on X.509 subject in options"""

        auth_keys = asyncssh.import_authorized_keys(
            'subject=CN=cert0 ' + self.certlist[0])
        result, _ = auth_keys.validate_x509(
            self.imported_certlist[0], '1.2.3.4', '1.2.3.4')
        self.assertIsNotNone(result)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_subject_option_mismatch(self):
        """Test failed match on X.509 subject in options"""

        auth_keys = asyncssh.import_authorized_keys(
            'subject=CN=cert1 ' + self.certlist[0])
        result, _ = auth_keys.validate_x509(
            self.imported_certlist[0], '1.2.3.4', '1.2.3.4')
        self.assertIsNone(result)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_subject_option_escaped_comma(self):
        """Test match on X.509 subject in options with an escaped comma"""

        subject = r'O=Foo\, Inc,CN=cert'
        key = get_test_key('ssh-rsa')
        cert = key.generate_x509_user_certificate(key, subject)

        auth_keys = asyncssh.import_authorized_keys(
            f'subject="{subject}" ' + cert.export_certificate().decode('ascii'))
        result, _ = auth_keys.validate_x509(cert, '1.2.3.4', '1.2.3.4')
        self.assertIsNotNone(result)

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_cert_authority_with_subject(self):
        """Test error when cert-authority is used with subject"""

        with self.assertRaises(ValueError):
            asyncssh.import_authorized_keys(
                'cert-authority x509v3-sign-rsa subject=CN=cert0\n')

    @unittest.skipUnless(x509_available, 'X.509 not available')
    def test_non_root_ca(self):
        """Test error on non-root X.509 CA"""

        key = get_test_key('ssh-rsa')
        cert = key.generate_x509_user_certificate(key, 'CN=a', 'CN=b')
        data = 'cert-authority ' + cert.export_certificate().decode('ascii')

        with self.assertRaises(ValueError):
            asyncssh.import_authorized_keys(data)

    def test_invalid_option_values(self):
        """Test error on invalid option values in an entry with a key"""

        for options in ('permitlisten="xxx:yyy"', 'PermitListen="yyy"',
                        'expiry-time="xxx"', 'Expiry-Time="20261399"',
                        'expiry-time="202612241"',
                        'expiry-time="2026122412304Z"'):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    self.build_keys((options,))

    def test_missing_option_values(self):
        """Test error on options missing a required value"""

        for option in ('command', 'environment', 'expiry-time', 'from',
                       'permitlisten', 'permitopen', 'principals', 'subject',
                       'From', 'from="1.2.3.4",from', 'from,from="1.2.3.4"'):
            with self.subTest(option=option):
                with self.assertRaisesRegex(ValueError, 'Missing value'):
                    self.build_keys((option,))

    def test_unexpected_option_values(self):
        """Test error on flag options specified with a value"""

        for option in ('cert-authority', 'restrict', 'agent-forwarding',
                       'port-forwarding', 'pty', 'user-rc', 'X11-forwarding',
                       'touch-required', 'verify-required',
                       'no-agent-forwarding', 'no-port-forwarding', 'no-pty',
                       'no-user-rc', 'no-X11-forwarding', 'no-touch-required',
                       'no-verify-required', 'restrict,no-pty'):
            for value in ('', '""', '"a"'):
                with self.subTest(option=option, value=value):
                    with self.assertRaisesRegex(ValueError,
                                                'Unexpected value'):
                        self.build_keys((f'{option}={value}',))

    def test_mixed_option_values(self):
        """Test error on options specified with and without a value"""

        for options in ('xxx,xxx="a"', 'xxx="a",xxx', 'XXX="a",xxx'):
            with self.subTest(options=options):
                with self.assertRaisesRegex(ValueError, 'both with'):
                    self.build_keys((options,))

    def test_invalid_from_cidr(self):
        """Test error on invalid CIDR pattern in from option"""

        for pattern in ('1.2.3.4/24', '!1.2.3.4/24,*', '1.2.3.0/33'):
            with self.subTest(pattern=pattern):
                with self.assertRaises(ValueError):
                    self.build_keys((f'from="{pattern}"',))

    def test_errors(self):
        """Test various authorized key parsing errors"""

        tests = (
            ('Bad key', 'xxx\n'),
            ('Unbalanced quote', 'xxx"\n'),
            ('Trailing backslash', 'xxx\\\n'),
            ('Missing option name', '=xxx\n'),
            ('Environment missing equals', 'environment="FOO"\n'),
            ('Environment missing variable name', 'environment="=xxx"\n'),
            ('PermitOpen missing colon', 'permitopen="xxx"\n'),
            ('PermitOpen non-integer port', 'permitopen="xxx:yyy"\n'),
            ('Missing end quote', 'command="xxx\n')
        )

        for msg, data in tests:
            with self.subTest(msg):
                with self.assertRaises(ValueError):
                    asyncssh.import_authorized_keys(data)

    def test_misplaced_quotes(self):
        """Test misplaced quotes in options before a valid key"""

        tests = (
            ('Quote before option name', '"pty"'),
            ('Quote in option name', 'fr"om"="1.2.3.4"'),
            ('Quote after flag', 'pty""'),
            ('Quote in unquoted value', 'command=a"b"'),
            ('Quote after quoted value', 'command="a""b"'),
            ('Data after quoted value', 'command="a"b,from="1.2.3.4"'),
            ('Backslash after quoted value', 'command="a"\\"b"'),
            ('Backslash before end quote', r'command="C:\\"'),
            ('Backslash before multiple end quotes',
             r'environment="A=C:\\",from="1.2.3.4",command="b\\"')
        )

        for msg, options in tests:
            with self.subTest(msg):
                with self.assertRaisesRegex(ValueError, 'quote in options'):
                    self.build_keys([options])
