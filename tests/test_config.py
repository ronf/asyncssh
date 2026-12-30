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

"""Unit tests for parsing OpenSSH-compatible config file"""

import os
import socket
import sys
import unittest

from pathlib import Path
from typing import List, Optional
from unittest.mock import patch

import asyncssh

from asyncssh.config import SSHClientConfig, SSHServerConfig
from asyncssh.config import _get_os_username

from .util import TempDirTestCase


class _TestConfig(TempDirTestCase):
    """Unit tests for config module"""

    @classmethod
    def setUpClass(cls):
        """Set up $HOME and .ssh directory"""

        super().setUpClass()

        os.mkdir('.ssh', 0o700)
        os.environ['HOME'] = '.'
        os.environ['USERPROFILE'] = '.'

    def _load_config(self, config, last_config=None, reload=False):
        """Abstract method to load a config object"""

        raise NotImplementedError

    def _parse_config(self, config_data, **kwargs):
        """Return a config object based on the specified data"""

        with open('config', 'w') as f:
            f.write(config_data)

        return self._load_config('config', **kwargs)

    def test_blank_and_comment(self):
        """Test blank and comment lines"""

        config = self._parse_config('\n#Port 22')
        self.assertIsNone(config.get('Port'))

    def test_tokenize(self):
        """Test splitting config lines into arguments"""

        for line, result in (
                ('a b\tc', ['a', 'b', 'c']),
                ('a #b c', ['a']),
                ('a#b', ['a#b']),
                ('a"b c"d', ['ab cd']),
                ("'a b' \"c d\"", ['a b', 'c d']),
                ('"" x', ['', 'x']),
                ('C:\\Users\\me', ['C:\\Users\\me']),
                ('a\\\\b', ['a\\b']),
                ('a\\ b', ['a b']),
                ('"a\\ b"', ['a\\ b']),
                ('"a\\"b"', ['a"b']),
                ('"a\\\'b"', ["a'b"]),
                ("'a\\'b'", ["a'b"]),
                ('a\\', ['a\\'])):
            with self.subTest(line=line):
                config = self._parse_config(f'CanonicalDomains {line}')
                self.assertEqual(config.get('CanonicalDomains'), result)

    def test_trailing_comment(self):
        """Test comment at the end of a config line"""

        config = self._parse_config('Port 22 # comment')
        self.assertEqual(config.get('Port'), 22)

    def test_set_bool(self):
        """Test boolean config option"""

        for value, result in (('yes', True), ('true', True),
                              ('no', False), ('false', False)):
            config = self._parse_config(f'Compression {value}')
            self.assertEqual(config.get('Compression'), result)

        config = self._parse_config('Compression yes\nCompression no')
        self.assertEqual(config.get('Compression'), True)

    def test_set_int(self):
        """Test integer config option"""

        config = self._parse_config('Port 1')
        self.assertEqual(config.get('Port'), 1)

        config = self._parse_config('Port 1\nPort 2')
        self.assertEqual(config.get('Port'), 1)

    def _test_time_interval(self, option):
        """Test a time interval config option"""

        for value, result in (('0', 0), ('30', 30), ('30s', 30), ('2M', 120),
                              ('1h30m', 5400), ('1m30', 90), ('1.5m', 90),
                              ('1d', 86400), ('1w', 604800)):
            with self.subTest(option=option, value=value):
                config = self._parse_config(f'{option} {value}')
                self.assertEqual(config.get(option), result)

        config = self._parse_config(f'{option} 1m\n{option} 2m')
        self.assertEqual(config.get(option), 60)

        for value in ('""', 'xxx', 'm', '1x', '1ms'):
            with self.subTest(option=option, value=value):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(f'{option} {value}')

    def test_set_string(self):
        """Test string config option"""

        config = self._parse_config('BindAddress addr')
        self.assertEqual(config.get('BindAddress'), 'addr')

        config = self._parse_config('BindAddress addr1\nBindAddress addr2')
        self.assertEqual(config.get('BindAddress'), 'addr1')

    def test_set_address_family(self):
        """Test address family config option"""

        for family, result in (('any', socket.AF_UNSPEC),
                               ('inet', socket.AF_INET),
                               ('inet6', socket.AF_INET6)):
            config = self._parse_config(f'AddressFamily {family}')
            self.assertEqual(config.get('AddressFamily'), result)

        config = self._parse_config('AddressFamily inet\n'
                                    'AddressFamily inet6')
        self.assertEqual(config.get('AddressFamily'), socket.AF_INET)

    def test_set_canonicaize_host(self):
        """Test canonicalize host config option"""

        for value, result in (('yes', True), ('true', True),
                              ('no', False), ('false', False),
                              ('always', 'always')):
            config = self._parse_config(f'CanonicalizeHostname {value}')
            self.assertEqual(config.get('CanonicalizeHostname'), result)

        config = self._parse_config('CanonicalizeHostname yes\n'
                                    'CanonicalizeHostname no')
        self.assertEqual(config.get('CanonicalizeHostname'), True)

    def test_set_rekey_limit(self):
        """Test rekey limit config option"""

        for value, result in (('1', ('1', ())),
                              ('1 2', ('1', '2')),
                              ('1 none', ('1', None)),
                              ('default', ((), ())),
                              ('default 2', ((), '2')),
                              ('default none', ((), None))):
            config = self._parse_config(f'RekeyLimit {value}')
            self.assertEqual(config.get('RekeyLimit'), result)

        config = self._parse_config('RekeyLimit 1 2\nRekeyLimit 3 4')
        self.assertEqual(config.get('RekeyLimit'), ('1', '2'))

    def test_get_compression_algs(self):
        """Test getting compression algorithms"""

        config = self._parse_config('Compression yes')
        self.assertEqual(config.get_compression_algs(),
                         'zlib@openssh.com,zlib,none')

        config = self._parse_config('Compression no')
        self.assertEqual(config.get_compression_algs(),
                         'none,zlib@openssh.com,zlib')

        config = self._parse_config('')
        self.assertEqual(config.get_compression_algs(), ())

    def test_include(self):
        """Test include config option"""

        with open('.ssh/include', 'w') as f:
            f.write('Port 2222')

        for path in ('include', Path('.ssh/include').resolve().as_posix()):
            config = self._parse_config(f'Include {path}')
            self.assertEqual(config.get('Port'), 2222)

    def test_missing_include(self):
        """Test missing include target"""

        # Missing include files should be ignored
        self._parse_config('Include xxx')

    def test_multiple_include(self):
        """Test multiple levels of include"""

        os.mkdir('.ssh/dir1')
        os.mkdir('.ssh/dir2')

        with open('.ssh/include', 'w') as f:
            f.write('Include dir1/include2\n'
                    'Include dir2/include4\n')

        with open('.ssh/dir1/include2', 'w') as f:
            f.write('Include dir1/include3\n')
            f.write('Host no-match\n')

        with open('.ssh/dir1/include3', 'w') as f:
            f.write('AddressFamily inet\n')

        with open('.ssh/dir2/include4', 'w') as f:
            f.write('Port 2222\n')

        config = self._parse_config('Include include')
        self.assertEqual(config.get('AddressFamily'), socket.AF_INET)
        self.assertEqual(config.get('Port'), 2222)

    def test_glob_with_subdir(self):
        """Test including a glob which matches on a subdirectory"""

        os.mkdir('.ssh/config.d')
        os.mkdir('.ssh/config.d/subdir')

        with open('.ssh/config.d/file', 'w') as f:
            f.write('Port 2222\n')

        config = self._parse_config('Include config.d/*')
        self.assertEqual(config.get('Port'), 2222)

    def test_glob_skips_hidden_and_sorts(self):
        """Test that a glob skips hidden files and sorts the files it matches"""

        os.mkdir('.ssh/hidden.d')

        with open('.ssh/hidden.d/.DS_Store', 'wb') as f:
            f.write(b'\x00\x80')

        for name, port in (('b', 2223), ('a', 2222)):
            with open(f'.ssh/hidden.d/{name}', 'w') as f:
                f.write(f'Port {port}\n')

        config = self._parse_config('Include hidden.d/*')
        self.assertEqual(config.get('Port'), 2222)

    def test_glob_skips_hidden_dir(self):
        """Test that a glob skips files in a hidden directory"""

        os.makedirs('.ssh/.git')
        os.makedirs('.ssh/visible')

        with open('.ssh/.git/config', 'w') as f:
            f.write('Port 2223\nAddressFamily inet\n')

        with open('.ssh/visible/config', 'w') as f:
            f.write('Port 2222\n')

        config = self._parse_config('Include */config')
        self.assertEqual(config.get('Port'), 2222)
        self.assertIsNone(config.get('AddressFamily'))

    def test_include_hidden_explicit(self):
        """Test including hidden files named explicitly in the pattern"""

        os.makedirs('.ssh/.hidden.d')

        with open('.ssh/.hidden', 'w') as f:
            f.write('Port 2222\n')

        with open('.ssh/.hidden.d/.conf', 'w') as f:
            f.write('AddressFamily inet\n')

        config = self._parse_config('Include .hidden .hidden.d/.*')
        self.assertEqual(config.get('Port'), 2222)
        self.assertEqual(config.get('AddressFamily'), socket.AF_INET)

    def test_glob_recursive(self):
        """Test a '**' glob matching files at any depth"""

        os.makedirs('.ssh/recurse.d/sub1/sub2')
        os.makedirs('.ssh/recurse.d/.hidden')

        with open('.ssh/recurse.d/.hidden/conf', 'w') as f:
            f.write('Port 2223\nAddressFamily inet6\n')

        with open('.ssh/recurse.d/sub1/sub2/conf', 'w') as f:
            f.write('Port 2222\n')

        with open('.ssh/recurse.d/top', 'w') as f:
            f.write('Port 2224\nAddressFamily inet\n')

        config = self._parse_config('Include recurse.d/**')
        self.assertEqual(config.get('Port'), 2222)
        self.assertEqual(config.get('AddressFamily'), socket.AF_INET)

    def test_match_all(self):
        """Test a match block which always matches"""

        config = self._parse_config('Match user xxx\nMatch all\nPort 2222')
        self.assertEqual(config.get('Port'), 2222)

    def test_match_negated(self):
        """Test a match block which never matches due to negation"""

        config = self._parse_config('Match !all user xxx\nPort 2222')
        self.assertEqual(config.get('Port'), None)

    def test_match_canonical(self):
        """Test a match block which matches when the host is canonicalized"""

        config = self._parse_config('Match canonical\nPort 2222')
        self.assertEqual(config.get('Port'), None)

    def test_match_final(self):
        """Test a match block which matches on the final parsing pass"""

        config = self._parse_config('Match final\nPort 2222')
        self.assertEqual(config.get('Port'), None)

    def test_match_exec(self):
        """Test a match block which runs a subprocess"""

        config = self._parse_config('Match exec "exit 0"\nPort 2222')
        self.assertEqual(config.get('Port'), 2222)


        config = self._parse_config('Match exec "exit 1"\nPort 2222')
        self.assertEqual(config.get('Port'), None)

    def test_match_exec_equals(self):
        """Test a match exec command containing an equals sign"""

        config = self._parse_config('Match exec "echo a = b"\nPort 2222')
        self.assertEqual(config.get('Port'), 2222)

    def test_match_equals(self):
        """Test match with equals between the keyword and first argument"""

        for delimiter in ('=', ' =', '= ', ' = '):
            config = self._parse_config(
                f'Match{delimiter}exec "exit 0"\nPort 2222')
            self.assertEqual(config.get('Port'), 2222)

    def test_config_disabled(self):
        """Test config loading being disabled"""

        self._load_config(None)

    def test_config_list(self):
        """Test reading multiple config files"""

        with open('config1', 'w') as f:
            f.write('BindAddress addr')

        with open('config2', 'w') as f:
            f.write('Port 2222')

        config = self._load_config(['config1', 'config2'])
        self.assertEqual(config.get('BindAddress'), 'addr')
        self.assertEqual(config.get('Port'), 2222)

    def test_equals(self):
        """Test config option with equals instead of space"""

        for delimiter in ('=', ' =', '= ', ' = '):
            config = self._parse_config(f'Compression{delimiter}yes')
            self.assertEqual(config.get('Compression'), True)

    def test_unknown(self):
        """Test unknown config option"""

        config = self._parse_config('XXX')
        self.assertIsNone(config.get('XXX'))

    def test_errors(self):
        """Test config errors"""

        for desc, config_data in (
                ('Missing value', 'AddressFamily'),
                ('Unbalanced quotes', 'BindAddress "foo'),
                ('Unbalanced single quotes', "BindAddress 'foo"),
                ('Missing value before comment', 'Port # 22'),
                ('Extra data at end', 'BindAddress foo bar'),
                ('Invalid address family', 'AddressFamily xxx'),
                ('Invalid canonicalization option',
                 'CanonicalizeHostname xxx'),
                ('Invalid boolean', 'Compression xxx'),
                ('Invalid integer', 'Port xxx'),
                ('Invalid match condition', 'Match xxx')):
            with self.subTest(desc):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config_data)


class _TestClientConfig(_TestConfig):
    """Unit tests for client config objects"""

    def _load_config(self, config, last_config=None, reload=False,
                     canonical=False, final=False, local_user='user',
                     user=(), host='host', port=(), host_key_alias=(),
                     tunnel=()):
        """Load a client configuration"""

        return SSHClientConfig.load(last_config, config, reload, canonical,
                                    final, local_user, user, host, port,
                                    host_key_alias, tunnel)

    def _parse_twice(self, config_data, new_host='new.test', canonical=True):
        """Parse a config, and then parse it again with a new host name"""

        last_config = self._parse_config(config_data)

        return self._load_config('config', last_config=last_config,
                                 reload=True, canonical=canonical, final=True,
                                 host=new_host)

    def test_second_pass_keeps_options(self):
        """Test options from the first pass being kept in the second"""

        config = self._parse_twice('Host host\n'
                                   '  User user1\n'
                                   '  Port 2222\n'
                                   'Host *.test\n'
                                   '  User user2\n'
                                   '  Compression yes\n'
                                   'Match canonical\n'
                                   '  Port 22\n'
                                   '  ServerAliveCountMax 5\n')

        self.assertEqual(config.get('User'), 'user1')
        self.assertEqual(config.get('Port'), 2222)
        self.assertEqual(config.get('Compression'), True)
        self.assertEqual(config.get('ServerAliveCountMax'), 5)

    def test_second_pass_host(self):
        """Test the host names used in the second pass"""

        config = self._parse_twice('Match final host *.test\n'
                                   '  Port 1\n'
                                   'Match final originalhost host\n'
                                   '  User user1\n'
                                   'Host host\n'
                                   '  Hostname other\n'
                                   'Match final\n'
                                   '  RemoteCommand %h %n\n')

        self.assertEqual(config.get('Hostname'), 'new.test')
        self.assertEqual(config.get('Port'), 1)
        self.assertEqual(config.get('User'), 'user1')
        self.assertEqual(config.get('RemoteCommand'), 'new.test host')

    def test_second_pass_lists(self):
        """Test adding to lists of values in the second pass"""

        config = self._parse_twice('IdentityFile %h_%%h\n'
                                   'IdentityFile b\n'
                                   'IdentityFile b\n'
                                   'Match final\n'
                                   '  IdentityFile c_%h\n')

        self.assertEqual(config.get('IdentityFile'),
                         ['new.test_%h', 'b', 'c_new.test'])

    def test_second_pass_leaves_first_unchanged(self):
        """Test the second pass not changing the result of the first"""

        last_config = self._parse_config('IdentityFile a\n'
                                         'Match final\n'
                                         '  IdentityFile b\n')

        self._load_config('config', last_config=last_config, reload=True,
                          final=True)

        self.assertEqual(last_config.get('IdentityFile'), ['a'])

    def test_second_pass_inherited(self):
        """Test a second pass over a config inherited from another one"""

        options_config = self._parse_config('IdentityFile %h\n'
                                            'Match final host new.test\n'
                                            '  IdentityFile final_%h\n'
                                            '  Port 2222\n')

        for host, final, keys, port in (
                ('host', True, ['new.test', 'final_new.test'], 2222),
                ('other', False, ['host'], None)):
            with self.subTest(host=host):
                config = self._load_config((), last_config=options_config,
                                           host=host)

                self.assertEqual(config.has_match_final(), final)
                self.assertEqual(config.get('IdentityFile'), ['host'])

                config = self._load_config(config.paths, last_config=config,
                                           reload=True, canonical=True,
                                           final=True, host='new.test')

                self.assertEqual(config.get('IdentityFile'), keys)
                self.assertEqual(config.get('Port'), port)

    def test_second_pass_unsafe_host(self):
        """Test checking a new host name in commands in the second pass"""

        config_data = 'Hostname a;1\nMatch final\n  RemoteCommand echo %h\n'

        config = self._parse_twice(config_data, new_host='a;1',
                                   canonical=False)
        self.assertEqual(config.get('RemoteCommand'), 'echo a;1')

        config = self._parse_twice(config_data, new_host='a;1')
        self.assertEqual(config.get('RemoteCommand'), 'echo a;1')

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_twice(config_data, new_host='b;1')

    def test_client_time_intervals(self):
        """Test client time interval config options"""

        self._test_time_interval('ConnectTimeout')
        self._test_time_interval('ServerAliveInterval')

    def _match_exec(self, command, result=True, **kwargs):
        """Parse a match exec config and return the command that was run"""

        with patch('asyncssh.config._exec', return_value=result) as mock_exec:
            config = self._parse_config(f'Match exec "{command}"\n'
                                        'Port 2222', **kwargs)

        return config, mock_exec

    def test_match_exec_tokens(self):
        """Test that tokens are expanded in a match exec command"""

        config, mock_exec = self._match_exec('echo %h %n %p %r', host='host')
        mock_exec.assert_called_once_with('echo host host 22 user')
        self.assertEqual(config.get('Port'), 2222)

        with patch('asyncssh.config._exec', return_value=False) as mock_exec:
            config = self._parse_config(
                'Hostname example.com\nUser bob\n'
                'Match exec "echo %h %n %p %r"\nPort 2222', host='host')

        mock_exec.assert_called_once_with('echo example.com host 22 bob')
        self.assertIsNone(config.get('Port'))

    def test_match_exec_env_unchanged(self):
        """Test that environment variables are left for the shell"""

        _, mock_exec = self._match_exec('echo $AKTEST_VAR ${AKTEST_VAR}')
        mock_exec.assert_called_once_with('echo $AKTEST_VAR ${AKTEST_VAR}')

    def test_match_exec_literal_percent(self):
        """Test a literal percent in a match exec command"""

        _, mock_exec = self._match_exec('echo %%h')
        mock_exec.assert_called_once_with('echo %h')

    def test_match_exec_unsafe_tokens(self):
        """Test unsafe names are rejected in a match exec command"""

        for command, kwargs in (('%h', {'host': 'x;id'}),
                                ('%n', {'host': '-oX'}),
                                ('%r', {'user': 'u|id'})):
            with patch('asyncssh.config._exec') as mock_exec:
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(f'Match exec "echo {command}"\n'
                                       'Port 2222', **kwargs)

            mock_exec.assert_not_called()

    def test_match_exec_restores_tokens(self):
        """Test tokens not valid in later options after a match exec"""

        with patch('asyncssh.config._exec', return_value=True):
            with self.assertRaises(asyncssh.ConfigParseError):
                self._parse_config('Match exec "true %h"\nHostname %p')

    def test_set_string_none(self):
        """Test string config option"""

        config = self._parse_config('IdentityAgent none')
        self.assertIsNone(config.get('IdentityAgent', ()))

    def test_append_string(self):
        """Test appending a string config option to a list"""

        config = self._parse_config('IdentityFile foo\nIdentityFile bar')
        self.assertEqual(config.get('IdentityFile'), ['foo', 'bar'])

        config = self._parse_config('IdentityFile foo\nIdentityFile none')
        self.assertEqual(config.get('IdentityFile'), ['foo'])

        config = self._parse_config('IdentityFile none')
        self.assertEqual(config.get('IdentityFile'), [])

    def test_set_string_list(self):
        """Test string list config option"""

        config = self._parse_config('UserKnownHostsFile file1 file2')
        self.assertEqual(config.get('UserKnownHostsFile'), ['file1', 'file2'])

        config = self._parse_config('UserKnownHostsFile file1\n'
                                    'UserKnownHostsFile file2')
        self.assertEqual(config.get('UserKnownHostsFile'), ['file1'])

        config = self._parse_config('UserKnownHostsFile none\n'
                                    'UserKnownHostsFile file2')
        self.assertEqual(config.get('UserKnownHostsFile'), [])

    def test_append_string_list(self):
        """Test appending multiple string config options to a list"""

        config = self._parse_config('SendEnv foo\nSendEnv bar baz')
        self.assertEqual(config.get('SendEnv'), ['foo', 'bar', 'baz'])

    def test_send_env_remove(self):
        """Test removing SendEnv patterns with a '-' prefix"""

        for config_data, result in (
                ('SendEnv A B C\nSendEnv -B', ['A', 'C']),
                ('SendEnv LANG LC_ALL LC_CTYPE\nSendEnv -LC_*', ['LANG']),
                ('SendEnv LANG LC_*\nSendEnv -LC_*', ['LANG']),
                ('SendEnv LC_*\nSendEnv -LC_ALL', ['LC_*']),
                ('SendEnv foo\nSendEnv -FOO', ['foo']),
                ('SendEnv A -A', []),
                ('SendEnv -A A', ['A']),
                ('SendEnv -A', []),
                ('SendEnv A B\nSendEnv -*', []),
                ('SendEnv A\nSendEnv -* B', ['B'])):
            with self.subTest(config=config_data):
                config = self._parse_config(config_data)
                self.assertEqual(config.get('SendEnv'), result)

    def test_send_env_last_config(self):
        """Test SendEnv changes not modifying a previous config"""

        config1 = self._parse_config('SendEnv A B')

        for config_data, result in (('SendEnv C', ['A', 'B', 'C']),
                                    ('SendEnv -A', ['B']),
                                    ('SendEnv -*', [])):
            with self.subTest(config=config_data):
                config2 = self._parse_config(config_data,
                                             last_config=config1)

                self.assertEqual(config2.get('SendEnv'), result)
                self.assertEqual(config1.get('SendEnv'), ['A', 'B'])

    def test_set_environment(self):
        """Test setting environment with equals-separated key/value pairs"""

        config = self._parse_config('SetEnv A=1 B= C=D=2\nSetEnv E=3')
        self.assertEqual(config.get('SetEnv'), ['A=1', 'B=', 'C=D=2'])

        config = self._parse_config('SetEnv A=1 a=2 A=3 B=4 B=5')
        self.assertEqual(config.get('SetEnv'), ['A=1', 'a=2', 'B=4'])

    def test_set_environment_invalid(self):
        """Test setting environment with a value missing an equals sign"""

        for config in ('SetEnv A=1 B', 'SetEnv A=1\nSetEnv B', 'SetEnv none'):
            with self.subTest(config=config):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config)

    def test_set_remote_command(self):
        """Test setting a remote command"""

        config = self._parse_config('    RemoteCommand     foo  bar  baz')
        self.assertEqual(config.get('RemoteCommand'), 'foo  bar  baz')

    def test_set_forward_agent(self):
        """Test agent forwarding path config option"""

        for value, result in (('yes', True), ('true', True),
                              ('no', False), ('false', False),
                              ('agent', 'agent'), ('%d/agent', './agent')):
            config = self._parse_config(f'ForwardAgent {value}')
            self.assertEqual(config.get('ForwardAgent'), result)

        config = self._parse_config('ForwardAgent yes\nForwardAgent no')
        self.assertEqual(config.get('ForwardAgent'), True)

    def test_set_request_tty(self):
        """Test pseudo-terminal request config option"""

        for value, result in (('yes', True), ('true', True),
                              ('no', False), ('false', False),
                              ('force', 'force'), ('auto', 'auto')):
            config = self._parse_config(f'RequestTTY {value}')
            self.assertEqual(config.get('RequestTTY'), result)

        config = self._parse_config('RequestTTY yes\nRequestTTY no')
        self.assertEqual(config.get('RequestTTY'), True)

    def test_set_pubkey_auth(self):
        """Test public key authentication config option"""

        for value, result in (('yes', True), ('true', True),
                              ('no', False), ('false', False),
                              ('unbound', 'unbound'),
                              ('host-bound', 'host-bound')):
            config = self._parse_config(f'PubkeyAuthentication {value}')
            self.assertEqual(config.get('PubkeyAuthentication'), result)

        config = self._parse_config('PubkeyAuthentication unbound\n'
                                    'PubkeyAuthentication no')
        self.assertEqual(config.get('PubkeyAuthentication'), 'unbound')

    def test_host_equals(self):
        """Test host with equals between the keyword and first argument"""

        for delimiter in ('=', ' =', '= ', ' = '):
            config = self._parse_config(f'Host{delimiter}host\nPort 2222')
            self.assertEqual(config.get('Port'), 2222)

    def test_set_and_match_hostname(self):
        """Test setting and matching hostname"""

        config = self._parse_config('Host host\n'
                                    '  Hostname new%h\n'
                                    'Match originalhost host\n'
                                    '  BindAddress addr\n'
                                    'Match host host\n'
                                    '  Port 1111\n'
                                    'Match host newhost\n'
                                    '  Hostname newhost2\n'
                                    '  Port 2222')

        self.assertEqual(config.get('Hostname'), 'newhost')
        self.assertEqual(config.get('BindAddress'), 'addr')
        self.assertEqual(config.get('Port'), 2222)

    def test_match_hostname_case(self):
        """Test matching hostname without regard to case"""

        config = self._parse_config('Host HOST\n'
                                    '  Hostname New%h\n'
                                    'Match originalhost H*,!HOST\n'
                                    '  BindAddress addr1\n'
                                    'Match originalhost HOST\n'
                                    '  BindAddress addr2\n'
                                    'Match host NEWHOST\n'
                                    '  Port 2222', host='Host')

        self.assertEqual(config.get('BindAddress'), 'addr2')
        self.assertEqual(config.get('Port'), 2222)

    def test_match_local_network(self):
        """Test matching against a local network"""

        config = self._parse_config('Match localnetwork 127.0.0.1\n'
                                    '  Hostname newhost\n'
                                    'Match localnetwork 0.0.0.0\n'
                                    '  Port 1111\n'
                                    'Match localnetwork ::1\n'
                                    '  Port 2222')

        self.assertEqual(config.get('Hostname'), 'newhost')
        self.assertEqual(config.get('Port'), 2222)

    def test_host_key_alias(self):
        """Test setting HostKeyAlias"""

        config = self._parse_config('Host host\n'
                                    '  Hostname 127.0.0.1\n'
                                    '  HostKeyAlias alias')

        self.assertEqual(config.get('HostKeyAlias'), 'alias')

    def test_match_user_case(self):
        """Test matching user names with regard to case"""

        config = self._parse_config('Match localuser USER\n'
                                    '  BindAddress addr\n'
                                    'Match user NEWUSER\n'
                                    '  Port 2222', user='newuser')

        self.assertIsNone(config.get('BindAddress'))
        self.assertIsNone(config.get('Port'))

    def test_user_none(self):
        """Test 'none' being treated as an ordinary user name"""

        for user in ('none', 'NONE'):
            with self.subTest(user=user):
                config = self._parse_config(f'User {user}\n'
                                            'User newuser\n'
                                            f'Match user {user}\n'
                                            '  Port 2222\n'
                                            'RemoteCommand echo %r')

                self.assertEqual(config.get('User'), user)
                self.assertEqual(config.get('Port'), 2222)
                self.assertEqual(config.get('RemoteCommand'), f'echo {user}')

                options = asyncssh.SSHClientConnectionOptions(config='config')
                self.assertEqual(options.username, user)

    def test_set_and_match_user(self):
        """Test setting and matching user"""

        config = self._parse_config('User newuser\n'
                                    'Match localuser user\n'
                                    '  BindAddress addr\n'
                                    'Match user user\n'
                                    '  Port 1111\n'
                                    'Match user new*\n'
                                    '  User newuser2\n'
                                    '  Port 2222')

        self.assertEqual(config.get('User'), 'newuser')
        self.assertEqual(config.get('BindAddress'), 'addr')
        self.assertEqual(config.get('Port'), 2222)

    def test_tag(self):
        """Test setting and matching a tag"""

        config = self._parse_config('Tag tag2\n'
                                    'Match tagged tag1\n'
                                    '  Port 1111\n'
                                    'Match tagged tag*\n'
                                    '  Port 2222')

        self.assertEqual(config.get('Port'), 2222)

    def test_port_already_set(self):
        """Test that port is ignored if set outside of the config"""

        config = self._parse_config('Port 2222', port=22)

        self.assertEqual(config.get('Port'), 22)

    def test_user_already_set(self):
        """Test that user is ignored if set outside of the config"""

        config = self._parse_config('User newuser', user='user')

        self.assertEqual(config.get('User'), 'user')

    def test_refuse_connection(self):
        """Test refusing to connect to matching hosts"""

        config_data = 'Host old\n  RefuseConnection "Use new instead"\n'

        self._parse_config(config_data, host='new')

        with self.assertRaises(asyncssh.ConfigParseError) as exc:
            self._parse_config(config_data, host='old')

        self.assertIn('Use new instead', str(exc.exception))

    def test_client_errors(self):
        """Test client config errors"""

        for desc, config_data in (
                ('Invalid pseudo-terminal request', 'RequestTTY xxx'),
                ('Invalid public key auth', 'PubkeyAuthentication xxx'),
                ('Missing match host', 'Match host')):
            with self.subTest(desc):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config_data)

    def test_percent_expansion(self):
        """Test token percent expansion"""

        def mock_gethostname():
            """Return a static local hostname for testing"""

            return 'thishost.local'

        def mock_expanduser(_):
            """Return a static local home directory"""

            return '/home/user'

        with patch('socket.gethostname', mock_gethostname):
            with patch('os.path.expanduser', mock_expanduser):
                config = self._parse_config(
                    'Hostname newhost\n'
                    'User newuser\n'
                    'Port 2222\n'
                    'RemoteCommand %% %C %d %h %L %l %n %p %r %u')

        self.assertEqual(config.get('RemoteCommand'),
                         '% 98625d1ca14854f2cdc34268f2afcad5237e2d9d '
                         '/home/user newhost thishost thishost.local '
                         'host 2222 newuser user')

    def test_percent_expansion_host_case(self):
        """Test host names other than the original host are lowercased"""

        for config_data, host, result in (
                ('', 'Host', 'host Host'),
                ('Hostname New%h\n', 'Host', 'newhost Host'),
                ('', 'FE80::1%Eth0', 'FE80::1%Eth0 FE80::1%Eth0')):
            with self.subTest(config_data=config_data, host=host):
                config = self._parse_config(
                    config_data + 'RemoteCommand %h %n', host=host)

                self.assertEqual(config.get('RemoteCommand'), result)

        conn_hash = self._parse_config('RemoteCommand %C', host='host')
        config = self._parse_config('RemoteCommand %C', host='Host')

        self.assertEqual(config.get('RemoteCommand'),
                         conn_hash.get('RemoteCommand'))

    def test_percent_expansion_host_key_alias(self):
        """Test the host key alias defaulting to the original host"""

        for config_data, result in (
                ('', 'Host'),
                ('Hostname newhost\n', 'Host'),
                ('Hostname newhost\nHostKeyAlias Alias\n', 'alias'),
                ('HostKeyAlias none\n', 'Host')):
            with self.subTest(config_data=config_data):
                config = self._parse_config(
                    config_data + 'RemoteCommand %k', host='Host')

                self.assertEqual(config.get('RemoteCommand'), result)

    def test_percent_expansion_host_key_alias_argument(self):
        """Test the host key alias argument overriding the config"""

        for config_data in ('', 'HostKeyAlias other\n', 'HostKeyAlias none\n'):
            for alias, result in (('Alias', 'alias'), (None, 'Host')):
                with self.subTest(config_data=config_data, alias=alias):
                    config = self._parse_config(
                        config_data + 'RemoteCommand %k', host='Host',
                        host_key_alias=alias)

                    self.assertEqual(config.get('RemoteCommand'), result)

    def test_percent_expansion_tunnel(self):
        """Test expansion of the jump hosts being connected through"""

        jump = 'ProxyJump user@jump1:2222,jump2\n'

        for config_data, tunnel, result in (
                ('', (), ''),
                (jump, (), 'user@jump1:2222,jump2'),
                ('ProxyJump none\n' + jump, (), ''),
                ('ProxyCommand prog\n', (), ''),
                ('', 'Jump3', 'Jump3'),
                ('', ' user@jump3 , jump4:22 ', 'user@jump3,jump4:22'),
                (jump, 'jump3', 'jump3'),
                (jump, None, ''),
                (jump, object(), '')):
            with self.subTest(config_data=config_data, tunnel=tunnel):
                config = self._parse_config(
                    config_data + 'RemoteCommand x%jx', tunnel=tunnel)

                self.assertEqual(config.get('RemoteCommand'), f'x{result}x')

    def test_tunnel_expansion_options(self):
        """Test expansion of the tunnel argument in client options"""

        self._parse_config('ProxyJump jump1\n'
                           'UserKnownHostsFile known_hosts.d/%j\n'
                           'GlobalKnownHostsFile none')

        options = asyncssh.SSHClientConnectionOptions(config='config',
                                                      host='host')

        self.assertEqual(options.known_hosts, ['known_hosts.d/jump1'])

        options = asyncssh.SSHClientConnectionOptions(config='config',
                                                      host='host',
                                                      tunnel='jump2')

        self.assertEqual(options.known_hosts, ['known_hosts.d/jump2'])

        # The argument is still used when the config is reloaded
        options = asyncssh.SSHClientConnectionOptions(
            options, reload=True, canonical=True, host='newhost')

        self.assertEqual(options.known_hosts, ['known_hosts.d/jump2'])
        self.assertEqual(options.tunnel, 'jump2')

    def test_known_hosts_expansion(self):
        """Test expansion being done in only the user known hosts files"""

        self._parse_config('Hostname newhost\n'
                           'HostKeyAlias alias\n'
                           'UserKnownHostsFile ~/%h ${HOME}/%k_%n_%p %%h\n'
                           'GlobalKnownHostsFile global_%h')

        options = asyncssh.SSHClientConnectionOptions(
            config='config', host='host', port=2222)

        self.assertEqual(options.known_hosts,
                         ['~/newhost', './alias_host_2222', '%h',
                          'global_%h'])

    def test_known_hosts_expansion_host_key_alias_argument(self):
        """Test known hosts files matching the alias which is looked up"""

        for config_data in ('', 'HostKeyAlias other\n'):
            with self.subTest(config_data=config_data):
                self._parse_config(config_data +
                                   'UserKnownHostsFile known_hosts.d/%k')

                options = asyncssh.SSHClientConnectionOptions(
                    config='config', host='host', host_key_alias='Alias')

                self.assertEqual(options.known_hosts, ['known_hosts.d/alias'])
                self.assertEqual(options.host_key_alias, 'alias')

                # The argument is still used when the config is reloaded
                options = asyncssh.SSHClientConnectionOptions(
                    options, reload=True, canonical=True, host='newhost')

                self.assertEqual(options.known_hosts, ['known_hosts.d/alias'])
                self.assertEqual(options.host_key_alias, 'alias')

    @unittest.skipUnless(hasattr(os, 'getuid'), 'UID not available')
    def test_uid_percent_expansion(self):
        """Test UID token percent expansion where available"""

        def mock_getuid():
            """Return a static local UID"""

            return 123

        with patch('os.getuid', mock_getuid):
            config = self._parse_config('RemoteCommand %i')

        self.assertEqual(config.get('RemoteCommand'), '123')

    def test_home_percent_expansion_unavailable(self):
        """Test home directory token percent expansion not being available"""

        def mock_expanduser(path):
            """Don't expand the home directory"""

            return path

        def mock_pathlib_expanduser(self):
            """Expand user even with os.path.expanduser mocked out"""

            return Path(os.environ['HOME'], *self.parts[1:])

        with self.assertRaises(asyncssh.ConfigParseError):
            with patch('os.path.expanduser', mock_expanduser), \
                    patch('pathlib.Path.expanduser', mock_pathlib_expanduser):
                self._parse_config('RemoteCommand %d')

    def test_uid_percent_expansion_unavailable(self):
        """Test UID token percent expansion not being available"""

        orig_hasattr = hasattr

        def mock_hasattr(obj, attr):
            if obj == os and attr == 'getuid':
                return False
            else: # pragma: no cover
                return orig_hasattr(obj, attr)

        with self.assertRaises(asyncssh.ConfigParseError):
            with patch('builtins.hasattr', mock_hasattr):
                self._parse_config('RemoteCommand %i')

    def test_invalid_percent_expansion(self):
        """Test invalid percent expansion"""

        for desc, config_data in (
                ('Bad token in hostname', 'Hostname %p'),
                ('Invalid token', 'IdentityFile %x')):
            with self.subTest(desc):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config_data)

    def test_env_expansion(self):
        """Test environment variable expansion"""

        config = self._parse_config(
            'RemoteCommand ${HOME}/${USERPROFILE}/.ssh')

        self.assertEqual(config.get('RemoteCommand'), '././.ssh')

    def test_invalid_env_expansion(self):
        """Test invalid environment variable expansion"""

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config('RemoteCommand ${XXX}')

    def test_expanded_value_not_reexpanded(self):
        """Test substituted values aren't expanded a second time"""

        os.environ['ASYNCSSH_TEST_TOKEN'] = '%h'

        try:
            config = self._parse_config(
                'IdentityAgent %h${ASYNCSSH_TEST_TOKEN}', host='${HOME}%p')
        finally:
            del os.environ['ASYNCSSH_TEST_TOKEN']

        self.assertEqual(config.get('IdentityAgent'), '${home}%p%h')

    def test_multiple_files_not_reexpanded(self):
        """Test values aren't expanded again when loading multiple files"""

        with open('config1', 'w') as f:
            f.write('IdentityAgent agent_%h_%r\n'
                    'IdentityFile id_%%h\n')

        with open('config2', 'w') as f:
            f.write('User newuser\n')

        with open('.ssh/include', 'w') as f:
            f.write('User newuser\n')

        with open('config3', 'w') as f:
            f.write('IdentityAgent agent_%h_%r\n'
                    'IdentityFile id_%%h\n'
                    'Include include\n')

        for desc, config_paths in (('List of files', ['config1', 'config2']),
                                   ('Include', 'config3')):
            for host in ('x${HOME}y', 'x%ky', 'fe80::1%en0'):
                with self.subTest(desc, host=host):
                    config = self._load_config(config_paths, host=host)

                    self.assertEqual(config.get('IdentityAgent'),
                                     f'agent_{host.lower()}_newuser')
                    self.assertEqual(config.get('IdentityFile'), ['id_%h'])

    def test_last_config_not_reexpanded(self):
        """Test values from a previous config aren't expanded again"""

        last_config = self._parse_config('IdentityAgent agent_%h',
                                         host='x${HOME}y')

        with open('config2', 'w') as f:
            f.write('Port 2222\n')

        config = self._load_config('config2', last_config=last_config,
                                   host='x${HOME}y')

        self.assertEqual(config.get('IdentityAgent'), 'agent_x${home}y')
        self.assertEqual(config.get('Port'), 2222)

    def test_command_unsafe_tokens(self):
        """Test unsafe host, port, and user values in command expansion"""

        for desc, command, kwargs in (
                ('Shell metacharacter in host', 'echo %h', {'host': 'x;id'}),
                ('Whitespace in host', 'echo %n', {'host': 'x y'}),
                ('Leading dash in host', 'echo %n', {'host': '-oX'}),
                ('Shell metacharacter in host without a host key alias',
                 'echo %k', {'host': 'x;id'}),
                ('Shell metacharacter in host key alias', 'echo %k',
                 {'host_key_alias': 'x;id'}),
                ('Leading dash in host key alias', 'echo %k',
                 {'host_key_alias': '-oX'}),
                ('Shell metacharacter in tunnel', 'echo %j',
                 {'tunnel': 'jump1,x;id'}),
                ('Whitespace in tunnel', 'echo %j', {'tunnel': 'x y'}),
                ('Leading dash in tunnel', 'echo %j', {'tunnel': '-oX'}),
                ('Leading dash in later tunnel host', 'echo %j',
                 {'tunnel': 'jump1, -oX'}),
                ('Leading dash in tunnel host after user', 'echo %j',
                 {'tunnel': 'user@-oX'}),
                ('Variable in tunnel', 'echo %j', {'tunnel': 'x%OS,y%'}),
                ('Shell metacharacter in user', 'echo %r', {'user': 'u|id'}),
                ('Newline in user', 'echo %r', {'user': 'u\nid'}),
                ('Leading dash in user', 'echo %r@host', {'user': '-oX'}),
                ('Option after whitespace in user', 'echo %r',
                 {'user': 'u -x'}),
                ('Asterisk in host', 'echo %h', {'host': 'x*'}),
                ('Question mark in host', 'echo %n', {'host': 'x?'}),
                ('Brackets in host', 'echo %h', {'host': 'x[ab]'}),
                ('Comma in host', 'echo %h', {'host': 'x,y'}),
                ('Exclamation points in host', 'socat - TCP:%h:%p',
                 {'host': 'x:1!!EXEC:y!!TCP:z'}),
                ('Comment in host', 'echo %h', {'host': '#x'}),
                ('Tilde in host', 'echo %h', {'host': '~x'}),
                ('Caret in host', 'echo %h', {'host': 'x^y'}),
                ('Variable in host', 'echo %h', {'host': '%OS%'}),
                ('Fullwidth dash in host', 'echo %h', {'host': '\uff0doX'}),
                ('Comment in user', 'echo %r', {'user': '#u'}),
                ('Comment after whitespace in user', 'echo %r',
                 {'user': 'u #x'}),
                ('Tilde in user', 'echo %r', {'user': '~u'}),
                ('Asterisk in user', 'echo %r', {'user': 'u*'}),
                ('Question mark in user', 'echo %r', {'user': 'u?'}),
                ('Brackets in user', 'echo %r', {'user': 'u[ab]'}),
                ('Shell metacharacter in port', 'echo %p', {'port': '22;id'}),
                ('Newline after port', 'echo %p', {'port': '22\n'}),
                ('Negative port', 'echo %p', {'port': -1}),
                ('Empty port', 'echo %p', {'port': ''}),
                ('Host in shell script', 'sh -c "echo %h"',
                 {'host': 'x$(id)'})):
            for option in ('ProxyCommand', 'RemoteCommand'):
                with self.subTest(desc, option=option):
                    with self.assertRaises(asyncssh.ConfigParseError):
                        self._parse_config(f'{option} {command}', **kwargs)

        for option in ('ProxyCommand', 'RemoteCommand'):
            with self.subTest('Unsafe host expanded in hostname option',
                              option=option):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(f'Hostname %h.test\n{option} echo %h',
                                       host='x;id')

            with self.subTest('Unsafe environment variable in hostname option',
                              option=option):
                with patch.dict(os.environ, {'HOSTVAR': 'x;id'}):
                    with self.assertRaises(asyncssh.ConfigParseError):
                        self._parse_config('Hostname ${HOSTVAR}\n'
                                           f'{option} echo %h')

    def test_command_literal_names(self):
        """Test names set literally in a config not being checked"""

        names = 'Hostname h;1\nUser DOMAIN\\user\n'

        config = self._parse_config(names + 'ProxyCommand prog %h %r\n'
                                            'RemoteCommand echo %h %r')

        self.assertEqual(config.get('ProxyCommand'),
                         ['prog', 'h;1', 'DOMAIN\\user'])
        self.assertEqual(config.get('RemoteCommand'),
                         'echo h;1 DOMAIN\\user')

        config = self._parse_config('HostKeyAlias a;1\n'
                                    'RemoteCommand echo %k', host='x;id')

        self.assertEqual(config.get('RemoteCommand'), 'echo a;1')

        config = self._parse_config('ProxyJump DOM\\user@jump\n'
                                    'RemoteCommand echo %j')

        self.assertEqual(config.get('RemoteCommand'), 'echo DOM\\user@jump')

    def test_command_literal_names_still_checked(self):
        """Test names which are checked despite literal values in a config"""

        for desc, config_data, kwargs in (
                ('User argument overrides config',
                 'User a\\b\nRemoteCommand echo %r', {'user': 'u;id'}),
                ('Host key alias argument overrides config',
                 'HostKeyAlias a;1\nRemoteCommand echo %k',
                 {'host_key_alias': 'x;id'}),
                ('Host key alias argument of None overrides config',
                 'HostKeyAlias a;1\nRemoteCommand echo %k',
                 {'host': 'x;id', 'host_key_alias': None}),
                ('Host key alias set to none',
                 'HostKeyAlias none\nRemoteCommand echo %k',
                 {'host': 'x;id'}),
                ('Tunnel argument overrides config',
                 'ProxyJump a;1\nRemoteCommand echo %j', {'tunnel': 'x;id'}),
                ('Original host', 'Hostname host\nRemoteCommand echo %n',
                 {'host': 'x;id'}),
                ('Expansion in user', 'User ${USERVAR}\n'
                 'RemoteCommand echo %r', {}),
                ('Literal value after expanded one', 'Hostname %h\n'
                 'Hostname host\nRemoteCommand echo %h', {'host': 'x;id'})):
            with self.subTest(desc):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config_data, **kwargs)

    def test_command_literal_names_inherited(self):
        """Test literal names inherited from an earlier config"""

        last_config = self._parse_config('User DOMAIN\\user')
        command = 'RemoteCommand echo %r'

        config = self._parse_config(command, last_config=last_config)
        self.assertEqual(config.get('RemoteCommand'), 'echo DOMAIN\\user')

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config(command, last_config=last_config,
                               user='DOMAIN\\user')

        # Names set in the first pass over a config are kept in the second
        config = self._parse_config(command, last_config=last_config,
                                    reload=True)
        self.assertEqual(config.get('RemoteCommand'), 'echo DOMAIN\\user')

        last_config = self._parse_config('HostKeyAlias a;1')
        command = 'RemoteCommand echo %k'

        config = self._parse_config(command, last_config=last_config)
        self.assertEqual(config.get('RemoteCommand'), 'echo a;1')

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config(command, last_config=last_config,
                               host_key_alias='a;1')

        last_config = self._parse_config('ProxyJump a;1')
        command = 'RemoteCommand echo %j'

        config = self._parse_config(command, last_config=last_config)
        self.assertEqual(config.get('RemoteCommand'), 'echo a;1')

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config(command, last_config=last_config,
                               tunnel='a;1')

    def test_remote_command_safe_tokens(self):
        """Test host and user names allowed in remote command expansion"""

        config = self._parse_config('RemoteCommand echo %h %n %r',
                                    host='fe80::1%en0', user='First Last')

        self.assertEqual(config.get('RemoteCommand'),
                         'echo fe80::1%en0 fe80::1%en0 First Last')

    def test_command_safe_names(self):
        """Test host and user names allowed in command expansion"""

        for host in ('example.com', '10.0.0.1', 'fe80::1%en0', 'i-0abc',
                     'a_b', 'hop/host', 'hop+host', 'user@host', 'a=b',
                     'b\xfccher.example'):
            with self.subTest(host=host):
                config = self._parse_config('ProxyCommand prog %h', host=host)
                self.assertEqual(config.get('ProxyCommand'), ['prog', host])

        for tunnel in ('jump', 'user@jump1:22,jump-2', 'fe80::1%en0'):
            with self.subTest(tunnel=tunnel):
                config = self._parse_config('ProxyCommand prog %j',
                                            tunnel=tunnel)
                self.assertEqual(config.get('ProxyCommand'), ['prog', tunnel])

        for user in ('user', 'First Last', 'user@example.com', 'a-b',
                     'user_x.com#EXT#@y.com', 'J\xfcrgen', '\u5c71\u7530',
                     'A \u5c71-b'):
            with self.subTest(user=user):
                config = self._parse_config('ProxyCommand prog %r', user=user)
                self.assertEqual(config.get('ProxyCommand'), ['prog', user])

    @unittest.skipUnless(sys.platform == 'win32', 'Windows only')
    def test_command_unsafe_ansi_names(self): # pragma: cover only win32
        """Test names which are unsafe when converted to an ANSI code page"""

        for option, command in (('host', 'ProxyCommand prog %h'),
                                ('user', 'ProxyCommand prog %r')):
            for name in ('a\u02bab', '\uff0doX', 'a\uff02b'):
                with self.subTest(option=option, name=ascii(name)):
                    with patch('ctypes.windll.kernel32.GetACP',
                               return_value=1252):
                        with self.assertRaises(asyncssh.ConfigParseError):
                            self._parse_config(command, **{option: name})

        with patch('ctypes.windll.kernel32.GetACP', return_value=65001):
            config = self._parse_config('ProxyCommand prog %r',
                                        user='a\uff02b')
            self.assertEqual(config.get('ProxyCommand'),
                             ['prog', 'a\uff02b'])

    def test_command_local_user(self):
        """Test local username from the OS not being checked"""

        with patch('asyncssh.config._get_os_username',
                   return_value='DOMAIN\\user'):
            config = self._parse_config('ProxyCommand prog %r %u',
                                        local_user='DOMAIN\\user')

        self.assertEqual(config.get('ProxyCommand'),
                         ['prog', 'DOMAIN\\user', 'DOMAIN\\user'])

    def test_command_local_user_not_from_os(self):
        """Test local username not from the OS being checked"""

        for os_user in ('user', None):
            for command in ('ProxyCommand prog %r', 'ProxyCommand prog %u',
                            'User user\nProxyCommand prog %u'):
                with self.subTest(os_user=os_user, command=command):
                    with patch('asyncssh.config._get_os_username',
                               return_value=os_user):
                        with self.assertRaises(asyncssh.ConfigParseError):
                            self._parse_config(command,
                                               local_user='x;touch marker;#')

        with patch('asyncssh.config._get_os_username', return_value=None):
            config = self._parse_config('ProxyCommand prog %r %u',
                                        local_user='user')

        self.assertEqual(config.get('ProxyCommand'), ['prog', 'user', 'user'])

    def test_os_username(self):
        """Test getting the local username from the OS"""

        self.assertIsInstance(_get_os_username(), str)

        if sys.platform == 'win32': # pragma: cover only win32
            with patch('ctypes.windll.advapi32.GetUserNameW', return_value=0):
                self.assertIsNone(_get_os_username())
        else:
            with patch('pwd.getpwuid', side_effect=KeyError):
                self.assertIsNone(_get_os_username())

    def test_command_safe_ports(self):
        """Test ports allowed in command expansion"""

        for port in (2222, '2222'):
            with self.subTest(port=port):
                config = self._parse_config('ProxyCommand prog %p\n'
                                            'RemoteCommand echo %p', port=port)

                self.assertEqual(config.get('ProxyCommand'), ['prog', '2222'])
                self.assertEqual(config.get('RemoteCommand'), 'echo 2222')

    def test_unsafe_tokens_outside_command(self):
        """Test unsafe host and user names allowed outside commands"""

        config = self._parse_config('IdentityAgent agent_%h_%r',
                                    host='x;id', user='u -x')

        self.assertEqual(config.get('IdentityAgent'), 'agent_x;id_u -x')

    def test_unused_unsafe_tokens(self):
        """Test unsafe names allowed when a command doesn't use them"""

        config = self._parse_config('ProxyCommand prog %h',
                                    host='host', user='DOMAIN\\user')

        self.assertEqual(config.get('ProxyCommand'), ['prog', 'host'])

    def test_proxy_command(self):
        """Test proxy command being split before expansion"""

        config = self._parse_config(
            'ProxyCommand prog --target %h --login %r "a b"',
            host='fe80::1%en0', user='First Last')

        self.assertEqual(config.get('ProxyCommand'),
                         ['prog', '--target', 'fe80::1%en0',
                          '--login', 'First Last', 'a b'])

    def test_proxy_command_invalid_quotes(self):
        """Test proxy command with invalid quoting"""

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config("ProxyCommand prog 'a\\'b'")

    def test_proxy_command_none(self):
        """Test proxy command set to none"""

        config = self._parse_config('ProxyCommand none\nProxyCommand cmd')
        self.assertIsNone(config.get('ProxyCommand', ()))

    def test_equals_no_split(self):
        """Test no-split config option with equals instead of space"""

        for delimiter in ('=', ' =', '= ', ' = '):
            config = self._parse_config(f'ProxyCommand{delimiter}cmd arg')
            self.assertEqual(config.get('ProxyCommand'), ['cmd', 'arg'])

            config = self._parse_config(f'RemoteCommand{delimiter}cmd arg')
            self.assertEqual(config.get('RemoteCommand'), 'cmd arg')


class _TestServerConfig(_TestConfig):
    """Unit tests for server config objects"""

    def _load_config(self, config, last_config=None, reload=False,
                     canonical=False, final=False,
                     local_addr='127.0.0.1', local_port=22,
                     user='user', host=None, addr='127.0.0.1'):
        """Load a server configuration"""

        # Look for relative includes in the same place as client configs
        with patch.object(SSHServerConfig, '_system_config_dir',
                          Path('.ssh')):
            return SSHServerConfig.load(last_config, config, reload,
                                        canonical, final, local_addr,
                                        local_port, user, host, addr)

    def test_server_time_intervals(self):
        """Test server time interval config options"""

        self._test_time_interval('ClientAliveInterval')
        self._test_time_interval('LoginGraceTime')

    def test_include_relative(self):
        """Test relative include paths in a server config"""

        def _glob(pattern, root_dir, recursive):
            """Record where a pattern is matched"""

            # pylint: disable=unused-argument

            root_dirs.append(root_dir)
            return []

        root_dirs: List[Optional[str]] = []

        with open('config', 'w') as f:
            f.write('Include sshd_config.d/*.conf\n')

        with patch('glob.glob', _glob):
            SSHServerConfig.load(None, 'config', False, False, False,
                                 '127.0.0.1', 22, 'user', None, '127.0.0.1')

        if sys.platform == 'win32': # pragma: cover only win32
            expected = Path(os.environ.get('PROGRAMDATA', r'C:\ProgramData'),
                            'ssh')
        else:
            expected = Path('/etc/ssh')

        self.assertEqual(root_dirs, [expected])

    def test_match_local_address(self):
        """Test matching on local address"""

        config = self._parse_config('Match localaddress 127.0.0.1\n'
                                    'PermitTTY no')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_local_port(self):
        """Test matching on local port"""

        config = self._parse_config('Match localport 22\nPermitTTY no')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_user(self):
        """Test matching on user"""

        config = self._parse_config('Match user user\nPermitTTY no')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_user_case(self):
        """Test matching on user, without regard to case on Windows"""

        config = self._parse_config('Match user USER\nPermitTTY no')

        expected = False if sys.platform == 'win32' else None
        self.assertEqual(config.get('PermitTTY'), expected)

    def test_match_host_case(self):
        """Test matching on client host without regard to case"""

        config = self._parse_config('Match host *.EXAMPLE.com,!BAD.example.com\n'
                                    'PermitTTY no', host='bad.example.com')
        self.assertIsNone(config.get('PermitTTY'))

        config = self._parse_config('Match host *.EXAMPLE.com\nPermitTTY no',
                                    host='good.example.com')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_address(self):
        """Test matching on client address"""

        config = self._parse_config('Match address 127.0.0.0/8\nPermitTTY no')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_address_invalid_cidr(self):
        """Test matching on an invalid CIDR client address pattern"""

        for config_data in ('Match address !127.0.0.1/8,*\nPermitTTY no',
                            'Match user other address 127.0.0.1/8\n',
                            'Match localaddress 127.0.0.0/33\n'):
            with self.subTest(config=config_data):
                with self.assertRaises(asyncssh.ConfigParseError):
                    self._parse_config(config_data)

    def test_accept_env(self):
        """Test appending multiple AcceptEnv options to a list"""

        config = self._parse_config('AcceptEnv foo\nAcceptEnv bar baz')
        self.assertEqual(config.get('AcceptEnv'), ['foo', 'bar', 'baz'])

    def test_accept_env_remove(self):
        """Test removing AcceptEnv patterns with a '-' prefix"""

        for config_data, result in (
                ('AcceptEnv -*', []),
                ('AcceptEnv foo bar\nAcceptEnv -*', []),
                ('AcceptEnv foo\nAcceptEnv -* bar', ['bar']),
                ('AcceptEnv LANG LC_*\nAcceptEnv -LC_*', ['LANG']),
                ('AcceptEnv foo -foo', []),
                ('AcceptEnv foo\nAcceptEnv -FOO', ['foo'])):
            with self.subTest(config=config_data):
                config = self._parse_config(config_data)
                self.assertEqual(config.get('AcceptEnv'), result)

    def test_accept_env_last_config(self):
        """Test AcceptEnv changes not modifying a previous config"""

        config1 = self._parse_config('AcceptEnv A')
        config2 = self._parse_config('AcceptEnv B', last_config=config1)

        self.assertEqual(config2.get('AcceptEnv'), ['A', 'B'])
        self.assertEqual(config1.get('AcceptEnv'), ['A'])

    def test_server_set_environment(self):
        """Test setting server environment with key/value pairs"""

        config = self._parse_config('SetEnv A=1 "B=x y" C=D=2\nSetEnv E=3')
        self.assertEqual(config.get('SetEnv'), ['A=1', 'B=x y', 'C=D=2'])

        config = self._parse_config('SetEnv A=1 A=2 "B=x y" B=z')
        self.assertEqual(config.get('SetEnv'), ['A=1', 'B=x y'])

        with self.assertRaises(asyncssh.ConfigParseError):
            self._parse_config('SetEnv A=1 B')

    def test_match_exec_no_token_expansion(self):
        """Test that tokens aren't expanded in a server match exec"""

        with patch('asyncssh.config._exec', return_value=True) as mock_exec:
            config = self._parse_config('Match exec "echo %u"\n'
                                        'LoginGraceTime 5', user='bob')

        mock_exec.assert_called_once_with('echo %u')
        self.assertEqual(config.get('LoginGraceTime'), 5)

    def test_unsafe_user(self):
        """Test unsafe characters in username"""

        for user in ('xxx..yyy', 'xxx.yyy', '.xxx', 'xxx~yyy', 'Cxxx:'):
            self._parse_config('AuthorizedKeysFile %u', user=user)

        for user in ('.', '..', '~xxx', 'C:xxx', '/xxx', '\\xxx', '${xxx}'):
            with self.assertRaises(asyncssh.IllegalUserName):
                self._parse_config('AuthorizedKeysFile %u', user=user)

    def test_empty_user(self):
        """Test empty username on initial load and reload"""

        config = self._parse_config('AuthorizedKeysFile %u', user='')
        self.assertEqual(config.get('AuthorizedKeysFile'), [''])

        config = self._parse_config('AuthorizedKeysFile %u', reload=True)
        self.assertEqual(config.get('AuthorizedKeysFile'), ['user'])

        with self.assertRaises(asyncssh.IllegalUserName):
            self._parse_config('AuthorizedKeysFile %u', reload=True, user='')

    def test_reload(self):
        """Test update of match options"""

        config = self._parse_config('Match address 1.1.1.1\n'
                                    '  PermitTTY no\n'
                                    'Match address 2.2.2.2\n'
                                    '  PermitTTY yes\n', addr='1.1.1.1')

        self.assertEqual(config.get('PermitTTY'), False)

        config = self._load_config('config', config, True, addr='2.2.2.2')

        self.assertEqual(config.get('PermitTTY'), True)

    def test_match_override(self):
        """Test match block options overriding global options"""

        config_data = ('PermitTTY yes\n'
                       'Port 22\n'
                       'Match user user1\n'
                       '  PermitTTY no\n'
                       'Match user user1\n'
                       '  PermitTTY yes\n'
                       '  Port 2222\n')

        config = self._parse_config(config_data, user='')
        self.assertEqual(config.get('PermitTTY'), True)
        self.assertEqual(config.get('Port'), 22)

        config = self._load_config('config', config, True, user='user1')
        self.assertEqual(config.get('PermitTTY'), False)
        self.assertEqual(config.get('Port'), 2222)

        config = self._load_config('config', config, True, user='user2')
        self.assertEqual(config.get('PermitTTY'), True)
        self.assertEqual(config.get('Port'), 22)

    def test_match_all_override(self):
        """Test options after Match all overriding global options"""

        config = self._parse_config('PermitTTY yes\n'
                                    'Match user other\n'
                                    'Match all\n'
                                    '  PermitTTY no\n')
        self.assertEqual(config.get('PermitTTY'), False)

    def test_match_override_last_config(self):
        """Test match block options overriding inherited options"""

        config1 = self._parse_config('AuthorizedKeysFile keys')
        config2 = self._parse_config('Match user user\n'
                                     '  AuthorizedKeysFile %u_keys\n',
                                     last_config=config1)

        self.assertEqual(config1.get('AuthorizedKeysFile'), ['keys'])
        self.assertEqual(config2.get('AuthorizedKeysFile'), ['user_keys'])

    def test_match_override_include(self):
        """Test global and match context across included files"""

        with open(os.path.join('.ssh', 'global'), 'w') as f:
            f.write('PasswordAuthentication yes\n'
                    'Match user user\n'
                    '  PermitTTY no\n')

        with open(os.path.join('.ssh', 'match'), 'w') as f:
            f.write('PasswordAuthentication no\n')

        config = self._parse_config('PermitTTY yes\n'
                                    'Include global\n'
                                    'KbdInteractiveAuthentication yes\n'
                                    'Match user user\n'
                                    '  Include match\n'
                                    '  KbdInteractiveAuthentication no\n'
                                    'Match all\n'
                                    '  PasswordAuthentication yes\n')

        self.assertEqual(config.get('PermitTTY'), False)
        self.assertEqual(config.get('PasswordAuthentication'), False)
        self.assertEqual(config.get('KbdInteractiveAuthentication'), False)

    def test_match_accept_env(self):
        """Test AcceptEnv in match blocks replacing the global list"""

        for config_data, result in (
                ('AcceptEnv A B\nMatch all\n  AcceptEnv C', ['C']),
                ('AcceptEnv A B\nMatch all\n  AcceptEnv -A', []),
                ('AcceptEnv A\nMatch all\n  AcceptEnv B C\n'
                 'Match all\n  AcceptEnv -B D', ['C', 'D']),
                ('AcceptEnv A\nMatch user other\n  AcceptEnv B', ['A'])):
            with self.subTest(config=config_data):
                config = self._parse_config(config_data)
                self.assertEqual(config.get('AcceptEnv'), result)


del _TestConfig


class _TestOptions(TempDirTestCase):
    """Test client and server connection options"""

    def test_identity_agent_auth_sock(self):
        """Test IdentityAgent set to SSH_AUTH_SOCK"""

        with open('config', 'w') as f:
            f.write('IdentityAgent SSH_AUTH_SOCK\nForwardAgent yes')

        with patch.dict(os.environ, {'SSH_AUTH_SOCK': 'agent'}):
            options = asyncssh.SSHClientConnectionOptions(config='config')

        self.assertEqual(options.agent_path, 'agent')
        self.assertEqual(options.agent_forward_path, 'agent')

    def test_identity_agent_auth_sock_override(self):
        """Test IdentityAgent SSH_AUTH_SOCK overriding a later default"""

        with open('config', 'w') as f:
            f.write('Host host1\n'
                    '  IdentityAgent SSH_AUTH_SOCK\n'
                    'Host *\n'
                    '  IdentityAgent default\n')

        for host, agent_path in (('host1', 'agent'), ('host2', 'default')):
            with self.subTest(host=host):
                with patch.dict(os.environ, {'SSH_AUTH_SOCK': 'agent'}):
                    options = asyncssh.SSHClientConnectionOptions(
                        config='config', host=host)

                self.assertEqual(options.agent_path, agent_path)

    def test_identity_agent_auth_sock_unset(self):
        """Test IdentityAgent SSH_AUTH_SOCK with no value in environment"""

        with open('config', 'w') as f:
            f.write('IdentityAgent SSH_AUTH_SOCK')

        with patch.dict(os.environ):
            os.environ.pop('SSH_AUTH_SOCK', None)
            options = asyncssh.SSHClientConnectionOptions(config='config')

        self.assertEqual(options.agent_path, '')

    @patch.dict(os.environ, {'LOGNAME': 'guest'})
    def test_client_options(self):
        """Test client connection options"""

        with open('config', 'w') as f:
            f.write('User newuser\nServerAliveInterval 1')

        options = asyncssh.SSHClientConnectionOptions(
            username='user', config='config')

        self.assertEqual(options.username, 'user')
        self.assertEqual(options.keepalive_interval, 1)

        with open('config', 'w') as f:
            f.write('ServerAliveInterval 2\nServerAliveCountMax 3\n')

        options = asyncssh.SSHClientConnectionOptions(options, config='config')

        self.assertEqual(options.keepalive_interval, 1)
        self.assertEqual(options.keepalive_count_max, 3)

    def test_server_env_options(self):
        """Test server environment options"""

        with open('config', 'w') as f:
            f.write('SetEnv A=1 B=2\n')

        options = asyncssh.SSHServerConnectionOptions(config='config')
        self.assertEqual(options.env, {b'A': b'1', b'B': b'2'})

        options = asyncssh.SSHServerConnectionOptions(
            env={'A': 'x', b'B\xff': b'\xfe', 'a': '\xe9'}, config='config')
        self.assertEqual(options.env, {b'A': b'x', b'B\xff': b'\xfe',
                                       b'a': b'\xc3\xa9'})

        options = asyncssh.SSHServerConnectionOptions(env=None,
                                                      config='config')
        self.assertEqual(options.env, {})

        options = asyncssh.SSHServerConnectionOptions()
        self.assertEqual(options.env, {})

        with self.assertRaises(ValueError):
            asyncssh.SSHServerConnectionOptions(env=['XXX'])

    def test_server_options(self):
        """Test server connection options"""

        with open('config', 'w') as f:
            f.write('ClientAliveInterval 1\nClientAliveInterval 2')

        options = asyncssh.SSHServerConnectionOptions(config='config')

        self.assertEqual(options.keepalive_interval, 1)

        with open('config', 'w') as f:
            f.write('ClientAliveInterval 2\nClientAliveCountMax 3\n')

        options = asyncssh.SSHServerConnectionOptions(options, config='config')

        self.assertEqual(options.keepalive_interval, 1)
        self.assertEqual(options.keepalive_count_max, 3)
