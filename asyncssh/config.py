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

"""Parser for OpenSSH config files"""

import codecs
import ctypes
import fnmatch
import glob
import os
import re
import socket
import subprocess
import sys

from hashlib import sha1
from pathlib import Path, PurePath
from subprocess import DEVNULL
from typing import Any, Callable, Dict, Iterator, List, NoReturn
from typing import Optional, Sequence, Set, Tuple, Union, cast

from .constants import DEFAULT_PORT
from .logging import logger
from .misc import DefTuple, FilePath, IllegalUserName, ip_address
from .misc import lowercase_host, parse_time_interval, split_args
from .pattern import HostPatternList, WildcardPatternList

try:
    import ifaddr
    _ifaddr_available = True
except ImportError: # pragma: no cover
    _ifaddr_available = False


ConfigPaths = Union[None, FilePath, Sequence[FilePath]]


_expand_pattern = re.compile(r'%(.)|\${(.*?)}')
_unsafe_user_pattern = re.compile(r'^\.\.?$|^~|^[A-Za-z]:|[/\\]|\$\{.*?\}')

# Host and user names which aren't safe to substitute into a command.
# Host names can contain only letters, digits, and the punctuation listed
# here, with no leading '-' and at most one '%', to allow for an IPv6 zone.
# User names vary more, so only shell metacharacters, control characters,
# and words beginning with '-', '#', or '~' are rejected. Ports must
# contain only digits. Tunnels follow the rules for host names, but can
# be a comma-separated list where no host or user begins with '-'.
_unsafe_shell_host_pattern = re.compile(r'^-|[^\w.:%/+@=-]|%.*%')
_unsafe_shell_user_pattern = \
    re.compile(r'(?:^|\s)[-#~]|[\'`"$\\;&<>|(){}*?\[\]\x00-\x1f\x7f]')
_unsafe_shell_port_pattern = re.compile(r'^$|[^0-9]')
_unsafe_shell_tunnel_pattern = \
    re.compile(r'(?:^|[,@])-|[^\w.:%/+@=,-]|%.*%')


if sys.platform == 'win32': # pragma: cover only win32
    def _to_ansi(value: str) -> str:
        """Return a string as seen by programs using the ANSI code page

           Windows replaces characters not in the code page with similar
           looking ones, which can turn them into shell metacharacters.
           Characters with no replacement become underscores here.

        """

        # pylint: disable=no-member

        code_page = ctypes.windll.kernel32.GetACP()
        data = codecs.code_page_encode(code_page, value, 'replace')[0]
        result = codecs.code_page_decode(code_page, data, 'replace', True)[0]

        return result.replace('?', '_')

    def _get_os_username() -> Optional[str]:
        """Return the local username associated with the process token"""

        # pylint: disable=no-member

        size = ctypes.c_ulong(257)          # UNLEN + 1
        buf = ctypes.create_unicode_buffer(size.value)

        if ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(size)):
            return buf.value
        else:
            return None
else:
    import pwd

    def _to_ansi(value: str) -> str:
        """Return the original string, as it isn't converted here"""

        return value

    def _get_os_username() -> Optional[str]:
        """Return the local username from the password database"""

        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            return None


def _split_config_line(line: str) -> List[str]:
    """Split a config file line into arguments

       This follows the rules OpenSSH uses when parsing config files.
       Arguments are separated by spaces or tabs, and a '#' at the
       start of an argument begins a comment. Single or double quotes
       can appear anywhere in an argument to include whitespace. A
       backslash escapes a following quote or backslash, or a space
       outside of quotes, and is otherwise kept as is, so Windows
       paths don't need to be quoted.

    """

    args: List[str] = []
    linelen = len(line)
    i = 0

    while i < linelen:
        ch = line[i]

        if ch in ' \t':
            i += 1
            continue

        if ch == '#':
            break

        arg: List[str] = []
        quote = ''

        while i < linelen:
            ch = line[i]

            if ch == '\\':
                next_ch = line[i+1:i+2]

                if next_ch in ('"', "'", '\\') or \
                        (next_ch == ' ' and not quote):
                    i += 1

                arg.append(line[i])
            elif not quote and ch in ' \t':
                break
            elif not quote and ch in '"\'':
                quote = ch
            elif ch == quote:
                quote = ''
            else:
                arg.append(ch)

            i += 1

        if quote:
            raise ValueError('Invalid quotes')

        args.append(''.join(arg))

    return args


def _exec(cmd: str) -> bool:
    """Execute a command and return if exit status is 0"""

    return subprocess.run(cmd, check=False, shell=True, # nosec B602
                          stdin=DEVNULL, stdout=DEVNULL,
                          stderr=DEVNULL).returncode == 0


def _get_local_ips() -> Iterator[str]:
    """Return local IP addresses of the system"""

    for adapter in ifaddr.get_adapters():
        for ip in adapter.ips:
            if isinstance(ip.ip, tuple):
                addr, _, scope_id = ip.ip
                yield f'{addr}%{scope_id}' if scope_id else addr
            else:
                yield ip.ip


_OptionHandler = Callable[[Any, str, List[str]], None]


class ConfigParseError(ValueError):
    """Configuration parsing exception"""


class SSHConfig:
    """Settings from an OpenSSH config file"""

    _conditionals = {'match'}
    _case_insensitive_matches: Set[str] = set()
    _no_split: Set[str] = set()
    _percent_expand = {'AuthorizedKeysFile'}
    _shell_expand: Set[str] = set()
    _shell_unsafe: Dict[str, 're.Pattern[str]'] = {}
    _handlers: Dict[str, Tuple[str, _OptionHandler]] = {}

    # If set, options in Match blocks override global options
    _match_overrides = False

    def __init__(self, last_config: Optional['SSHConfig'], reload: bool,
                 canonical: bool, final: bool):
        if last_config:
            self._last_options = last_config.get_options(reload)
            self._last_literals = last_config.get_literals(reload)
            self._expanded = last_config.get_expanded(reload)
        else:
            self._last_options = {}
            self._last_literals = set()
            self._expanded = set()

        self._canonical = canonical
        self._final = True if final else None
        self._default_path = Path('~', '.ssh').expanduser()
        self._path = Path()
        self._line_no = 0
        self._matching = True
        self._options = self._last_options.copy()
        self._global_options = self._options
        self._match_options: Dict[str, object] = {}
        self._tokens = {'%': '%'}

        # Options set to a literal value in a config file, and the tokens
        # whose values are trusted in commands
        self._literals = self._last_literals.copy()
        self._trusted_tokens: Set[str] = set()

        self.paths: ConfigPaths = ()
        self.loaded = False

    def _error(self, reason: str) -> NoReturn:
        """Raise a configuration parsing error"""

        raise ConfigParseError(f'{self._path} line {self._line_no}: {reason}')

    def _match_val(self, match: str) -> object:
        """Return the value to match against in a match condition"""

        raise NotImplementedError

    def _set_tokens(self) -> None:
        """Set the tokens available for percent expansion"""

        raise NotImplementedError

    def _expand_token(self, token: str) -> str:
        """Expand a percent token reference"""

        try:
            return self._tokens[token]
        except KeyError:
            if token == 'd':
                raise ConfigParseError('Home directory is '
                                       'not available') from None
            elif token == 'i':
                raise ConfigParseError('User id not available') from None
            elif token == 'u':
                raise IllegalUserName('Unsafe username substitution') from None
            else:
                raise ConfigParseError('Invalid token expansion: ' +
                                       token) from None

    @staticmethod
    def _expand_env(var: str) -> str:
        """Expand an environment variable reference"""

        try:
            return os.environ[var]
        except KeyError:
            raise ConfigParseError('Invalid environment expansion: ' +
                                   var) from None

    def _expand_val(self, value: str, check_shell_unsafe: bool = False,
                    expand_env: bool = True) -> str:
        """Perform percent token and environment expansion on a string

           Both kinds of expansion are done in a single pass, so values
           which are substituted in are never expanded again.

           If check_shell_unsafe is set, the result is a command which
           might be parsed by a shell, so host and user names which begin
           with '-' or contain unsafe characters are rejected, as are ports
           which aren't numeric. As in OpenSSH, the local username and
           names which are set literally in a config file are trusted
           and not checked.

           If expand_env is cleared, environment variable references are
           left unchanged for a shell to expand.

        """

        def _expand(match: 're.Match[str]') -> str:
            token, var = match.groups()

            if token is not None:
                result = self._expand_token(token)

                if check_shell_unsafe and \
                        token not in self._trusted_tokens:
                    pattern = self._shell_unsafe.get(token)

                    if pattern and (pattern.search(result) or
                                    pattern.search(_to_ansi(result))):
                        raise ConfigParseError(
                            f'Unsafe %{token} substitution in command')

                return result
            elif expand_env:
                return self._expand_env(var)
            else:
                return match.group(0)

        return _expand_pattern.sub(_expand, value)

    def _expand_exec(self, cmd: str) -> str:
        """Return a match exec command with tokens expanded, if supported"""

        return cmd

    def _include(self, option: str, args: List[str]) -> None:
        """Read config from a list of other config files"""

        # pylint: disable=unused-argument

        old_path = self._path
        old_line_no = self._line_no
        old_options = self._options

        for pattern in args:
            path = Path(pattern).expanduser()

            if path.anchor:
                pattern = str(Path(*path.parts[1:]))
                path = Path(path.anchor)
            else:
                path = self._default_path

            # Like OpenSSH, skip hidden files unless the pattern names
            # them explicitly and sort the result, but also allow '**'
            # to match files at any depth as an extension
            paths = [file_path for file_path in
                     (path / name for name in
                      sorted(glob.glob(pattern, root_dir=path,
                                       recursive=True)))
                     if file_path.is_file()]

            if not paths:
                logger.debug1(f'Config pattern "{pattern}" matched no files')

            for path in paths:
                self.parse(path)

        self._path = old_path
        self._line_no = old_line_no
        self._options = old_options
        self._matching = True
        args.clear()

    def _match(self, option: str, args: List[str]) -> None:
        """Begin a conditional block"""

        # pylint: disable=unused-argument

        matching = True

        while args:
            match = args.pop(0).lower()

            if match[0] == '!':
                match = match[1:]
                negated = True
            else:
                negated = False

            if match == 'final' and self._final is None:
                self._final = False

            if match == 'all':
                result = True
            elif match == 'canonical':
                result = self._canonical
            elif match == 'final':
                result = cast(bool, self._final)
            else:
                if (match == 'localnetwork' and
                        not _ifaddr_available): # pragma: no cover
                    self._error('Local network match requires ifaddr module')

                match_val = self._match_val(match)

                if match != 'exec' and match_val is None:
                    self._error(f'Invalid match condition {match}')

                try:
                    arg = args.pop(0)
                except IndexError:
                    self._error(f'Missing {match} match pattern')

                if match in ('address', 'localaddress', 'localnetwork'):
                    try:
                        host_pat = HostPatternList(arg)
                    except ValueError as exc:
                        self._error(str(exc))

                if matching:
                    if match == 'exec':
                        result = _exec(self._expand_exec(arg))
                    elif match in ('address', 'localaddress'):
                        ip = ip_address(cast(str, match_val)) \
                            if match_val else None
                        # pylint: disable-next=possibly-used-before-assignment
                        result = host_pat.matches(None, match_val, ip)
                    elif match == 'localnetwork':
                        for addr in cast(Iterator[str], match_val):
                            if host_pat.matches(None, addr, ip_address(addr)):
                                result = True
                                break
                        else:
                            result = False
                    elif match in self._case_insensitive_matches:
                        wild_pat = WildcardPatternList(arg.lower())
                        result = wild_pat.matches(cast(str, match_val).lower())
                    else:
                        wild_pat = WildcardPatternList(arg)
                        result = wild_pat.matches(match_val)

            if matching and result == negated:
                matching = False

        self._matching = matching

        if self._match_overrides:
            self._options = self._match_options

    def _set_bool(self, option: str, args: List[str]) -> None:
        """Set a boolean config option"""

        value_str = args.pop(0).lower()

        if value_str in ('yes', 'true'):
            value = True
        elif value_str in ('no', 'false'):
            value = False
        else:
            self._error(f'Invalid {option} boolean value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_bool_or_str(self, option: str, args: List[str]) -> None:
        """Set a boolean or string config option"""

        value_str = args.pop(0)
        value_lower = value_str.lower()

        if value_lower in ('yes', 'true'):
            value: Union[bool, str] = True
        elif value_lower in ('no', 'false'):
            value = False
        else:
            value = value_str

        if option not in self._options:
            self._options[option] = value

    def _set_int(self, option: str, args: List[str]) -> None:
        """Set an integer config option"""

        value_str = args.pop(0)

        try:
            value = int(value_str)
        except ValueError:
            self._error(f'Invalid {option} integer value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_time_interval(self, option: str, args: List[str]) -> None:
        """Set a time interval config option"""

        value_str = args.pop(0)

        try:
            value = parse_time_interval(value_str)
        except ValueError:
            self._error(f'Invalid {option} time interval: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_string(self, option: str, args: List[str]) -> None:
        """Set a string config option"""

        value_str = args.pop(0)

        if value_str.lower() == 'none':
            value = None
        else:
            value = value_str

        if option not in self._options:
            self._options[option] = value

    def _append_string(self, option: str, args: List[str]) -> None:
        """Append a string config option to a list"""

        value_str = args.pop(0)

        if value_str.lower() != 'none':
            if option in self._options:
                values = cast(List[str], self._options[option])

                # As in OpenSSH, ignore values which are already listed
                if value_str not in values:
                    values.append(value_str)
            else:
                self._options[option] = [value_str]
        else:
            if option not in self._options:
                self._options[option] = []

    def _set_string_list(self, option: str, args: List[str]) -> None:
        """Set whitespace-separated string config options as a list"""

        if option not in self._options:
            if len(args) == 1 and args[0].lower() == 'none':
                self._options[option] = []
            else:
                self._options[option] = args[:]

        args.clear()

    def _append_env_patterns(self, option: str, args: List[str]) -> None:
        """Append environment variable name patterns to a list

           A pattern beginning with '-' removes any previously listed
           patterns matching the rest of the value, so '-*' can be
           used to clear the list. OpenSSH supports this in SendEnv,
           and AsyncSSH extends it to AcceptEnv.

        """

        patterns = list(cast(List[str], self._options.get(option, [])))

        for arg in args:
            if arg.startswith('-'):
                patterns = [pattern for pattern in patterns
                            if not fnmatch.fnmatchcase(pattern, arg[1:])]
            else:
                patterns.append(arg)

        self._options[option] = patterns
        args.clear()

    def _set_env(self, option: str, args: List[str]) -> None:
        """Set environment variables from equals-separated key/value pairs

           As in OpenSSH, only the first setting of each variable name
           is kept, and an error is reported for any value without an
           equals sign, even when the option was already set.

        """

        env: List[str] = []
        names: Set[str] = set()

        for arg in args:
            name, sep, _ = arg.partition('=')

            if not sep:
                self._error(f'Invalid {option} value: {arg}')

            if name not in names:
                names.add(name)
                env.append(arg)

        if option not in self._options:
            self._options[option] = env

        args.clear()

    def _set_address_family(self, option: str, args: List[str]) -> None:
        """Set an address family config option"""

        value_str = args.pop(0).lower()

        if value_str == 'any':
            value = socket.AF_UNSPEC
        elif value_str == 'inet':
            value = socket.AF_INET
        elif value_str == 'inet6':
            value = socket.AF_INET6
        else:
            self._error(f'Invalid {option} value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_canonicalize_host(self, option: str, args: List[str]) -> None:
        """Set a canonicalize host config option"""

        value_str = args.pop(0).lower()

        if value_str in ('yes', 'true'):
            value: Union[bool, str] = True
        elif value_str in ('no', 'false'):
            value = False
        elif value_str == 'always':
            value = value_str
        else:
            self._error(f'Invalid {option} value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_rekey_limits(self, option: str, args: List[str]) -> None:
        """Set rekey limits config option"""

        byte_limit: Union[str, Tuple[()]] = args.pop(0).lower()

        if byte_limit == 'default':
            byte_limit = ()

        if args:
            time_limit: Optional[Union[str, Tuple[()]]] = args.pop(0).lower()

            if time_limit == 'none':
                time_limit = None
        else:
            time_limit = ()

        if option not in self._options:
            self._options[option] = byte_limit, time_limit

    def has_match_final(self) -> bool:
        """Return whether this config includes a 'Match final' block"""

        return self._final is not None

    def parse(self, path: Path) -> None:
        """Parse an OpenSSH config file and return matching declarations"""

        self._path = path
        self._line_no = 0
        self._matching = True

        logger.debug1('Reading config from "%s"', path)

        with open(path) as file:
            for line in file:
                self._line_no += 1

                line = line.strip()
                if not line or line[0] == '#':
                    continue

                try:
                    line_args = _split_config_line(line)
                except ValueError as exc:
                    self._error(str(exc))

                # As in OpenSSH, a single '=' may separate the keyword
                # from its first argument, with or without whitespace
                keyword, sep, first = line_args[0].partition('=')
                args = line_args[1:]

                if sep:
                    if first:
                        args.insert(0, first)
                elif args and args[0].startswith('='):
                    first = args.pop(0)[1:]

                    if first:
                        args.insert(0, first)

                loption = keyword.lower()

                if loption in self._no_split:
                    rest = line[len(loption):].lstrip()

                    if rest.startswith('='):
                        rest = rest[1:].lstrip()

                    args = [rest]


                if not self._matching and loption not in self._conditionals:
                    continue

                try:
                    option, handler = self._handlers[loption]
                except KeyError:
                    continue

                if not args:
                    self._error(f'Missing {option} value')

                handler(self, option, args)

                if args:
                    self._error(f'Extra data at end: {" ".join(args)}')

    def _expand_options(self, options: Set[str]) -> None:
        """Perform percent token and environment expansion on options

           This is done once after all config files are parsed, so
           values which have already been expanded are never expanded
           again.

        """

        self._set_tokens()

        for option in options & self._percent_expand:
            value = self._options[option]
            shell = option in self._shell_expand

            if isinstance(value, list):
                value = [self._expand_val(item, shell) for item in value]
            elif isinstance(value, str):
                value = self._expand_val(value, shell)

            self._options[option] = value

    def get_options(self, reload: bool) -> Dict[str, object]:
        """Return options to base a new config object on"""

        return self._last_options.copy() if reload else self._options.copy()

    def get_literals(self, reload: bool) -> Set[str]:
        """Return literal option names to base a new config object on"""

        return self._last_literals.copy() if reload else self._literals.copy()

    def get_expanded(self, reload: bool) -> Set[str]:
        """Return which of the options from get_options are expanded"""

        return set(self.get_options(reload))

    def _inherit_paths(self, last_config: 'SSHConfig') -> None:
        """Inherit what's needed to parse the last config's files again"""

    @classmethod
    def load(cls, last_config: Optional['SSHConfig'],
             config_paths: ConfigPaths, reload: bool,
             canonical: bool, final: bool, *args: object) -> 'SSHConfig':
        """Load a list of OpenSSH config files into a config object"""

        config = cls(last_config, reload, canonical, final, *args)
        config.paths = config_paths

        if config_paths:
            if isinstance(config_paths, (str, PurePath)):
                paths: Sequence[FilePath] = [config_paths]
            else:
                paths = config_paths

            for path in paths:
                config._options = config._global_options
                config.parse(Path(path))

            config._options = config._global_options
            config._options.update(config._match_options)

            # Options inherited from a previous config were already expanded
            config._expand_options((set(config._options) - config._expanded) |
                                   set(config._match_options))
            config.loaded = True
        elif last_config and config_paths == () and not reload:
            config._inherit_paths(last_config)

        return config

    def get(self, option: str, default: object = None) -> object:
        """Get the value of a config option"""

        return self._options.get(option, default)

    def get_compression_algs(self) -> DefTuple[str]:
        """Return the compression algorithms to use"""

        compression = self.get('Compression')

        if compression is None:
            return ()
        elif compression:
            return 'zlib@openssh.com,zlib,none'
        else:
            return 'none,zlib@openssh.com,zlib'


class SSHClientConfig(SSHConfig):
    """Settings from an OpenSSH client config file"""

    _conditionals = {'host', 'match'}
    _case_insensitive_matches = {'host', 'originalhost'}
    _no_split = {'proxycommand', 'remotecommand'}
    _percent_expand = {'CertificateFile', 'ForwardAgent', 'IdentityAgent',
                       'IdentityFile', 'ProxyCommand', 'RemoteCommand',
                       'UserKnownHostsFile'}
    _shell_expand = {'ProxyCommand', 'RemoteCommand'}
    _shell_unsafe = {'h': _unsafe_shell_host_pattern,
                     'j': _unsafe_shell_tunnel_pattern,
                     'k': _unsafe_shell_host_pattern,
                     'n': _unsafe_shell_host_pattern,
                     'p': _unsafe_shell_port_pattern,
                     'r': _unsafe_shell_user_pattern,
                     'u': _unsafe_shell_user_pattern}

    def __init__(self, last_config: 'SSHConfig', reload: bool,
                 canonical: bool, final: bool, local_user: str,
                 user: str, host: str, port: int,
                 host_key_alias: Optional[str], tunnel: object) -> None:
        super().__init__(last_config, reload, canonical, final)

        self._local_user = local_user
        self._host = host
        self._orig_host = host
        self._unexpanded = self._options

        # As in OpenSSH, a second pass keeps the options set by the first
        # one, but uses the host name which resulted from it
        if reload and last_config:
            self._orig_host = cast(SSHClientConfig, last_config)._orig_host

            if canonical:
                last_host = cast(str, self._options.get('Hostname', ''))

                # Only a host name set in the config remains a literal
                if host != lowercase_host(last_host):
                    self._options['Hostname'] = host
                    self._literals.discard('Hostname')

        # A tunnel argument overrides ProxyJump, but can also be an already
        # open connection, or None to not use a tunnel
        self._override_tunnel = tunnel != ()
        self._tunnel = tunnel if isinstance(tunnel, str) else None

        if user != ():
            self._options['User'] = user
            self._literals.discard('User')

        if port != ():
            self._options['Port'] = port

        if host_key_alias != ():
            self._options['HostKeyAlias'] = host_key_alias
            self._literals.discard('HostKeyAlias')

    def _match_val(self, match: str) -> object:
        """Return the value to match against in a match condition"""

        if match == 'host':
            return self._options.get('Hostname', self._orig_host)
        elif match == 'originalhost':
            return self._orig_host
        elif match == 'localnetwork':
            return _get_local_ips()
        elif match == 'localuser':
            return self._local_user
        elif match == 'user':
            return self._options.get('User', self._local_user)
        elif match == 'tagged':
            return self._options.get('Tag', '')
        else:
            return None

    def _match_host(self, option: str, args: List[str]) -> None:
        """Begin a conditional block matching on host"""

        # pylint: disable=unused-argument

        pattern = ','.join(args)
        self._matching = WildcardPatternList(pattern.lower()).matches(
            self._host.lower())
        args.clear()

    def _set_hostname(self, option: str, args: List[str]) -> None:
        """Set hostname config option"""

        value = args.pop(0)

        if option not in self._options:
            self._tokens['h'] = \
                cast(str, self._options.get(option, self._orig_host))
            self._options[option] = self._expand_val(value)

            if not _expand_pattern.search(value):
                self._literals.add(option)

    def _set_user(self, option: str, args: List[str]) -> None:
        """Set user config option"""

        # As in OpenSSH, 'none' has no special meaning here
        value = args.pop(0)

        if option not in self._options:
            self._options[option] = value

            if not _expand_pattern.search(value):
                self._literals.add(option)

    def _set_literal_string(self, option: str, args: List[str]) -> None:
        """Set a string config option which is never expanded"""

        if option not in self._options:
            self._literals.add(option)

        self._set_string(option, args)

    def _refuse_connection(self, option: str, args: List[str]) -> None:
        """Refuse to connect, reporting the reason given in the config"""

        self._error(f'{option}: {args[0]}')

    def _set_request_tty(self, option: str, args: List[str]) -> None:
        """Set a pseudo-terminal request config option"""

        value_str = args.pop(0).lower()

        if value_str in ('yes', 'true'):
            value: Union[bool, str] = True
        elif value_str in ('no', 'false'):
            value = False
        elif value_str in ('force', 'auto'):
            value = value_str
        else:
            self._error(f'Invalid {option} value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_pubkey_auth(self, option: str, args: List[str]) -> None:
        """Set a public key authentication config option"""

        value_str = args.pop(0).lower()

        if value_str in ('yes', 'true'):
            value: Union[bool, str] = True
        elif value_str in ('no', 'false'):
            value = False
        elif value_str in ('unbound', 'host-bound'):
            value = value_str
        else:
            self._error(f'Invalid {option} value: {value_str}')

        if option not in self._options:
            self._options[option] = value

    def _set_command(self, option: str, args: List[str]) -> None:
        """Set a local command option, split into arguments

           The command is split before percent and environment expansion
           are performed, so values substituted in can't add arguments.

        """

        value_str = args.pop(0)

        if value_str.lower() == 'none':
            value: Optional[List[str]] = None
        else:
            try:
                value = list(split_args(value_str))
            except ValueError as exc:
                self._error(str(exc))

        if option not in self._options:
            self._options[option] = value

    def _expand_options(self, options: Set[str]) -> None:
        """Expand options, keeping the original values for a second pass"""

        self._unexpanded = self._options.copy()
        super()._expand_options(options)

    def get_options(self, reload: bool) -> Dict[str, object]:
        """Return options to base a new config object on

           When parsing a config again, this returns the options set so far,
           before they were expanded, as tokens can have new values.

        """

        options = self._unexpanded if reload else self._options

        # Copy lists, since parsing can append to them
        return {option: value[:] if isinstance(value, list) else value
                for option, value in options.items()}

    def get_literals(self, reload: bool) -> Set[str]:
        """Return literal option names to base a new config object on"""

        return self._literals.copy()

    def get_expanded(self, reload: bool) -> Set[str]:
        """Return which of the options from get_options are expanded"""

        return self._expanded if reload else super().get_expanded(reload)

    def is_for_host(self, host: str) -> bool:
        """Return whether this config was created for a host"""

        return self._orig_host == host

    def _inherit_paths(self, last_config: SSHConfig) -> None:
        """Inherit what's needed to parse the last config's files again

           This is only done when the last config was for the same host.
           Otherwise, blocks which didn't match its host in the first
           pass could be applied in the second.

        """

        if cast(SSHClientConfig, last_config).is_for_host(self._orig_host):
            self.paths = last_config.paths

            if last_config.has_match_final():
                self._final = False

            self._unexpanded = last_config.get_options(reload=True)
            self._expanded = last_config.get_expanded(reload=True)

    def _expand_exec(self, cmd: str) -> str:
        """Expand percent tokens in a match exec command"""

        tokens = self._tokens.copy()
        trusted_tokens = self._trusted_tokens.copy()

        try:
            self._set_tokens()
            return self._expand_val(cmd, check_shell_unsafe=True,
                                    expand_env=False)
        finally:
            self._tokens = tokens
            self._trusted_tokens = trusted_tokens

    def _set_tokens(self) -> None:
        """Set the tokens available for percent expansion"""

        local_host = socket.gethostname()

        idx = local_host.find('.')
        short_local_host = local_host if idx < 0 else local_host[:idx]

        host = lowercase_host(cast(str, self._options.get('Hostname',
                                                          self._orig_host)))
        port = str(self._options.get('Port', DEFAULT_PORT))
        user = cast(str, self._options.get('User') or self._local_user)
        alias = cast(Optional[str], self._options.get('HostKeyAlias'))
        tunnel = self._tunnel if self._override_tunnel else \
            cast(Optional[str], self._options.get('ProxyJump'))
        hops = [hop.strip() for hop in (tunnel or '').split(',')]
        home = os.path.expanduser('~')

        conn_info = ''.join((local_host, host, port, user))
        conn_hash = sha1(conn_info.encode('utf-8'),
                         usedforsecurity=False).hexdigest()

        self._tokens.update({'C': conn_hash,
                             'h': host,
                             'j': ','.join(hops),
                             'k': alias.lower() if alias else self._orig_host,
                             'L': short_local_host,
                             'l': local_host,
                             'n': self._orig_host,
                             'p': port,
                             'r': user,
                             'u': self._local_user})

        if 'Hostname' in self._literals:
            self._trusted_tokens.add('h')

        if not self._override_tunnel and 'ProxyJump' in self._literals:
            self._trusted_tokens.add('j')

        # The original host is used when HostKeyAlias isn't set
        if alias and 'HostKeyAlias' in self._literals:
            self._trusted_tokens.add('k')

        # As in OpenSSH, the local username is trusted, but only when
        # it comes from the OS rather than from the environment
        if self._local_user == _get_os_username():
            self._trusted_tokens.add('u')

        # The local username is used when User isn't set
        if self._options.get('User'):
            if 'User' in self._literals:
                self._trusted_tokens.add('r')
        elif 'u' in self._trusted_tokens:
            self._trusted_tokens.add('r')

        if home != '~':
            self._tokens['d'] = home

        if hasattr(os, 'getuid'):
            self._tokens['i'] = str(os.getuid())

    _handlers = {option.lower(): (option, handler) for option, handler in (
        ('Host',                            _match_host),
        ('Match',                           SSHConfig._match),
        ('Include',                         SSHConfig._include),

        ('AddressFamily',                   SSHConfig._set_address_family),
        ('BindAddress',                     SSHConfig._set_string),
        ('CanonicalDomains',                SSHConfig._set_string_list),
        ('CanonicalizeFallbackLocal',       SSHConfig._set_bool),
        ('CanonicalizeHostname',            SSHConfig._set_canonicalize_host),
        ('CanonicalizeMaxDots',             SSHConfig._set_int),
        ('CanonicalizePermittedCNAMEs',     SSHConfig._set_string_list),
        ('CASignatureAlgorithms',           SSHConfig._set_string),
        ('CertificateFile',                 SSHConfig._append_string),
        ('ChallengeResponseAuthentication', SSHConfig._set_bool),
        ('Ciphers',                         SSHConfig._set_string),
        ('Compression',                     SSHConfig._set_bool),
        ('ConnectTimeout',                  SSHConfig._set_time_interval),
        ('EnableSSHKeySign',                SSHConfig._set_bool),
        ('ForwardAgent',                    SSHConfig._set_bool_or_str),
        ('ForwardX11Trusted',               SSHConfig._set_bool),
        ('GlobalKnownHostsFile',            SSHConfig._set_string_list),
        ('GSSAPIAuthentication',            SSHConfig._set_bool),
        ('GSSAPIDelegateCredentials',       SSHConfig._set_bool),
        ('GSSAPIKeyExchange',               SSHConfig._set_bool),
        ('HostbasedAcceptedAlgorithms',     SSHConfig._set_string),
        ('HostbasedAuthentication',         SSHConfig._set_bool),
        ('HostKeyAlgorithms',               SSHConfig._set_string),
        ('Hostname',                        _set_hostname),
        ('HostKeyAlias',                    _set_literal_string),
        ('IdentitiesOnly',                  SSHConfig._set_bool),
        ('IdentityAgent',                   SSHConfig._set_string),
        ('IdentityFile',                    SSHConfig._append_string),
        ('KbdInteractiveAuthentication',    SSHConfig._set_bool),
        ('KexAlgorithms',                   SSHConfig._set_string),
        ('MACs',                            SSHConfig._set_string),
        ('PasswordAuthentication',          SSHConfig._set_bool),
        ('PKCS11Provider',                  SSHConfig._set_string),
        ('PreferredAuthentications',        SSHConfig._set_string),
        ('Port',                            SSHConfig._set_int),
        ('ProxyCommand',                    _set_command),
        ('ProxyJump',                       _set_literal_string),
        ('PubkeyAcceptedAlgorithms',        SSHConfig._set_string),
        ('PubkeyAuthentication',            _set_pubkey_auth),
        ('RefuseConnection',                _refuse_connection),
        ('RekeyLimit',                      SSHConfig._set_rekey_limits),
        ('RemoteCommand',                   SSHConfig._set_string),
        ('RequestTTY',                      _set_request_tty),
        ('RequiredRSASize',                 SSHConfig._set_int),
        ('SendEnv',                         SSHConfig._append_env_patterns),
        ('ServerAliveCountMax',             SSHConfig._set_int),
        ('ServerAliveInterval',             SSHConfig._set_time_interval),
        ('SetEnv',                          SSHConfig._set_env),
        ('Tag',                             SSHConfig._set_string),
        ('TCPKeepAlive',                    SSHConfig._set_bool),
        ('User',                            _set_user),
        ('UserKnownHostsFile',              SSHConfig._set_string_list)
    )}


class SSHServerConfig(SSHConfig):
    """Settings from an OpenSSH server config file"""

    # Like OpenSSH on Windows, match user names there without regard
    # to case, since Windows user names are case-insensitive
    _case_insensitive_matches = {'host', 'user'} if sys.platform == 'win32' \
        else {'host'}
    _match_overrides = True

    if sys.platform == 'win32': # pragma: cover only win32
        _system_config_dir = Path(os.environ.get('PROGRAMDATA',
                                                 r'C:\ProgramData'), 'ssh')
    else:
        _system_config_dir = Path('/etc/ssh')

    def __init__(self, last_config: 'SSHConfig', reload: bool,
                 canonical: bool, final: bool, local_addr: str,
                 local_port: int, user: str, host: str, addr: str) -> None:
        super().__init__(last_config, reload, canonical, final)

        # As in OpenSSH, relative Include paths in server config files
        # are relative to the system SSH config directory
        self._default_path = self._system_config_dir

        self._reload = reload
        self._local_addr = local_addr
        self._local_port = local_port
        self._user = user
        self._host = host or addr
        self._addr = addr

    def _match_val(self, match: str) -> object:
        """Return the value to match against in a match condition"""

        if match == 'localaddress':
            return self._local_addr
        elif match == 'localport':
            return str(self._local_port)
        elif match == 'user':
            return self._user
        elif match == 'host':
            return self._host
        elif match == 'address':
            return self._addr
        else:
            return None

    def _set_tokens(self) -> None:
        """Set the tokens available for percent expansion

           Only allow "safe" username substitutions. Unsafe usernames are:

               - a username of exactly "." or ".."
               - a username beginning with a "~"
               - a username beginning with a Windows drive letter and a ":"
               - a username containing forward or backward slashes
               - a username containing an env substitution like "${...}"

           A username of empty string is allowed when a server first loads
           its config, before a username is known. When the config is
           reloaded for a user, an empty username is allowed here, but will
           later be rejected if used as a substitution value.

           Note: this code assumes that saslprep has already been performed
           on the username before it is accessed here.

        """

        if _unsafe_user_pattern.search(self._user):
            raise IllegalUserName('Unsafe username substitution')

        if self._user or not self._reload:
            self._tokens.update({'u': self._user})

    _handlers = {option.lower(): (option, handler) for option, handler in (
        ('Match',                           SSHConfig._match),
        ('Include',                         SSHConfig._include),

        ('AcceptEnv',                       SSHConfig._append_env_patterns),
        ('AddressFamily',                   SSHConfig._set_address_family),
        ('AuthorizedKeysFile',              SSHConfig._set_string_list),
        ('AllowAgentForwarding',            SSHConfig._set_bool),
        ('BindAddress',                     SSHConfig._set_string),
        ('CanonicalDomains',                SSHConfig._set_string_list),
        ('CanonicalizeFallbackLocal',       SSHConfig._set_bool),
        ('CanonicalizeHostname',            SSHConfig._set_canonicalize_host),
        ('CanonicalizeMaxDots',             SSHConfig._set_int),
        ('CanonicalizePermittedCNAMEs',     SSHConfig._set_string_list),
        ('CASignatureAlgorithms',           SSHConfig._set_string),
        ('ChallengeResponseAuthentication', SSHConfig._set_bool),
        ('Ciphers',                         SSHConfig._set_string),
        ('ClientAliveCountMax',             SSHConfig._set_int),
        ('ClientAliveInterval',             SSHConfig._set_time_interval),
        ('Compression',                     SSHConfig._set_bool),
        ('GSSAPIAuthentication',            SSHConfig._set_bool),
        ('GSSAPIKeyExchange',               SSHConfig._set_bool),
        ('HostbasedAcceptedAlgorithms',     SSHConfig._set_string),
        ('HostbasedAuthentication',         SSHConfig._set_bool),
        ('HostCertificate',                 SSHConfig._append_string),
        ('HostKey',                         SSHConfig._append_string),
        ('HostKeyAlgorithms',               SSHConfig._set_string),
        ('KbdInteractiveAuthentication',    SSHConfig._set_bool),
        ('KexAlgorithms',                   SSHConfig._set_string),
        ('LoginGraceTime',                  SSHConfig._set_time_interval),
        ('MACs',                            SSHConfig._set_string),
        ('MaxAuthTries',                    SSHConfig._set_int),
        ('MaxSessions',                     SSHConfig._set_int),
        ('MaxStartups',                     SSHConfig._set_string),
        ('PasswordAuthentication',          SSHConfig._set_bool),
        ('PermitTTY',                       SSHConfig._set_bool),
        ('PerSourceMaxStartups',            SSHConfig._set_string),
        ('PerSourceNetBlockSize',           SSHConfig._set_string),
        ('Port',                            SSHConfig._set_int),
        ('PubkeyAcceptedAlgorithms',        SSHConfig._set_string),
        ('PubkeyAuthentication',            SSHConfig._set_bool),
        ('RefuseConnection',                SSHConfig._set_bool),
        ('RekeyLimit',                      SSHConfig._set_rekey_limits),
        ('RequiredRSASize',                 SSHConfig._set_int),
        ('SetEnv',                          SSHConfig._set_env),
        ('TCPKeepAlive',                    SSHConfig._set_bool),
        ('UseDNS',                          SSHConfig._set_bool)
    )}
