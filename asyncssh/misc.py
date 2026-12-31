# Copyright (c) 2013-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Miscellaneous utility classes and functions"""

import asyncio
import binascii
import fnmatch
import functools
import ipaddress
import os
import re
import shlex
import socket
import struct
import sys
import time

from datetime import datetime, timezone
from pathlib import Path, PurePath
from random import SystemRandom
from types import TracebackType
from typing import TYPE_CHECKING, Any, AsyncContextManager, Awaitable
from typing import Callable, Dict, Generator, Generic, IO, Iterator, List
from typing import Literal, Mapping, Sequence, Optional, ParamSpec, Protocol
from typing import Tuple, Type, TypeVar, Union, cast, overload

from .constants import DEFAULT_LANG
from .constants import DISC_COMPRESSION_ERROR, DISC_CONNECTION_LOST
from .constants import DISC_HOST_KEY_NOT_VERIFIABLE, DISC_ILLEGAL_USER_NAME
from .constants import DISC_KEY_EXCHANGE_FAILED, DISC_MAC_ERROR
from .constants import DISC_NO_MORE_AUTH_METHODS_AVAILABLE
from .constants import DISC_PROTOCOL_ERROR, DISC_PROTOCOL_VERSION_NOT_SUPPORTED
from .constants import DISC_SERVICE_NOT_AVAILABLE

_pywin32_available = False

if sys.platform == 'win32': # pragma: cover only win32
    try:
        import msvcrt
        import pywintypes
        import win32file
        import winioctlcon
        _pywin32_available = True
    except ImportError:
        pass
else:
    import fcntl
    import termios


AbsTime = Union[int, float, datetime, str]

TermModes = Mapping[int, int]
TermModesArg = Optional[TermModes]
TermSize = Tuple[int, int, int, int]
TermSizeArg = Union[None, Tuple[int, int], TermSize]


_abs_time_pattern = re.compile(r'(\d+)(Z?)')

_DEFAULT_WRAP_LEN = 70

# Received data is merged with the data queued before it when their combined
# length is at most this, to limit the number of entries in receive queues
MAX_MERGE_LEN = 4096


class HashObject(Protocol):
    """Protocol for hashing data"""

    @property
    def digest_size(self) -> int:
        """Return the hash digest size"""
        ...

    @property
    def block_size(self) -> int:
        """Return the hash block size"""
        ...

    @property
    def name(self) -> str:
        """Return the hash name"""
        ...

    def digest(self) -> bytes:
        """Return the digest value as a bytes object"""
        ...

    def hexdigest(self) -> str:
        """Return the digest value as a string of hexadecimal digits"""
        ...

    def update(self, __data: bytes) -> None:
        """Update this hash object's state with the provided bytes"""
        ...


class HashType(Protocol):
    """Protocol for returning the type of a hash function"""

    def __call__(self, __data: bytes = ...) -> HashObject:
        """Create a new hash object"""
        ...


class _SupportsWaitClosed(Protocol):
    """A class that supports async wait_closed"""

    async def wait_closed(self) -> None:
        """Wait for transport to close"""
        ...


_T = TypeVar('_T')
DefTuple = Union[Tuple[()], _T]
MaybeAwait = Union[_T, Awaitable[_T]]

ExcInfo = Tuple[Type[BaseException], BaseException, TracebackType]
OptExcInfo = Union[ExcInfo, Tuple[None, None, None]]

AnyBytes = Union[bytes, bytearray, memoryview]
BytesOrStr = Union[bytes, str]
BytesOrStrDict = Dict[BytesOrStr, BytesOrStr]

FilePath = Union[str, PurePath]
BytesOrFilePath = Union[bytes, FilePath]

HostPort = Tuple[str, int]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
SockAddr = Union[Tuple[str, int], Tuple[str, int, int, int]]

EnvMap = Mapping[BytesOrStr, BytesOrStr]
EnvItems = Sequence[Tuple[BytesOrStr, BytesOrStr]]
EnvSeq = Sequence[BytesOrStr]
Env = Union[EnvMap, EnvItems, EnvSeq]

# Define a version of randrange which is based on SystemRandom(), so that
# we get back numbers suitable for cryptographic use.
_random = SystemRandom()
randrange = _random.randrange

_unit_pattern = re.compile(r'([A-Za-z])')
_byte_units = {'': 1, 'k': 1024, 'm': 1024*1024, 'g': 1024*1024*1024}
_time_units = {'': 1, 's': 1, 'm': 60, 'h': 60*60,
               'd': 24*60*60, 'w': 7*24*60*60}


def encode_env(env: Env) -> Iterator[Tuple[bytes, bytes]]:
    """Convert environment dict or list to bytes-based dictionary"""

    if hasattr(env, 'items'):
        env = cast(Env, env.items())

    try:
        for item in env:
            if isinstance(item, (bytes, str)):
                if isinstance(item, str):
                    item = item.encode('utf-8')

                key_bytes, value_bytes = item.split(b'=', 1)
            else:
                key, value = item

                key_bytes = key.encode('utf-8') \
                    if isinstance(key, str) else key

                value_bytes = value.encode('utf-8') \
                    if isinstance(value, str) else value

            yield key_bytes, value_bytes
    except (TypeError, ValueError) as exc:
        raise ValueError(f'Invalid environment value: {exc}') from None


def lookup_env(patterns: EnvSeq) -> Iterator[Tuple[bytes, bytes]]:
    """Look up environment variables with wildcard matches"""

    for pattern in patterns:
        if isinstance(pattern, str):
            pattern = pattern.encode('utf-8')

        if sys.platform != 'win32':
            for key_bytes, value_bytes in os.environb.items():
                if fnmatch.fnmatch(key_bytes, pattern):
                    yield key_bytes, value_bytes
        else: # pragma: no cover
            for key, value in os.environ.items():
                # str() is a no-op here, but it keeps pylint from
                # inferring bytes keys & values from posix.environ
                key_bytes = str(key).encode('utf-8')
                value_bytes = str(value).encode('utf-8')
                if fnmatch.fnmatch(key_bytes, pattern):
                    yield key_bytes, value_bytes


def encode_env_patterns(patterns: EnvSeq) -> List[bytes]:
    """Convert environment name patterns to UTF-8 encoded bytes"""

    if isinstance(patterns, (bytes, str)):
        patterns = [patterns]

    return [pattern.encode('utf-8') if isinstance(pattern, str)
            else pattern for pattern in patterns]


def match_env(key: bytes, patterns: Sequence[bytes]) -> bool:
    """Return if an environment variable name matches any of a list
       of wildcard patterns, with case-sensitive matching"""

    return any(fnmatch.fnmatchcase(key, pattern) for pattern in patterns)


def decode_env(env: Dict[bytes, bytes]) -> Iterator[Tuple[str, str]]:
    """Convert bytes-based environment dict to Unicode strings"""

    for key, value in env.items():
        try:
            yield key.decode('utf-8'), value.decode('utf-8')
        except UnicodeDecodeError:
            pass


def hide_empty(value: object, prefix: str = ', ') -> str:
    """Return a string with optional prefix if value is non-empty"""

    value = str(value)
    return prefix + value if value else ''


def plural(length: int, label: str, suffix: str = 's') -> str:
    """Return a label with an optional plural suffix"""

    return f'{length} {label}{suffix if length != 1 else ""}'


def all_ints(seq: Sequence[object]) -> bool:
    """Return if a sequence contains all integers"""

    return all(isinstance(i, int) for i in seq)


def get_symbol_names(symbols: Mapping[str, int], prefix: str,
                     strip_leading: int = 0) -> Mapping[int, str]:
    """Return a mapping from values to symbol names for logging"""

    return {value: name[strip_leading:] for name, value in symbols.items()
            if name.startswith(prefix)}


# Punctuation to map when creating handler names
_HANDLER_PUNCTUATION = (('@', '_at_'), ('.', '_dot_'), ('-', '_'))

def map_handler_name(name: str) -> str:
    """Map punctuation so a string can be used as a handler name"""

    for old, new in _HANDLER_PUNCTUATION:
        name = name.replace(old, new)

    return name


def _normalize_scoped_ip(addr: str) -> str:
    """Normalize scoped IP address

       The ipaddress module doesn't handle scoped addresses properly,
       so we normalize scoped IP addresses using socket.getaddrinfo
       before we pass them into ip_address/ip_network.

    """

    try:
        addrinfo = socket.getaddrinfo(addr, None, family=socket.AF_UNSPEC,
                                      type=socket.SOCK_STREAM,
                                      flags=socket.AI_NUMERICHOST)[0]
    except socket.gaierror:
        return addr

    if addrinfo[0] == socket.AF_INET6:
        sa = addrinfo[4]
        addr = cast(str, sa[0])

        idx = addr.find('%')
        if idx >= 0: # pragma: no cover
            addr = addr[:idx]

        ip = ipaddress.ip_address(addr)

        if ip.is_link_local:
            scope_id = cast(Tuple[str, int, int, int], sa)[3]
            addr = str(ipaddress.ip_address(int(ip) | (scope_id << 96)))

    return addr


def ip_address(addr: str) -> IPAddress:
    """Wrapper for ipaddress.ip_address which supports scoped addresses"""

    return ipaddress.ip_address(_normalize_scoped_ip(addr))


def ip_network(addr: str) -> IPNetwork:
    """Wrapper for ipaddress.ip_network which supports scoped addresses"""

    idx = addr.find('/')
    if idx >= 0:
        addr, mask = addr[:idx], addr[idx:]
    else:
        mask = ''

    return ipaddress.ip_network(_normalize_scoped_ip(addr) + mask)


def lowercase_host(host: str) -> str:
    """Convert a host name to lowercase, leaving IP addresses unchanged"""

    try:
        ip_address(host)
    except ValueError:
        return host.lower()
    else:
        return host


def open_file(filename: FilePath, mode: str, buffering: int = -1,
              opener: Optional[Callable[[str, int], int]] = None) -> IO[bytes]:
    """Open a file with home directory expansion"""

    return open(Path(filename).expanduser(), mode,
                buffering=buffering, opener=opener)


@overload
def read_file(filename: FilePath) -> bytes:
    """Read from a binary file with home directory expansion"""

@overload
def read_file(filename: FilePath, mode: Literal['rb']) -> bytes:
    """Read from a binary file with home directory expansion"""

@overload
def read_file(filename: FilePath, mode: Literal['r']) -> str:
    """Read from a text file with home directory expansion"""

def read_file(filename: FilePath,
              mode: Literal['rb', 'r'] = 'rb') -> BytesOrStr:
    """Read from a file with home directory expansion"""

    with open_file(filename, mode) as f:
        return f.read()


def write_file(filename: FilePath, data: BytesOrStr, mode: str = 'wb',
               perms: int = 0o666) -> int:
    """Write or append to a file with home directory expansion

       Permissions are only applied when a new file is created, and
       are further restricted by the process umask.

    """

    def opener(path: str, flags: int) -> int:
        """Open a file, setting permissions if it is created"""

        return os.open(path, flags, perms)

    with open_file(filename, mode, opener=opener) as f:
        return f.write(data) # type: ignore[arg-type]


if sys.platform == 'win32' and _pywin32_available: # pragma: cover only win32
    def make_sparse_file(file_obj: IO[bytes]) -> None:
        """Enable sparse file support on a file on Windows"""

        handle = msvcrt.get_osfhandle(file_obj.fileno())

        win32file.DeviceIoControl(handle, winioctlcon.FSCTL_SET_SPARSE,
                                  b'', 0, None)

    def truncate_file(file: Union[int, bytes, FilePath], size: int) -> None:
        """Set the size of a file, extending it without writing zeros"""

        # On Windows, os.truncate() extends a file by writing zeros to it,
        # which allocates space for them even when the file is sparse

        if isinstance(file, int):
            try:
                win32file.SetFileInformationByHandle(
                    msvcrt.get_osfhandle(file),
                    win32file.FileEndOfFileInfo, size)
            except pywintypes.error as exc:
                raise OSError(0, exc.strerror, None, exc.winerror) from None
        else:
            fd = os.open(file, os.O_WRONLY)

            try:
                truncate_file(fd, size)
            finally:
                os.close(fd)
else:
    # pylint: disable-next=unused-argument
    def make_sparse_file(file_obj: IO[bytes]) -> None:
        """Sparse files are automatically enabled on non-Windows systems"""

    def truncate_file(file: Union[int, bytes, FilePath], size: int) -> None:
        """Set the size of a file"""

        os.truncate(file, size)


def _parse_units(value: str, suffixes: Mapping[str, int], label: str) -> float:
    """Parse a series of integers followed by unit suffixes"""

    if not value:
        raise ValueError('Invalid ' + label)

    matches = _unit_pattern.split(value)

    if matches[-1]:
        matches.append('')
    else:
        matches.pop()

    try:
        return sum(float(matches[i]) * suffixes[matches[i+1].lower()]
                   for i in range(0, len(matches), 2))
    except KeyError:
        raise ValueError('Invalid ' + label) from None


def parse_byte_count(value: str) -> int:
    """Parse a byte count with optional k, m, or g suffixes"""

    return int(_parse_units(value, _byte_units, 'byte count'))


def parse_time_interval(value: str) -> float:
    """Parse a time interval with optional s, m, h, d, or w suffixes"""

    return _parse_units(value, _time_units, 'time interval')


def parse_abs_time(t: str) -> int:
    """Parse an absolute time in YYYYMMDD[HHMM[SS]][Z] format

       The time is interpreted as local time unless it ends in 'Z',
       in which case it is interpreted as UTC.

    """

    match = _abs_time_pattern.fullmatch(t)

    if not match or len(match.group(1)) not in (8, 12, 14):
        raise ValueError('Unrecognized absolute time value')

    dt = datetime.strptime(match.group(1).ljust(14, '0'), '%Y%m%d%H%M%S')

    if match.group(2):
        dt = dt.replace(tzinfo=timezone.utc)

    return int(dt.timestamp())


def parse_time(t: AbsTime) -> int:
    """Parse a time value"""

    if isinstance(t, int):
        return t
    elif isinstance(t, float):
        return int(t)
    elif isinstance(t, datetime):
        return int(t.timestamp())
    elif isinstance(t, str):
        if t == 'now':
            return int(time.time())

        if _abs_time_pattern.fullmatch(t):
            return parse_abs_time(t)

        try:
            return int(time.time() + parse_time_interval(t))
        except ValueError:
            pass

    raise ValueError('Unrecognized time value')


def split_args(command: str) -> Sequence[str]:
    """Split a command string into a list of arguments"""

    lex = shlex.shlex(command, posix=True)
    lex.whitespace_split = True

    if sys.platform == 'win32': # pragma: cover only win32
        lex.escape = ''

    return list(lex)


def match_base64(data: bytes, start: int, header: bytes) -> Tuple[bytes, int]:
    """Match a block of base64 data wrapped in a header/footer"""

    footer = re.escape(header[:5] + b'END' + header[10:])

    match = re.compile(b'^' + footer + rb'[ \t\n\r\f\v]*$',
                       re.M).search(data, start)

    if not match:
        raise ValueError('Missing' + header[10:-5].decode('ascii') + ' footer')

    return data[start:match.start()], match.end()


def wrap_base64(data: bytes, block_type: bytes, headers: bytes = b'',
                space: bool = False, wrap: int = _DEFAULT_WRAP_LEN) -> bytes:
    """Return a base64 block split across lines with a header/footer"""

    last_hyphen = b' ' if space else b'-'

    data = binascii.b2a_base64(data)[:-1]

    return b'----' + last_hyphen + b'BEGIN ' + block_type + \
           last_hyphen + b'----\n' + headers + \
           b'\n'.join(data[i:i+wrap] for i in range(0, len(data), wrap)) + \
           b'\n----' + last_hyphen + b'END ' + block_type + \
           last_hyphen + b'----\n'


_ACM_co = TypeVar('_ACM_co', bound=AsyncContextManager[Any], covariant=True)

class _ACMWrapper(Generic[_ACM_co]):
    """Async context manager wrapper"""

    def __init__(self, coro: Awaitable[_ACM_co]):
        self._coro = coro
        self._coro_result: Optional[_ACM_co] = None

    def __await__(self) -> Generator[Any, None, _ACM_co]:
        return self._coro.__await__()

    async def __aenter__(self) -> _ACM_co:
        self._coro_result = await self._coro

        return await self._coro_result.__aenter__()

    async def __aexit__(self, exc_type: Optional[Type[BaseException]],
                        exc_value: Optional[BaseException],
                        traceback: Optional[TracebackType]) -> Optional[bool]:
        assert self._coro_result is not None

        exit_result = await self._coro_result.__aexit__(
            exc_type, exc_value, traceback)

        self._coro_result = None

        return exit_result


_ACMParam = ParamSpec("_ACMParam")

def async_context_manager(
    coro: Callable[_ACMParam, Awaitable[_ACM_co]]
) -> Callable[_ACMParam, _ACMWrapper[_ACM_co]]:
    """Decorator for functions returning asynchronous context managers

       This decorator can be used on functions which return objects
       intended to be async context managers. The object returned by
       the function should implement __aenter__ and __aexit__ methods
       to run when the async context is entered and exited.

       This wrapper also allows the use of "await" on the function being
       decorated, to return the context manager without entering it.

    """

    @functools.wraps(coro)
    def context_wrapper(*args: _ACMParam.args,
                        **kwargs: _ACMParam.kwargs) -> _ACMWrapper[_ACM_co]:
        """Return an async context manager wrapper for this coroutine"""

        return _ACMWrapper(coro(*args, **kwargs))

    return context_wrapper


async def maybe_wait_closed(writer: '_SupportsWaitClosed') -> None:
    """Wait for a StreamWriter to close, if Python version supports it

       Python 3.8 triggers a false error report about garbage collecting
       an open stream if a close is in progress when a StreamWriter is
       garbage collected. This can be avoided by calling wait_closed(),
       but that method is not available in Python releases prior to 3.7.
       This function wraps this call, ignoring the error if the method
       is not available.

    """

    try:
        await writer.wait_closed()
    except AttributeError: # pragma: no cover
        pass


async def run_in_executor(func: Callable[..., _T], *args: object) -> _T:
    """Run a function in an asyncio executor"""

    loop = asyncio.get_event_loop()

    return await loop.run_in_executor(None, func, *args)


def set_terminal_size(tty: IO[Any], width: int, height: int,
                      pixwidth: int, pixheight: int) -> None:
    """Set the terminal size of a TTY"""

    fcntl.ioctl(tty, termios.TIOCSWINSZ, # type: ignore[name-defined]
                struct.pack('hhhh', height, width, pixwidth, pixheight))


class OptionsParser:
    """Parser for comma-separated key-value pairs with quoting"""

    def __init__(self) -> None:
        self.options: Dict[str, object] = {}

    _flags: Sequence[str] = ()
    _handlers: Mapping[str, Callable[[Any, str, str], None]] = {}

    def _set_flag(self, option: str) -> None:
        """Set an option with no value"""

        self.options[option] = True

    def _add_option(self, option: str) -> None:
        """Add an option value

           As in OpenSSH, option names are case-insensitive. They
           are stored in lowercase. Options which have a handler
           must have a value and options listed as flags must not.
           Other options can be specified either with or without a
           value, but not both.

        """

        if option.startswith('='):
            raise ValueError('Missing option name in options')

        if '=' in option:
            option, value = option.split('=', 1)
            option = option.lower()

            handler = self._handlers.get(option)
            if handler:
                handler(self, option, value)
            elif option in self._flags:
                raise ValueError(f'Unexpected value for option {option}')
            elif self.options.get(option) is True:
                raise ValueError(f'Option {option} specified both with '
                                 'and without a value')
            else:
                values = cast(List[str], self.options.setdefault(option, []))
                values.append(value)
        else:
            option = option.lower()

            if option in self._handlers:
                raise ValueError(f'Missing value for option {option}')
            elif isinstance(self.options.get(option), list):
                raise ValueError(f'Option {option} specified both with '
                                 'and without a value')

            self._set_flag(option)

    def _parse_options(self, line: str) -> str:
        """Parse options in this entry

           As in OpenSSH, quotes are only allowed around an entire
           option value. Otherwise, a misplaced quote could cause
           later options to be treated as part of an earlier value.

        """

        idx = 0
        quoted = False
        closed = False
        escaped = False
        option = ''

        for idx, ch in enumerate(line):
            if closed and ch not in ', \t':
                raise ValueError('Unexpected data after quote in options')

            if escaped:
                option += ch
                escaped = False
            elif ch == '\\' and line.startswith('"', idx + 1):
                # As in OpenSSH, only a backslash followed by a double
                # quote is an escape. Any other backslash is literal.
                escaped = True
            elif ch == '"':
                if quoted:
                    closed = True
                elif option.partition('=')[1:] != ('=', ''):
                    raise ValueError('Unexpected quote in options')

                quoted = not quoted
            elif quoted:
                option += ch
            elif ch in ' \t':
                break
            elif ch == ',':
                self._add_option(option)
                option = ''
                closed = False
            else:
                option += ch

        self._add_option(option)
        option = ''

        if quoted:
            raise ValueError('Unbalanced quote in options')

        return line[idx:].strip()


class Options:
    """Container for configuration options"""

    kwargs: Dict[str, object]

    def __init__(self, options: Optional['Options'] = None, **kwargs: object):
        if options:
            if not isinstance(options, type(self)):
                raise TypeError(f'Invalid {type(self).__name__}, '
                                f'got {type(options).__name__}')

            self.kwargs = options.kwargs.copy()
        else:
            self.kwargs = {}

        self.kwargs.update(kwargs)
        self.prepare(**self.kwargs)

    def prepare(self, **kwargs: object) -> None:
        """Pre-process configuration options"""

    def update(self, **kwargs: object) -> None:
        """Update options based on keyword parameters passed in"""

        self.kwargs.update(kwargs)
        self.prepare(**self.kwargs)


class _RecordMeta(type):
    """Metaclass for general-purpose record type"""

    __slots__: Dict[str, object] = {}

    def __new__(mcs: Type['_RecordMeta'], name: str, bases: Tuple[type, ...],
                ns: Dict[str, object]) -> '_RecordMeta':
        if name != 'Record':
            fields = cast(Optional[Mapping[str, object]],
                          ns.get('__annotations__'))

            if sys.version_info >= (3, 14) and '__annotate_func__' in ns:
                # pylint: disable=import-outside-toplevel
                import annotationlib

                annotate = cast(Callable[[Any], Dict[str, Any]],
                                ns['__annotate_func__'])

                fields = annotationlib.call_annotate_function(
                    annotate, annotationlib.Format.STRING)

            slots = {k: ns.pop(k, None) for k in fields or ()}

            ns['__slots__'] = slots

            params = ''.join(f', {k}=_default_{i}'
                             for i, k in enumerate(slots))
            body = ''.join(f'    self.{k} = {k}\n' for k in slots) or \
                '    pass\n'
            env = {f'_default_{i}': v for i, v in enumerate(slots.values())}

            exec(f'def __init__(self{params}):\n' # pylint: disable=exec-used
                 f'{body}', env) # nosec B102

            ns.setdefault('__init__', env['__init__'])

        return cast(_RecordMeta, super().__new__(mcs, name, bases, ns))


class Record(metaclass=_RecordMeta):
    """Generic Record class"""

    __slots__: Mapping[str, object] = {}

    if TYPE_CHECKING:
        def __init__(self, *args: object, **kwargs: object) -> None:
            """Declare the generated __init__ to type checkers"""

    def __repr__(self) -> str:
        values = ', '.join([f'{k}={getattr(self, k)!r}'
                            for k in self.__slots__])

        return f'{type(self).__name__}({values})'

    def __str__(self) -> str:
        values = [(k, self._format(k, getattr(self, k)))
                  for k in self.__slots__]

        return ', '.join([f'{k}: {v}' for k, v in values if v is not None])

    def _format(self, k: str, v: object) -> Optional[str]:
        """Format a field as a string"""

        # pylint: disable=unused-argument

        return str(v)


class Error(Exception):
    """General SSH error"""

    def __init__(self, code: int, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.lang = lang


class DisconnectError(Error):
    """SSH disconnect error

       This exception is raised when a serious error occurs which causes
       the SSH connection to be disconnected. Exception codes should be
       taken from :ref:`disconnect reason codes <DisconnectReasons>`.
       See below for exception subclasses tied to specific disconnect
       reasons if you want to customize your handling by reason.

       :param code:
           Disconnect reason, taken from :ref:`disconnect reason
           codes <DisconnectReasons>`
       :param reason:
           A human-readable reason for the disconnect
       :param lang: (optional)
           The language the reason is in
       :type code: `int`
       :type reason: `str`
       :type lang: `str`

    """


class CompressionError(DisconnectError):
    """SSH compression error

       This exception is raised when an error occurs while compressing
       or decompressing data sent on the SSH connection.

       :param reason:
           Details about the compression error
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_COMPRESSION_ERROR, reason, lang)


class ConnectionLost(DisconnectError):
    """SSH connection lost

       This exception is raised when the SSH connection to the remote
       system is unexpectedly lost. It can also occur as a result of
       the remote system failing to respond to keepalive messages or
       as a result of a login timeout, when those features are enabled.

       :param reason:
           Details about the connection failure
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_CONNECTION_LOST, reason, lang)


class HostKeyNotVerifiable(DisconnectError):
    """SSH host key not verifiable

       This exception is raised when the SSH server's host key or
       certificate is not verifiable.

       :param reason:
           Details about the host key verification failure
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_HOST_KEY_NOT_VERIFIABLE, reason, lang)


class IllegalUserName(DisconnectError):
    """SSH illegal user name

       This exception is raised when an error occurs while processing
       the username sent during the SSH handshake.

       :param reason:
           Details about the illegal username
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_ILLEGAL_USER_NAME, reason, lang)


class KeyExchangeFailed(DisconnectError):
    """SSH key exchange failed

       This exception is raised when the SSH key exchange fails.

       :param reason:
           Details about the connection failure
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_KEY_EXCHANGE_FAILED, reason, lang)


class MACError(DisconnectError):
    """SSH MAC error

       This exception is raised when an error occurs while processing
       the message authentication code (MAC) of a message on the SSH
       connection.

       :param reason:
           Details about the MAC error
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_MAC_ERROR, reason, lang)


class PermissionDenied(DisconnectError):
    """SSH permission denied

       This exception is raised when there are no authentication methods
       remaining to complete SSH client authentication.

       :param reason:
           Details about the authentication failure
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_NO_MORE_AUTH_METHODS_AVAILABLE, reason, lang)


class ProtocolError(DisconnectError):
    """SSH protocol error

       This exception is raised when the SSH connection is disconnected
       due to an SSH protocol error being detected.

       :param reason:
           Details about the SSH protocol error detected
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_PROTOCOL_ERROR, reason, lang)


class ProtocolNotSupported(DisconnectError):
    """SSH protocol not supported

       This exception is raised when the remote system sends an SSH
       protocol version which is not supported.

       :param reason:
           Details about the unsupported SSH protocol version
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_PROTOCOL_ERROR, reason, lang)


class ServiceNotAvailable(DisconnectError):
    """SSH service not available

       This exception is raised when an unexpected service name is
       received during the SSH handshake.

       :param reason:
           Details about the unexpected SSH service
       :param lang: (optional)
           The language the reason is in
       :type reason: `str`
       :type lang: `str`

    """

    def __init__(self, reason: str, lang: str = DEFAULT_LANG):
        super().__init__(DISC_SERVICE_NOT_AVAILABLE, reason, lang)


class ChannelOpenError(Error):
    """SSH channel open error

       This exception is raised by connection handlers to report
       channel open failures.

       :param code:
           Channel open failure reason, taken from :ref:`channel open
           failure reason codes <ChannelOpenFailureReasons>`
       :param reason:
           A human-readable reason for the channel open failure
       :param lang:
           The language the reason is in
       :type code: `int`
       :type reason: `str`
       :type lang: `str`

    """


class ChannelListenError(Exception):
    """SSH channel listen error

       This exception is raised to report failures in setting up
       remote SSH connection listeners.

       :param details:
           Details of the listen failure
       :type details: `str`

    """


class PasswordChangeRequired(Exception):
    """SSH password change required

       This exception is raised during password validation on the
       server to indicate that a password change is required. It
       should be raised when the password provided is valid but
       expired, to trigger the client to provide a new password.

       :param prompt:
           The prompt requesting that the user enter a new password
       :param lang:
           The language that the prompt is in
       :type prompt: `str`
       :type lang: `str`

    """

    def __init__(self, prompt: str, lang: str = DEFAULT_LANG):
        super().__init__(f'Password change required: {prompt}')
        self.prompt = prompt
        self.lang = lang


class BreakReceived(Exception):
    """SSH break request received

       This exception is raised on an SSH server stdin stream when the
       client sends a break on the channel. If the coroutine handling
       the session doesn't catch it, the session exits with a status
       of 1 unless it has already exited.

       :param msec:
           The duration of the break in milliseconds
       :type msec: `int`

    """

    def __init__(self, msec: int):
        super().__init__(f'Break for {msec} msec')
        self.msec = msec


class SignalReceived(Exception):
    """SSH signal request received

       This exception is raised on an SSH server stdin stream when the
       client sends a signal on the channel. If the coroutine handling
       the session doesn't catch it, the session exits with that signal
       unless it has already exited.

       :param signal:
           The name of the signal sent by the client
       :type signal: `str`

    """

    def __init__(self, signal: str):
        super().__init__(f'Signal: {signal}')
        self.signal = signal


class SoftEOFReceived(Exception):
    """SSH soft EOF request received

       This exception is raised on an SSH server stdin stream when the
       client sends an EOF from within the line editor on the channel.

    """

    def __init__(self) -> None:
        super().__init__('Soft EOF')


class TerminalSizeChanged(Exception):
    """SSH terminal size change notification received

       This exception is raised on an SSH server stdin stream when the
       client sends a terminal size change on the channel. If the
       coroutine handling the session doesn't catch it, the session
       exits with a status of 1 unless it has already exited.

       :param width:
           The new terminal width
       :param height:
           The new terminal height
       :param pixwidth:
           The new terminal width in pixels
       :param pixheight:
           The new terminal height in pixels
       :type width: `int`
       :type height: `int`
       :type pixwidth: `int`
       :type pixheight: `int`

    """

    def __init__(self, width: int, height: int, pixwidth: int, pixheight: int):
        super().__init__(f'Terminal size change: ({width}, {height}, '
                         f'{pixwidth}, {pixheight})')
        self.width = width
        self.height = height
        self.pixwidth = pixwidth
        self.pixheight = pixheight

    @property
    def term_size(self) -> TermSize:
        """Return terminal size as a tuple of 4 integers"""

        return self.width, self.height, self.pixwidth, self.pixheight


_disc_error_map = {
    DISC_PROTOCOL_ERROR: ProtocolError,
    DISC_KEY_EXCHANGE_FAILED: KeyExchangeFailed,
    DISC_MAC_ERROR: MACError,
    DISC_COMPRESSION_ERROR: CompressionError,
    DISC_SERVICE_NOT_AVAILABLE: ServiceNotAvailable,
    DISC_PROTOCOL_VERSION_NOT_SUPPORTED: ProtocolNotSupported,
    DISC_HOST_KEY_NOT_VERIFIABLE: HostKeyNotVerifiable,
    DISC_CONNECTION_LOST: ConnectionLost,
    DISC_NO_MORE_AUTH_METHODS_AVAILABLE: PermissionDenied,
    DISC_ILLEGAL_USER_NAME: IllegalUserName
}


def construct_disc_error(code: int, reason: str, lang: str) -> DisconnectError:
    """Map disconnect error code to appropriate DisconnectError exception"""

    try:
        return _disc_error_map[code](reason, lang)
    except KeyError:
        return DisconnectError(code, f'{reason} (error {code})', lang)
