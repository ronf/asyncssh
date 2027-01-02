# Copyright (c) 2015-2027 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for AsyncSSH SFTP client and server"""

import asyncio
import errno
from fnmatch import fnmatchcase
import functools
import io
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import stat
import sys
import time
from typing import Any, Dict, List, Optional, Tuple, cast
import unittest
from contextlib import contextmanager
from unittest.mock import patch

try:
    import grp
    import pwd
    _pwd_available = True
except ImportError: # pragma: no cover
    _pwd_available = False

import asyncssh

from asyncssh import SFTPEOFError, SFTPError, SFTPNoSuchFile
from asyncssh import SFTPPermissionDenied
from asyncssh import SFTPFailure, SFTPBadMessage, SFTPNoConnection
from asyncssh import SFTPConnectionLost, SFTPOpUnsupported, SFTPInvalidHandle
from asyncssh import SFTPNoSuchPath, SFTPFileAlreadyExists, SFTPWriteProtect
from asyncssh import SFTPNoMedia, SFTPNoSpaceOnFilesystem, SFTPQuotaExceeded
from asyncssh import SFTPUnknownPrincipal, SFTPLockConflict, SFTPDirNotEmpty
from asyncssh import SFTPNotADirectory, SFTPInvalidFilename, SFTPLinkLoop
from asyncssh import SFTPCannotDelete, SFTPInvalidParameter
from asyncssh import SFTPFileIsADirectory, SFTPByteRangeLockConflict
from asyncssh import SFTPByteRangeLockRefused, SFTPDeletePending
from asyncssh import SFTPFileCorrupt, SFTPOwnerInvalid, SFTPGroupInvalid
from asyncssh import SFTPNoMatchingByteRangeLock
from asyncssh import SFTPAttrs, SFTPVFSAttrs, SFTPName, SFTPServer
from asyncssh import SEEK_CUR, SEEK_END
from asyncssh import FXP_INIT, FXP_VERSION, FXP_OPEN, FXP_READ
from asyncssh import FXP_WRITE, FXP_STATUS, FXP_HANDLE, FXP_DATA
from asyncssh import FXF_READ, FXF_WRITE, FXF_APPEND, FXF_CREAT, FXF_TRUNC
from asyncssh import FXF_CREATE_NEW, FXF_CREATE_TRUNCATE, FXF_OPEN_EXISTING
from asyncssh import FXF_OPEN_OR_CREATE, FXF_TRUNCATE_EXISTING
from asyncssh import FXF_APPEND_DATA, FXF_BLOCK_READ
from asyncssh import ACE4_READ_DATA, ACE4_WRITE_DATA, ACE4_APPEND_DATA
from asyncssh import FXR_OVERWRITE
from asyncssh import FXRP_STAT_IF_EXISTS, FXRP_STAT_ALWAYS
from asyncssh import FILEXFER_ATTR_UIDGID, FILEXFER_ATTR_OWNERGROUP
from asyncssh import FILEXFER_TYPE_REGULAR, FILEXFER_TYPE_DIRECTORY
from asyncssh import FILEXFER_TYPE_SYMLINK, FILEXFER_TYPE_SPECIAL
from asyncssh import FILEXFER_TYPE_UNKNOWN, FILEXFER_TYPE_SOCKET
from asyncssh import FILEXFER_TYPE_CHAR_DEVICE, FILEXFER_TYPE_BLOCK_DEVICE
from asyncssh import FILEXFER_TYPE_FIFO
from asyncssh import FILEXFER_ATTR_BITS_READONLY, FILEXFER_ATTR_KNOWN_TEXT
from asyncssh import FX_OK, scp

from asyncssh.misc import make_sparse_file

from asyncssh.packet import Byte, SSHPacket, String, UInt32, UInt64

from asyncssh.scp import _get_name_patterns, _is_remote_path, _start_remote

from asyncssh.sftp import SAFE_SFTP_READ_LEN, SAFE_SFTP_WRITE_LEN
from asyncssh.sftp import LocalFile, SFTPHandler, SFTPLimits, SFTPServerHandler
from asyncssh.sftp import _lookup_gid, _lookup_group, _lookup_uid, _lookup_user
from asyncssh.sftp import _open_file

from .server import ServerTestCase
from .util import add_async_tests, also_async, asynctest, cancel_during
from .util import sync_with_server, track_calls, wait_channels_closed
from .util import wait_for_condition


def _getpwuid_error(uid):
    """Simulate not being able to resolve user name"""

    raise KeyError


def _getgrgid_error(gid):
    """Simulate not being able to resolve group name"""

    raise KeyError


def tuple_to_nsec(sec, nsec):
    """Convert seconds and remainder to nanoseconds since epoch"""

    return sec * 1_000_000_000 + (nsec or 0)


def lookup_user(uid):
    """Return the user name associated with a uid"""

    return cast(Any, pwd).getpwuid(uid).pw_name if _pwd_available else ''


def lookup_group(gid):
    """Return the group name associated with a gid"""

    return cast(Any, grp).getgrgid(gid).gr_name if _pwd_available else ''


def make_pipe(path):
    """Create a named pipe"""

    cast(Any, os).mkfifo(path)


def patch_missing_file(missing):
    """Make a file go missing between being listed and its stat"""

    class _MissingEntry:
        """A directory entry for a file which no longer exists"""

        def __init__(self, entry):
            self.name = entry.name
            self._path = entry.path

        def stat(self, *, follow_symlinks=True):
            """Report that this file is missing"""

            # pylint: disable=unused-argument

            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT),
                                    self._path)

    orig_scandir = os.scandir

    @contextmanager
    def _scandir(path):
        """Return sorted entries, replacing the one which is missing"""

        with orig_scandir(path) as entries:
            yield [_MissingEntry(entry)
                   if os.fsdecode(entry.name) == missing else entry
                   for entry in sorted(entries, key=lambda e: e.name)]

    return patch.object(os, 'scandir', _scandir)


def remove(files):
    """Remove files and directories"""

    for f in files.split():
        try:
            if os.path.isdir(f) and not os.path.islink(f):
                shutil.rmtree(f)
            else:
                os.remove(f)
        except OSError:
            pass


def canonical_path(path):
    """Return a fully resolved path, even if it is missing components

       On Windows, realpath() doesn't normalize the part of a path ahead
       of a missing component, such as the target of a dangling symlink,
       which can leave 8.3 short names in it. To allow such paths to be
       compared, the deepest existing directory is resolved again and the
       remaining components are appended to it.

    """

    head = os.path.realpath(path)
    tail = []

    while not os.path.isdir(head):
        head, name = os.path.split(head)
        tail.append(name)

    return os.path.join(os.path.realpath(head), *reversed(tail))


def sftp_test(func):
    """Decorator for running SFTP tests"""

    @asynctest
    @functools.wraps(func)
    async def sftp_wrapper(self):
        """Run a test after opening an SFTP client"""

        async with self.connect() as conn:
            async with conn.start_sftp_client() as sftp:
                await func(self, sftp)

    return sftp_wrapper


def sftp_test_v4(func):
    """Decorator for running SFTPv4 tests"""

    @asynctest
    @functools.wraps(func)
    async def sftp_wrapper(self):
        """Run a test after opening an SFTP client"""

        async with self.connect() as conn:
            async with conn.start_sftp_client(sftp_version=4) as sftp:
                await func(self, sftp)

    return sftp_wrapper


def sftp_test_v5(func):
    """Decorator for running SFTPv5 tests"""

    @asynctest
    @functools.wraps(func)
    async def sftp_wrapper(self):
        """Run a test after opening an SFTP client"""

        async with self.connect() as conn:
            async with conn.start_sftp_client(sftp_version=5) as sftp:
                await func(self, sftp)

    return sftp_wrapper


def sftp_test_v6(func):
    """Decorator for running SFTPv6 tests"""

    @asynctest
    @functools.wraps(func)
    async def sftp_wrapper(self):
        """Run a test after opening an SFTP client"""

        async with self.connect() as conn:
            async with conn.start_sftp_client(sftp_version=6) as sftp:
                await func(self, sftp)

    return sftp_wrapper


class _ResetFileHandleServerHandler(SFTPServerHandler):
    """Reset file handle counter on each request to test handle-in-use check"""

    async def recv_packet(self):
        """Reset next handle counter to test handle-in-use check"""

        self._next_handle = 0
        return await super().recv_packet()


class _IncompleteMessageServerHandler(SFTPServerHandler):
    """Close the SFTP session in the middle of sending a message"""

    async def run(self):
        """Close the session after sending an incomplete message"""

        await self.recv_packet()
        self._writer.write(UInt32(1)) # type: ignore[union-attr]
        self._writer.close() # type: ignore[union-attr]


class _WriteCloseServerHandler(SFTPServerHandler):
    """Close the SFTP session in the middle of a write request"""

    async def _process_packet(self, pkttype, pktid, packet):
        """Close the session when a file write request is received"""

        if pkttype == FXP_WRITE:
            await self._cleanup(None)
        else:
            await super()._process_packet(pkttype, pktid, packet)


class _ReorderReadServerHandler(SFTPServerHandler):
    """Reorder first two read requests"""

    _request: Any = 'delay'

    async def _process_packet(self, pkttype, pktid, packet):
        """Reorder the first two read requests"""

        if pkttype == FXP_READ:
            if self._request == 'delay':
                self._request = pkttype, pktid, packet
            elif self._request:
                await super()._process_packet(pkttype, pktid, packet)

                pkttype, pktid, packet = self._request
                await super()._process_packet(pkttype, pktid, packet)

                self._request = None
            else:
                await super()._process_packet(pkttype, pktid, packet)
        else:
            await super()._process_packet(pkttype, pktid, packet)


class _CheckPropSFTPServer(SFTPServer):
    """Return an SFTP server which checks channel properties"""

    def listdir(self, _path):
        """List the contents of a directory"""

        if self.channel.get_connection() == self.connection: # pragma: no branch
            return [SFTPName(k.encode()) for k in self.env.keys()]


class _ChrootSFTPServer(SFTPServer):
    """Return an SFTP server with a changed root"""

    def __init__(self, chan):
        os.mkdir('chroot')
        super().__init__(chan, 'chroot') # type: ignore[arg-type]

    def exit(self):
        """Clean up the changed root directory"""

        remove('chroot')

    def stat(self, path):
        """Get attributes of a file or directory, following symlinks"""

        return SFTPAttrs.from_local(
            super().stat(path)) # type: ignore[arg-type]


class _OpenErrorSFTPServer(SFTPServer):
    """Return an error on file open"""

    async def open56(self, path, desired_access, flags, attrs):
        """Return an error when opening a file"""

        err = getattr(errno, path.decode('ascii'))
        raise OSError(err, os.strerror(err))


class _IOErrorSFTPServer(SFTPServer):
    """Return an I/O error during file writing"""

    async def read(self, file_obj, offset, size):
        """Return an error for reads past 4 MB in a file"""

        if offset >= 4*1024*1024:
            raise SFTPFailure('I/O error')
        else:
            return super().read(file_obj, offset, size)

    async def write(self, file_obj, offset, data):
        """Return an error for writes past 4 MB in a file"""

        if offset >= 4*1024*1024:
            raise SFTPFailure('I/O error')
        else:
            super().write(file_obj, offset, data)


class _SmallBlockSizeSFTPServer(SFTPServer):
    """Limit reads to a small block size"""

    async def read(self, file_obj, offset, size):
        """Limit reads to return no more than 4 KB at a time"""

        return super().read(file_obj, offset, min(size, 4096))


class _ReadEOFErrorSFTPServer(SFTPServer):
    """Raise an error on reads at the end of a file"""

    async def read(self, file_obj, offset, size):
        """Raise an EOF error instead of returning no data"""

        data = super().read(file_obj, offset, size)

        if not data:
            raise SFTPEOFError

        return data


class _TruncateSFTPServer(SFTPServer):
    """Truncate a file when it is accessed, simulating a simultaneous writer"""

    async def read(self, file_obj, offset, size):
        """Truncate a file to 32 KB when a read is done"""

        os.truncate('src', 32768)

        return super().read(file_obj, offset, size)


class _FixedSizeSFTPServer(SFTPServer):
    """Reject requests to set the size of an open file"""

    async def fsetstat(self, file_obj, attrs):
        """Return an error when setting attributes of an open file"""

        raise SFTPOpUnsupported('Setting size not supported')


class _UnknownSizeSFTPServer(SFTPServer):
    """Return no file size and return less data than requested on reads"""

    size: Optional[int] = 0
    filetype = FILEXFER_TYPE_REGULAR

    def _hide_size(self, result):
        """Replace the size and type in file attributes"""

        attrs = SFTPAttrs.from_local(result)
        attrs.size = self.size
        attrs.type = self.filetype
        attrs.permissions = None
        return attrs

    def stat(self, path):
        """Return attributes of a file without its size"""

        return self._hide_size(super().stat(path))

    def lstat(self, path):
        """Return attributes of a file or link without its size"""

        return self._hide_size(super().lstat(path))

    def fstat(self, file_obj):
        """Return attributes of an open file without its size"""

        return self._hide_size(super().fstat(file_obj))

    def read(self, file_obj, offset, size):
        """Return at most 4 KB of data"""

        return super().read(file_obj, offset, min(size, 4096))

    def write(self, file_obj, offset, data):
        """Return an error on writes which contain no data"""

        if not data: # pragma: no cover
            raise SFTPFailure('Empty write')

        return super().write(file_obj, offset, data)


class _WaitingFile(io.FileIO):
    """A file which returns some data and then waits for more"""

    def __init__(self):
        rfd, self._wfd = os.pipe()
        os.set_blocking(rfd, False)
        os.write(self._wfd, b'abcd')

        super().__init__(rfd, 'rb')

    def seekable(self):
        """Report that seeks are supported"""

        return True

    def seek(self, offset, _whence=0):
        """Ignore seeks, which aren't supported on a pipe"""

        return offset

    def tell(self):
        """Return a fixed position, as it isn't available on a pipe"""

        return 0

    def close(self):
        """Close both ends of the pipe"""

        if not self.closed: # pragma: no branch
            os.close(self._wfd)

        super().close()


class _WaitingFileSFTPServer(SFTPServer):
    """Return a file which waits for more data when it is opened"""

    def open(self, path, pflags, attrs):
        """Open a file which waits for more data"""

        return _WaitingFile()

    def open56(self, path, desired_access, flags, attrs):
        """Open a file which waits for more data"""

        return _WaitingFile()

    def fstat(self, file_obj):
        """Return attributes of a regular file with no size"""

        return SFTPAttrs(type=FILEXFER_TYPE_REGULAR, size=0)


class _CopyDataCheckSFTPServer(SFTPServer):
    """Limit file size and track yielding between reads"""

    yields: list[bool] = []

    def __init__(self, chan):
        super().__init__(chan)

        self._ran = None

    def read(self, file_obj, offset, size):
        """Record whether a callback scheduled on the last read ran"""

        if self._ran is not None:
            self.yields.append(bool(self._ran))

        ran: List[bool] = []
        asyncio.get_running_loop().call_soon(ran.append, True)
        self._ran = ran

        return super().read(file_obj, offset, size)

    def write(self, file_obj, offset, data):
        """Fail writes which would grow a file beyond 1 MiB"""

        if offset + len(data) > 1024*1024:
            raise SFTPFailure('File too large')

        return super().write(file_obj, offset, data)


class _EndlessSFTPServer(SFTPServer):
    """Return endless data on reads and discard writes"""

    reads = 0

    def read(self, file_obj, offset, size):
        """Return a full block of zeroes"""

        _EndlessSFTPServer.reads += 1
        return bytes(size)

    def write(self, file_obj, offset, data):
        """Discard written data"""


class _CountReadSFTPServer(SFTPServer):
    """Count the number of reads performed"""

    reads = 0

    def read(self, file_obj, offset, size):
        """Count a read and return data from the file"""

        _CountReadSFTPServer.reads += 1
        return super().read(file_obj, offset, size)


class _NotImplSFTPServer(SFTPServer):
    """Return an error that a request is not implemented"""

    async def symlink(self, oldpath, newpath):
        """Return that symlinks aren't implemented"""

        raise NotImplementedError


class _UncaughtErrorSFTPServer(SFTPServer):
    """Raise an unexpected exception when processing a request"""

    def stat(self, path):
        """Raise an exception which isn't an SFTP or OS error"""

        raise RuntimeError('Unexpected error')


class _LockSFTPServer(SFTPServer):
    """Accept byte range lock requests using non-async callbacks"""

    def lock(self, file_obj, offset, length, flags):
        """Acquire a byte range lock on an open file"""

    def unlock(self, file_obj, offset, length):
        """Release a byte range lock on an open file"""


class _FileTypeSFTPServer(SFTPServer):
    """Return a list of files of each possible file type"""

    _file_types = ((FILEXFER_TYPE_REGULAR,      stat.S_IFREG),
                   (FILEXFER_TYPE_DIRECTORY,    stat.S_IFDIR),
                   (FILEXFER_TYPE_SYMLINK,      stat.S_IFLNK),
                   (FILEXFER_TYPE_SPECIAL,      0xf000),
                   (FILEXFER_TYPE_UNKNOWN,      0),
                   (FILEXFER_TYPE_SOCKET,       stat.S_IFSOCK),
                   (FILEXFER_TYPE_CHAR_DEVICE,  stat.S_IFCHR),
                   (FILEXFER_TYPE_BLOCK_DEVICE, stat.S_IFBLK),
                   (FILEXFER_TYPE_FIFO,         stat.S_IFIFO))

    def listdir(self, _path):
        """List the contents of a directory"""

        return [SFTPName(str(filetype).encode('ascii'),
                         attrs=SFTPAttrs(permissions=mode))
                for filetype, mode in self._file_types]


class _LongnameSFTPServer(SFTPServer):
    """Return a fixed set of files in response to a listdir request"""

    def listdir(self, _path):
        """List the contents of a directory"""

        return list((b'.',
                     b'..',
                     SFTPName(b'.file'),
                     SFTPName(b'file1'),
                     SFTPName(b'file2', b'', SFTPAttrs(permissions=0, nlink=1,
                                                       uid=0, gid=0,
                                                       size=0, mtime=0)),
                     SFTPName(b'file3', b'', SFTPAttrs(mtime=time.time())),
                     SFTPName(b'file4', 56*b' ' + b'file4'),
                     SFTPName(b'file5', b'', SFTPAttrs(mtime=2**62))))

    def lstat(self, path):
        """Get attributes of a file, directory, or symlink"""

        return SFTPAttrs.from_local(
            super().lstat(path)) # type: ignore[arg-type]


class _LargeDirSFTPServer(SFTPServer):
    """Return a really large listdir result"""

    async def listdir(self, path):
        """Return a really large listdir result"""

        # pylint: disable=unused-argument

        return 100000 * [
            SFTPName(b'a', '', SFTPAttrs())] # type: ignore[type-var]


class _StatVFSSFTPServer(SFTPServer):
    """Return a fixed set of attributes in response to a statvfs request"""

    expected_statvfs = SFTPVFSAttrs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)

    def statvfs(self, path):
        """Get attributes of the file system containing a file"""

        return self.expected_statvfs

    def fstatvfs(self, file_obj):
        """Return attributes of the file system containing an open file"""

        return self.expected_statvfs


class _ChownSFTPServer(SFTPServer):
    """Simulate file ownership changes"""

    _ownership: Dict[bytes, Tuple[Optional[int], Optional[int],
                                  Optional[str], Optional[str]]] = {}

    def setstat(self, path, attrs):
        """Get attributes of a file or directory, following symlinks"""

        self._ownership[self.map_path(path)] = \
            (attrs.uid, attrs.gid, attrs.owner, attrs.group)

    def stat(self, path):
        """Get attributes of a file or directory, following symlinks"""

        path = self.map_path(path)
        attrs = SFTPAttrs.from_local(os.stat(path))

        if path in self._ownership: # pragma: no branch
            attrs.uid, attrs.gid, attrs.owner, attrs.group = \
                self._ownership[path]

        return attrs


class _SymlinkSFTPServer(SFTPServer):
    """Implement symlink with non-standard argument order"""

    def symlink(self, oldpath, newpath):
        """Create a symbolic link"""

        # pylint: disable=arguments-out-of-order
        return super().symlink(newpath, oldpath)


class _SFTPAttrsSFTPServer(SFTPServer):
    """Implement stat which returns SFTPAttrs and raises SFTPError"""

    async def stat(self, path):
        """Get attributes of a file or directory, following symlinks"""

        try:
            return SFTPAttrs.from_local(
                super().stat(path)) # type: ignore[arg-type]
        except OSError as exc:
            if exc.errno == errno.EACCES:
                raise SFTPPermissionDenied(
                    exc.strerror) from None # type: ignore[arg-type]
            else:
                raise SFTPError(
                    99, exc.strerror) from None # type: ignore[arg-type]

    async def lstat(self, path):
        """Get attributes of a local file, directory, or symlink"""

        return SFTPAttrs.from_local(
            super().lstat(path)) # type: ignore[arg-type]

    async def fstat(self, file_obj):
        """Get attributes of an open file"""

        return SFTPAttrs.from_local(
            super().fstat(file_obj)) # type: ignore[arg-type]

    async def scandir(self, path):
        """Return names and attributes of the files in a local directory"""

        async for name in super().scandir(path):
            yield name


class _InvalidFilenameSFTPServer(SFTPServer):
    """Have scandir send invalid filenames with path separators"""

    async def scandir(self, path):
        """Add a leading slash to names being returned"""

        async for name in super().scandir(path):
            name.filename = b'/' + name.filename
            yield name


class _AbsoluteSymlinkSFTPServer(SFTPServer):
    """Return an absolute symlink target for testing path validation"""

    async def readlink(self, path):
        """Return an absolute path as the symlink target"""

        return b'/etc/passwd'

    async def scandir(self, path):
        """Inject a symlink entry with an absolute target"""

        async for name in super().scandir(path):
            yield name

        yield SFTPName(b'abslink',
                       attrs=SFTPAttrs(type=FILEXFER_TYPE_SYMLINK,
                                       permissions=stat.S_IFLNK | 0o777))


class _DuplicateSymlinkSFTPServer(SFTPServer):
    """Return a symlink entry followed by a regular file with the same name

       Readdir results are not deduplicated, so the client must handle
       a symlink entry reappearing as a regular file gracefully.
    """

    async def scandir(self, path):
        """Emit each symlink entry a second time as a regular file"""

        async for name in super().scandir(path):
            yield name

            if name.attrs.type == FILEXFER_TYPE_SYMLINK:
                yield SFTPName(name.filename,
                               attrs=SFTPAttrs(type=FILEXFER_TYPE_REGULAR,
                                               size=0))


class _ScriptedSymlinkSFTPServer(SFTPServer):
    """Return a scripted tree of directories, files, and symlinks

       The tree maps the basename of each directory to the list of
       entries it contains, given as (name, type) tuples. Entries may
       be duplicated or ordered arbitrarily. The links dict maps the
       basename of each symlink to its target. All regular files
       return the contents of the local file 'srcdata'.
    """

    tree: Dict[bytes, List[Tuple[bytes, int]]] = {}
    links: Dict[bytes, bytes] = {}

    _perms = {FILEXFER_TYPE_DIRECTORY: stat.S_IFDIR | 0o755,
              FILEXFER_TYPE_REGULAR: stat.S_IFREG | 0o644,
              FILEXFER_TYPE_SYMLINK: stat.S_IFLNK | 0o777}

    def _attrs(self, filetype):
        """Return attributes for an entry of the specified type"""

        return SFTPAttrs(type=filetype, permissions=self._perms[filetype],
                         size=os.path.getsize('srcdata'))

    async def stat(self, path):
        """Keep reporting symlinks as symlinks, even when following them"""

        if posixpath.basename(path) in self.links:
            return self._attrs(FILEXFER_TYPE_SYMLINK)
        else:
            return self._attrs(FILEXFER_TYPE_DIRECTORY)

    async def lstat(self, path):
        """Report every path as a directory"""

        return self._attrs(FILEXFER_TYPE_DIRECTORY)

    async def readlink(self, path):
        """Return the scripted target of a symlink"""

        return self.links[posixpath.basename(path)]

    async def scandir(self, path):
        """Return the scripted entries of a directory"""

        for filename, filetype in self.tree.get(posixpath.basename(path), []):
            yield SFTPName(filename, attrs=self._attrs(filetype))

    def open(self, path, pflags, attrs):
        """Return the contents of srcdata for all files"""

        return super().open(b'srcdata', pflags, attrs)


class _AsyncSFTPServer(SFTPServer):
    """Implement all SFTP callbacks as async methods"""

    # pylint: disable=useless-parent-delegation

    async def format_longname(self, name):
        """Format the long name associated with an SFTP name"""

        return super().format_longname(name)

    async def open(self, path, pflags, attrs):
        """Open a file to serve to a remote client"""

        return super().open(path, pflags, attrs)

    async def close(self, file_obj):
        """Close an open file or directory"""

        super().close(file_obj)

    async def read(self, file_obj, offset, size):
        """Read data from an open file"""

        return super().read(file_obj, offset, size)

    async def write(self, file_obj, offset, data):
        """Write data to an open file"""

        return super().write(file_obj, offset, data)

    async def lstat(self, path):
        """Get attributes of a file, directory, or symlink"""

        return super().lstat(path)

    async def fstat(self, file_obj):
        """Get attributes of an open file"""

        return super().fstat(file_obj)

    async def setstat(self, path, attrs):
        """Set attributes of a file or directory, following symlinks"""

        super().setstat(path, attrs)

    async def lsetstat(self, path, attrs):
        """Set attributes of a file, directory, or symlink"""

        super().lsetstat(path, attrs)

    async def fsetstat(self, file_obj, attrs):
        """Set attributes of an open file"""

        super().fsetstat(file_obj, attrs)

    def scandir(self, path):
        """Scan the contents of a directory"""

        return super().scandir(path)

    async def remove(self, path):
        """Remove a file or symbolic link"""

        super().remove(path)

    async def mkdir(self, path, attrs):
        """Create a directory with the specified attributes"""

        super().mkdir(path, attrs)

    async def rmdir(self, path):
        """Remove a directory"""

        super().rmdir(path)

    async def realpath(self, path):
        """Return the canonical version of a path"""

        return super().realpath(path)

    async def stat(self, path):
        """Get attributes of a file or directory, following symlinks"""

        return super().stat(path)

    async def rename(self, oldpath, newpath):
        """Rename a file, directory, or link"""

        super().rename(oldpath, newpath)

    async def readlink(self, path):
        """Return the target of a symbolic link"""

        return super().readlink(path)

    async def symlink(self, oldpath, newpath):
        """Create a symbolic link"""

        super().symlink(oldpath, newpath)

    async def posix_rename(self, oldpath, newpath):
        """Rename a file, directory, or link with POSIX semantics"""

        super().posix_rename(oldpath, newpath)

    async def statvfs(self, path):
        """Get attributes of the file system containing a file"""

        return super().statvfs(path)

    async def fstatvfs(self, file_obj):
        """Return attributes of the file system containing an open file"""

        return super().fstatvfs(file_obj)

    async def link(self, oldpath, newpath):
        """Create a hard link"""

        super().link(oldpath, newpath)

    async def lock(self, file_obj, offset, length, flags):
        """Acquire a byte range lock on an open file"""

        super().lock(file_obj, offset, length, flags)

    async def unlock(self, file_obj, offset, length):
        """Release a byte range lock on an open file"""

        super().unlock(file_obj, offset, length)

    async def fsync(self, file_obj):
        """Force file data to be written to disk"""

        super().fsync(file_obj)

    async def exit(self):
        """Shut down this SFTP server"""

        super().exit()


class _CheckSFTP(ServerTestCase):
    """Utility functions for AsyncSSH SFTP unit tests"""

    _symlink_supported: bool

    @classmethod
    def setUpClass(cls):
        """Check if symlink is available on this platform"""

        super().setUpClass()

        try:
            os.symlink('file', 'link')
            os.remove('link')
            cls._symlink_supported = True
        except OSError: # pragma: no cover
            cls._symlink_supported = False

    def _create_file(self, name, data=(), offsets=(0,), mode=None, utime=None):
        """Create a test file"""

        if data == ():
            data = str(id(self))

        binary = 'b' if isinstance(data, bytes) else ''

        with open(name, 'w' + binary) as f:
            make_sparse_file(f)

            for offset in offsets:
                f.seek(offset)
                f.write(data)

        if mode is not None:
            os.chmod(name, mode)

        if utime is not None:
            os.utime(name, utime)

    def _create_trailing_hole(self, name, data=(), offsets=(0,)):
        """Create a 32 MB test file which ends in a hole"""

        # APFS doesn't leave holes for gaps of 16 MB or less

        self._create_file(name, data, offsets)

        # Extending with truncate() writes zeros on Windows, so write past
        # the end of the hole and then shorten the file
        with open(name, 'r+b') as f:
            f.seek(64*1024*1024)
            f.write(b'\0')
            f.truncate(32*1024*1024)

    def _check_attr(self, name1, name2, follow_symlinks, check_atime):
        """Check if attributes on two files are equal"""

        statfunc = os.stat if follow_symlinks else os.lstat

        attrs1 = statfunc(name1)
        attrs2 = statfunc(name2)

        self.assertEqual(stat.S_IMODE(attrs1.st_mode),
                         stat.S_IMODE(attrs2.st_mode))
        self.assertEqual(attrs1.st_size, attrs2.st_size)
        self.assertEqual(int(attrs1.st_mtime), int(attrs2.st_mtime))

        if check_atime:
            self.assertEqual(int(attrs1.st_atime), int(attrs2.st_atime))

    def _check_file(self, name1, name2, preserve=False, follow_symlinks=False,
                    check_atime=True):
        """Check if two files are equal"""

        if preserve:
            self._check_attr(name1, name2, follow_symlinks, check_atime)

        with open(name1, 'rb') as file1:
            with open(name2, 'rb') as file2:
                self.assertEqual(file1.read(), file2.read())

    async def _check_sparse_file(self, name1, name2):
        """Check if two sparse files are equal"""

        size1 = os.stat(name1).st_size
        size2 = os.stat(name2).st_size
        self.assertEqual(size1, size2)

        with open(name1, 'rb') as file1:
            with open(name2, 'rb') as file2:
                ranges1 = [range async for range in
                           LocalFile(file1).request_ranges(0, size1)]
                ranges2 = [range async for range in
                           LocalFile(file2).request_ranges(0, size2)]

                self.assertEqual(ranges1, ranges2)

    def _check_stat(self, sftp_stat, local_stat):
        """Check if file attributes are equal"""

        self.assertEqual(sftp_stat.size, local_stat.st_size)
        self.assertEqual(sftp_stat.uid, local_stat.st_uid)
        self.assertEqual(sftp_stat.gid, local_stat.st_gid)
        self.assertEqual(sftp_stat.permissions, local_stat.st_mode)
        self.assertEqual(sftp_stat.atime, int(local_stat.st_atime))
        self.assertEqual(sftp_stat.mtime, int(local_stat.st_mtime))

    def _check_stat_v4(self, sftp_stat, local_stat):
        """Check if file attributes are equal"""

        self.assertEqual(sftp_stat.size, local_stat.st_size)

        if sys.platform != 'win32': # pragma: no branch
            self.assertEqual(sftp_stat.owner, lookup_user(local_stat.st_uid))
            self.assertEqual(sftp_stat.group, lookup_group(local_stat.st_gid))

        self.assertEqual(sftp_stat.permissions,
                         stat.S_IMODE(local_stat.st_mode))
        self.assertEqual(tuple_to_nsec(sftp_stat.atime, sftp_stat.atime_ns),
                         local_stat.st_atime_ns)
        self.assertEqual(tuple_to_nsec(sftp_stat.mtime, sftp_stat.mtime_ns),
                         local_stat.st_mtime_ns)

    def _check_link(self, link, target):
        """Check if a symlink points to the right target"""

        link = os.readlink(link)

        if link.startswith('\\\\?\\'): # pragma: no cover
            link = link[4:]

        self.assertEqual(Path(link).resolve(), Path(target).resolve())


class _TestSFTP(_CheckSFTP):
    """Unit tests for AsyncSSH SFTP client and server"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=True, sftp_version=6)

    @sftp_test
    async def _dummy_sftp_client(self, sftp):
        """Test starting a new SFTPv3 client session and immediately exiting"""

        self.assertEqual(sftp.version, 3)

    @sftp_test_v5
    async def _dummy_sftp_client_v5(self, sftp):
        """Test starting a new SFTPv5 client session and immediately exiting"""

        self.assertEqual(sftp.version, 5)

    @sftp_test_v6
    async def _dummy_sftp_client_v6(self, sftp):
        """Test starting a new SFTPv6 client session and immediately exiting"""

        self.assertEqual(sftp.version, 6)

    @also_async
    @sftp_test
    async def test_copy(self, sftp):
        """Test copying a file over SFTP"""

        for method in ('get', 'put', 'copy'):
            for src in ('src', b'src', Path('src')):
                with self.subTest(method=method, src=type(src)):
                    try:
                        self._create_file('src')
                        await getattr(sftp, method)(src, 'dst')
                        self._check_file('src', 'dst')
                    finally:
                        remove('src dst')

    @sftp_test
    async def test_sparse_copy(self, sftp):
        """Test putting a sparse file over SFTP"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    self._create_file(
                        'src', offsets=(i*1024*1024 for i in
                                        range(24, 3840, 24)))
                    await getattr(sftp, method)('src', 'dst')
                    await self._check_sparse_file('src', 'dst')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_sparse_copy_trailing_hole(self, sftp):
        """Test copying a sparse file which ends in a hole over SFTP"""

        for method in ('get', 'put', 'copy'):
            for offsets in ((0,), ()):
                with self.subTest(method=method, offsets=offsets):
                    try:
                        # Use enough data to fill file system blocks, so
                        # the source and destination ranges match
                        self._create_trailing_hole('src', 65536*'x', offsets)
                        await getattr(sftp, method)('src', 'dst')
                        self._check_file('src', 'dst')
                        await self._check_sparse_file('src', 'dst')
                    finally:
                        remove('src dst')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip removing open files on Windows')
    @sftp_test
    async def test_sparse_copy_removed_source(self, sftp):
        """Test copying a sparse file which is removed during the copy"""

        def _remove_source(*_args):
            remove('src')

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    self._create_trailing_hole('src')
                    self._create_trailing_hole('expected')

                    await getattr(sftp, method)(
                        'src', 'dst', progress_handler=_remove_source)

                    self._check_file('expected', 'dst')
                finally:
                    remove('src dst expected')

    @sftp_test
    async def test_sparse_copy_shrinking_source(self, sftp):
        """Test copying a file which shrinks after its size was read"""

        def _truncate_source(srcpath, *_args):
            if srcpath.endswith(b'a'):
                os.truncate('src/b', 4)

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('src')
                    os.mkdir('dst')
                    self._create_file('src/a')
                    self._create_file('src/b', 4096*'b')

                    # Sizes of both files are read before the first copy
                    await getattr(sftp, method)(
                        ['src/a', 'src/b'], 'dst',
                        progress_handler=_truncate_source)

                    self._check_file('src/b', 'dst/b')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_empty_request_range(self, sftp):
        """Test getting ranges from an empty file"""

        try:
            self._create_file('file', data=b'')

            async with sftp.open('file', 'rb') as f:
                result = [data_range async for data_range in
                          f.request_ranges(0, 0)]
                self.assertEqual(result, [])
        finally:
            remove('file')

    @sftp_test
    async def test_request_range_before_data(self, sftp):
        """Test getting ranges which end before the next data in a file"""

        try:
            with open('file', 'wb') as f:
                f.write(4096*b'x')
                f.seek(32*1024*1024)
                f.write(4096*b'y')

            async with sftp.open('file', 'rb') as f:
                offset, length = 64*1024, 64*1024

                # File systems without sparse file support report the
                # whole range as data
                for start, size in [data_range async for data_range in
                                    f.request_ranges(offset, length)]:
                    self.assertGreater(size, 0)
                    self.assertGreaterEqual(start, offset)
                    self.assertLessEqual(start + size, offset + length)
        finally:
            remove('file')

    @sftp_test
    async def test_nonsparse_put(self, sftp):
        """Test putting a sparse file over SFTP with sparse mode disabled"""

        try:
            self._create_file(
                'src', offsets=(i*1024*1024 for i in range(24, 72, 24)))
            await sftp.put('src', 'dst', sparse=False)
            self._check_file('src', 'dst')
        finally:
            remove('src dst')

    @sftp_test
    async def test_copy_max_requests(self, sftp):
        """Test copying a file over SFTP with max requests set"""

        for method in ('get', 'put', 'copy'):
            for src in ('src', b'src', Path('src')):
                with self.subTest(method=method, src=type(src)):
                    try:
                        self._create_file('src', 1024*1024*'\0')
                        await getattr(sftp, method)(src, 'dst',
                                                    block_size=16384,
                                                    max_requests=4)
                        self._check_file('src', 'dst')
                    finally:
                        remove('src dst')

    async def _check_copy_same_file(self, sftp):
        """Check that copying files onto themselves leaves them unchanged"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('dir')
            self._create_file('dir/file1', 'xxx')
            self._create_file('dir/file2', 'yyy')
            os.symlink('file1', 'dir/link')

            for srcpath, dstpath in (('dir/file1', 'dir/file1'),
                                     ('dir/file1', 'dir'),
                                     ('dir/file1', 'dir/../dir/file1'),
                                     ('dir/file1', 'dir/link'),
                                     ('dir/link', 'dir/file1')):
                with self.subTest(srcpath=srcpath, dstpath=dstpath):
                    with self.assertRaisesRegex(SFTPFailure, 'same file'):
                        await sftp.copy(srcpath, dstpath, follow_symlinks=True)

            with self.assertRaisesRegex(SFTPFailure, 'same file'):
                await sftp.remote_copy('dir/file1', 'dir/link')

            errors: List[Any] = []
            await sftp.mcopy('dir/file*', 'dir', error_handler=errors.append)
            self.assertEqual(sorted(exc.srcpath for exc in errors),
                             [b'dir/file1', b'dir/file2'])

            for name, data in (('file1', 'xxx'), ('file2', 'yyy')):
                with open(os.path.join('dir', name), encoding='utf-8') as file:
                    self.assertEqual(file.read(), data)
        finally:
            remove('dir')

    @sftp_test
    async def test_copy_same_file(self, sftp):
        """Test copying files onto themselves"""

        await self._check_copy_same_file(sftp)

    @sftp_test_v6
    async def test_copy_same_file_v6(self, sftp):
        """Test copying files onto themselves over SFTPv6"""

        await self._check_copy_same_file(sftp)

    def test_copy_realpath_error(self):
        """Test copying to a path which the server can't resolve"""

        realpath = SFTPServer.realpath

        def _realpath_error(self, path):
            """Return an error for a path which doesn't exist yet"""

            if path.endswith(b'dst'):
                raise SFTPNoSuchFile('No such file')

            return realpath(self, path)

        @sftp_test
        async def _test_copy_realpath_error(self, sftp):
            """Test copying to a path which the server can't resolve"""

            try:
                self._create_file('src')
                await sftp.copy('src', 'dst')
                self._check_file('src', 'dst')
            finally:
                remove('src dst')

        with patch('asyncssh.sftp.SFTPServer.realpath', _realpath_error):
            # pylint: disable=no-value-for-parameter
            _test_copy_realpath_error(self)

    def test_copy_non_remote(self):
        """Test copying without using remote_copy function"""

        @sftp_test
        async def _test_copy_non_remote(self, sftp):
            """Test copying without using remote_copy function"""

            for method in ('copy', 'mcopy'):
                with self.subTest(method=method):
                    try:
                        self._create_file('src')
                        await getattr(sftp, method)('src', 'dst')
                        self._check_file('src', 'dst')
                    finally:
                        remove('src dst')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _test_copy_non_remote(self)

    @also_async
    def test_copy_remote_only(self):
        """Test copying while allowing only remote copy"""

        @sftp_test
        async def _test_copy_remote_only(self, sftp):
            """Test copying with only remote copy allowed"""

            for method in ('copy', 'mcopy'):
                with self.subTest(method=method):
                    try:
                        self._create_file('src')

                        with self.assertRaises(SFTPOpUnsupported):
                            await getattr(sftp, method)('src', 'dst',
                                                        remote_only=True)
                    finally:
                        remove('src')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _test_copy_remote_only(self)

    @sftp_test
    async def test_copy_progress(self, sftp):
        """Test copying a file over SFTP with progress reporting"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, _total_bytes):
            """Monitor progress of copy"""

            reports.append(bytes_copied)

        for method in ('get', 'put', 'copy'):
            for size in (0, 100000):
                with self.subTest(method=method, size=size):
                    reports: List[Any] = []

                    try:
                        self._create_file('src', size * 'a')
                        await getattr(sftp, method)(
                            'src', 'dst', block_size=8192,
                            progress_handler=_report_progress)
                        self._check_file('src', 'dst')

                        if method != 'copy':
                            self.assertEqual(len(reports), (size // 8192) + 1)

                        self.assertEqual(reports[-1], size)
                    finally:
                        remove('src dst')

    @also_async
    @sftp_test
    async def test_copy_preserve(self, sftp):
        """Test copying a file with preserved attributes over SFTP"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src', mode=0o666, utime=(1, 2))
                    await getattr(sftp, method)('src', 'dst', preserve=True)
                    self._check_file('src', 'dst', preserve=True)
                finally:
                    remove('src dst')

    @unittest.skipIf(sys.platform == 'win32', 'skip lsetstat tests on Windows')
    @sftp_test
    async def test_copy_preserve_link(self, sftp):
        """Test copying a symlink with preserved attributes over SFTP"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('src')
                    os.mkdir('dst')
                    os.symlink('file', 'src/link')
                    os.utime('src/link', times=(1, 2), follow_symlinks=False)
                    await getattr(sftp, method)('src/link', 'dst',
                                                preserve=True,
                                                follow_symlinks=False)
                    self.assertEqual(os.lstat('dst/link').st_mtime, 2)
                finally:
                    remove('src dst')

    @unittest.skipIf(sys.platform == 'win32', 'skip lsetstat tests on Windows')
    def test_copy_preserve_link_unsupported(self):
        """Test preserving symlink attributes over SFTP without lsetstat"""

        @sftp_test
        async def _lsetstat_unsupported(self, sftp):
            """Try copying link attributes without lsetstat"""

            try:
                os.symlink('file', 'link1')
                os.utime('link1', times=(1, 2), follow_symlinks=False)
                await sftp.put('link1', 'link2', preserve=True,
                               follow_symlinks=False)
                self.assertNotEqual(int(os.lstat('link2').st_mtime), 2)
            finally:
                remove('link1 link2')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _lsetstat_unsupported(self)

    @also_async
    @sftp_test
    async def test_copy_recurse(self, sftp):
        """Test recursively copying a directory over SFTP"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('src')
                    self._create_file('src/file1')

                    if self._symlink_supported: # pragma: no branch
                        os.symlink('file1', 'src/file2')

                    await getattr(sftp, method)('src', 'dst', recurse=True)

                    self._check_file('src/file1', 'dst/file1')

                    if self._symlink_supported: # pragma: no branch
                        self._check_link('dst/file2', 'file1')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_copy_recurse_existing(self, sftp):
        """Test recursively copying over SFTP where target dir exists"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('src')
                    os.mkdir('dst')
                    os.mkdir('dst/src')
                    self._create_file('src/file1')

                    if self._symlink_supported: # pragma: no branch
                        os.symlink('file1', 'src/file2')

                    await getattr(sftp, method)('src', 'dst', recurse=True)

                    self._check_file('src/file1', 'dst/src/file1')

                    if self._symlink_supported: # pragma: no branch
                        self._check_link('dst/src/file2', 'file1')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_copy_follow_symlinks(self, sftp):
        """Test copying a file over SFTP while following symlinks"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src')
                    os.symlink('src', 'link')
                    await getattr(sftp, method)('link', 'dst',
                                                follow_symlinks=True)
                    self._check_file('src', 'dst')
                finally:
                    remove('src dst link')

    @sftp_test
    async def test_copy_recurse_follow_symlinks(self, sftp):
        """Test recursively copying over SFTP while following symlinks"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('src')
                    self._create_file('src/file1')
                    os.symlink('file1', 'src/file2')
                    await getattr(sftp, method)('src', 'dst', recurse=True,
                                                follow_symlinks=True)
                    self._check_file('src/file1', 'dst/file2')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_copy_invalid_name(self, sftp):
        """Test copying a file with an invalid name over SFTP"""

        for method in ('get', 'put', 'copy', 'mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                with self.assertRaises((OSError, SFTPNoSuchFile,
                                        SFTPFailure, UnicodeDecodeError)):
                    await getattr(sftp, method)(b'\xff')

    @sftp_test
    async def test_copy_recurse_depth_limit(self, sftp):
        """Test a reduced limit on nested directories in a recursive copy"""

        sftp_module = sys.modules['asyncssh.sftp']

        for method in ('get', 'put', 'copy', 'mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                errors: List[Any] = []

                try:
                    os.makedirs('src/d/d/d')
                    self._create_file('src/d/d/file')
                    self._create_file('src/file')

                    with patch.object(sftp_module, '_MAX_COPY_DIR_DEPTH', 4):
                        await getattr(sftp, method)('src', 'dst1',
                                                    recurse=True)

                    self.assertTrue(os.path.isdir('dst1/d/d/d'))

                    with patch.object(sftp_module, '_MAX_COPY_DIR_DEPTH', 3):
                        with self.assertRaises(SFTPFailure):
                            await getattr(sftp, method)('src', 'dst2',
                                                        recurse=True)

                        await getattr(sftp, method)(
                            'src', 'dst3', recurse=True,
                            error_handler=errors.append)

                    self.assertEqual([exc.srcpath for exc in errors],
                                     [b'src/d/d/d'])
                    self.assertFalse(os.path.exists('dst3/d/d/d'))
                    self._check_file('src/d/d/file', 'dst3/d/d/file')
                    self._check_file('src/file', 'dst3/file')
                finally:
                    remove('src dst1 dst2 dst3')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip deep directory test on Windows')
    @sftp_test
    async def test_copy_recurse_default_depth_limit(self, sftp):
        """Test the default limit on nested directories in a recursive copy"""

        for method in ('get', 'put', 'copy'):
            with self.subTest(method=method):
                try:
                    os.makedirs('src' + 127*'/d')

                    await getattr(sftp, method)('src', 'dst1', recurse=True)
                    self.assertTrue(os.path.isdir('dst1' + 127*'/d'))

                    os.mkdir('src' + 128*'/d')

                    with self.assertRaises(SFTPFailure):
                        await getattr(sftp, method)('src', 'dst2',
                                                    recurse=True)

                    self.assertFalse(os.path.exists('dst2' + 128*'/d'))
                finally:
                    remove('src dst1 dst2')

    @sftp_test
    async def test_copy_directory_no_recurse(self, sftp):
        """Test copying a directory over SFTP without recurse option"""

        for method in ('get', 'put', 'copy', 'mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('dir')
                    with self.assertRaises(SFTPFailure):
                        await getattr(sftp, method)('dir')
                finally:
                    remove('dir')

    @sftp_test_v6
    async def test_copy_directory_no_recurse_v6(self, sftp):
        """Test copying a directory over SFTPv6 without recurse option"""

        for method in ('get', 'put', 'copy', 'mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    os.mkdir('dir')
                    with self.assertRaises(SFTPFileIsADirectory):
                        await getattr(sftp, method)('dir')
                finally:
                    remove('dir')

    @sftp_test
    async def test_multiple_copy(self, sftp):
        """Test copying multiple files over SFTP"""

        for method in ('get', 'put', 'copy'):
            for seq in (list, tuple):
                with self.subTest(method=method):
                    try:
                        self._create_file('src1', 'xxx')
                        self._create_file('src2', 'yyy')
                        os.mkdir('dst')

                        await getattr(sftp, method)(seq(('src1', 'src2')),
                                                    'dst')

                        self._check_file('src1', 'dst/src1')
                        self._check_file('src2', 'dst/src2')
                    finally:
                        remove('src1 src2 dst')

    @sftp_test_v4
    async def test_multiple_copy_v4(self, sftp):
        """Test copying multiple files over SFTPv4"""

        for method in ('get', 'put', 'copy'):
            for seq in (list, tuple):
                with self.subTest(method=method):
                    try:
                        self._create_file('src1', 'xxx')
                        self._create_file('src2', 'yyy')
                        os.mkdir('dst')

                        await getattr(sftp, method)(seq(('src1', 'src2')),
                                                    'dst')

                        self._check_file('src1', 'dst/src1')
                        self._check_file('src2', 'dst/src2')
                    finally:
                        remove('src1 src2 dst')

    @sftp_test_v5
    async def test_multiple_copy_v5(self, sftp):
        """Test copying multiple files over SFTPv5"""

        for method in ('get', 'put', 'copy'):
            for seq in (list, tuple):
                with self.subTest(method=method):
                    try:
                        self._create_file('src1', 'xxx')
                        self._create_file('src2', 'yyy')
                        os.mkdir('dst')

                        await getattr(sftp, method)(seq(('src1', 'src2')),
                                                    'dst')

                        self._check_file('src1', 'dst/src1')
                        self._check_file('src2', 'dst/src2')
                    finally:
                        remove('src1 src2 dst')

    @sftp_test_v6
    async def test_multiple_copy_v6(self, sftp):
        """Test copying multiple files over SFTPv6"""

        for method in ('get', 'put', 'copy'):
            for seq in (list, tuple):
                with self.subTest(method=method):
                    try:
                        self._create_file('src1', 'xxx')
                        self._create_file('src2', 'yyy')
                        os.mkdir('dst')

                        await getattr(sftp, method)(seq(('src1', 'src2')),
                                                    'dst')

                        self._check_file('src1', 'dst/src1')
                        self._check_file('src2', 'dst/src2')
                    finally:
                        remove('src1 src2 dst')

    @sftp_test
    async def test_multiple_copy_glob(self, sftp):
        """Test copying multiple files via glob over SFTP"""

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1', 'xxx')
                    self._create_file('src2', 'yyy')
                    os.mkdir('dst')

                    await getattr(sftp, method)(['', 'src*'], 'dst')

                    self._check_file('src1', 'dst/src1')
                    self._check_file('src2', 'dst/src2')
                finally:
                    remove('src1 src2 dst')

    @sftp_test
    async def test_multiple_copy_bytes_path(self, sftp):
        """Test copying multiple files with byte string paths over SFTP"""

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1', 'xxx')
                    self._create_file('src2', 'yyy')
                    os.mkdir('dst')

                    await getattr(sftp, method)(b'src*', b'dst')

                    self._check_file('src1', 'dst/src1')
                    self._check_file('src2', 'dst/src2')
                finally:
                    remove('src1 src2 dst')

    @sftp_test
    async def test_multiple_copy_pathlib_path(self, sftp):
        """Test copying multiple files with pathlib paths over SFTP"""

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1', 'xxx')
                    self._create_file('src2', 'yyy')
                    os.mkdir('dst')

                    await getattr(sftp, method)(Path('src*'), Path('dst'))

                    self._check_file('src1', 'dst/src1')
                    self._check_file('src2', 'dst/src2')
                finally:
                    remove('src1 src2 dst')

    @sftp_test
    async def test_multiple_copy_target_not_dir(self, sftp):
        """Test copying multiple files over SFTP with non-directory target"""

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1')
                    self._create_file('src2')

                    with self.assertRaises(SFTPFailure):
                        await getattr(sftp, method)('src*', 'dst')
                finally:
                    remove('src')

    @sftp_test_v6
    async def test_multiple_copy_target_not_dir_v6(self, sftp):
        """Test copying multiple files over SFTP with non-directory target"""

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1')
                    self._create_file('src2')

                    with self.assertRaises(SFTPNotADirectory):
                        await getattr(sftp, method)('src*', 'dst')
                finally:
                    remove('src')

    @sftp_test
    async def test_multiple_copy_error_handler(self, sftp):
        """Test copying multiple files over SFTP with error handler"""

        def err_handler(exc):
            """Catch error for non-recursive copy of directory"""

            self.assertEqual(exc.reason, 'src2 is a directory')

        for method in ('mget', 'mput', 'mcopy'):
            with self.subTest(method=method):
                try:
                    self._create_file('src1')
                    os.mkdir('src2')
                    os.mkdir('dst')

                    await getattr(sftp, method)('src*', 'dst',
                                                error_handler=err_handler)

                    self._check_file('src1', 'dst/src1')
                finally:
                    remove('src1 src2 dst')

    def test_remote_copy_unsupported(self):
        """Test remote copy on a server which doesn't support it"""

        @sftp_test
        async def _test_remote_copy_unsupported(self, sftp):
            """Test remote copy not being supported"""

            try:
                self._create_file('src')

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.remote_copy('src', 'dst')
            finally:
                remove('src')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _test_remote_copy_unsupported(self)

    @sftp_test
    async def test_remote_copy_arguments(self, sftp):
        """Test remote copy arguments"""

        try:
            self._create_file('src', os.urandom(2*1024*1024))

            async with sftp.open('src', 'rb') as src:
                async with sftp.open('dst', 'wb') as dst:
                    await sftp.remote_copy(src, dst, 0, 1024*1024, 0)
                    await sftp.remote_copy(src, dst, 1024*1024, 0, 1024*1024)

            self._check_file('src', 'dst')
        finally:
            remove('src dst')

    @also_async
    @sftp_test
    async def test_remote_copy_closes_files(self, sftp):
        """Test remote copy closing files it opens"""

        async def _record_open(self, *args, **kwargs):
            """Record files opened"""

            file = await orig_open(self, *args, **kwargs)
            files.append(file)
            return file

        async def _failing_copy_data(*args):
            """Fail a copy"""

            # pylint: disable=unused-argument

            raise SFTPFailure('Copy failed')

        files: List[Any] = []
        orig_open = asyncssh.SFTPClient.open

        try:
            self._create_file('src')

            with patch.object(asyncssh.SFTPClient, 'open', _record_open):
                await sftp.remote_copy('src', 'dst')

                with self.assertRaises(SFTPNoSuchFile):
                    await sftp.remote_copy('src', 'nodir/dst')

                # pylint: disable=protected-access
                with patch.object(sftp._handler, 'copy_data',
                                  _failing_copy_data):
                    with self.assertRaises(SFTPFailure):
                        await sftp.remote_copy('src', 'dst')

            self.assertEqual(len(files), 5)

            for file in files:
                with self.assertRaises(ValueError):
                    await file.read()
        finally:
            remove('src dst')

    @sftp_test
    async def test_remote_copy_closed_file(self, sftp):
        """Test remote copy of a closed file"""

        try:
            self._create_file('file')

            async with sftp.open('file', 'rb') as f:
                await f.close()

                with self.assertRaises(ValueError):
                    await sftp.remote_copy(f, f)
        finally:
            remove('file')

    @sftp_test
    async def test_oversized_sftp_write(self, sftp):
        """Test an oversized write to a remote file"""

        try:
            async with sftp.open('file', 'wb', block_size=0) as f:
                with self.assertRaises(SFTPConnectionLost):
                    await f.write(8*1024*1024*b'\0')
        finally:
            remove('file')

    @sftp_test
    async def test_glob(self, sftp):
        """Test a glob pattern match over SFTP"""

        glob_tests = (
            ('file*',                    ['file1', 'filedir']),
            ('./file*',                  ['./file1', './filedir']),
            (b'file*',                   [b'file1', b'filedir']),
            (['file*'],                  ['file1', 'filedir']),
            (['', 'file*'],              ['file1', 'filedir']),
            (['file*/*2'],               ['filedir/file2', 'filedir/filedir2']),
            (['file*/*[3-9]'],           ['filedir/file3']),
            (['**/file[12]'],            ['file1', 'filedir/file2']),
            (['**/file*/'],              ['filedir/', 'filedir/filedir2/']),
            (['filedir/**'],             ['filedir', 'filedir/file2',
                                          'filedir/file3', 'filedir/filedir2',
                                          'filedir/filedir2/file4',
                                          'filedir/filedir2/file5']),
            ('filedir/file2',            ['filedir/file2']),
            ('./filedir/file2',          ['./filedir/file2']),
            ('filedir/file*',            ['filedir/file2', 'filedir/file3',
                                          'filedir/filedir2']),
            ('./filedir/file*',          ['./filedir/file2', './filedir/file3',
                                          './filedir/filedir2']),
            ('./filedir/filedir2/file*', ['./filedir/filedir2/file4',
                                          './filedir/filedir2/file5']),
            ('filedir/filedir2/file*',   ['filedir/filedir2/file4',
                                          'filedir/filedir2/file5']),
            ('./filedir/*/file4',        ['./filedir/filedir2/file4']),
            ('filedir/*/file4',          ['filedir/filedir2/file4']),
            ('./*/filedir2/file4',       ['./filedir/filedir2/file4']),
            ('*/filedir2/file4',         ['filedir/filedir2/file4']),
            ('*/filedir2/file*4',        ['filedir/filedir2/file4']),
            ('./filedir/filedir*/file*', ['./filedir/filedir2/file4',
                                          './filedir/filedir2/file5']),
            ('filedir/filedir*/file*',   ['filedir/filedir2/file4',
                                          'filedir/filedir2/file5']),
            ('./**/filedir2/file4',      ['./filedir/filedir2/file4']),
            ('**/filedir2/file4',        ['filedir/filedir2/file4']),
            (['file1', '**/file1'],      ['file1']))

        try:
            os.mkdir('filedir')
            self._create_file('file1')
            self._create_file('filedir/file2')
            self._create_file('filedir/file3')
            os.mkdir('filedir/filedir2')
            self._create_file('filedir/filedir2/file4')
            self._create_file('filedir/filedir2/file5')

            for pattern, matches in glob_tests:
                with self.subTest(pattern=pattern):
                    self.assertEqual(sorted(await sftp.glob(pattern)),
                                     matches)

            self.assertEqual((await sftp.glob([b'fil*1', 'fil*dir'])),
                             [b'file1', 'filedir'])

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.glob('FILE*')
        finally:
            remove('file1 filedir')

    @sftp_test
    async def test_glob_non_ascii(self, sftp):
        """Test glob patterns on names with multi-byte characters"""

        glob_tests = (
            ('?',          ['a', 'é']),
            ('caf?',       ['cafe', 'café']),
            (b'caf?',      [b'cafe', 'café'.encode()]),
            ('caf?.txt',   ['cafe.txt']),
            ('[é]',        ['é']),
            ('[é]*',       ['é']),
            ('[!é]',       ['a']),
            ('[à-ü]*',     ['ã.txt', 'é', 'ü.txt']),
            ('[à-ü]',      ['é']),
            ('*[é]',       ['café', 'é']),
            ('*é*',        ['café', 'é']))

        names = ('a', 'é', 'ü.txt', 'ã.txt', 'cafe', 'café', 'cafe.txt')

        try:
            for name in names:
                self._create_file(name)

            for pattern, matches in glob_tests:
                with self.subTest(pattern=pattern):
                    self.assertEqual(sorted(await sftp.glob(pattern)),
                                     matches)
        finally:
            remove(' '.join(names))

    @asynctest
    async def test_glob_path_encoding(self):
        """Test glob patterns use the configured path encoding"""

        # The UTF-8 encoding of these names is also valid in Latin-1 and
        # GBK, but with a different number of characters
        name = 'é'.encode()
        name2 = '日本'.encode()

        glob_tests = (
            ('utf-8',   '?',              ['é']),
            ('latin-1', '?',              None),
            ('latin-1', '??',             [name.decode('latin-1')]),
            ('gbk',     '???',            [name2.decode('gbk')]),
            ('gbk',     '??',             None),
            ('gbk',     '*[\u6e70]',      [name2.decode('gbk')]),
            (None,      b'?',             None),
            (None,      b'??',            [name]),
            (None,      b'[\xc3]*',       [name]))

        try:
            self._create_file('é')
            self._create_file('日本')

            async with self.connect() as conn:
                for encoding, pattern, matches in glob_tests:
                    with self.subTest(encoding=encoding, pattern=pattern):
                        async with conn.start_sftp_client(
                                path_encoding=encoding) as sftp:
                            if matches:
                                self.assertEqual(await sftp.glob(pattern),
                                                 matches)
                            else:
                                with self.assertRaises(SFTPNoSuchFile):
                                    await sftp.glob(pattern)
        finally:
            remove('é 日本')

    @asynctest
    async def test_mput_path_encoding(self):
        """Test local glob patterns don't use the remote path encoding"""

        for encoding in ('latin-1', None):
            with self.subTest(encoding=encoding):
                try:
                    self._create_file('café')
                    os.mkdir('dst')

                    async with self.connect() as conn:
                        async with conn.start_sftp_client(
                                path_encoding=encoding) as sftp:
                            await sftp.mput('caf?', b'dst')

                    self._check_file('café', 'dst/café')
                finally:
                    remove('café dst')

    @sftp_test
    async def test_mput_glob_skip_missing(self, sftp):
        """Test local glob patterns skip missing or inaccessible paths"""

        for pattern in ('src*/file', 'src*/fil*'):
            with self.subTest(pattern=pattern):
                try:
                    os.mkdir('src1')
                    os.mkdir('src2')
                    os.mkdir('src3')
                    self._create_file('src2/file')
                    os.chmod('src3', 0)
                    os.mkdir('dst')

                    await sftp.mput(pattern, 'dst')

                    self._check_file('src2/file', 'dst/file')
                finally:
                    os.chmod('src3', 0o700)
                    remove('src1 src2 src3 dst')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip directory permission tests on Windows')
    @sftp_test
    async def test_mput_glob_permission_error(self, sftp):
        """Test reporting of permission errors in local glob patterns"""

        try:
            os.mkdir('src1')
            os.mkdir('src2')
            os.mkdir('src3')
            self._create_file('src2/file')
            os.mkdir('dst')
            os.chmod('src1', 0)
            os.chmod('src3', 0)

            for pattern in ('src1/*', 'src[13]/*', 'src[13]/file',
                            ['src[13]/*', 'src1/*']):
                with self.subTest(pattern=pattern):
                    with self.assertRaises(PermissionError):
                        await sftp.mput(pattern, 'dst')

            for pattern, skipped in (
                    ('src1/*', [b'src1']),
                    (['src1/*', 'src1/*'], [b'src1', b'src1']),
                    ('src[12]/fil*', [b'src1']),
                    ('src[12]/file', [b'src1/file']),
                    ('src[12]/**/**/fil*', [b'src1'])):
                with self.subTest(pattern=pattern, skipped=skipped):
                    errors: List[Any] = []

                    await sftp.mput(pattern, 'dst',
                                    error_handler=errors.append)

                    self.assertTrue(all(isinstance(exc, PermissionError)
                                        for exc in errors))
                    self.assertEqual([exc.srcpath for exc in errors], skipped)

            self._check_file('src2/file', 'dst/file')
        finally:
            os.chmod('src1', 0o700)
            os.chmod('src3', 0o700)
            remove('src1 src2 src3 dst')

    @sftp_test
    async def test_put_missing_during_scan(self, sftp):
        """Test files which go missing while scanning a local directory"""

        for src, dstdir in (('src/*', 'dst'), ('src', 'dst/src')):
            for use_handler in (False, True):
                with self.subTest(src=src, use_handler=use_handler):
                    errors: List[Any] = []

                    try:
                        os.mkdir('src')
                        os.mkdir('dst')

                        for name in ('file1', 'file2', 'file3'):
                            self._create_file('src/' + name)

                        with patch_missing_file('file2'):
                            if not use_handler:
                                with self.assertRaises(FileNotFoundError):
                                    await sftp.mput(src, 'dst', recurse=True)

                                continue

                            await sftp.mput(src, 'dst', recurse=True,
                                            error_handler=errors.append)

                        self.assertEqual(sorted(os.listdir(dstdir)),
                                         ['file1', 'file3'])
                        self.assertEqual([exc.srcpath for exc in errors],
                                         [b'src/file2'])
                        self.assertIsInstance(errors[0], FileNotFoundError)

                        if src == 'src':
                            self.assertEqual(errors[0].dstpath,
                                             b'dst/src/file2')
                    finally:
                        remove('src dst')

    @sftp_test
    async def test_mput_glob_missing_directory(self, sftp):
        """Test a directory which goes missing before it can be scanned"""

        errors: List[Any] = []

        try:
            os.mkdir('src')
            os.mkdir('dst')

            with patch.object(os, 'scandir', side_effect=FileNotFoundError(
                    errno.ENOENT, os.strerror(errno.ENOENT))):
                with self.assertRaises(FileNotFoundError):
                    await sftp.mput('src/*', 'dst')

                await sftp.mput('src/*', 'dst', error_handler=errors.append)

            self.assertEqual([type(exc) for exc in errors],
                             [FileNotFoundError, SFTPNoSuchFile])
        finally:
            remove('src dst')

    @sftp_test
    async def test_server_missing_during_scan(self, sftp):
        """Test files which go missing while the server scans a directory"""

        try:
            os.mkdir('dir')

            for name in ('file1', 'file2', 'file3'):
                self._create_file('dir/' + name)

            with patch_missing_file('file2'):
                self.assertEqual(sorted(await sftp.glob('dir/*')),
                                 ['dir/file1', 'dir/file3'])
        finally:
            remove('dir')

    @sftp_test
    async def test_glob_exact_symlink(self, sftp):
        """Test symlinks matched by an exact name after a wildcard"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for func in (sftp.mget, sftp.mput, sftp.mcopy):
            for name, follow, copied, error in (
                    ('filelink', False, 'link', None),
                    ('filelink', True,  'file', None),
                    ('dirlink',  False, 'link', None),
                    ('dirlink',  True,  'dir',  None),
                    ('badlink',  False, 'link', None),
                    ('badlink',  True,  None,   (FileNotFoundError,
                                                 SFTPNoSuchFile))):
                with self.subTest(func=func.__name__, name=name,
                                  follow=follow):
                    errors: List[Any] = []

                    try:
                        os.makedirs('src1/dir')
                        os.mkdir('dst')
                        self._create_file('src1/file')
                        os.symlink('file', 'src1/filelink')
                        os.symlink('dir', 'src1/dirlink',
                                   target_is_directory=True)
                        os.symlink('bad', 'src1/badlink')

                        await func('src*/' + name, 'dst', recurse=True,
                                   follow_symlinks=follow,
                                   error_handler=errors.append)

                        path = 'dst/' + name

                        self.assertEqual(os.path.islink(path),
                                         copied == 'link')
                        self.assertEqual(os.path.lexists(path), bool(copied))

                        if copied == 'dir':
                            self.assertTrue(os.path.isdir(path))

                        self.assertEqual(len(errors), 1 if error else 0)

                        if error:
                            self.assertIsInstance(errors[0], error)
                            self.assertEqual(errors[0].srcpath,
                                             b'src1/' + name.encode())
                    finally:
                        remove('src1 dst')

    @sftp_test
    async def test_glob_exact_symlink_attrs(self, sftp):
        """Test attributes of symlinks matched by an exact name"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('src1/dir')
            self._create_file('src1/dir/file')
            os.symlink('dir', 'src1/link', target_is_directory=True)

            for pattern, filetype in (
                    ('src*/link',      FILEXFER_TYPE_SYMLINK),
                    ('src*/link/',     FILEXFER_TYPE_DIRECTORY),
                    ('src*/link/fil*', FILEXFER_TYPE_REGULAR),
                    ('src1/link',      FILEXFER_TYPE_DIRECTORY)):
                with self.subTest(pattern=pattern):
                    matches = await sftp.glob_sftpname(pattern)

                    self.assertEqual([name.attrs.type for name in matches],
                                     [filetype])
        finally:
            remove('src1')

    @sftp_test
    async def test_glob_errors(self, sftp):
        """Test glob pattern match errors over SFTP"""

        _glob_errors = (
            'file*',
            'dir/file1/*',
            'dir*/file1/*',
            'dir/dir1/*')

        try:
            os.mkdir('dir')
            self._create_file('dir/file1')
            os.mkdir('dir/dir1')
            os.chmod('dir/dir1', 0)

            for pattern in _glob_errors:
                with self.subTest(pattern=pattern):
                    with self.assertRaises(SFTPNoSuchFile):
                        await sftp.glob(pattern)
        finally:
            os.chmod('dir/dir1', 0o700)
            remove('dir')

    @sftp_test_v4
    async def test_glob_error_v4(self, sftp):
        """Test a glob pattern match error over SFTP"""

        with self.assertRaises(SFTPNoSuchPath):
            await sftp.glob('file*')

    @sftp_test
    async def test_glob_error_handler(self, sftp):
        """Test a glob pattern match with error handler over SFTP"""

        def err_handler(exc):
            """Catch error for nonexistent file1"""

            self.assertEqual(exc.reason, 'No matches found')

        try:
            self._create_file('file2')

            self.assertEqual((await sftp.glob(['file1*', 'file2*'],
                                              error_handler=err_handler)),
                             ['file2'])
        finally:
            remove('file2')

    @sftp_test
    async def test_glob_depth_limit(self, sftp):
        """Test a reduced limit on the depth of a glob pattern match"""

        sftp_module = sys.modules['asyncssh.sftp']
        errors: List[Any] = []

        try:
            os.makedirs('src/d/d')
            self._create_file('src/file')
            self._create_file('file2')

            with patch.object(sftp_module, '_MAX_GLOB_DEPTH', 2):
                self.assertEqual(sorted(await sftp.glob('src/**')),
                                 ['src', 'src/d', 'src/d/d', 'src/file'])

            with patch.object(sftp_module, '_MAX_GLOB_DEPTH', 1):
                for pattern in ('src/**', 'src/*/*/*', 'src/**/**/**'):
                    with self.subTest(pattern=pattern):
                        with self.assertRaises(SFTPFailure):
                            await sftp.glob(pattern)

                self.assertEqual(await sftp.glob(['src/**/d/**', 'file2'],
                                                 error_handler=errors.append),
                                 ['file2'])

            self.assertEqual([exc.srcpath for exc in errors],
                             [b'src/**/d/**'])
        finally:
            remove('src file2')

    @also_async
    @sftp_test
    async def test_stat(self, sftp):
        """Test getting attributes on a file"""

        try:
            os.mkdir('dir')
            self._create_file('file')

            if self._symlink_supported: # pragma: no branch
                os.symlink('bad', 'badlink')
                os.symlink('dir', 'dirlink')
                os.symlink('file', 'filelink')

            self._check_stat((await sftp.stat('dir')), os.stat('dir'))
            self._check_stat((await sftp.stat('file')), os.stat('file'))

            if self._symlink_supported: # pragma: no branch
                self._check_stat((await sftp.stat('dirlink')),
                                 os.stat('dir'))
                self._check_stat((await sftp.stat('filelink')),
                                 os.stat('file'))

                with self.assertRaises(SFTPNoSuchFile):
                    await sftp.stat('badlink')

            self.assertTrue(await sftp.isdir('dir'))
            self.assertFalse(await sftp.isdir('file'))

            if self._symlink_supported: # pragma: no branch
                self.assertFalse(await sftp.isdir('badlink'))
                self.assertTrue(await sftp.isdir('dirlink'))
                self.assertFalse(await sftp.isdir('filelink'))

            self.assertFalse(await sftp.isfile('dir'))
            self.assertTrue(await sftp.isfile('file'))

            if self._symlink_supported: # pragma: no branch
                self.assertFalse(await sftp.isfile('badlink'))
                self.assertFalse(await sftp.isfile('dirlink'))
                self.assertTrue(await sftp.isfile('filelink'))

            self.assertFalse(await sftp.islink('dir'))
            self.assertFalse(await sftp.islink('file'))

            if self._symlink_supported: # pragma: no branch
                self.assertTrue(await sftp.islink('badlink'))
                self.assertTrue(await sftp.islink('dirlink'))
                self.assertTrue(await sftp.islink('filelink'))
        finally:
            remove('dir file badlink dirlink filelink')

    @also_async
    @sftp_test
    async def test_lstat(self, sftp):
        """Test getting attributes on a link"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('file', 'link')
            self._check_stat((await sftp.lstat('link')), os.lstat('link'))
        finally:
            remove('link')

    @sftp_test_v4
    async def test_lstat_v4(self, sftp):
        """Test getting attributes on a link with SFTPv4"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('file', 'link')
            self._check_stat_v4((await sftp.lstat('link')), os.lstat('link'))
        finally:
            remove('link')

    @sftp_test_v6
    async def test_lstat_v6(self, sftp):
        """Test getting attributes on a link with SFTPv6"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('file', 'link')
            self._check_stat_v4((await sftp.lstat('link')), os.lstat('link'))
        finally:
            remove('link')

    @sftp_test
    async def test_lstat_via_stat(self, sftp):
        """Test getting attributes on a link by disabling follow_symlinks"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('file', 'link')
            self._check_stat((await sftp.stat('link', follow_symlinks=False)),
                             os.lstat('link'))
        finally:
            remove('link')

    @also_async
    @sftp_test
    async def test_setstat(self, sftp):
        """Test setting attributes on a file"""

        try:
            self._create_file('file')
            await sftp.setstat('file', SFTPAttrs(permissions=0o666))
            self.assertEqual(stat.S_IMODE(os.stat('file').st_mode), 0o666)

            with self.assertRaises(ValueError):
                await sftp.setstat('file', SFTPAttrs(owner='root',
                                                     group='wheel'))
        finally:
            remove('file')

    @sftp_test_v4
    async def test_setstat_v4(self, sftp):
        """Test setting attributes on a file"""

        try:
            self._create_file('file')

            await sftp.setstat('file', SFTPAttrs(atime=1))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 1)

            await sftp.setstat('file', SFTPAttrs(mtime=2))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_mtime, 2)
        finally:
            remove('file')

    @unittest.skipIf(sys.platform == 'win32', 'skip uid/gid tests on Windows')
    @sftp_test_v6
    async def test_setstat_invalid_owner_group_v6(self, sftp):
        """Test setting invalid owner/group on a file"""

        try:
            self._create_file('file')

            with patch('pwd.getpwuid', _getpwuid_error):
                with self.assertRaises(SFTPOwnerInvalid):
                    await sftp.setstat('file', SFTPAttrs(owner='xxx',
                                                         group='0'))

            with patch('grp.getgrgid', _getgrgid_error):
                with self.assertRaises(SFTPGroupInvalid):
                    await sftp.setstat('file', SFTPAttrs(owner='0',
                                                         group='yyy'))
        finally:
            remove('file')

    @also_async
    @unittest.skipIf(sys.platform == 'win32', 'skip lsetstat tests on Windows')
    @sftp_test
    async def test_lsetstat(self, sftp):
        """Test setting attributes on a link"""

        try:
            os.symlink('file', 'link')

            await sftp.setstat('link', SFTPAttrs(atime=1, mtime=2),
                               follow_symlinks=False)

            stat_result = os.lstat('link')
            self.assertEqual(stat_result.st_atime, 1)
            self.assertEqual(stat_result.st_mtime, 2)
        finally:
            remove('link')

    @unittest.skipIf(sys.platform == 'win32', 'skip lsetstat tests on Windows')
    @sftp_test_v4
    async def test_lsetstat_v4(self, sftp):
        """Test setting attributes on a link"""

        try:
            os.symlink('file', 'link')

            await sftp.setstat('link', SFTPAttrs(atime=1),
                               follow_symlinks=False)

            self.assertEqual(os.lstat('link').st_atime, 1)

            await sftp.setstat('link', SFTPAttrs(mtime=2),
                               follow_symlinks=False)

            self.assertEqual(os.lstat('link').st_mtime, 2)
        finally:
            remove('link')

    @unittest.skipIf(sys.platform == 'win32', 'skip lsetstat tests on Windows')
    @sftp_test_v6
    async def test_lsetstat_v6(self, sftp):
        """Test setting attributes on a link"""

        try:
            os.symlink('file', 'link')

            await sftp.setstat('link', SFTPAttrs(atime=1),
                               follow_symlinks=False)

            self.assertEqual(os.lstat('link').st_atime, 1)

            await sftp.setstat('link', SFTPAttrs(mtime=2),
                               follow_symlinks=False)

            self.assertEqual(os.lstat('link').st_mtime, 2)
        finally:
            remove('link')

    @also_async
    @unittest.skipIf(sys.platform == 'win32', 'skip statvfs tests on Windows')
    @sftp_test
    async def test_statvfs(self, sftp):
        """Test getting attributes on a filesystem

           We can't compare the values returned by a live statvfs call since
           they can change at any time. See the separate _TestSFTPStatVFS
           class for a more complete test, but this is left in for code
           coverage purposes.

        """

        self.assertIsInstance((await sftp.statvfs('.')), SFTPVFSAttrs)

    @sftp_test
    async def test_truncate(self, sftp):
        """Test truncating a file"""

        try:
            self._create_file('file', '01234567890123456789')

            await sftp.truncate('file', 10)
            self.assertEqual((await sftp.getsize('file')), 10)

            with open('file') as localf:
                self.assertEqual(localf.read(), '0123456789')
        finally:
            remove('file')

    @sftp_test
    async def test_truncate_extend(self, sftp):
        """Test extending a file with a hole"""

        try:
            self._create_file('file', 'data')
            self._create_trailing_hole('expected', 'data')

            await sftp.truncate('file', 32*1024*1024)
            self._check_file('file', 'expected')
            await self._check_sparse_file('file', 'expected')
        finally:
            remove('file expected')

    @unittest.skipIf(sys.platform == 'win32', 'skip chown tests on Windows')
    @sftp_test
    async def test_chown(self, sftp):
        """Test changing ownership of a file

           We can't change to a different user/group here if we're not
           root, so just change to the same user/group. See the separate
           _TestSFTPChown class for a more complete test, but this is
           left in for code coverage purposes.

        """

        try:
            self._create_file('file')
            stat_result = os.stat('file')

            await sftp.chown('file', stat_result.st_uid, stat_result.st_gid)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)
        finally:
            remove('file')

    @unittest.skipIf(sys.platform == 'win32', 'skip chown tests on Windows')
    @sftp_test_v4
    async def test_chown_v4(self, sftp):
        """Test changing ownership of a file

           We can't change to a different user/group here if we're not
           root, so just change to the same user/group. See the separate
           _TestSFTPChown class for a more complete test, but this is
           left in for code coverage purposes.

        """

        try:
            self._create_file('file')
            stat_result = os.stat('file')

            owner = lookup_user(stat_result.st_uid)
            group = lookup_group(stat_result.st_gid)

            await sftp.chown('file', owner, group)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await sftp.chown('file', str(stat_result.st_uid), group)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await sftp.chown('file', owner, str(stat_result.st_gid))

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await sftp.chown('file', str(stat_result.st_uid), group)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await sftp.chown('file', owner, str(stat_result.st_gid))

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)
        finally:
            remove('file')

    @also_async
    @unittest.skipIf(sys.platform == 'win32', 'skip chmod tests on Windows')
    @sftp_test
    async def test_chmod(self, sftp):
        """Test changing permissions on a file"""

        try:
            self._create_file('file')
            await sftp.chmod('file', 0o4321)
            self.assertEqual(stat.S_IMODE(os.stat('file').st_mode), 0o4321)
        finally:
            remove('file')

    @sftp_test
    async def test_utime(self, sftp):
        """Test changing access and modify times on a file"""

        try:
            self._create_file('file')

            await sftp.utime('file')
            await sftp.utime('file', (1, 2))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 1)
            self.assertEqual(stat_result.st_mtime, 2)
            self.assertEqual((await sftp.getatime('file')), 1)
            self.assertEqual((await sftp.getmtime('file')), 2)
        finally:
            remove('file')

    @sftp_test
    async def test_stat_before_1970(self, sftp):
        """Test getting attributes on a file modified before 1970"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file')
            os.utime('dir/file', (-86400, -86400))

            attrs = await sftp.stat('dir/file')
            self.assertEqual(attrs.mtime, 0)

            names = [name.filename for name in await sftp.readdir('dir')]
            self.assertIn('file', names)
        finally:
            remove('dir')

    @sftp_test_v4
    async def test_stat_before_1970_v4(self, sftp):
        """Test getting attributes on a file modified before 1970, SFTPv4"""

        try:
            self._create_file('file')
            os.utime('file', ns=(-1500000000, -86400000000000))

            self.assertEqual((await sftp.getatime('file')), -1.5)
            self.assertEqual((await sftp.getatime_ns('file')), -1500000000)
            self.assertEqual((await sftp.getmtime('file')), -86400)
        finally:
            remove('file')

    @sftp_test
    async def test_utime_before_1970(self, sftp):
        """Test setting times outside the SFTPv3 range"""

        try:
            self._create_file('file')

            await sftp.utime('file', (-1, 2**33))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 0)
            self.assertEqual(stat_result.st_mtime, 2**32 - 1)
        finally:
            remove('file')

    @sftp_test_v4
    async def test_utime_before_1970_v4(self, sftp):
        """Test setting times before 1970 with SFTPv4"""

        try:
            self._create_file('file')

            await sftp.utime('file', (-1.5, -2.25))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime_ns, -1500000000)
            self.assertEqual(stat_result.st_mtime_ns, -2250000000)

            await sftp.utime('file', ns=(-3500000000, -86400000000000))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime_ns, -3500000000)
            self.assertEqual(stat_result.st_mtime_ns, -86400000000000)
        finally:
            remove('file')

    @sftp_test_v4
    async def test_utime_v4(self, sftp):
        """Test changing access and modify times on a file with SFTPv4"""

        try:
            self._create_file('file')

            await sftp.utime('file')
            await sftp.utime('file', (1.0, 2.25))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 1.0)
            self.assertEqual(stat_result.st_atime_ns, 1000000000)
            self.assertEqual(stat_result.st_mtime, 2.25)
            self.assertEqual(stat_result.st_mtime_ns, 2250000000)
            self.assertEqual((await sftp.getatime('file')), 1.0)
            self.assertEqual((await sftp.getatime_ns('file')), 1000000000)
            self.assertIsNotNone(await sftp.getcrtime('file'))
            self.assertIsNotNone(await sftp.getcrtime_ns('file'))
            self.assertEqual((await sftp.getmtime('file')), 2.25)
            self.assertEqual((await sftp.getmtime_ns('file')), 2250000000)

            await sftp.utime('file', ns=(3500000000, 4750000000))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 3.5)
            self.assertEqual(stat_result.st_atime_ns, 3500000000)
            self.assertEqual(stat_result.st_mtime, 4.75)
            self.assertEqual(stat_result.st_mtime_ns, 4750000000)
            self.assertEqual((await sftp.getatime('file')), 3.5)
            self.assertEqual((await sftp.getatime_ns('file')), 3500000000)
            self.assertIsNotNone(await sftp.getcrtime('file'))
            self.assertIsNotNone(await sftp.getcrtime_ns('file'))
            self.assertEqual((await sftp.getmtime('file')), 4.75)
            self.assertEqual((await sftp.getmtime_ns('file')), 4750000000)
        finally:
            remove('file')

    @also_async
    @sftp_test
    async def test_exists(self, sftp):
        """Test checking whether a file exists"""

        try:
            self._create_file('file1')

            self.assertTrue(await sftp.exists('file1'))
            self.assertFalse(await sftp.exists('file2'))
        finally:
            remove('file1')

    @sftp_test
    async def test_lexists(self, sftp):
        """Test checking whether a link exists"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('file', 'link1')

            self.assertTrue(await sftp.lexists('link1'))
            self.assertFalse(await sftp.lexists('link2'))
        finally:
            remove('link1')

    @also_async
    @sftp_test
    async def test_remove(self, sftp):
        """Test removing a file"""

        try:
            self._create_file('file')
            await sftp.remove('file')

            with self.assertRaises(FileNotFoundError):
                os.stat('file')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.remove('file')
        finally:
            remove('file')

    @sftp_test
    async def test_unlink(self, sftp):
        """Test unlinking a file"""

        try:
            self._create_file('file')
            await sftp.unlink('file')

            with self.assertRaises(FileNotFoundError):
                os.stat('file')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.unlink('file')
        finally:
            remove('file')

    @also_async
    @sftp_test
    async def test_rename(self, sftp):
        """Test renaming a file"""

        try:
            self._create_file('file1', 'xxx')
            self._create_file('file2', 'yyy')

            with self.assertRaises(SFTPFailure):
                await sftp.rename('file1', 'file2')

            await sftp.rename('file1', 'file3')

            with open('file3') as localf:
                self.assertEqual(localf.read(), 'xxx')

            await sftp.rename('file2', 'file3', FXR_OVERWRITE)

            with open('file3') as localf:
                self.assertEqual(localf.read(), 'yyy')
        finally:
            remove('file1 file2 file3')

    @sftp_test_v6
    async def test_rename_v6(self, sftp):
        """Test renaming a file with SFTPv6"""

        try:
            self._create_file('file1', 'xxx')
            self._create_file('file2', 'yyy')

            with self.assertRaises(SFTPFileAlreadyExists):
                await sftp.rename('file1', 'file2')

            await sftp.rename('file1', 'file3')

            with open('file3') as localf:
                self.assertEqual(localf.read(), 'xxx')

            await sftp.rename('file2', 'file3', FXR_OVERWRITE)

            with open('file3') as localf:
                self.assertEqual(localf.read(), 'yyy')
        finally:
            remove('file1 file2 file3')

    @also_async
    @sftp_test
    async def test_posix_rename(self, sftp):
        """Test renaming a file that replaces a target file"""

        try:
            self._create_file('file1', 'xxx')
            self._create_file('file2', 'yyy')

            await sftp.posix_rename('file1', 'file2')

            with open('file2') as localf:
                self.assertEqual(localf.read(), 'xxx')
        finally:
            remove('file1 file2')

    @sftp_test_v6
    async def test_posix_rename_v6(self, sftp):
        """Test renaming a file that replaces a target file"""

        try:
            self._create_file('file1', 'xxx')
            self._create_file('file2', 'yyy')

            await sftp.posix_rename('file1', 'file2')

            with open('file2') as localf:
                self.assertEqual(localf.read(), 'xxx')
        finally:
            remove('file1 file2')

    @also_async
    @sftp_test
    async def test_listdir(self, sftp):
        """Test listing files in a directory"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file1')
            self._create_file('dir/file2')
            self.assertEqual(sorted(await sftp.listdir('dir')),
                             ['.', '..', 'file1', 'file2'])
        finally:
            remove('dir')

    @also_async
    @sftp_test_v4
    async def test_listdir_v4(self, sftp):
        """Test listing files in a directory with SFTPv4"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file1')
            self._create_file('dir/file2')
            self.assertEqual(sorted(await sftp.listdir('dir')),
                             ['.', '..', 'file1', 'file2'])
        finally:
            remove('dir')

    @sftp_test
    async def test_readdir_name_types(self, sftp):
        """Test file and long name types when reading a directory"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file1')

            for name in await sftp.readdir('dir'):
                self.assertIsInstance(name.filename, str)
                self.assertIsInstance(name.longname, str)
                self.assertTrue(name.longname.endswith(name.filename))

            for name in await sftp.readdir(b'dir'):
                self.assertIsInstance(name.filename, bytes)
                self.assertIsInstance(name.longname, bytes)
                self.assertTrue(name.longname.endswith(name.filename))
        finally:
            remove('dir')

    @sftp_test_v4
    async def test_readdir_name_types_v4(self, sftp):
        """Test file and long name types when reading a directory"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file1')

            for name in await sftp.readdir('dir'):
                self.assertIsInstance(name.filename, str)
                self.assertEqual(name.longname, '')

            for name in await sftp.readdir(b'dir'):
                self.assertIsInstance(name.filename, bytes)
                self.assertEqual(name.longname, b'')
        finally:
            remove('dir')

    @sftp_test_v4
    async def test_listdir_error_v4(self, sftp):
        """Test error while listing contents of a directory"""

        orig_readdir = asyncssh.sftp.SFTPClientHandler.readdir

        async def _readdir_error(self, handle):
            """Return an error on an SFTP readdir request"""

            # pylint: disable=unused-argument

            return await orig_readdir(self, b'\xff\xff\xff\xff')

        try:
            os.mkdir('dir')

            with patch('asyncssh.sftp.SFTPClientHandler.readdir',
                       _readdir_error):
                with self.assertRaises(SFTPInvalidHandle):
                    await sftp.listdir('dir')
        finally:
            remove('dir')

    @also_async
    @sftp_test
    async def test_mkdir(self, sftp):
        """Test creating a directory"""

        try:
            await sftp.mkdir('dir')
            self.assertTrue(os.path.isdir('dir'))
        finally:
            remove('dir')

    @also_async
    @sftp_test
    async def test_rmdir(self, sftp):
        """Test removing a directory"""

        try:
            os.mkdir('dir')
            await sftp.rmdir('dir')

            with self.assertRaises(FileNotFoundError):
                os.stat('dir')
        finally:
            remove('dir')

    @sftp_test_v6
    async def test_rmdir_not_empty_v6(self, sftp):
        """Test rmdir on a non-empty directory"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file')

            with self.assertRaises(SFTPDirNotEmpty):
                await sftp.rmdir('dir')
        finally:
            remove('dir')

    @sftp_test_v6
    async def test_open_file_dir_v6(self, sftp):
        """Test open on a directory"""

        try:
            os.mkdir('dir')

            with self.assertRaises((SFTPPermissionDenied,
                                    SFTPFileIsADirectory)):
                await sftp.open('dir')
        finally:
            remove('dir')

    @sftp_test
    async def test_rmtree(self, sftp):
        """Test removing a directory tree"""

        try:
            os.mkdir('dir')
            os.mkdir('dir/dir1')
            os.mkdir('dir/dir1/dir2')
            os.mkdir('dir/dir3')
            self._create_file('dir/file1')
            self._create_file('dir/file2')
            self._create_file('dir/dir1/file3')
            await sftp.rmtree('dir')

            with self.assertRaises(FileNotFoundError):
                os.stat('dir')
        finally:
            remove('dir')

    @sftp_test
    async def test_rmtree_non_existent(self, sftp):
        """Test passing a non-existent directory to rmtree"""

        with self.assertRaises(SFTPNoSuchFile):
            await sftp.rmtree('xxx')

    @sftp_test
    async def test_rmtree_ignore_errors(self, sftp):
        """Test ignoring errors in rmtree"""

        await sftp.rmtree('xxx', ignore_errors=True)

    @sftp_test
    async def test_rmtree_onerror(self, sftp):
        """Test onerror callback in rmtree"""

        def _error_handler(*args):
            errors.append(args)

        errors: List[Any] = []

        await sftp.rmtree('xxx', onerror=_error_handler)

        self.assertEqual(errors[0][0], sftp.scandir)
        self.assertEqual(errors[0][1], b'xxx')
        self.assertEqual(errors[0][2][0], SFTPNoSuchFile)

    @sftp_test
    async def test_rmtree_depth_limit(self, sftp):
        """Test a reduced limit on nested directories in rmtree"""

        def _error_handler(*args):
            errors.append(args)

        sftp_module = sys.modules['asyncssh.sftp']
        errors: List[Any] = []

        try:
            os.makedirs('dir/d/d')
            self._create_file('dir/file')

            with patch.object(sftp_module, '_MAX_RMTREE_DEPTH', 2):
                with self.assertRaises(SFTPFailure):
                    await sftp.rmtree('dir')

                self.assertTrue(os.path.isdir('dir/d/d'))

                # The directory which is too deep is empty here, so it is
                # still removed when the error is handled
                await sftp.rmtree('dir', onerror=_error_handler)

            self.assertEqual([(args[0], args[1], args[2][0])
                              for args in errors],
                             [(sftp.scandir, b'dir/d/d', SFTPFailure)])
            self.assertFalse(os.path.exists('dir'))

            os.makedirs('dir/d/d')

            with patch.object(sftp_module, '_MAX_RMTREE_DEPTH', 3):
                await sftp.rmtree('dir')

            self.assertFalse(os.path.exists('dir'))
        finally:
            remove('dir')

    @sftp_test
    async def test_rmtree_file(self, sftp):
        """Test passing a file to rmtree"""

        try:
            self._create_file('file')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.rmtree('file')
        finally:
            remove('file')

    @sftp_test
    async def test_rmtree_symlink(self, sftp):
        """Test passing a symlink to rmtree"""

        try:
            os.mkdir('dir')
            os.symlink('dir', 'link')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.rmtree('link')
        finally:
            remove('dir link')

    @sftp_test
    async def test_rmtree_symlink_onerror(self, sftp):
        """Test passing a symlink to rmtree with onerror callback"""

        def _error_handler(*args):
            errors.append(args)

        errors: List[Any] = []

        try:
            os.mkdir('dir')
            os.symlink('dir', 'link')

            await sftp.rmtree('link', onerror=_error_handler)

            self.assertEqual(errors[0][0], sftp.islink)
            self.assertEqual(errors[0][1], b'link')
            self.assertEqual(errors[0][2][0], SFTPNoSuchFile)
        finally:
            remove('dir link')

    @sftp_test
    async def test_rmtree_rmdir_failure(self, sftp):
        """Test rmdir failing in rmtree"""

        try:
            os.mkdir('dir')
            os.mkdir('dir/subdir')
            os.chmod('dir', 0o555)

            with self.assertRaises(SFTPPermissionDenied):
                await sftp.rmtree('dir')
        finally:
            os.chmod('dir', 0o755)
            remove('dir')

    @sftp_test
    async def test_rmtree_unlink_failure(self, sftp):
        """Test unlink failing in rmtree"""

        try:
            os.mkdir('dir')
            self._create_file('dir/file')
            os.chmod('dir', 0o555)

            with self.assertRaises(SFTPPermissionDenied):
                await sftp.rmtree('dir')
        finally:
            os.chmod('dir', 0o755)
            remove('dir')

    @also_async
    @unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
    @asynctest
    async def test_open_pipe(self):
        """Test opening a named pipe on the server"""

        try:
            make_pipe('pipe')

            async with self.connect() as conn:
                for version in (3, 6):
                    async with conn.start_sftp_client(
                            sftp_version=version) as sftp:
                        for mode in ('rb', 'wb', 'ab', 'r+b'):
                            with self.subTest(version=version, mode=mode):
                                with self.assertRaisesRegex(SFTPFailure,
                                                            'named pipes'):
                                    await sftp.open('pipe', mode)
        finally:
            remove('pipe')

    @unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
    @sftp_test
    async def test_copy_pipe(self, sftp):
        """Test copying from and to a named pipe"""

        try:
            self._create_file('file')
            make_pipe('pipe')

            for method in (sftp.get, sftp.put):
                for src, dst in (('pipe', 'dst'), ('file', 'pipe')):
                    with self.subTest(method=method.__name__, src=src):
                        with self.assertRaisesRegex(SFTPFailure,
                                                    'named pipes'):
                            await method(src, dst)
        finally:
            remove('file pipe dst')

    @unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
    def test_open_replaced_by_pipe(self):
        """Test a file being replaced by a named pipe before it is opened"""

        try:
            self._create_file('file')
            make_pipe('pipe')

            with patch('os.stat', return_value=os.stat('file')):
                with self.assertRaisesRegex(SFTPFailure, 'named pipes'):
                    _open_file('pipe', os.O_RDONLY)
        finally:
            remove('file pipe')

    @unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
    def test_open_blocking(self):
        """Test only files opened for writing are left in blocking mode"""

        try:
            self._create_file('file')

            for flags, blocking in ((os.O_RDONLY, False), (os.O_WRONLY, True),
                                    (os.O_RDWR, True)):
                with self.subTest(flags=flags):
                    fd = _open_file('file', flags)

                    try:
                        self.assertEqual(os.get_blocking(fd), blocking)
                    finally:
                        os.close(fd)
        finally:
            remove('file')

    @sftp_test
    async def test_readlink(self, sftp):
        """Test reading a symlink"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('/file', 'link')
            self.assertEqual((await sftp.readlink('link')), '/file')
            self.assertEqual((await sftp.readlink(b'link')), b'/file')
        finally:
            remove('link')

    @sftp_test_v6
    async def test_readlink_v6(self, sftp):
        """Test reading a symlink with SFTPv6"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.symlink('/file', 'link')
            self.assertEqual((await sftp.readlink('link')), '/file')
            self.assertEqual((await sftp.readlink(b'link')), b'/file')
        finally:
            remove('link')

    @sftp_test
    async def test_readlink_decode_error(self, sftp):
        """Test unicode decode error while reading a symlink"""

        async def _readlink_error(self, path):
            """Return invalid unicode on an SFTP readlink request"""

            # pylint: disable=unused-argument

            return [SFTPName(b'\xff')], False

        with patch('asyncssh.sftp.SFTPClientHandler.readlink',
                   _readlink_error):
            with self.assertRaises(SFTPBadMessage):
                await sftp.readlink('link')

    @also_async
    @sftp_test
    async def test_symlink(self, sftp):
        """Test creating a symlink"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            await sftp.symlink('file', 'link')
            self._check_link('link', 'file')

            with self.assertRaises(SFTPFailure):
                await sftp.symlink('file', 'link')
        finally:
            remove('file link')

    @sftp_test
    async def test_symlink_target_unchanged(self, sftp):
        """Test a symlink target is stored as given when there is no root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('dir1')
            os.mkdir('dir2')
            os.symlink(os.path.join('..', 'dir1'), os.path.join('dir2', 'sub'))

            # This target goes through a symlinked directory, so it would
            # be rewritten if it were being resolved and made relative
            await sftp.symlink('sub/file', 'dir2/link')

            self.assertEqual(os.path.normpath(os.readlink('dir2/link')),
                             os.path.normpath('sub/file'))
        finally:
            remove('dir1 dir2')

    @sftp_test
    async def test_symlink_absolute_target_unchanged(self, sftp):
        """Test an absolute symlink target is stored as given with no root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        if sys.platform == 'win32': # pragma: no cover
            raise unittest.SkipTest('absolute targets not checked on Windows')

        try:
            os.mkdir('dir1')
            os.mkdir('dir2')
            os.symlink(os.path.join('..', 'dir1'), os.path.join('dir2', 'sub'))

            # This target goes through a symlinked directory, so it would
            # be rewritten if it were being resolved
            target = os.path.abspath('dir2/sub/file')
            await sftp.symlink(target, 'dir2/link')

            self.assertEqual(os.readlink('dir2/link'), target)
        finally:
            remove('dir1 dir2')

    @sftp_test
    async def test_rename_symlink_target_unchanged(self, sftp):
        """Test renaming a symlink leaves its target alone with no root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('dir1')
            os.mkdir('dir2')
            os.symlink(os.path.join('..', 'dir1'), os.path.join('dir2', 'sub'))

            for rename in (sftp.rename, sftp.posix_rename):
                # Create the link directly, so only the rename is tested
                os.symlink('sub/file', 'dir2/link')

                await rename('dir2/link', 'link')

                self.assertFalse(os.path.lexists('dir2/link'))
                self.assertEqual(os.path.normpath(os.readlink('link')),
                                 os.path.normpath('sub/file'))

                remove('link')
        finally:
            remove('dir1 dir2 link')

    @sftp_test_v4
    async def test_symlink_v4(self, sftp):
        """Test creating a symlink with SFTPv4"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            await sftp.symlink('file', 'link')
            self._check_link('link', 'file')

            with self.assertRaises(SFTPFileAlreadyExists):
                await sftp.symlink('file', 'link')
        finally:
            remove('file link')

    @also_async
    @sftp_test_v6
    async def test_symlink_v6(self, sftp):
        """Test creating a symlink with SFTPv6"""

        try:
            await sftp.symlink('file', 'link')
            self._check_link('link', 'file')

            with self.assertRaises(SFTPFileAlreadyExists):
                await sftp.symlink('file', 'link')
        finally:
            remove('file link')

    @asynctest
    async def test_symlink_encode_error(self):
        """Test creating a unicode symlink with no path encoding set"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        async with self.connect() as conn:
            async with conn.start_sftp_client(path_encoding=None) as sftp:
                with self.assertRaises(SFTPBadMessage):
                    await sftp.symlink('file', 'link')

    @asynctest
    async def test_nonstandard_symlink_client(self):
        """Test creating a symlink with opposite argument order"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            async with self.connect(client_version='OpenSSH') as conn:
                async with conn.start_sftp_client() as sftp:
                    await sftp.symlink('link', 'file')
                    self._check_link('link', 'file')
        finally:
            remove('file link')

    @also_async
    @sftp_test
    async def test_link(self, sftp):
        """Test creating a hard link"""

        try:
            self._create_file('file1')
            await sftp.link('file1', 'file2')
            self._check_file('file1', 'file2')
        finally:
            remove('file1 file2')

    @also_async
    @sftp_test_v6
    async def test_link_v6(self, sftp):
        """Test creating a hard link with SFTPv6"""

        try:
            self._create_file('file1')
            await sftp.link('file1', 'file2')
            self._check_file('file1', 'file2')
        finally:
            remove('file1 file2')

    @also_async
    @sftp_test
    async def test_open_read(self, sftp):
        """Test reading data from a file"""

        f = None

        try:
            self._create_file('file', 'xxx')

            f = await sftp.open('file')
            self.assertEqual((await f.read()), 'xxx')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_read_max_len(self, sftp):
        """Test a read larger than the server's max read length"""

        try:
            data = os.urandom(8*1024*1024)
            self._create_file('file', data)

            async with sftp.open('file', 'rb', block_size=0) as f:
                result = await f.read(len(data))

            self.assertEqual(result, data[:sftp.limits.max_read_len])
        finally:
            remove('file')

    @sftp_test
    async def test_open_read_bytes(self, sftp):
        """Test reading bytes from a file"""

        f = None

        try:
            self._create_file('file', 'xxx')

            f = await sftp.open('file', 'rb')
            self.assertEqual((await f.read()), b'xxx')

            await f.seek(0)
            self.assertEqual([result async for result in
                              await f.read_parallel()], [(0, b'xxx')])
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_read_offset_size(self, sftp):
        """Test reading at a specific offset and size"""

        f = None

        try:
            self._create_file('file', 'xxxxyyyy')

            f = await sftp.open('file')
            self.assertEqual((await f.read(4, 2)), 'xxyy')
            self.assertEqual([result async for result in
                              await f.read_parallel(4, 2)], [(2, b'xxyy')])
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_read_no_blocksize(self, sftp):
        """Test reading with no block size set"""

        f = None

        try:
            self._create_file('file', 'xxxxyyyy')

            f = await sftp.open('file', block_size=None)
            self.assertEqual((await f.read(4, 2)), 'xxyy')
            self.assertEqual([result async for result in
                              await f.read_parallel(8, 0)],
                             [(0, b'xxxxyyyy')])
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_open_read_parallel(self, sftp):
        """Test reading data from a file using parallel I/O"""

        f = None

        try:
            self._create_file('file', 40*1024*'\0')

            f = await sftp.open('file')
            self.assertEqual(len(await f.read(64*1024)), 40*1024)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_read_max_requests(self, sftp):
        """Test reading data from a file with max requests set"""

        f = None

        try:
            self._create_file('file', 16*1024*1024*'\0')

            f = await sftp.open('file', max_requests=4)
            self.assertEqual(len(await f.read()), 16*1024*1024)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    def test_open_read_out_of_order(self):
        """Test parallel read with out-of-order responses"""

        @sftp_test
        async def _test_read_out_of_order(self, sftp):
            """Test parallel read with out-of-order responses"""

            f = None

            try:
                random_data = os.urandom(12*1024*1024)
                self._create_file('file', random_data)

                async with sftp.open('file', 'rb') as f:
                    self.assertEqual(await f.read(), random_data)
            finally:
                remove('file')

        with patch('asyncssh.sftp.SFTPServerHandler',
                   _ReorderReadServerHandler):
            # pylint: disable=no-value-for-parameter
            _test_read_out_of_order(self)

    @also_async
    @sftp_test
    async def test_open_read_nonexistent(self, sftp):
        """Test reading data from a nonexistent file"""

        f = None

        try:
            with self.assertRaises(SFTPNoSuchFile):
                f = await sftp.open('file')
        finally:
            if f: # pragma: no cover
                await f.close()

    @also_async
    @unittest.skipIf(sys.platform == 'win32',
                     'skip permission tests on Windows')
    @sftp_test
    async def test_open_read_not_permitted(self, sftp):
        """Test reading data from a file with no read permission"""

        f = None

        try:
            self._create_file('file', mode=0)

            with self.assertRaises(SFTPPermissionDenied):
                f = await sftp.open('file')
        finally:
            if f: # pragma: no cover
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_open_write(self, sftp):
        """Test writing data to a file"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_write_bytes(self, sftp):
        """Test writing bytes to a file"""

        f = None

        try:
            f = await sftp.open('file', 'wb')
            await f.write(b'xxx')
            await f.close()

            with open('file', 'rb') as localf:
                self.assertEqual(localf.read(), b'xxx')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test_v6
    async def test_open_write_v6(self, sftp):
        """Test writing bytes to a file with SFTPv6 open"""

        f = None

        try:
            f = await sftp.open('file', 'wb')
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_write_v6(self, sftp):
        """Test writing bytes to a file with SFTPv6 open56"""

        f = None

        try:
            f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_CREATE_TRUNCATE)
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_truncate(self, sftp):
        """Test truncating a file at open time"""

        f = None

        try:
            self._create_file('file', 'xxxyyy')

            f = await sftp.open('file', 'w')
            await f.write('zzz')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'zzz')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open_truncate_v6(self, sftp):
        """Test truncating a file at open time with SFTPv6 open"""

        f = None

        try:
            self._create_file('file', 'xxxyyy')

            f = await sftp.open('file', FXF_WRITE | FXF_TRUNC)
            await f.write('zzz')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'zzz')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_truncate_v6(self, sftp):
        """Test truncating a file at open time with SFTPv6 open56"""

        f = None

        try:
            self._create_file('file', 'xxxyyy')

            f = await sftp.open56('file', ACE4_WRITE_DATA,
                                  FXF_TRUNCATE_EXISTING)
            await f.write('zzz')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'zzz')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_append(self, sftp):
        """Test appending data to an existing file"""

        f = None

        try:
            self._create_file('file', 'xxx')

            f = await sftp.open('file', 'a+')
            await f.write('yyy')
            self.assertEqual((await f.read()), '')
            self.assertEqual([result async for result in
                              await f.read_parallel()], [])
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open_append_v6(self, sftp):
        """Test appending data to an existing file with SFTPv6 open"""

        f = None

        try:
            self._create_file('file', 'xxx')

            f = await sftp.open('file', FXF_WRITE | FXF_APPEND)
            await f.write('yyy')
            self.assertEqual((await f.read()), '')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_append_v6(self, sftp):
        """Test appending data to an existing file with SFTPv6 open56"""

        f = None

        try:
            self._create_file('file', 'xxx')

            f = await sftp.open56('file', ACE4_READ_DATA | ACE4_WRITE_DATA |
                                  ACE4_APPEND_DATA, FXF_OPEN_EXISTING |
                                  FXF_APPEND_DATA)
            await f.write('yyy')
            self.assertEqual((await f.read()), '')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_exclusive_create(self, sftp):
        """Test creating a new file"""

        f = None

        try:
            f = await sftp.open('file', 'x')
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')

            with self.assertRaises(SFTPFailure):
                f = await sftp.open('file', 'x')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open_exclusive_create_v6(self, sftp):
        """Test creating a new file with SFTPv6 open"""

        f = None

        try:
            f = await sftp.open('file', 'x')
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')

            with self.assertRaises(SFTPFileAlreadyExists):
                f = await sftp.open('file', 'x')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_exclusive_create_v6(self, sftp):
        """Test creating a new file with SFTPv6 open56"""

        f = None

        try:
            f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_CREATE_NEW)
            await f.write('xxx')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxx')

            with self.assertRaises(SFTPFileAlreadyExists):
                f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_CREATE_NEW)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_open_exclusive_create_existing(self, sftp):
        """Test exclusive create of an existing file"""

        f = None

        try:
            self._create_file('file')

            with self.assertRaises(SFTPFailure):
                f = await sftp.open('file', 'x')
        finally:
            if f: # pragma: no cover
                await f.close()

            remove('file')

    @sftp_test_v4
    async def test_open_exclusive_create_existing_v4(self, sftp):
        """Test exclusive create of an existing file with SFTPv4"""

        f = None

        try:
            self._create_file('file')

            with self.assertRaises(SFTPFileAlreadyExists):
                f = await sftp.open('file', 'x')
        finally:
            if f: # pragma: no cover
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_exclusive_create_existing_v6(self, sftp):
        """Test exclusive create of an existing file with SFTPv6 open56"""

        f = None

        try:
            self._create_file('file')

            with self.assertRaises(SFTPFileAlreadyExists):
                f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_CREATE_NEW)
        finally:
            if f: # pragma: no cover
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_overwrite(self, sftp):
        """Test overwriting part of an existing file"""

        f = None

        try:
            self._create_file('file', 'xxxyyy')

            f = await sftp.open('file', 'r+')
            await f.write('zzz')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'zzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_overwrite_v6(self, sftp):
        """Test overwriting part of an existing file with SFTPv6 open56"""

        f = None

        try:
            self._create_file('file', 'xxxyyy')

            f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_OPEN_EXISTING)
            await f.write('zzz')
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'zzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_overwrite_offset_size(self, sftp):
        """Test writing data at a specific offset"""

        f = None

        try:
            self._create_file('file', 'xxxxyyyy')

            f = await sftp.open('file', 'r+')
            await f.write('zz', 3)
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open_overwrite_offset_size_v6(self, sftp):
        """Test writing data at a specific offset with SFTPv6 open"""

        f = None

        try:
            self._create_file('file', 'xxxxyyyy')

            f = await sftp.open('file', FXF_WRITE | FXF_CREAT)
            await f.write('zz', 3)
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_open56_overwrite_offset_size_v6(self, sftp):
        """Test writing data at a specific offset with SFTPv6 open56"""

        f = None

        try:
            self._create_file('file', 'xxxxyyyy')

            f = await sftp.open56('file', ACE4_WRITE_DATA, FXF_OPEN_OR_CREATE)
            await f.write('zz', 3)
            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_open_overwrite_nonexistent(self, sftp):
        """Test overwriting a nonexistent file"""

        f = None

        try:
            with self.assertRaises(SFTPNoSuchFile):
                f = await sftp.open('file', 'r+')
        finally:
            if f: # pragma: no cover
                await f.close()

    @sftp_test_v6
    async def test_open_link_loop_v6(self, sftp):
        """Test opening a symlink which is a loop"""

        f = None

        try:
            os.symlink('link1', 'link2')
            os.symlink('link2', 'link1')

            with self.assertRaises((SFTPInvalidParameter, SFTPLinkLoop)):
                f = await sftp.open('link1')
        finally:
            if f: # pragma: no cover
                await f.close()

            remove('link1 link2')

    @sftp_test
    async def test_file_seek(self, sftp):
        """Test seeking within a file"""

        f = None

        try:
            f = await sftp.open('file', 'w+')
            await f.write('xxxxyyyy')
            await f.seek(3)
            await f.write('zz')

            await f.seek(-3, SEEK_CUR)
            self.assertEqual((await f.read(4)), 'xzzy')

            await f.seek(-4, SEEK_END)
            self.assertEqual((await f.read()), 'zyyy')
            self.assertEqual((await f.read()), '')
            self.assertEqual((await f.read(1)), '')

            await f.seek(4, SEEK_END)
            self.assertEqual((await f.read()), '')
            self.assertEqual([block async for block in
                              await f.read_parallel()], [])

            with self.assertRaises(ValueError):
                await f.seek(0, -1)

            await f.close()

            f = await sftp.open('file', 'a+')
            await f.seek(-4, SEEK_CUR)
            self.assertEqual((await f.read()), 'zyyy')

            await f.close()

            with open('file') as localf:
                self.assertEqual(localf.read(), 'xxxzzyyy')
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_file_stat(self, sftp):
        """Test getting attributes on an open file"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            self._check_stat((await f.stat()), os.stat('file'))
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v4
    async def test_file_stat_v4(self, sftp):
        """Test getting attributes on an open file with SFTPv4"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            self._check_stat_v4((await f.stat()), os.stat('file'))
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_file_stat_v6(self, sftp):
        """Test getting attributes on an open file with SFTPv6"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            self._check_stat_v4((await f.stat()), os.stat('file'))
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_file_setstat(self, sftp):
        """Test setting attributes on an open file"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            await f.setstat(SFTPAttrs(permissions=0o666))

            self.assertEqual(stat.S_IMODE(os.stat('file').st_mode), 0o666)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_file_setstat_v6(self, sftp):
        """Test setting attributes on an open file with SFTPv6"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            await f.setstat(SFTPAttrs(permissions=0o666))

            self.assertEqual(stat.S_IMODE(os.stat('file').st_mode), 0o666)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @unittest.skipIf(sys.platform == 'win32', 'skip chown tests on Windows')
    @sftp_test
    async def test_file_chown(self, sftp):
        """Test changing ownership of an open file

           We can't change to a different user/group here if we're not
           root, so just change to the same user/group. See the separate
           _TestSFTPChown class for a more complete test, but this is
           left in for code coverage purposes.

        """

        f = None

        try:
            f = await sftp.open('file', 'w')
            stat_result = os.stat('file')

            await f.chown(stat_result.st_uid, stat_result.st_gid)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await f.chown(uid=stat_result.st_uid, gid=stat_result.st_gid)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @unittest.skipIf(sys.platform == 'win32', 'skip chown tests on Windows')
    @sftp_test_v4
    async def test_file_chown_v4(self, sftp):
        """Test changing ownership of an open file

           We can't change to a different user/group here if we're not
           root, so just change to the same user/group. See the separate
           _TestSFTPChown class for a more complete test, but this is
           left in for code coverage purposes.

        """

        f = None

        try:
            f = await sftp.open('file', 'w')
            stat_result = os.stat('file')

            owner = lookup_user(stat_result.st_uid)
            group = lookup_group(stat_result.st_gid)

            await f.chown(owner, group)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)

            await f.chown(owner=owner, group=group)

            new_stat_result = os.stat('file')
            self.assertEqual(new_stat_result.st_uid, stat_result.st_uid)
            self.assertEqual(new_stat_result.st_gid, stat_result.st_gid)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_file_truncate(self, sftp):
        """Test truncating an open file"""

        f = None

        try:
            self._create_file('file', '01234567890123456789')

            f = await sftp.open('file', 'a+')
            await f.truncate(10)
            self.assertEqual((await f.tell()), 10)
            self.assertEqual((await f.read(offset=0)), '0123456789')
            self.assertEqual((await f.tell()), 10)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_file_truncate_extend(self, sftp):
        """Test extending an open file with a hole"""

        try:
            self._create_file('file', 'data')
            self._create_trailing_hole('expected', 'data')

            async with sftp.open('file', 'r+b') as f:
                await f.truncate(32*1024*1024)

            self._check_file('file', 'expected')
            await self._check_sparse_file('file', 'expected')
        finally:
            remove('file expected')

    @sftp_test
    async def test_file_truncate_read_only(self, sftp):
        """Test truncating a file opened as read-only"""

        try:
            self._create_file('file', 'data')

            async with sftp.open('file', 'rb') as f:
                with self.assertRaises(SFTPError):
                    await f.truncate(2)

            self.assertEqual(os.path.getsize('file'), 4)
        finally:
            remove('file')

    @sftp_test
    async def test_file_utime(self, sftp):
        """Test changing access and modify times on an open file"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            await f.utime()
            await f.utime((1, 2))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 1)
            self.assertEqual(stat_result.st_mtime, 2)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v4
    async def test_file_utime_v4(self, sftp):
        """Test changing access and modify times on an open file with SFTPv4"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            await f.utime()
            await f.utime((1.0, 2.25))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 1.0)
            self.assertEqual(stat_result.st_atime_ns, 1000000000)
            self.assertEqual(stat_result.st_mtime, 2.25)
            self.assertEqual(stat_result.st_mtime_ns, 2250000000)
            self.assertEqual((await sftp.getatime('file')), 1.0)
            self.assertEqual((await sftp.getatime_ns('file')), 1000000000)
            self.assertIsNotNone(await sftp.getcrtime('file'))
            self.assertIsNotNone(await sftp.getcrtime_ns('file'))
            self.assertEqual((await sftp.getmtime('file')), 2.25)
            self.assertEqual((await sftp.getmtime_ns('file')), 2250000000)

            await f.utime('file', ns=(3500000000, 4750000000))

            stat_result = os.stat('file')
            self.assertEqual(stat_result.st_atime, 3.5)
            self.assertEqual(stat_result.st_atime_ns, 3500000000)
            self.assertEqual(stat_result.st_mtime, 4.75)
            self.assertEqual(stat_result.st_mtime_ns, 4750000000)
            self.assertEqual((await sftp.getatime('file')), 3.5)
            self.assertEqual((await sftp.getatime_ns('file')), 3500000000)
            self.assertIsNotNone(await sftp.getcrtime('file'))
            self.assertIsNotNone(await sftp.getcrtime_ns('file'))
            self.assertEqual((await sftp.getmtime('file')), 4.75)
            self.assertEqual((await sftp.getmtime_ns('file')), 4750000000)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @unittest.skipIf(sys.platform == 'win32', 'skip statvfs tests on Windows')
    @sftp_test
    async def test_file_statvfs(self, sftp):
        """Test getting attributes on the filesystem containing an open file

           We can't compare the values returned by a live statvfs call since
           they can change at any time. See the separate _TestSFTPStatVFS
           class for a more complete test, but this is left in for code
           coverage purposes.

        """

        f = None

        try:
            f = await sftp.open('file', 'w')
            self.assertIsInstance((await f.statvfs()), SFTPVFSAttrs)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_file_lock(self, sftp):
        """Test file lock against earlier version SFTP server"""

        f = None

        try:
            f = await sftp.open('file', 'w')

            with self.assertRaises(SFTPOpUnsupported):
                await f.lock(0, 0, FXF_BLOCK_READ)

            with self.assertRaises(SFTPOpUnsupported):
                await f.unlock(0, 0)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test_v6
    async def test_file_lock_v6(self, sftp):
        """Test file lock"""

        f = None

        try:
            f = await sftp.open('file', 'w')

            with self.assertRaises(SFTPOpUnsupported):
                await f.lock(0, 0, FXF_BLOCK_READ)

            with self.assertRaises(SFTPOpUnsupported):
                await f.unlock(0, 0)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @also_async
    @sftp_test
    async def test_file_sync(self, sftp):
        """Test file sync"""

        f = None

        try:
            f = await sftp.open('file', 'w')
            self.assertIsNone(await f.fsync())
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_exited_session(self, sftp):
        """Test use of SFTP session after exit"""

        sftp.exit()
        await sftp.wait_closed()

        f = None

        try:
            with self.assertRaises(SFTPNoConnection):
                f = await sftp.open('file')
        finally:
            if f: # pragma: no cover
                await f.close()

    @also_async
    @sftp_test
    async def test_cleanup_open_files(self, sftp):
        """Test cleanup of open file handles on exit"""

        try:
            await sftp.open('file', 'w')
        finally:
            sftp.exit()
            await sftp.wait_closed()

            remove('file')

    @sftp_test
    async def test_invalid_open_mode(self, sftp):
        """Test opening file with invalid mode"""

        with self.assertRaises(ValueError):
            await sftp.open('file', 'z')

    @sftp_test
    async def test_invalid_open56(self, sftp):
        """Test calling open56 on an earlier version SFTP server"""

        with self.assertRaises(SFTPOpUnsupported):
            await sftp.open56('file', ACE4_WRITE_DATA, FXF_OPEN_OR_CREATE)

    @sftp_test_v6
    async def test_invalid_access_flags_v6(self, sftp):
        """Test opening file with invalid access flags with SFTPv6"""

        with self.assertRaises(SFTPInvalidParameter):
            await sftp.open56('file', 0x80000000, FXF_OPEN_OR_CREATE)

    @sftp_test_v6
    async def test_invalid_open_flags_v6(self, sftp):
        """Test opening file with invalid open flags with SFTPv6"""

        with self.assertRaises(SFTPInvalidParameter):
            await sftp.open56('file', ACE4_WRITE_DATA, 0x80000000)

    @sftp_test
    async def test_invalid_handle(self, sftp):
        """Test sending requests associated with an invalid file handle"""

        async def _return_invalid_handle(self, path, pflags, attrs):
            """Return an invalid file handle"""

            # pylint: disable=unused-argument

            return UInt32(0xffffffff)

        with patch('asyncssh.sftp.SFTPClientHandler.open',
                   _return_invalid_handle):
            f = await sftp.open('file')

            with self.assertRaises(SFTPFailure):
                _ = [_ async for _ in f.request_ranges(0, 0)]

            with self.assertRaises(SFTPFailure):
                await f.read()

            with self.assertRaises(SFTPFailure):
                await f.read(1)

            with self.assertRaises(SFTPFailure):
                await f.write('')

            with self.assertRaises(SFTPFailure):
                await f.stat()

            with self.assertRaises(SFTPFailure):
                await f.setstat(SFTPAttrs())

            if sys.platform != 'win32': # pragma: no branch
                with self.assertRaises(SFTPFailure):
                    await f.statvfs()

            with self.assertRaises(SFTPFailure):
                await f.fsync()

            with self.assertRaises(SFTPFailure):
                await sftp.remote_copy(f, f)

            with self.assertRaises(SFTPFailure):
                await f.close()

    @sftp_test_v6
    async def test_invalid_handle_v6(self, sftp):
        """Test sending requests associated with an invalid file handle"""

        async def _return_invalid_handle(self, path, pflags, attrs):
            """Return an invalid file handle"""

            # pylint: disable=unused-argument

            return UInt32(0xffffffff)

        with patch('asyncssh.sftp.SFTPClientHandler.open',
                   _return_invalid_handle):
            f = await sftp.open('file')

            with self.assertRaises(SFTPInvalidHandle):
                await f.lock(0, 0, FXF_BLOCK_READ)

            with self.assertRaises(SFTPInvalidHandle):
                await f.unlock(0, 0)

    @sftp_test
    async def test_closed_file(self, sftp):
        """Test I/O operations on a closed file"""

        f = None

        try:
            self._create_file('file')

            async with sftp.open('file') as f:
                # Do an explicit close to test double-close
                await f.close()

            with self.assertRaises(ValueError):
                await f.read()

            with self.assertRaises(ValueError):
                await f.read_parallel()

            with self.assertRaises(ValueError):
                await f.write('')

            with self.assertRaises(ValueError):
                await f.seek(0)

            with self.assertRaises(ValueError):
                await f.tell()

            with self.assertRaises(ValueError):
                await f.stat()

            with self.assertRaises(ValueError):
                await f.setstat(SFTPAttrs())

            with self.assertRaises(ValueError):
                await f.statvfs()

            with self.assertRaises(ValueError):
                await f.truncate()

            with self.assertRaises(ValueError):
                await f.chown(0, 0)

            with self.assertRaises(ValueError):
                await f.chmod(0)

            with self.assertRaises(ValueError):
                await f.utime()

            with self.assertRaises(ValueError):
                await f.lock(0, 0, FXF_BLOCK_READ)

            with self.assertRaises(ValueError):
                await f.unlock(0, 0)

            with self.assertRaises(ValueError):
                await f.fsync()
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    def test_unexpected_client_close(self):
        """Test an unexpected connection close from client"""

        async def _unexpected_client_close(self):
            """Close the SSH connection before sending an init request"""

            self._writer.channel.get_connection().abort()

        with patch('asyncssh.sftp.SFTPClientHandler.start',
                   _unexpected_client_close):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_unexpected_server_close(self):
        """Test an unexpected connection close from server"""

        async def _unexpected_server_close(self):
            """Close the SSH connection before sending a version response"""

            packet = await SFTPHandler.recv_packet(self)
            self._writer.channel.get_connection().abort()
            return packet

        with patch('asyncssh.sftp.SFTPServerHandler.recv_packet',
                   _unexpected_server_close):
            with self.assertRaises(SFTPConnectionLost):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_incomplete_message(self):
        """Test session cleanup in the middle of a write request"""

        with patch('asyncssh.sftp.SFTPServerHandler',
                   _IncompleteMessageServerHandler):
            with self.assertRaises(SFTPConnectionLost):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_immediate_client_close(self):
        """Test closing SFTP channel immediately after opening"""

        async def _closing_start(self):
            """Immediately close the SFTP channel"""

            self.exit()

        with patch('asyncssh.sftp.SFTPClientHandler.start', _closing_start):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_no_init(self):
        """Test sending non-init request at start"""

        async def _no_init_start(self):
            """Send a non-init request at start"""

            self.send_packet(FXP_OPEN, 0, UInt32(0))

        with patch('asyncssh.sftp.SFTPClientHandler.start', _no_init_start):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_incomplete_init_request(self):
        """Test sending init with missing version"""

        async def _missing_version_start(self):
            """Send an init request with missing version"""

            self.send_packet(FXP_INIT, None)

        with patch('asyncssh.sftp.SFTPClientHandler.start',
                   _missing_version_start):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_incomplete_version_response(self):
        """Test sending an incomplete version response"""

        async def _incomplete_version_response(self):
            """Send an incomplete version response"""

            packet = await SFTPHandler.recv_packet(self)
            self.send_packet(FXP_VERSION, None)
            return packet

        with patch('asyncssh.sftp.SFTPServerHandler.recv_packet',
                   _incomplete_version_response):
            with self.assertRaises(SFTPBadMessage):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_nonstandard_version(self):
        """Test sending init with non-standard version"""

        with patch('asyncssh.sftp.MIN_SFTP_VERSION', 2):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_non_version_response(self):
        """Test sending a non-version message in response to init"""

        async def _non_version_response(self):
            """Send a non-version response to init"""

            packet = await SFTPHandler.recv_packet(self)
            self.send_packet(FXP_STATUS, None)
            return packet

        with patch('asyncssh.sftp.SFTPServerHandler.recv_packet',
                   _non_version_response):
            with self.assertRaises(SFTPBadMessage):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_unsupported_version_response(self):
        """Test sending an unsupported version in response to init"""

        async def _unsupported_version_response(self):
            """Send an unsupported version in response to init"""

            packet = await SFTPHandler.recv_packet(self)
            self.send_packet(FXP_VERSION, None, UInt32(99))
            return packet

        with patch('asyncssh.sftp.SFTPServerHandler.recv_packet',
                   _unsupported_version_response):
            with self.assertRaises(SFTPBadMessage):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_extension_in_init(self):
        """Test sending an extension in version 3 init request"""

        async def _init_extension_start(self):
            """Send an init request with an extension"""

            self.send_packet(FXP_INIT, None, UInt32(3), String(b'xxx'),
                             String(b'1'))

        with patch('asyncssh.sftp.SFTPClientHandler.start',
                   _init_extension_start):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_higher_version_response(self):
        """Test sending a higher version than requested in response"""

        async def _higher_version_response(self):
            """Send a higher version than the client requested"""

            packet = await SFTPHandler.recv_packet(self)
            self.send_packet(FXP_VERSION, None, UInt32(4))
            return packet

        with patch('asyncssh.sftp.SFTPServerHandler.recv_packet',
                   _higher_version_response):
            with self.assertRaises(SFTPBadMessage):
                # pylint: disable=no-value-for-parameter
                self._dummy_sftp_client()

    def test_malformed_extension_response(self):
        """Test sending malformed informational extensions in response"""

        for name in (b'acl-supported', b'supported',
                     b'supported2', b'vendor-id'):
            with self.subTest(name=name):
                with patch('asyncssh.sftp.SFTPServerHandler._extensions',
                           [(name, b'\x00')]):
                    # pylint: disable=no-value-for-parameter
                    self._dummy_sftp_client()

    def test_unknown_extension_response(self):
        """Test sending an unknown extension in version response"""

        with patch('asyncssh.sftp.SFTPServerHandler._extensions',
                   [(b'xxx', b'1')]):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_empty_extension_response_v5(self):
        """Test sending an empty extension list in SFTPv5 version response"""

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client_v5()

    def test_attrib_extension_response_v6(self):
        """Test sending an attrib extension in version response"""

        with patch('asyncssh.sftp.SFTPServerHandler._attrib_extensions',
                   [b'xxx']):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client_v6()

    @asynctest
    async def test_cancel_start(self):
        """Test the channel closing when starting a client is cancelled"""

        for method in ('SFTPServerHandler.recv_packet',
                       'SFTPClientHandler.request_limits'):
            with self.subTest(method=method):
                async with self.connect() as conn:
                    await cancel_during(conn.start_sftp_client(),
                                        'asyncssh.sftp.' + method)

                    await wait_channels_closed(conn)

                    async with conn.start_sftp_client() as sftp:
                        self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_start_error(self):
        """Test the channel closing when starting a client fails"""

        async def _recv_packet(_self):
            """Return an unexpected response to init"""

            return SSHPacket(Byte(FXP_STATUS))

        async with self.connect() as conn:
            with patch('asyncssh.sftp.SFTPClientHandler.recv_packet',
                       _recv_packet):
                with self.assertRaises(SFTPBadMessage):
                    await conn.start_sftp_client()

            await wait_channels_closed(conn)

            async with conn.start_sftp_client() as sftp:
                self.assertTrue(await sftp.isdir('.'))

    def test_close_after_init(self):
        """Test close immediately after init request at start"""

        async def _close_after_init_start(self):
            """Send a close immediately after init request at start"""

            self.send_packet(FXP_INIT, None, UInt32(3))
            await self._cleanup(None)

        with patch('asyncssh.sftp.SFTPClientHandler.start',
                   _close_after_init_start):
            # pylint: disable=no-value-for-parameter
            self._dummy_sftp_client()

    def test_file_handle_skip(self):
        """Test skipping over a file handle already in use"""

        @sftp_test
        async def _reset_file_handle(self, sftp):
            """Open multiple files, resetting next handle each time"""

            file1 = None
            file2 = None

            try:
                self._create_file('file1', 'xxx')
                self._create_file('file2', 'yyy')

                file1 = await sftp.open('file1')
                file2 = await sftp.open('file2')

                self.assertEqual((await file1.read()), 'xxx')
                self.assertEqual((await file2.read()), 'yyy')
            finally:
                if file1: # pragma: no branch
                    await file1.close()

                if file2: # pragma: no branch
                    await file2.close()

                remove('file1 file2')

        with patch('asyncssh.sftp.SFTPServerHandler',
                   _ResetFileHandleServerHandler):
            # pylint: disable=no-value-for-parameter
            _reset_file_handle(self)

    @sftp_test
    async def test_missing_request_pktid(self, sftp):
        """Test sending request without a packet ID"""

        async def _missing_pktid(self, filename, pflags, attrs):
            """Send a request without a packet ID"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_OPEN, None)

        with patch('asyncssh.sftp.SFTPClientHandler.open', _missing_pktid):
            await sftp.open('file')

    @sftp_test
    async def test_malformed_open_request(self, sftp):
        """Test sending malformed open request"""

        async def _malformed_open(self, filename, pflags, attrs):
            """Send a malformed open request"""

            # pylint: disable=unused-argument

            return await self._make_request(FXP_OPEN)

        with patch('asyncssh.sftp.SFTPClientHandler.open', _malformed_open):
            with self.assertRaises(SFTPBadMessage):
                await sftp.open('file')

    @sftp_test
    async def test_unknown_request(self, sftp):
        """Test sending unknown request type"""

        async def _unknown_request(self, filename, pflags, attrs):
            """Send a request with an unknown type"""

            # pylint: disable=unused-argument

            return await self._make_request(0xff)

        with patch('asyncssh.sftp.SFTPClientHandler.open', _unknown_request):
            with self.assertRaises(SFTPOpUnsupported):
                await sftp.open('file')

    @sftp_test
    async def test_unrecognized_response_pktid(self, sftp):
        """Test sending a response with an unrecognized packet ID"""

        async def _unrecognized_response_pktid(self, pkttype, pktid, packet):
            """Send a response with an unrecognized packet ID"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_HANDLE, 0xffffffff,
                             UInt32(0xffffffff), String(''))

        with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                   _unrecognized_response_pktid):
            with self.assertRaises(SFTPBadMessage):
                await sftp.open('file')

    @sftp_test
    async def test_bad_response_type(self, sftp):
        """Test sending a response with an incorrect response type"""

        async def _bad_response_type(self, pkttype, pktid, packet):
            """Send a response with an incorrect response type"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_DATA, pktid, UInt32(pktid), String(''))

        with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                   _bad_response_type):
            with self.assertRaises(SFTPBadMessage):
                await sftp.open('file')

    @sftp_test
    async def test_unexpected_ok_response(self, sftp):
        """Test sending an unexpected FX_OK response"""

        async def _unexpected_ok_response(self, pkttype, pktid, packet):
            """Send an unexpected FX_OK response"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_STATUS, pktid, UInt32(pktid), UInt32(FX_OK),
                             String(''), String(''))

        with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                   _unexpected_ok_response):
            with self.assertRaises(SFTPBadMessage):
                await sftp.open('file')

    @sftp_test
    async def test_malformed_ok_response(self, sftp):
        """Test sending an FX_OK response containing invalid Unicode"""

        async def _malformed_ok_response(self, pkttype, pktid, packet):
            """Send an FX_OK response containing invalid Unicode"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_STATUS, pktid, UInt32(pktid), UInt32(FX_OK),
                             String(b'\xff'), String(''))

        with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                   _malformed_ok_response):
            with self.assertRaises(SFTPBadMessage):
                await sftp.open('file')

    @asynctest
    async def test_malformed_ok_response_error_handler(self):
        """Test error handler for an FX_OK response with invalid UTF-8"""

        async def _malformed_ok_response(self, pkttype, pktid, packet):
            """Send an FX_OK response containing invalid Unicode"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_STATUS, pktid, UInt32(pktid), UInt32(FX_OK),
                             String(b'\xff'), String(''))

        async with self.connect(utf8_decode_errors='ignore') as conn:
            async with conn.start_sftp_client() as sftp:
                handle = await sftp.open('file', 'w')

                with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                           _malformed_ok_response):
                    await handle.close()

                remove('file')

    @sftp_test
    async def test_short_ok_response(self, sftp):
        """Test sending an FX_OK response without a reason and lang"""

        async def _short_ok_response(self, pkttype, pktid, packet):
            """Send an FX_OK response missing reason and lang"""

            # pylint: disable=unused-argument

            self.send_packet(FXP_STATUS, pktid, UInt32(pktid), UInt32(FX_OK))

        with patch('asyncssh.sftp.SFTPServerHandler._process_packet',
                   _short_ok_response):
            self.assertIsNone(await sftp.mkdir('dir'))

    @sftp_test
    async def test_malformed_realpath_response(self, sftp):
        """Test receiving malformed realpath response"""

        async def _malformed_realpath(self, path):
            """Return a malformed realpath response"""

            # pylint: disable=unused-argument

            return names, False

        for names in ([], [SFTPName(''), SFTPName('')]):
            with self.subTest(count=len(names)):
                with patch('asyncssh.sftp.SFTPClientHandler.realpath',
                           _malformed_realpath):
                    with self.assertRaises(SFTPBadMessage):
                        await sftp.realpath('.')

    @sftp_test
    async def test_malformed_readlink_response(self, sftp):
        """Test receiving malformed readlink response"""

        async def _malformed_readlink(self, path):
            """Return a malformed readlink response"""

            # pylint: disable=unused-argument

            return names, False

        for names in ([], [SFTPName(''), SFTPName('')]):
            with self.subTest(count=len(names)):
                with patch('asyncssh.sftp.SFTPClientHandler.readlink',
                           _malformed_readlink):
                    with self.assertRaises(SFTPBadMessage):
                        await sftp.readlink('.')

    def test_unsupported_extensions(self):
        """Test using extensions on a server that doesn't support them"""

        @sftp_test
        async def _unsupported_extensions(self, sftp):
            """Try using unsupported extensions"""

            f = None

            try:
                self._create_file('file1', 'xxx')
                self._create_file('file2', 'yyy')

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.statvfs('.')

                f = await sftp.open('file1')

                with self.assertRaises(SFTPOpUnsupported):
                    await f.statvfs()

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.posix_rename('file1', 'file2')

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.rename('file1', 'file2', flags=FXR_OVERWRITE)

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.link('file1', 'file2')

                with self.assertRaises(SFTPOpUnsupported):
                    await f.fsync()

                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.setstat('file1', SFTPAttrs(),
                                       follow_symlinks=False)
            finally:
                if f: # pragma: no branch
                    await f.close()

                remove('file1')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _unsupported_extensions(self)

    def test_unsupported_extensions_v6(self):
        """Test using extensions on a server that doesn't support them"""

        @sftp_test_v6
        async def _unsupported_extensions_v6(self, sftp):
            """Try using unsupported extensions"""

            try:
                self._create_file('file1', 'xxx')
                self._create_file('file2', 'yyy')
                self._create_file('file3', 'zzz')

                await sftp.posix_rename('file1', 'file2')

                with open('file2') as localf:
                    self.assertEqual(localf.read(), 'xxx')

                await sftp.rename('file2', 'file3', FXR_OVERWRITE)

                with open('file3') as localf:
                    self.assertEqual(localf.read(), 'xxx')

                await sftp.link('file3', 'file4')

                with open('file4') as localf:
                    self.assertEqual(localf.read(), 'xxx')
            finally:
                remove('file1 file2 file3 file4')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _unsupported_extensions_v6(self)

    @asynctest
    async def test_zero_limits(self):
        """Test sending a server limits response with zero read/write length"""

        async def _send_zero_read_write_len(self, packet):
            """Send a server limits response with zero read/write length"""

            # pylint: disable=unused-argument

            return SFTPLimits(0, 0, 0, 0)

        with patch.dict('asyncssh.sftp.SFTPServerHandler._packet_handlers',
                        {b'limits@openssh.com': _send_zero_read_write_len}):
            async with self.connect() as conn:
                async with conn.start_sftp_client() as sftp:
                    self.assertEqual(sftp.limits.max_read_len,
                                     SAFE_SFTP_READ_LEN)
                    self.assertEqual(sftp.limits.max_write_len,
                                     SAFE_SFTP_WRITE_LEN)

    def test_write_close(self):
        """Test session cleanup in the middle of a write request"""

        @sftp_test
        async def _write_close(self, sftp):
            """Initiate write that triggers cleanup"""

            try:
                async with sftp.open('file', 'w') as f:
                    with self.assertRaises(SFTPConnectionLost):
                        await f.write('a')
            finally:
                sftp.exit()

                remove('file')

        with patch('asyncssh.sftp.SFTPServerHandler', _WriteCloseServerHandler):
            # pylint: disable=no-value-for-parameter
            _write_close(self)

    @sftp_test_v4
    async def test_write_protect_v4(self, sftp):
        """Test write protect error in SFTPv4"""

        def _write_error(self, file_obj, offset, data):
            """Return read-only FS error when writing to a file"""

            raise OSError(errno.EROFS, 'Read-only filesystem')

        try:
            with patch('asyncssh.sftp.SFTPServer.write', _write_error):
                with self.assertRaises(SFTPWriteProtect):
                    async with sftp.open('file', 'wb') as f:
                        await f.write(b'\0')
        finally:
            remove('file')

    @sftp_test_v4
    async def test_no_media_v4(self, sftp):
        """Test no media error in SFTPv4"""

        def _write_error(self, file_obj, offset, data):
            """Return no media error when writing to a file"""

            raise SFTPNoMedia('No media in requested drive')

        try:
            with patch('asyncssh.sftp.SFTPServer.write', _write_error):
                with self.assertRaises(SFTPNoMedia):
                    async with sftp.open('file', 'wb') as f:
                        await f.write(b'\0')
        finally:
            remove('file')

    @sftp_test_v5
    async def test_no_space_v5(self, sftp):
        """Test no space on filesystem error in SFTPv5"""

        def _write_error(self, file_obj, offset, data):
            """Return no space error when writing to a file"""

            raise OSError(errno.ENOSPC, 'No space left on device')

        try:
            with patch('asyncssh.sftp.SFTPServer.write', _write_error):
                with self.assertRaises(SFTPNoSpaceOnFilesystem):
                    async with sftp.open('file', 'wb') as f:
                        await f.write(b'\0')
        finally:
            remove('file')

    @sftp_test_v5
    async def test_quota_exceeded_v5(self, sftp):
        """Test quota exceeded error in SFTPv5"""

        def _write_error(self, file_obj, offset, data):
            """Return quota exceeded error when writing to a file"""

            raise OSError(errno.EDQUOT, 'Disk quota exceeded')

        try:
            with patch('asyncssh.sftp.SFTPServer.write', _write_error):
                with self.assertRaises(SFTPQuotaExceeded):
                    async with sftp.open('file', 'wb') as f:
                        await f.write(b'\0')
        finally:
            remove('file')

    @sftp_test_v5
    async def test_unknown_principal_v5(self, sftp):
        """Test unknown principal error in SFTPv5"""

        def _open56_error(self, path, desired_access, flags, attrs):
            """Return unknown principal error when opening a file"""

            raise SFTPUnknownPrincipal('Unknown principal',
                unknown_names=(attrs.owner, # type: ignore[arg-type]
                               attrs.group or b'\xff'))

        try:
            with patch('asyncssh.sftp.SFTPServer.open56', _open56_error):
                with self.assertRaises(SFTPUnknownPrincipal):
                    await sftp.open('file', 'wb', SFTPAttrs(owner='aaa',
                                                            group='bbb'))

                with self.assertRaises(SFTPBadMessage):
                    await sftp.open('file', 'wb', SFTPAttrs(owner=b'aaa',
                                                            group=''))
        finally:
            remove('file')

    @also_async
    @sftp_test_v5
    async def test_lock_conflict_v5(self, sftp):
        """Test lock conflict error in SFTPv5"""

        def _open56_error(self, path, desired_access, flags, attrs):
            """Return lock conflict error when opening a file"""

            raise SFTPLockConflict('Lock conflict')

        try:
            with patch('asyncssh.sftp.SFTPServer.open56', _open56_error):
                with self.assertRaises(SFTPLockConflict):
                    await sftp.open56('file', ACE4_WRITE_DATA, FXF_WRITE |
                                      FXF_CREATE_TRUNCATE)
        finally:
            remove('file')

    @sftp_test_v6
    async def test_cannot_delete_v6(self, sftp):
        """Test cannot delete error in SFTPv6"""

        def _remove_error(self, path):
            """Return cannot delete error when removing a file"""

            raise SFTPCannotDelete('Cannot delete file')

        with patch('asyncssh.sftp.SFTPServer.remove', _remove_error):
            with self.assertRaises(SFTPCannotDelete):
                await sftp.remove('file')

    @sftp_test_v6
    async def test_byte_range_lock_conflict_v6(self, sftp):
        """Test byte range lock conflict error in SFTPv6"""

        def _lock_error(self, file_obj, offset, length, flags):
            """Return byte range lock conflict error"""

            raise SFTPByteRangeLockConflict('Byte range lock conflict')

        f = None

        try:
            with patch('asyncssh.sftp.SFTPServer.lock', _lock_error):
                with self.assertRaises(SFTPByteRangeLockConflict):
                    async with sftp.open('file', 'wb') as f:
                        await f.lock(0, 0, FXF_BLOCK_READ)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_byte_range_lock_refused_v6(self, sftp):
        """Test byte range lock refused error in SFTPv6"""

        def _lock_error(self, file_obj, offset, length, flags):
            """Return byte range lock refused error"""

            raise SFTPByteRangeLockRefused('Byte range lock refused')

        f = None

        try:
            with patch('asyncssh.sftp.SFTPServer.lock', _lock_error):
                with self.assertRaises(SFTPByteRangeLockRefused):
                    async with sftp.open('file', 'wb') as f:
                        await f.lock(0, 0, FXF_BLOCK_READ)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test_v6
    async def test_delete_pending_v6(self, sftp):
        """Test delete pending error in SFTPv6"""

        def _remove_error(self, path):
            """Return delete pending error when removing a file"""

            raise SFTPDeletePending('Delete of file is pending')

        with patch('asyncssh.sftp.SFTPServer.remove', _remove_error):
            with self.assertRaises(SFTPDeletePending):
                await sftp.remove('file')

    @sftp_test_v6
    async def test_file_corrupt_v6(self, sftp):
        """Test file corrupt error in SFTPv6"""

        def _open56_error(self, path, desired_access, flags, attrs):
            """Return file corrupt error when opening a file"""

            raise SFTPFileCorrupt('Filesystem is corrupt')

        with patch('asyncssh.sftp.SFTPServer.open56', _open56_error):
            with self.assertRaises(SFTPFileCorrupt):
                await sftp.open('file')

    @sftp_test_v6
    async def test_byte_range_unlock_mismatch_v6(self, sftp):
        """Test byte range unlock mismatch error in SFTPv6"""

        def _unlock_error(self, file_obj, offset, length):
            """Return byte range unlock mismatch error"""

            raise SFTPNoMatchingByteRangeLock('Byte range unlock mismatch')

        f = None

        try:
            with patch('asyncssh.sftp.SFTPServer.unlock', _unlock_error):
                with self.assertRaises(SFTPNoMatchingByteRangeLock):
                    async with sftp.open('file', 'wb') as f:
                        await f.unlock(0, 0)
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')

    @sftp_test
    async def test_log_formatting(self, sftp):
        """Exercise log formatting of SFTP objects"""

        asyncssh.set_sftp_log_level('DEBUG')

        with self.assertLogs(level='DEBUG'):
            await sftp.realpath('.')
            await sftp.stat('.')

            if sys.platform != 'win32': # pragma: no branch
                await sftp.statvfs('.')

        asyncssh.set_sftp_log_level('WARNING')

    @sftp_test
    async def test_makedirs_no_parent_perms(self, sftp):
        """Test creating a directory path without perms for a parent dir"""

        orig_mkdir = sftp.mkdir

        def _mkdir(path, *args, **kwargs):
            if path == b'/':
                raise SFTPPermissionDenied('')
            return orig_mkdir(path, *args, **kwargs)

        try:
            root = os.path.abspath(os.getcwd())
            with patch.object(sftp, 'mkdir', _mkdir):
                await sftp.makedirs(os.path.join(root, 'dir/dir1'))
                self.assertTrue(os.path.isdir(os.path.join(root, 'dir/dir1')))
        finally:
            remove('dir')

    @sftp_test
    async def test_makedirs_no_perms(self, sftp):
        """Test creating a directory path without perms for all parents"""

        root = os.path.abspath(os.getcwd())

        with patch.object(sftp, 'mkdir', side_effect=SFTPPermissionDenied('')):
            with self.assertRaises(SFTPPermissionDenied):
                await sftp.makedirs(os.path.join(root, 'dir/dir1'))

    @sftp_test
    async def test_set_size_no_follow_symlinks_error(self, sftp):
        """Test setting file size on a symlink with follow_symlinks off"""

        try:
            self._create_file('dst')
            os.symlink('dst', 'link')

            with self.assertRaises(SFTPOpUnsupported):
                await sftp.setstat('link', SFTPAttrs(size=0),
                                   follow_symlinks=False)
        finally:
            remove('dst link')

    @sftp_test
    async def test_set_uid_gid_no_follow_symlinks_error(self, sftp):
        """Test setting uid/gid on a symlink with follow_symlinks off"""

        def chown_error(path, uid, gid, *, follow_symlinks=True):
            """Raise an error when attempting to call chown"""

            raise NotImplementedError

        try:
            self._create_file('dst')
            os.symlink('dst', 'link')

            with patch('os.chown', chown_error, create=True):
                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.chown('link', 0, 0, follow_symlinks=False)
        finally:
            remove('dst link')

    @sftp_test
    async def test_set_permissions_no_follow_symlinks_error(self, sftp):
        """Test setting permissions on a symlink with follow_symlinks off"""

        def chmod_error(path, mode, *, follow_symlinks=True):
            """Raise an error when attempting to call chmod"""

            raise NotImplementedError

        try:
            self._create_file('dst')
            os.symlink('dst', 'link')

            with patch('os.chmod', chmod_error):
                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.chmod('link', 0o666, follow_symlinks=False)
        finally:
            remove('dst link')

    @sftp_test
    async def test_set_times_no_follow_symlinks_error(self, sftp):
        """Test setting times on a symlink with follow_symlinks off"""

        def utime_error(path, *, ns, follow_symlinks=True):
            """Raise an error when attempting to call utime"""

            raise NotImplementedError

        try:
            self._create_file('dst')
            os.symlink('dst', 'link')

            with patch('os.utime', utime_error):
                with self.assertRaises(SFTPOpUnsupported):
                    await sftp.utime('link', ns=(0, 1), follow_symlinks=False)
        finally:
            remove('dst link')


class _TestSFTPCallable(_CheckSFTP):
    """Unit tests for AsyncSSH SFTP factory being a callable"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server using a callable"""

        def sftp_factory(chan):
            """Return an SFTP server"""

            return SFTPServer(chan)

        return await cls.create_server(sftp_factory=sftp_factory)

    @sftp_test
    async def test_stat(self, sftp):
        """Test getting attributes on a file"""

        await sftp.stat('.')


class _TestSFTPCoroutine(_CheckSFTP):
    """Unit tests for AsyncSSH SFTP factory being a coroutine"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server using a coroutine"""

        async def sftp_factory(chan):
            """Return an SFTP server"""

            return SFTPServer(chan)

        return await cls.create_server(sftp_factory=sftp_factory)

    @sftp_test
    async def test_stat(self, sftp):
        """Test getting attributes on a file"""

        await sftp.stat('.')


class _TestSFTPServerProperties(_CheckSFTP):
    """Unit test for checking SFTP server properties"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which checks channel properties"""

        return await cls.create_server(sftp_factory=_CheckPropSFTPServer)

    @asynctest
    async def test_properties(self):
        """Test SFTP server channel properties"""

        async with self.connect() as conn:
            async with conn.start_sftp_client(env={'A': 1, 'B': 2}) as sftp:
                files = await sftp.listdir()
                self.assertEqual(sorted(files), ['A', 'B'])


class _TestSFTPChroot(_CheckSFTP):
    """Unit test for SFTP server with changed root"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server with a changed root"""

        return await cls.create_server(sftp_factory=_ChrootSFTPServer,
                                       sftp_version=6)

    @sftp_test
    async def test_chroot_copy(self, sftp):
        """Test copying a file to an SFTP server with a changed root"""

        try:
            self._create_file('src')
            await sftp.put('src', 'dst')
            self._check_file('src', 'chroot/dst')
        finally:
            remove('src chroot/dst')

    @sftp_test
    async def test_chroot_glob(self, sftp):
        """Test a glob pattern match over SFTP with a changed root"""

        try:
            self._create_file('chroot/file1')
            self._create_file('chroot/file2')
            self.assertEqual(sorted(await sftp.glob('/file*')),
                             ['/file1', '/file2'])
        finally:
            remove('chroot/file1 chroot/file2')

    @sftp_test
    async def test_chroot_realpath(self, sftp):
        """Test canonicalizing a path on an SFTP server with a changed root"""

        self.assertEqual((await sftp.realpath('/dir/../file')), '/file')

        self._create_file('chroot/file1')

        name = await sftp.realpath('/dir/..', 'file1',
                                   check=FXRP_STAT_IF_EXISTS)

        self.assertEqual(name.filename, '/file1')
        self.assertEqual(name.attrs.type, FILEXFER_TYPE_REGULAR)

        name = await sftp.realpath(b'/dir/..', b'file1',
                                   check=FXRP_STAT_IF_EXISTS)

        self.assertEqual(name.filename, b'/file1')
        self.assertEqual(name.attrs.type, FILEXFER_TYPE_REGULAR)

        name = await sftp.realpath('/dir/..', 'file2', FXRP_STAT_IF_EXISTS)

        self.assertEqual(name.attrs.type, FILEXFER_TYPE_UNKNOWN)

        with self.assertRaises(SFTPNoSuchFile):
            await sftp.realpath('/dir', '..', 'file2', check=FXRP_STAT_ALWAYS)

    @sftp_test_v6
    async def test_chroot_realpath_v6(self, sftp):
        """Test canonicalizing a path on an SFTP server with a changed root"""

        self.assertEqual((await sftp.realpath('/dir/../file')), '/file')

        self._create_file('chroot/file1')

        name = await sftp.realpath('/dir/..', 'file1', FXRP_STAT_IF_EXISTS)

        self.assertEqual(name.attrs.type, FILEXFER_TYPE_REGULAR)

        name = await sftp.realpath('/dir/..', 'file2',
                                   check=FXRP_STAT_IF_EXISTS)

        self.assertEqual(name.attrs.type, FILEXFER_TYPE_UNKNOWN)

        with self.assertRaises(SFTPNoSuchFile):
            await sftp.realpath('/dir', '..', 'file2', check=FXRP_STAT_ALWAYS)

        with self.assertRaises(SFTPInvalidParameter):
            await sftp.realpath('.', check=99)

    @sftp_test
    async def test_chroot_realpath_too_long(self, sftp):
        """Test canonicalizing a path which is too long"""

        with self.assertRaises(SFTPFailure):
            await sftp.realpath('a/' * 20000)

    @sftp_test_v6
    async def test_chroot_realpath_too_long_v6(self, sftp):
        """Test canonicalizing paths which are too long when composed"""

        with self.assertRaises(SFTPInvalidFilename):
            await sftp.realpath('a/' * 20000)

        # Make sure composing stops before a later absolute path is reached
        with self.assertRaises(SFTPInvalidFilename):
            await sftp.realpath('.', *(20000 * ['a']), '/')

    @sftp_test
    async def test_getcwd_and_chdir(self, sftp):
        """Test changing directory on an SFTP server with a changed root"""

        try:
            os.mkdir('chroot/dir')

            self.assertEqual((await sftp.getcwd()), '/')

            await sftp.chdir('dir')
            self.assertEqual((await sftp.getcwd()), '/dir')
        finally:
            remove('chroot/dir')

    @sftp_test
    async def test_chroot_readlink(self, sftp):
        """Test reading symlinks on an SFTP server with a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            root = os.path.join(os.getcwd(), 'chroot')

            os.symlink(root, 'chroot/link1')
            os.symlink(os.path.join(root, 'file'), 'chroot/link2')
            os.symlink('/xxx', 'chroot/link3')

            self.assertEqual((await sftp.readlink('link1')), '/')
            self.assertEqual((await sftp.readlink('link2')), '/file')
            with self.assertRaises(SFTPNoSuchFile):
                await sftp.readlink('link3')
        finally:
            remove('chroot/link1 chroot/link2 chroot/link3')

    @sftp_test
    async def test_chroot_readlink_relative(self, sftp):
        """Test reading relative symlinks on a server with a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('chroot/dir')

            os.symlink(os.path.join('..', 'file'), 'chroot/dir/link1')
            os.symlink('link1', 'chroot/dir/link2')
            os.symlink(os.path.join('..', '..', 'xxx'), 'chroot/dir/link3')

            # Links created with relative targets stay relative in a chroot
            await sftp.symlink('file', 'dir/link4')
            self.assertEqual(os.readlink('chroot/dir/link4'), 'file')

            self.assertEqual((await sftp.readlink('dir/link1')), '/file')
            self.assertEqual((await sftp.readlink('dir/link2')), '/file')
            self.assertEqual((await sftp.readlink('dir/link4')), '/dir/file')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.readlink('dir/link3')
        finally:
            remove('chroot/dir')

    @sftp_test
    async def test_chroot_symlink(self, sftp):
        """Test setting a symlink on an SFTP server with a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            await sftp.symlink('/file', 'link1')
            await sftp.symlink('../../file', 'link2')

            self._check_link('chroot/link1', os.path.abspath('chroot/file'))
            self._check_link('chroot/link2', 'file')
        finally:
            remove('chroot/link1 chroot/link2')

    @sftp_test
    async def test_chroot_symlink_too_long(self, sftp):
        """Test a symlink target too long to resolve with a changed root"""

        with patch('os.path.realpath') as realpath:
            with self.assertRaises(SFTPFailure):
                await sftp.symlink('a/' * 20000, 'link')

        realpath.assert_not_called()

    @unittest.skipIf(sys.platform == 'win32', 'skip path limit test on Windows')
    @sftp_test
    async def test_chroot_symlink_beyond_path_max(self, sftp):
        """Test symlinks can't escape when resolved paths are too long"""

        levels = 17
        name = 250 * 'd'
        path = ''

        try:
            with self.assertRaises(SFTPFailure):
                # Each path sent is short, but resolves to a long one
                for _ in range(levels):
                    await sftp.mkdir(path + name)
                    await sftp.symlink(name, path + 's')
                    path += 's/'

                # This is only reached if the long paths weren't rejected
                await sftp.symlink('/', path + 'up') # pragma: no cover
                await sftp.symlink(levels * '../' + '..',
                                   path + 'up/link') # pragma: no cover

            self.assertFalse(os.path.lexists('chroot/link'))
        finally:
            remove('chroot/link chroot/s chroot/' + name)

    @unittest.skipIf(sys.platform == 'win32', 'skip link limit test on Windows')
    @sftp_test
    async def test_chroot_too_many_symlinks(self, sftp):
        """Test resolving a path which follows too many symlinks"""

        try:
            await sftp.symlink('/', 'link')

            self.assertEqual(await sftp.realpath(40 * 'link/'), '/')

            with self.assertRaises(SFTPFailure):
                await sftp.realpath(41 * 'link/')
        finally:
            remove('chroot/link')

    @unittest.skipIf(sys.platform == 'win32', 'skip link limit test on Windows')
    @sftp_test
    async def test_chroot_resolve_cost(self, sftp):
        """Test resolving a path which takes too much work"""

        path = 30 * 'dir/'

        try:
            os.makedirs('chroot/' + path)
            await sftp.symlink(path, 'link')

            self.assertEqual(await sftp.realpath('link'), '/' + path[:-1])

            with patch('asyncssh.sftp._MAX_RESOLVE_COST', 1000):
                with self.assertRaises(SFTPFailure):
                    await sftp.realpath('link')
        finally:
            remove('chroot/link chroot/dir')

    @unittest.skipUnless(sys.platform == 'win32', 'only test this on Windows')
    @sftp_test
    async def test_chroot_component_limit(
            self, sftp): # pragma: cover only win32
        """Test resolving a path with too many components on Windows"""

        self.assertEqual(await sftp.realpath(100 * 'a/' + 100 * '../'), '/')

        with self.assertRaises(SFTPFailure):
            await sftp.realpath(300 * 'a/')

    @unittest.skipIf(sys.platform == 'win32', 'skip link limit test on Windows')
    @sftp_test
    async def test_chroot_rename_dir_resolve_cost(self, sftp):
        """Test moving a directory with links which take too much work"""

        path = 30 * 'dir/'

        try:
            os.makedirs('chroot/' + path)
            os.mkdir('chroot/a')
            os.mkdir('chroot/b')

            for i in range(20):
                await sftp.symlink('../' + path, f'a/link{i}')

            target = os.readlink('chroot/a/link0')

            # Nothing should be changed if the limit is reached
            with patch('asyncssh.sftp._MAX_MOVE_RESOLVE_COST', 1000):
                with self.assertRaises(SFTPFailure):
                    await sftp.rename('a', 'b/a')

            self.assertFalse(os.path.lexists('chroot/b/a'))
            self.assertEqual(os.readlink('chroot/a/link0'), target)

            # Links to the same place should share the work done
            with patch('os.readlink', side_effect=os.readlink) as readlink:
                await sftp.rename('a', 'b/a')

            self.assertLess(readlink.call_count, 100)

            for i in range(20):
                self.assertEqual(os.readlink(f'chroot/b/a/link{i}'),
                                 '../' + target)
        finally:
            remove('chroot/a chroot/b chroot/dir')

    @unittest.skipIf(sys.platform == 'win32', 'skip symlink loop on Windows')
    @sftp_test
    async def test_chroot_symlink_loop(self, sftp):
        """Test a symlink loop doesn't block resolving a path"""

        try:
            await sftp.symlink('link2', 'link1')
            await sftp.symlink('link1', 'link2')

            self.assertEqual(await sftp.readlink('link1'), '/link2')

            with self.assertRaises(SFTPFailure):
                await sftp.stat('link1')
        finally:
            remove('chroot/link1 chroot/link2')

    @sftp_test
    async def test_chroot_rename_symlink_outside(self, sftp):
        """Test renaming a symlink pointing outside the root is refused"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._create_file('outside')
            os.mkdir('chroot/dir1')

            os.symlink('../../outside', 'chroot/dir1/rel')
            os.symlink(os.path.abspath('outside'), 'chroot/dir1/abs')

            for name in ('rel', 'abs'):
                with self.assertRaises(SFTPNoSuchFile):
                    await sftp.rename(f'dir1/{name}', name)

                with self.assertRaises(SFTPNoSuchFile):
                    await sftp.posix_rename(f'dir1/{name}', f'{name}2')

                self.assertTrue(os.path.islink(f'chroot/dir1/{name}'))
                self.assertFalse(os.path.lexists(f'chroot/{name}'))
                self.assertFalse(os.path.lexists(f'chroot/{name}2'))
        finally:
            remove('outside chroot/dir1 chroot/rel chroot/abs '
                   'chroot/rel2 chroot/abs2')

    @sftp_test
    async def test_chroot_rename_symlink_via_symlinked_dir(self, sftp):
        """Test renaming a symlink into a symlinked directory in the root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('chroot/d1/d2')

            # A link to the chroot root itself is allowed, so the client
            # can name a directory which is lexically three levels deep
            # but resolves to the root
            await sftp.symlink('/', 'd1/d2/esc')

            for rename in (sftp.rename, sftp.posix_rename):
                await sftp.symlink('file', 'link')
                await rename('link', 'd1/d2/esc/moved')

                # The link is really created in the root, so its target
                # must not contain any ".." components
                self.assertTrue(os.path.islink('chroot/moved'))
                self.assertEqual(os.readlink('chroot/moved'), 'file')
                self.assertFalse(os.path.lexists('chroot/link'))

                remove('chroot/moved')
        finally:
            remove('chroot/d1 chroot/link chroot/moved')

    @sftp_test
    async def test_chroot_rename_symlink(self, sftp):
        """Test renaming a symlink on an SFTP server with a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('chroot/dir1')
            os.mkdir('chroot/dir1/dir2')

            await sftp.symlink('..', 'dir1/link1')
            await sftp.symlink('../../file', 'dir1/dir2/link2')

            await sftp.rename('dir1/link1', 'link1')
            self._check_link('chroot/link1', '.')

            await sftp.posix_rename('dir1/dir2/link2', 'dir1/link2')
            self._check_link('chroot/dir1/link2', '../file')

            await sftp.symlink('/file', 'dir1/link3')
            await sftp.symlink('/file', 'dir1/link4')

            await sftp.rename('dir1/link3', 'link3')
            self._check_link('chroot/link3', os.path.abspath('chroot/file'))

            await sftp.posix_rename('dir1/link4', 'link4')
            self._check_link('chroot/link4', os.path.abspath('chroot/file'))

            await sftp.symlink('../file2', 'dir1/dir2/link5')
            await sftp.rename('dir1/dir2/link5', 'link5')
            self._check_link('chroot/link5', 'dir1/file2')
        finally:
            remove('chroot/dir1 chroot/link1 chroot/link2 chroot/link3 '
                   'chroot/link4 chroot/link5')

    @sftp_test
    async def test_chroot_link_symlink(self, sftp):
        """Test hard linking a symlink on an SFTP server with a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('chroot/dir1/dir2')

            await sftp.symlink('../..', 'dir1/dir2/link1')
            await sftp.link('dir1/dir2/link1', 'link2')

            self.assertEqual(os.path.realpath('chroot/link2'),
                             canonical_path('chroot'))

            await sftp.symlink('/file', 'dir1/link3')
            await sftp.link('dir1/link3', 'link4')
            self._check_link('chroot/link4', os.path.abspath('chroot/file'))

            with self.assertRaises(SFTPFailure):
                await sftp.link('dir1/link3', 'link4')
        finally:
            remove('chroot/dir1 chroot/link2 chroot/link4')

    @sftp_test
    async def test_chroot_symlink_via_symlinked_dir(self, sftp):
        """Test symlinks can't escape the chroot via a symlinked directory"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        chroot = canonical_path('chroot')

        try:
            self._create_file('escaped')
            os.makedirs('chroot/d1/d2')

            # The link created below is dangling, which also checks that
            # the server handles missing targets on Windows, where they
            # can be left with 8.3 short names by realpath()
            for newdir in ('esc', 'd1/esc', 'd1/d2/esc'):
                depth = newdir.count('/') + 1
                await sftp.symlink('/', newdir)
                await sftp.symlink('../' * depth + 'escaped', newdir + '/pwn')

                # The link is really created in the chroot root, so its
                # target must stay inside the chroot
                resolved = canonical_path('chroot/pwn')

                self.assertTrue(resolved == chroot or
                                resolved.startswith(chroot + os.sep),
                                f'{newdir}: link escapes chroot: '
                                f'{os.readlink("chroot/pwn")}')

                self.assertEqual(os.readlink('chroot/pwn'), 'escaped')

                remove('chroot/pwn')
                remove(f'chroot/{newdir}')
        finally:
            remove('escaped chroot/d1 chroot/esc chroot/pwn')

    @sftp_test
    async def test_chroot_rename_symlink_failure(self, sftp):
        """Test a failed symlink rename leaves things alone with a root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._create_file('chroot/exists')
            await sftp.symlink('exists', 'link')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.rename('link', 'nodir/link')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.posix_rename('link', 'nodir/link')

            with self.assertRaises(SFTPError):
                await sftp.rename('link', 'exists')

            # The original link is still in place and nothing else was
            # created or changed
            self._check_link('chroot/link', 'exists')
            self.assertFalse(os.path.islink('chroot/exists'))
            self.assertFalse(os.path.lexists('chroot/nodir'))
        finally:
            remove('chroot/link chroot/exists')

    @sftp_test
    async def test_chroot_rename_symlink_special(self, sftp):
        """Test renaming dangling and directory symlinks with a root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('chroot/dir1')
            os.makedirs('chroot/real/sub')

            await sftp.symlink('nonexistent/file', 'dir1/dangling')
            await sftp.symlink('real/sub', 'dirlink')

            # A dangling link keeps pointing at the same (missing) path
            await sftp.rename('dir1/dangling', 'dangling')
            self.assertEqual(os.path.normpath(os.readlink('chroot/dangling')),
                             os.path.normpath('dir1/nonexistent/file'))

            # A link to a directory still resolves to that directory
            await sftp.posix_rename('dirlink', 'dir1/dirlink')
            self.assertEqual(os.path.normpath(os.readlink('chroot/dir1/dirlink')),
                             os.path.normpath('../real/sub'))
            self.assertTrue(os.path.samefile('chroot/dir1/dirlink',
                                             'chroot/real/sub'))
        finally:
            remove('chroot/dir1 chroot/real chroot/dangling chroot/dirlink')

    @sftp_test
    async def test_chroot_rename_symlink_replace(self, sftp):
        """Test renaming a symlink over an existing path with a root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('chroot/dir1')
            self._create_file('chroot/file')
            self._create_file('chroot/other')

            # A plain rename won't replace an existing path
            await sftp.symlink('file', 'link1')

            with self.assertRaises(SFTPError):
                await sftp.rename('link1', 'file')

            self._check_link('chroot/link1', 'file')

            # A POSIX rename replaces an existing file...
            await sftp.posix_rename('link1', 'file')
            self._check_link('chroot/file', 'file')
            self.assertFalse(os.path.lexists('chroot/link1'))

            # ...or an existing symlink to a file. (Windows can't replace
            # a directory symlink with a file symlink, just like os.replace)
            await sftp.symlink('file', 'link2')
            await sftp.symlink('other', 'link3')
            self._check_link('chroot/link3', 'other')

            await sftp.posix_rename('link2', 'link3')

            self._check_link('chroot/link3', 'file')
            self.assertFalse(os.path.lexists('chroot/link2'))

            # ...but not an existing directory, and then nothing changes
            await sftp.symlink('file', 'link4')

            with self.assertRaises(SFTPError):
                await sftp.posix_rename('link4', 'dir1')

            self._check_link('chroot/link4', 'file')
            self.assertTrue(os.path.isdir('chroot/dir1'))
            self.assertFalse(os.path.islink('chroot/dir1'))

            # Renaming a symlink to itself through a link to the root
            # does nothing, rather than removing it
            await sftp.symlink('/', 'esc')
            await sftp.posix_rename('link4', 'esc/link4')
            self._check_link('chroot/link4', 'file')

            # No temporary links are left behind
            self.assertEqual([name for name in os.listdir('chroot')
                              if name.endswith('.tmp')], [])
        finally:
            remove('chroot/dir1 chroot/file chroot/other chroot/link1 '
                   'chroot/link2 chroot/link3 chroot/link4 chroot/esc')

    def _check_contained(self, root):
        """Check that all symlinks under root resolve within the chroot"""

        chroot = canonical_path('chroot')

        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = os.path.join(dirpath, name)

                if os.path.islink(path):
                    resolved = canonical_path(path)

                    self.assertTrue(resolved == chroot or
                                    resolved.startswith(chroot + os.sep),
                                    f'{path} escapes chroot: '
                                    f'{os.readlink(path)}')

    def _check_link_text(self, link, target):
        """Check the exact target stored in a symlink"""

        link = os.readlink(link)

        if link.startswith('\\\\?\\'): # pragma: no cover
            link = link[4:]

        self.assertEqual(os.path.normpath(link), os.path.normpath(target))

    @sftp_test
    async def test_chroot_rename_dir_symlinks(self, sftp):
        """Test symlinks in a directory moved within a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('chroot/a/b/c/sub')
            self._create_file('chroot/file')
            self._create_file('chroot/a/b/c/x')

            await sftp.symlink('../../../file', 'a/b/c/rel')
            await sftp.symlink('../../../../file', 'a/b/c/sub/rel')
            await sftp.symlink('../x', 'a/b/c/sub/int')
            await sftp.symlink('/file', 'a/b/c/abs')
            await sftp.symlink('/a/b/c/x', 'a/b/c/absint')

            self._check_link_text('chroot/a/b/c/rel', '../../../file')

            # Moving the directory up must update links which point
            # outside of it, so they don't escape the chroot
            await sftp.rename('a/b/c', 'c')

            self._check_contained('chroot')
            self._check_link_text('chroot/c/rel', '../file')
            self._check_link_text('chroot/c/sub/rel', '../../file')
            self._check_link_text('chroot/c/sub/int', '../x')
            self._check_link_text('chroot/c/abs',
                                  os.path.realpath('chroot/file'))
            self._check_link_text('chroot/c/absint',
                                  os.path.realpath('chroot/c/x'))

            for name in ('rel', 'sub/rel', 'abs'):
                self.assertTrue(os.path.samefile(f'chroot/c/{name}',
                                                 'chroot/file'))

            for name in ('sub/int', 'absint'):
                self.assertTrue(os.path.samefile(f'chroot/c/{name}',
                                                 'chroot/c/x'))

            # Moving it back down must update them again
            await sftp.posix_rename('c', 'a/b/d')

            self._check_contained('chroot')
            self._check_link_text('chroot/a/b/d/rel', '../../../file')
            self._check_link_text('chroot/a/b/d/sub/int', '../x')
            self.assertTrue(os.path.samefile('chroot/a/b/d/sub/rel',
                                             'chroot/file'))
            self.assertTrue(os.path.samefile('chroot/a/b/d/absint',
                                             'chroot/a/b/d/x'))

            # Renaming within the same parent leaves links alone
            await sftp.rename('a/b/d', 'a/b/e')
            self._check_link_text('chroot/a/b/e/rel', '../../../file')
        finally:
            remove('chroot/a chroot/c chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_root_symlink(self, sftp):
        """Test a link to the root in a directory moved up in a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._create_file('chroot/file', 'inside')

            for rename in (sftp.rename, sftp.posix_rename):
                with self.subTest(rename=rename.__name__):
                    try:
                        os.makedirs('chroot/d0/d1/d2/d3')

                        # A link climbing exactly to the root is allowed,
                        # but moving its directory up must not let it
                        # climb past the root
                        await sftp.symlink('../../../..', 'd0/d1/d2/d3/l')
                        await rename('d0/d1/d2/d3', 'd3')

                        self._check_contained('chroot')
                        self._check_link_text('chroot/d3/l', '..')

                        async with sftp.open('d3/l/file') as f:
                            self.assertEqual(await f.read(), 'inside')
                    finally:
                        remove('chroot/d0 chroot/d3')
        finally:
            remove('chroot/d0 chroot/d3 chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_symlink_chain(self, sftp):
        """Test symlink chains in a directory moved within a changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            # A pre-existing link whose target only stays within the
            # chroot when resolved through another link must also be
            # updated, even though it is lexically inside the directory.
            # On POSIX, this resolves to a/file, but Windows resolves
            # '..' lexically, making it resolve to a/b/file instead.
            os.makedirs('chroot/a/b/c')
            self._create_file('chroot/a/file')
            self._create_file('chroot/a/b/file')
            os.symlink('.', 'chroot/a/b/c/s')
            os.symlink(os.path.join('s', '..', '..', 'file'),
                       'chroot/a/b/c/chain')

            target = os.path.realpath('chroot/a/b/c/chain')

            await sftp.rename('a/b/c', 'c')

            self._check_contained('chroot')
            self.assertTrue(os.path.samefile('chroot/c/chain', target))
        finally:
            remove('chroot/a chroot/c')

    @sftp_test
    async def test_chroot_rename_dir_symlink_outside(self, sftp):
        """Test moving a directory with a link outside the root is refused"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._create_file('outside')
            os.makedirs('chroot/a/b')
            os.symlink(os.path.join('..', '..', '..', 'outside'),
                       'chroot/a/b/rel')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.rename('a/b', 'b')

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.posix_rename('a/b', 'b')

            self.assertTrue(os.path.islink('chroot/a/b/rel'))
            self.assertFalse(os.path.lexists('chroot/b'))
        finally:
            remove('outside chroot/a chroot/b')

    @unittest.skipIf(sys.platform == 'win32', 'skip chmod tests on Windows')
    @sftp_test
    async def test_chroot_rename_dir_permission_denied(self, sftp):
        """Test moving a directory with links which can't be updated"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('chroot/a/b/locked')
            os.makedirs('chroot/a/b/hidden')
            self._create_file('chroot/file')

            await sftp.symlink('/file', 'a/b/locked/abs')
            await sftp.symlink('../../../file', 'a/b/locked/rel')

            for mode in (0o555, 0o000):
                with self.subTest(mode=oct(mode)):
                    # An unreadable directory can't be checked for links,
                    # and a link in a read-only directory can't be updated
                    os.chmod('chroot/a/b/locked', 0o755)
                    os.chmod('chroot/a/b/hidden', 0o755)
                    os.chmod('chroot/a/b/locked' if mode else
                             'chroot/a/b/hidden', mode)

                    with self.assertRaises(SFTPPermissionDenied):
                        await sftp.rename('a/b', 'b')

                    self.assertTrue(os.path.isdir('chroot/a/b'))
                    self.assertFalse(os.path.lexists('chroot/b'))
        finally:
            os.chmod('chroot/a/b/locked', 0o755)
            os.chmod('chroot/a/b/hidden', 0o755)
            remove('chroot/a chroot/b chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_update_failure(self, sftp):
        """Test a failure updating links in a moved directory is undone"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        symlink = os.symlink
        calls = []

        def _fail_second(*args, **kwargs):
            calls.append(args)

            if len(calls) == 2:
                raise OSError(errno.EIO, 'Simulated failure')

            symlink(*args, **kwargs)

        try:
            os.makedirs('chroot/a/b/c')
            self._create_file('chroot/file')

            await sftp.symlink('../../../file', 'a/b/c/rel1')
            await sftp.symlink('../../../file', 'a/b/c/rel2')

            # Fail creating the second updated link, after the first
            # has already been updated
            with patch('os.symlink', side_effect=_fail_second):
                with self.assertRaises(SFTPFailure):
                    await sftp.rename('a/b/c', 'c')

            # The directory and both links are back as they were, and
            # no temporary links are left behind
            self.assertFalse(os.path.lexists('chroot/c'))
            self._check_link_text('chroot/a/b/c/rel1', '../../../file')
            self._check_link_text('chroot/a/b/c/rel2', '../../../file')
            self._check_contained('chroot')
            self.assertEqual(sorted(os.listdir('chroot/a/b/c')),
                             ['rel1', 'rel2'])
        finally:
            remove('chroot/a chroot/c chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_undo_via_inner_link(self, sftp):
        """Test undoing a move with a path through a link in the directory"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for method in (sftp.rename, sftp.posix_rename):
            for oldpath, newpath in (('a/b/c/up/c', 'c'),
                                     ('a/b/c', 'a/b/c/top/c')):
                with self.subTest(method=method.__name__, oldpath=oldpath):
                    try:
                        os.makedirs('chroot/a/b/c')
                        self._create_file('chroot/file')

                        await sftp.symlink('../../../file', 'a/b/c/rel')
                        await sftp.symlink('..', 'a/b/c/up')
                        await sftp.symlink('../../..', 'a/b/c/top')

                        with patch('os.symlink', side_effect=OSError(
                                errno.EIO, 'Simulated failure')):
                            with self.assertRaises(SFTPFailure):
                                await method(oldpath, newpath)

                        self.assertFalse(os.path.lexists('chroot/c'))
                        self._check_link_text('chroot/a/b/c/rel',
                                              '../../../file')
                        self._check_contained('chroot')
                        self.assertEqual(sorted(os.listdir('chroot/a/b/c')),
                                         ['rel', 'top', 'up'])
                    finally:
                        remove('chroot/a chroot/c chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_undo_path_too_long(self, sftp):
        """Test undoing a move which makes the path of a link too long"""

        if sys.platform == 'win32': # pragma: no cover
            raise unittest.SkipTest('skip path limit test on Windows')

        path_max = os.pathconf('.', 'PC_PATH_MAX')
        name = 200*'n'

        # Leave room for the path of the moved directory, but not for
        # the path of the link with the long name in it
        parent_len = path_max - len(os.path.abspath('chroot')) - 150
        parent = 'p'

        while len(parent) < parent_len:
            parent += '/' + min(200, parent_len - len(parent))*'p'

        depth = parent.count('/') + 5
        deep = 'a' + depth*'/d'

        try:
            await sftp.makedirs(parent)
            await sftp.makedirs(deep + '/c')

            await sftp.symlink((depth + 2)*'../', deep + '/c/root')
            await sftp.symlink('..', deep + '/c/up')
            await sftp.symlink('../up', deep + '/c/' + name)

            with self.assertRaises(SFTPError):
                await sftp.rename(deep + '/c/up/c', parent + '/c')

            self.assertFalse(os.path.lexists('chroot/' + parent + '/c'))
            self.assertEqual(sorted(os.listdir('chroot/' + deep + '/c')),
                             sorted([name, 'root', 'up']))
            self.assertEqual(os.path.realpath('chroot/' + deep + '/c/root'),
                             os.path.realpath('chroot'))
        finally:
            remove('chroot/a chroot/p')

    async def _check_undo_failure(self, sftp, allowed, can_move,
                                  can_remove, remaining):
        """Check the result of failing to undo the move of a directory"""

        rename = os.rename
        symlink = os.symlink
        remove_link = os.remove

        links = 0
        moved = False

        def _rename(src, dst, *args, **kwargs):
            nonlocal moved

            if moved and not can_move:
                raise OSError(errno.EIO, 'Simulated failure')

            moved = True
            rename(src, dst, *args, **kwargs)

        def _symlink(*args, **kwargs):
            nonlocal links

            links += 1

            if links > allowed:
                raise OSError(errno.EIO, 'Simulated failure')

            symlink(*args, **kwargs)

        def _remove(path, *args, **kwargs):
            if not can_remove:
                raise OSError(errno.EIO, 'Simulated failure')

            remove_link(path, *args, **kwargs)

        try:
            os.makedirs('chroot/a/b/c')
            self._create_file('chroot/file')

            await sftp.symlink('../../../file', 'a/b/c/rel1')
            await sftp.symlink('../../../file', 'a/b/c/rel2')

            with patch('os.rename', _rename), \
                    patch('os.symlink', _symlink), \
                    patch('os.remove', _remove):
                with self.assertRaises(SFTPFailure):
                    await sftp.rename('a/b/c', 'c')

            path = 'chroot/a/b/c' if can_move else 'chroot/c'

            self.assertTrue(os.path.isdir(path))
            self.assertEqual(len(os.listdir(path)), remaining)

            if can_remove:
                self._check_contained('chroot')
        finally:
            remove('chroot/a chroot/c chroot/file')

    @sftp_test
    async def test_chroot_rename_dir_undo_failure(self, sftp):
        """Test links stay contained when a failed move can't be undone"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        # Links which can be created before failing, whether the directory
        # can be moved back, whether links can be removed, and the links
        # which should be left
        tests = (
            ('restore links', 1, True, True, 1),
            ('restore links, no remove', 1, True, False, 2),
            ('move back', 1, False, True, 1),
            ('move back, first link', 0, False, True, 0))

        for name, *args in tests:
            with self.subTest(name):
                await self._check_undo_failure(sftp, *args)

    @sftp_test
    async def test_chroot_makedirs(self, sftp):
        """Test creating a directory path"""

        try:
            await sftp.makedirs('dir/dir1')
            self.assertTrue(os.path.isdir('chroot/dir'))
            self.assertTrue(os.path.isdir('chroot/dir/dir1'))

            await sftp.makedirs('dir/dir2')
            self.assertTrue(os.path.isdir('chroot/dir/dir2'))

            await sftp.makedirs('dir/dir2', exist_ok=True)
            self.assertTrue(os.path.isdir('chroot/dir/dir2'))

            with self.assertRaises(SFTPFailure):
                await sftp.makedirs('/dir/dir2')

            self._create_file('chroot/file')
            with self.assertRaises(SFTPFailure):
                await sftp.makedirs('file/dir')
        finally:
            remove('chroot/dir')

    @sftp_test_v6
    async def test_chroot_makedirs_v6(self, sftp):
        """Test creating a directory path with SFTPv6"""

        try:
            await sftp.makedirs('dir/dir1')
            self.assertTrue(os.path.isdir('chroot/dir'))
            self.assertTrue(os.path.isdir('chroot/dir/dir1'))

            await sftp.makedirs('dir/dir2')
            self.assertTrue(os.path.isdir('chroot/dir/dir2'))

            await sftp.makedirs('dir/dir2', exist_ok=True)
            self.assertTrue(os.path.isdir('chroot/dir/dir2'))

            with self.assertRaises(SFTPFileAlreadyExists):
                await sftp.makedirs('/dir/dir2')

            self._create_file('chroot/file')
            with self.assertRaises(SFTPNotADirectory):
                await sftp.makedirs('file/dir')
        finally:
            remove('chroot/dir')

    @unittest.skipUnless(sys.platform == 'win32',
                         'backslash escape only applies on Windows')
    @sftp_test
    async def test_chroot_backslash(self, sftp): # pragma: cover only win32
        """Backslash paths must not escape the chroot on Windows"""

        try:
            self._create_file('secret')  # outside the jail

            with self.assertRaises(SFTPNoSuchFile):
                await sftp.open(rb'/..\secret', 'r')
        finally:
            remove('secret')

    @unittest.skipUnless(sys.platform == 'win32',
                         'backslash escape only applies on Windows')
    @sftp_test
    async def test_chroot_symlink_mixed_separators(
            self, sftp): # pragma: cover only win32
        """Test links with mixed separators in their path stay in the root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        # This looks like it is three levels deep when only '/' is treated
        # as a separator, but the link is really created in the root
        newpath = b'/a/b/c/..\\..\\..\\link'

        try:
            with self.subTest('symlink'):
                await sftp.symlink('../../../file', newpath)
                self._check_link('chroot/link', 'file')

            for func in (sftp.rename, sftp.posix_rename, sftp.link):
                remove('chroot/link chroot/old')

                with self.subTest(func.__name__):
                    await sftp.symlink('file', 'old')
                    await func('old', newpath)
                    self._check_link('chroot/link', 'file')

            remove('chroot/link chroot/old')

            with self.subTest('old path'):
                os.mkdir('chroot/dir')
                await sftp.symlink('file', 'dir/old')
                await sftp.rename(b'/a/b/c/..\\..\\..\\dir\\old', 'link')
                self._check_link('chroot/link', 'dir/file')
        finally:
            remove('chroot/link chroot/old chroot/dir')

    @unittest.skipUnless(sys.platform == 'win32',
                         'drive letter escape only applies on Windows')
    @sftp_test_v6
    async def test_chroot_symlink_drive(self, sftp): # pragma: cover only win32
        """Symlink targets with a drive letter must be refused on Windows"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('chroot/sub')

            for target in ('C:/Windows/win.ini', r'C:\Windows\win.ini',
                           'C:x', 'x/C:/y'):
                with self.subTest(target=target):
                    with self.assertRaises(SFTPInvalidFilename):
                        await sftp.symlink(target, 'sub/link')

                    self.assertFalse(os.path.lexists('chroot/sub/link'))
        finally:
            remove('chroot/sub')


class _TestSFTPRawInit(_CheckSFTP):
    """Unit tests for SFTP init requests sent over a raw session"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server"""

        return await cls.create_server(sftp_factory=True)

    async def _send_init(self, conn, version, *extensions):
        """Send an SFTP init request and return the response, if any"""

        writer, reader, _ = await conn.open_session(subsystem='sftp',
                                                    encoding=None)

        payload = Byte(FXP_INIT) + UInt32(version) + \
            b''.join(String(name) + String(data)
                     for name, data in extensions)
        writer.write(UInt32(len(payload)) + payload)

        try:
            pktlen = int.from_bytes(await reader.readexactly(4), 'big')
            return SSHPacket(await reader.readexactly(pktlen))
        except asyncio.IncompleteReadError:
            return None
        finally:
            writer.close()

    @asynctest
    async def test_malformed_extensions_in_init(self):
        """Test malformed informational extensions in an init request"""

        async with self.connect() as conn:
            packet = await self._send_init(
                conn, 3, (b'acl-supported', b''), (b'supported', b''),
                (b'supported2', b''), (b'vendor-id', b''))

            self.assertEqual(packet.get_byte(), FXP_VERSION)
            self.assertEqual(packet.get_uint32(), 3)

            async with conn.start_sftp_client() as sftp:
                self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_close_before_init(self):
        """Test closing a channel before a full init request is sent"""

        async with self.connect() as conn:
            for data in (b'', UInt32(5) + Byte(FXP_INIT)):
                with self.subTest(data=data):
                    writer, reader, _ = \
                        await conn.open_session(subsystem='sftp',
                                                encoding=None)

                    writer.write(data)
                    writer.write_eof()

                    self.assertEqual(await reader.read(), b'')
                    await writer.channel.wait_closed()

                    async with conn.start_sftp_client() as sftp:
                        self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_unsupported_version_in_init(self):
        """Test an unsupported version in an init request"""

        async with self.connect() as conn:
            self.assertIsNone(await self._send_init(conn, 2))

            async with conn.start_sftp_client() as sftp:
                self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_exit_status(self):
        """Test the exit status an SFTP server returns"""

        init = UInt32(5) + Byte(FXP_INIT) + UInt32(3)
        bad_init = UInt32(5) + Byte(FXP_INIT) + UInt32(2)
        bad_request = UInt32(1) + Byte(FXP_OPEN)

        async with self.connect() as conn:
            for data, status in ((init, 0), (bad_init, 1),
                                 (init + bad_request, 1)):
                with self.subTest(data=data):
                    writer, _, _ = await conn.open_session(subsystem='sftp',
                                                           encoding=None)

                    writer.write(data)
                    writer.write_eof()

                    await writer.channel.wait_closed()
                    self.assertEqual(writer.channel.get_exit_status(), status)


class _TestSFTPReadEOFWithAttrs(_CheckSFTP):
    """Unit test for SFTP server read EOF flags with SFTPAttrs from fstat"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns SFTPAttrs on fstat"""

        return await cls.create_server(sftp_factory=_SFTPAttrsSFTPServer,
                                       sftp_version=6)

    @sftp_test_v6
    async def test_get(self, sftp):
        """Test copying a file over SFTP"""

        try:
            self._create_file('src')
            await sftp.get('src', 'dst')
            self._check_file('src', 'dst')
        finally:
            remove('src dst')


class _TestSFTPUnknownError(_CheckSFTP):
    """Unit test for SFTP server returning unknown error"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns unknown error"""

        return await cls.create_server(sftp_factory=_SFTPAttrsSFTPServer)

    @sftp_test
    async def test_stat_error(self, sftp):
        """Test error when getting attributes of a file on an SFTP server"""

        with self.assertRaises(SFTPError) as exc:
            await sftp.stat('file')

        self.assertEqual(exc.exception.code, 99)


class _TestSFTPOpenError(_CheckSFTP):
    """Unit test for SFTP server returning error on file open"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns file I/O errors"""

        return await cls.create_server(sftp_factory=_OpenErrorSFTPServer,
                                       sftp_version=6)

    @sftp_test_v6
    async def test_open_error_v6(self, sftp):
        """Test error when opening a file on an SFTP server"""

        with self.assertRaises(SFTPInvalidFilename):
            await sftp.open('ENAMETOOLONG')

        with self.assertRaises(SFTPInvalidParameter):
            await sftp.open('EINVAL')

        with self.assertRaises(SFTPFailure):
            await sftp.open('ENXIO')


class _TestSFTPCancelParallelIO(_CheckSFTP):
    """Unit tests for cancellation of parallel SFTP requests"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=True)

    async def _check_cancel(self, sftp, operation):
        """Cancel blocked requests, then reuse the file and connection"""

        entered = asyncio.Event()
        release = asyncio.Event()
        pending = set()
        data = b'0123456789abcdef'
        method = 'write' if operation == 'write' else 'read'
        original = getattr(SFTPServer, method)

        async def delayed_io(server, *args):
            """Hold the response until the client cancels its requests"""

            entered.set()
            await release.wait()
            return original(server, *args)

        self._create_file('file', data)

        try:
            async with sftp.open('file', 'r+b', block_size=4,
                                 max_requests=4) as file:
                with patch.object(SFTPServer, method, delayed_io):
                    if operation == 'write':
                        request = file.write(data)
                    elif operation == 'read_parallel':
                        reader = await file.read_parallel(len(data))
                        request = anext(reader)
                    else:
                        request = file.read(len(data))

                    try:
                        task = asyncio.ensure_future(request)
                        await asyncio.wait_for(entered.wait(), 5)
                        pending = {task for task in asyncio.all_tasks()
                                   if getattr(task.get_coro(), '__qualname__', '') ==
                                   '_SFTPParallelIO._start_task'}
                        self.assertEqual(len(pending), 4)
                        task.cancel()

                        with self.assertRaises(asyncio.CancelledError):
                            await task

                        completed = all(task.done() for task in pending)
                        release.set()
                        self.assertTrue(completed)
                    finally:
                        release.set()

                await file.seek(0)
                self.assertEqual(await file.read(), data)
        finally:
            release.set()

            for task in pending:
                task.cancel()

            await asyncio.gather(*pending, return_exceptions=True)
            remove('file')

    @sftp_test
    async def test_read_cancel(self, sftp):
        """Test cancelling a parallel file read"""

        await self._check_cancel(sftp, 'read')

    @sftp_test
    async def test_write_cancel(self, sftp):
        """Test cancelling a parallel file write"""

        await self._check_cancel(sftp, 'write')

    @sftp_test
    async def test_read_parallel_cancel(self, sftp):
        """Test cancelling an asynchronous iterator of file reads"""

        await self._check_cancel(sftp, 'read_parallel')

    async def _check_progress_error(self, sftp, method):
        """Raise from a progress handler while copy requests are blocked"""

        class _ProgressError(Exception):
            """Exception raised by the progress handler"""

        release = asyncio.Event()
        pending = set()
        in_flight_at_close = []
        src_class = LocalFile if method == 'put' else asyncssh.SFTPClientFile
        original_read = src_class.read
        original_close = asyncssh.SFTPClientFile.close

        def _start_tasks():
            """Return the parallel I/O tasks which are still running"""

            return {task for task in asyncio.all_tasks()
                    if not task.done() and
                    getattr(task.get_coro(), '__qualname__', '') ==
                    '_SFTPParallelIO._start_task'}

        async def delayed_read(file, size, offset):
            """Let only the first block complete until files are closed"""

            if offset:
                await release.wait()

            return await original_read(file, size, offset)

        async def checked_close(file):
            """Record whether requests are still running at file close"""

            in_flight_at_close.append(bool(_start_tasks()))
            release.set()
            await original_close(file)

        def _fail_progress(*_):
            """Fail on the first progress report"""

            pending.update(_start_tasks())
            raise _ProgressError

        self._create_file('src', 64 * 'a')

        try:
            with patch.object(src_class, 'read', delayed_read), \
                    patch.object(asyncssh.SFTPClientFile, 'close',
                                 checked_close), \
                    patch.object(asyncssh.SFTPClient, 'supports_remote_copy',
                                 False):
                with self.assertRaises(_ProgressError):
                    await asyncio.wait_for(
                        getattr(sftp, method)(
                            'src', 'dst', block_size=4, max_requests=4,
                            progress_handler=_fail_progress), 5)

            self.assertTrue(pending)
            self.assertTrue(in_flight_at_close)
            self.assertFalse(any(in_flight_at_close))
        finally:
            release.set()

            for task in pending:
                task.cancel()

            await asyncio.gather(*pending, return_exceptions=True)
            remove('src dst')

    @sftp_test
    async def test_get_progress_error(self, sftp):
        """Test a progress handler error during a parallel get"""

        await self._check_progress_error(sftp, 'get')

    @sftp_test
    async def test_put_progress_error(self, sftp):
        """Test a progress handler error during a parallel put"""

        await self._check_progress_error(sftp, 'put')

    @sftp_test
    async def test_copy_progress_error(self, sftp):
        """Test a progress handler error during a parallel remote copy"""

        await self._check_progress_error(sftp, 'copy')


class _TestSFTPIOError(_CheckSFTP):
    """Unit test for SFTP server returning file I/O error"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns file I/O errors"""

        return await cls.create_server(sftp_factory=_IOErrorSFTPServer)

    def test_copy_error(self):
        """Test error when copying a file on an SFTP server"""

        @sftp_test
        async def _test_copy_error(self, sftp):
            """Test error when copying a file on an SFTP server"""

            try:
                self._create_file('src', 8*1024*1024*'\0')

                with self.assertRaises(SFTPFailure):
                    await sftp.copy('src', 'dst')
            finally:
                remove('src dst')

        with patch('asyncssh.sftp.SFTPServerHandler._extensions', []):
            # pylint: disable=no-value-for-parameter
            _test_copy_error(self)

    @sftp_test
    async def test_read_error(self, sftp):
        """Test error when reading a file on an SFTP server"""

        try:
            self._create_file('file', 8*1024*1024*'\0')

            async with sftp.open('file') as f:
                with self.assertRaises(SFTPFailure):
                    await f.read(8*1024*1024)

                with self.assertRaises(SFTPFailure):
                    async for _ in  await f.read_parallel(8*1024*1024):
                        pass
        finally:
            remove('file')

    @sftp_test
    async def test_write_error(self, sftp):
        """Test error when writing a file on an SFTP server"""

        try:
            with self.assertRaises(SFTPFailure):
                async with sftp.open('file', 'w') as f:
                    await f.write(8*1024*1024*'\0')
        finally:
            remove('file')


class _TestSFTPSmallBlockSize(_CheckSFTP):
    """Unit test for SFTP server with a small block size"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which uses a small block size"""

        return (await cls.create_server(
            sftp_factory=_SmallBlockSizeSFTPServer))

    @sftp_test
    async def test_read(self, sftp):
        """Test a large read on a server with a small block size"""

        try:
            data = os.urandom(65536)
            self._create_file('file', data)

            async with sftp.open('file', 'rb', block_size=16384) as f:
                result = await f.read(65536, 16384)

            self.assertEqual(result, data[16384:])
        finally:
            remove('file')

    @sftp_test
    async def test_get(self, sftp):
        """Test getting a file from an SFTP server with a small block size"""

        try:
            data = os.urandom(8*1024*1024)
            self._create_file('src', data)
            await sftp.get('src', 'dst')
            self._check_file('src', 'dst')
        finally:
            remove('src dst')

    @sftp_test
    async def test_remote_copy(self, sftp):
        """Test remote copy on an SFTP server with a small block size"""

        data = os.urandom(20000)

        # Lengths of 0 and past the end of the file copy the rest of it
        for offset, length, end in ((0, 0, 20000), (5000, 0, 20000),
                                    (0, 10000, 10000), (5000, 4096, 9096),
                                    (0, 30000, 20000)):
            with self.subTest(offset=offset, length=length):
                try:
                    self._create_file('src', data)

                    await sftp.remote_copy('src', 'dst', offset, length)

                    with open('dst', 'rb') as f:
                        self.assertEqual(f.read(), data[offset:end])
                finally:
                    remove('src dst')


class _TestSFTPReadEOFError(_CheckSFTP):
    """Unit test for SFTP server raising an error on reads at EOF"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which raises an error on reads at EOF"""

        return await cls.create_server(sftp_factory=_ReadEOFErrorSFTPServer)

    @sftp_test
    async def test_remote_copy(self, sftp):
        """Test remote copy to the end of a file"""

        for size in (0, 1000, 256*1024):
            with self.subTest(size=size):
                try:
                    self._create_file('src', os.urandom(size))
                    await sftp.remote_copy('src', 'dst')
                    self._check_file('src', 'dst')
                finally:
                    remove('src dst')


class _TestSFTPEOFDuringCopy(_CheckSFTP):
    """Unit test for SFTP server returning EOF during a file copy"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which truncates files when accessed"""

        return await cls.create_server(sftp_factory=_TruncateSFTPServer)

    @sftp_test
    async def test_get(self, sftp):
        """Test getting a file from an SFTP server truncated during the copy"""

        try:
            self._create_file('src', 8*1024*1024*'\0')

            with self.assertRaises(SFTPFailure):
                await sftp.get('src', 'dst', sparse=False)
        finally:
            remove('src dst')


class _TestSFTPFixedSize(_CheckSFTP):
    """Unit test for SFTP server which can't set the size of open files"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which rejects setting the size of files"""

        return await cls.create_server(sftp_factory=_FixedSizeSFTPServer)

    @sftp_test
    async def test_sparse_copy_trailing_hole(self, sftp):
        """Test copying a sparse file which ends in a hole"""

        for method in ('put', 'copy'):
            with self.subTest(method=method):
                try:
                    self._create_trailing_hole('src')
                    await getattr(sftp, method)('src', 'dst')
                    self._check_file('src', 'dst')
                finally:
                    remove('src dst')


class _TestSFTPUnknownSize(_CheckSFTP):
    """Unit tests for files which don't report their size"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which doesn't return the size of files"""

        return await cls.create_server(sftp_factory=_UnknownSizeSFTPServer,
                                       sftp_version=4)

    @sftp_test_v4
    async def test_read(self, sftp):
        """Test reading a file which doesn't report its size"""

        data = os.urandom(10000)

        try:
            self._create_file('file', data)

            for size in (0, None):
                for block_size in (-1, 0, 1024):
                    with self.subTest(size=size, block_size=block_size), \
                            patch.object(_UnknownSizeSFTPServer, 'size', size):
                        async with sftp.open('file', 'rb',
                                             block_size=block_size) as f:
                            self.assertEqual(await f.read(100), data[:100])
                            self.assertEqual(await f.read(), data[100:])
                            self.assertEqual(await f.tell(), len(data))
                            self.assertEqual(await f.read(), b'')

                            blocks = [block async for _, block in
                                      await f.read_parallel(offset=0)]
                            self.assertEqual(b''.join(blocks), data)
        finally:
            remove('file')

    @sftp_test_v4
    async def test_read_empty_data(self, sftp):
        """Test a server which returns empty data instead of EOF"""

        async def _read(_self, _handle, offset, size):
            """Return data without ever returning EOF"""

            return b'abcd'[offset:offset+size], False

        try:
            self._create_file('file')

            with patch('asyncssh.sftp.SFTPClientHandler.read', _read):
                async with sftp.open('file', 'rb') as f:
                    self.assertEqual(await f.read(), b'abcd')
        finally:
            remove('file')

    @sftp_test_v4
    async def test_read_past_end(self, sftp):
        """Test reading past the end of an empty file"""

        try:
            self._create_file('file', b'')

            async with sftp.open('file', 'rb') as f:
                self.assertEqual(await f.read(offset=10), b'')
                self.assertEqual(await f.tell(), 0)
        finally:
            remove('file')

    @sftp_test_v4
    async def test_copy(self, sftp):
        """Test copying a file which doesn't report its size"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, total_bytes):
            """Record progress of copy"""

            reports.append((bytes_copied, total_bytes))

        def _local_attrs(result):
            """Return attributes of a local file without its size"""

            attrs = from_local(result)
            attrs.size = 0
            return attrs

        from_local = SFTPAttrs.from_local

        for data in (os.urandom(10000), b''):
            for method in ('get', 'put', 'copy'):
                with self.subTest(method=method, size=len(data)):
                    reports: List[Tuple[int, int]] = []

                    try:
                        self._create_file('src', data)

                        with patch.object(SFTPAttrs, 'from_local',
                                          _local_attrs):
                            await getattr(sftp, method)(
                                'src', 'dst', block_size=1024,
                                progress_handler=_report_progress)

                        self._check_file('src', 'dst')
                        self.assertEqual(reports, [
                            (min(offset + 1024, len(data)), 0)
                            for offset in range(0, len(data) or 1, 1024)])
                    finally:
                        remove('src dst')

    @sftp_test_v4
    async def test_remote_only_copy(self, sftp):
        """Test a remote-only copy of a file which doesn't report its size"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, total_bytes):
            """Record progress of copy"""

            reports.append((bytes_copied, total_bytes))

        def _fstat(self, file_obj):
            """Return the size of files opened for writing"""

            attrs = hide_size(self, file_obj)

            if file_obj.writable(): # pragma: no branch
                attrs.size = os.fstat(file_obj.fileno()).st_size

            return attrs

        hide_size = _UnknownSizeSFTPServer.fstat

        for data in (os.urandom(10000), b''):
            for sparse in (False, True):
                for handler in (None, _report_progress):
                    with self.subTest(size=len(data), sparse=sparse,
                                      progress=bool(handler)):
                        reports: List[Tuple[int, int]] = []

                        try:
                            self._create_file('src', data)

                            with patch('asyncssh.sftp.SFTPClientHandler.read',
                                       side_effect=SFTPFailure('Client read')), \
                                    patch.object(_UnknownSizeSFTPServer,
                                                 'fstat', _fstat):
                                await sftp.copy('src', 'dst', sparse=sparse,
                                                progress_handler=handler,
                                                remote_only=True)

                            self._check_file('src', 'dst')
                            self.assertEqual(reports, [(len(data), 0)]
                                             if handler else [])
                        finally:
                            remove('src dst')

    @sftp_test_v4
    async def test_remote_only_copy_unknown_progress(self, sftp):
        """Test progress of a remote-only copy when its size isn't available"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, total_bytes):
            """Record progress of copy"""

            reports.append((bytes_copied, total_bytes))

        def _failing_fstat(_self, _file_obj):
            """Refuse to return the attributes of an open file"""

            raise SFTPPermissionDenied('Permission denied')

        for fstat in (_UnknownSizeSFTPServer.fstat, _failing_fstat):
            with self.subTest(fstat=fstat.__name__), \
                    patch.object(_UnknownSizeSFTPServer, 'fstat', fstat):
                reports: List[Tuple[int, int]] = []

                try:
                    self._create_file('src', b'abcd')

                    await sftp.copy('src', 'dst', remote_only=True,
                                    progress_handler=_report_progress)

                    self._check_file('src', 'dst')
                    self.assertEqual(reports, [(0, 0)])
                finally:
                    remove('src dst')

    @sftp_test_v4
    async def test_special_file(self, sftp):
        """Test that special files aren't read until EOF"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, total_bytes):
            """Record progress of copy"""

            reports.append((bytes_copied, total_bytes))

        reports: List[Tuple[int, int]] = []

        with patch.object(_UnknownSizeSFTPServer, 'filetype',
                          FILEXFER_TYPE_CHAR_DEVICE):
            try:
                self._create_file('src', b'abcd')

                async with sftp.open('src', 'rb') as f:
                    self.assertEqual(await f.read(), b'')

                await sftp.get('src', 'dst', progress_handler=_report_progress)
                self.assertEqual(os.path.getsize('dst'), 0)
                self.assertEqual(reports, [(0, 0)])
            finally:
                remove('src dst')


@unittest.skipIf(sys.platform == 'win32', 'skip non-blocking tests on Windows')
class _TestSFTPWaitingFile(_CheckSFTP):
    """Unit tests for reading files which wait for more data"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns files which wait for data"""

        return await cls.create_server(sftp_factory=_WaitingFileSFTPServer,
                                       sftp_version=6)

    @sftp_test
    async def test_read(self, sftp):
        """Test a read ending when no more data is available"""

        async with sftp.open('file', 'rb') as f:
            self.assertEqual(await f.read(), b'abcd')
            self.assertEqual(await f.read(10), b'')

    @sftp_test_v6
    async def test_read_v6(self, sftp):
        """Test a read ending when no more data is available with SFTPv6"""

        async with sftp.open('file', 'rb') as f:
            self.assertEqual(await f.read(), b'abcd')
            self.assertEqual(await f.read(10), b'')

    @asynctest
    async def test_local_read(self):
        """Test a local read ending when no more data is available"""

        for wrapper in (lambda f: f, io.BufferedReader):
            with self.subTest(wrapper=wrapper):
                f = LocalFile(wrapper(_WaitingFile()))

                try:
                    self.assertEqual(await f.read(10, 0), b'abcd')
                    self.assertEqual(await f.read(10, 4), b'')
                finally:
                    await f.close()


class _TestSFTPCopyData(_CheckSFTP):
    """Unit tests for SFTP server copy-data handling"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which limits file size"""

        return await cls.create_server(sftp_factory=_CopyDataCheckSFTPServer,
                                       sftp_version=6)

    @sftp_test
    async def test_remote_copy_same_file(self, sftp):
        """Test remote copy between non-overlapping ranges of a file"""

        try:
            data = os.urandom(256*1024)
            self._create_file('file', data + bytes(256*1024))

            async with sftp.open('file', 'r+b') as f:
                await sftp.remote_copy(f, f, 0, 256*1024, 256*1024)
                await sftp.remote_copy(f, f, 1024, 0, 0)

            with open('file', 'rb') as f:
                result = f.read()

            self.assertEqual(result, data[1024:] + data + data[-1024:])
        finally:
            remove('file')

    @sftp_test
    async def test_remote_copy_overlap(self, sftp):
        """Test remote copy to an overlapping range of the same file"""

        try:
            data = os.urandom(1024)
            self._create_file('file', data)

            async with sftp.open('file', 'r+b') as f:
                with self.assertRaises(SFTPFailure):
                    await sftp.remote_copy(f, f, 0, 1024, 512)

            with open('file', 'rb') as f:
                self.assertEqual(f.read(), data)
        finally:
            remove('file')

    @sftp_test
    async def test_remote_copy_overlap_to_end(self, sftp):
        """Test remote copy to end of file onto the same file"""

        try:
            data = os.urandom(256*1024)
            self._create_file('file', data)

            async with sftp.open('file', 'r+b') as f:
                with self.assertRaises(SFTPFailure):
                    await sftp.remote_copy(f, f, 0, 0, 256*1024)

            self.assertEqual(os.path.getsize('file'), 256*1024)
        finally:
            remove('file')

    @sftp_test
    async def test_remote_copy_overlap_other_handle(self, sftp):
        """Test remote copy to end of file onto another handle to it"""

        try:
            data = os.urandom(256*1024)
            self._create_file('file', data)

            async with sftp.open('file', 'rb') as src:
                async with sftp.open('file', 'r+b') as dst:
                    with self.assertRaises(SFTPFailure):
                        await sftp.remote_copy(src, dst, 0, 0, 256*1024)

            self.assertEqual(os.path.getsize('file'), 256*1024)
        finally:
            remove('file')

    def test_remote_copy_overlap_async_fstat(self):
        """Test remote copy overlap check with an async fstat"""

        async def _fstat(self, file_obj):
            """Return attributes of an open file asynchronously"""

            return SFTPServer.fstat(self, file_obj)

        @sftp_test
        async def _test_remote_copy_overlap_async_fstat(self, sftp):
            """Test remote copy to end of file onto another handle to it"""

            try:
                self._create_file('file', os.urandom(256*1024))

                async with sftp.open('file', 'rb') as src:
                    async with sftp.open('file', 'r+b') as dst:
                        with self.assertRaises(SFTPFailure):
                            await sftp.remote_copy(src, dst, 0, 0, 256*1024)

                self.assertEqual(os.path.getsize('file'), 256*1024)
            finally:
                remove('file')

        with patch.object(_CopyDataCheckSFTPServer, 'fstat', _fstat):
            # pylint: disable=no-value-for-parameter
            _test_remote_copy_overlap_async_fstat(self)

    def test_remote_copy_overlap_fstat_error(self):
        """Test remote copy overlap check when fstat fails"""

        def _fstat(self, file_obj):
            """Fail to return attributes of an open file"""

            raise SFTPFailure('fstat failed')

        @sftp_test
        async def _test_remote_copy_overlap_fstat_error(self, sftp):
            """Test remote copy to end of file onto another handle to it"""

            try:
                self._create_file('file', os.urandom(256*1024))

                async with sftp.open('file', 'rb') as src:
                    async with sftp.open('file', 'r+b') as dst:
                        with self.assertRaises(SFTPFailure):
                            await sftp.remote_copy(src, dst, 0, 0, 256*1024)

                self.assertEqual(os.path.getsize('file'), 1024*1024)
            finally:
                remove('file')

        with patch.object(_CopyDataCheckSFTPServer, 'fstat', _fstat):
            # pylint: disable=no-value-for-parameter
            _test_remote_copy_overlap_fstat_error(self)

    @sftp_test_v6
    async def test_remote_copy_overlap_v6(self, sftp):
        """Test remote copy overlap error code in SFTPv6"""

        try:
            self._create_file('file')

            async with sftp.open('file', 'r+b') as f:
                with self.assertRaises(SFTPInvalidParameter):
                    await sftp.remote_copy(f, f, 0, 0, 1)
        finally:
            remove('file')

    @sftp_test
    async def test_remote_copy_yields(self, sftp):
        """Test remote copy yielding to the event loop between blocks"""

        try:
            self._create_file('src', os.urandom(1024*1024))
            _CopyDataCheckSFTPServer.yields.clear()

            await sftp.remote_copy('src', 'dst')

            self._check_file('src', 'dst')
            self.assertGreater(len(_CopyDataCheckSFTPServer.yields), 1)
            self.assertTrue(all(_CopyDataCheckSFTPServer.yields))
        finally:
            remove('src dst')


class _TestSFTPEndlessCopy(_CheckSFTP):
    """Unit test for SFTP server stopping a copy when the client exits"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns endless data"""

        return await cls.create_server(sftp_factory=_EndlessSFTPServer)

    @asynctest
    async def test_remote_copy_disconnect(self):
        """Test endless remote copy stopping when the client disconnects"""

        try:
            self._create_file('src')
            _EndlessSFTPServer.reads = 0

            with track_calls('asyncssh.sftp.SFTPServerHandler.'
                             '_cleanup') as cleanups:
                async with self.connect() as conn:
                    sftp = await conn.start_sftp_client()
                    task = asyncio.ensure_future(
                        sftp.remote_copy('src', 'dst'))

                    await wait_for_condition(
                        lambda: _EndlessSFTPServer.reads >= 10)

                await asyncio.gather(task, return_exceptions=True)

                # The server can only clean up after the copy has stopped
                await wait_for_condition(lambda: cleanups)
        finally:
            remove('src dst')


class _TestSFTPReadBackpressure(_CheckSFTP):
    """Unit test for SFTP server flow control on read responses"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which counts reads"""

        return await cls.create_server(sftp_factory=_CountReadSFTPServer)

    @asynctest
    async def test_read_backpressure(self):
        """Test server stops reading when the client stops consuming data"""

        def send(pkttype, *args):
            """Send an SFTP packet"""

            payload = Byte(pkttype) + b''.join(args)
            writer.write(UInt32(len(payload)) + payload)

        async def recv():
            """Receive an SFTP packet"""

            pktlen = int.from_bytes(await reader.readexactly(4), 'big')
            return SSHPacket(await reader.readexactly(pktlen))

        try:
            self._create_file('file', os.urandom(1024*1024))
            _CountReadSFTPServer.reads = 0

            async with self.connect() as conn:
                writer, reader, _ = await conn.open_session(
                    subsystem='sftp', encoding=None)

                send(FXP_INIT, UInt32(3))
                self.assertEqual((await recv()).get_byte(), FXP_VERSION)

                send(FXP_OPEN, UInt32(0), String('file'),
                     UInt32(FXF_READ), UInt32(0))
                packet = await recv()
                self.assertEqual(packet.get_byte(), FXP_HANDLE)
                packet.get_uint32()
                handle = packet.get_string()

                reader.channel.pause_reading()

                with track_calls('asyncssh.stream.SSHStreamSession.'
                                 'pause_writing') as paused:
                    for i in range(32):
                        send(FXP_READ, UInt32(i + 1), String(handle),
                             UInt64(0), UInt32(1024*1024))

                    await sync_with_server(conn)
                    await wait_for_condition(lambda: paused)

                # Give the server a chance to do more reads than it should
                for _ in range(100):
                    await asyncio.sleep(0)

                self.assertLess(_CountReadSFTPServer.reads, 32)

                reader.channel.resume_reading()

                for _ in range(32):
                    packet = await recv()
                    self.assertEqual(packet.get_byte(), FXP_DATA)
                    packet.get_uint32()
                    self.assertEqual(len(packet.get_string()), 1024*1024)

                self.assertEqual(_CountReadSFTPServer.reads, 32)

                writer.close()
        finally:
            remove('file')


class _TestSFTPNotImplemented(_CheckSFTP):
    """Unit test for SFTP server returning not-implemented error"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns not-implemented errors"""

        return await cls.create_server(sftp_factory=_NotImplSFTPServer)

    @sftp_test
    async def test_symlink_error(self, sftp):
        """Test error when creating a symbolic link on an SFTP server"""

        with self.assertRaises(SFTPOpUnsupported):
            await sftp.symlink('file', 'link')


class _TestSFTPUncaughtError(_CheckSFTP):
    """Unit test for SFTP server raising an unexpected exception"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which raises an unexpected exception"""

        return await cls.create_server(sftp_factory=_UncaughtErrorSFTPServer)

    @sftp_test
    async def test_uncaught_error(self, sftp):
        """Test an unexpected exception is reported as a failure"""

        with self.assertRaisesRegex(SFTPFailure, 'Unexpected error'):
            await sftp.stat('file')

        # Make sure the session is still usable
        self.assertTrue(await sftp.realpath('/'))


class _TestSFTPLock(_CheckSFTP):
    """Unit test for SFTP server supporting byte range locks"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which accepts byte range locks"""

        return await cls.create_server(sftp_factory=_LockSFTPServer,
                                       sftp_version=6)

    @sftp_test_v6
    async def test_lock(self, sftp):
        """Test locking and unlocking with non-async server callbacks"""

        try:
            async with sftp.open('file', 'w') as f:
                await f.lock(0, 0, FXF_BLOCK_READ)
                await f.unlock(0, 0)
        finally:
            remove('file')


class _TestSFTPFileType(_CheckSFTP):
    """Unit test for SFTP server formatting directory listings"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns a fixed directory listing"""

        return await cls.create_server(sftp_factory=_FileTypeSFTPServer)

    @sftp_test
    async def test_filetype(self, sftp):
        """Test permission to filetype conversion in SFTP readdir call"""

        for file in await sftp.readdir('/'):
            self.assertEqual(file.filename, str(file.attrs.type))


class _TestSFTPLongname(_CheckSFTP):
    """Unit test for SFTP server formatting directory listings"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns a fixed directory listing"""

        return await cls.create_server(sftp_factory=_LongnameSFTPServer)

    @sftp_test
    async def test_longname(self, sftp):
        """Test long name formatting in SFTP readdir call"""

        for file in await sftp.readdir('/'):
            self.assertEqual(file.longname[56:], file.filename)

    @sftp_test
    async def test_glob_hidden(self, sftp):
        """Test a glob pattern match on hidden files"""

        self.assertEqual((await sftp.glob('/.*')), ['/.file'])

    @unittest.skipIf(sys.platform == 'win32', 'skip uid/gid tests on Windows')
    @sftp_test
    async def test_getpwuid_error(self, sftp):
        """Test long name formatting where user name can't be resolved"""

        with patch('pwd.getpwuid', _getpwuid_error):
            result = await sftp.readdir('/')

        self.assertEqual(result[3].longname[16:24], '        ')
        self.assertEqual(result[4].longname[16:24], '0       ')

    @unittest.skipIf(sys.platform == 'win32', 'skip uid/gid tests on Windows')
    @sftp_test
    async def test_getgrgid_error(self, sftp):
        """Test long name formatting where group name can't be resolved"""

        with patch('grp.getgrgid', _getgrgid_error):
            result = await sftp.readdir('/')

        self.assertEqual(result[3].longname[25:33], '        ')
        self.assertEqual(result[4].longname[25:33], '0       ')

    @sftp_test
    async def test_strftime_error(self, sftp):
        """Test long name formatting with strftime not supporting %e"""

        orig_strftime = time.strftime

        def strftime_error(fmt, t):
            """Simulate Windows strftime that doesn't support %e"""

            if '%e' in fmt:
                raise ValueError
            else:
                return orig_strftime(fmt, t)

        with patch('time.strftime', strftime_error):
            result = await sftp.readdir('/')

        self.assertEqual(result[3].longname[51:55], '    ')
        self.assertIn(result[4].longname[51:55], ('1969', '1970'))


class _TestSFTPLargeListDir(_CheckSFTP):
    """Unit test for SFTP server returning large listdir result"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns a large listdir result"""

        return await cls.create_server(sftp_factory=_LargeDirSFTPServer)

    @sftp_test
    async def test_large_listdir(self, sftp):
        """Test large listdir result"""

        self.assertEqual(len(await sftp.readdir('/')), 100000)


@unittest.skipIf(sys.platform == 'win32', 'skip statvfs tests on Windows')
class _TestSFTPStatVFS(_CheckSFTP):
    """Unit test for SFTP server filesystem attributes"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns fixed filesystem attrs"""

        return await cls.create_server(sftp_factory=_StatVFSSFTPServer)

    def _check_statvfs(self, sftp_statvfs):
        """Check if filesystem attributes are equal"""

        expected_statvfs = _StatVFSSFTPServer.expected_statvfs

        self.assertEqual(sftp_statvfs.bsize, expected_statvfs.bsize)
        self.assertEqual(sftp_statvfs.frsize, expected_statvfs.frsize)
        self.assertEqual(sftp_statvfs.blocks, expected_statvfs.blocks)
        self.assertEqual(sftp_statvfs.bfree, expected_statvfs.bfree)
        self.assertEqual(sftp_statvfs.bavail, expected_statvfs.bavail)
        self.assertEqual(sftp_statvfs.files, expected_statvfs.files)
        self.assertEqual(sftp_statvfs.ffree, expected_statvfs.ffree)
        self.assertEqual(sftp_statvfs.favail, expected_statvfs.favail)
        self.assertEqual(sftp_statvfs.fsid, expected_statvfs.fsid)
        self.assertEqual(sftp_statvfs.flags, expected_statvfs.flags)
        self.assertEqual(sftp_statvfs.namemax, expected_statvfs.namemax)

        self.assertEqual(repr(sftp_statvfs), repr(expected_statvfs))

    @sftp_test
    async def test_statvfs(self, sftp):
        """Test getting attributes on a filesystem"""

        self._check_statvfs(await sftp.statvfs('.'))

    @sftp_test
    async def test_file_statvfs(self, sftp):
        """Test getting attributes on the filesystem containing an open file"""

        f = None

        try:
            self._create_file('file')

            f = await sftp.open('file')
            self._check_statvfs(await f.statvfs())
        finally:
            if f: # pragma: no branch
                await f.close()

            remove('file')


@unittest.skipIf(sys.platform == 'win32', 'skip chown tests on Windows')
class _TestSFTPChown(_CheckSFTP):
    """Unit test for SFTP server file ownership"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which simulates file ownership changes"""

        return await cls.create_server(sftp_factory=_ChownSFTPServer,
                                       sftp_version=6)

    @sftp_test
    async def test_chown(self, sftp):
        """Test changing ownership of a file"""

        try:
            self._create_file('file')
            await sftp.chown('file', 1, 2)
            attrs = await sftp.stat('file')
            self.assertEqual(attrs.uid, 1)
            self.assertEqual(attrs.gid, 2)
        finally:
            remove('file')

    @sftp_test_v4
    async def test_chown_v4(self, sftp):
        """Test changing ownership of a file with SFTPv4"""

        try:
            self._create_file('file')
            await sftp.chown('file', owner='root', group='wheel')
            attrs = await sftp.stat('file')
            self.assertEqual(attrs.owner, 'root')
            self.assertEqual(attrs.group, 'wheel')
        finally:
            remove('file')


class _TestSFTPAttrs(unittest.TestCase):
    """Unit test for SFTPAttrs object"""

    def test_owner_group_lookup_unavailable(self):
        """Test owner and group lookup without the pwd and grp modules"""

        with patch('asyncssh.sftp._pwd_available', False):
            self.assertEqual(_lookup_uid('1'), 1)
            self.assertEqual(_lookup_gid('2'), 2)
            self.assertEqual(_lookup_user(1), '1')
            self.assertEqual(_lookup_group(2), '2')

    def test_socket_type(self):
        """Test encoding of socket file type, which was added in SFTPv5"""

        attrs = SFTPAttrs(type=FILEXFER_TYPE_SOCKET)

        for version, filetype in ((4, FILEXFER_TYPE_SPECIAL),
                                  (5, FILEXFER_TYPE_SOCKET)):
            with self.subTest(version=version):
                packet = SSHPacket(attrs.encode(version))
                self.assertEqual(SFTPAttrs.decode(packet, version).type,
                                 filetype)

    def test_attrs(self):
        """Test encoding and decoding of SFTP attributes"""

        for kwargs in ({'size': 1234},
                       {'uid': 1, 'gid': 2},
                       {'permissions': 0o7777},
                       {'atime': 1, 'mtime': 2},
                       {'extended': [(b'a1', b'v1'), (b'a2', b'v2')]}):
            attrs = SFTPAttrs(**kwargs)
            packet = SSHPacket(attrs.encode(3))
            self.assertEqual(repr(SFTPAttrs.decode(packet, 3)), repr(attrs))

        for kwargs in ({'type': FILEXFER_TYPE_REGULAR},
                       {'size': 1234},
                       {'owner': 'a', 'group': 'b'},
                       {'permissions': 0o7777},
                       {'atime': 1, 'atime_ns': 2},
                       {'crtime': 3, 'crtime_ns': 4},
                       {'mtime': 5, 'mtime_ns': 6},
                       {'atime': 7, 'crtime': 8, 'mtime': 9},
                       {'acl': b''}):
            attrs = SFTPAttrs(**kwargs)
            packet = SSHPacket(attrs.encode(4))
            self.assertEqual(repr(SFTPAttrs.decode(packet, 4)), repr(attrs))

            packet = SSHPacket(SFTPAttrs(uid=1, gid=2).encode(4))
            self.assertEqual(repr(SFTPAttrs.decode(packet, 4)),
                             repr(SFTPAttrs(owner='1', group='2')))

        for kwargs in ({'type': FILEXFER_TYPE_REGULAR},
                       {'size': 1234},
                       {'owner': 'a', 'group': 'b'},
                       {'permissions': 0o7777},
                       {'atime': 1, 'atime_ns': 2},
                       {'crtime': 3, 'crtime_ns': 4},
                       {'mtime': 5, 'mtime_ns': 6},
                       {'atime': 7, 'crtime': 8, 'mtime': 9},
                       {'acl': b''},
                       {'attrib_bits': FILEXFER_ATTR_BITS_READONLY,
                        'attrib_valid': FILEXFER_ATTR_BITS_READONLY}):
            attrs = SFTPAttrs(**kwargs)
            packet = SSHPacket(attrs.encode(5))
            self.assertEqual(repr(SFTPAttrs.decode(packet, 5)), repr(attrs))

        for kwargs in ({'type': FILEXFER_TYPE_REGULAR},
                       {'size': 1234, 'alloc_size': 5678},
                       {'owner': 'a', 'group': 'b'},
                       {'permissions': 0o7777},
                       {'atime': 1, 'atime_ns': 2},
                       {'crtime': 3, 'crtime_ns': 4},
                       {'mtime': 5, 'mtime_ns': 6},
                       {'ctime': 7, 'ctime_ns': 8},
                       {'atime': 7, 'crtime': 8, 'mtime': 9, 'ctime': 10},
                       {'acl': b''},
                       {'attrib_bits': FILEXFER_ATTR_BITS_READONLY,
                        'attrib_valid': FILEXFER_ATTR_BITS_READONLY},
                       {'text_hint': FILEXFER_ATTR_KNOWN_TEXT},
                       {'mime_type': 'application/octet-stream'},
                       {'untrans_name': b'\xff'},
                       {'extended': [(b'a1', b'v1'), (b'a2', b'v2')]}):
            attrs = SFTPAttrs(**kwargs)
            packet = SSHPacket(attrs.encode(6))
            self.assertEqual(repr(SFTPAttrs.decode(packet, 6)), repr(attrs))

    def test_attrs_out_of_range_times(self):
        """Test encoding and decoding times before 1970 or after 2106"""

        attrs = SFTPAttrs(atime=-1, mtime=2**32 + 5)
        packet = SSHPacket(attrs.encode(3))
        self.assertEqual(repr(SFTPAttrs.decode(packet, 3)),
                         repr(SFTPAttrs(atime=0, mtime=2**32 - 1)))

        for version in (4, 5, 6):
            with self.subTest(version=version):
                kwargs = {'atime': -1, 'atime_ns': 5,
                          'crtime': -2**40, 'crtime_ns': 0,
                          'mtime': 2**40, 'mtime_ns': 6}

                if version == 6:
                    kwargs.update(ctime=-2**63, ctime_ns=7)

                attrs = SFTPAttrs(**kwargs)
                packet = SSHPacket(attrs.encode(version))
                self.assertEqual(repr(SFTPAttrs.decode(packet, version)),
                                 repr(attrs))

                attrs = SFTPAttrs(atime=-2**64, mtime=2**64)
                packet = SSHPacket(attrs.encode(version))
                self.assertEqual(repr(SFTPAttrs.decode(packet, version)),
                                 repr(SFTPAttrs(atime=-2**63,
                                                mtime=2**63 - 1)))

    def test_attrs_str_out_of_range_times(self):
        """Test formatting times the platform can't convert"""

        attrs = SFTPAttrs(atime=2**62, mtime=-2**63, mtime_ns=1)
        self.assertIn(f'atime: {2**62}', str(attrs))
        self.assertIn(f'mtime: {-2**63}', str(attrs))

    def test_illegal_attrs(self):
        """Test decoding illegal SFTP attributes value"""

        with self.assertRaises(SFTPBadMessage):
            SFTPAttrs.decode(SSHPacket(UInt32(FILEXFER_ATTR_OWNERGROUP)), 3)

        for version in range(4, 7):
            with self.assertRaises(SFTPBadMessage):
                SFTPAttrs.decode(SSHPacket(
                    UInt32(FILEXFER_ATTR_UIDGID)), version)

        with self.assertRaises(SFTPOwnerInvalid):
            SFTPAttrs.decode(SSHPacket(
                SFTPAttrs(owner=b'\xff', group='').encode(6)), 6)

        with self.assertRaises(SFTPGroupInvalid):
            SFTPAttrs.decode(SSHPacket(
                SFTPAttrs(owner='', group=b'\xff').encode(6)), 6)

        with self.assertRaises(SFTPBadMessage):
            SFTPAttrs.decode(SSHPacket(
                SFTPAttrs(mime_type=b'\xff').encode(6)), 6)


class _TestSFTPNonstandardSymlink(_CheckSFTP):
    """Unit tests for SFTP server with non-standard symlink order"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server for the tests to use"""

        return await cls.create_server(server_version='OpenSSH',
                                       sftp_factory=_SymlinkSFTPServer)

    @asynctest
    async def test_nonstandard_symlink_client(self):
        """Test creating a symlink with opposite argument order"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            async with self.connect(client_version='OpenSSH') as conn:
                async with conn.start_sftp_client() as sftp:
                    await sftp.symlink('link', 'file')
                    self._check_link('link', 'file')
        finally:
            remove('file link')


@add_async_tests(_TestSFTP)
class _TestSFTPAsync(_CheckSFTP):
    """Unit test for an async SFTPServer"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server with async callbacks"""

        return await cls.create_server(sftp_factory=_AsyncSFTPServer,
                                       sftp_version=6)

    @sftp_test
    async def test_async_realpath(self, sftp):
        """Test canonicalizing a path on an async SFTP server"""

        self.assertEqual((await sftp.realpath('dir/../file')),
                         posixpath.join((await sftp.getcwd()), 'file'))

    @sftp_test_v6
    async def test_async_realpath_v6(self, sftp):
        """Test canonicalizing a path on an async SFTPv6 server"""

        self._create_file('file1')

        self.assertEqual((await sftp.realpath('dir/../file')),
                         posixpath.join((await sftp.getcwd()), 'file'))

        name = await sftp.realpath('dir/../file1', check=FXRP_STAT_ALWAYS)
        self.assertEqual(name.attrs.type, FILEXFER_TYPE_REGULAR)


class _TestSFTPInvalidFilename(_CheckSFTP):
    """Test a server sending back an invalid filename in scandir"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=_InvalidFilenameSFTPServer)

    @sftp_test
    async def test_invalid_filename(self, sftp):
        """Test a server returning an invalid filename in scandir"""

        try:
            os.mkdir('src')

            with self.assertRaises(SFTPBadMessage):
                await sftp.get('src', 'dst', recurse=True)
        finally:
            remove('src dst')

    @sftp_test
    async def test_invalid_filename_glob(self, sftp):
        """Test a server returning an invalid filename from glob in scandir"""

        try:
            os.mkdir('src')

            with self.assertRaises(SFTPBadMessage):
                await sftp.mget('src/*', 'dst', recurse=True)
        finally:
            remove('src dst')

    @sftp_test
    async def test_invalid_filename_rmtree(self, sftp):
        """Test a server returning an invalid filename in scandir in rmtree"""

        try:
            os.mkdir('src')

            with self.assertRaises(SFTPBadMessage):
                await sftp.rmtree('src')
        finally:
            remove('src')


class _EndlessDirSFTPServer(SFTPServer):
    """Return an endless tree of nested directories"""

    _attrs = SFTPAttrs(type=FILEXFER_TYPE_DIRECTORY,
                       permissions=stat.S_IFDIR | 0o755)

    listings = 0

    def stat(self, path):
        """Report all paths as being directories"""

        return self._attrs

    lstat = stat

    async def scandir(self, path):
        """Return a single subdirectory in every directory"""

        type(self).listings += 1
        yield SFTPName(b'd', attrs=self._attrs)


class _TestSFTPEndlessDir(_CheckSFTP):
    """Unit test for a server returning endlessly nested directories"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=_EndlessDirSFTPServer)

    @sftp_test
    async def test_endless_dir_glob(self, sftp):
        """Test limiting glob matches on endlessly nested directories"""

        for method, args in (('glob', ()), ('glob_sftpname', ()),
                             ('mget', ('dst',)), ('mcopy', ('dst',))):
            with self.subTest(method=method):
                _EndlessDirSFTPServer.listings = 0

                with self.assertRaises(SFTPFailure):
                    await getattr(sftp, method)('**', *args)

                self.assertEqual(_EndlessDirSFTPServer.listings, 129)

    @sftp_test
    async def test_endless_dir_rmtree(self, sftp):
        """Test limiting rmtree on endlessly nested directories"""

        for ignore_errors in (False, True):
            with self.subTest(ignore_errors=ignore_errors):
                _EndlessDirSFTPServer.listings = 0

                if ignore_errors:
                    await sftp.rmtree('dir', ignore_errors=True)
                else:
                    with self.assertRaises(SFTPFailure):
                        await sftp.rmtree('dir')

                self.assertEqual(_EndlessDirSFTPServer.listings, 128)


class _CheckSCP(_CheckSFTP):
    """Utility functions for AsyncSSH SCP unit tests"""

    _scp_server: Tuple[str, int]

    @classmethod
    async def asyncSetUpClass(cls):
        """Set up SCP target host/port tuple"""

        await super().asyncSetUpClass()

        cls._scp_server = (cls._server_addr, cls._server_port)

    @classmethod
    async def start_server(cls):
        """Start an SFTP server with SCP enabled for the tests to use"""

        return await cls.create_server(sftp_factory=True, allow_scp=True)

    async def _check_scp(self, src, dst, data=(), **kwargs):
        """Check copying a file over SCP"""

        try:
            self._create_file('src', data)
            await scp(src, dst, **kwargs)
            self._check_file('src', 'dst')
        finally:
            remove('src dst')

    async def _check_progress(self, src, dst):
        """Check copying a file over SCP with progress reporting"""

        def _report_progress(_srcpath, _dstpath, bytes_copied, _total_bytes):
            """Monitor progress of copy"""

            reports.append(bytes_copied)

        for size in (0, 100000):
            with self.subTest(size=size):
                reports: List[Any] = []

                await self._check_scp(src, dst, size * 'a', block_size=8192,
                                      progress_handler=_report_progress)

                self.assertEqual(len(reports), (size // 8192) + 1)
                self.assertEqual(reports[-1], size)

    async def _check_cancel(self, src, dst):
        """Check cancelling a file transfer over SCP"""

        def _cancel(_srcpath, _dstpath, _bytes_copied, _total_bytes):
            """Cancel transfer"""

            task.cancel()

        def _removed():
            """Try to remove the files, returning if they're both gone"""

            remove('src dst')
            return not os.path.exists('src') and not os.path.exists('dst')

        try:
            self._create_file('src', 1024*8192 * 'a')

            coro = scp(src, dst, block_size=8192, progress_handler=_cancel)
            task = asyncio.create_task(coro)

            with self.assertRaises(asyncio.CancelledError):
                await task
        finally:
            # On Windows, files can't be removed until the server closes them
            await wait_for_condition(_removed)


class _TestSCP(_CheckSCP):
    """Unit tests for AsyncSSH SCP client and server"""

    @also_async
    @asynctest
    async def test_get(self):
        """Test getting a file over SCP"""

        for src in ('src', b'src', Path('src')):
            for dst in ('dst', b'dst', Path('dst')):
                with self.subTest(src=type(src), dst=type(dst)):
                    await self._check_scp((self._scp_server, src), dst)

    @asynctest
    async def test_session_events(self):
        """Test SCP and SFTP sessions receiving signals and other events"""

        async with self.connect() as conn:
            for kwargs in ({'command': 'scp -t .'}, {'subsystem': 'sftp'}):
                with self.subTest(**kwargs):
                    process = await conn.create_process(encoding=None,
                                                        **kwargs)

                    process.send_break(1000)
                    process.change_terminal_size(80, 24)
                    await sync_with_server(conn)
                    self.assertFalse(process.is_closing())

                    process.terminate()
                    result = await asyncio.wait_for(process.wait(), 5)
                    self.assertEqual(result.exit_signal[0], 'TERM')

                    async with conn.start_sftp_client() as sftp:
                        self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_get_progress(self):
        """Test getting a file over SCP with progress reporting"""

        await self._check_progress((self._scp_server, 'src'), 'dst')

    @asynctest
    async def test_get_cancel(self):
        """Test cancelling a get of a file over SCP"""

        await self._check_cancel((self._scp_server, 'src'), 'dst')

    @also_async
    @asynctest
    async def test_get_preserve(self):
        """Test getting a file with preserved attributes over SCP"""

        try:
            self._create_file('src', utime=(1, 2))
            await scp((self._scp_server, 'src'), 'dst', preserve=True)
            self._check_file('src', 'dst', preserve=True, check_atime=False)
        finally:
            remove('src dst')

    @also_async
    @asynctest
    async def test_get_recurse(self):
        """Test recursively getting a directory over SCP"""

        try:
            os.mkdir('src')
            self._create_file('src/file1')

            await scp((self._scp_server, 'src'), 'dst', recurse=True)

            self._check_file('src/file1', 'dst/file1')
        finally:
            remove('src dst')

    @asynctest
    async def test_get_error_handler(self):
        """Test getting multiple files over SCP with error handler"""

        def err_handler(exc):
            """Catch error for non-recursive copy of directory"""

            self.assertEqual(exc.reason, 'scp: Not a regular file: src2')

        try:
            self._create_file('src1')
            os.mkdir('src2')
            os.mkdir('dst')

            await scp((self._scp_server, 'src*'), 'dst',
                      error_handler=err_handler)

            self._check_file('src1', 'dst/src1')
        finally:
            remove('src1 src2 dst')

    @asynctest
    async def test_get_glob_non_ascii(self):
        """Test getting files over SCP with a wildcard matching non-ASCII"""

        try:
            self._create_file('cafe')
            self._create_file('café')
            os.mkdir('dst')

            await scp((self._scp_server, 'caf?'), 'dst')

            self._check_file('cafe', 'dst/cafe')
            self._check_file('café', 'dst/café')
        finally:
            remove('cafe café dst')

    @asynctest
    async def test_get_recurse_existing(self):
        """Test getting a directory over SCP where target dir exists"""

        try:
            os.mkdir('src')
            os.mkdir('dst')
            os.mkdir('dst/src')
            self._create_file('src/file1')

            await scp((self._scp_server, 'src'), 'dst', recurse=True)

            self._check_file('src/file1', 'dst/src/file1')
        finally:
            remove('src dst')

    def _check_link_target(self, target, changed):
        """Check whether a file reached through a symlink was changed"""

        with open(target) as f:
            self.assertEqual(f.read(), 'new' if changed else 'old')

    @asynctest
    async def test_get_dir_symlink_outside(self):
        """Test getting a directory over SCP with a symlink leading outside"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for link in ('dst/src', 'dst/src/dir', 'dst/src/dir/file'):
            with self.subTest(link=link):
                try:
                    os.makedirs('src/dir')
                    self._create_file('src/dir/file', 'new')
                    os.makedirs('other/dir')
                    self._create_file('other/file', 'old')
                    self._create_file('other/dir/file', 'old')

                    os.makedirs(os.path.dirname(link))
                    target = 'other/file' if link.endswith('file') else 'other'
                    os.symlink(os.path.abspath(target), link,
                               target_is_directory=target == 'other')

                    with self.assertRaises(SFTPBadMessage):
                        await scp((self._scp_server, 'src'), 'dst',
                                  recurse=True)

                    self._check_link_target('other/file', False)
                    self._check_link_target('other/dir/file', False)
                finally:
                    remove('src dst other')

    @asynctest
    async def test_get_dir_symlink_inside(self):
        """Test getting a directory over SCP with a symlink staying inside"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('src/dir')
            self._create_file('src/dir/file', 'new')
            os.makedirs('dst/src/real')
            self._create_file('dst/src/real/file', 'old')
            os.symlink('real', 'dst/src/dir', target_is_directory=True)

            await scp((self._scp_server, 'src'), 'dst', recurse=True)

            self._check_link_target('dst/src/real/file', True)
        finally:
            remove('src dst')

    @asynctest
    async def test_get_file_symlink(self):
        """Test getting files over SCP where the target is a symlink"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            errors: List[Exception] = []

            self._create_file('src1', 'new')
            self._create_file('src2', 'new')
            self._create_file('other', 'old')
            os.mkdir('dst')
            os.symlink(os.path.abspath('other'), 'dst/src1')

            await scp((self._scp_server, 'src*'), 'dst',
                      error_handler=errors.append)

            self.assertEqual([type(exc) for exc in errors], [SFTPBadMessage])
            self._check_link_target('other', False)
            self._check_file('src2', 'dst/src2')

            # A symlink given as the full destination path is followed
            await scp((self._scp_server, 'src1'), 'dst/src1')
            self._check_link_target('other', True)
        finally:
            remove('src1 src2 dst other')

    @asynctest
    async def test_get_dir_symlink_requested(self):
        """Test getting a directory over SCP into a requested symlink"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            self._create_file('src/file', 'new')
            os.mkdir('other')
            os.symlink('other', 'dst', target_is_directory=True)

            await scp((self._scp_server, 'src'), 'dst', recurse=True)

            self._check_link_target('other/src/file', True)
        finally:
            remove('src dst other')

    @asynctest
    async def test_put_symlink(self):
        """Test putting a file over SCP where the target is a symlink"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._create_file('src', 'new')
            self._create_file('other', 'old')
            os.mkdir('dst')
            os.symlink(os.path.abspath('other'), 'dst/src')

            await scp('src', (self._scp_server, 'dst'))

            self._check_link_target('other', True)
        finally:
            remove('src dst other')

    @unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
    @asynctest
    async def test_copy_to_pipe(self):
        """Test getting and putting a file over SCP to a named pipe"""

        try:
            self._create_file('src')
            make_pipe('pipe')

            with self.assertRaisesRegex(SFTPFailure, 'named pipes'):
                await scp((self._scp_server, 'src'), 'pipe')

            with self.assertRaisesRegex(SFTPFailure, 'named pipes'):
                await scp('src', (self._scp_server, 'pipe'))
        finally:
            remove('src pipe')

    @also_async
    @unittest.skipIf(sys.platform == 'win32',
                     'skip permission tests on Windows')
    @asynctest
    async def test_get_not_permitted(self):
        """Test getting a file with no read permissions over SCP"""

        try:
            self._create_file('src', mode=0)

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src'), 'dst')
        finally:
            remove('src dst')

    @asynctest
    async def test_get_directory_as_file(self):
        """Test getting a file which is actually a directory over SCP"""

        try:
            os.mkdir('src')

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src'), 'dst')
        finally:
            remove('src dst')

    @asynctest
    async def test_get_non_directory_in_path(self):
        """Test getting a file with a non-directory in path over SCP"""

        try:
            self._create_file('src')

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src/xxx'), 'dst')
        finally:
            remove('src dst')

    @asynctest
    async def test_get_recurse_not_directory(self):
        """Test getting a directory over SCP where target is not directory"""

        try:
            os.mkdir('src')
            self._create_file('dst')
            self._create_file('src/file1')

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src'), 'dst', recurse=True)
        finally:
            remove('src dst')

    @also_async
    @asynctest
    async def test_put(self):
        """Test putting a file over SCP"""

        for src in ('src', b'src', Path('src')):
            for dst in ('dst', b'dst', Path('dst')):
                with self.subTest(src=type(src), dst=type(dst)):
                    await self._check_scp(src, (self._scp_server, dst))

    @asynctest
    async def test_put_progress(self):
        """Test putting a file over SCP with progress reporting"""

        await self._check_progress('src', (self._scp_server, 'dst'))

    @asynctest
    async def test_put_cancel(self):
        """Test cancelling a put of a file over SCP"""

        await self._check_cancel('src', (self._scp_server, 'dst'))

    @also_async
    @asynctest
    async def test_put_preserve(self):
        """Test putting a file with preserved attributes over SCP"""

        try:
            self._create_file('src', utime=(1, 2))
            await scp('src', (self._scp_server, 'dst'), preserve=True)
            self._check_file('src', 'dst', preserve=True, check_atime=False)
        finally:
            remove('src dst')

    @also_async
    @asynctest
    async def test_put_recurse(self):
        """Test recursively putting a directory over SCP"""

        try:
            os.mkdir('src')
            self._create_file('src/file1')

            await scp('src', (self._scp_server, 'dst'), recurse=True)

            self._check_file('src/file1', 'dst/file1')
        finally:
            remove('src dst')

    def _create_symlink_tree(self):
        """Create a directory containing symlinks to a file and directory"""

        os.makedirs('src/dir')
        self._create_file('src/file', 'file data', mode=0o640,
                          utime=(1, 2))
        self._create_file('src/dir/file', 'dir data')
        os.symlink('file', 'src/filelink')
        os.symlink('dir', 'src/dirlink', target_is_directory=True)

    @asynctest
    async def test_copy_symlinks(self):
        """Test the targets of symlinks are copied over SCP"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for srcpath, dstdir in (('src', 'dst/src'), ('src/*', 'dst')):
            for src, dst in (((self._scp_server, srcpath), 'dst'),
                             (srcpath, (self._scp_server, 'dst'))):
                with self.subTest(src=src, dst=dst):
                    try:
                        self._create_symlink_tree()
                        os.mkdir('dst')

                        await scp(src, dst, preserve=True, recurse=True)

                        for name in ('filelink', 'dirlink'):
                            self.assertFalse(os.path.islink(
                                os.path.join(dstdir, name)))

                        self._check_file('src/file',
                                         os.path.join(dstdir, 'filelink'),
                                         preserve=True, check_atime=False)
                        self._check_file('src/dir/file',
                                         os.path.join(dstdir, 'dirlink/file'))
                    finally:
                        remove('src dst')

    @asynctest
    async def test_copy_broken_symlink(self):
        """Test a broken symlink doesn't stop other files being copied"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for src, dst in (((self._scp_server, 'src'), 'dst'),
                         ('src', (self._scp_server, 'dst'))):
            with self.subTest(src=src, dst=dst):
                errors: List[Exception] = []

                try:
                    self._create_symlink_tree()
                    os.symlink('missing', 'src/broken')

                    await scp(src, dst, recurse=True,
                              error_handler=errors.append)

                    self.assertEqual(len(errors), 1)
                    self.assertIn('broken', str(errors[0]))
                    self.assertEqual(sorted(os.listdir('dst')),
                                     ['dir', 'dirlink', 'file', 'filelink'])
                finally:
                    remove('src dst')

    @asynctest
    async def test_copy_symlink_loop(self):
        """Test symlink loops don't stop other files being copied"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        scp_module = sys.modules['asyncssh.scp']

        for src, dst in (((self._scp_server, 'src'), 'dst'),
                         ('src', (self._scp_server, 'dst'))):
            with self.subTest(src=src, dst=dst):
                errors: List[Exception] = []

                try:
                    os.mkdir('src')
                    self._create_file('src/file')
                    os.symlink('.', 'src/loop', target_is_directory=True)
                    os.symlink('self', 'src/self')

                    with patch.object(scp_module, '_SCP_MAX_DIR_DEPTH', 2):
                        await scp(src, dst, recurse=True,
                                  error_handler=errors.append)

                    # Each of the two levels copied has an error for 'self',
                    # and the second also has one for exceeding the limit
                    self.assertEqual(len(errors), 3)
                    self.assertEqual(sum('Directory nesting too deep: '
                                         'src/loop/loop' in str(exc)
                                         for exc in errors), 1)

                    self._check_file('src/file', 'dst/file')
                    self._check_file('src/file', 'dst/loop/file')
                    self.assertFalse(os.path.exists('dst/loop/loop'))
                finally:
                    remove('src dst')

    @asynctest
    async def test_copy_scandir_error(self):
        """Test files are copied to the right place after a scandir error"""

        def _patch_scandir(fs_class):
            """Return an error partway through reading some directories"""

            orig_scandir = fs_class.scandir

            async def _scandir(self, path, *args):
                """Return sorted entries, with an error after file1"""

                entries = [entry async for entry in
                           orig_scandir(self, path, *args)]

                for entry in sorted(entries, key=lambda e: e.filename):
                    yield entry

                    if path.endswith(b'bad') and entry.filename == b'file1':
                        raise PermissionError(errno.EACCES,
                                              os.strerror(errno.EACCES), path)

            return patch.object(fs_class, 'scandir', _scandir)

        sftp_module = sys.modules['asyncssh.sftp']

        for src, dst in (((self._scp_server, 'src'), 'dst'),
                         ('src', (self._scp_server, 'dst')),
                         ((self._scp_server, 'src'),
                          (self._scp_server, 'dst'))):
            with self.subTest(src=src, dst=dst):
                errors: List[Exception] = []

                try:
                    os.makedirs('src/bad')
                    os.mkdir('src/later')
                    self._create_file('src/bad/file1')
                    self._create_file('src/bad/file2')
                    self._create_file('src/later/file')

                    with _patch_scandir(sftp_module.LocalFS), \
                            _patch_scandir(SFTPServer):
                        await scp(src, dst, recurse=True,
                                  error_handler=errors.append)

                    self.assertEqual(len(errors), 1)
                    self.assertIn(os.strerror(errno.EACCES), str(errors[0]))
                    self.assertEqual(sorted(os.listdir('dst')),
                                     ['bad', 'later'])
                    self.assertEqual(os.listdir('dst/bad'), ['file1'])
                    self.assertEqual(os.listdir('dst/later'), ['file'])
                finally:
                    remove('src dst')

    @asynctest
    async def test_copy_exact_symlink(self):
        """Test copying symlinks matched by an exact name over SCP"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for src, dst in ((self._scp_server, None), (None, self._scp_server)):
            for name in ('link', 'badlink'):
                with self.subTest(src=src, name=name):
                    errors: List[Any] = []
                    srcpath = 'src*/' + name

                    try:
                        os.mkdir('src1')
                        os.mkdir('dst')
                        self._create_file('src1/file')
                        os.symlink('file', 'src1/link')
                        os.symlink('bad', 'src1/badlink')

                        await scp((src, srcpath) if src else srcpath,
                                  (dst, 'dst') if dst else 'dst',
                                  error_handler=errors.append)

                        if name == 'link':
                            self.assertEqual(errors, [])
                            self.assertFalse(os.path.islink('dst/link'))
                            self._check_file('src1/file', 'dst/link')
                        else:
                            self.assertEqual(len(errors), 1)
                            self.assertIn('badlink', str(errors[0]))
                            self.assertEqual(os.listdir('dst'), [])
                    finally:
                        remove('src1 dst')

    @asynctest
    async def test_put_missing_during_scan(self):
        """Test files which go missing while scanning a directory over SCP"""

        for src, dstdir in (('src/*', 'dst'), ('src', 'dst/src')):
            for use_handler in (False, True):
                with self.subTest(src=src, use_handler=use_handler):
                    errors: List[Any] = []

                    try:
                        os.mkdir('src')
                        os.mkdir('dst')

                        for name in ('file1', 'file2', 'file3'):
                            self._create_file('src/' + name)

                        with patch_missing_file('file2'):
                            if not use_handler:
                                with self.assertRaises(FileNotFoundError):
                                    await scp(src, (self._scp_server, 'dst'),
                                              recurse=True)

                                continue

                            await scp(src, (self._scp_server, 'dst'),
                                      recurse=True,
                                      error_handler=errors.append)

                        self.assertEqual(sorted(os.listdir(dstdir)),
                                         ['file1', 'file3'])
                        self.assertEqual([exc.srcpath for exc in errors],
                                         [b'src/file2'])
                    finally:
                        remove('src dst')

    @asynctest
    async def test_put_recurse_existing(self):
        """Test putting a directory over SCP where target dir exists"""

        try:
            os.mkdir('src')
            os.mkdir('dst')
            self._create_file('src/file1')

            await scp('src', (self._scp_server, 'dst'), recurse=True)

            self._check_file('src/file1', 'dst/src/file1')
        finally:
            remove('src dst')

    @also_async
    @asynctest
    async def test_put_must_be_dir(self):
        """Test putting multiple files to a non-directory over SCP"""

        try:
            self._create_file('src1')
            self._create_file('src2')
            self._create_file('dst')

            with self.assertRaises(SFTPFailure):
                await scp(['src1', 'src2'], (self._scp_server, 'dst'))
        finally:
            remove('src1 src2 dst')

    @asynctest
    async def test_put_non_directory_in_path(self):
        """Test putting a file with a non-directory in path over SCP"""

        try:
            self._create_file('src')

            with self.assertRaises(OSError):
                await scp('src/xxx', (self._scp_server, 'dst'))
        finally:
            remove('src')

    @asynctest
    async def test_put_recurse_not_directory(self):
        """Test putting a directory over SCP where target is not directory"""

        try:
            os.mkdir('src')
            self._create_file('dst')
            self._create_file('src/file1')

            with self.assertRaises(SFTPFailure):
                await scp('src', (self._scp_server, 'dst'), recurse=True)
        finally:
            remove('src dst')

    @asynctest
    async def test_put_read_error(self):
        """Test read errors when putting a file over SCP"""

        async def _read_error(self, size, offset):
            """Return an error for reads past 4 MB in a file"""

            if offset >= 4*1024*1024:
                raise OSError(errno.EIO, 'I/O error')
            else:
                return await orig_read(self, size, offset)

        try:
            self._create_file('src', 8*1024*1024*'\0')

            orig_read = LocalFile.read

            with patch('asyncssh.sftp.LocalFile.read', _read_error):
                with self.assertRaises(OSError):
                    await scp('src', (self._scp_server, 'dst'))
        finally:
            remove('src dst')

    @asynctest
    async def test_put_read_early_eof(self):
        """Test getting early EOF when putting a file over SCP"""

        async def _read_early_eof(self, size, offset):
            """Return an early EOF for reads past 4 MB in a file"""

            if offset >= 4*1024*1024:
                return b''
            else:
                return await orig_read(self, size, offset)

        try:
            self._create_file('src', 8*1024*1024*'\0')

            orig_read = LocalFile.read

            with patch('asyncssh.sftp.LocalFile.read', _read_early_eof):
                with self.assertRaises(SFTPFailure):
                    await scp('src', (self._scp_server, 'dst'))
        finally:
            remove('src dst')

    @asynctest
    async def test_put_name_too_long(self):
        """Test putting a file over SCP with too long a name"""

        try:
            self._create_file('src')

            with self.assertRaises(SFTPFailure):
                await scp('src', (self._scp_server, 256*'a'))
        finally:
            remove('src dst')

    @also_async
    @asynctest
    async def test_copy(self):
        """Test copying a file between remote hosts over SCP"""

        for src in ('src', b'src', Path('src')):
            for dst in ('dst', b'dst', Path('dst')):
                with self.subTest(src=type(src), dst=type(dst)):
                    await self._check_scp((self._scp_server, src),
                                          (self._scp_server, dst))

    @asynctest
    async def test_copy_progress(self):
        """Test copying a file over SCP with progress reporting"""

        await self._check_progress((self._scp_server, 'src'),
                                   (self._scp_server, 'dst'))

    @asynctest
    async def test_copy_cancel(self):
        """Test cancelling a copy of a file over SCP"""

        await self._check_cancel((self._scp_server, 'src'),
                                 (self._scp_server, 'dst'))

    @asynctest
    async def test_copy_preserve(self):
        """Test copying a file with preserved attributes between hosts"""

        try:
            self._create_file('src', utime=(1, 2))
            await scp((self._scp_server, 'src'), (self._scp_server, 'dst'),
                      preserve=True)
            self._check_file('src', 'dst', preserve=True, check_atime=False)
        finally:
            remove('src dst')

    @asynctest
    async def test_copy_recurse(self):
        """Test recursively copying a directory between hosts over SCP"""

        try:
            os.mkdir('src')
            self._create_file('src/file1')

            await scp((self._scp_server, 'src'), (self._scp_server, 'dst'),
                      recurse=True)

            self._check_file('src/file1', 'dst/file1')
        finally:
            remove('src dst')

    @asynctest
    async def test_copy_error_handler_source(self):
        """Test copying multiple files over SCP with error handler"""

        def err_handler(exc):
            """Catch error for non-recursive copy of directory"""

            self.assertEqual(exc.reason, 'scp: Not a regular file: src2')

        try:
            self._create_file('src1')
            os.mkdir('src2')
            os.mkdir('dst')

            await scp((self._scp_server, 'src*'), (self._scp_server, 'dst'),
                      error_handler=err_handler)

            self._check_file('src1', 'dst/src1')
        finally:
            remove('src1 src2 dst')

    @asynctest
    async def test_copy_error_handler_sink(self):
        """Test copying multiple files over SCP with error handler"""

        def err_handler(exc):
            """Catch error for non-recursive copy of directory"""

            if sys.platform == 'win32': # pragma: cover only win32
                self.assertEqual(exc.reason,
                                 'scp: Permission denied: dst\\src2')
            else:
                self.assertEqual(exc.reason, 'scp: Is a directory: dst/src2')

        try:
            self._create_file('src1')
            self._create_file('src2')
            os.mkdir('dst')
            os.mkdir('dst/src2')

            await scp((self._scp_server, 'src*'), (self._scp_server, 'dst'),
                      error_handler=err_handler)

            self._check_file('src1', 'dst/src1')
        finally:
            remove('src1 src2 dst')

    @asynctest
    async def test_copy_recurse_existing(self):
        """Test copying a directory over SCP where target dir exists"""

        try:
            os.mkdir('src')
            os.mkdir('dst')
            self._create_file('src/file1')

            await scp((self._scp_server, 'src'), (self._scp_server, 'dst'),
                      recurse=True)

            self._check_file('src/file1', 'dst/src/file1')
        finally:
            remove('src dst')

    @asynctest
    async def test_local_copy(self):
        """Test for error return when attempting to copy local files"""

        with self.assertRaises(ValueError):
            await scp('src', 'dst')

    @asynctest
    async def test_copy_multiple(self):
        """Test copying multiple files over SCP"""

        try:
            os.mkdir('src')
            self._create_file('src/file1')
            self._create_file('src/file2')
            await scp([(self._scp_server, 'src/file1'),
                       (self._scp_server, 'src/file2')], '.')
            self._check_file('src/file1', 'file1')
            self._check_file('src/file2', 'file2')
        finally:
            remove('src file1 file2')

    @asynctest
    async def test_copy_recurse_not_directory(self):
        """Test copying a directory over SCP where target is not directory"""

        try:
            os.mkdir('src')
            self._create_file('dst')
            self._create_file('src/file1')

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src'), (self._scp_server, 'dst'),
                          recurse=True)
        finally:
            remove('src dst')

    @asynctest
    async def test_source_string(self):
        """Test passing a string to SCP"""

        with self.assertRaises(OSError):
            await scp('\xff:xxx', '.')

    @asynctest
    async def test_source_bytes(self):
        """Test passing a byte string to SCP"""

        with self.assertRaises(OSError):
            await scp('\xff:xxx'.encode(), '.')

    @asynctest
    async def test_source_open_connection(self):
        """Test passing an open SSHClientConnection to SCP as source"""

        try:
            async with self.connect() as conn:
                self._create_file('src')
                await scp((conn, 'src'), 'dst')
                self._check_file('src', 'dst')
        finally:
            remove('src dst')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip colon in file name test on Windows')
    @asynctest
    async def test_put_local_path_with_colon(self):
        """Test putting a local file with a colon in its name over SCP"""

        try:
            os.mkdir('dir')
            self._create_file('dir/a:b')

            for src in ('dir/a:b', b'dir/a:b'):
                with self.subTest(src=type(src)):
                    await scp(src, (self._scp_server, 'dst'))
                    self._check_file('dir/a:b', 'dst')
                    remove('dst')
        finally:
            remove('dir dst')

    @asynctest
    async def test_copy_destination_start_failure(self):
        """Test the SCP source channel closing if the destination fails"""

        async def _patched_start_remote(conn, source, *args):
            """Record the source writer and fail to start the destination"""

            if not source:
                raise asyncssh.ChannelOpenError(
                    asyncssh.OPEN_CONNECT_FAILED, 'Start failed')

            reader, writer = await _start_remote(conn, source, *args)
            writers.append(writer)
            return reader, writer

        scp_module = sys.modules['asyncssh.scp']
        writers: List[Any] = []

        try:
            self._create_file('src')

            async with self.connect() as conn:
                with patch.object(scp_module, '_start_remote',
                                  _patched_start_remote):
                    with self.assertRaises(asyncssh.ChannelOpenError):
                        await scp((conn, 'src'), (conn, 'dst'))

                self.assertEqual(len(writers), 1)
                await asyncio.wait_for(writers[0].wait_closed(), 5)
        finally:
            remove('src')

    @asynctest
    async def test_destination_open_connection(self):
        """Test passing an open SSHClientConnection to SCP as destination"""

        try:
            async with self.connect() as conn:
                os.mkdir('src')
                self._create_file('src/file1')
                await scp('src/file1', conn)
                self._check_file('src/file1', 'file1')
        finally:
            remove('src file1')

    @also_async
    @asynctest
    async def test_missing_path(self):
        """Test running SCP with missing path"""

        async with self.connect() as conn:
            result = await conn.run('scp ')
            self.assertEqual(result.stderr, 'scp: the following arguments '
                             'are required: path\n')

    @asynctest
    async def test_missing_direction(self):
        """Test running SCP with missing direction argument"""

        async with self.connect() as conn:
            result = await conn.run('scp xxx')
            # argparse reworded this message in Python 3.16 (gh-157127)
            self.assertIn(result.stderr, (
                'scp: one of the arguments -f -t is required\n',
                'scp: one of the following arguments is required: -f, -t\n'))

    @asynctest
    async def test_invalid_argument(self):
        """Test running SCP with invalid argument"""

        async with self.connect() as conn:
            result = await conn.run('scp -f -x src')
            self.assertEqual(result.stderr, 'scp: unrecognized arguments: -x\n')

    @asynctest
    async def test_invalid_c_argument(self):
        """Test running SCP with invalid argument to C request"""

        async with self.connect() as conn:
            result = await conn.run('scp -t dst', input='C\n')
            self.assertEqual(result.stdout,
                             '\0\x01scp: Invalid copy or dir request\n')

    @asynctest
    async def test_invalid_t_argument(self):
        """Test running SCP with invalid argument to T request"""

        async with self.connect() as conn:
            result = await conn.run('scp -t -p dst', input='T\n')
            self.assertEqual(result.stdout, '\0\x01scp: Invalid time request\n')


@add_async_tests(_TestSCP)
class _TestSCPAsync(_CheckSCP):
    """Unit test for AsyncSSH SCP using an async SFTPServer"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server with async callbacks"""

        return await cls.create_server(sftp_factory=_AsyncSFTPServer,
                                       allow_scp=True)


@add_async_tests(_TestSCP)
class _TestSCPCoroutine(_CheckSCP):
    """Unit test for AsyncSSH SCP with the SFTP factory being a coroutine"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server with async callbacks"""

        async def sftp_factory(chan):
            """Return an SFTP server"""

            return SFTPServer(chan)

        return await cls.create_server(sftp_factory=sftp_factory,
                                       allow_scp=True)


class _TestSCPAttrs(_CheckSCP):
    """Unit test for SCP with SFTP server returning SFTPAttrs"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns SFTPAttrs from stat"""

        return await cls.create_server(sftp_factory=_SFTPAttrsSFTPServer,
                                       allow_scp=True)

    @asynctest
    async def test_get(self):
        """Test getting a file over SCP with stat returning SFTPAttrs"""

        try:
            self._create_file('src')
            await scp((self._scp_server, 'src*'), 'dst')
            self._check_file('src', 'dst')
        finally:
            remove('src dst')

    @asynctest
    async def test_put_recurse_not_directory(self):
        """Test putting a directory over SCP where target is not directory"""

        try:
            os.mkdir('src')
            self._create_file('dst')
            self._create_file('src/file1')

            with self.assertRaises(SFTPFailure):
                await scp('src', (self._scp_server, 'dst'), recurse=True)
        finally:
            remove('src dst')

    @asynctest
    async def test_put_not_permitted(self):
        """Test putting a file over SCP onto an unwritable target"""

        try:
            self._create_file('src')
            os.mkdir('dst')
            os.chmod('dst', 0)

            with self.assertRaises(SFTPFailure):
                await scp('src', (self._scp_server, 'dst/src'))
        finally:
            os.chmod('dst', 0o755)
            remove('src dst')


class _TestSCPServerRequests(_CheckSCP):
    """Unit tests for SCP requests sent to the server over a raw session"""

    @staticmethod
    async def _send(process, request):
        """Send an SCP request and return whether it was accepted"""

        process.stdin.write(request)
        response = await process.stdout.readexactly(1)

        if response != b'\0':
            await process.stdout.readline()

        return response == b'\0'

    async def _check_conn(self, conn):
        """Check that the connection can still be used"""

        async with conn.start_sftp_client() as sftp:
            self.assertTrue(await sftp.isdir('.'))

    @asynctest
    async def test_huge_time(self):
        """Test ignoring times too large to represent"""

        try:
            async with self.connect() as conn:
                process = await conn.create_process('scp -t -p dst',
                                                    encoding=None)
                await process.stdout.readexactly(1)

                self.assertTrue(await self._send(
                    process, b'T99999999999999999999 0 1 0\n'))
                self.assertTrue(await self._send(process, b'C0644 4 x\n'))
                self.assertTrue(await self._send(process, b'data\0'))

                process.stdin.write_eof()
                await process.wait()

                with open('dst', 'rb') as f:
                    self.assertEqual(f.read(), b'data')

                await self._check_conn(conn)
        finally:
            remove('dst')

    async def _check_dir_depth(self, max_depth):
        """Check the limit on nested directories when receiving"""

        try:
            os.mkdir('dst')

            async with self.connect() as conn:
                process = await conn.create_process('scp -t -r dst',
                                                    encoding=None)
                await process.stdout.readexactly(1)

                depth = 0

                while depth < 1000 and \
                        await self._send(process, b'D0755 0 d\n'):
                    depth += 1

                process.stdin.write_eof()
                await process.wait()

                self.assertEqual(depth, max_depth)

                await self._check_conn(conn)
        finally:
            remove('dst')

    @asynctest
    async def test_dir_depth_limit(self):
        """Test a reduced limit on nested directories"""

        scp_module = sys.modules['asyncssh.scp']

        with patch.object(scp_module, '_SCP_MAX_DIR_DEPTH', 8):
            await self._check_dir_depth(8)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip deep directory test on Windows')
    @asynctest
    async def test_dir_depth_default_limit(self):
        """Test the default limit on nested directories"""

        await self._check_dir_depth(128)

    async def _check_send_dir_depth(self, max_depth):
        """Check the limit on nested directories when sending"""

        try:
            os.makedirs('src' + max_depth*'/d')

            async with self.connect() as conn:
                process = await conn.create_process('scp -f -r src',
                                                    encoding=None)
                process.stdin.write(b'\0')

                actions = b''
                errors = []

                while True:
                    request = await process.stdout.readline()

                    if not request:
                        break

                    if request[:1] == b'\x01':
                        errors.append(request)
                    else:
                        actions += request[:1]
                        process.stdin.write(b'\0')

                await process.wait()

                self.assertEqual(actions, max_depth*b'D' + max_depth*b'E')
                self.assertEqual(errors,
                                 [b'\x01scp: Directory nesting too deep: src' +
                                  max_depth*b'/d' + b'\n'])

                await self._check_conn(conn)
        finally:
            remove('src')

    @asynctest
    async def test_send_dir_depth_limit(self):
        """Test a reduced limit on nested directories when sending"""

        scp_module = sys.modules['asyncssh.scp']

        with patch.object(scp_module, '_SCP_MAX_DIR_DEPTH', 8):
            await self._check_send_dir_depth(8)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip deep directory test on Windows')
    @asynctest
    async def test_send_dir_depth_default_limit(self):
        """Test the default limit on nested directories when sending"""

        await self._check_send_dir_depth(128)

    @asynctest
    async def test_glob_depth_limit(self):
        """Test the limit on the depth of a glob pattern match"""

        try:
            os.mkdir('src')

            async with self.connect() as conn:
                process = await conn.create_process(
                    'scp -f src' + 1000*'/**', encoding=None)

                process.stdin.write(b'\0')

                self.assertIn(b'exceeds maximum glob depth',
                              await process.stdout.readline())

                process.stdin.write_eof()
                await process.wait()

                await self._check_conn(conn)
        finally:
            remove('src')


class _TestSCPChroot(_CheckSCP):
    """Unit test for SCP with a server with a changed root"""

    @classmethod
    async def start_server(cls):
        """Start an SCP server with a changed root"""

        def sftp_factory(chan):
            """Return an SFTP server which uses an existing directory"""

            return SFTPServer(chan, 'chroot') # type: ignore[arg-type]

        return await cls.create_server(sftp_factory=sftp_factory,
                                       allow_scp=True)

    @asynctest
    async def test_get_symlinks(self):
        """Test symlinks created over SFTP stay within the changed root"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        errors: List[Exception] = []

        # Leave out the drive on Windows, since such targets are rejected
        outside = os.path.splitdrive(os.path.abspath('outside/file'))[1]

        try:
            os.makedirs('chroot/src')
            os.mkdir('chroot/other')
            os.mkdir('outside')
            self._create_file('chroot/other/file', 'inside')
            self._create_file('outside/file', 'outside')

            async with self.connect() as conn:
                async with conn.start_sftp_client() as sftp:
                    await sftp.symlink('/other/file', '/src/inside')
                    await sftp.symlink('../../outside/file', '/src/relative')
                    await sftp.symlink(outside.replace(os.sep, '/'),
                                       '/src/absolute')

            await scp((self._scp_server, '/src'), 'dst', recurse=True,
                      error_handler=errors.append)

            self.assertEqual(os.listdir('dst'), ['inside'])
            self._check_file('chroot/other/file', 'dst/inside')
            self.assertEqual(len(errors), 2)
        finally:
            remove('chroot outside dst')


class _TestSCPIOError(_CheckSCP):
    """Unit test for SCP with SFTP server returning file I/O error"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns file I/O errors"""

        return await cls.create_server(sftp_factory=_IOErrorSFTPServer,
                                       allow_scp=True)

    @asynctest
    async def test_put_error(self):
        """Test error when putting a file over SCP"""

        try:
            self._create_file('src', 8*1024*1024*'\0')

            with self.assertRaises(SFTPFailure):
                await scp('src', (self._scp_server, 'dst'))
        finally:
            remove('src dst')

    @asynctest
    async def test_copy_error(self):
        """Test error when copying a file over SCP"""

        try:
            self._create_file('src', 8*1024*1024*'\0')

            with self.assertRaises(SFTPFailure):
                await scp((self._scp_server, 'src'),
                          (self._scp_server, 'dst'))
        finally:
            remove('src dst')

    @asynctest
    async def test_send_first_read_error(self):
        """Test sending over SCP when the first read of a file fails"""

        sftp_module = sys.modules['asyncssh.sftp']
        orig_open = sftp_module.LocalFS.open

        async def _open(fs, path, mode):
            """Wrap local file reads to fail on the first read of bad"""

            file_obj = await orig_open(fs, path, mode)

            if path.endswith(b'bad') and mode == 'rb':
                async def _read(_blocklen, _offset):
                    """Raise an I/O error on the first read"""

                    raise OSError(errno.EIO, os.strerror(errno.EIO))

                file_obj.read = _read

            return file_obj

        errors: List[Exception] = []

        try:
            os.mkdir('src')
            os.mkdir('dst')
            self._create_file('src/bad', 'secret data')
            self._create_file('src/good', 'good data')

            with patch.object(sftp_module.LocalFS, 'open', _open):
                await scp('src/*', (self._scp_server, 'dst'),
                          error_handler=errors.append)

            self.assertEqual(len(errors), 1)
            self.assertIn(os.strerror(errno.EIO), str(errors[0]))
            self._check_file('src/good', 'dst/good')
        finally:
            remove('src dst')

    @asynctest
    async def test_send_later_read_error(self):
        """Test sending over SCP when a later read of a file fails"""

        sftp_module = sys.modules['asyncssh.sftp']
        orig_open = sftp_module.LocalFS.open

        async def _open(fs, path, mode):
            """Wrap local file reads to fail after the first block of bad"""

            file_obj = await orig_open(fs, path, mode)

            if path.endswith(b'bad') and mode == 'rb':
                orig_read = file_obj.read

                async def _read(blocklen, offset):
                    """Return the first block and fail on subsequent reads"""

                    if offset > 0:
                        raise OSError(errno.EIO, os.strerror(errno.EIO))

                    return await orig_read(blocklen, offset)

                file_obj.read = _read

            return file_obj

        errors: List[Exception] = []

        try:
            os.mkdir('src')
            os.mkdir('dst')
            self._create_file('src/bad', 300000*'x')
            self._create_file('src/good', 'good data')

            with patch.object(sftp_module.LocalFS, 'open', _open):
                await scp('src/*', (self._scp_server, 'dst'),
                          error_handler=errors.append)

            self.assertEqual(len(errors), 1)
            self.assertIn(os.strerror(errno.EIO), str(errors[0]))
            self._check_file('src/good', 'dst/good')

            with open('dst/bad', 'rb') as file:
                data = file.read()

            self.assertEqual(len(data), 300000)
            self.assertEqual(data[:262144], 262144*b'x')
            self.assertEqual(data[262144:], (300000 - 262144)*b'\0')
        finally:
            remove('src dst')


class _TestSCPParsePath(unittest.TestCase):
    """Unit tests for recognizing remote SCP paths"""

    def test_remote_paths(self):
        """Test paths which refer to a remote host"""

        for path in ('host:path', 'host:', 'user@host:dir/file',
                     'host:/tmp/a:b', b'host:path', b'host:/a/b'):
            with self.subTest(path=path):
                self.assertTrue(_is_remote_path(path))

    def test_local_paths(self):
        """Test paths which refer to local files"""

        for path in ('file', '/tmp/a:b', './a:b', 'dir/a:b', ':file',
                     b'file', b'/tmp/a:b', b'./a:b', b':file', b'\xff/a:b'):
            with self.subTest(path=path):
                self.assertFalse(_is_remote_path(path))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows only')
    def test_windows_drive_paths(self): # pragma: cover only win32
        """Test Windows drive letter paths being local"""

        for path in ('C:file', 'c:\\dir\\file', b'C:file', b'c:/dir/file'):
            with self.subTest(path=path):
                self.assertFalse(_is_remote_path(path))


class _TestSCPNamePatterns(unittest.TestCase):
    """Unit tests for matching names against a requested SCP path"""

    def _matches(self, path, name):
        """Return whether a name is accepted for a requested path"""

        patterns = _get_name_patterns(path)

        return any(fnmatchcase(name, pattern) for pattern in patterns)

    def test_accepted(self):
        """Test names which should be accepted"""

        for path, name in ((b'report.txt', b'report.txt'),
                           ('dir/report.txt', b'report.txt'),
                           (PurePosixPath('dir/report.txt'), b'report.txt'),
                           (b'dir/', b'dir'),
                           (b'~/report.txt', b'report.txt'),
                           (b'report*.txt', b'report1.txt'),
                           (b'report?.txt', b'report1.txt'),
                           (b'report[0-9].txt', b'report1.txt'),
                           (b'{a,b}.txt', b'b.txt'),
                           (b'{a,b{c,d}}.txt', b'bd.txt'),
                           (b'{a,b}.txt', b'{a,b}.txt'),
                           (b'{x}.txt', b'{x}.txt'),
                           (b'{a.txt', b'{a.txt'),
                           (b'a.txt b.txt', b'b.txt'),
                           (b'a.txt  b.txt ', b'b.txt'),
                           (b'report\\', b'report'),
                           (b'C:\\dir\\*.txt', b'report.txt'),
                           (b'my\\ file.txt', b'my file.txt'),
                           (b'"my file.txt"', b'my file.txt'),
                           (b"'my file.txt'", b'my file.txt'),
                           (b'"a\\"b"', b'a"b'),
                           (b"'a*b'", b'a*b'),
                           (b'a\\*b', b'a*b'),
                           (b'"a*b"', b'a*b'),
                           (b"[a'b']", b'b'),
                           (b'$HOME/report.txt', b'report.txt'),
                           (b'${HOME}/report.txt', b'report.txt'),
                           (b'"$HOME/report.txt"', b'report.txt'),
                           (b'"${HOME}/my file.txt"', b'my file.txt'),
                           (b"'a$b'", b'a$b'),
                           (b'a\\$b', b'a$b'),
                           (b'"a\\$b"', b'a$b'),
                           (b'"a (1).txt"', b'a (1).txt'),
                           (b'C:\\Users\\me\\report.txt', b'report.txt'),
                           (b'"C:\\My Files\\report.txt"', b'report.txt')):
            with self.subTest(path=path, name=name):
                self.assertTrue(self._matches(path, name))

    def test_rejected(self):
        """Test names which should be rejected"""

        for path, name in ((b'report.txt', b'.bashrc'),
                           (b'dir/report.txt', b'dir'),
                           (b'reports', b'.ssh'),
                           (b'report*.txt', b'.bashrc'),
                           (b'{a,b}.txt', b'c.txt'),
                           (b"'a*b'", b'axb'),
                           (b'"a*b"', b'axb'),
                           (b'$HOME/report.txt', b'.bashrc'),
                           (b'"$HOME/report.txt"', b'.bashrc'),
                           (b'a\\*b', b'axc'),
                           (b'a.txt b.txt', b'c.txt'),
                           (b'C:\\Users\\report.txt', b'.bashrc')):
            with self.subTest(path=path, name=name):
                self.assertFalse(self._matches(path, name))

    def test_undetermined(self):
        """Test paths whose final name can't be determined"""

        for path in (b'', b'.', b'..', b'/', b'dir/.', b'dir/..', b'~',
                     b'~user', b'$HOME', b'"$HOME"', b'report$N.txt',
                     b'${HOME}', b'`pwd`', b'"`pwd`"', b'`pwd`/a',
                     b'$(pwd)/a', b'"$(pwd)/a"', b'${X:-a}/b', b'$1/a',
                     b'a;b', b'#a', b'"a', b'{1..3}.txt', b'{a,{1..3}}',
                     b'[^a]', b'[[:alpha:]]', b"[a'*']", b'a\\\nb',
                     b'dir\\%NAME%', b'{a,~}'):
            with self.subTest(path=path):
                self.assertEqual(_get_name_patterns(path), [])


class _TestSCPErrors(_CheckSCP):
    """Unit test for SCP returning error on startup"""

    @classmethod
    async def start_server(cls):
        """Start an SFTP server which returns file I/O errors"""

        async def _handle_client(process):
            """Handle new client"""

            async with process:
                command = process.command

                if command.endswith('get_connection_lost'):
                    pass
                elif command.endswith('get_invalid_filename_response'):
                    await process.stdin.read(1)
                    process.stdout.write('C0644 0 ../src\n')
                elif command.endswith('get_dot_filename_response'):
                    await process.stdin.read(1)
                    process.stdout.write('C0644 0 .\n')
                elif command.endswith('get_dir_no_recurse'):
                    await process.stdin.read(1)
                    process.stdout.write('D0755 0 get_dir_no_recurse\n')
                elif command.endswith('get_unrequested_file'):
                    await process.stdin.read(1)
                    process.stdout.write('C0644 5 .bashrc\n')

                    if await process.stdin.read(1) == '\0':
                        process.stdout.write('data\n\0')
                        await process.stdin.read(1)
                elif command.endswith('get_unrequested_dir'):
                    await process.stdin.read(1)
                    process.stdout.write('D0755 0 .ssh\n')
                    await process.stdin.read(1)
                elif command.endswith('get_early_eof'):
                    await process.stdin.read(1)
                    process.stdout.write('C0644 10 get_early_eof\n')
                    await process.stdin.read(1)
                elif command.endswith('get_extra_e'):
                    await process.stdin.read(1)
                    process.stdout.write('E\n')
                    await process.stdin.read(1)
                elif command.endswith('get_t_without_preserve'):
                    await process.stdin.read(1)
                    process.stdout.write('T0 0 0 0\n')
                    await process.stdin.read(1)
                elif command.endswith('get_huge_time'):
                    await process.stdin.read(1)
                    process.stdout.write('T99999999999999999999 0 1 0\n')
                    await process.stdin.read(1)
                    process.stdout.write('C0644 0 get_huge_time\n')
                    await process.stdin.read(1)
                    process.stdout.write('\0')
                    await process.stdin.read(1)
                elif command.endswith('get_invalid_time'):
                    await process.stdin.read(1)
                    process.stdout.write(command.split()[-1].split('/')[0]
                                         .replace('_', ' ') + '\n')
                    await process.stdin.read(1)
                elif command.endswith('get_unknown_action'):
                    await process.stdin.read(1)
                    process.stdout.write('X\n')
                    await process.stdin.read(1)
                elif command.endswith('put_connection_lost'):
                    process.stdout.write('\0\0')
                elif command.endswith('put_startup_error'):
                    process.stdout.write('Error starting SCP\n')
                elif command.endswith('recv_ok'):
                    process.stdout.write('\0')

                    while True:
                        line = await process.stdin.readline()

                        if not line:
                            break

                        process.stdout.write('\0')

                        if line.startswith('C'):
                            await process.stdin.read(1)
                            process.stdout.write('\0')
                elif command.endswith('recv_early_eof'):
                    process.stdout.write('\0')
                    await process.stdin.readline()
                    try:
                        process.stdout.write('\0')
                    except BrokenPipeError:
                        pass
                else:
                    process.exit(255)

        return await cls.create_server(process_factory=_handle_client)

    @asynctest
    async def test_get_invalid_filename_response(self):
        """Test receiving an invalid filename in an SCP response"""

        try:
            with self.assertRaises((SFTPBadMessage, SFTPConnectionLost)):
                await scp((self._scp_server, 'get_invalid_filename_response'),
                          'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_get_dot_filename_response(self):
        """Test receiving single dot filename is rejected"""

        try:
            with self.assertRaises((SFTPBadMessage, SFTPConnectionLost)):
                await scp((self._scp_server, 'get_dot_filename_response'),
                          'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_get_directory_without_recurse(self):
        """Test receiving directory when recurse wasn't requested"""

        try:
            with self.assertRaises((SFTPBadMessage, SFTPConnectionLost)):
                await scp((self._scp_server, 'get_dir_no_recurse'), 'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_get_unrequested_name(self):
        """Test receiving top-level names which weren't requested"""

        for name, kwargs in (('get_unrequested_file', {}),
                             ('get_unrequested_dir', {'recurse': True})):
            with self.subTest(name=name):
                try:
                    os.mkdir('dst')

                    with self.assertRaises(SFTPBadMessage):
                        await scp((self._scp_server, name), 'dst',
                                  error_handler=lambda exc: None,
                                  **kwargs) # type: ignore[arg-type]

                    self.assertEqual(os.listdir('dst'), [])
                finally:
                    remove('dst')

    @asynctest
    async def test_get_expanded_name(self):
        """Test names which depend on an expansion by the remote shell"""

        path = '$get_unrequested_file'

        try:
            os.mkdir('dst')

            for kwargs in ({}, {'recurse': True}):
                with self.subTest(**kwargs):
                    with self.assertRaises(SFTPBadMessage):
                        await scp((self._scp_server, path), 'dst',
                                  **kwargs) # type: ignore[arg-type]

                    self.assertEqual(os.listdir('dst'), [])

            await scp((self._scp_server, path), 'dst', recurse=True,
                      check_names=False)

            self.assertTrue(os.path.exists('dst/.bashrc'))
        finally:
            remove('dst')

    @asynctest
    async def test_get_unrequested_name_unchecked(self):
        """Test disabling the check of names sent by the server"""

        try:
            os.mkdir('dst')

            await scp((self._scp_server, 'get_unrequested_file'), 'dst',
                      check_names=False)

            self.assertTrue(os.path.exists('dst/.bashrc'))
        finally:
            remove('dst')

    @asynctest
    async def test_copy_unrequested_name(self):
        """Test remote copy of a top-level name which wasn't requested"""

        with self.assertRaises(SFTPBadMessage):
            await scp((self._scp_server, 'get_unrequested_file'),
                      (self._scp_server, 'recv_early_eof'))

    @asynctest
    async def test_get_early_eof(self):
        """Test getting early EOF when getting a file over SCP"""

        try:
            with self.assertRaises(SFTPConnectionLost):
                await scp((self._scp_server, 'get_early_eof'), 'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_get_t_without_preserve(self):
        """Test getting timestamps without requesting preserve"""

        try:
            await scp((self._scp_server, 'get_t_without_preserve'), 'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_get_huge_time(self):
        """Test ignoring times too large to represent"""

        try:
            await scp((self._scp_server, 'get_huge_time'), 'dst',
                      preserve=True)

            self.assertTrue(os.path.exists('dst'))
        finally:
            remove('dst')

    @asynctest
    async def test_copy_huge_time(self):
        """Test ignoring times too large to represent in a remote copy"""

        await scp((self._scp_server, 'get_huge_time'),
                  (self._scp_server, 'recv_ok'), preserve=True)

    @asynctest
    async def test_get_invalid_time(self):
        """Test getting invalid time requests from SCP server"""

        for request in ('T-1_0_1_0', 'T1_1000000_1_0', 'T1_0_1_x',
                        'T1_0_1'):
            with self.subTest(request=request):
                try:
                    with self.assertRaises(SFTPBadMessage):
                        await scp((self._scp_server,
                                   request + '/get_invalid_time'), 'dst',
                                  preserve=True)
                finally:
                    remove('dst')

    @asynctest
    async def test_get_unknown_action(self):
        """Test getting unknown action from SCP server during get"""

        try:
            with self.assertRaises(SFTPBadMessage):
                await scp((self._scp_server, 'get_unknown_action'), 'dst')
        finally:
            remove('dst')

    @asynctest
    async def test_put_startup_error(self):
        """Test SCP server returning an error on startup"""

        try:
            self._create_file('src')

            with self.assertRaises(SFTPFailure) as exc:
                await scp('src', (self._scp_server, 'put_startup_error'))

            self.assertEqual(exc.exception.reason, 'Error starting SCP')
        finally:
            remove('src')

    @asynctest
    async def test_put_connection_lost(self):
        """Test SCP server abruptly closing connection on put"""

        try:
            self._create_file('src')

            with self.assertRaises(SFTPConnectionLost) as exc:
                await scp('src', (self._scp_server, 'put_connection_lost'))

            self.assertEqual(exc.exception.reason, 'Connection lost')
        finally:
            remove('src')

    @asynctest
    async def test_copy_connection_lost_source(self):
        """Test source abruptly closing connection during SCP copy"""

        with self.assertRaises(SFTPConnectionLost) as exc:
            await scp((self._scp_server, 'get_connection_lost'),
                      (self._scp_server, 'recv_early_eof'))

        self.assertEqual(exc.exception.reason, 'Connection lost')

    @asynctest
    async def test_copy_connection_lost_sink(self):
        """Test sink abruptly closing connection during SCP copy"""

        with self.assertRaises(SFTPConnectionLost) as exc:
            await scp((self._scp_server, 'get_early_eof'),
                      (self._scp_server, 'put_connection_lost'))

        self.assertEqual(exc.exception.reason, 'Connection lost')

    @asynctest
    async def test_copy_early_eof(self):
        """Test getting early EOF when copying a file over SCP"""

        with self.assertRaises(SFTPConnectionLost):
            await scp((self._scp_server, 'get_early_eof'),
                      (self._scp_server, 'recv_early_eof'))

    @asynctest
    async def test_copy_extra_e(self):
        """Test getting extra E when copying a file over SCP"""

        await scp((self._scp_server, 'get_extra_e'),
                  (self._scp_server, 'recv_early_eof'))

    @asynctest
    async def test_copy_unknown_action(self):
        """Test getting unknown action from SCP server during copy"""

        with self.assertRaises(SFTPBadMessage):
            await scp((self._scp_server, 'get_unknown_action'),
                      (self._scp_server, 'recv_early_eof'))

    @asynctest
    async def test_unknown(self):
        """Test unknown SCP server request for code coverage"""

        with self.assertRaises(SFTPConnectionLost):
            await scp('src', (self._scp_server, 'unknown'))


class _TestSFTPSymlinkTraversal(_CheckSFTP):
    """Tests for symlink target validation in recursive download

       Verify that recursive downloads reject symlink targets that escape
       the download directory while allowing those that stay within it.
    """

    @classmethod
    async def start_server(cls):
        """Start a standard SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=True)

    @sftp_test
    async def test_symlink_escaping_download_root_rejected(self, sftp):
        """A symlink target that escapes the download root must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            os.mkdir('dst')
            self._create_file('src/file1')
            os.symlink(os.path.join('..', '..', 'escape'), 'src/evil')

            with self.assertRaises(SFTPBadMessage):
                await sftp.get('src/evil', 'dst/evil')

            # The escaping symlink must not have been created locally.
            self.assertFalse(os.path.lexists('dst/evil'))
        finally:
            remove('src dst')

    @sftp_test
    async def test_symlink_escaping_download_dir_rejected(self, sftp):
        """A symlink target that escapes the download dir must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            self._create_file('src/file1')
            os.symlink(os.path.join('..', '..', 'escape'), 'src/evil')

            with self.assertRaises(SFTPBadMessage):
                await sftp.get('src', 'dst', recurse=True)

            # The escaping symlink must not have been created locally.
            self.assertFalse(os.path.lexists('dst/evil'))
        finally:
            remove('src dst')

    @sftp_test
    async def test_symlink_with_parent_ref_within_dir_allowed(self, sftp):
        """A '..' symlink that stays within the download dir must be allowed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            self._create_file('src/file1')
            os.mkdir('src/sub')
            # From src/sub, '../file1' resolves back inside the download tree.
            os.symlink(os.path.join('..', 'file1'), 'src/sub/link')

            await sftp.get('src', 'dst', recurse=True)

            self.assertTrue(os.path.islink('dst/sub/link'))
        finally:
            remove('src dst')

    @sftp_test
    async def test_symlink_within_download_dir_allowed(self, sftp):
        """A simple relative symlink target within the dir must be allowed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            self._create_file('src/file1')
            os.symlink('file1', 'src/good')

            await sftp.get('src', 'dst', recurse=True)

            self.assertTrue(os.path.islink('dst/good'))
        finally:
            remove('src dst')

    @sftp_test
    async def test_symlink_target_too_long_rejected(self, sftp):
        """A symlink target too long to resolve must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            os.symlink('file1', 'src/link')

            with patch.object(SFTPServer, 'readlink',
                              return_value=b'../' * 20000):
                with self.assertRaises(OSError) as exc:
                    await sftp.get('src', 'dst', recurse=True)

            self.assertEqual(exc.exception.errno, errno.ENAMETOOLONG)
            self.assertFalse(os.path.lexists('dst/link'))
        finally:
            remove('src dst')


class _TestSFTPAbsoluteSymlink(_CheckSFTP):
    """Tests that absolute symlink targets are rejected"""

    @classmethod
    async def start_server(cls):
        """Start a server that returns absolute symlink targets"""

        return await cls.create_server(
            sftp_factory=_AbsoluteSymlinkSFTPServer)

    @sftp_test
    async def test_absolute_symlink_target_rejected(self, sftp):
        """A symlink with an absolute target path must be rejected"""

        try:
            os.mkdir('src')
            self._create_file('src/file1')

            with self.assertRaises(SFTPBadMessage):
                await sftp.get('src', 'dst', recurse=True)

            self.assertFalse(os.path.lexists('dst/abslink'))
        finally:
            remove('src dst')


class _TestSFTPDuplicateSymlink(_CheckSFTP):
    """Tests for a downloaded file landing on a local symlink

       When the server returns a symlink entry and then a regular-file
       entry with the same name, the client must not blindly write the
       file through the symlink.
    """

    @classmethod
    async def start_server(cls):
        """Start a server whose readdir returns duplicate symlink entries"""

        return await cls.create_server(
            sftp_factory=_DuplicateSymlinkSFTPServer)

    @sftp_test
    async def test_plain_file_over_in_root_symlink_allowed(self, sftp):
        """Writing through a symlink whose target is within root is allowed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.mkdir('src')
            self._create_file('src/file1', 'legitimate')
            os.symlink('file1', 'src/data')

            await sftp.get('src', 'dst', recurse=True)

            self.assertTrue(os.path.islink('dst/data'))
            self.assertTrue(os.path.exists('dst/file1'))
        finally:
            remove('src dst')


class _TestSFTPChainedSymlink(_CheckSFTP):
    """Tests for symlinks chained through other downloaded symlinks

       A symlink target which looks contained when resolved lexically
       may escape the download directory when resolved through another
       symlink created earlier in the same download, or created later
       in the download than the symlink which references it.
    """

    @classmethod
    async def start_server(cls):
        """Start a server which returns a scripted symlink tree"""

        return await cls.create_server(
            sftp_factory=_ScriptedSymlinkSFTPServer)

    async def _get_scripted(self, sftp, tree, links, dst='dst', **kwargs):
        """Download a scripted tree, checking that nothing escapes"""

        _ScriptedSymlinkSFTPServer.tree = tree
        _ScriptedSymlinkSFTPServer.links = links

        self._create_file('srcdata', 'attack')

        try:
            await sftp.get('src', dst, recurse=True, **kwargs)
        finally:
            root = canonical_path(dst)

            for dirpath, dirnames, filenames in os.walk(dst):
                for name in dirnames + filenames:
                    path = os.path.join(dirpath, name)

                    if os.path.islink(path):
                        target = canonical_path(path)

                        self.assertTrue(target == root or
                                        target.startswith(root + os.sep))

    @sftp_test
    async def test_chained_symlink_escape(self, sftp):
        """A symlink escaping through an earlier symlink must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b's', FILEXFER_TYPE_SYMLINK),
                         (b'X', FILEXFER_TYPE_SYMLINK),
                         (b'X', FILEXFER_TYPE_DIRECTORY)],
                b'X': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b's': b'.', b'X': b's/../X'}

        try:
            with self.assertRaises(SFTPBadMessage):
                await self._get_scripted(sftp, tree, links)

            self.assertTrue(os.path.islink('dst/s'))
            self.assertFalse(os.path.lexists('dst/X'))
            self.assertFalse(os.path.lexists('X'))
        finally:
            remove('srcdata dst X')

    @sftp_test
    async def test_chained_parent_symlink_escape(self, sftp):
        """A symlink to the parent of a requested dir must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b'up', FILEXFER_TYPE_SYMLINK),
                         (b'x', FILEXFER_TYPE_SYMLINK),
                         (b'x', FILEXFER_TYPE_DIRECTORY)],
                b'x': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b'up': b'..', b'x': b'up/..'}

        try:
            # With dst already present, the download lands in dst/src,
            # so 'up' points outside of the requested directory.

            os.mkdir('dst')

            with self.assertRaises(SFTPBadMessage):
                await self._get_scripted(sftp, tree, links)

            self.assertFalse(os.path.lexists('dst/src/up'))
            self.assertFalse(os.path.lexists('dst/src/x'))
            self.assertFalse(os.path.lexists('f'))
        finally:
            remove('srcdata dst f')

    @sftp_test
    async def test_reordered_symlink_escape(self, sftp):
        """A symlink escaping through a later symlink must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b'X', FILEXFER_TYPE_SYMLINK),
                         (b's', FILEXFER_TYPE_SYMLINK),
                         (b'X', FILEXFER_TYPE_DIRECTORY)],
                b'X': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b's': b'.', b'X': b's/../X'}

        try:
            with self.assertRaises(SFTPBadMessage):
                await self._get_scripted(sftp, tree, links)

            self.assertFalse(os.path.lexists('dst/X'))
            self.assertFalse(os.path.lexists('X'))
        finally:
            remove('srcdata dst X')

    @sftp_test
    async def test_dangling_symlink_escape(self, sftp):
        """A symlink escaping through a dangling symlink must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        # 'a' is dangling when 'X' is created, so a later link at 'b'
        # can change where 'a/..' resolves
        tree = {b'src': [(b'a', FILEXFER_TYPE_SYMLINK),
                         (b'X', FILEXFER_TYPE_SYMLINK),
                         (b'b', FILEXFER_TYPE_SYMLINK),
                         (b'X', FILEXFER_TYPE_DIRECTORY)],
                b'X': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b'a': b'b', b'X': b'a/../X', b'b': b'.'}

        # With follow_symlinks set, a malicious server can still report
        # symlinks from stat, so they must be checked here as well
        for follow_symlinks in (False, True):
            with self.subTest(follow_symlinks=follow_symlinks):
                try:
                    with self.assertRaises(SFTPBadMessage):
                        await self._get_scripted(
                            sftp, tree, links,
                            follow_symlinks=follow_symlinks)

                    self.assertTrue(os.path.islink('dst/a'))
                    self.assertFalse(os.path.lexists('dst/X'))
                    self.assertFalse(os.path.lexists('X'))
                finally:
                    remove('srcdata dst X')

    @sftp_test
    async def test_multilevel_symlink_escape(self, sftp):
        """A chain of symlinks climbing multiple levels must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b'l0', FILEXFER_TYPE_SYMLINK),
                         (b'l1', FILEXFER_TYPE_SYMLINK),
                         (b'l2', FILEXFER_TYPE_SYMLINK),
                         (b'l2', FILEXFER_TYPE_DIRECTORY)],
                b'l2': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b'l0': b'.', b'l1': b'l0/..', b'l2': b'l1/..'}

        try:
            os.makedirs('a/b')

            with self.assertRaises(SFTPBadMessage):
                await self._get_scripted(sftp, tree, links, 'a/b/dst')

            self.assertTrue(os.path.islink('a/b/dst/l0'))
            self.assertFalse(os.path.lexists('a/b/dst/l1'))
            self.assertFalse(os.path.lexists('a/f'))
        finally:
            remove('srcdata a')

    @unittest.skipUnless(sys.platform == 'win32',
                         'drive letter names only apply on Windows')
    @sftp_test
    async def test_drive_letter_name(self, sftp): # pragma: cover only win32
        """Names with a colon must be refused on Windows"""

        tree = {b'src': [(b'C:x', FILEXFER_TYPE_REGULAR)]}

        try:
            # As a name inside a directory being downloaded
            with self.assertRaises(SFTPBadMessage):
                await self._get_scripted(sftp, tree, {})

            self.assertEqual(os.listdir('dst'), [])

            # As a top-level name used directly as the local path
            with self.assertRaises(SFTPBadMessage):
                await sftp.mget('src/*')
        finally:
            remove('srcdata dst')

    @sftp_test
    async def test_symlink_outside_requested_dir(self, sftp):
        """Symlinks leading outside a requested directory must be rejected"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        regular = [(b'f', FILEXFER_TYPE_REGULAR)]
        dup = [(b'x', FILEXFER_TYPE_SYMLINK), (b'x', FILEXFER_TYPE_DIRECTORY)]

        tests = (
            ('parent',  {b'src': dup, b'x': regular}, {b'x': b'..'}),
            ('nested',  {b'src': [(b'sub', FILEXFER_TYPE_DIRECTORY)],
                         b'sub': dup, b'x': regular}, {b'x': b'../..'}),
            ('sibling', {b'src': dup, b'x': regular}, {b'x': b'../other'}))

        for name, tree, links in tests:
            with self.subTest(name):
                try:
                    os.makedirs('dst/other')

                    with self.assertRaises(SFTPBadMessage):
                        await self._get_scripted(sftp, tree, links)

                    self.assertFalse(os.path.lexists('dst/f'))
                    self.assertFalse(os.path.lexists('dst/other/f'))
                finally:
                    remove('srcdata dst')

        with self.subTest('no local path'):
            _, tree, links = tests[0]

            _ScriptedSymlinkSFTPServer.tree = tree
            _ScriptedSymlinkSFTPServer.links = links

            try:
                self._create_file('srcdata', 'attack')

                with self.assertRaises(SFTPBadMessage):
                    await sftp.get('src', recurse=True)

                self.assertFalse(os.path.lexists('f'))
            finally:
                remove('srcdata src f')

    @unittest.skipIf(sys.platform == 'win32', 'skip path limit test on Windows')
    @sftp_test
    async def test_symlink_escape_beyond_path_max(self, sftp):
        """Symlinks must not escape when resolved paths are too long"""

        levels = 17
        tree = {}
        links = {b'up': b'/'.join(levels * [b'..']), b'out': b'../../outside'}
        parent = b'src'

        # Each directory is sent again under a short name linked to it, so
        # paths which are written remain short, but resolve to long ones
        for i in range(levels):
            name = b'%02d' % i + 240 * b'd'
            alias = b's%02d' % i

            tree[parent] = [(name, FILEXFER_TYPE_DIRECTORY),
                            (alias, FILEXFER_TYPE_SYMLINK),
                            (alias, FILEXFER_TYPE_DIRECTORY)]

            links[alias] = name
            parent = alias

        tree[parent] = [(b'up', FILEXFER_TYPE_SYMLINK),
                        (b'up', FILEXFER_TYPE_DIRECTORY)]
        tree[b'up'] = [(b'out', FILEXFER_TYPE_SYMLINK),
                       (b'out', FILEXFER_TYPE_DIRECTORY)]
        tree[b'out'] = [(b'f', FILEXFER_TYPE_REGULAR)]

        try:
            os.mkdir('dst')
            os.mkdir('outside')

            with self.assertRaises(OSError) as exc:
                await self._get_scripted(sftp, tree, links)

            self.assertEqual(exc.exception.errno, errno.ENAMETOOLONG)
            self.assertEqual(os.listdir('outside'), [])
        finally:
            remove('srcdata dst outside')

    @sftp_test
    async def test_glob_duplicate_symlink(self, sftp):
        """Wildcard matches must not be written through earlier symlinks"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        _ScriptedSymlinkSFTPServer.tree = {
            b'src': [(b'a', FILEXFER_TYPE_SYMLINK),
                     (b'a', FILEXFER_TYPE_REGULAR)],
            b'src2': [(b'd', FILEXFER_TYPE_SYMLINK),
                      (b'd', FILEXFER_TYPE_DIRECTORY)],
            b'd': [(b'other', FILEXFER_TYPE_REGULAR)]}

        _ScriptedSymlinkSFTPServer.links = {b'a': b'other', b'd': b'.'}

        for pattern in ('src/*', 'src2/*'):
            for follow_symlinks in (False, True):
                with self.subTest(pattern=pattern,
                                  follow_symlinks=follow_symlinks):
                    try:
                        self._create_file('srcdata', 'attack')
                        os.mkdir('dst')
                        self._create_file('dst/other', 'orig')

                        with self.assertRaises(SFTPBadMessage):
                            await sftp.mget(pattern, 'dst', recurse=True,
                                            follow_symlinks=follow_symlinks)

                        with open('dst/other') as f:
                            self.assertEqual(f.read(), 'orig')
                    finally:
                        remove('srcdata dst')

    @sftp_test
    async def test_symlink_within_requested_dir_allowed(self, sftp):
        """Symlinks between parts of a requested directory are allowed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b'a', FILEXFER_TYPE_DIRECTORY),
                         (b'b', FILEXFER_TYPE_DIRECTORY)],
                b'a': [(b'f', FILEXFER_TYPE_REGULAR)],
                b'b': [(b'l', FILEXFER_TYPE_SYMLINK)]}

        try:
            os.mkdir('dst')

            await self._get_scripted(sftp, tree, {b'l': b'../a/f'})

            self.assertTrue(os.path.islink('dst/src/b/l'))

            with open('dst/src/b/l') as f:
                self.assertEqual(f.read(), 'attack')
        finally:
            remove('srcdata dst')

    @sftp_test
    async def test_chained_symlink_within_dir_allowed(self, sftp):
        """Chained symlinks which stay within the download dir are allowed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        tree = {b'src': [(b'sub', FILEXFER_TYPE_DIRECTORY),
                         (b's', FILEXFER_TYPE_SYMLINK),
                         (b't', FILEXFER_TYPE_SYMLINK)],
                b'sub': [(b'f', FILEXFER_TYPE_REGULAR)]}

        links = {b's': b'./sub', b't': b's/..//sub/f'}

        try:
            await self._get_scripted(sftp, tree, links)

            with open('dst/t') as f:
                self.assertEqual(f.read(), 'attack')
        finally:
            remove('srcdata dst')


class _TestSFTPPreexistingSymlink(_CheckSFTP):
    """Tests for downloads into a tree containing existing symlinks

       Symlinks already present under the download directory which
       point outside of it should never be followed for names chosen
       by the server. They should only be followed for a path the
       caller explicitly requested when follow_symlinks is set.
    """

    @classmethod
    async def start_server(cls):
        """Start a standard SFTP server for the tests to use"""

        return await cls.create_server(sftp_factory=True)

    def _setup(self):
        """Create a source tree and a destination with outside links"""

        os.makedirs('src/dir')
        self._create_file('src/file', 'attack')
        self._create_file('src/dir/file', 'attack')

        os.makedirs('dst/src')
        os.mkdir('outdir')
        self._create_file('outfile', 'orig')
        os.symlink(os.path.join('..', '..', 'outdir'), 'dst/src/dir')
        os.symlink(os.path.join('..', '..', 'outfile'), 'dst/src/file')

    @sftp_test
    async def test_preexisting_symlink_not_followed(self, sftp):
        """Existing symlinks outside the download dir must not be followed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._setup()

            for name in ('file', 'dir'):
                with self.subTest(name=name):
                    with self.assertRaises(SFTPBadMessage):
                        await sftp.get('src/' + name, 'dst/src',
                                       recurse=True)

            with open('outfile') as f:
                self.assertEqual(f.read(), 'orig')

            self.assertFalse(os.path.lexists('outdir/file'))
        finally:
            remove('src dst outdir outfile')

    def _check_not_written(self):
        """Confirm nothing was written through the outside links"""

        with open('outfile') as f:
            self.assertEqual(f.read(), 'orig')

        self.assertFalse(os.path.lexists('outdir/file'))

    def _check_written(self):
        """Confirm files were written through the outside links"""

        with open('outfile') as f:
            self.assertEqual(f.read(), 'attack')

        with open('outdir/file') as f:
            self.assertEqual(f.read(), 'attack')

    @sftp_test
    async def test_server_name_not_followed(self, sftp):
        """Names from a recursive get aren't followed outside download dir"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._setup()

            with self.assertRaises(SFTPBadMessage):
                await sftp.get('src', 'dst', recurse=True,
                               follow_symlinks=True)

            self._check_not_written()
        finally:
            remove('src dst outdir outfile')

    @sftp_test
    async def test_glob_match_not_followed(self, sftp):
        """Names matched by a wildcard aren't followed outside download dir"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            self._setup()

            for pattern in ('src/fil*', 'src/di*'):
                with self.subTest(pattern=pattern):
                    with self.assertRaises(SFTPBadMessage):
                        await sftp.mget(pattern, 'dst/src', recurse=True,
                                        follow_symlinks=True)

            self._check_not_written()
        finally:
            remove('src dst outdir outfile')

    @sftp_test
    async def test_requested_path_followed(self, sftp):
        """Explicitly requested paths are followed with follow_symlinks"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for method in ('get', 'mget'):
            with self.subTest(method=method):
                try:
                    self._setup()

                    copy = getattr(sftp, method)

                    await copy('src/file', 'dst/src', follow_symlinks=True)
                    await copy('src/dir', 'dst/src', recurse=True,
                               follow_symlinks=True)

                    self._check_written()
                finally:
                    remove('src dst outdir outfile')

    def _setup_inside(self, name, target):
        """Create a source tree and a destination with an inside link"""

        os.makedirs('src/dir')
        self._create_file('src/file', 'new')
        self._create_file('src/dir/file', 'new')

        os.makedirs('dst/other')
        self._create_file('dst/other/file', 'orig')

        os.makedirs(os.path.dirname(name), exist_ok=True)
        os.symlink(target, name)

    def _check_inside(self, expected, name='dst/other/file'):
        """Check the contents of a file an inside link leads to"""

        with open(name) as f:
            self.assertEqual(f.read(), expected)

    @sftp_test
    async def test_repeated_get(self, sftp):
        """Symlinks from an earlier download must not be followed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        for name, target in (('file', 'other'), ('dir', '.')):
            with self.subTest(name=name):
                try:
                    os.mkdir('src')
                    os.mkdir('dst')
                    self._create_file('dst/other', 'orig')

                    os.symlink(target, f'src/{name}')
                    await sftp.get(f'src/{name}', 'dst', recurse=True)
                    self.assertTrue(os.path.islink(f'dst/{name}'))
                    remove(f'src/{name}')

                    if name == 'dir':
                        os.mkdir('src/dir')
                        self._create_file('src/dir/other', 'attack')
                    else:
                        self._create_file('src/file', 'attack')

                    with self.assertRaises(SFTPBadMessage):
                        await sftp.get(f'src/{name}', 'dst', recurse=True)

                    self._check_inside('orig', 'dst/other')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_same_name_get(self, sftp):
        """Symlinks from another path with the same name aren't followed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('src/a')
            os.mkdir('src/b')
            os.symlink('other', 'src/a/file')
            self._create_file('src/b/file', 'attack')

            os.mkdir('dst')
            self._create_file('dst/other', 'orig')

            with self.assertRaises(SFTPBadMessage):
                await sftp.get(['src/a/file', 'src/b/file'], 'dst')

            self._check_inside('orig', 'dst/other')
        finally:
            remove('src dst')

    @sftp_test
    async def test_inside_symlink_not_followed(self, sftp):
        """Existing symlinks to unrequested files must not be followed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        file_link = ('dst/file', 'other/file')
        dir_link = ('dst/dir', 'other')
        deep_link = ('dst/src/dir', '../other')

        tests = (
            (file_link, sftp.get,  'src/file', False),
            (file_link, sftp.mget, 'src/fil*', False),
            (file_link, sftp.mget, 'src/fil*', True),
            (dir_link,  sftp.get,  'src/dir',  False),
            (dir_link,  sftp.mget, 'src/di*',  False),
            (dir_link,  sftp.mget, 'src/di*',  True),
            (deep_link, sftp.get,  'src',      False),
            (deep_link, sftp.get,  'src',      True))

        for link, func, path, follow_symlinks in tests:
            with self.subTest(link=link, path=path,
                              follow_symlinks=follow_symlinks):
                try:
                    self._setup_inside(link[0], os.path.join(
                        *link[1].split('/')))

                    with self.assertRaises(SFTPBadMessage):
                        await func(path, 'dst', recurse=True,
                                   follow_symlinks=follow_symlinks)

                    self._check_inside('orig')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_inside_symlink_followed(self, sftp):
        """Existing symlinks are followed when explicitly requested"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        file_link = ('dst/file', 'other/file')
        dir_link = ('dst/dir', 'other')
        root_link = ('dst/root', 'other')

        tests = (
            (file_link, 'src/file',  'dst/file', False),
            (file_link, 'src/file',  'dst',      True),
            (dir_link,  'src/dir',   'dst',      True),
            (root_link, 'src/file',  'dst/root', False),
            (root_link, 'src/dir/.', 'dst/root', False))

        for link, path, dst, follow_symlinks in tests:
            with self.subTest(path=path, dst=dst,
                              follow_symlinks=follow_symlinks):
                try:
                    self._setup_inside(link[0], os.path.join(
                        *link[1].split('/')))

                    await sftp.get(path, dst, recurse=True,
                                   follow_symlinks=follow_symlinks)

                    self._check_inside('new')
                finally:
                    remove('src dst')

    @sftp_test
    async def test_symlink_inside_requested_dir_followed(self, sftp):
        """Existing symlinks within a requested directory are followed"""

        if not self._symlink_supported: # pragma: no cover
            raise unittest.SkipTest('symlink not available')

        try:
            os.makedirs('dst/src/real')
            self._setup_inside('dst/src/dir', 'real')

            await sftp.get('src', 'dst', recurse=True)

            self.assertTrue(os.path.islink('dst/src/dir'))
            self._check_inside('new', 'dst/src/real/file')
        finally:
            remove('src dst')
