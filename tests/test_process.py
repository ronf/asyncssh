# Copyright (c) 2016-2027 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for AsyncSSH process API"""

import asyncio
from collections import defaultdict
import io
import os
from pathlib import Path
from signal import SIGINT
import socket
import sys
from typing import Any, cast
import unittest
from unittest.mock import Mock, patch

import asyncssh

from asyncssh.constants import MSG_DISCONNECT
from asyncssh.packet import String, UInt32

from .server import ServerTestCase
from .util import asynctest, cancel_during, echo, wait_channels_closed
from .util import wait_for_condition

if sys.platform != 'win32': # pragma: no branch
    import fcntl
    import struct
    import termios
else: # pragma: cover only win32
    fcntl: Any
    struct: Any
    termios: Any

try:
    import aiofiles
    _aiofiles_available = True
except ImportError: # pragma: no cover
    _aiofiles_available = False


async def _handle_client(process, release):
    """Handle a new client request"""

    action = process.command or process.subsystem
    if not action:
        action = 'echo'

    if action == 'break':
        try:
            await process.stdin.readline()
        except asyncssh.BreakReceived as exc:
            process.exit_with_signal('ABRT', False, str(exc.msec))
    elif action == 'count':
        count = 0

        try:
            while data := await process.stdin.read(65536): # pragma: no branch
                count += len(data)
        except (asyncssh.BreakReceived, asyncssh.SignalReceived,
                asyncssh.TerminalSizeChanged):
            process.stdout.write(str(count).encode())
    elif action == 'hold':
        # Stop sending window updates until the test releases this process,
        # so the client stays paused once it fills the window
        process.channel.pause_reading()
        await release.wait()
        process.channel.resume_reading()
        await echo(process.stdin, process.stdout, process.stderr)
    elif action == 'echo':
        await echo(process.stdin, process.stdout, process.stderr)
    elif action == 'exit_status':
        process.channel.set_encoding('utf-8')
        process.stderr.write('Exiting with status 1')
        process.exit(1)
    elif action == 'env':
        process.channel.set_encoding('utf-8')
        process.stdout.write(process.env.get('TEST', ''))
    elif action.startswith('redirect '):
        _, addr, port, action = action.split(None, 3)

        async with asyncssh.connect(addr, int(port)) as conn:
            upstream_process = await conn.create_process(
                command=action, encoding=None, term_type=process.term_type,
                stdin=process.stdin, stdout=process.stdout)

            result: Any = await upstream_process.wait()
            process.exit_with_signal(*result.exit_signal)
    elif action == 'redirect_stdin':
        await process.redirect_stdin(process.stdout)
        await process.stdout.drain()
    elif action == 'redirect_stdout':
        await process.redirect_stdout(process.stdin)
        await process.stdout.drain()
    elif action == 'redirect_stderr':
        await process.redirect_stderr(process.stdin)
        await process.stderr.drain()
    elif action.startswith('redirect_both '):
        stdout, stderr = asyncio.StreamReader(), asyncio.StreamReader()
        source = action.split()[1]

        if source == 'stream':
            await process.redirect(stdout=stdout, stderr=stderr)
            stdout.feed_data(b'out')
            stdout.feed_eof()
        elif source == 'file':
            await process.redirect(stdout='stdout', stderr=stderr)
        else:
            await process.redirect(stdout=asyncssh.DEVNULL, stderr=stderr)

        await process.stdout.drain()

        stderr.feed_data(b'err')
        stderr.feed_eof()
        await process.stderr.drain()

        # Leave the channel open until the client has received EOF
        await process.stdin.read()
        process.exit(3)
    elif action == 'redirect_after_exit':
        stdout = asyncio.StreamReader()
        late_file = _LateAsyncFile()
        await process.redirect(stdout=stdout, stderr=late_file)
        process.exit(3)

        stdout.feed_data(b'out')
        late_file.release.set()
    elif action == 'redirect_file_and_exit':
        await process.redirect_stdout('stdout')
        process.exit(3)
    elif action in ('set_redirect_pid', 'unset_redirect_pid'):
        def _os_kill(pid, sig):
            if pid == 99999: # pragma: no branch
                process.stdout.write(sig.name[3:].encode() + b'\n')

        with patch('os.kill', _os_kill):
            rpipe, wpipe = os.pipe()
            await process.redirect(stdin=wpipe)

            if action == 'set_redirect_pid':
                process.set_redirect_pid(99999)

            process.stdout.write(b'\n')
            await process.wait_closed()
            os.close(rpipe)

    elif action == 'exited_redirect_pid':
        def _os_kill(pid, sig):
            raise ProcessLookupError

        with patch('os.kill', _os_kill):
            rpipe, wpipe = os.pipe()
            await process.redirect(stdin=wpipe)
            process.set_redirect_pid(99999)

            process.stdout.write(b'\n')
            await wait_for_condition(
                lambda: process.term_size == (80, 24, 0, 0))
            process.stdout.write(b'done\n')
            await process.wait_closed()
            os.close(rpipe)
    elif action == 'old_term':
        info = str((process.get_terminal_type(), process.get_terminal_size(),
                    process.get_terminal_mode(asyncssh.PTY_OP_OSPEED)))
        process.channel.set_encoding('utf-8')
        process.stdout.write(info)
    elif action == 'term':
        info = str((process.term_type, process.term_size,
                    process.term_modes.get(asyncssh.PTY_OP_OSPEED),
                    sorted(process.term_modes.items())))
        process.channel.set_encoding('utf-8')
        process.stdout.write(info)
    elif action == 'term_size':
        try:
            await process.stdin.readline()
        except asyncssh.TerminalSizeChanged as exc:
            process.exit_with_signal('ABRT', False,
                                     f'{exc.width}x{exc.height}')
    elif action == 'term_size_tty':
        # pylint: disable=possibly-used-before-assignment

        master, slave = cast(Any, os).openpty()
        await process.redirect_stdin(master, recv_eof=False)
        process.stdout.write(b'\n')

        await process.stdin.readline()
        size = fcntl.ioctl(slave, termios.TIOCGWINSZ, 8*b'\0')
        height, width, _, _ = struct.unpack('hhhh', size)
        process.stdout.write(f'{width}x{height}'.encode())
        os.close(slave)
    elif action == 'term_size_nontty':
        rpipe, wpipe = os.pipe()
        await process.redirect_stdin(wpipe)
        process.stdout.write(b'\n')

        await process.stdin.readline()
        os.close(rpipe)
    elif action.startswith('disconnect '):
        # Disconnect without closing the session first
        conn = process.get_extra_info('connection')
        conn.send_packet(MSG_DISCONNECT, UInt32(int(action.split()[1])),
                         String('Disconnected'), String(''))
        await process.wait_closed()
    elif action == 'timeout':
        process.channel.set_encoding('utf-8')
        process.stdout.write('Sleeping')
        await process.wait_closed()
    else:
        process.exit(255)

    process.close()
    await process.wait_closed()


class _FailingAsyncFile:
    """Async file whose reads and writes fail"""

    def __init__(self):
        self.fail_when: Any = lambda: True

    async def read(self, n):
        """Fail a read"""

        # pylint: disable=unused-argument

        raise OSError('Read failed')

    async def write(self, data):
        """Fail a write once a condition is true"""

        # pylint: disable=unused-argument

        await wait_for_condition(self.fail_when)

        raise OSError('Write failed')

    async def close(self):
        """Close the file"""


class _LateAsyncFile:
    """An async file which returns data only after it is released"""

    def __init__(self):
        self.release = asyncio.Event()

    async def read(self, n):
        """Wait to be released and then return data"""

        # pylint: disable=unused-argument

        await self.release.wait()
        return b'err'

    async def close(self):
        """Close the file"""


class _FailingStreamReader(asyncio.StreamReader):
    """Asyncio stream reader whose reads fail"""

    async def read(self, n=-1):
        """Fail a read"""

        raise ConnectionResetError('Read failed')


class _FailingStreamWriter(asyncio.StreamWriter):
    """Asyncio stream writer whose writes fail"""

    # pylint: disable=super-init-not-called

    def __init__(self):
        self._transport = Mock(is_closing=lambda: True)

    def write(self, data):
        """Accept data to write"""

    def write_eof(self):
        """Accept end of file"""

    async def drain(self):
        """Fail when flushing written data"""

        raise ConnectionResetError('Write failed')


class _TestProcess(ServerTestCase):
    """Unit tests for AsyncSSH process API"""

    _release: Any = None
    _write_paused: Any = None

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        cls._release = asyncio.Event()

        async def _process_factory(process):
            """Handle a new client request"""

            await _handle_client(process, cls._release)

        return await cls.create_server(process_factory=_process_factory,
                                       encoding=None)

    def setUp(self):
        """Track when client processes pause writing to the server"""

        super().setUp()

        self._release.clear()
        self._write_paused = defaultdict(asyncio.Event)

        pause_writing = asyncssh.SSHClientProcess.pause_writing

        def _pause_writing(process):
            """Record that a client process has paused writing"""

            pause_writing(process)
            self._write_paused[process].set()

        patcher = patch('asyncssh.SSHClientProcess.pause_writing',
                        _pause_writing)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def _wait_write_paused(self, process):
        """Wait for a client process to pause writing to the server"""

        await asyncio.wait_for(self._write_paused[process].wait(), 30)


class _TestProcessBasic(_TestProcess):
    """Unit tests for AsyncSSH process basic functions"""

    @asynctest
    async def test_shell(self):
        """Test starting a remote shell"""

        data = str(id(self))

        async with self.connect() as conn:
            process = await conn.create_process(env={'TEST': 'test'})

            process.stdin.write(data)

            self.assertFalse(process.is_closing())
            process.stdin.write_eof()
            self.assertTrue(process.is_closing())

            result = await process.wait()

        self.assertEqual(result.env, {'TEST': 'test'})
        self.assertEqual(result.command, None)
        self.assertEqual(result.subsystem, None)
        self.assertEqual(result.exit_status, None)
        self.assertEqual(result.exit_signal, None)
        self.assertEqual(result.returncode, None)
        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_command(self):
        """Test executing a remote command"""

        data = str(id(self))

        async with self.connect() as conn:
            process = await conn.create_process('echo')

            process.stdin.write(data)
            process.stdin.write_eof()

            result = await process.wait()

        self.assertEqual(result.command, 'echo')
        self.assertEqual(result.subsystem, None)
        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_subsystem(self):
        """Test starting a remote subsystem"""

        data = str(id(self))

        async with self.connect() as conn:
            process = await conn.create_process(subsystem='echo')

            process.stdin.write(data)
            process.stdin.write_eof()

            result = await process.wait()

        self.assertEqual(result.command, None)
        self.assertEqual(result.subsystem, 'echo')
        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_communicate(self):
        """Test communicate"""

        data = str(id(self))

        async with self.connect() as conn:
            async with conn.create_process() as process:
                stdout_data, stderr_data = await process.communicate(data)

        self.assertEqual(stdout_data, data)
        self.assertEqual(stderr_data, data)

    @asynctest
    async def test_communicate_paused(self):
        """Test communicate when reading is already paused"""

        data = 4*1024*1024*'*'

        async with self.connect() as conn:
            async with conn.create_process() as process:
                read_paused = asyncio.Event()
                pause_reading = process.channel.pause_reading

                def _pause_reading():
                    """Record that the client has paused reading"""

                    pause_reading()
                    read_paused.set()

                with patch.object(process.channel, 'pause_reading',
                                  _pause_reading):
                    process.stdin.write(data)
                    process.stdin.write_eof()
                    await asyncio.wait_for(read_paused.wait(), 30)

                stdout_data, stderr_data = await process.communicate()

        self.assertEqual(stdout_data, data)
        self.assertEqual(stderr_data, data)

    @asynctest
    async def test_env(self):
        """Test sending environment"""

        async with self.connect() as conn:
            process = await conn.create_process('env', env={'TEST': 'test'})
            result = await process.wait()

        self.assertEqual(result.stdout, 'test')

    @asynctest
    async def test_old_terminal_info(self):
        """Test setting and retrieving terminal information with old API"""

        modes = {asyncssh.PTY_OP_OSPEED: 9600}

        async with self.connect() as conn:
            process = await conn.create_process('old_term', term_type='ansi',
                                                term_size=(80, 24),
                                                term_modes=modes)
            result = await process.wait()

        self.assertEqual(result.stdout, "('ansi', (80, 24, 0, 0), 9600)")

    @asynctest
    async def test_terminal_info(self):
        """Test setting and retrieving terminal information"""

        modes = {asyncssh.PTY_OP_ISPEED: 9600, asyncssh.PTY_OP_OSPEED: 9600}

        async with self.connect() as conn:
            process = await conn.create_process('term', term_type='ansi',
                                                term_size=(80, 24),
                                                term_modes=modes)
            result = await process.wait()

        self.assertEqual(result.stdout, "('ansi', (80, 24, 0, 0), 9600, "
                                        "[(128, 9600), (129, 9600)])")

    @asynctest
    async def test_change_terminal_size(self):
        """Test changing terminal size"""

        async with self.connect() as conn:
            process = await conn.create_process('term_size', term_type='ansi')
            process.change_terminal_size(80, 24)
            result = await process.wait()

        self.assertEqual(result.exit_signal[2], '80x24')

    @asynctest
    async def test_break(self):
        """Test sending a break"""

        async with self.connect() as conn:
            process = await conn.create_process('break')
            process.send_break(1000)
            result = await process.wait()

        self.assertEqual(result.exit_signal[2], '1000')

    @asynctest
    async def test_signal(self):
        """Test sending a signal"""

        async with self.connect() as conn:
            process = await conn.create_process()
            process.send_signal('INT')
            result = await process.wait()

        self.assertEqual(result.exit_signal[0], 'INT')
        self.assertEqual(result.returncode, -SIGINT)

    @asynctest
    async def test_numeric_signal(self):
        """Test sending a signal using a numeric value"""

        async with self.connect() as conn:
            process = await conn.create_process()
            process.send_signal(SIGINT)
            result = await process.wait()

        self.assertEqual(result.exit_signal[0], 'INT')
        self.assertEqual(result.returncode, -SIGINT)

    @asynctest
    async def test_terminate(self):
        """Test sending a terminate signal"""

        async with self.connect() as conn:
            process = await conn.create_process()
            process.terminate()
            result = await process.wait()

        self.assertEqual(result.exit_signal[0], 'TERM')

    @asynctest
    async def test_kill(self):
        """Test sending a kill signal"""

        async with self.connect() as conn:
            process = await conn.create_process()
            process.kill()
            result = await process.wait()

        self.assertEqual(result.exit_signal[0], 'KILL')

    @asynctest
    async def test_uncaught_signal(self):
        """Test a signal which the server process doesn't catch"""

        async with self.connect() as conn:
            process = await conn.create_process('break')
            process.terminate()
            result = await process.wait()
            self.assertEqual(result.exit_signal[0], 'TERM')

            with self.assertRaises(asyncssh.TimeoutError):
                await conn.run('break', timeout=0.1)

            result = await conn.run(input='xxx')
            self.assertEqual(result.stdout, 'xxx')

    @asynctest
    async def test_uncaught_break_and_resize(self):
        """Test a break and size change the server process doesn't catch"""

        async with self.connect() as conn:
            other = await conn.create_process()

            process = await conn.create_process('term_size')
            process.send_break(1000)
            result = await process.wait()
            self.assertEqual(result.exit_status, 1)

            process = await conn.create_process('break', term_type='ansi')
            process.change_terminal_size(80, 24)
            result = await process.wait()
            self.assertEqual(result.exit_status, 1)

            # Other sessions on the connection should be unaffected
            other.stdin.write('xxx')
            other.stdin.write_eof()
            result = await other.wait()
            self.assertEqual(result.stdout, 'xxx')

    @asynctest
    async def test_exit_status(self):
        """Test checking exit status"""

        async with self.connect() as conn:
            result = await conn.run('exit_status')

        self.assertEqual(result.exit_status, 1)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, 'Exiting with status 1')

    @asynctest
    async def test_raise_on_exit_status(self):
        """Test raising an exception on non-zero exit status"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ProcessError) as exc:
                await conn.run('exit_status', env={'TEST': 'test'}, check=True)

        self.assertEqual(exc.exception.env, {'TEST': 'test'})
        self.assertEqual(exc.exception.command, 'exit_status')
        self.assertEqual(exc.exception.subsystem, None)
        self.assertEqual(exc.exception.exit_status, 1)
        self.assertEqual(exc.exception.reason,
                         'Process exited with non-zero exit status 1')
        self.assertEqual(exc.exception.returncode, 1)

    @asynctest
    async def test_raise_on_connection_closed(self):
        """Test raising an exception when a connection closes before exit"""

        for desc, close, exc_type, reason in (
                ('Closed', lambda conn: conn.close(),
                 asyncssh.ConnectionLost, 'SSH connection closed'),
                ('Aborted', lambda conn: conn.abort(),
                 asyncssh.ConnectionLost, 'SSH connection closed'),
                ('Lost', lambda conn: conn.connection_lost(None),
                 asyncssh.ConnectionLost, 'Connection lost'),
                ('Reset', lambda conn: conn.connection_lost(
                    ConnectionResetError('Connection reset')),
                 ConnectionResetError, 'Connection reset')):
            for check in (False, True):
                with self.subTest(desc, check=check):
                    async with self.connect() as conn:
                        process = await conn.create_process('timeout')
                        close(conn)

                        if check:
                            with self.assertRaises(exc_type) as exc:
                                await process.wait(check=True)

                            self.assertEqual(str(exc.exception), reason)
                        else:
                            result = await process.wait()
                            self.assertIsNone(result.exit_status)

    @asynctest
    async def test_raise_on_server_disconnect(self):
        """Test raising an exception when a server disconnects before exit"""

        for code, exc_type, reason in (
                (asyncssh.DISC_BY_APPLICATION, asyncssh.ConnectionLost,
                 'SSH connection closed'),
                (asyncssh.DISC_PROTOCOL_ERROR, asyncssh.ProtocolError,
                 'Disconnected')):
            with self.subTest(code=code):
                async with self.connect() as conn:
                    command = f'disconnect {code}'

                    result = await conn.run(command)
                    self.assertIsNone(result.exit_status)

                async with self.connect() as conn:
                    with self.assertRaises(exc_type) as exc:
                        await conn.run(command, check=True)

                    self.assertEqual(exc.exception.reason, reason)

    @asynctest
    async def test_connection_closed_after_exit(self):
        """Test a connection closing after a process has already exited"""

        async with self.connect() as conn:
            process1 = await conn.create_process('exit_status')
            await process1.wait_closed()

            # This process closes without sending an exit status
            process2 = await conn.create_process()
            process2.stdin.write_eof()
            await process2.wait_closed()

            conn.abort()
            await conn.wait_closed()

            with self.assertRaises(asyncssh.ProcessError):
                await process1.wait(check=True)

            result = await process2.wait(check=True)
            self.assertIsNone(result.exit_status)

    @asynctest
    async def test_raise_on_timeout(self):
        """Test raising an exception on timeout"""

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ProcessError) as exc:
                await conn.run('timeout', timeout=0.1)

        self.assertEqual(exc.exception.command, 'timeout')
        self.assertEqual(exc.exception.reason, '')
        self.assertEqual(exc.exception.stdout, 'Sleeping')

    @asynctest
    async def test_run_stopped(self):
        """Test a process being stopped when run times out or is cancelled"""

        async def _run_timeout(conn):
            """Time out while running a process"""

            with self.assertRaises(asyncssh.TimeoutError):
                await conn.run('timeout', timeout=0.1)

        async def _run_cancel(conn):
            """Cancel running a process"""

            await cancel_during(conn.run('timeout'),
                                'asyncssh.SSHClientProcess.communicate')

        for run in (_run_timeout, _run_cancel):
            with self.subTest(run=run.__name__):
                with patch('asyncssh.SSHServerProcess.signal_received') as sig:
                    async with self.connect() as conn:
                        await run(conn)
                        await wait_channels_closed(conn)

                        sig.assert_called_once_with('TERM')

                        result = await conn.run(input='xxx')
                        self.assertEqual(result.stdout, 'xxx')

    @asynctest
    async def test_cancel_start(self):
        """Test a process being stopped when starting it is cancelled"""

        with patch('asyncssh.SSHServerProcess.signal_received') as sig:
            async with self.connect() as conn:
                await cancel_during(
                    conn.create_process('timeout'),
                    'asyncssh.channel.SSHServerChannel._process_exec_request')

                await wait_channels_closed(conn)

                sig.assert_called_once_with('TERM')

    @asynctest
    async def test_send_while_paused(self):
        """Test many channels sending while a connection can't"""

        data = 1024*1024*'x'

        with patch('asyncssh.connection._MAX_UNSENT_BYTES', 1024*1024), \
                patch('asyncssh.connection._MAX_UNSENT_CHANNEL_BYTES',
                      256*1024):
            async with self.connect() as conn:
                for rekey in (False, True):
                    with self.subTest(rekey=rekey):
                        processes = [await conn.create_process()
                                     for _ in range(4)]
                        aborted = await conn.create_process()

                        if rekey:
                            # pylint: disable=protected-access
                            conn._send_kexinit()
                            conn._kexinit_sent = True
                        else:
                            conn.pause_writing()

                        aborted.stdin.write(data)
                        aborted.channel.abort()

                        for process in processes:
                            process.stdin.write(data)
                            self.assertTrue(
                                process.channel.is_writing_paused())
                            process.stdin.write_eof()

                        if not rekey:
                            conn.resume_writing()

                        results = await asyncio.wait_for(
                            asyncio.gather(*(process.wait()
                                             for process in processes)), 10)

                        for result in results:
                            self.assertEqual(result.stdout, data)

    @asynctest
    async def test_signal_while_paused(self):
        """Test a signal sent after data while a connection can't send"""

        data = str(id(self))

        async with self.connect() as conn:
            process = await conn.create_process()

            conn.pause_writing()
            process.stdin.write(data)
            process.send_signal('ABRT')
            conn.resume_writing()

            result = await asyncio.wait_for(process.wait(), 10)

        self.assertEqual(result.stdout, data)

    @asynctest
    async def test_request_order(self):
        """Test requests following data written while a connection can't send"""

        requests = (('signal', lambda process: process.send_signal('INT')),
                    ('break', lambda process: process.send_break(100)),
                    ('resize', lambda process:
                         process.change_terminal_size(80, 24)))

        async with self.connect() as conn:
            for name, request in requests:
                for writes in (['x'], 200*['x'], [1024*1024*'x']):
                    for rekey in (False, True):
                        with self.subTest(request=name, writes=len(writes),
                                          size=len(writes[0]), rekey=rekey):
                            process = await conn.create_process('count')

                            if rekey:
                                # pylint: disable=protected-access
                                conn._send_kexinit()
                                conn._kexinit_sent = True
                            else:
                                conn.pause_writing()

                            for data in writes:
                                process.stdin.write(data)

                            request(process)

                            if not rekey:
                                conn.resume_writing()

                            result = await asyncio.wait_for(
                                process.wait(), 10)

                            self.assertEqual(result.stdout,
                                             str(len(''.join(writes))))

    @asynctest
    async def test_wait_timeout(self):
        """Test a process still being usable after wait times out"""

        async with self.connect() as conn:
            process = await conn.create_process()

            with self.assertRaises(asyncssh.TimeoutError):
                await process.wait(timeout=0.1)

            process.stdin.write('xxx')
            process.stdin.write_eof()

            result = await process.wait()
            self.assertEqual(result.stdout, 'xxx')

    @asynctest
    async def test_exit_signal(self):
        """Test checking exit signal"""

        async with self.connect() as conn:
            process = await conn.create_process()
            process.send_signal('INT')
            result = await process.wait()

        self.assertEqual(result.exit_status, -1)
        self.assertEqual(result.exit_signal[0], 'INT')
        self.assertEqual(result.returncode, -SIGINT)

    @asynctest
    async def test_raise_on_exit_signal(self):
        """Test raising an exception on exit signal"""

        async with self.connect() as conn:
            process = await conn.create_process()

            with self.assertRaises(asyncssh.ProcessError) as exc:
                process.send_signal('INT')
                await process.wait(check=True)

        self.assertEqual(exc.exception.exit_status, -1)
        self.assertEqual(
            exc.exception.exit_signal[0], 'INT') # type: ignore[index]
        self.assertEqual(exc.exception.reason,
                         'Process exited with signal INT')
        self.assertEqual(exc.exception.returncode, -SIGINT)

    @asynctest
    async def test_split_unicode(self):
        """Test Unicode split across blocks"""

        data = '\u2000test\u2000'

        with open('stdin', 'w', encoding='utf-8') as file:
            file.write(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin='stdin', bufsize=2)

        self.assertEqual(result.stdout, data)

    @asynctest
    async def test_invalid_unicode(self):
        """Test invalid Unicode data"""

        data = b'\xfftest'

        with open('stdin', 'wb') as file:
            file.write(data)

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ProtocolError):
                await conn.run('echo', stdin='stdin')

    @asynctest
    async def test_ignoring_invalid_unicode(self):
        """Test ignoring invalid Unicode data"""

        data = b'\xfftest'

        with open('stdin', 'wb') as file:
            file.write(data)

        async with self.connect() as conn:
            await conn.run('echo', stdin='stdin',
                           encoding='utf-8', errors='ignore')

    @asynctest
    async def test_incomplete_unicode(self):
        """Test incomplete Unicode data"""

        data = '\u2000'.encode()[:2]

        with open('stdin', 'wb') as file:
            file.write(data)

        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ProtocolError):
                await conn.run('echo', stdin='stdin')

    @asynctest
    async def test_disconnect(self):
        """Test collecting output from a disconnected channel"""

        data = str(id(self))

        async with self.connect() as conn:
            process = await conn.create_process()

            process.stdin.write(data)
            process.send_signal('ABRT')

            result = await process.wait()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_get_extra_info(self):
        """Test get_extra_info on streams"""

        async with self.connect() as conn:
            process = await conn.create_process()
            self.assertEqual(process.get_extra_info('connection'), conn)
            process.stdin.write_eof()

            await process.wait()

    @asynctest
    async def test_unknown_action(self):
        """Test unknown action"""

        async with self.connect() as conn:
            result = await conn.run('unknown')

        self.assertEqual(result.exit_status, 255)


class _TestProcessRedirection(_TestProcess):
    """Unit tests for AsyncSSH process I/O redirection"""

    @asynctest
    async def test_input(self):
        """Test with input from a string"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('echo', input=data)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_devnull(self):
        """Test with stdin redirected to DEVNULL"""

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=asyncssh.DEVNULL)

        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, '')

    @asynctest
    async def test_stdin_file(self):
        """Test with stdin redirected to a file"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin='stdin')

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_binary_file(self):
        """Test with stdin redirected to a file in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        with open('stdin', 'wb') as file:
            file.write(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin='stdin', encoding=None)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_pathlib(self):
        """Test with stdin redirected to a file name specified by pathlib"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=Path('stdin'))

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_open_file(self):
        """Test with stdin redirected to an open file"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        file = open('stdin')

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=file)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_open_binary_file(self):
        """Test with stdin redirected to an open file in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        with open('stdin', 'wb') as file:
            file.write(data)

        file = open('stdin', 'rb')

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=file, encoding=None)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_stringio(self):
        """Test with stdin redirected to a StringIO object"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        file = io.StringIO(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=file)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_bytesio(self):
        """Test with stdin redirected to a BytesIO object"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        file = io.BytesIO(data.encode('ascii'))

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=file)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_process(self):
        """Test with stdin redirected to another SSH process"""

        data = str(id(self))

        async with self.connect() as conn:
            proc1 = await conn.create_process(input=data)
            proc2 = await conn.create_process(stdin=proc1.stdout)
            result = await proc2.wait()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_forward_terminal_size(self):
        """Test forwarding a terminal size change"""

        async with self.connect() as conn:
            cmd = f'redirect {self._server_addr} {self._server_port} term_size'
            process = await conn.create_process(cmd, term_type='ansi')
            process.change_terminal_size(80, 24)
            result = await process.wait()

        self.assertEqual(result.exit_signal[2], '80x24')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip TTY terminal size tests on Windows')
    @asynctest
    async def test_forward_terminal_size_tty(self):
        """Test forwarding a terminal size change to a remote tty"""

        async with self.connect() as conn:
            process = await conn.create_process('term_size_tty',
                                                term_type='ansi')
            await process.stdout.readline()
            process.change_terminal_size(80, 24)
            process.stdin.write_eof()
            result = await process.wait()

        self.assertEqual(result.stdout, '80x24')

    @unittest.skipIf(sys.platform == 'win32',
                     'skip TTY terminal size tests on Windows')
    @asynctest
    async def test_forward_terminal_size_nontty(self):
        """Test forwarding a terminal size change to a remote non-tty"""

        async with self.connect() as conn:
            process = await conn.create_process('term_size_nontty',
                                                term_type='ansi')
            await process.stdout.readline()
            process.change_terminal_size(80, 24)
            process.stdin.write_eof()
            result = await process.wait()

        self.assertEqual(result.stdout, '')

    @asynctest
    async def test_forward_break(self):
        """Test forwarding a break"""

        async with self.connect() as conn:
            cmd = f'redirect {self._server_addr} {self._server_port} break'
            process = await conn.create_process(cmd)
            process.send_break(1000)
            result = await process.wait()

        self.assertEqual(result.exit_signal[2], '1000')

    @asynctest
    async def test_forward_signal(self):
        """Test forwarding a signal"""

        async with self.connect() as conn:
            cmd = f'redirect {self._server_addr} {self._server_port} echo'
            process = await conn.create_process(cmd)
            process.stdin.write('\n')
            await process.stdout.readline()
            process.send_signal('INT')
            result = await process.wait()

        self.assertEqual(result.exit_signal[0], 'INT')
        self.assertEqual(result.returncode, -SIGINT)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip asyncio.subprocess tests on Windows')
    @asynctest
    async def test_stdin_stream(self):
        """Test with stdin redirected to an asyncio stream"""

        data = 4*1024*1024*'*'

        async with self.connect() as conn:
            proc1: Any = await asyncio.create_subprocess_shell(
                'cat', stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE)
            proc1.stdin.write(data.encode('ascii'))
            proc1.stdin.write_eof()

            proc2 = await conn.create_process('hold', stdin=proc1.stdout)

            await self._wait_write_paused(proc2)
            self._release.set()

            result = await proc2.wait()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_devnull(self):
        """Test with stdout redirected to DEVNULL"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('echo', input=data,
                                    stdout=asyncssh.DEVNULL)

        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_file(self):
        """Test with stdout redirected to a file"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout='stdout')

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_binary_file(self):
        """Test with stdout redirected to a file in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout='stdout',
                                    encoding=None)

        with open('stdout', 'rb') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_pathlib(self):
        """Test with stdout redirected to a file name specified by pathlib"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=Path('stdout'))

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_open_file(self):
        """Test with stdout redirected to an open file"""

        data = str(id(self))

        file = open('stdout', 'w')

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=file)

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_open_file_keep_open(self):
        """Test with stdout redirected to an open file which remains open"""

        data = str(id(self))

        with open('stdout', 'w') as file:
            async with self.connect() as conn:
                await conn.run('echo', input=data, stdout=file, recv_eof=False)
                await conn.run('echo', input=data, stdout=file, recv_eof=False)

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, 2*data)

    @asynctest
    async def test_stdout_open_binary_file(self):
        """Test with stdout redirected to an open binary file"""

        data = str(id(self)).encode() + b'\xff'

        file = open('stdout', 'wb')

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=file,
                                    encoding=None)

        with open('stdout', 'rb') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_stringio(self):
        """Test with stdout redirected to a StringIO"""

        class _StringIOTest(io.StringIO):
            """Test class for StringIO which preserves output after close"""

            def __init__(self):
                super().__init__()
                self.output = None

            def close(self):
                if self.output is None:
                    self.output = self.getvalue()
                    super().close()

        data = str(id(self))

        file = _StringIOTest()

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=file)

        self.assertEqual(file.output, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_bytesio(self):
        """Test with stdout redirected to a BytesIO"""

        class _BytesIOTest(io.BytesIO):
            """Test class for BytesIO which preserves output after close"""

            def __init__(self):
                super().__init__()
                self.output = None

            def close(self):
                if self.output is None:
                    self.output = self.getvalue()
                    super().close()

        data = str(id(self))

        file = _BytesIOTest()

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=file)

        self.assertEqual(file.output, data.encode('ascii'))
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_process(self):
        """Test with stdout redirected to another SSH process"""

        data = str(id(self))

        async with self.connect() as conn:
            async with conn.create_process() as proc2:
                proc1 = await conn.create_process(stdout=proc2.stdin)

                proc1.stdin.write(data)
                proc1.stdin.write_eof()

                result = await proc2.wait()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @unittest.skipIf(sys.platform == 'win32',
                     'skip asyncio.subprocess tests on Windows')
    @asynctest
    async def test_stdout_stream(self):
        """Test with stdout redirected to an asyncio stream"""

        data = str(id(self))

        async with self.connect() as conn:
            proc2: Any = await asyncio.create_subprocess_shell(
                'cat', stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE)

            async with conn.create_process(input=data, stdout=proc2.stdin):
                stdout_data = await proc2.stdout.read()

        self.assertEqual(stdout_data, data.encode('ascii'))

    @unittest.skipIf(sys.platform == 'win32',
                     'skip asyncio.subprocess tests on Windows')
    @asynctest
    async def test_stdout_stream_keep_open(self):
        """Test with stdout redirected to asyncio stream which remains open"""

        data = str(id(self))

        async with self.connect() as conn:
            proc2: Any = await asyncio.create_subprocess_shell(
                'cat', stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE)

            await conn.run('echo', input=data, stdout=proc2.stdin,
                           stderr=asyncssh.DEVNULL, recv_eof=False)
            await conn.run('echo', input=data, stdout=proc2.stdin,
                           stderr=asyncssh.DEVNULL)

            stdout_data = await proc2.stdout.read()

        self.assertEqual(stdout_data, 2*data.encode('ascii'))

    @asynctest
    async def test_change_stdout(self):
        """Test changing stdout of an open process"""

        async with self.connect() as conn:
            process = await conn.create_process(stdout='stdout')

            process.stdin.write('xxx')

            # Data is echoed to stdout before stderr, so seeing it on
            # stderr means it has already been written to stdout
            self.assertEqual(await process.stderr.readexactly(3), 'xxx')

            await process.redirect_stdout(asyncssh.PIPE)
            process.stdin.write('yyy')
            process.stdin.write_eof()

            result = await process.wait()

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, 'xxx')
        self.assertEqual(result.stdout, 'yyy')
        self.assertEqual(result.stderr, 'yyy')

    @asynctest
    async def test_change_stdin_process(self):
        """Test changing stdin of an open process reading from another"""

        data = str(id(self))

        async with self.connect() as conn:
            async with conn.create_process() as proc2:
                proc1 = await conn.create_process(stdout=proc2.stdin)

                proc1.stdin.write(data)
                self.assertEqual(await proc2.stderr.readexactly(len(data)),
                                 data)

                await proc2.redirect_stdin(asyncssh.PIPE)
                proc2.stdin.write(data)
                self.assertEqual(await proc2.stderr.readexactly(len(data)),
                                 data)

                await proc2.redirect_stdin(proc1.stdout)
                proc1.stdin.write_eof()

                result = await proc2.wait()

        self.assertEqual(result.stdout, data+data)
        self.assertEqual(result.stderr, '')

    @asynctest
    async def test_change_stdout_process(self):
        """Test changing stdout of an open process sending to another"""

        data = str(id(self))

        async with self.connect() as conn:
            async with conn.create_process() as proc2:
                proc1 = await conn.create_process(stdout=proc2.stdin)

                proc1.stdin.write(data)
                self.assertEqual(await proc2.stderr.readexactly(len(data)),
                                 data)

                await proc1.redirect_stdout(asyncssh.DEVNULL)
                proc1.stdin.write(data)
                self.assertEqual(await proc1.stderr.readexactly(2*len(data)),
                                 data+data)

                await proc1.redirect_stdout(proc2.stdin)
                proc1.stdin.write_eof()

                result = await proc2.wait()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, '')

    @asynctest
    async def test_stderr_stdout(self):
        """Test with stderr redirected to stdout"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('echo', input=data,
                                    stderr=asyncssh.STDOUT)

        self.assertEqual(result.stdout, data+data)

    @asynctest
    async def test_server_redirect_stdin(self):
        """Test redirect on server of stdin"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('redirect_stdin', input=data)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, '')

    @asynctest
    async def test_server_redirect_stdout(self):
        """Test redirect on server of stdout"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('redirect_stdout', input=data)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, '')

    @asynctest
    async def test_server_redirect_stderr(self):
        """Test redirect on server of stderr"""

        data = str(id(self))

        async with self.connect() as conn:
            result = await conn.run('redirect_stderr', input=data)

        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_pause_file_reader(self):
        """Test pausing and resuming reading from a file"""

        data = 4*1024*1024*'*'

        with open('stdin', 'w') as file:
            file.write(data)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin='stdin',
                                    stderr=asyncssh.DEVNULL)

        self.assertEqual(result.stdout, data)

    @asynctest
    async def test_pause_process_reader(self):
        """Test pausing and resuming reading from another SSH process"""

        data = 4*1024*1024*'*'

        async with self.connect() as conn:
            proc1 = await conn.create_process(input=data)

            proc2 = await conn.create_process('hold', stdin=proc1.stdout,
                                              stderr=asyncssh.DEVNULL)
            proc3 = await conn.create_process('echo', stdin=proc1.stderr,
                                              stderr=asyncssh.DEVNULL)

            results = asyncio.gather(proc2.wait(), proc3.wait())

            await self._wait_write_paused(proc2)
            self._release.set()

            result2, result3 = await results

        self.assertEqual(result2.stdout, data)
        self.assertEqual(result3.stdout, data)

    @asynctest
    async def test_redirect_stdin_when_paused(self):
        """Test redirecting stdin when write is paused"""

        data = 4*1024*1024*'*'

        with open('stdin', 'w') as file:
            file.write(data)

        async with self.connect() as conn:
            process = await conn.create_process()

            process.stdin.write(data)

            await process.redirect_stdin('stdin')

            result = await process.wait()

        self.assertEqual(result.stdout, data+data)
        self.assertEqual(result.stderr, data+data)

    @asynctest
    async def test_readline_when_redirect_paused(self):
        """Test readline when a redirect of another stream is paused"""

        async with self.connect() as conn:
            async with conn.create_process('echo') as process:
                process.pause_feeding(asyncssh.EXTENDED_DATA_STDERR)

                task = asyncio.create_task(process.stdout.readline())
                await asyncio.sleep(0.1)
                self.assertFalse(task.done())

                process.resume_feeding(asyncssh.EXTENDED_DATA_STDERR)
                process.stdin.write('abc\n')
                self.assertEqual(await task, 'abc\n')

                process.stdin.write_eof()

    @asynctest
    async def test_redirect_process_when_paused(self):
        """Test redirecting away from a process when write is paused"""

        data = 4*1024*1024*'*'

        async with self.connect() as conn:
            proc1 = await conn.create_process(input=data)
            proc2 = await conn.create_process('echo', stdin=proc1.stdout)
            proc3 = await conn.create_process('hold', stdin=proc1.stderr)

            result = asyncio.ensure_future(proc2.wait())

            await self._wait_write_paused(proc3)
            await proc1.redirect_stderr(asyncssh.DEVNULL)

            result = await result
            self._release.set()
            proc3.close()

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @unittest.skipIf(sys.platform == 'win32', 'skip signal tests on Windows')
    @asynctest
    async def test_set_redirect_pid(self):
        """Test setting a pid to receive signals and terminal size updates"""

        async with self.connect() as conn:
            process = await conn.create_process('set_redirect_pid')

            await process.stdout.readline()

            process.send_break(1)
            result = await process.stdout.readline()
            self.assertEqual(result, 'INT\n')

            process.send_signal('USR1')
            result = await process.stdout.readline()
            #self.assertEqual(result, 'USR1\n')

            process.send_signal('XXX')

            process.change_terminal_size(80, 24)
            result = await process.stdout.readline()
            #self.assertEqual(result, 'WINCH\n')

            process.stdin.close()

            process = await conn.create_process('unset_redirect_pid')

            await process.stdout.readline()

            process.send_break(1)
            process.send_signal('USR1')
            process.change_terminal_size(80, 24)

            process.stdin.close()

            process.stdin.close()

    @asynctest
    async def test_consecutive_redirect(self):
        """Test consecutive redirects using drain"""

        data = 4*1024*1024*'*'

        with open('stdin', 'w') as file:
            file.write(data)

        async with self.connect() as conn:
            process = await conn.create_process()

            await process.redirect_stdin('stdin', send_eof=False)
            await process.stdin.drain()

            await process.redirect_stdin('stdin')

            result = await process.wait()

        self.assertEqual(result.stdout, data+data)
        self.assertEqual(result.stderr, data+data)


@unittest.skipUnless(_aiofiles_available, 'Async file I/O not available')
class _TestRedirectionErrors(_TestProcess):
    """Unit tests for I/O errors on redirected process input and output"""

    async def _check_conn_open(self, conn):
        """Check that the connection is still usable"""

        result = await conn.run(input='xxx')
        self.assertEqual(result.stdout, 'xxx')

    @asynctest
    async def test_open_error(self):
        """Test the process being stopped when a file can't be opened"""

        for name in ('stdin', 'stdout', 'stderr'):
            with self.subTest(name=name):
                with patch('asyncssh.SSHServerProcess.signal_received') as sig:
                    async with self.connect() as conn:
                        with self.assertRaises(FileNotFoundError):
                            await conn.create_process(**{name: 'missing/file'})

                        await wait_channels_closed(conn)

                        sig.assert_called_once_with('TERM')

                        await self._check_conn_open(conn)

    @asynctest
    async def test_stdin_read_error(self):
        """Test read errors on redirected stdin ending its input"""

        for source in (_FailingAsyncFile(), _FailingStreamReader()):
            with self.subTest(source=type(source).__name__):
                async with self.connect() as conn:
                    result = await asyncio.wait_for(conn.run(stdin=source), 5)
                    self.assertEqual(result.stdout, '')

                    await self._check_conn_open(conn)

    @asynctest
    async def test_stdout_write_error(self):
        """Test write errors on redirected stdout discarding its output"""

        data = 4*1024*1024*'*'

        for target in (_FailingAsyncFile(), _FailingStreamWriter()):
            with self.subTest(target=type(target).__name__):
                async with self.connect() as conn:
                    process = await conn.create_process(stdout=target)

                    if isinstance(target, _FailingAsyncFile):
                        # Fail only after the output queue fills up
                        # pylint: disable=protected-access
                        writer = process._writers[None]
                        target.fail_when = lambda writer=writer: \
                            writer._paused

                    process.stdin.write(data)
                    process.stdin.write_eof()

                    result = await asyncio.wait_for(process.wait(), 5)
                    self.assertEqual(result.stderr, data)

                    await self._check_conn_open(conn)

    @asynctest
    async def test_stderr_after_stdout_eof(self):
        """Test redirected stderr being sent after redirected stdout ends"""

        with open('stdout', 'w', encoding='utf-8') as file:
            file.write('out')

        for source, output in (('stream', 'out'), ('file', 'out'),
                               ('devnull', '')):
            with self.subTest(source=source):
                async with self.connect() as conn:
                    process = await conn.create_process(
                        f'redirect_both {source}')

                    # These return only after EOF is received
                    self.assertEqual(await asyncio.wait_for(
                        process.stdout.read(), 5), output)
                    self.assertEqual(await asyncio.wait_for(
                        process.stderr.read(), 5), 'err')

                    process.stdin.write_eof()

                    result = await asyncio.wait_for(process.wait(), 5)
                    self.assertEqual(result.exit_status, 3)

                    await self._check_conn_open(conn)

    @asynctest
    async def test_output_after_exit(self):
        """Test redirected output being discarded after a process exits"""

        with open('stdout', 'wb') as file:
            file.write(8*1024*1024*b'*')

        for action in ('redirect_after_exit', 'redirect_file_and_exit'):
            with self.subTest(action=action):
                async with self.connect() as conn:
                    result = await asyncio.wait_for(conn.run(action), 5)
                    self.assertEqual(result.exit_status, 3)

                    await self._check_conn_open(conn)

    @asynctest
    async def test_process_input_after_eof(self):
        """Test input from another process being discarded after EOF"""

        async with self.connect() as conn:
            source = await conn.create_process()
            target = await conn.create_process(stdin=source.stdout)

            target.channel.write_eof()
            source.stdin.write('xxx')

            result = await asyncio.wait_for(target.wait(), 5)
            self.assertEqual(result.stdout, '')

            source.stdin.write_eof()
            await asyncio.wait_for(source.wait(), 5)

            await self._check_conn_open(conn)

    @unittest.skipIf(sys.platform == 'win32', 'skip signal tests on Windows')
    @asynctest
    async def test_exited_redirect_pid(self):
        """Test forwarding signals to a redirect pid which has exited"""

        async with self.connect() as conn:
            process = await conn.create_process('exited_redirect_pid')

            await process.stdout.readline()

            process.send_break(1)
            process.send_signal('USR1')
            process.change_terminal_size(80, 24)

            self.assertEqual(await process.stdout.readline(), 'done\n')
            process.stdin.close()

            await self._check_conn_open(conn)


class _TestAsyncFileRedirection(_TestProcess):
    """Unit tests for AsyncSSH async file redirection"""

    @asynctest
    async def test_stdin_aiofile(self):
        """Test with stdin redirected to an aiofile"""

        data = str(id(self))

        with open('stdin', 'w') as file:
            file.write(data)

        async with aiofiles.open('stdin', 'r') as file:
            async with self.connect() as conn:
                result = await conn.run('echo', stdin=file)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_binary_aiofile(self):
        """Test with stdin redirected to an aiofile in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        with open('stdin', 'wb') as file:
            file.write(data)

        async with aiofiles.open('stdin', 'rb') as file:
            async with self.connect() as conn:
                result = await conn.run('echo', stdin=file, encoding=None)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_aiofile(self):
        """Test with stdout redirected to an aiofile"""

        data = str(id(self))

        async with aiofiles.open('stdout', 'w') as file:
            async with self.connect() as conn:
                result = await conn.run('echo', input=data, stdout=file)

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_aiofile_keep_open(self):
        """Test with stdout redirected to an aiofile which remains open"""

        data = str(id(self))

        async with aiofiles.open('stdout', 'w') as file:
            async with self.connect() as conn:
                await conn.run('echo', input=data, stdout=file, recv_eof=False)
                await conn.run('echo', input=data, stdout=file, recv_eof=False)

        with open('stdout') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, 2*data)

    @asynctest
    async def test_stdout_binary_aiofile(self):
        """Test with stdout redirected to an aiofile in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        async with aiofiles.open('stdout', 'wb') as file:
            async with self.connect() as conn:
                result = await conn.run('echo', input=data, stdout=file,
                                        encoding=None)

        with open('stdout', 'rb') as file:
            stdout_data = file.read()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_pause_async_file_reader(self):
        """Test pausing and resuming reading from an aiofile"""

        data = 4*1024*1024*'*'

        with open('stdin', 'w') as file:
            file.write(data)

        async with aiofiles.open('stdin', 'r') as file:
            async with self.connect() as conn:
                process = await conn.create_process('hold', stdin=file,
                                                    stderr=asyncssh.DEVNULL)

                await self._wait_write_paused(process)
                self._release.set()

                result = await process.wait()

        self.assertEqual(result.stdout, data)

    @asynctest
    async def test_pause_async_file_writer(self):
        """Test pausing and resuming writing to an aiofile"""

        data = 4*1024*1024*'*'

        async with aiofiles.open('stdout', 'w') as file:
            async with self.connect() as conn:
                process = await conn.create_process('hold', input=data,
                                                    stdout=file,
                                                    stderr=asyncssh.DEVNULL)

                await self._wait_write_paused(process)
                self._release.set()

                await process.wait()

        with open('stdout') as file:
            self.assertEqual(file.read(), data)


@unittest.skipIf(sys.platform == 'win32', 'skip pipe tests on Windows')
class _TestProcessPipes(_TestProcess):
    """Unit tests for AsyncSSH process I/O using pipes"""

    @asynctest
    async def test_cancel_redirect(self):
        """Test the channel closing when redirecting output is cancelled"""

        rpipe, wpipe = os.pipe()

        try:
            async with self.connect() as conn:
                await cancel_during(
                    conn.create_process(stdout=wpipe),
                    'asyncssh.process.SSHProcess._create_writer')

                await wait_channels_closed(conn)

                result = await conn.run(input='xxx')
                self.assertEqual(result.stdout, 'xxx')
        finally:
            os.close(rpipe)

    @asynctest
    async def test_stdin_pipe(self):
        """Test with stdin redirected to a pipe"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        os.write(wpipe, data.encode())
        os.close(wpipe)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=rpipe)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_text_pipe(self):
        """Test with stdin redirected to a pipe in text mode"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        rpipe = os.fdopen(rpipe, 'r')
        wpipe = os.fdopen(wpipe, 'w')

        wpipe.write(data)
        wpipe.close()

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=rpipe)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdin_binary_pipe(self):
        """Test with stdin redirected to a pipe in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        rpipe, wpipe = os.pipe()

        os.write(wpipe, data)
        os.close(wpipe)

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=rpipe, encoding=None)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_pipe(self):
        """Test with stdout redirected to a pipe"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=wpipe)

        stdout_data = os.read(rpipe, 1024)
        os.close(rpipe)

        self.assertEqual(stdout_data.decode(), data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_pipe_keep_open(self):
        """Test with stdout redirected to a pipe which remains open"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        os.write(wpipe, data.encode())

        async with self.connect() as conn:
            await conn.run('echo', input=data, stdout=wpipe, recv_eof=False)
            await conn.run('echo', input=data, stdout=wpipe, recv_eof=False)

        os.write(wpipe, data.encode())
        os.close(wpipe)

        stdout_data = os.read(rpipe, 1024)
        os.close(rpipe)

        self.assertEqual(stdout_data.decode(), 4*data)

    @asynctest
    async def test_stdout_text_pipe(self):
        """Test with stdout redirected to a pipe in text mode"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        rpipe = os.fdopen(rpipe, 'r')
        wpipe = os.fdopen(wpipe, 'w')

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=wpipe)

        stdout_data = rpipe.read(1024)
        rpipe.close()

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_stdout_text_pipe_keep_open(self):
        """Test with stdout to a pipe in text mode which remains open"""

        data = str(id(self))

        rpipe, wpipe = os.pipe()

        rpipe = os.fdopen(rpipe, 'r')
        wpipe = os.fdopen(wpipe, 'w')

        wpipe.write(data)

        async with self.connect() as conn:
            await conn.run('echo', input=data, stdout=wpipe, recv_eof=False)
            await conn.run('echo', input=data, stdout=wpipe, recv_eof=False)

        wpipe.write(data)
        wpipe.close()

        stdout_data = rpipe.read(1024)
        rpipe.close()

        self.assertEqual(stdout_data, 4*data)

    @asynctest
    async def test_stdout_binary_pipe(self):
        """Test with stdout redirected to a pipe in binary mode"""

        data = str(id(self)).encode() + b'\xff'

        rpipe, wpipe = os.pipe()

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=wpipe,
                                    encoding=None)

        stdout_data = os.read(rpipe, 1024)
        os.close(rpipe)

        self.assertEqual(stdout_data, data)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, data)


@unittest.skipIf(sys.platform == 'win32', 'skip socketpair tests on Windows')
class _TestProcessSocketPair(_TestProcess):
    """Unit tests for AsyncSSH process I/O using socketpair"""

    @asynctest
    async def test_stdin_socketpair(self):
        """Test with stdin redirected to a socketpair"""

        data = str(id(self))

        sock1, sock2 = socket.socketpair()

        sock1.send(data.encode())
        sock1.close()

        async with self.connect() as conn:
            result = await conn.run('echo', stdin=sock2)

        self.assertEqual(result.stdout, data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_change_stdin(self):
        """Test changing stdin of an open process"""

        sock1, sock2 = socket.socketpair()
        sock3, sock4 = socket.socketpair()

        sock1.send(b'xxx')
        sock3.send(b'yyy')

        async with self.connect() as conn:
            process = await conn.create_process(stdin=sock2)

            self.assertEqual(await process.stderr.readexactly(3), 'xxx')
            await process.redirect_stdin(sock4)

            sock1.close()
            sock3.close()

            result = await process.wait()

        self.assertEqual(result.stdout, 'xxxyyy')
        self.assertEqual(result.stderr, 'yyy')

    @asynctest
    async def test_stdout_socketpair(self):
        """Test with stdout redirected to a socketpair"""

        data = str(id(self))

        sock1, sock2 = socket.socketpair()

        async with self.connect() as conn:
            result = await conn.run('echo', input=data, stdout=sock1)

        stdout_data = sock2.recv(1024)
        sock2.close()

        self.assertEqual(stdout_data.decode(), data)
        self.assertEqual(result.stderr, data)

    @asynctest
    async def test_pause_socketpair_pipes(self):
        """Test pausing and resuming reading from and writing to pipes"""

        data = 4*1024*1024*b'*'

        sock1, sock2 = socket.socketpair()
        sock3, sock4 = socket.socketpair()

        _, writer1 = await cast(Any, asyncio).open_unix_connection(sock=sock1)
        writer1.write(data)
        writer1.close()

        reader2, writer2 = \
            await cast(Any, asyncio).open_unix_connection(sock=sock4)

        async with self.connect() as conn:
            process = await conn.create_process('hold', encoding=None,
                                                stdin=sock2, stdout=sock3,
                                                stderr=asyncssh.DEVNULL)

            await self._wait_write_paused(process)
            self._release.set()

            self.assertEqual((await reader2.read()), data)
            await process.wait()

        writer2.close()

    @asynctest
    async def test_pause_socketpair_streams(self):
        """Test pausing and resuming reading from and writing to streams"""

        data = 4*1024*1024*b'*'

        sock1, sock2 = socket.socketpair()
        sock3, sock4 = socket.socketpair()

        _, writer1 = await cast(Any, asyncio).open_unix_connection(sock=sock1)
        writer1.write(data)
        writer1.close()

        reader2, writer2 = \
            await cast(Any, asyncio).open_unix_connection(sock=sock2)
        _, writer3 = await cast(Any, asyncio).open_unix_connection(sock=sock3)
        reader4, writer4 = \
            await cast(Any, asyncio).open_unix_connection(sock=sock4)

        async with self.connect() as conn:
            process = await conn.create_process('hold', encoding=None,
                                                stdin=reader2, stdout=writer3,
                                                stderr=asyncssh.DEVNULL)

            await self._wait_write_paused(process)
            self._release.set()

            self.assertEqual((await reader4.read()), data)
            await process.wait()

        writer2.close()
        writer3.close()
        writer4.close()
