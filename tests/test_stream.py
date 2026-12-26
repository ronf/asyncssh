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

"""Unit tests for AsyncSSH stream API"""

import asyncio
import re
from typing import Any, List

import asyncssh

from .server import Server, ServerTestCase
from .util import asynctest, echo, track_calls, wait_for_condition


class _StreamServer(Server):
    """Server for testing the AsyncSSH stream API"""

    async def _begin_session(self, stdin, stdout, stderr):
        """Begin processing a new session"""

        action = stdin.channel.get_command()
        if not action:
            action = 'echo'

        if action == 'echo':
            await echo(stdin, stdout)
        elif action == 'echo_stderr':
            await echo(stdin, stdout, stderr)
        elif action == 'split':
            # Send each piece of the input in a separate message
            for piece in (await stdin.read()).split('|'):
                stdout.write(piece)
        elif action == 'fill_stderr':
            stdout.write('abc')
            stderr.write(4*1024*1024*'e')
            stdout.write('def\nghi\n')
        elif action == 'fill_both':
            # Together, these fill the window without either line ending
            stdout.write(1536*1024*'o')
            stderr.write(1536*1024*'e')
            stdout.write('\n')
            stderr.write('\n')
        elif action == 'close':
            await stdin.read(1)
            stdout.write('\n')
        elif action == 'disconnect':
            stdout.write(await stdin.read(1))
            raise asyncssh.ConnectionLost('Connection lost')
        elif action == 'custom_disconnect':
            await stdin.read(1)
            raise asyncssh.DisconnectError(99, 'Disconnect')
        elif action == 'partial':
            try:
                await stdin.readexactly(10)
            except asyncio.IncompleteReadError as exc:
                stdout.write(exc.partial)

            try:
                await stdin.read()
            except asyncssh.TerminalSizeChanged:
                pass

            stdout.write(await stdin.readexactly(5))
        else:
            stdin.channel.exit(255)

        stdin.channel.close()
        await stdin.channel.wait_closed()

    def _begin_session_non_async(self, stdin, stdout, stderr):
        """Non-async version of session handler"""

        self._conn.create_task(self._begin_session(stdin, stdout, stderr))

    def begin_auth(self, username):
        """Handle client authentication request"""

        return False

    def session_requested(self):
        """Handle a request to create a new session"""

        username = self._conn.get_extra_info('username')

        if username == 'non_async':
            return self._begin_session_non_async
        elif username != 'no_channels':
            return self._begin_session
        else:
            return False


class _UpstreamForwardingServer(Server):
    """Server for testing forwarding between SSH connections"""

    def __init__(self, upstream_conn):
        super().__init__()

        self._upstream_conn = upstream_conn

    def session_requested(self):
        """Handle a request to create a new session"""

        return self._upstream_conn


class _TestStream(ServerTestCase):
    """Unit tests for AsyncSSH stream API"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(_StreamServer)

    async def _check_session(self, conn, large_block=False):
        """Open a session and test if an input line is echoed back"""

        stdin, stdout, stderr = await conn.open_session('echo_stderr')

        if large_block:
            data = 4 * [1025*1024*'\0']
        else:
            data = [str(id(self))]

        stdin.writelines(data)
        await stdin.drain()

        self.assertTrue(stdin.can_write_eof())
        self.assertFalse(stdin.is_closing())
        stdin.write_eof()
        self.assertTrue(stdin.is_closing())

        stdout_data, stderr_data = await asyncio.gather(stdout.read(),
                                                        stderr.read())

        expected = ''.join(data)
        self.assertEqual(expected, stdout_data)
        self.assertEqual(expected, stderr_data)

        await stdin.drain()
        stdin.close()
        await stdin.channel.wait_closed()


    @asynctest
    async def test_shell(self):
        """Test starting a shell"""

        async with self.connect() as conn:
            await self._check_session(conn)

    @asynctest
    async def test_upstream_shell(self):
        """Test upstream forwarding of a shell request"""

        def upstream_server():
            """Return a server capable of forwarding between SSH connections"""

            return _UpstreamForwardingServer(upstream_conn)

        async with self.connect() as upstream_conn:
            upstream_listener = await self.create_server(upstream_server)
            upstream_port = upstream_listener.get_port()

            async with self.connect('127.0.0.1', upstream_port) as conn:
                await self._check_session(conn)

            upstream_listener.close()

    @asynctest
    async def test_shell_failure(self):
        """Test failure to start a shell"""

        async with self.connect(username='no_channels') as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_session()

    @asynctest
    async def test_shell_non_async(self):
        """Test starting a shell using non-async handler"""

        async with self.connect(username='non_async') as conn:
            await self._check_session(conn)

    @asynctest
    async def test_large_block(self):
        """Test sending and receiving a large block of data"""

        async with self.connect() as conn:
            await self._check_session(conn, large_block=True)

    @asynctest
    async def test_feed(self):
        """Test feeding data into an SSHReader"""

        async with self.connect() as conn:
            _, stdout, stderr = await conn.open_session()

            stdout.feed_data('stdout')
            stderr.feed_data('stderr')
            stdout.feed_eof()

            self.assertEqual(await stdout.read(), 'stdout')
            self.assertEqual(await stderr.read(), 'stderr')

    @asynctest
    async def test_async_iterator(self):
        """Test reading lines by using SSHReader as an async iterator"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            data = ['Line 1\n', 'Line 2\n']

            stdin.writelines(data)
            stdin.write_eof()

            async for line in stdout:
                self.assertEqual(line, data.pop(0))

            self.assertEqual(data, [])

    @asynctest
    async def test_async_iterator_late_eof(self):
        """Test async iterator stopping when EOF arrives after last line"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            data = ['Line 1\n', 'Line 2\n']

            stdin.writelines(data)

            lines = aiter(stdout)

            for line in data:
                self.assertEqual(await anext(lines), line)

            stdin.write_eof()

            with self.assertRaises(StopAsyncIteration):
                await anext(lines)

    @asynctest
    async def test_write_broken_pipe(self):
        """Test close while we're writing"""

        async with self.connect() as conn:
            stdin, _, _ = await conn.open_session('close')
            stdin.write(4*1024*1024*'\0')

            with self.assertRaises((ConnectionError, asyncssh.ConnectionLost)):
                await stdin.drain()

    @asynctest
    async def test_write_disconnect(self):
        """Test disconnect while we're writing"""

        async with self.connect() as conn:
            stdin, _, _ = await conn.open_session('disconnect')
            stdin.write(6*1024*1024*'\0')

            with self.assertRaises((ConnectionError, asyncssh.ConnectionLost)):
                await stdin.drain()

    @asynctest
    async def test_read_exception(self):
        """Test read returning an exception"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('disconnect')

            stdin.write('\0')

            self.assertEqual((await stdout.read()), '\0')

            with self.assertRaises(asyncssh.ConnectionLost):
                await stdout.read(1)

            stdin.close()

    @asynctest
    async def test_readline_exception(self):
        """Test readline returning an exception"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('disconnect')

            stdin.write('\0')

            self.assertEqual((await stdout.readline()), '\0')

            with self.assertRaises(asyncssh.ConnectionLost):
                await stdout.readline()

    @asynctest
    async def test_readexactly_partial_exception(self):
        """Test readexactly returning partial data before an exception"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('partial')

            stdin.write('abcde')
            stdout.channel.change_terminal_size(80, 24)
            stdin.write('fghij')

            self.assertEqual((await stdout.read()), 'abcdefghij')

    @asynctest
    async def test_custom_disconnect(self):
        """Test receiving a custom disconnect message"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('custom_disconnect')

            stdin.write('\0')

            with self.assertRaises(asyncssh.DisconnectError) as exc:
                await stdout.read()

        self.assertEqual(exc.exception.code, 99)
        self.assertEqual(exc.exception.reason, 'Disconnect (error 99)')

    @asynctest
    async def test_readuntil_bigger_than_window(self):
        """Test readuntil getting data bigger than the receive window"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            stdin.write(4*1024*1024*'\0')

            with self.assertRaises(asyncio.IncompleteReadError) as exc:
                await stdout.readuntil('\n')

            self.assertEqual(exc.exception.partial,
                             stdin.channel.get_recv_window()*'\0')

            stdin.close()

        await conn.wait_closed()

    @asynctest
    async def test_readline_other_stream_fills_window(self):
        """Test readline when unread data on another stream fills the window"""

        async with self.connect() as conn:
            with track_calls('asyncssh.channel.SSHClientChannel.'
                             'pause_reading') as paused:
                _, stdout, stderr = await conn.open_session('fill_stderr')

                async def read_lines():
                    """Read lines from stdout until EOF"""

                    return [line async for line in stdout]

                await wait_for_condition(lambda: paused)

                task = asyncio.create_task(read_lines())
                await asyncio.sleep(0.1)
                self.assertFalse(task.done())

                self.assertEqual(len(await stderr.read()), 4*1024*1024)
                self.assertEqual(await task, ['abcdef\n', 'ghi\n'])
                self.assertTrue(stdout.at_eof())

    @asynctest
    async def test_readline_partial_lines_fill_window(self):
        """Test readline when partial lines on two streams fill the window"""

        async def read_all(reader):
            """Read lines from a stream until EOF"""

            return ''.join([line async for line in reader])

        async with self.connect() as conn:
            _, stdout, stderr = await conn.open_session('fill_both')

            output, errors = await asyncio.wait_for(
                asyncio.gather(read_all(stdout), read_all(stderr)), 10)

            self.assertEqual(output, 1536*1024*'o' + '\n')
            self.assertEqual(errors, 1536*1024*'e' + '\n')

    @asynctest
    async def test_readline_timeout(self):
        """Test receiving a timeout while calling readline"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            stdin.write('ab')

            try:
                await asyncio.wait_for(stdout.readline(), timeout=0.1)
            except asyncio.TimeoutError:
                pass

            stdin.write('c\n')

            self.assertEqual((await stdout.readline()), 'abc\n')

            stdin.close()

    @asynctest
    async def test_small_packets(self):
        """Test reading data received in a large number of small packets"""

        # pylint: disable=protected-access

        count = 20000

        for encoding in ('utf-8', None):
            for end in ('', '\n'):
                with self.subTest(encoding=encoding, end=end):
                    async with self.connect() as conn:
                        _, stdout, _ = await conn.open_session(
                            encoding=encoding)

                        session = stdout._session
                        data: List[Any] = [str(i % 10) + end
                                           for i in range(count)]
                        data[-1] = '\n'

                        if not encoding:
                            data = [item.encode() for item in data]

                        for item in data:
                            session.data_received(item, None)

                        self.assertLessEqual(len(session._recv_buf[None]),
                                             2 * count // 1024)

                        lines = [await stdout.readline()
                                 for _ in range(count if end else 1)]
                        joined = data[0][:0].join(data)

                        self.assertEqual(data[0][:0].join(lines), joined)
                        self.assertEqual(session._recv_buf_len, 0)

    @asynctest
    async def test_small_packets_blocked_read(self):
        """Test small packets arriving while a read is blocked"""

        # pylint: disable=protected-access

        async with self.connect() as conn:
            _, stdout, _ = await conn.open_session()

            session = stdout._session

            for data in ('ab', 'cd', 'ef'):
                session.data_received(data, None)

            task = asyncio.create_task(stdout.readline())

            for data in ('gh', 'ij', 'kl'):
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                session.data_received(data, None)
                session.data_received(data.upper(), None)

            session.data_received('m\nno', None)
            session.data_received('p\n', None)

            self.assertEqual(await task, 'abcdefghGHijIJklKLm\n')
            self.assertEqual(await stdout.readline(), 'nop\n')
            self.assertEqual(session._recv_buf_len, 0)

    @asynctest
    async def test_read_yields(self):
        """Test other tasks can run during reads which don't block"""

        # pylint: disable=protected-access

        runs = 0

        async def count_runs():
            """Count the number of times this task runs"""

            nonlocal runs

            while True:
                runs += 1
                await asyncio.sleep(0)

        async with self.connect() as conn:
            _, stdout, _ = await conn.open_session()

            for func in (stdout.readline, lambda: stdout.read(1)):
                runs = 0
                stdout._session.data_received(5000 * '\n', None)
                task = asyncio.create_task(count_runs())

                for _ in range(5000):
                    self.assertEqual(await func(), '\n')

                task.cancel()
                self.assertGreaterEqual(runs, 4)

    @asynctest
    async def test_read_yield_cancel(self):
        """Test no data is lost when a read is cancelled while yielding"""

        # pylint: disable=protected-access

        async with self.connect() as conn:
            _, stdout, _ = await conn.open_session()

            stdout._session.data_received(1000 * '\n' + 'abc\n', None)

            for _ in range(1000):
                await stdout.readline()

            task = asyncio.create_task(stdout.readline())
            await asyncio.sleep(0)
            task.cancel()

            with self.assertRaises(asyncio.CancelledError):
                await task

            self.assertEqual(await stdout.readline(), 'abc\n')

    @asynctest
    async def test_pause_read(self):
        """Test pause reading"""

        async with self.connect() as conn:
            with track_calls('asyncssh.channel.SSHClientChannel.'
                             'pause_reading') as paused:
                stdin, stdout, _ = await conn.open_session()

                stdin.write(6*1024*1024*'\0')

                # Reading resumes after each read and then pauses again
                for count in (1, 2):
                    await wait_for_condition(
                        lambda count=count: len(paused) >= count)
                    await stdout.read(1)

    @asynctest
    async def test_readuntil(self):
        """Test readuntil with multi-character separator"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('split')

            stdin.write('abc\r|\ndef|\r\n|ghi')
            stdin.write_eof()

            self.assertEqual((await stdout.readuntil('\r\n')), 'abc\r\n')
            self.assertEqual((await stdout.readuntil('\r\n')), 'def\r\n')

            with self.assertRaises(asyncio.IncompleteReadError) as exc:
                await stdout.readuntil('\r\n')

            self.assertEqual(exc.exception.partial, 'ghi')

            stdin.close()

    @asynctest
    async def test_readuntil_separator_list(self):
        """Test readuntil with a list of separators"""

        seps = ('+', '-', '\r\n')

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('split')

            stdin.write('ab|c+d|ef-gh|i\r|\n')
            stdin.write_eof()

            self.assertEqual((await stdout.readuntil(seps)), 'abc+')
            self.assertEqual((await stdout.readuntil(seps)), 'def-')
            self.assertEqual((await stdout.readuntil(seps)), 'ghi\r\n')

            stdin.close()

    @asynctest
    async def test_readuntil_empty_separator(self):
        """Test readuntil with empty separator"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            with self.assertRaises(ValueError):
                await stdout.readuntil('')

            stdin.close()

    @asynctest
    async def test_readuntil_regex(self):
        """Test readuntil with a regex pattern"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()
            stdin.write("hello world\nhello world")
            output = await stdout.readuntil(
                re.compile('hello world'), len('hello world')
            )
            self.assertEqual(output, "hello world")

            output = await stdout.readuntil(
                re.compile('hello world'), len('hello world')
            )
            self.assertEqual(output, "\nhello world")

            stdin.close()

        await conn.wait_closed()

    @asynctest
    async def test_abort(self):
        """Test abort on a channel"""

        async with self.connect() as conn:
            stdin, _, _ = await conn.open_session()

            stdin.channel.abort()

    @asynctest
    async def test_abort_closed(self):
        """Test abort on an already-closed channel"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session('close')

            stdin.write('\n')
            await stdout.read()
            stdin.channel.abort()

    @asynctest
    async def test_get_extra_info(self):
        """Test get_extra_info on streams"""

        async with self.connect() as conn:
            stdin, stdout, _ = await conn.open_session()

            self.assertEqual(stdin.get_extra_info('connection'),
                             stdout.get_extra_info('connection'))

            stdin.close()

    @asynctest
    async def test_unknown_action(self):
        """Test unknown action"""

        async with self.connect() as conn:
            stdin, _, _ = await conn.open_session('unknown')

            await stdin.channel.wait_closed()
            self.assertEqual(stdin.channel.get_exit_status(), 255)
