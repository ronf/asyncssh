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

"""Unit tests for AsyncSSH line editor"""

import asyncio
from typing import Any, List
from unittest.mock import patch

import asyncssh

from .server import Server, ServerTestCase
from .util import asynctest, track_calls, wait_for_condition


async def _handle_session(stdin, stdout, stderr):
    """Accept lines of input and echo them with a prefix"""

    encoding = stdin.channel.get_encoding()[0]
    prefix: Any = '>>>' if encoding else b'>>>'
    data = '' if encoding else b''

    while not stdin.at_eof():
        try:
            data += await stdin.readline()
        except asyncssh.SignalReceived as exc:
            if exc.signal == 'CLEAR':
                stdin.channel.clear_input()
            elif exc.signal == 'ECHO_OFF':
                # Set twice to get coverage of when echo isn't changing
                stdin.channel.set_echo(False)
                stdin.channel.set_echo(False)
            elif exc.signal == 'ECHO_ON':
                stdin.channel.set_echo(True)
            elif exc.signal == 'LINE_OFF':
                stdin.channel.set_line_mode(False)
            elif exc.signal == 'LINE_TOGGLE':
                stdin.channel.set_line_mode(False)
                stdin.channel.set_line_mode(True)
            else:
                break
        except asyncssh.BreakReceived:
            stdin.channel.set_input('BREAK', 0)
        except asyncssh.TerminalSizeChanged:
            continue

        stderr.write('.' if encoding else b'.')

    stdout.write(prefix + data)
    stdout.close()


async def _handle_ansi_attrs(_stdin, stdout, _stderr):
    """Output a line which has ANSI attributes in it"""

    stdout.write('\x1b[2m' + 72*'*' + '\x1b[0m')
    stdout.close()


async def _handle_output_wrap(_stdin, stdout, _stderr):
    """Output a line which needs to wrap early"""

    stdout.write(79*'*' + '\uff10')
    stdout.close()


async def _handle_soft_eof(stdin, stdout, _stderr):
    """Accept soft EOF using read()"""

    while not stdin.at_eof():
        data = await stdin.read()
        stdout.write(data or 'EOF\n')

    stdout.close()


async def _handle_soft_eof_iter(stdin, stdout, _stderr):
    """Accept soft EOF using an async iterator"""

    while not stdin.at_eof():
        async for line in stdin:
            stdout.write(line)

        stdout.write('EOF\n')

    stdout.close()


async def _handle_app_line_echo(stdin, stdout, _stderr):
    """Perform line echo in the application"""

    while not stdin.at_eof():
        stdout.write('> ')
        data = await stdin.readline()
        stdout.write(data)

    stdout.close()


def _trigger_signal(line, pos):
    """Trigger a signal when Ctrl-Z is input"""

    # pylint: disable=unused-argument

    return 'SIG', -1


def _handle_key(_line, pos):
    """Handle exclamation point being input"""

    if pos == 0:
        return 'xyz', 3
    elif pos == 1:
        return True
    else:
        return False


async def _handle_full_prompt(stdin, stdout, _stderr):
    """Accept input after a prompt which nearly fills the terminal width"""

    stdout.write(79*'>')
    stdout.write(await stdin.readline())
    stdout.close()


async def _handle_lines(process):
    """Send output for each line of input"""

    while not process.stdin.at_eof():
        try:
            if await process.stdin.readline():
                process.stdout.write('ok\n')
        except asyncssh.TerminalSizeChanged:
            pass

    process.exit(0)


async def _handle_flood(process):
    """Send output until a break is received"""

    async def _read_input():
        """Wait for a break"""

        while True:
            try:
                await process.stdin.readline()
            except asyncssh.BreakReceived:
                break

    reader = asyncio.ensure_future(_read_input())

    while not reader.done():
        process.stdout.write(1000*'*' + '\n')
        await process.stdout.drain()

    process.stdout.write('break\n')
    process.exit(0)


async def _handle_first_line(process):
    """Exit after reading a single line of input"""

    await process.stdin.readline()
    process.exit(1)


class _LineModeSession(asyncssh.SSHServerSession):
    """Server session which disables line mode after reading a line"""

    def __init__(self):
        self._chan: Any = None

    def connection_made(self, chan):
        """Handle a newly opened channel"""

        self._chan = chan

    def shell_requested(self):
        """Accept shell requests"""

        return True

    def data_received(self, data, datatype):
        """Report data received and disable line mode"""

        self._chan.set_line_mode(False)
        self._chan.write_stderr(repr(data) + '\n')

    def eof_received(self):
        """Close the channel on EOF"""

        self._chan.exit(0)


class _LineModeServer(Server):
    """Server which disables line mode while input is being processed"""

    def session_requested(self):
        """Handle a request to create a new session"""

        return _LineModeSession()


async def _handle_register(stdin, stdout, _stderr):
    """Accept input using read() and echo it back"""

    while not stdin.at_eof():
        try:
            data = await stdin.readline()
        except asyncssh.SignalReceived:
            stdout.write('SIGNAL')
            break

        if data == 'R\n':
            stdin.channel.register_key('!', _handle_key)
            stdin.channel.register_key('"', _handle_key)
            stdin.channel.register_key('\u2013', _handle_key)
            stdin.channel.register_key('\x1bOP', _handle_key)
            stdin.channel.register_key('\x1a', _trigger_signal)
        elif data == 'U\n':
            stdin.channel.unregister_key('!')
            stdin.channel.unregister_key('"')
            stdin.channel.unregister_key('\u2013')
            stdin.channel.unregister_key('\x1bOP')
            stdin.channel.unregister_key('\x1bOQ') # Test unregistered key
            stdin.channel.unregister_key('\x1b[25~') # Test unregistered prefix
            stdin.channel.unregister_key('\x1a')

    stdout.close()


class _CheckEditor(ServerTestCase):
    """Utility functions for AsyncSSH line editor unit tests"""

    async def check_input(self, input_data, expected_result,
                          term_type='ansi', set_width=False):
        """Feed input data and compare echoed back result"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type=term_type)

            process.stdin.write(input_data)
            await process.stderr.readexactly(1)

            if set_width:
                process.change_terminal_size(132, 24)

            process.stdin.write_eof()

            output_data = (await process.wait()).stdout

        idx = output_data.rfind('>>>')
        self.assertNotEqual(idx, -1)
        output_data = output_data[idx+3:]

        self.assertEqual(output_data, expected_result)


class _TestEditor(_CheckEditor):
    """Unit tests for AsyncSSH line editor"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_session)

    @asynctest
    async def test_editor(self):
        """Test line editing"""

        tests = (
            ('Simple line', 'abc\n', 'abc\r\n'),
            ('EOF', '\x04', ''),
            ('Erase left', 'abcd\x08\n', 'abc\r\n'),
            ('Erase left', 'abcd\x08\n', 'abc\r\n'),
            ('Erase left at beginning', '\x08abc\n', 'abc\r\n'),
            ('Erase right', 'abcd\x02\x04\n', 'abc\r\n'),
            ('Erase right at end', 'abc\x04\n', 'abc\r\n'),
            ('Erase line', 'abcdef\x15abc\n', 'abc\r\n'),
            ('Erase to end', 'abcdef\x02\x02\x02\x0b\n', 'abc\r\n'),
            ('Wrapping erase to end', 80*'*' + '\x02\x0b\n', 79*'*' + '\r\n'),
            ('History previous', 'abc\n\x10\n', 'abc\r\nabc\r\n'),
            ('History previous at top', '\x10abc\n', 'abc\r\n'),
            ('History next', 'a\nb\n\x10\x10\x0e\x08c\n', 'a\r\nb\r\nc\r\n'),
            ('History next to bottom', 'abc\n\x10\x0e\n', 'abc\r\n\r\n'),
            ('History next at bottom', '\x0eabc\n', 'abc\r\n'),
            ('Move left', 'abc\x02\n', 'abc\r\n'),
            ('Move left at beginning', '\x02abc\n', 'abc\r\n'),
            ('Move left arrow', 'abc\x1b[D\n', 'abc\r\n'),
            ('Move right', 'abc\x02\x06\n', 'abc\r\n'),
            ('Move right at end', 'abc\x06\n', 'abc\r\n'),
            ('Move to start', 'abc\x01\n', 'abc\r\n'),
            ('Move to end', 'abc\x02\x05\n', 'abc\r\n'),
            ('Redraw', 'abc\x12\n', 'abc\r\n'),
            ('Insert erased', 'abc\x15\x19\x19\n', 'abcabc\r\n'),
            ('Send break', 'abc\x03', 'BREAK'),
            ('Long line', 100*'*' + '\x02\x01\x05\n', 100*'*' + '\r\n'),
            ('Wide char wrap', 79*'*' + '\U0001F910\x08\n', 79*'*' + '\r\n'),
            ('Line length limit', 1024*'*' + '\x05*\n', 1024*'*' + '\r\n'),
            ('Unknown key', '\x07abc\n', 'abc\r\n')
        )

        for testname, input_data, expected_result in tests:
            with self.subTest(testname):
                await self.check_input(input_data, expected_result)

    @asynctest
    async def test_non_wrap(self):
        """Test line editing in non-wrap mode"""

        tests = (
            ('Simple line', 'abc\n', 'abc\r\n'),
            ('Long line', 100*'*' + '\x02\x01\x05\n', 100*'*' + '\r\n'),
            ('Long line 2', 101*'*' + 30*'\x02' + '\x08\n', 100*'*' + '\r\n'),
            ('Redraw', 'abc\x12\n', 'abc\r\n')
        )

        for testname, input_data, expected_result in tests:
            with self.subTest(testname):
                await self.check_input(input_data, expected_result,
                                       term_type='dumb')

    @asynctest
    async def test_non_wrap_redraw(self):
        """Test redrawing a long line in non-wrap mode"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='dumb')

            process.stdin.write(100*'*' + '\x12')
            process.stdin.write_eof()

            output_data = (await process.wait()).stdout

        editor_output = output_data[:output_data.index('>>>')]

        self.assertNotIn('\x1b', editor_output)
        self.assertNotIn(80*'*', editor_output)

    @asynctest
    async def test_no_terminal(self):
        """Test that editor is disabled when no pseudo-terminal is requested"""

        await self.check_input('abc\n', 'abc\n', term_type=None)

    @asynctest
    async def test_change_width(self):
        """Test changing the terminal width"""

        await self.check_input('abc\n', 'abc\r\n', set_width=True)

    @asynctest
    async def test_change_width_non_wrap(self):
        """Test changing the terminal width when not wrapping"""

        await self.check_input('abc\n', 'abc\r\n', term_type='dumb',
                               set_width=True)

    @asynctest
    async def test_editor_clear_input(self):
        """Test clearing editor's input line"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('abc')

            process.send_signal('CLEAR')
            await process.stderr.readexactly(1)

            process.stdin.write('\n')
            await process.stderr.readexactly(1)

            process.stdin.write_eof()
            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, 'abc\x1b[3D   \x1b[3D\r\n>>>\r\n')

    @asynctest
    async def test_editor_echo_off(self):
        """Test editor with echo disabled"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.send_signal('ECHO_OFF')
            await process.stderr.readexactly(1)

            process.stdin.write('abcd\x08\n')
            await process.stderr.readexactly(1)

            process.stdin.write_eof()
            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, '\r\n>>>abc\r\n')

    @asynctest
    async def test_editor_echo_on(self):
        """Test editor with echo re-enabled"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.send_signal('ECHO_OFF')
            await process.stderr.readexactly(1)

            process.stdin.write('abc')

            process.send_signal('ECHO_ON')
            await process.stderr.readexactly(1)

            process.stdin.write('d\x08\n')
            await process.stderr.readexactly(1)

            process.stdin.write_eof()
            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, 'abcd\x1b[1D \x1b[1D\r\n>>>abc\r\n')

    @asynctest
    async def test_editor_line_mode_off(self):
        """Test editor with line mode disabled"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.send_signal('LINE_OFF')
            await process.stderr.readexactly(1)

            process.stdin.write('abc\n')
            await process.stderr.readexactly(1)

            process.stdin.write_eof()
            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, '>>>abc\r\n')

    @asynctest
    async def test_editor_line_mode_toggle(self):
        """Test editing after line mode is disabled with pending input"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('abc')

            process.send_signal('LINE_TOGGLE')
            await process.stderr.readexactly(1)

            process.stdin.write('x\x08y\n')
            await process.stderr.readexactly(1)

            process.stdin.write_eof()
            output_data = (await process.wait()).stdout

        self.assertTrue(output_data.endswith('>>>abcy\r\n'))

    @asynctest
    async def test_unknown_signal(self):
        """Test unknown signal"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')
            process.send_signal('XXX')
            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, '>>>')


    @asynctest
    async def test_repeated_redraw(self):
        """Test many keys which each draw the whole line"""

        line = 1000*'*'

        tests = (
            ('Redraw', 8000*'\x12', line),
            ('Insert and delete', '\x01' + 4000*'b\x08', line),
            ('Erase and insert erased', 4000*'\x15\x19', line),
            ('Move to start and end', 4000*'\x01\x05', line),
            ('Move left and right', 4000*'\x02\x06', line),
            ('Edit after redraw', 8000*'\x12' + '\x01\x04\x04\x05x',
             line[2:] + 'x')
        )

        for term_type in ('ansi', 'dumb'):
            for testname, keys, expected_line in tests:
                with self.subTest(testname, term_type=term_type):
                    async with self.connect() as conn:
                        process = await conn.create_process(
                            term_type=term_type)

                        process.stdin.write(line + keys + '\n')
                        process.stdin.write_eof()

                        output_data = (await process.wait()).stdout

                    self.assertTrue(output_data.endswith(
                        '>>>' + expected_line + '\r\n'))
                    self.assertLess(len(output_data), 100000)

    @asynctest
    async def test_repeated_erase_wide(self):
        """Test erasing many times with wide characters which wrap early"""

        with track_calls('asyncssh.editor.SSHLineEditor.'
                         '_clear_to_end') as cleared:
            async with self.connect() as conn:
                process = await conn.create_process(term_type='ansi',
                                                    term_size=(3, 24))

                process.stdin.write(1000*'\u4e2d' + 8000*'\x0b' + '\n')
                process.stdin.write_eof()

                output_data = (await process.wait()).stdout

        self.assertTrue(output_data.endswith('>>>' + 1000*'\u4e2d' + '\r\n'))
        self.assertLess(len(cleared), 200)

    @asynctest
    async def test_split_input(self):
        """Test input which is processed over many event loop passes"""

        tests = (
            ('Lines', 20*'abc\n', 20*'abc\r\n'),
            ('Wide characters', 20*'\u4e2d\u6587\n', 20*'\u4e2d\u6587\r\n'),
            ('History', 'abc\n' + 20*'\x10\n', 21*'abc\r\n'),
            ('Escape sequences', 'abcd' + 4*'\x1b[D' + 3*'\x1b[C' +
             '\x1b[3~\n', 'abc\r\n')
        )

        with patch('asyncssh.editor._MAX_INPUT_WORK', 5):
            for testname, input_data, expected_result in tests:
                with self.subTest(testname):
                    await self.check_input(input_data, expected_result)

                with self.subTest(testname, separate_packets=True):
                    async with self.connect() as conn:
                        process = await conn.create_process(term_type='ansi')

                        for ch in input_data:
                            process.stdin.write(ch)

                        process.stdin.write_eof()

                        output_data = (await process.wait()).stdout

                    self.assertTrue(
                        output_data.endswith('>>>' + expected_result))

    @asynctest
    async def test_close_with_input_left(self):
        """Test the connection closing with input left to process"""

        with patch('asyncssh.editor._MAX_INPUT_WORK', 5):
            with track_calls('asyncssh.SSHServerChannel.'
                             'process_connection_close') as closed:
                async with self.connect() as conn:
                    process = await conn.create_process(term_type='ansi')

                    process.stdin.write(1000*'abc\n')
                    await process.stderr.readexactly(1)
                    conn.abort()

                await wait_for_condition(lambda: closed)

    @asynctest
    async def test_repeated_change_width(self):
        """Test changing the terminal width many times"""

        with patch('asyncssh.editor._MAX_INPUT_WORK', 5), \
                track_calls('asyncssh.editor.SSHLineEditor.'
                            '_draw_input') as drawn:
            async with self.connect() as conn:
                process = await conn.create_process(term_type='ansi')

                process.stdin.write(20*'*')

                for width in range(200, 0, -1):
                    process.change_terminal_size(width, 24)

                process.stdin.write('\n')
                process.stdin.write_eof()

                output_data = (await process.wait()).stdout

        self.assertTrue(output_data.endswith('>>>' + 20*'*' + '\r\n'))
        self.assertLess(len(drawn), 200)


class _TestEditorSmallWindow(_CheckEditor):
    """Unit tests for AsyncSSH line editor with a small receive window"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_session,
                                       window=32768)

    @asynctest
    async def test_split_input_window(self):
        """Test queued input is limited to the size of the receive window"""

        # pylint: disable=protected-access

        def _deliver_data(chan, data, datatype):
            """Record the most data which could end up being queued"""

            deliver_data(chan, data, datatype)

            queued.append(chan._recv_window +
                          sum(len(data) for data, _ in chan._recv_buf))

        deliver_data = asyncssh.SSHServerChannel._deliver_data
        queued: List[int] = []

        with patch('asyncssh.editor._MAX_INPUT_WORK', 1000), \
                patch('asyncssh.SSHServerChannel._deliver_data',
                      _deliver_data):
            async with self.connect() as conn:
                process = await conn.create_process(term_type='ansi')

                # Use separate packets which are too large to be merged
                for _ in range(20):
                    process.stdin.write(1000*'abc\n')

                process.stdin.write_eof()

                output_data = (await process.wait()).stdout

        self.assertTrue(output_data.endswith('>>>' + 20000*'abc\r\n'))
        self.assertLessEqual(max(queued), 32768)


class _TestEditorDisabled(_CheckEditor):
    """Unit tests for AsyncSSH line editor being disabled"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return (await cls.create_server(session_factory=_handle_session,
                                        line_editor=False))

    @asynctest
    async def test_editor_disabled(self):
        """Test that editor is disabled"""

        await self.check_input('abc\n', 'abc\n')


class _TestEditorEncodingNone(_CheckEditor):
    """Unit tests for AsyncSSH line editor disabled due to encoding None"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return (await cls.create_server(session_factory=_handle_session,
                                        encoding=None))

    @asynctest
    async def test_editor_disabled_encoding_none(self):
        """Test that editor is disabled when encoding is None"""

        await self.check_input('abc\n', 'abc\n')

    @asynctest
    async def test_change_width(self):
        """Test changing the terminal width"""

        await self.check_input('abc\n', 'abc\n', set_width=True)


class _TestEditorUnlimitedLength(_CheckEditor):
    """Unit tests for AsyncSSH line editor with no line length limit"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_session,
                                       max_line_length=None)

    @asynctest
    async def test_editor_unlimited_length(self):
        """Test that editor can handle very long lines"""

        await self.check_input(32768*'*' + '\n', 32768*'*' + '\r\n')


class _TestEditorANSI(_CheckEditor):
    """Unit tests for AsyncSSH line editor handling ANSI attributes"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_ansi_attrs)

    @asynctest
    async def test_editor_ansi(self):
        """Test that editor properly handles ANSI attributes in output"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')
            output_data = (await process.wait()).stdout
            self.assertEqual(output_data, '\x1b[2m' + 72*'*' + '\x1b[0m')


class _TestEditorOutputWrap(_CheckEditor):
    """Unit tests for AsyncSSH line editor wrapping output text"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_output_wrap)

    @asynctest
    async def test_editor_output_wrap(self):
        """Test that editor properly wraps wide characters during output"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')
            output_data = (await process.wait()).stdout
            self.assertEqual(output_data, 79*'*' + '\uff10')


class _TestEditorSoftEOFIter(ServerTestCase):
    """Unit tests for soft EOF ending an async iterator"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_soft_eof_iter)

    @asynctest
    async def test_editor_soft_eof_iter(self):
        """Test soft EOF ending an async iterator on stdin"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('abc\n\x04')

            self.assertEqual((await process.stdout.readline()), 'abc\r\n')
            self.assertEqual((await process.stdout.readline()), 'abc\r\n')
            self.assertEqual((await process.stdout.readline()), 'EOF\r\n')

            process.stdin.write('def\n')
            process.stdin.write_eof()

            self.assertEqual((await process.stdout.read()),
                             'def\r\ndef\r\nEOF\r\n')


class _TestEditorSoftEOF(ServerTestCase):
    """Unit tests for AsyncSSH line editor sending soft EOF"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_soft_eof)

    @asynctest
    async def test_editor_soft_eof(self):
        """Test editor sending soft EOF"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('\x04')

            self.assertEqual((await process.stdout.readline()), 'EOF\r\n')

            process.stdin.write('abc\n\x04')

            self.assertEqual((await process.stdout.readline()), 'abc\r\n')
            self.assertEqual((await process.stdout.readline()), 'abc\r\n')
            self.assertEqual((await process.stdout.readline()), 'EOF\r\n')

            process.stdin.write('abc\n')
            process.stdin.write_eof()

            self.assertEqual((await process.stdout.read()),
                             'abc\r\nabc\r\n')


class _TestEditorRegisterKey(ServerTestCase):
    """Unit tests for AsyncSSH line editor register key callback"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_register)

    @asynctest
    async def test_editor_register_key(self):
        """Test editor register key functionality"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            for inp, result in (('R', 'R'),
                                ('!a', 'xyza'),
                                ('\u2013a', 'xyza'),
                                ('a!b', 'a!b'),
                                ('ab!', 'ab\x07'),
                                ('ab!!', 'ab\x07'),
                                ('\x1bOPa', 'xyza'),
                                ('a\x1bOPb', 'a\x07b'),
                                ('ab\x1bOP', 'ab\x07'),
                                ('U', 'U'),
                                ('!', '!'),
                                ('\x1bOP', '\x07')):
                process.stdin.write(inp + '\n')
                self.assertEqual((await process.stdout.readline()),
                                 result + '\r\n')

            process.stdin.write_eof()

    @asynctest
    async def test_editor_signal(self):
        """Test editor register key triggering a signal"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('R\n')
            await process.stdout.readline()

            process.stdin.write('\x1a')
            self.assertEqual((await process.stdout.read()), 'SIGNAL')


class _TestEditorLineEcho(_CheckEditor):
    """Unit tests for AsyncSSH line editor with line echo in application"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return (await cls.create_server(session_factory=_handle_app_line_echo,
                                        line_echo=False))

    @asynctest
    async def test_editor_line_echo(self):
        """Test line echo handled by application"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('abc\rdef\r')
            output = await process.stdout.readuntil('> def\r\n> ')
            process.stdin.write('ghi\r')
            output += await process.stdout.readuntil('ghi\r\n> ')
            process.stdin.write_eof()
            output += await process.stdout.read()

            self.assertEqual(output,
                             '> abc\x1b[3D   \x1b[3Ddef\x1b[3D   \x1b[3D'
                             'abc\r\n> def\r\n> ghi\r\n> ')


class _TestEditorFullPrompt(ServerTestCase):
    """Unit tests for AsyncSSH line editor with little room for input"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(session_factory=_handle_full_prompt)

    @asynctest
    async def test_editor_full_prompt(self):
        """Test editing after a prompt which nearly fills the width"""

        for term_type in ('ansi', 'dumb'):
            with self.subTest(term_type=term_type):
                async with self.connect() as conn:
                    process = await conn.create_process(term_type=term_type)

                    await process.stdout.readexactly(79)
                    process.stdin.write('ab\x12\x02\x08c\n')
                    process.stdin.write_eof()

                    output_data = (await process.wait()).stdout

                self.assertTrue(output_data.endswith('cb\r\n'))

    @asynctest
    async def test_editor_erase_wrapped_wide_char(self):
        """Test cursor position after erasing a wide character which wrapped"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            await process.stdout.readexactly(79)
            process.stdin.write('\u4e2d\x15ab\n')
            process.stdin.write_eof()

            output_data = (await process.wait()).stdout

        self.assertEqual(output_data, ' \u4e2d\x1b[1A\x1b[77C   '
                                      '\x1b[1A\x1b[77Cab\r\nab\r\n')


class _TestEditorExitWithInputLeft(ServerTestCase):
    """Unit tests for exiting before all of the input is processed"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(process_factory=_handle_first_line)

    @asynctest
    async def test_exit_with_input_left(self):
        """Test a process exiting with input left to process"""

        with patch('asyncssh.editor._MAX_INPUT_WORK', 5):
            async with self.connect() as conn:
                process = await conn.create_process(term_type='ansi')

                process.stdin.write(1000*'abc\n')

                result = await process.wait()

        self.assertEqual(result.exit_status, 1)


class _TestEditorLineModeCallback(ServerTestCase):
    """Unit tests for disabling line mode while input is being processed"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(_LineModeServer)

    @asynctest
    async def test_editor_line_mode_off_callback(self):
        """Test remaining input is delivered when disabling line mode"""

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi')

            process.stdin.write('abc\ndef\x08')
            process.stdin.write_eof()

            result = await process.wait()

        self.assertEqual(result.stderr, "'abc\\n'\n'def\\x08'\n")


class _TestEditorOutput(ServerTestCase):
    """Unit tests for AsyncSSH line editor with a lot of output"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        return await cls.create_server(process_factory=_handle_lines)

    async def _check_output(self, change_width):
        """Check an unfinished line is drawn after output is sent"""

        line = 1000*'*'

        for term_type in ('ansi', 'dumb'):
            with self.subTest(term_type=term_type):
                async with self.connect() as conn:
                    process = await conn.create_process(term_type=term_type)

                    process.stdin.write(2000*'\n' + line)

                    if change_width:
                        process.change_terminal_size(40, 24)

                    output = ''
                    expected = 'ok\r\n' + (line if term_type == 'ansi' else
                                           ('*' * 39 if change_width
                                            else '*' * 79))

                    while output.count('ok') < 2000 or \
                            expected not in output[output.rfind('ok'):]:
                        output += await asyncio.wait_for(
                            process.stdout.read(65536), 10)

                    self.assertLess(len(output), 200000)

                    process.stdin.write('\n')
                    process.stdin.write_eof()

                    result = await process.wait()
                    self.assertTrue(result.stdout.endswith('ok\r\n'))

    @asynctest
    async def test_repeated_output(self):
        """Test a lot of output with an unfinished input line"""

        await self._check_output(False)

    @asynctest
    async def test_repeated_output_change_width(self):
        """Test changing the width with a lot of output"""

        await self._check_output(True)

    @asynctest
    async def test_close_with_draw_pending(self):
        """Test a channel closing before the input line is drawn again"""

        with patch('asyncssh.editor._MAX_INPUT_WORK', 5):
            async with self.connect() as conn:
                process = await conn.create_process(term_type='ansi')

                process.stdin.write('abc\nabcdef')
                process.stdin.write_eof()

                result = await process.wait()

        self.assertEqual(result.exit_status, 0)


class _TestEditorWindow(ServerTestCase):
    """Unit tests for AsyncSSH line editor when output isn't being read"""

    _channels: List[Any] = []

    @classmethod
    async def start_server(cls):
        """Start an SSH server for the tests to use"""

        async def _handle_client(process):
            """Keep track of the channel and run the requested handler"""

            cls._channels.append(process.channel)

            if process.command == 'flood':
                await _handle_flood(process)
            else:
                await _handle_lines(process)

        return await cls.create_server(process_factory=_handle_client)

    async def _wait_paused(self):
        """Wait for output to be paused and return the server channel"""

        await wait_for_condition(
            lambda: self._channels and self._channels[-1].is_writing_paused())

        return self._channels[-1]

    async def _check_limit(self, split):
        """Check that output is limited until the client reads it"""

        self._channels.clear()

        async with self.connect() as conn:
            process = await conn.create_process(term_type='ansi', window=1024)

            process.stdin.write(1000*'*' + '\r')

            if split:
                for _ in range(1000):
                    process.stdin.write('\x10')
                    process.stdin.write('\r')
            else:
                process.stdin.write(1000*'\x10\r')

            process.stdin.write_eof()

            chan = await self._wait_paused()
            await asyncio.sleep(0.2)

            self.assertLess(chan.get_write_buffer_size(), 100000)

            result = await asyncio.wait_for(process.wait(), 30)

        self.assertEqual(result.stdout.count('ok'), 1001)

    @asynctest
    async def test_output_limit(self):
        """Test output from a lot of input being limited"""

        await self._check_limit(False)

    @asynctest
    async def test_output_limit_split(self):
        """Test output being limited with each key in its own packet"""

        await self._check_limit(True)

    @asynctest
    async def test_break_with_output_paused(self):
        """Test sending a break while a lot of output is being sent"""

        self._channels.clear()

        async with self.connect() as conn:
            process = await conn.create_process('flood', term_type='ansi',
                                                window=1024)

            await self._wait_paused()

            for key in ('a', 'b', 'c', '\x03'):
                process.stdin.write(key)

            result = await asyncio.wait_for(process.wait(), 30)

        self.assertIn('break', result.stdout)

    @asynctest
    async def test_close_with_output_paused(self):
        """Test closing a channel while input is waiting for output"""

        for close_conn in (False, True):
            with self.subTest(close_conn=close_conn):
                self._channels.clear()

                async with self.connect() as conn:
                    process = await conn.create_process(term_type='ansi',
                                                        window=1024)

                    process.stdin.write(1000*'*' + '\r' + 1000*'\x10\r')

                    chan = await self._wait_paused()

                    if close_conn:
                        conn.abort()
                    else:
                        process.channel.abort()

                    await asyncio.wait_for(chan.wait_closed(), 10)
