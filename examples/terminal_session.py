#!/usr/bin/env python3.10
#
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

import asyncio, asyncssh, os, signal, sys, termios, tty

async def run_client() -> None:
    def resize() -> None:
        process.change_terminal_size(*os.get_terminal_size())

    async with asyncssh.connect('localhost') as conn:
        terminal = os.ttyname(0)
        settings = termios.tcgetattr(0)

        process = await conn.create_process(
            term_type=os.environ.get('TERM'), term_size=os.get_terminal_size(),
            stdin=terminal, stdout=terminal)

        try:
            tty.setraw(0)
            asyncio.get_running_loop().add_signal_handler(
                signal.SIGWINCH, resize)
            await process.wait_closed()
        finally:
            termios.tcsetattr(0, termios.TCSADRAIN, settings)

try:
    asyncio.run(run_client())
except (OSError, asyncssh.Error) as exc:
    sys.exit('SSH connection failed: ' + str(exc))
