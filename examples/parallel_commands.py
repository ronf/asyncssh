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

import asyncio, asyncssh, sys

MAX_SESSIONS = 5

async def run_command(conn: asyncssh.SSHClientConnection,
                      limit: asyncio.Semaphore,
                      command: str) -> asyncssh.SSHCompletedProcess:
    async with limit:
        return await conn.run(command)

async def run_client() -> None:
    commands = [f'echo {i}' for i in range(1, 26)]
    limit = asyncio.Semaphore(MAX_SESSIONS)

    async with asyncssh.connect('localhost') as conn:
        tasks = (run_command(conn, limit, command) for command in commands)

        for result in await asyncio.gather(*tasks):
            print(f'{result.command}:', result.stdout, end='')

try:
    asyncio.run(run_client())
except (OSError, asyncssh.Error) as exc:
    sys.exit('SSH connection failed: ' + str(exc))
