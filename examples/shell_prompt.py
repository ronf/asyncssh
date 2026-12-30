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
from typing import cast

PROMPT = 'user@host:~$ '

async def read_response(process: asyncssh.SSHClientProcess[str],
                        prompt: str) -> str:
    response = ''

    while True:
        try:
            return response + await process.stdout.readuntil(prompt)
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                return response

            response += cast(str, exc.partial)

async def run_client() -> None:
    async with asyncssh.connect('localhost') as conn:
        async with conn.create_process(term_type='dumb') as process:
            print(await read_response(process, PROMPT), end='')

            for command in ['uname', 'ls abc', 'exit']:
                process.stdin.write(command + '\n')
                print(await read_response(process, PROMPT), end='')

try:
    asyncio.run(run_client())
except (OSError, asyncssh.Error) as exc:
    sys.exit('SSH connection failed: ' + str(exc))
