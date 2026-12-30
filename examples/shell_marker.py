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

MARKER = '--- end of output ---\n'

async def run_client() -> None:
    async with asyncssh.connect('localhost') as conn:
        async with conn.create_process(stderr=asyncssh.STDOUT) as process:
            for command in ['cd /tmp', 'pwd', 'ls abc']:
                process.stdin.write(f"{command}\necho {MARKER}")
                output = await process.stdout.readuntil(MARKER)
                print(f'{command}: {output.removesuffix(MARKER)!r}')

try:
    asyncio.run(run_client())
except (OSError, EOFError, asyncssh.Error) as exc:
    sys.exit('SSH session failed: ' + str(exc))
