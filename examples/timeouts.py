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

async def run_client() -> None:
    async with asyncssh.connect('localhost', connect_timeout=10,
                                keepalive_interval=15,
                                keepalive_count_max=3) as conn:
        try:
            result = await conn.run('echo started; sleep 60', timeout=5)
            print(result.stdout, end='')
        except asyncssh.TimeoutError as exc:
            print('Command timed out after sending:', exc.stdout, end='')

try:
    asyncio.run(run_client())
except asyncio.TimeoutError:
    sys.exit('Timed out opening SSH connection')
except (OSError, asyncssh.Error) as exc:
    sys.exit('SSH connection failed: ' + str(exc))
