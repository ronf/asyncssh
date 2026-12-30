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
from collections.abc import Sequence
from getpass import getpass

class KbdIntClient(asyncssh.SSHClient):
    def kbdint_auth_requested(self) -> str:
        return ''

    def kbdint_challenge_received(
            self, name: str, instructions: str, lang: str,
            prompts: Sequence[tuple[str, bool]]) -> list[str]:
        if instructions:
            print(instructions)

        return [input(prompt) if echo else getpass(prompt)
                for prompt, echo in prompts]

async def run_client() -> None:
    async with asyncssh.connect('localhost',
                                client_factory=KbdIntClient) as conn:
        result = await conn.run('echo "Hello!"', check=True)
        print(result.stdout, end='')

try:
    asyncio.run(run_client())
except (OSError, asyncssh.Error) as exc:
    sys.exit('SSH connection failed: ' + str(exc))
