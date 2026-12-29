# Copyright (c) 2015-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""Unit tests for compression"""

import os
import unittest

from typing import Any

from asyncssh.compression import get_compression_algs, get_compression_params
from asyncssh.compression import get_compressor, get_decompressor


class TestCompression(unittest.TestCase):
    """Unit tests for compression module"""

    def test_compression_algs(self):
        """Unit test compression algorithms"""

        for alg in get_compression_algs():
            with self.subTest(alg=alg):
                get_compression_params(alg)

                data = os.urandom(256)

                compressor = get_compressor(alg)
                decompressor: Any = get_decompressor(alg)

                if compressor:
                    cmpdata = compressor.compress(data)
                    self.assertEqual(decompressor.decompress(cmpdata, 256),
                                     data)

    def test_decompression_limit(self):
        """Unit test decompression output length limit"""

        for alg in get_compression_algs():
            compressor = get_compressor(alg)
            decompressor: Any = get_decompressor(alg)

            if compressor:
                with self.subTest(alg=alg):
                    cmpdata = compressor.compress(bytes(65537))
                    self.assertIsNone(decompressor.decompress(cmpdata, 65536))

    def test_repeated_data(self):
        """Unit test that repeating earlier data doesn't reduce its size"""

        secret = b'password=hunter2'
        other = b'2retnuh=drowssap'

        for alg in get_compression_algs():
            if get_compressor(alg):
                with self.subTest(alg=alg):
                    sizes = []

                    for guess in (secret, other):
                        compressor: Any = get_compressor(alg)
                        compressor.compress(secret)
                        sizes.append(len(compressor.compress(guess)))

                    self.assertEqual(sizes[0], sizes[1])
