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

"""Check algorithm lists in the API documentation against the code"""

import unittest
from pathlib import Path
from typing import List, Sequence, Tuple

from asyncssh.compression import get_compression_algs
from asyncssh.compression import get_default_compression_algs
from asyncssh.connection import _prefer_pq_algs
from asyncssh.encryption import get_encryption_algs
from asyncssh.encryption import get_default_encryption_algs
from asyncssh.kex import get_kex_algs, get_default_kex_algs
from asyncssh.mac import get_mac_algs, get_default_mac_algs
from asyncssh.public_key import get_public_key_algs
from asyncssh.public_key import get_default_public_key_algs
from asyncssh.public_key import get_certificate_algs
from asyncssh.public_key import get_default_certificate_algs
from asyncssh.public_key import get_ca_signature_algs
from asyncssh.public_key import get_default_ca_signature_algs
from asyncssh.public_key import get_x509_certificate_algs
from asyncssh.public_key import get_default_x509_certificate_algs


_API_DOC = Path(__file__).resolve().parent.parent / 'docs' / 'api.rst'


def _get_doc_algs(title: str) -> Tuple[List[bytes], List[bytes]]:
    """Return the default and disabled algorithms listed in a doc section"""

    lines = _API_DOC.read_text(encoding='utf-8').splitlines()
    start = lines.index(title)

    if lines[start + 1] != '-' * len(title): # pragma: no cover
        raise ValueError(f'Section {title!r} not found')

    default: List[bytes] = []
    disabled: List[bytes] = []
    algs = default

    for line in lines[start + 2:]:
        if line.startswith('.. index::'):
            break

        if 'disabled' in line:
            algs = disabled
        elif line.startswith('  | '):
            algs.append(line[4:].replace(r'\@', '@').encode('ascii'))

    return default, disabled


@unittest.skipUnless(_API_DOC.exists(), 'API documentation not available')
class _TestAlgDocs(unittest.TestCase):
    """Unit tests for algorithm lists in the API documentation"""

    def _check_algs(self, title: str, default_algs: Sequence[bytes],
                    all_algs: Sequence[bytes]) -> None:
        """Check documented algorithms against the registered ones

           Algorithms which aren't available in the current environment
           are ignored, so this checks that the available defaults are
           documented in preference order and that the documentation
           correctly reports which algorithms are disabled by default.

        """

        doc_default, doc_disabled = _get_doc_algs(title)
        default_algs = list(default_algs)
        disabled_algs = set(all_algs) - set(default_algs)

        with self.subTest(title):
            self.assertTrue(default_algs)
            self.assertEqual([alg for alg in doc_default
                              if alg in default_algs], default_algs)
            self.assertEqual(set(doc_disabled) & set(all_algs), disabled_algs)

    def test_kex_algs(self):
        """Check documented key exchange algorithms"""

        self._check_algs('Key exchange algorithms',
                         get_default_kex_algs(), get_kex_algs())

    def test_encryption_algs(self):
        """Check documented encryption algorithms"""

        self._check_algs('Encryption algorithms',
                         get_default_encryption_algs(), get_encryption_algs())

    def test_mac_algs(self):
        """Check documented MAC algorithms"""

        self._check_algs('MAC algorithms',
                         get_default_mac_algs(), get_mac_algs())

    def test_compression_algs(self):
        """Check documented compression algorithms"""

        self._check_algs('Compression algorithms',
                         get_default_compression_algs(),
                         get_compression_algs())

    def test_signature_algs(self):
        """Check documented signature algorithms"""

        self._check_algs('Signature algorithms',
                         _prefer_pq_algs(get_default_x509_certificate_algs() +
                                         get_default_public_key_algs()),
                         get_x509_certificate_algs() + get_public_key_algs())

    def test_ca_signature_algs(self):
        """Check documented CA signature algorithms"""

        self._check_algs('CA signature algorithms',
                         get_default_ca_signature_algs(),
                         get_ca_signature_algs())

    def test_public_key_algs(self):
        """Check documented public key and certificate algorithms"""

        self._check_algs('Public key & certificate algorithms',
                         _prefer_pq_algs(get_default_x509_certificate_algs() +
                                         get_default_certificate_algs() +
                                         get_default_public_key_algs()),
                         get_x509_certificate_algs() +
                         get_certificate_algs() + get_public_key_algs())
