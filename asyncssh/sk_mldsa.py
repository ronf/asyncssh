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

"""U2F ML-DSA public key encryption handler"""

from .crypto import MLDSAPublicKey, mldsa_available
from .public_key import ModernSKKey, SSHOpenSSHCertificateV01
from .public_key import register_public_key_alg, register_certificate_alg
from .public_key import register_sk_alg
from .sk import SSH_SK_MLDSA44, SSH_SK_MLDSA65, SSH_SK_MLDSA87


class _SKMLDSAKey(ModernSKKey):
    """Handler for U2F ML-DSA public key encryption"""

    dimension: bytes = b''

    @classmethod
    def construct_public(cls, public_value: bytes) -> MLDSAPublicKey:
        """Construct the ML-DSA public key used to verify signatures"""

        return MLDSAPublicKey.construct(cls.dimension, public_value)


class _SKMLDSA44Key(_SKMLDSAKey):
    """Handler for U2F ML-DSA-44 public key encryption"""

    dimension = b'mldsa-44'
    sk_alg = SSH_SK_MLDSA44
    sk_name = 'U2F ML-DSA-44'

    algorithm = b'sk-mldsa44@openssh.com'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


class _SKMLDSA65Key(_SKMLDSAKey):
    """Handler for U2F ML-DSA-65 public key encryption"""

    dimension = b'mldsa-65'
    sk_alg = SSH_SK_MLDSA65
    sk_name = 'U2F ML-DSA-65'

    algorithm = b'sk-mldsa65@openssh.com'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


class _SKMLDSA87Key(_SKMLDSAKey):
    """Handler for U2F ML-DSA-87 public key encryption"""

    dimension = b'mldsa-87'
    sk_alg = SSH_SK_MLDSA87
    sk_name = 'U2F ML-DSA-87'

    algorithm = b'sk-mldsa87@openssh.com'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


def register_algorithms() -> None:
    """Register U2F ML-DSA public key and certificate algorithms"""

    if mldsa_available: # pragma: no branch
        register_sk_alg(SSH_SK_MLDSA44, _SKMLDSA44Key)
        register_sk_alg(SSH_SK_MLDSA65, _SKMLDSA65Key)
        register_sk_alg(SSH_SK_MLDSA87, _SKMLDSA87Key)

        register_public_key_alg(b'sk-mldsa44@openssh.com',
                                _SKMLDSA44Key, False)
        register_public_key_alg(b'sk-mldsa65@openssh.com',
                                _SKMLDSA65Key, False)
        register_public_key_alg(b'sk-mldsa87@openssh.com',
                                _SKMLDSA87Key, False)

        register_certificate_alg(1, b'sk-mldsa44@openssh.com',
                                 b'sk-mldsa44-cert-v01@openssh.com',
                                 _SKMLDSA44Key, SSHOpenSSHCertificateV01,
                                 False)
        register_certificate_alg(1, b'sk-mldsa65@openssh.com',
                                 b'sk-mldsa65-cert-v01@openssh.com',
                                 _SKMLDSA65Key, SSHOpenSSHCertificateV01,
                                 False)
        register_certificate_alg(1, b'sk-mldsa87@openssh.com',
                                 b'sk-mldsa87-cert-v01@openssh.com',
                                 _SKMLDSA87Key, SSHOpenSSHCertificateV01,
                                 False)
