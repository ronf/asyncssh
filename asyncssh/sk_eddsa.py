# Copyright (c) 2019-2026 by Ron Frederick <ronf@timeheart.net> and others.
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

"""U2F EdDSA public key encryption handler"""

from .crypto import EdDSAPublicKey, ed25519_available
from .public_key import ModernSKKey, SSHOpenSSHCertificateV01
from .public_key import register_public_key_alg, register_certificate_alg
from .public_key import register_sk_alg
from .sk import SSH_SK_ED25519


class _SKEd25519Key(ModernSKKey):
    """Handler for U2F Ed25519 public key encryption"""

    sk_alg = SSH_SK_ED25519
    sk_name = 'U2F Ed25519'

    algorithm = b'sk-ssh-ed25519@openssh.com'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)

    @classmethod
    def construct_public(cls, public_value: bytes) -> EdDSAPublicKey:
        """Construct the Ed25519 public key used to verify signatures"""

        return EdDSAPublicKey.construct(b'ed25519', public_value)

    def encode_agent_cert_private(self) -> bytes:
        """Encode U2F Ed25519 certificate private key data for agent"""

        # Unlike other U2F keys, this includes the public key

        return self.encode_ssh_private()


def register_algorithms() -> None:
    """Register U2F Ed25519 public key and certificate algorithms"""

    if ed25519_available: # pragma: no branch
        register_sk_alg(SSH_SK_ED25519, _SKEd25519Key)

        register_public_key_alg(b'sk-ssh-ed25519@openssh.com',
                                _SKEd25519Key, True)

        register_certificate_alg(1, b'sk-ssh-ed25519@openssh.com',
                                 b'sk-ssh-ed25519-cert-v01@openssh.com',
                                 _SKEd25519Key, SSHOpenSSHCertificateV01, True)
