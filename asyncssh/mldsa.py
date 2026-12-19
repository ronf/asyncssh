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

"""ML-DSA public key encryption handler"""

from typing import Optional, Tuple, cast

from .asn1 import ASN1DecodeError, ObjectIdentifier, RawDERObject
from .asn1 import der_encode, der_decode
from .crypto import mldsa_available, MLDSAPrivateKey, MLDSAPublicKey
from .packet import SSHPacket, String
from .public_key import ModernSSHKey, OMIT, SSHOpenSSHCertificateV01
from .public_key import KeyImportError, KeyExportError
from .public_key import register_public_key_alg, register_certificate_alg
from .public_key import register_x509_certificate_alg


_PrivateKeyArgs = Tuple[bytes]
_PublicKeyArgs = Tuple[bytes]


class _MLDSAKey(ModernSSHKey):
    """Handler for ML-DSA public key encryption"""

    @classmethod
    def generate(cls, algorithm: bytes) -> ModernSSHKey: # type: ignore
        """Generate a new ML-DSA private key"""

        # pylint: disable=arguments-differ

        # Strip 'ssh-' prefix of algorithm to get the dimension
        return cls(MLDSAPrivateKey.generate(algorithm[4:]))

    @classmethod
    def make_private(cls, key_params: object) -> ModernSSHKey:
        """Construct an ML-DSA private key"""

        try:
            private_value, = cast(_PrivateKeyArgs, key_params)

            return cls(MLDSAPrivateKey.construct(cls.algorithm[4:],
                                                 private_value))
        except (TypeError, ValueError):
            raise KeyImportError('Invalid ML-DSA private key') from None

    @classmethod
    def make_public(cls, key_params: object) -> ModernSSHKey:
        """Construct an ML-DSA public key"""

        try:
            public_value, = cast(_PublicKeyArgs, key_params)

            return cls(MLDSAPublicKey.construct(cls.algorithm[4:],
                                                public_value))
        except (TypeError, ValueError):
            raise KeyImportError('Invalid ML-DSA public key') from None

    @classmethod
    def decode_ssh_private(cls, packet: SSHPacket) -> object:
        """Decode an SSH format ML-DSA private key"""

        _ = packet.get_string()                 # public_value
        private_value = packet.get_string()

        return (private_value,)

    @classmethod
    def decode_pkcs8_private(cls, alg_params: object,
                             data: bytes) -> Optional[_PrivateKeyArgs]:
        """Decode a PKCS#8 format ML-DSA private key"""

        # pylint: disable=unused-argument

        try:
            key_data = der_decode(data)
        except (ASN1DecodeError, UnicodeDecodeError):
            return None

        if isinstance(key_data, tuple) and len(key_data) == 2:
            return (key_data[0],)
        elif isinstance(key_data, RawDERObject) and key_data.tag == 0:
            return (key_data.content,)
        else:
            return None

    @classmethod
    def decode_pkcs8_public(cls, alg_params: object,
                            data: bytes) -> Optional[_PublicKeyArgs]:
        """Decode a PKCS#8 format ML-DSA public key"""

        # pylint: disable=unused-argument

        return (data,)

    def encode_ssh_private(self) -> bytes:
        """Encode an SSH format ML-DSA private key"""

        # Like OpenSSH's hybrid ML-DSA keys, this includes only the seed,
        # without the public key which is appended to it in EdDSA keys

        if self.private_value is None:
            raise KeyExportError('Key is not private')

        return String(self.public_value) + String(self.private_value)

    def encode_pkcs8_private(self) -> Tuple[object, object]:
        """Encode a PKCS#8 format ML-DSA private key"""

        if not self._key.private_value:
            raise KeyExportError('Key is not private')

        return OMIT, der_encode(RawDERObject(0, self._key.private_value))

    def encode_pkcs8_public(self) -> Tuple[object, object]:
        """Encode a PKCS#8 format ML-DSA public key"""

        return OMIT, self._key.public_value


class _MLDSA44Key(_MLDSAKey):
    """Handler for ML-DSA-44 public key encryption"""

    algorithm = b'ssh-mldsa-44'
    x509_cert_algorithm = b'x509v3-mldsa-44'
    x509_algorithms = (x509_cert_algorithm,)
    pkcs8_oid = ObjectIdentifier('2.16.840.1.101.3.4.3.17')
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


class _MLDSA65Key(_MLDSAKey):
    """Handler for ML-DSA-65 public key encryption"""

    algorithm = b'ssh-mldsa-65'
    x509_cert_algorithm = b'x509v3-mldsa-65'
    x509_algorithms = (x509_cert_algorithm,)
    pkcs8_oid = ObjectIdentifier('2.16.840.1.101.3.4.3.18')
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


class _MLDSA87Key(_MLDSAKey):
    """Handler for ML-DSA-87 public key encryption"""

    algorithm = b'ssh-mldsa-87'
    x509_cert_algorithm = b'x509v3-mldsa-87'
    x509_algorithms = (x509_cert_algorithm,)
    pkcs8_oid = ObjectIdentifier('2.16.840.1.101.3.4.3.19')
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)


def register_algorithms() -> None:
    """Register ML-DSA public key and certificate algorithms"""

    if mldsa_available: # pragma: no branch
        register_public_key_alg(b'ssh-mldsa-44', _MLDSA44Key, False)
        register_public_key_alg(b'ssh-mldsa-65', _MLDSA65Key, False)
        register_public_key_alg(b'ssh-mldsa-87', _MLDSA87Key, False)

        register_certificate_alg(1, b'ssh-mldsa-44',
                                 b'ssh-mldsa-44-cert-v01@golang.org',
                                 _MLDSA44Key, SSHOpenSSHCertificateV01, False)
        register_certificate_alg(1, b'ssh-mldsa-65',
                                 b'ssh-mldsa-65-cert-v01@golang.org',
                                 _MLDSA65Key, SSHOpenSSHCertificateV01, False)
        register_certificate_alg(1, b'ssh-mldsa-87',
                                 b'ssh-mldsa-87-cert-v01@golang.org',
                                 _MLDSA87Key, SSHOpenSSHCertificateV01, False)

        for n in (b'44', b'65', b'87'):
            register_x509_certificate_alg(b'x509v3-mldsa-' + n, False,
                                          b'ssh-mldsa-' + n)
