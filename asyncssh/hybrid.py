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

"""Hybrid (composite) post-quantum public key encryption handler"""

from hashlib import sha512
from typing import Any, Optional, Protocol, Tuple, cast

from .asn1 import der_decode, der_encode
from .crypto import ECDSAPrivateKey, ECDSAPublicKey
from .crypto import ed25519_available, EdDSAPrivateKey, EdDSAPublicKey
from .crypto import mldsa_available, MLDSAPrivateKey, MLDSAPublicKey
from .crypto import ModernCryptoKey
from .misc import HashType
from .packet import MPInt, PacketDecodeError, String, SSHPacket
from .public_key import KeyImportError, KeyExportError, ModernSSHKey
from .public_key import SSHOpenSSHCertificateV01
from .public_key import register_public_key_alg, register_certificate_alg


_PrivateKeyArgs = Tuple[bytes]
_PublicKeyArgs = Tuple[bytes]

_prefix = b'CompositeAlgorithmSignatures2025'


class _CryptoKeyClass(Protocol):
    """A crypto key class used in a hybrid key"""

    def construct(self, *args: Any, **kwargs: Any) -> ModernCryptoKey:
        """Construct a key"""


class _CryptoPrivateKeyClass(_CryptoKeyClass, Protocol):
    """A crypto private key class used in a hybrid key"""

    def generate(self, *args: Any, **kwargs: Any) -> ModernCryptoKey:
        """Generate a new private key"""


class _HybridKey(ModernSSHKey):
    """Handler for hybrid public key encryption"""

    pq_key_priv_class: _CryptoPrivateKeyClass
    pq_key_pub_class: _CryptoKeyClass
    pq_key_args: Tuple[bytes]
    pq_key_priv_len: int
    pq_key_pub_len: int
    pq_key_sig_len: int

    trad_key_priv_class: _CryptoPrivateKeyClass
    trad_key_pub_class: _CryptoKeyClass
    trad_key_args: Tuple[bytes]

    label: bytes
    hash_alg: HashType

    def __init__(self, pq_key: ModernCryptoKey, trad_key: ModernCryptoKey):
        # A hybrid key has no single crypto key, so it leaves _key unset
        # and overrides everything which would otherwise use it
        super().__init__()

        self._pq_key = pq_key
        self._trad_key = trad_key

    def _build_msg(self, data: bytes) -> bytes:
        """Return a message representative for data being signed/verified"""

        # This assumes context is always the empty string for now
        return _prefix + self.label + b'\0' + self.hash_alg(data).digest()

    @property
    def private_value(self) -> Optional[bytes]:
        """Return private value as bytes"""

        pq_private_value = self._pq_key.private_value
        trad_private_value = self._trad_private_value()

        if pq_private_value and trad_private_value:
            return pq_private_value + trad_private_value
        else:
            return None

    @property
    def public_value(self) -> bytes:
        """Return public value as bytes"""

        return self._pq_key.public_value + self._trad_public_value()

    def _trad_private_value(self) -> Optional[bytes]:
        """Return the encoded traditional private key, if present"""

        return self._trad_key.private_value

    def _trad_public_value(self) -> bytes:
        """Return the encoded traditional public key"""

        return self._trad_key.public_value

    @classmethod
    def _make_trad_private(cls, private_value: bytes) -> ModernCryptoKey:
        """Construct a traditional private key from its encoding"""

        return cls.trad_key_priv_class.construct(*cls.trad_key_args,
                                                 private_value)

    @classmethod
    def _make_trad_public(cls, public_value: bytes) -> ModernCryptoKey:
        """Construct a traditional public key from its encoding"""

        return cls.trad_key_pub_class.construct(*cls.trad_key_args,
                                                public_value)

    def _sign_trad(self, msg: bytes) -> bytes:
        """Return the encoded traditional signature of a message"""

        return self._trad_key.sign(msg)

    def _verify_trad(self, msg: bytes, sig: bytes) -> bool:
        """Verify an encoded traditional signature of a message"""

        return self._trad_key.verify(msg, sig)

    @classmethod
    def generate(cls, algorithm: bytes) -> ModernSSHKey: # type: ignore
        """Generate a new hybrid private key"""

        # pylint: disable=arguments-differ

        pq_key = cls.pq_key_priv_class.generate(*cls.pq_key_args)
        trad_key = cls.trad_key_priv_class.generate(*cls.trad_key_args)

        return cls(pq_key, trad_key)

    @classmethod
    def make_private(cls, key_params: object) -> ModernSSHKey:
        """Construct a hybrid private key"""

        try:
            private_value, = cast(_PrivateKeyArgs, key_params)
            priv_len = cls.pq_key_priv_len

            pq_key = cls.pq_key_priv_class.construct(
                *cls.pq_key_args, private_value[:priv_len])
            trad_key = cls._make_trad_private(private_value[priv_len:])

            return cls(pq_key, trad_key)
        except (TypeError, ValueError):
            raise KeyImportError('Invalid hybrid private key') from None

    @classmethod
    def make_public(cls, key_params: object) -> ModernSSHKey:
        """Construct an hybrid public key"""

        try:
            public_value, = cast(_PublicKeyArgs, key_params)
            pub_len = cls.pq_key_pub_len

            pq_key = cls.pq_key_pub_class.construct(
                *cls.pq_key_args, public_value[:pub_len])
            trad_key = cls._make_trad_public(public_value[pub_len:])

            return cls(pq_key, trad_key)
        except (TypeError, ValueError):
            raise KeyImportError('Invalid hybrid public key') from None

    @classmethod
    def decode_ssh_private(cls, packet: SSHPacket) -> object:
        """Decode an SSH format hybrid private key"""

        _ = packet.get_string()                 # public_value
        private_value = packet.get_string()

        return (private_value,)

    def encode_ssh_private(self) -> bytes:
        """Encode an SSH format hybrid private key"""

        if self.private_value is None:
            raise KeyExportError('Key is not private')

        return String(self.public_value) + String(self.private_value)

    def encode_agent_cert_private(self) -> bytes:
        """Encode hybrid certificate private key data for agent"""

        if self.private_value is None:
            raise KeyExportError('Key is not private')

        return String(self.private_value)

    def sign_ssh(self, data: bytes, sig_algorithm: bytes) -> bytes:
        """Compute an SSH-encoded signature of the specified data"""

        # pylint: disable=unused-argument

        if self._pq_key.private_value is None:
            raise ValueError('Private key needed for signing')

        msg = self._build_msg(data)

        return String(self._pq_key.sign(msg, context=self.label) +
                      self._sign_trad(msg))

    def verify_ssh(self, data: bytes, sig_algorithm: bytes,
                   packet: SSHPacket) -> bool:
        """Verify an SSH-encoded signature of the specified data"""

        # pylint: disable=unused-argument

        sig = packet.get_string()
        packet.check_end()

        msg = self._build_msg(data)

        sig1 = sig[:self.pq_key_sig_len]
        sig2 = sig[self.pq_key_sig_len:]

        return (self._pq_key.verify(msg, sig1, context=self.label) and
                self._verify_trad(msg, sig2))


class _MLDSA44Ed25519Key(_HybridKey):
    """Handler for ML-DSA-44/Ed25519 hybrid public key encryption"""

    algorithm = b'ssh-mldsa44-ed25519'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)

    pq_key_priv_class = MLDSAPrivateKey
    pq_key_pub_class = MLDSAPublicKey
    pq_key_args = (b'mldsa-44',)
    pq_key_priv_len = 32
    pq_key_pub_len = 1312
    pq_key_sig_len = 2420

    trad_key_priv_class = EdDSAPrivateKey
    trad_key_pub_class = EdDSAPublicKey
    trad_key_args = (b'ed25519',)

    label = b'COMPSIG-MLDSA44-Ed25519-SHA512'
    hash_alg = cast(HashType, sha512)


class _MLDSA87P384Key(_HybridKey):
    """Handler for ML-DSA-87/ECDSA P-384 hybrid public key encryption"""

    algorithm = b'ssh-mldsa87-p384'
    sig_algorithms = (algorithm,)
    all_sig_algorithms = set(sig_algorithms)

    pq_key_priv_class = MLDSAPrivateKey
    pq_key_pub_class = MLDSAPublicKey
    pq_key_args = (b'mldsa-87',)
    pq_key_priv_len = 32
    pq_key_pub_len = 2592
    pq_key_sig_len = 4627

    trad_key_priv_class = ECDSAPrivateKey
    trad_key_pub_class = ECDSAPublicKey
    trad_key_args = (b'nistp384',)
    trad_hash_name = 'sha384'

    label = b'COMPSIG-MLDSA87-ECDSA-P384-SHA512'
    hash_alg = cast(HashType, sha512)

    def _trad_private_value(self) -> Optional[bytes]:
        """Return the ECDSA private value d as an mpint"""

        d = cast(ECDSAPrivateKey, self._trad_key).d
        return MPInt(d) if d else None

    def _trad_public_value(self) -> bytes:
        """Return the uncompressed ECDSA public point Q as a string"""

        return String(self._trad_key.public_value)

    @classmethod
    def _make_trad_private(cls, private_value: bytes) -> ModernCryptoKey:
        """Construct an ECDSA private key from an mpint d"""

        packet = SSHPacket(private_value)
        d = packet.get_mpint()
        packet.check_end()

        return ECDSAPrivateKey.derive(*cls.trad_key_args, d)

    @classmethod
    def _make_trad_public(cls, public_value: bytes) -> ModernCryptoKey:
        """Construct an ECDSA public key from an uncompressed point Q"""

        packet = SSHPacket(public_value)
        point = packet.get_string()
        packet.check_end()

        if point[:1] != b'\x04':
            raise ValueError('ECDSA public key must be uncompressed')

        return ECDSAPublicKey.construct(*cls.trad_key_args, point)

    def _sign_trad(self, msg: bytes) -> bytes:
        """Return an ECDSA signature of a message as mpints r and s"""

        r, s = cast(Tuple[int, int],
                    der_decode(self._trad_key.sign(msg, self.trad_hash_name)))

        return MPInt(r) + MPInt(s)

    def _verify_trad(self, msg: bytes, sig: bytes) -> bool:
        """Verify an ECDSA signature of a message encoded as mpints r and s"""

        try:
            packet = SSHPacket(sig)
            r = packet.get_mpint()
            s = packet.get_mpint()
            packet.check_end()
        except PacketDecodeError:
            return False

        return self._trad_key.verify(msg, der_encode((r, s)),
                                     self.trad_hash_name)


def register_algorithms() -> None:
    """Register hybrid public key and certificate algorithms"""

    if mldsa_available and ed25519_available: # pragma: no branch
        register_public_key_alg(b'ssh-mldsa44-ed25519',
                                _MLDSA44Ed25519Key, True)

        register_certificate_alg(1, b'ssh-mldsa44-ed25519',
                                 b'ssh-mldsa44-ed25519-cert',
                                 _MLDSA44Ed25519Key,
                                 SSHOpenSSHCertificateV01, True)

    if mldsa_available: # pragma: no branch
        register_public_key_alg(b'ssh-mldsa87-p384', _MLDSA87P384Key, False)

        register_certificate_alg(1, b'ssh-mldsa87-p384',
                                 b'ssh-mldsa87-p384-cert', _MLDSA87P384Key,
                                 SSHOpenSSHCertificateV01, False)
