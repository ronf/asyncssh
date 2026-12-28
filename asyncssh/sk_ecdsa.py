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

"""U2F ECDSA public key encryption handler"""

from hashlib import sha256
from typing import Optional, Tuple, cast

from .asn1 import der_encode, der_decode
from .crypto import ECDSAPublicKey
from .packet import Byte, MPInt, String, UInt32, SSHPacket
from .public_key import KeyExportError, KeyImportError
from .public_key import SSHKey, SSHOpenSSHCertificateV01
from .public_key import register_public_key_alg, register_certificate_alg
from .public_key import register_signature_only_certificate_alg
from .public_key import register_sk_alg
from .sk import SSH_SK_ECDSA, SSH_SK_ECDSA_P384, SSH_SK_USER_PRESENCE_REQD
from .sk import SSH_SK_USER_VERIFICATION_REQD
from .sk import SSH_SK_ATTESTED_CRED_DATA, SSH_SK_EXTENSION_DATA
from .sk import sk_enroll, sk_sign, sk_webauthn_prefix, sk_use_webauthn


_PrivateKeyArgs = Tuple[bytes, bytes, str, int, bytes, bytes]
_PublicKeyArgs = Tuple[bytes, bytes, str]


# Security key and hash algorithms used with each supported curve
_curve_algs = {
    b'nistp256': (SSH_SK_ECDSA, 'sha256'),
    b'nistp384': (SSH_SK_ECDSA_P384, 'sha384')
}


class _SKECDSAKey(SSHKey):
    """Handler for U2F ECDSA public key encryption"""

    _key: ECDSAPublicKey

    use_executor = True

    def __init__(self, curve_id: bytes, public_value: bytes, application: str,
                 flags: int = 0, key_handle: Optional[bytes] = None,
                 reserved: bytes = b''):
        if curve_id not in _curve_algs:
            raise ValueError('Unsupported U2F ECDSA curve')

        super().__init__(ECDSAPublicKey.construct(curve_id, public_value))

        self.algorithm = b'sk-ecdsa-sha2-' + curve_id + b'@openssh.com'
        self.sig_algorithms = (self.algorithm, b'webauthn-' + self.algorithm)

        cert_algorithm = b'sk-ecdsa-sha2-' + curve_id + \
            b'-cert-v01@openssh.com'
        webauthn_cert_algorithm = b'webauthn-' + cert_algorithm

        self.cert_algorithms = (cert_algorithm, webauthn_cert_algorithm)

        # OpenSSH also accepts WebAuthn signatures labeled with the
        # certificate algorithm
        self.all_sig_algorithms = {*self.sig_algorithms,
                                   webauthn_cert_algorithm}

        self.use_webauthn = sk_use_webauthn

        self._application = application
        self._app_hash = sha256(application.encode('utf-8')).digest()
        self._flags = flags
        self._key_handle = key_handle
        self._reserved = reserved

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, type(self)) and
                self._key.curve_id == other._key.curve_id and
                self._key.public_value == other._key.public_value and
                self._application == other._application and
                self._flags == other._flags and
                self._key_handle == other._key_handle and
                self._reserved == other._reserved)

    def __hash__(self) -> int:
        return hash((self._key.curve_id, self._key.public_value,
                     self._application, self._flags, self._key_handle,
                     self._reserved))

    @classmethod
    def generate(cls, algorithm: bytes, *, # type: ignore
                 application: str = 'ssh:', user: str = 'AsyncSSH',
                 pin: Optional[str] = None, resident: bool = False,
                 touch_required: bool = True) -> '_SKECDSAKey':
        """Generate a new SK ECDSA private key"""

        # pylint: disable=arguments-differ

        flags = SSH_SK_USER_PRESENCE_REQD if touch_required else 0

        # Strip prefix and suffix of algorithm to get curve_id
        curve_id = algorithm[14:-12]
        sk_alg, _ = _curve_algs[curve_id]

        public_value, key_handle = sk_enroll(sk_alg, application,
                                             user, pin, resident)

        return cls(curve_id, public_value, application,
                   flags, key_handle, b'')

    @classmethod
    def make_private(cls, key_params: object) -> SSHKey:
        """Construct a U2F ECDSA private key"""

        curve_id, public_value, application, flags, key_handle, reserved = \
            cast(_PrivateKeyArgs, key_params)

        try:
            return cls(curve_id, public_value, application,
                       flags, key_handle, reserved)
        except ValueError:
            raise KeyImportError('Invalid U2F ECDSA private key') from None

    @classmethod
    def make_public(cls, key_params: object) -> SSHKey:
        """Construct a U2F ECDSA public key"""

        curve_id, public_value, application = cast(_PublicKeyArgs, key_params)

        try:
            return cls(curve_id, public_value, application)
        except ValueError:
            raise KeyImportError('Invalid U2F ECDSA public key') from None

    @classmethod
    def decode_ssh_private(cls, packet: SSHPacket) -> _PrivateKeyArgs:
        """Decode an SSH format SK ECDSA private key"""

        curve_id = packet.get_string()
        public_value = packet.get_string()
        application = packet.get_string().decode('utf-8')
        flags = packet.get_byte()
        key_handle = packet.get_string()
        reserved = packet.get_string()

        return curve_id, public_value, application, flags, key_handle, reserved

    @classmethod
    def decode_ssh_public(cls, packet: SSHPacket) -> _PublicKeyArgs:
        """Decode an SSH format SK ECDSA public key"""

        curve_id = packet.get_string()
        public_value = packet.get_string()
        application = packet.get_string().decode('utf-8')

        return curve_id, public_value, application

    def encode_ssh_private(self) -> bytes:
        """Encode an SSH format SK ECDSA private key"""

        if self._key_handle is None:
            raise KeyExportError('Key is not private')

        return b''.join((String(self._key.curve_id),
                         String(self._key.public_value),
                         String(self._application), Byte(self._flags),
                         String(self._key_handle), String(self._reserved)))

    def encode_ssh_public(self) -> bytes:
        """Encode an SSH format SK ECDSA public key"""

        return b''.join((String(self._key.curve_id),
                         String(self._key.public_value),
                         String(self._application)))

    def encode_agent_cert_private(self) -> bytes:
        """Encode U2F ECDSA certificate private key data for agent"""

        if self._key_handle is None:
            raise KeyExportError('Key is not private')

        return b''.join((String(self._application), Byte(self._flags),
                         String(self._key_handle), String(self._reserved)))

    def sign_ssh(self, data: bytes, sig_algorithm: bytes) -> bytes:
        """Compute an SSH-encoded signature of the specified data"""

        if self._key_handle is None:
            raise ValueError('Key handle needed for signing')

        is_webauthn = sig_algorithm.startswith(b'webauthn')

        flags, counter, sig, client_data = sk_sign(data, self._application,
                                                   self._key_handle,
                                                   self._flags, is_webauthn)

        r, s = cast(Tuple[int, int], der_decode(sig))

        sig = String(MPInt(r) + MPInt(s)) + Byte(flags) + UInt32(counter)

        if is_webauthn:
            sig += String(self._application) + String(client_data) + String('')

        return sig

    def verify_ssh(self, data: bytes, sig_algorithm: bytes,
                   packet: SSHPacket) -> bool:
        """Verify an SSH-encoded signature of the specified data"""

        is_webauthn = sig_algorithm.startswith(b'webauthn')

        sig = packet.get_string()
        flags = packet.get_byte()
        counter = packet.get_uint32()
        extensions = b''

        if is_webauthn:
            origin = packet.get_string()
            client_data = packet.get_string()
            extensions = packet.get_string()

            # Make sure the origin can't alter the structure of the client
            # data and that the flags match the data which was provided
            if (b'"' in origin or flags & SSH_SK_ATTESTED_CRED_DATA or
                    bool(flags & SSH_SK_EXTENSION_DATA) != bool(extensions)):
                return False

            if not client_data.startswith(sk_webauthn_prefix(data, origin)):
                return False

            data = client_data

        packet.check_end()

        if self._touch_required and not flags & SSH_SK_USER_PRESENCE_REQD:
            return False

        if self._verify_required and \
                not flags & SSH_SK_USER_VERIFICATION_REQD:
            return False

        packet = SSHPacket(sig)
        r = packet.get_mpint()
        s = packet.get_mpint()
        packet.check_end()

        sig = der_encode((r, s))
        _, hash_alg = _curve_algs[self._key.curve_id]

        return self._key.verify(self._app_hash + Byte(flags) +
                                UInt32(counter) + extensions +
                                sha256(data).digest(), sig, hash_alg)


def register_algorithms(curve: str) -> None:
    """Register U2F ECDSA public key and certificate algorithms for a curve"""

    curve_id = curve.encode('ascii')
    sk_alg, _ = _curve_algs[curve_id]

    algorithm = b'sk-ecdsa-sha2-' + curve_id + b'@openssh.com'
    cert_algorithm = b'sk-ecdsa-sha2-' + curve_id + b'-cert-v01@openssh.com'

    register_sk_alg(sk_alg, _SKECDSAKey, curve_id)

    register_public_key_alg(algorithm, _SKECDSAKey, True,
                            (algorithm, b'webauthn-' + algorithm))

    register_certificate_alg(1, algorithm, cert_algorithm,
                             _SKECDSAKey, SSHOpenSSHCertificateV01, True)

    register_signature_only_certificate_alg(b'webauthn-' + algorithm,
                                            b'webauthn-' + cert_algorithm,
                                            True)
