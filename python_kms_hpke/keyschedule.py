from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM
)

import hashlib
import hmac
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

class HPKEKeyScheduler:

    KEM_IDS: dict[KEM, int] = {
        KEM.MLKEM768: 0x0041,           # ML-KEM-768
        KEM.MLKEM1024: 0x0042,         # ML-KEM-1024
        KEM.MLKEM768_X25519: 0x647A   # MLKEM768-X25519 (X-Wing)
    }

    KDF_IDS: dict[KDF, int] = {
        KDF.HKDF_SHA256: 0x0001,
        KDF.HKDF_SHA384: 0x0002,
        KDF.HKDF_SHA512: 0x0003,
        KDF.SHAKE128: 0x0010,
        KDF.SHAKE256: 0x0011,
    }

    AEAD_IDS: dict[AEAD, int] = {
        AEAD.AES_128_GCM: 0x0001,
        AEAD.AES_256_GCM: 0x0002,
        AEAD.CHACHA20_POLY1305: 0x0003,
    }

    AEAD_KEY_SIZES: dict[AEAD, int] = {
        AEAD.AES_128_GCM: 16,        # 128 bits
        AEAD.AES_256_GCM: 32,        # 256 bits
        AEAD.CHACHA20_POLY1305: 32,  # 256 bits
    }

    AEAD_NONCE_LENGTH: dict[AEAD, int] = {
        AEAD.AES_128_GCM: 12,
        AEAD.AES_256_GCM: 12,
        AEAD.CHACHA20_POLY1305: 12,
    }
    MODE_BASE = 0x00

    def __init__(self, kem: KEM, kdf:KDF, aead: AEAD):

        if kem not in self.KEM_IDS:
            raise Exception(f"KEM not found {kem}")

        if kdf not in self.KDF_IDS:
            raise Exception(f"KDF not found {kdf}")

        if aead not in self.AEAD_IDS:
            raise Exception(f"AEAD not found {aead}")

        self.kem_id = self.KEM_IDS[kem]
        self.kdf_id = self.KDF_IDS[kdf]
        self.aead_id = self.AEAD_IDS[aead]

        self.KEM_SUITE_ID = b"KEM" + struct.pack(">H", self.kem_id)
        self.HPKE_SUITE_ID = b"HPKE" + struct.pack(">HHH", self.kem_id, self.kdf_id, self.aead_id)

        self._N_K = self.AEAD_KEY_SIZES[aead]       # AES-128 key length
        self._N_N = self.AEAD_NONCE_LENGTH[aead]    # AES-GCM nonce length

    def hkdf_extract(self, salt: bytes, ikm: bytes) -> bytes:
        if not salt:
            salt = b"\x00" * 32
        return hmac.new(salt, ikm, hashlib.sha256).digest()

    def hkdf_expand(self, prk: bytes, info: bytes, length: int) -> bytes:
        t = b""
        okm = b""
        i = 0
        while len(okm) < length:
            i += 1
            t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
            okm += t
        return okm[:length]

    def labeled_extract(self, salt: bytes, label: bytes, ikm: bytes, suite_id: bytes) -> bytes:
        labeled_ikm = b"HPKE-v1" + suite_id + label + ikm
        return self.hkdf_extract(salt, labeled_ikm)

    def labeled_expand(self, prk: bytes, label: bytes, info: bytes, length: int, suite_id: bytes) -> bytes:
        labeled_info = struct.pack(">H", length) + b"HPKE-v1" + suite_id + label + info
        return self.hkdf_expand(prk, labeled_info, length)

    @staticmethod
    def length_prefixed(data: bytes) -> bytes:
        if len(data) > 0xFFFF:
          raise ValueError("Input exceeds maximum 2-byte length prefix")
        return len(data).to_bytes(2, "big") + data

    def labeled_derive(
        self, ikm: bytes, label: bytes, context: bytes, length: int, suite_id: bytes
    ) -> bytes:
        labeled_ikm = (
            ikm
            + b"HPKE-v1"
            + suite_id
            + self.length_prefixed(label)
            + length.to_bytes(2, "big")
            + context
        )
        return hashlib.shake_256(labeled_ikm).digest(length)

    # 4. Key Schedule (RFC 9180 Section 5.1)
    def key_schedule(self, shared_secret: bytes, info: bytes, psk: bytes = b"", psk_id: bytes = b"") -> tuple[bytes, bytes]:
        if self.kdf_id == self.KDF_IDS[KDF.SHAKE128] or self.kdf_id == self.KDF_IDS[KDF.SHAKE256]:

            secrets = self.length_prefixed(psk) + self.length_prefixed(shared_secret)
            context = (
                self.MODE_BASE.to_bytes(1, "big")
                + self.length_prefixed(psk_id)
                + self.length_prefixed(info)
            )

            total_len = self._N_K + self._N_N + 64
            secret = self.labeled_derive(secrets, b"secret", context, total_len, self.HPKE_SUITE_ID)

            key = secret[:self._N_K]
            base_nonce = secret[self._N_K : self._N_K + self._N_N]

            return key, base_nonce

        psk_id_hash = self.labeled_extract(b"", b"psk_id_hash", psk_id, self.HPKE_SUITE_ID)
        info_hash = self.labeled_extract(b"", b"info_hash", info, self.HPKE_SUITE_ID)
        key_schedule_context = bytes([self.MODE_BASE]) + psk_id_hash + info_hash

        secret = self.labeled_extract(shared_secret, b"secret", psk, self.HPKE_SUITE_ID)
        key = self.labeled_expand(secret, b"key", key_schedule_context, self._N_K, self.HPKE_SUITE_ID)
        base_nonce = self.labeled_expand(secret, b"base_nonce", key_schedule_context, self._N_N, self.HPKE_SUITE_ID)
        return key, base_nonce


# Decryption Context
class HPKEContext:
    def __init__(self, aead: AEAD, key: bytes, base_nonce: bytes):
        if aead == AEAD.AES_128_GCM or aead == AEAD.AES_256_GCM:
            self.aead = AESGCM(key)
        elif aead == AEAD.CHACHA20_POLY1305:
            self.aead = ChaCha20Poly1305(key)
        else:
            raise Exception(f"unknonw aead {aead}")

        if aead not in HPKEKeyScheduler.AEAD_NONCE_LENGTH:
            raise Exception(f"AEAD nonce length not found {aead}")

        self._N_N = HPKEKeyScheduler.AEAD_NONCE_LENGTH[aead]
        self.base_nonce = base_nonce
        self.seq = 0

    def _compute_nonce(self) -> bytes:
        seq_bytes = self.seq.to_bytes(self._N_N, "big")
        return bytes(a ^ b for a, b in zip(self.base_nonce, seq_bytes))

    def open(self, ciphertext: bytes, aad: bytes = b"") -> bytes:
        nonce = self._compute_nonce()
        pt = self.aead.decrypt(nonce, ciphertext, aad)
        self.seq += 1
        return pt
