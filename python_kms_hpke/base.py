
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.hpke import Suite, KEM, KDF, AEAD
from cryptography.hazmat.primitives import serialization
from python_kms_hpke.exception import InaccessibleKey

from abc import ABC, abstractmethod

class BaseKMSPrivateKey(ABC):

    def __init__(
        self,
        keyName=None
    ) ->  Tuple[str,bytes]:
        self._keyName = keyName

    @abstractmethod
    def decapsulate(self, ciphertext: bytes) -> bytes:
        pass     

    @abstractmethod    
    def public_key(self) -> mlkem.MLKEM768PublicKey:
        pass
    
    def private_bytes(
        self,
        encoding: serialization.Encoding,
        format: serialization.PrivateFormat,
        encryption_algorithm: serialization.KeySerializationEncryption,
    ) -> bytes:
        raise InaccessibleKey()

    def private_bytes_raw(self) -> bytes:
        raise InaccessibleKey()

    @abstractmethod
    def __copy__(self) -> mlkem.MLKEM768PrivateKey:
        """
        Returns a copy.
        """
        pass

    @abstractmethod
    def __deepcopy__(self, memo: dict) -> mlkem.MLKEM768PrivateKey:
        """
        Returns a deep copy.
        """
        pass

