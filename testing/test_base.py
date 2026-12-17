#!/usr/bin/python

from python_kms_hpke.base import BaseKMSPrivateKey
import unittest

from python_kms_hpke.common import PEMUtility

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, MLKEM768X25519PrivateKey, Suite

from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey, Suite,
)

class TestBase(unittest.TestCase):

 def testXWING768PublicKey(self):
    XWING768_PUBLIC_KEY = "example/certs/pub-ml-kem-768-xwing-public-gcpkms.pem"
    XWING768_KEY_URI = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"

    with open(XWING768_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      p = PEMUtility()
      s, k = p.get_public_key(pem_string=pem_data.decode('utf-8'))
      mlk, xk = p.extract_xwing_pk(k)
      mlkem_key = MLKEM768PublicKey.from_public_bytes(mlk)
      x25519_key= x25519.X25519PublicKey.from_public_bytes(xk)
      hybrid_pub = MLKEM768X25519PublicKey(mlkem_key=mlkem_key, x25519_key=x25519_key)

    suite = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
    ciphertext = suite.encrypt(b"secret message", hybrid_pub, info=b"app info")
    print(ciphertext)

 
