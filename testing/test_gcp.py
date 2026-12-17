#!/usr/bin/python

import tempfile

from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.gcpkms.kms import GoogleKMSPrivateKey
from cryptography.exceptions import InvalidTag

from google.cloud import kms
from cryptography.hazmat.primitives import serialization

import os
import unittest

MLKEM768_PUBLIC_KEY = "example/certs/pub-ml-kem-768-public-gcpkms.pem"
MLKEM768_KEY_URI = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"

MLKEM1024_PUBLIC_KEY = "example/certs/pub-ml-kem-1024-public-gcpkms.pem"
MLKEM1024_KEY_URI = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_2/cryptoKeyVersions/1"

XWING768_PUBLIC_KEY = "example/certs/pub-ml-kem-768-xwing-public-gcpkms.pem"
XWING768_KEY_URI = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"

class TestGCP(unittest.TestCase):

  def testMLKEM768(self):
    
    SA_JSON = os.getenv('CICD_SA_JSON')
    with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp_file:
        tmp_file.write(SA_JSON)
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = tmp_file.name

    with open(MLKEM768_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      public_key = serialization.load_pem_public_key(pem_data)
      pem_bytes = public_key.public_bytes(
          encoding=serialization.Encoding.PEM,
          format=serialization.PublicFormat.SubjectPublicKeyInfo,
      )

    kms_client = kms.KeyManagementServiceClient()

    suite = Suite(
        KEM.MLKEM768,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = GoogleKMSPrivateKey(kms_client, MLKEM768_KEY_URI)
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)

  def testMLKEM1024(self):
    
    SA_JSON = os.getenv('CICD_SA_JSON')
    with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp_file:
        tmp_file.write(SA_JSON)
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = tmp_file.name

    with open(MLKEM1024_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      public_key = serialization.load_pem_public_key(pem_data)
      pem_bytes = public_key.public_bytes(
          encoding=serialization.Encoding.PEM,
          format=serialization.PublicFormat.SubjectPublicKeyInfo,
      )

    kms_client = kms.KeyManagementServiceClient()

    suite = Suite(
        KEM.MLKEM1024,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = GoogleKMSPrivateKey(kms_client, MLKEM1024_KEY_URI)
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)

  @unittest.skip("XWING publcic is not supported in python cryptography")
  def testXWING768(self):
    
    SA_JSON = os.getenv('CICD_SA_JSON')
    with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp_file:
        tmp_file.write(SA_JSON)
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = tmp_file.name

    with open(XWING768_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      public_key = serialization.load_pem_public_key(pem_data)
      pem_bytes = public_key.public_bytes(
          encoding=serialization.Encoding.PEM,
          format=serialization.PublicFormat.SubjectPublicKeyInfo,
      )

    kms_client = kms.KeyManagementServiceClient()

    suite = Suite(
        KEM.MLKEM768_X25519, 
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = GoogleKMSPrivateKey(kms_client, XWING768_KEY_URI)
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)

  def testMLKEM768RemoteKey(self):
    
    SA_JSON = os.getenv('CICD_SA_JSON')
    with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp_file:
        tmp_file.write(SA_JSON)
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = tmp_file.name

    kms_client = kms.KeyManagementServiceClient()

    suite = Suite(
        KEM.MLKEM768,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = GoogleKMSPrivateKey(kms_client, MLKEM768_KEY_URI)
    public_key = kms_private_key.public_key()

    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)