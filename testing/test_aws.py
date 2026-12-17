#!/usr/bin/python


from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.awskms.kms import AWSKMSPrivateKey
from cryptography.exceptions import InvalidTag


import boto3

from cryptography.hazmat.primitives import serialization


import os
import unittest


MLKEM768_PUBLIC_KEY = "example/certs/pub-ml-kem-768-public-awskms.pem"
MLKEM768_KEY_URI = "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"

MLKEM1024_PUBLIC_KEY = "example/certs/pub-ml-kem-1024-public-awskms.pem"
MLKEM1024_KEY_URI = "arn:aws:kms:us-east-2:291738886548:key/090b4b6d-d369-49db-b489-9a92877e0b29"

class TestAWS(unittest.TestCase):

  def testMLKEM768(self):
    
    aws_region = os.getenv('CICD_AWS_REGION')
    aws_access_secret = os.getenv('CICD_AWS_ACCESS_SECRET')
    aws_access_key = os.getenv('CICD_AWS_ACCESS_KEY')
    os.environ["AWS_REGION"] = aws_region
    os.environ["AWS_ACCESS_SECRET"] = aws_access_secret
    os.environ["AWS_ACCESS_KEY"] = aws_access_key

    with open(MLKEM768_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      public_key = serialization.load_pem_public_key(pem_data)
      pem_bytes = public_key.public_bytes(
          encoding=serialization.Encoding.PEM,
          format=serialization.PublicFormat.SubjectPublicKeyInfo,
      )

    kms_client = boto3.client("kms", region_name=aws_region)

    suite = Suite(
        KEM.MLKEM768,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = AWSKMSPrivateKey(kms_client, MLKEM768_KEY_URI)
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)

  def testMLKEM1024(self):
    
    aws_region = os.getenv('CICD_AWS_REGION')
    aws_access_secret = os.getenv('CICD_AWS_ACCESS_SECRET')
    aws_access_key = os.getenv('CICD_AWS_ACCESS_KEY')
    os.environ["AWS_REGION"] = aws_region
    os.environ["AWS_ACCESS_SECRET"] = aws_access_secret
    os.environ["AWS_ACCESS_KEY"] = aws_access_key

    with open(MLKEM1024_PUBLIC_KEY, "rb") as f:
      pem_data = f.read()
      public_key = serialization.load_pem_public_key(pem_data)
      pem_bytes = public_key.public_bytes(
          encoding=serialization.Encoding.PEM,
          format=serialization.PublicFormat.SubjectPublicKeyInfo,
      )

    kms_client = boto3.client("kms", region_name=aws_region)

    suite = Suite(
        KEM.MLKEM1024,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = AWSKMSPrivateKey(kms_client, MLKEM1024_KEY_URI)
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)


  def testMLKEM768RemoteKey(self):
    
    aws_region = os.getenv('CICD_AWS_REGION')
    aws_access_secret = os.getenv('CICD_AWS_ACCESS_SECRET')
    aws_access_key = os.getenv('CICD_AWS_ACCESS_KEY')
    os.environ["AWS_REGION"] = aws_region
    os.environ["AWS_ACCESS_SECRET"] = aws_access_secret
    os.environ["AWS_ACCESS_KEY"] = aws_access_key

    kms_client = boto3.client("kms", region_name=aws_region)

    suite = Suite(
        KEM.MLKEM768,          # Or KEM.MLKEM1024
        KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
        AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
    )

    kms_private_key = AWSKMSPrivateKey(kms_client, MLKEM768_KEY_URI)
    public_key = kms_private_key.public_key()

    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    self.assertEqual(plaintext,decrypted)