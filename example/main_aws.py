from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)
from python_kms_hpke.awskms.kms import AWSKMSPrivateKey

from cryptography.hazmat.primitives import serialization
import boto3
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidTag


key_version_name = "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
region_name = "us-east-2"
publci_key_pem = "certs/pub-ml-kem-768-public-awskms.pem"


suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
    AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
)

try:
    kms_client = boto3.client("kms", region_name=region_name)

    kms_private_key = AWSKMSPrivateKey(kms_client, key_version_name)
    #public_key = kms_private_key.public_key()

    with open(publci_key_pem, "rb") as f:
        pem_data = f.read()
    public_key = serialization.load_pem_public_key(pem_data)


    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    pem_str = pem_bytes.decode("utf-8")
    print(pem_str)


    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"
    ciphertext = suite.encrypt(plaintext, public_key, info=info)

    print(f"Ciphertext: {ciphertext.hex()}")
    decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

    print(decrypted)
except InvalidTag as exc:
    print('invalidTag Exception ')
    print(exc)
except (TypeError, ValueError) as exc:
    print('type error or value error')
    print(exc)
except Exception as e:
    print("exception")
    print(e)