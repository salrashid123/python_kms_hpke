from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.gcpkms.kms import GoogleKMSPrivateKey

from google.cloud import kms
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag


kms_client = kms.KeyManagementServiceClient()
key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
public_key_pem = "certs/pub-ml-kem-768-public-gcpkms.pem"

suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
    AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
)

try:
    kms_private_key = GoogleKMSPrivateKey(kms_client, key_version_name)
    #public_key = kms_private_key.public_key()

    with open(public_key_pem, "rb") as f:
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