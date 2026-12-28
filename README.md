## Python Cyptography HPKE encryption using Post Quantum Cryptography (ML-KEM)

This library provides [pyca/cryptography](https://cryptography.io/en/latest/) library support for `GCP` and `AWS` KMS based `Post Quantum Cryptography` keys to perform `Hybrid Public Key Encryption (HPKE)`

It basically allows you to use the standard `pyca/cryptography` library to do HPKE encryption where the private key is on a GCP or AWS KMS

Currently supports for both AWS and GCP KMS

* `ML-KEM-768`
* `ML-KEM-1024`
* `X-WING` (*see section below)

>> NOTE: this library is note supported by Google

![images/key_exchange.png](images/key_exchange.png)

Also see:

* [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography)
* [crypto: post-quantum support roadmap](https://github.com/golang/go/issues/64537)
* Key Encapsulation [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
* [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/draft-ietf-lamps-kyber-certificates/08/)
* [Post-Quantum Cryptography (PQC) scratchpad](https://github.com/salrashid123/pqc_scratchpad)
* [golang: Post Quantum Cryptography crypto/hpke Encryption wrapper for GCP and AWS KMS](https://github.com/salrashid123/kms-hpke)

---

* [Usage](#usage)
  * [GCP KMS](#gcp-kms)
    - [GCP Encrypt](#gcp-encrypt)
    - [GCP Decrypt](#gcp-decrypt)    
  * [AWS KMS](#aws-kms)
    - [AWS Encrypt](#aws-encrypt)
    - [AWS Decrypt](#aws-decrypt)     
* [XWING-KEM](#xwing-kem)
---

## Usage

### GCP KMS

This library also support encapsulation using [GCP KMS MLKEM](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms).

To use this mode, first create a kms key

```bash
gcloud kms keyrings create kem_kr --location=global

gcloud kms keys create kem_key_1 \
    --keyring kem_kr \
    --location global \
    --purpose "key-encapsulation" \
    --default-algorithm ml-kem-768 \
    --protection-level "software"


gcloud kms keys versions get-public-key 1 \
    --key kem_key_1 \
    --keyring kem_kr \
    --location global  \
    --output-file /tmp/kem_pub.nist \
    --public-key-format nist-pqc

$ gcloud kms keys describe kem_key_1 --keyring=kem_kr --location=global
   createTime: '2025-10-24T22:19:10.293659531Z'
   destroyScheduledDuration: 2592000s
   name: projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1
   purpose: KEY_ENCAPSULATION
   versionTemplate:
   algorithm: ML_KEM_768
   protectionLevel: SOFTWARE
```

Assume the KMS URI you have is `projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1` 

Now extract the public key into PEM format:

```bash
$ openssl --version
  OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)

#### for ML-KEM-768  "MIIEsjALBglghkgBZQMEBAIDggShAA=="
#### for ML-KEM-1024 "MIIGMjALBglghkgBZQMEBAMDggYhAA=="
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } | openssl asn1parse -inform DER -in -
    0:d=0  hl=4 l=1202 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   17:d=1  hl=4 l=1185 prim: BIT STRING        

$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } \
   | openssl pkey -inform DER -pubin -pubout -out certs/pub-ml-kem-768-public-gcpkms.pem
```

then if your environment is authorized to access the key (eg, `GOOGLE_APPLICATION_CREDENTIALS` service account below has access to the key above).

Then initalize the library

```bash
pip3 install python-kms-hpke[gcp]
```

Then 

#### GCP Encrypt

```python
from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.gcpkms.kms import GoogleKMSPrivateKey

from google.cloud import kms

suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,
    AEAD.AES_256_GCM
)

### either acquire the public key PEM from the KMS API Directly
#kms_client = kms.KeyManagementServiceClient()
#key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
#kms_private_key = GoogleKMSPrivateKey(kms_client, key_version_name)
#public_key = kms_private_key.public_key()

## or (more commonly, read it from a PEM file locally)
with open("certs/pub-ml-kem-768-public-gcpkms.pem", "rb") as f:
   pem_data = f.read()
public_key = serialization.load_pem_public_key(pem_data)

info = b"app-context-v1"
plaintext = b"Post-quantum secret payload"

ciphertext = suite.encrypt(plaintext, public_key, info=info)
```

#### GCP Decrypt

To decrypt, you need the ciphertext and initialzie the KMS client again
```python
kms_client = kms.KeyManagementServiceClient()
key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
kms_private_key = GoogleKMSPrivateKey(kms_client, key_version_name)

suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,
    AEAD.AES_256_GCM
)

info = b"app-context-v1"
decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

print(decrypted)
```

### AWS KMS


This library also support encapsulation using [AWS KMS MLKEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) 

To use this mode, first create a kms key and specify the  _fully qualified arn_ and public key

initalize the library

```bash
pip3 install python-kms-hpke[aws]
```


```bash
export AWS_ACCESS_KEY_ID=AKIAU-redacted
export AWS_SECRET_ACCESS_KEY=TJ-Doredacted
export AWS_REGION="us-east-2"

### for ML-KEM-768
$ aws kms describe-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
{
    "KeyMetadata": {
        "AWSAccountId": "2917388redacted",
        "KeyId": "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "CreationDate": "2026-12-03T16:14:19.401000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_768"
    }
}

### for ML-KEM-1024
$ aws kms describe-key --region=us-east-2 --key-id="090b4b6d-d369-49db-b489-9a92877e0b29"
{
    "KeyMetadata": {
        "AWSAccountId": "2917388redacted",
        "KeyId": "090b4b6d-d369-49db-b489-9a92877e0b29",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/090b4b6d-d369-49db-b489-9a92877e0b29",
        "CreationDate": "2026-12-11T19:09:30.186000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_1024"
    }
}

### to acquire the public PEM formatted key:
# aws kms get-public-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"  --output text --query PublicKey > /tmp/PublicKey.b64
# openssl enc -d -base64 -A -in /tmp/PublicKey.b64 -out /tmp/PublicKey.der
# openssl pkey -inform DER -pubin -in /tmp/PublicKey.der -outform PEM -out certs/pub-mlkem-768-public-awskms.pem
```

As an example, 

#### AWS Encrypt

```python
from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)
from python_kms_hpke.awskms.kms import AWSKMSPrivateKey

from cryptography.hazmat.primitives import serialization
import boto3

suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,       # Matches Cloud KMS PQ-HPKE spec
    AEAD.AES_256_GCM       # Matches Cloud KMS PQ-HPKE spec
)

### either acquire the public key PEM from the KMS API Directly
#region_name = "us-east-2"
#key_version_name = "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
#kms_client = boto3.client("kms", region_name=region_name)
#kms_private_key = AWSKMSPrivateKey(kms_client, key_version_name)
#public_key = kms_private_key.public_key()

## or (more commonly, read it from a PEM file locally)
with open("certs/pub-ml-kem-768-public-awskms.pem", "rb") as f:
   pem_data = f.read()
public_key = serialization.load_pem_public_key(pem_data)

info = b"app-context-v1"
plaintext = b"Post-quantum secret payload"
ciphertext = suite.encrypt(plaintext, public_key, info=info)
```

#### AWS Decrypt

To decrypt, you must intiialzie the AWS clients with authentication variables (eg, environment variables `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` )

```python
from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)
from python_kms_hpke.awskms.kms import AWSKMSPrivateKey

from cryptography.hazmat.primitives import serialization
import boto3

region_name = "us-east-2"
key_version_name = "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
kms_client = boto3.client("kms", region_name=region_name)
kms_private_key = AWSKMSPrivateKey(kms_client, key_version_name)

suite = Suite(
    KEM.MLKEM768,          # Or KEM.MLKEM1024
    KDF.HKDF_SHA256,
    AEAD.AES_256_GCM
)

info = b"app-context-v1"
decrypted = suite.decrypt(ciphertext, kms_private_key, info=info)

print(decrypted)
```

## XWING-KEM

The underlying `python-cryptography` library (openssl rust) prohibits extending the XWING hybrid kem `hpke.MLKEM768X25519PrivateKey`

This inturn prohibits constructing `python_kms_hpke.gcpkms.kms.GoogleKMSPrivateKey` which surfaces a private key of that type.

As a workaround, you can encrypt with XWING and decrypt by first decapsulate the XWING KEM and running a key schedule for that suite.

For example, see `example/main_gcp_xwing.py`

```python
from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.common import PEMUtility
from python_kms_hpke.keyschedule import HPKEContext, HPKEKeyScheduler

from google.cloud import kms

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.hpke import MLKEM768X25519PublicKey

with open("certs/pub-ml-kem-768-xwing-public-gcpkms.pem", "rb") as f:
   pem_data = f.read()

kms_client = kms.KeyManagementServiceClient()
key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"

### read the PEM xwing file and extract the mlkem and x25519 public keys
p = PEMUtility()
alg, pub = p.get_public_key(pem_data)

public_key = p.extract_xwing_pk(pub)

### define a suite
kem = KEM.MLKEM768_X25519
kdf =  KDF.HKDF_SHA256
aead = AEAD.AES_256_GCM

suite = Suite(kem, kdf, aead)

### encrypt some data using that suite
app_info = b"app-context-v1"
plaintext = b"Post-quantum secret payload"

ciphertext = suite.encrypt(plaintext, public_key, info=app_info)

print(f"Ciphertext: {ciphertext.hex()}")

## to decrypt, extract the encapsulated data and ciphertextparts  
enc = ciphertext[:1120]
ctPart = ciphertext[1120:]

### decapsulsate the encapsulated part
response = kms_client.decapsulate(
            request={
                "name": key_version_name,
                "ciphertext": enc,
            }
)

### now create a key scheduler using the kem suite specifics
k = HPKEKeyScheduler(kem, kdf, aead)

## run the key schedule using the decapsulated KEM data
key_r, nonce_r = k.key_schedule(response.shared_secret, app_info)

### now open the encrypted part
recipient_ctx = HPKEContext(aead, key_r, nonce_r)
plaintext = recipient_ctx.open(ctPart, aad=None)

print(f"Plaintext {plaintext.decode('utf-8')}")
```

Note to get the public key from GCP KMS and save it as PEM format

```bash
gcloud kms keys versions get-public-key 1 \
    --key kem_key_3 \
    --keyring kem_kr \
    --location global  \
    --output-file /tmp/xwing_pub.nist \
    --public-key-format xwing-raw-bytes

{ echo -n "MIIE1DANBgsrBgEEAYPmLYHIegOCBMEA" | base64 -d ; cat /tmp/xwing_pub.nist; } | openssl asn1parse -inform DER -in -
    0:d=0  hl=4 l=1236 cons: SEQUENCE          
    4:d=1  hl=2 l=  13 cons: SEQUENCE          
    6:d=2  hl=2 l=  11 prim: OBJECT            :1.3.6.1.4.1.62253.25722
   19:d=1  hl=4 l=1217 prim: BIT STRING        

{
  printf '\x30\x82\x04\xd4\x30\x0d\x06\x0b\x2b\x06\x01\x04\x01\x83\xe6\x2d\x81\xc9\x1a\x03\x82\x04\xc1\x00'
  cat /tmp/xwing_pub.nist
} | openssl base64 -e -A | fold -w 64 | awk 'BEGIN{print "-----BEGIN PUBLIC KEY-----"} {print} END{print "-----END PUBLIC KEY-----"}' > pub-ml-kem-768-xwing-public-gcpkms.pem
```