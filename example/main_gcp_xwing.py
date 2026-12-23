### This is a workaround to 

from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)

from python_kms_hpke.common import PEMUtility

from python_kms_hpke.keyschedule import HPKEContext, HPKEKeyScheduler

from google.cloud import kms
from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.hpke import MLKEM768X25519PublicKey

import base64


kms_client = kms.KeyManagementServiceClient()
key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"
public_key_pem = "certs/pub-ml-kem-768-xwing-public-gcpkms.pem"

pem_data = """-----BEGIN PUBLIC KEY-----
MIIE1DANBgsrBgEEAYPmLYHIegOCBMEAUQcNK3JI/ItgSbwkGOoUBqslVpBbxXG7
FcRHCHZWOyU/RbF8rGkE5xNzRAw8EpZ2B9G/2iQtKyA+tmKgS9tEDcIJF2mRJ1ah
f7iKJOLHjgJWygTH/rlTplaNqWuiW2sPegEeWuh3RMhlVARxpVAUCae69SJtQ2t8
+cEMPfA/E3sv79Igo2ljLju24+VGmzICiebGxipfjlVuvBsUDwhpfft2wjs3ztPH
j2hdafI+Y/gaXXx1xlOaOeZYhIHJw/xFvkgMGdWbLVVoGZcX6AVuVtQ4KomLzpWD
1EfIHMIdqixCzBISNjp9V7K87rlMrutKCNSim+Zd6veaUnmmo1mckmU1OggYZuVO
dVuZ77yZufbFfKujSFiPXgmS+nGNnPl4SUaEeoZAVrQy2NlYIpS+QqWrOslDfFYZ
VwJ6MUcZvgfL/xUFu8J8EuIN/TCpoPKKHEq2XTe8oHXGNweB2GOrkgAThEczaQk9
bgzJMWdtPJlJLRGCEAiknBbLCQRP1bB4mYMGwytLd8a+uhQf8sSIP7a5/ReAhhpS
BMxY20szTvIU8Yk5hbBP32wviQo09IykY8yLFNg/H8BdNoSlWxzO8rVun8soY9i8
AOdstushIYgv1Uim4zzKxYWs/FemlMAviLdaVQCtw+ScogANe4jJQbWuMwKEBoqS
a/ILeQFgTHQZ5/IYeOmbqFpd0VJf+/CXFnEs6uQsLhIhyAxl5JnG4VHLc9MyUHea
pUC0x1M4ssJd1pgg6SZfvtVKgTRjXUpmZbk+oFPIw/s/kJnMUeFopDjJS2lmJNaU
kzXNv+VSwxirZtWJ3ZRniNZksoAU8DEnmApWjyANXdh4EpoFNNAb54qNoohXykcI
s+gn/Ttn9waU/xBlmqs0qVYMIVF7TLow5ityInGfGXVVzOPAN7ZxOQijH/ub/tlE
d6N5N1YTxcop8fpfBUtdrVE3KTl+esd+iuFGXPtwE8CLYmlJ4UK0qQHCVPeu/uUt
R8gjJDAQ08ZeHguGcLi1yTaiaRCiovO7QCutNCa9TDEIAilVP2wmE4uhl5JYDzN3
QyQvPzhDdvWyjMQ42ZRPO3JQyqlmcQoJBOhswzRzYQwnLkeavvm62pLLUgcHNwbN
L9WHh7VRKPlQvHbFppMOklIuOOOHXAdmRiHHAAJQm/Y4TdGGSiE4YMg7TbyHu1NP
x9xLLGEsf5fLK4pwMWDNNzYi52g7slaRCshfYJiAWZxdzJy1HTRAM1OQPNTAK/Mf
JrdWd4NVkcUR17UK/vW2zqi1KSQg5sh+IYdXkukr3LCz6ygqIAaW5ASQrEAksQRH
yLkCFQFWt2wNH1GKLCQ0MMQvKhsDUFAuPmEvlok1+QpTwlpWFDjFRyomAeRyOBMz
UVxN3+mwrXuEcWaTktFPwOAtNre8N1LBW+sY/nVnPWouUZxfUCmdH9aBoNh4q1p1
DZZhiuzPMqO1rXUsG4qs/MqOd0UEtSqhINiwQkgbaZTIX5TGLRWebOuIq7KkfLBz
uNUmStctDEMPE8dfnIsGHGekfKm5g6OEwgRjsfxo7xEFGicjVb0qVpjI3RfdTJr9
1RMqnzpe5qauXQ9zHaTyM+VZlnpqHhK0fhyNFhszWJJrvE76ALvqTA==
-----END PUBLIC KEY-----"""

try:


    p = PEMUtility()
    alg, pub = p.get_public_key(pem_data)

    mlkem_pem_bytes, x25519_pem_bytes = p.extract_xwing_pk(pub)
     
    mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_pem_bytes)
    x25519_pub = x25519.X25519PublicKey.from_public_bytes(x25519_pem_bytes)

    public_key = MLKEM768X25519PublicKey(mlkem_pub, x25519_pub)

    app_info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"

    kem = KEM.MLKEM768_X25519
    kdf =  KDF.HKDF_SHA256
    aead = AEAD.AES_256_GCM

    suite = Suite(kem, kdf, aead)

    ciphertext = suite.encrypt(plaintext, public_key, info=app_info)

    print(f"Ciphertext: {ciphertext.hex()}")
    
    enc = ciphertext[:1120]
    ctPart = ciphertext[1120:]

    response = kms_client.decapsulate(
                request={
                    "name": key_version_name,
                    "ciphertext": enc,
                }
    )

    k = HPKEKeyScheduler(kem, kdf, aead)
    key_r, nonce_r = k.key_schedule(response.shared_secret, app_info)
    recipient_ctx = HPKEContext(aead, key_r, nonce_r)
    plaintext = recipient_ctx.open(ctPart, aad=None)

    print(f"Plaintext {plaintext.decode('utf-8')}")

except InvalidTag as exc:
    print('invalidTag Exception ')
    print(exc)
except (TypeError, ValueError) as exc:
    print('type error or value error')
    print(exc)
except Exception as e:
    print("exception")
    print(e)