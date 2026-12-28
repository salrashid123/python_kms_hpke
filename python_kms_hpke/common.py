import pem
import asn1tools
import base64
from typing import Tuple
from cryptography.hazmat.primitives.hpke import MLKEM768X25519PublicKey, MLKEM768X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
import hashlib

MLKEM_512_OID = "2.16.840.1.101.3.4.4.1"
MLKEM_768_OID = "2.16.840.1.101.3.4.4.2"
MLKEM_1024_OID = "2.16.840.1.101.3.4.4.3"
XWING_768_OID = "1.3.6.1.4.1.62253.25722"

class PEMUtility():
    _private_asn_spec = """
    PKCS8-PRIVATE-KEY-INFO DEFINITIONS ::= BEGIN
        PrivateKeyInfo ::= SEQUENCE {
        version                   Version,
        privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
        privateKey                PrivateKey,
        attributes           [0]  IMPLICIT Attributes OPTIONAL 
        }
        
        Version ::= INTEGER { v1(0) }

        AlgorithmIdentifier ::=  SEQUENCE  {
            algorithm            OBJECT IDENTIFIER,
            parameter            ANY DEFINED BY algorithm OPTIONAL 
        }      
        Attribute ::= SEQUENCE {
            attrType          OBJECT IDENTIFIER,
            attrValues        SET OF ANY
        }

        PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier

        PrivateKey ::= OCTET STRING

        Attributes ::= SET OF Attribute

    END
    """


    _public_asn_spec = """
    PKCS8-PUBLIC-KEY-INFO DEFINITIONS ::= BEGIN
        SubjectPublicKeyInfo ::= SEQUENCE {
            algorithm AlgorithmIdentifier,
            subjectPublicKey BIT STRING
        }
        
        AlgorithmIdentifier ::=  SEQUENCE  {
            algorithm            OBJECT IDENTIFIER,
            parameter            ANY DEFINED BY algorithm OPTIONAL 
        }      
    END
    """

    def __init__(
        self,
        debug=False,
    ):
        self._debug = debug
        self._pkcs8_public_spec = asn1tools.compile_string(self._public_asn_spec)
        self._pkcs8_private_spec = asn1tools.compile_string(self._private_asn_spec)

    # return the inner subjectPublciKey from a PEM
    def get_public_key(self, pem_string) -> Tuple[str,bytes]:
        try:
            pem_object = pem.parse(pem_string)
            encoded_bytes = pem_object[0].bytes_payload
            f = base64.b64decode(encoded_bytes) 
            decoded_key = self._pkcs8_public_spec.decode('SubjectPublicKeyInfo', f)
            alg = decoded_key['algorithm']['algorithm']               
        except Exception as e:
            print(f"Error decoding ASN.1 public key: {e}")
            raise e
        if alg == MLKEM_512_OID:
            raise Exception("MLKEM 512 not supported")
        elif alg == MLKEM_768_OID:
            pass
        elif alg == MLKEM_1024_OID:
            pass
        elif alg == XWING_768_OID:
            pass       
        else:
            raise Exception("unknown algorithm {}",alg)
        return alg, bytes(decoded_key['subjectPublicKey'][0])
        
    ## returns the mlkem and x25518 public keys from an MLKEM PEM file
    def extract_xwing_pk(self,pk: bytes) -> MLKEM768X25519PublicKey:
        if len(pk) != 1216:
            raise ValueError("Invalid X-Wing public key length; expected 1216 bytes.")
        pk_m = pk[:1184]      # ML-KEM-768 encapsulation key
        pk_x = pk[1184:1216]  # X25519 public key

        mlkem_key = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m)
        x25519_key= x25519.X25519PublicKey.from_public_bytes(pk_x)
        hybrid_pub = MLKEM768X25519PublicKey(mlkem_key=mlkem_key, x25519_key=x25519_key)

        return hybrid_pub

    ## returns the MLKEM768X25519PrivateKey from a seed
    def extract_xwing_prk(self, seed: bytes) -> MLKEM768X25519PrivateKey:
        if len(seed) != 32:
            raise ValueError("X-Wing seed must be exactly 32 bytes")
            
        expanded = hashlib.shake_256(seed).digest(96)
        mlkem_seed = expanded[:64]
        x25519_seed = expanded[64:96]

        mlkem_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed)
        x25519_priv = x25519.X25519PrivateKey.from_private_bytes(x25519_seed)

        return MLKEM768X25519PrivateKey(mlkem_priv, x25519_priv)

    ## returns the inner private key bytes from a PEM
    def get_private_key(self, pem_string) -> Tuple[str,bytes]:
        try:
            pem_object = pem.parse(pem_string)
            encoded_bytes = pem_object[0].bytes_payload
            f = base64.b64decode(encoded_bytes)     
            decoded_key = self._pkcs8_private_spec.decode('PrivateKeyInfo', f)
            alg = decoded_key['privateKeyAlgorithm']['algorithm']                 
        except Exception as e:
            print(f"Error decoding ASN.1 private key: {e}")
            raise e
        if alg == MLKEM_512_OID:
            raise Exception("MLKEM 512 and XWING not supported")
        elif alg == MLKEM_768_OID:
            pass
        elif alg == MLKEM_1024_OID:
            pass
        elif alg == XWING_768_OID:
            pass          
        else:
            raise Exception("unknown algorithm {}",alg)        
        return alg, bytes(decoded_key['privateKey'])
