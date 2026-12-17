from python_kms_hpke.base import BaseKMSPrivateKey

from google.cloud import kms
from google.api_core import exceptions
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives import serialization
import copy
from cryptography.hazmat.primitives import hpke

class GoogleKMSPrivateKey(BaseKMSPrivateKey,mlkem.MLKEM768PrivateKey,mlkem.MLKEM1024PrivateKey):

    def __init__(self, kms_client: kms.KeyManagementServiceClient, key_version_name: str):
        self.client = kms_client
        self.key_version_name = key_version_name

    def public_key(self) -> mlkem.MLKEM768PublicKey |  mlkem.MLKEM1024PublicKey:
        """
        The MLKEM768PublicKey derived from this private key.
        """
        try:
            pub_key_response = self.client.get_public_key(
                request={
                    "name": self.key_version_name,
                }
            )        
            return  serialization.load_pem_public_key(pub_key_response.pem.encode("utf-8"))
        except exceptions.PermissionDenied as e:
            print(f"python-kms-hpke Exception: Missing 'cloudkms.cryptoKeyVersions.viewPublicKey' permission: {e}")
        except exceptions.FailedPrecondition as e:
            print(f"python-kms-hpke Exception: Key is either symmetric or not in an ENABLED state: {e}")         
        except exceptions.NotFound as e:
            print(f"python-kms-hpke Exception: Key version path not found ({self.key_version_name}): {e}")         
        except exceptions.InvalidArgument as e:
            print(f"python-kms-hpke Exception: Invalid request parameter or key format: {e}")      
        except exceptions.GoogleAPICallError as e:
            # Catch-all for network issues, rate limits, or 5xx errors
            print(f"python-kms-hpke Exception: KMS API call failed: {e}")
        return None
           

    def decapsulate(self, ciphertext: bytes) -> bytes:
        # Delegate KEM decapsulation to Google Cloud KMS

        try:
            response = self.client.decapsulate(
                request={
                    "name": self.key_version_name,
                    "ciphertext": ciphertext,
                }
            )
            return response.shared_secret
        except exceptions.PermissionDenied as e:
            print(f"python-kms-hpke Exception: Missing 'cloudkms.cryptoKeyVersions.viewPublicKey' permission: {e}")
        except exceptions.FailedPrecondition as e:
            print(f"python-kms-hpke Exception: Key is either symmetric or not in an ENABLED state: {e}")         
        except exceptions.NotFound as e:
            print(f"python-kms-hpke Exception: Key version path not found ({self.key_version_name}): {e}")         
        except exceptions.InvalidArgument as e:
            print(f"python-kms-hpke Exception: Invalid request parameter or key format: {e}")      
        except exceptions.GoogleAPICallError as e:
            # Catch-all for network issues, rate limits, or 5xx errors
            print(f"python-kms-hpke Exception: KMS API call failed: {e}")
        return None


    def __copy__(self) -> mlkem.MLKEM768PrivateKey:
        """
        Returns a copy.
        """
        return copy(self)

    def __deepcopy__(self, memo: dict) -> mlkem.MLKEM768PrivateKey:
        """
        Returns a deep copy.
        """
        return copy.deepcopy(self)
    