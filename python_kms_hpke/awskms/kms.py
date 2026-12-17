from python_kms_hpke.base import BaseKMSPrivateKey

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives import serialization
import botocore.client

from botocore.exceptions import ClientError, ParamValidationError
import copy

class AWSKMSPrivateKey(BaseKMSPrivateKey,mlkem.MLKEM768PrivateKey,mlkem.MLKEM1024PrivateKey):

    def __init__(self, kms_client: botocore.client, key_version_name: str): 
        self.client = kms_client
        self.key_version_name = key_version_name

    def public_key(self) -> mlkem.MLKEM768PublicKey |  mlkem.MLKEM1024PublicKey:
        """
        The MLKEM768PublicKey derived from this private key.
        """
        try:
            response = self.client.get_public_key(KeyId=self.key_version_name)
            public_key_der = response["PublicKey"]
            return serialization.load_der_public_key(public_key_der)
        except self.client.exceptions.InvalidCiphertextException as e:
            print(f"python-kms-hpke Exception: Ciphertext length is invalid for this ML-KEM key spec. {e}")
        except self.client.exceptions.InvalidKeyUsageException as e:
            print(f"python-kms-hpke Exception: Key must have KeyUsage='ENCAPSULATE_DECAPSULATE' and an ML_KEM spec. {e}")
        except (self.client.exceptions.DisabledException, self.client.exceptions.KMSInvalidStateException) as e:
            print(f"python-kms-hpke Exception: KMS key is disabled or not in an Enabled state. {e}")
        except (
            self.client.exceptions.DependencyTimeoutException,
            self.client.exceptions.KeyUnavailableException,
            self.client.exceptions.KMSInternalException,
        ):
            print(f"python-kms-hpke Exception: Transient KMS error; safe to retry with backoff {e}")
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "AccessDeniedException":
                print(f"python-kms-hpke Exception: Caller lacks kms:GetPublicKey permissions. {e}")
            else:
                print(f"python-kms-hpke Exception: kms:GetPublicKey exception. {e}")
        except ParamValidationError as e:
            print(f"python-kms-hpke Exception: Invalid Boto3 arguments: {e}")
        return None        

    def decapsulate(self, ciphertext: bytes) -> bytes:
        # Delegate KEM decapsulation to Google Cloud KMS

        try:
            response = self.client.decapsulate(
                    KeyId=self.key_version_name,
                    SharedSecretCiphertextBlob=ciphertext,
                    EncapsulationAlgorithm="ML_KEM",
            )
            return response["SharedSecret"]

        except self.client.exceptions.InvalidCiphertextException as e:
            print(f"python-kms-hpke Exception: Ciphertext length is invalid for this ML-KEM key spec. {e}")
        except self.client.exceptions.InvalidKeyUsageException as e:
            print(f"python-kms-hpke Exception: Key must have KeyUsage='ENCAPSULATE_DECAPSULATE' and an ML_KEM spec. {e}")
        except (self.client.exceptions.DisabledException, self.client.exceptions.KMSInvalidStateException) as e:
            print(f"python-kms-hpke Exception: KMS key is disabled or not in an Enabled state. {e}")
        except (
            self.client.exceptions.DependencyTimeoutException,
            self.client.exceptions.KeyUnavailableException,
            self.client.exceptions.KMSInternalException,
        ):
            print(f"python-kms-hpke Exception: Transient KMS error; safe to retry with backoff {e}")
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "AccessDeniedException":
                print(f"python-kms-hpke Exception: Caller lacks kms:Decapsulate permissions. {e}")
            else:
                print(f"python-kms-hpke Exception: kms:Decapsulate exception. {e}")
        except ParamValidationError as e:
            print(f"python-kms-hpke Exception: Invalid Boto3 arguments: {e}")
 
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