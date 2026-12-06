import oqs
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

kem_key = mlkem.MLKEM768PrivateKey.generate()  # expect: PY-PQ-MLKEM:info
sig_key = mldsa.MLDSA65PrivateKey.generate()  # expect: PY-PQ-MLDSA:info
kem = oqs.KeyEncapsulation("ML-KEM-1024")  # expect: PY-PQ-MLKEM:info
old = oqs.KeyEncapsulation("Kyber768")  # expect: PY-PQ-PRESTANDARD:low
signer = oqs.Signature("Dilithium3")  # expect: PY-PQ-PRESTANDARD:low
