import paramiko
import rsa
from Crypto.Cipher import AES, DES3, PKCS1_OAEP
from Crypto.PublicKey import ECC, RSA
from ecdsa import NIST256p, SigningKey

k = RSA.generate(1024)  # expect: PY-PYCRYPTODOME-RSA:critical
k2 = RSA.import_key(open("key.pem").read())  # expect: PY-PYCRYPTODOME-RSA:medium
cipher = PKCS1_OAEP.new(k)  # expect: PY-PYCRYPTODOME-RSA-ENCRYPT:high
ek = ECC.generate(curve="P-256")  # expect: PY-PYCRYPTODOME-ECC:medium
pub, priv = rsa.newkeys(2048)  # expect: PY-RSA-PKG:medium
sk = SigningKey.generate(curve=NIST256p)  # expect: PY-ECDSA-PKG:medium
host_key = paramiko.RSAKey.generate(bits=1024)  # expect: PY-PARAMIKO-KEY:critical
legacy = DES3.new(key, DES3.MODE_CBC)  # expect: PY-WEAK-CIPHER:critical
ecb = AES.new(key, AES.MODE_ECB)  # expect: PY-ECB:high
