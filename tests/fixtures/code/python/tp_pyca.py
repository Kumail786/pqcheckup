from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, padding, rsa, x25519

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # expect: PY-RSA-KEYGEN:medium
weak = rsa.generate_private_key(65537, 1024)  # expect: PY-RSA-KEYGEN:critical
multi = rsa.generate_private_key(  # expect: PY-RSA-KEYGEN:critical
    public_exponent=65537,
    key_size=512,
)
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ct = key.public_key().encrypt(b"secret", padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # expect: PY-RSA-ENCRYPT:high
sig = key.sign(b"msg", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # expect: PY-RSA-SIGN:medium
eck = ec.generate_private_key(ec.SECP256R1())  # expect: PY-EC-KEYGEN:medium
s2 = eck.sign(b"msg", ec.ECDSA(hashes.SHA256()))  # expect: PY-ECDSA-SIGN:medium
shared = eck.exchange(ec.ECDH(), peer_public)  # expect: PY-ECDH:high
xk = x25519.X25519PrivateKey.generate()  # expect: PY-X25519:high
edk = ed25519.Ed25519PrivateKey.generate()  # expect: PY-ED25519:medium
params = dh.generate_parameters(generator=2, key_size=2048)  # expect: PY-DH:high
legacy_sig = hashes.SHA1()  # expect: PY-PYCA-WEAK-HASH:medium
