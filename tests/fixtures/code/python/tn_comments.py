"""Module docstring: rsa.generate_private_key(key_size=1024) and hashlib.md5(b"x") are examples."""
from cryptography.hazmat.primitives.asymmetric import rsa

# rsa.generate_private_key(public_exponent=65537, key_size=512)
# ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def helper():
    """Example usage:

    token = jwt.encode(claims, key, algorithm="RS256")
    cipher = AES.new(key, AES.MODE_ECB)
    """
    return rsa
