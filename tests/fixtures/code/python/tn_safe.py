import hashlib
import ssl

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

digest = hashlib.sha256(data).hexdigest()
h = hashes.SHA256()
cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
md5sum = compute_md5sum(path)
