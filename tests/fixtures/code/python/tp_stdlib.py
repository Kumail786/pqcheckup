import hashlib
import ssl

import jwt

digest = hashlib.md5(data).hexdigest()  # expect: PY-HASHLIB-WEAK:medium
cache_key = hashlib.md5(data, usedforsecurity=False).hexdigest()  # expect: PY-HASHLIB-WEAK:info
fingerprint = hashlib.new("sha1", data)  # expect: PY-HASHLIB-WEAK:medium
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: PY-SSL-LEGACY:critical
ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # expect: PY-SSL-LEGACY:high
ctx.set_ecdh_curve("prime256v1")  # expect: PY-SSL-GROUPS:high
token = jwt.encode(claims, private_key, algorithm="RS256")  # expect: PY-JWT-RS256:medium
claims = jwt.decode(token, public_key, algorithms=["ES256"])  # expect: PY-JWT-ES256:medium
unsafe = jwt.decode(token, key, algorithms=["none"])  # expect: PY-JWT-NONE:critical
