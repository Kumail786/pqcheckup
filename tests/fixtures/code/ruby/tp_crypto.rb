require "openssl"
require "digest"
require "jwt"

weak = OpenSSL::PKey::RSA.new(1024) # expect: RB-RSA:critical
key = OpenSSL::PKey::RSA.generate(3072) # expect: RB-RSA:medium
ct = key.public_encrypt(data) # expect: RB-RSA-ENCRYPT:high
ec = OpenSSL::PKey::EC.generate("prime256v1") # expect: RB-EC:medium
dh = OpenSSL::PKey::DH.new(1024) # expect: RB-DSA-DH:critical
digest = Digest::MD5.hexdigest(data) # expect: RB-WEAK-HASH:medium
cipher = OpenSSL::Cipher.new("des-ede3-cbc") # expect: RB-WEAK-CIPHER:critical
ctx.min_version = OpenSSL::SSL::TLS1_VERSION # expect: RB-TLS-LEGACY:critical
token = JWT.encode(payload, rsa_private, "RS256") # expect: RB-JWT:medium
ctx.ecdh_curves = "X25519:P-256" # expect: RB-TLS-GROUPS:high
