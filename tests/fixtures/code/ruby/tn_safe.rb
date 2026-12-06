# OpenSSL::PKey::RSA.new(512)
=begin
Digest::MD5.hexdigest(data)
=end
require "openssl"
digest = Digest::SHA256.hexdigest(data)
cipher = OpenSSL::Cipher.new("aes-256-gcm")
ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
description = "Digest::MD5 is legacy"
url = "https://example.com/#not-a-comment"
