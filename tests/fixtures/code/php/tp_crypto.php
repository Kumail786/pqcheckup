<?php
use Firebase\JWT\JWT;

$res = openssl_pkey_new(["private_key_bits" => 1024, "private_key_type" => OPENSSL_KEYTYPE_RSA]); // expect: PHP-OPENSSL-PKEY-NEW:critical
$ec = openssl_pkey_new(["curve_name" => "prime256v1", "private_key_type" => OPENSSL_KEYTYPE_EC]); // expect: PHP-OPENSSL-PKEY-NEW:medium
openssl_public_encrypt($data, $encrypted, $pub, OPENSSL_PKCS1_OAEP_PADDING); // expect: PHP-OPENSSL-ENCRYPT:high
openssl_sign($data, $sig, $priv, OPENSSL_ALGO_SHA1); // expect: PHP-OPENSSL-SIGN:critical
$h = md5($password); // expect: PHP-WEAK-HASH:medium
$h2 = hash('sha1', $data); // expect: PHP-WEAK-HASH:medium
$c = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv); // expect: PHP-WEAK-CIPHER:critical
$jwt = JWT::encode($payload, $privateKey, 'RS256'); // expect: PHP-JWT:medium
$kp = sodium_crypto_box_keypair(); // expect: PHP-SODIUM:high
$ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT]]); // expect: PHP-TLS-LEGACY:critical
