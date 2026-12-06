<?php
// $h = md5($password);
# openssl_pkey_new(["private_key_bits" => 512]);
/* sha1($x) */
$h = hash('sha256', $data);
$hash = password_hash($pw, PASSWORD_DEFAULT);
$c = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
$obj->md5($x);
$description = "md5 is described here";
#[Attribute]
class Marker {}
