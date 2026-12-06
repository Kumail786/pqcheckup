<?php
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;

$private = RSA::createKey(1024); // expect: PHP-PHPSECLIB:critical
$ec = EC::createKey('Ed25519'); // expect: PHP-PHPSECLIB:medium
