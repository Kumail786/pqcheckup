# Code scanner rules

Post-Quantum Checkup's code scanner reads source code, config files, dependency manifests and key files, and
reports where a project uses cryptography that a quantum computer could break (RSA, elliptic
curves, Diffie-Hellman), cryptography that is broken already (MD5, SHA-1 signatures, DES, RC4,
ECB, old TLS) and where it already uses post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA).

All rules were written for Post-Quantum Checkup from library documentation. They live in
`pqcheckup/rules/code/<language>.toml` and `pqcheckup/rules/config/<config>.toml`. Key, certificate and
manifest findings come from built-in Python code (`pqcheckup/code/keys.py`, `manifests.py`) and are
listed at the end of this page.

## How a code rule runs

For every source file the scanner:

1. picks the language from the file extension and the context from the path (`tests/` is test
   code, `vendor/` is vendored, `*.min.js` is minified, and so on);
2. skips the file unless it contains at least one rule keyword (a cheap lower-case substring test);
3. blanks out comments and docstrings, keeping line numbers and string literals;
4. runs each rule's `patterns` and records the line of every match;
5. runs `extract` to pull values (such as a key size) out of the match, then applies every
   matching `when` override in order;
6. lowers confidence one level if none of the rule's `requires_any` patterns occurs in the file
   (for example the `import` of the library);
7. caps severity at `low` outside production code (`medium` for secrets);
8. drops duplicates of the same rule on the same line.

## Code rule format

```toml
schema_version = 1

[[rule]]
id = "PY-RSA-KEYGEN"                 # unique, upper case; prefix = language (PY, JS, JV, GO, ...)
title = "RSA key generation (pyca/cryptography)"
languages = ["python"]
category = "QV-UNK"                  # QV-KEX | QV-SIG | QV-UNK | WEAK | PQ | SYM | SECRET | HYGIENE
severity = "medium"                  # info | low | medium | high | critical
confidence = "high"                  # low | medium | high
algorithm = "RSA"                    # one of pqcheckup.constants.ALGORITHM_IDS
keywords = ["generate_private_key"]  # lower case; file must contain one of them
requires_any = ['asymmetric\.rsa\b'] # optional file-level evidence
patterns = ['\brsa\.generate_private_key\s{0,5}\((?P<args>[^)]{0,300})\)']
message = "Plain language for a non-expert. Placeholders like {key_size} use captures."
remediation = ["code.python.pyca_pq"] # ids from pqcheckup.constants.REMEDIATION_IDS (may be empty)
references = ["https://cryptography.io/..."]  # optional, https only

[[rule.extract]]                     # optional: pull a value out of the match
name = "key_size"
type = "int"                         # int | str
source = "args"                      # named group to search (default: the whole match)
patterns = ['key_size\s{0,3}=\s{0,3}(\d{3,5})']   # first pattern with a group(1) wins

[[rule.when]]                        # optional overrides, applied in order
condition = "key_size < 2048"
severity = "critical"
category = "WEAK"
message = "RSA-{key_size} is too small to be safe even today."
# also allowed: confidence, algorithm, title, remediation
```

`when` conditions use a small grammar that is parsed, never evaluated as code:

- `NAME < INT` (also `<=`, `>`, `>=`, `==`, `!=`)
- `NAME in ['a', 'b']` (case-insensitive)
- `NAME matches 'regex'`

`NAME` must be a named group of a pattern or an `extract` name. A condition on a value that was
not captured is false.

## Config rule format

Config rules work on parsed directives instead of raw text. Supported config types: `nginx`,
`apache`, `haproxy`, `ssh` (sshd_config, ssh_config, `*_config.d/*`, macOS `crypto.conf`),
`openssl` (openssl.cnf) and `terraform`.

```toml
[[rule]]
id = "CFG-NGINX-CURVE-NO-PQ"
kind = "config"
config_types = ["nginx"]
title = "nginx pins a classical-only key-exchange list"
category = "QV-KEX"
severity = "high"
confidence = "high"
algorithm = "X25519"
directive = "ssl_ecdh_curve"         # one name or a list; case-insensitive
check = "list_lacks_all"
split = '[:/,\s]{1,5}'
strip_chars = "?*"
ignore_values = ["auto"]
tokens = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
message = "..."
remediation = ["nginx.hybrid", "openssl.upgrade_35"]
```

| Check | Fires when | Needs |
|---|---|---|
| `list_lacks_all` | the split value contains none of `tokens` | `tokens`, `split` |
| `list_contains_any` | the split value contains any of `tokens` | `tokens`, `split` |
| `value_matches` | any `pattern` matches the value (or none does, with `negate = true`) | `pattern` |
| `int_lt` | the value is a number below `threshold` | `threshold` |
| `missing_in_block` | a Terraform resource of type `block` has none of the directives | `block` |

Optional keys: `arg0` (the first argument must be one of these, as in
`ssl_conf_command Groups ...`), `option` (use the word after this keyword, as in
`bind ... curves P-256`), `skip_prefixes` (ignore values starting with these, such as OpenSSH's
`+` and `-`), `block` (only directives inside this block, section or Terraform resource type),
`block_match` (for `missing_in_block`: attribute = regex preconditions, such as
`{ protocol = '(?i)^(?:HTTPS|TLS)$' }`) and `references`.

Values that are templates or variables (`{{ x }}`, `${x}`, `$x`, `var.x`, `local.x`) are not judged.

## Regex rules (enforced by the loader)

Every pattern is checked when the rules load, and a bad rule stops the scanner with a
`RuleError` that lists every problem:

- only bounded repetition: write `\s{0,5}` and `[^)]{0,300}`, never `*`, `+` or `{n,}`;
- no bound above 5000, no backreferences, no pattern longer than 2000 characters;
- a repeated group may contain repetition only if the group repeats at most 10 times;
- unknown keys, unknown algorithms or remediation ids, duplicate ids, placeholders that are not
  captured and non-https references are errors.

Write patterns as TOML literal strings (`'...'`, or `'''...'''` when they contain quotes).

## How to add a rule

1. Pick the file in `pqcheckup/rules/code/` (or `config/`) and a new id with the right prefix.
2. Write the rule from the library's own documentation. Do not copy rules from Semgrep, CodeQL or
   any other scanner.
3. Add at least one true-positive line to `tests/fixtures/code/<language>/tp_*.<ext>` with a
   trailing `expect: RULE-ID:severity` comment, add a `[[expect]]` entry (file, line, rule,
   severity) to that folder's `expect.toml`, and add any pitfall (a comment, a look-alike name)
   to a `tn_*` file with a `[[negative]]` entry. Config rules go in `tests/fixtures/code/config/`.
4. Run `python -m pqcheckup.code.ruledoc --write` to refresh the table below, then
   `pytest tests/code`. The tests need 100% recall and at least 90% precision per language, and
   no finding at medium or high confidence in `tn_*` files.

## Rule list

<!-- BEGIN RULE TABLE (generated by `python -m pqcheckup.code.ruledoc --write`) -->

| Rule set | Rules |
|---|---|
| Python | 28 |
| JavaScript / TypeScript | 22 |
| Java / Kotlin | 17 |
| Go | 16 |
| C# / .NET | 13 |
| PHP | 9 |
| Ruby | 9 |
| Rust | 10 |
| C / C++ / Objective-C | 16 |
| Swift | 9 |
| Config files | 31 |
| Built-in (keys, certificates, manifests) | 13 |

### Python

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `PY-RSA-KEYGEN` | RSA key generation (pyca/cryptography) | QV-UNK | medium | RSA |
| `PY-RSA-ENCRYPT` | RSA encryption (pyca/cryptography) | QV-KEX | high | RSA |
| `PY-RSA-SIGN` | RSA signature (pyca/cryptography) | QV-SIG | medium | RSA |
| `PY-EC-KEYGEN` | Elliptic-curve key generation (pyca/cryptography) | QV-UNK | medium | ECDSA |
| `PY-ECDSA-SIGN` | ECDSA signature (pyca/cryptography) | QV-SIG | medium | ECDSA |
| `PY-ECDH` | ECDH key agreement (pyca/cryptography) | QV-KEX | high | ECDH |
| `PY-X25519` | X25519/X448 key agreement (pyca/cryptography) | QV-KEX | high | X25519 |
| `PY-ED25519` | Ed25519/Ed448 signature key (pyca/cryptography) | QV-SIG | medium | Ed25519 |
| `PY-DH` | Finite-field Diffie-Hellman (pyca/cryptography) | QV-KEX | high | DH |
| `PY-DSA` | DSA key generation | WEAK | critical | DSA |
| `PY-HASHLIB-WEAK` | Weak hash (MD5/SHA-1) via hashlib | WEAK | medium | MD5 |
| `PY-PYCA-WEAK-HASH` | Weak hash (MD5/SHA-1) in pyca/cryptography | WEAK | medium | SHA-1 |
| `PY-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC4, Blowfish) | WEAK | critical | 3DES |
| `PY-ECB` | ECB block-cipher mode | WEAK | high | AES-ECB |
| `PY-JWT-RS256` | JWT signed with an RSA algorithm (RS256/PS256 family) | QV-SIG | medium | RSA |
| `PY-JWT-ES256` | JWT signed with an elliptic-curve algorithm (ES256/EdDSA family) | QV-SIG | medium | ECDSA |
| `PY-JWT-NONE` | JWT with the 'none' algorithm (no signature) | WEAK | critical | JWT-none |
| `PY-SSL-LEGACY` | Legacy TLS/SSL version enabled (ssl module) | WEAK | critical | TLS1.0 |
| `PY-SSL-GROUPS` | TLS key-exchange groups pinned (ssl module) | QV-KEX | high | ECDH |
| `PY-PYCRYPTODOME-RSA` | RSA key generation or import (PyCryptodome) | QV-UNK | medium | RSA |
| `PY-PYCRYPTODOME-RSA-ENCRYPT` | RSA encryption (PyCryptodome PKCS1_OAEP / PKCS1_v1_5) | QV-KEX | high | RSA |
| `PY-PYCRYPTODOME-ECC` | Elliptic-curve key generation (PyCryptodome) | QV-UNK | medium | ECDSA |
| `PY-RSA-PKG` | RSA key generation (python-rsa) | QV-UNK | medium | RSA |
| `PY-ECDSA-PKG` | ECDSA key generation (python-ecdsa) | QV-SIG | medium | ECDSA |
| `PY-PARAMIKO-KEY` | SSH key generation or loading (paramiko) | QV-SIG | medium | RSA |
| `PY-PQ-MLKEM` | ML-KEM (post-quantum key encapsulation) | PQ | info | ML-KEM-768 |
| `PY-PQ-MLDSA` | ML-DSA / SLH-DSA (post-quantum signatures) | PQ | info | ML-DSA-65 |
| `PY-PQ-PRESTANDARD` | Pre-standard post-quantum algorithm (Kyber/Dilithium/SPHINCS+) | PQ | low | Kyber-prestandard |

### JavaScript / TypeScript

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `JS-NODE-RSA-KEYGEN` | RSA key generation (node:crypto) | QV-UNK | medium | RSA |
| `JS-NODE-KEYGEN` | Elliptic-curve, EdDSA, X25519, DH or DSA key generation (node:crypto) | QV-UNK | medium | ECDSA |
| `JS-NODE-RSA-ENCRYPT` | RSA encryption (node:crypto publicEncrypt/privateDecrypt) | QV-KEX | high | RSA |
| `JS-RSA-NO-PADDING` | RSA without padding | WEAK | critical | RSA |
| `JS-NODE-ECDH` | ECDH key agreement (node:crypto createECDH) | QV-KEX | high | ECDH |
| `JS-NODE-DH` | Finite-field Diffie-Hellman (node:crypto) | QV-KEX | high | DH |
| `JS-NODE-SIGN` | Digital signature (node:crypto createSign/createVerify) | QV-SIG | medium | UNKNOWN-ASYM |
| `JS-NODE-WEAK-HASH` | Weak hash (MD5/SHA-1) via node:crypto | WEAK | medium | MD5 |
| `JS-NODE-WEAK-HMAC` | HMAC with MD5 or SHA-1 via node:crypto | WEAK | low | HMAC-SHA1 |
| `JS-NODE-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC4, Blowfish) via node:crypto | WEAK | critical | DES |
| `JS-NODE-ECB` | ECB block-cipher mode via node:crypto | WEAK | high | AES-ECB |
| `JS-TLS-LEGACY` | Legacy TLS/SSL version enabled (tls/https) | WEAK | critical | TLS1.0 |
| `JS-TLS-ECDH-CURVE` | TLS key-exchange groups pinned (ecdhCurve) | QV-KEX | high | ECDH |
| `JS-WEBCRYPTO` | WebCrypto RSA / elliptic-curve algorithm | QV-SIG | medium | RSA |
| `JS-JWT-RS256` | JWT signed with an RSA algorithm (RS256/PS256 family) | QV-SIG | medium | RSA |
| `JS-JWT-ES256` | JWT signed with an elliptic-curve algorithm (ES256/EdDSA family) | QV-SIG | medium | ECDSA |
| `JS-JWT-NONE` | JWT with the 'none' algorithm (no signature) | WEAK | critical | JWT-none |
| `JS-FORGE-RSA` | RSA key generation (node-forge / node-rsa) | QV-UNK | medium | RSA |
| `JS-CURVE-LIBS` | Elliptic-curve / Curve25519 library key pair (elliptic, tweetnacl, libsodium) | QV-UNK | medium | ECDSA |
| `JS-WEB3-SECP256K1` | Ethereum wallet signing (secp256k1) | QV-SIG | medium | secp256k1 |
| `JS-PQ` | Post-quantum algorithm (ML-KEM / ML-DSA / SLH-DSA) | PQ | info | ML-KEM-768 |
| `JS-PQ-PRESTANDARD` | Pre-standard post-quantum library (Kyber/Dilithium) | PQ | low | Kyber-prestandard |

### Java / Kotlin

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `JV-KPG-RSA` | RSA key generation (KeyPairGenerator) | QV-UNK | medium | RSA |
| `JV-KPG` | Elliptic-curve, EdDSA, XDH, DH or DSA key generation (KeyPairGenerator) | QV-UNK | medium | ECDSA |
| `JV-CIPHER-RSA` | RSA encryption (Cipher) | QV-KEX | high | RSA |
| `JV-CIPHER-ECB` | ECB block-cipher mode (Cipher) | WEAK | high | AES-ECB |
| `JV-CIPHER-WEAK` | Broken cipher (DES, 3DES, RC4, RC2, Blowfish) | WEAK | critical | DES |
| `JV-SIGNATURE` | RSA / ECDSA / EdDSA signature (Signature) | QV-SIG | medium | RSA |
| `JV-KEYAGREEMENT` | ECDH / XDH / DH key agreement (KeyAgreement) | QV-KEX | high | ECDH |
| `JV-MESSAGEDIGEST-WEAK` | Weak hash (MD5/SHA-1) via MessageDigest | WEAK | medium | MD5 |
| `JV-MAC-WEAK` | HMAC with MD5 or SHA-1 (Mac) | WEAK | low | HMAC-SHA1 |
| `JV-TLS-LEGACY` | Legacy TLS/SSL version enabled (SSLContext / setEnabledProtocols) | WEAK | critical | TLS1.0 |
| `JV-TLS-NAMEDGROUPS` | TLS named groups pinned (setNamedGroups / jdk.tls.namedGroups) | QV-KEX | high | ECDH |
| `JV-PQ` | Post-quantum algorithm (ML-KEM / ML-DSA / SLH-DSA) | PQ | info | ML-KEM-768 |
| `JV-PQ-PRESTANDARD` | Pre-standard post-quantum algorithm (Kyber/Dilithium/SPHINCS+) | PQ | low | Kyber-prestandard |
| `JV-JWT-RS256` | JWT signed with an RSA algorithm (RS256/PS256 family) | QV-SIG | medium | RSA |
| `JV-JWT-ES256` | JWT signed with an elliptic-curve algorithm (ES256/EdDSA family) | QV-SIG | medium | ECDSA |
| `JV-JWT-NONE` | JWT with the 'none' algorithm (no signature) | WEAK | critical | JWT-none |
| `JV-BC-LIGHTWEIGHT` | BouncyCastle lightweight RSA / EC / DH engine | QV-UNK | medium | RSA |

### Go

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `GO-RSA-KEYGEN` | RSA key generation (crypto/rsa) | QV-UNK | medium | RSA |
| `GO-RSA-ENCRYPT` | RSA encryption (crypto/rsa) | QV-KEX | high | RSA |
| `GO-RSA-SIGN` | RSA signature (crypto/rsa) | QV-SIG | medium | RSA |
| `GO-ECDSA` | ECDSA key generation or signature (crypto/ecdsa) | QV-SIG | medium | ECDSA |
| `GO-ECDH` | ECDH / X25519 key agreement (crypto/ecdh, x/crypto/curve25519) | QV-KEX | high | ECDH |
| `GO-ED25519` | Ed25519 signature key (crypto/ed25519) | QV-SIG | medium | Ed25519 |
| `GO-DSA` | DSA (crypto/dsa, deprecated) | WEAK | critical | DSA |
| `GO-WEAK-HASH` | Weak hash (MD5/SHA-1) | WEAK | medium | MD5 |
| `GO-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC4, Blowfish) | WEAK | critical | DES |
| `GO-TLS-LEGACY` | Legacy TLS version allowed (crypto/tls MinVersion) | WEAK | critical | TLS1.0 |
| `GO-TLS-CURVES` | TLS CurvePreferences without a post-quantum group | QV-KEX | high | ECDH |
| `GO-TLS-GODEBUG` | Hybrid post-quantum TLS turned off (GODEBUG tlsmlkem=0 / tlskyber=0) | QV-KEX | high | ECDH |
| `GO-SSH-ALGORITHMS` | Weak or classical-only SSH algorithms (x/crypto/ssh) | WEAK | high | SHA-1 |
| `GO-PQ` | Post-quantum algorithm (crypto/mlkem, circl) | PQ | info | ML-KEM-768 |
| `GO-PQ-PRESTANDARD` | Pre-standard post-quantum algorithm (Kyber / Dilithium / X25519Kyber768Draft00) | PQ | low | Kyber-prestandard |
| `GO-JWT` | JWT signed with an RSA or elliptic-curve algorithm (golang-jwt) | QV-SIG | medium | RSA |

### C# / .NET

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `CS-RSA-CREATE` | RSA key creation (.NET) | QV-UNK | medium | RSA |
| `CS-RSA-ENCRYPT` | RSA encryption (.NET) | QV-KEX | high | RSA |
| `CS-RSA-SIGN` | RSA signature (.NET) | QV-SIG | medium | RSA |
| `CS-ECDSA` | ECDSA key creation (.NET) | QV-SIG | medium | ECDSA |
| `CS-ECDH` | ECDH key agreement (.NET) | QV-KEX | high | ECDH |
| `CS-DSA` | DSA (.NET) | WEAK | critical | DSA |
| `CS-WEAK-HASH` | Weak hash (MD5/SHA-1) (.NET) | WEAK | medium | MD5 |
| `CS-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC2) (.NET) | WEAK | critical | DES |
| `CS-ECB` | ECB block-cipher mode (.NET) | WEAK | high | AES-ECB |
| `CS-TLS-LEGACY` | Legacy TLS/SSL version enabled (.NET SslProtocols) | WEAK | critical | TLS1.0 |
| `CS-JWT` | JWT signed with an RSA or elliptic-curve algorithm (.NET) | QV-SIG | medium | RSA |
| `CS-BC` | BouncyCastle .NET classical key generator | QV-UNK | medium | RSA |
| `CS-PQ` | Post-quantum algorithm (.NET MLKem / MLDsa / SlhDsa) | PQ | info | ML-KEM-768 |

### PHP

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `PHP-OPENSSL-PKEY-NEW` | Key generation (openssl_pkey_new) | QV-UNK | medium | RSA |
| `PHP-OPENSSL-ENCRYPT` | RSA encryption (openssl_public_encrypt / openssl_seal) | QV-KEX | high | RSA |
| `PHP-OPENSSL-SIGN` | Signature (openssl_sign / openssl_verify) | QV-SIG | medium | RSA |
| `PHP-WEAK-HASH` | Weak hash (MD5/SHA-1) | WEAK | medium | MD5 |
| `PHP-WEAK-CIPHER` | Broken cipher or ECB mode (openssl_encrypt / mcrypt) | WEAK | critical | DES |
| `PHP-PHPSECLIB` | RSA / EC keys (phpseclib) | QV-UNK | medium | RSA |
| `PHP-JWT` | JWT signed with an RSA or elliptic-curve algorithm (firebase/php-jwt, lcobucci/jwt) | QV-SIG | medium | RSA |
| `PHP-SODIUM` | Curve25519 key exchange or Ed25519 signature (libsodium) | QV-KEX | high | X25519 |
| `PHP-TLS-LEGACY` | Legacy TLS/SSL version enabled (stream context) | WEAK | critical | TLS1.0 |

### Ruby

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `RB-RSA` | RSA key generation (OpenSSL::PKey::RSA) | QV-UNK | medium | RSA |
| `RB-RSA-ENCRYPT` | RSA encryption (OpenSSL::PKey::RSA) | QV-KEX | high | RSA |
| `RB-EC` | Elliptic-curve key generation (OpenSSL::PKey::EC) | QV-UNK | medium | ECDSA |
| `RB-DSA-DH` | DSA or Diffie-Hellman (OpenSSL::PKey::DSA / DH) | QV-KEX | high | DH |
| `RB-WEAK-HASH` | Weak hash (MD5/SHA-1) | WEAK | medium | MD5 |
| `RB-WEAK-CIPHER` | Broken cipher or ECB mode (OpenSSL::Cipher) | WEAK | critical | DES |
| `RB-TLS-LEGACY` | Legacy TLS/SSL version enabled (OpenSSL::SSL) | WEAK | critical | TLS1.0 |
| `RB-TLS-GROUPS` | TLS key-exchange groups pinned (ecdh_curves / groups) | QV-KEX | high | ECDH |
| `RB-JWT` | JWT signed with an RSA or elliptic-curve algorithm (ruby-jwt) | QV-SIG | medium | RSA |

### Rust

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `RS-RSA-KEYGEN` | RSA key generation (rsa crate / openssl crate) | QV-UNK | medium | RSA |
| `RS-RSA-USE` | RSA encryption or signature (rsa crate) | QV-KEX | high | RSA |
| `RS-ECDSA` | ECDSA / secp256k1 signing key (RustCrypto p256/p384/k256) | QV-SIG | medium | ECDSA |
| `RS-ECDH-X25519` | ECDH / X25519 key agreement (x25519-dalek, p256::ecdh, ring::agreement) | QV-KEX | high | X25519 |
| `RS-ED25519` | Ed25519 signing key (ed25519-dalek / ring) | QV-SIG | medium | Ed25519 |
| `RS-WEAK-HASH` | Weak hash (MD5/SHA-1) | WEAK | medium | MD5 |
| `RS-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC4, Blowfish) | WEAK | critical | DES |
| `RS-RUSTLS-KX` | rustls key-exchange groups without a post-quantum group | QV-KEX | high | ECDH |
| `RS-PQ` | Post-quantum algorithm (ml-kem / ml-dsa / slh-dsa / oqs crates) | PQ | info | ML-KEM-768 |
| `RS-PQ-PRESTANDARD` | Pre-standard post-quantum algorithm (Kyber/Dilithium crates) | PQ | low | Kyber-prestandard |

### C / C++ / Objective-C

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `C-RSA-KEYGEN` | RSA key generation (OpenSSL) | QV-UNK | medium | RSA |
| `C-RSA-ENCRYPT` | RSA encryption (OpenSSL RSA_public_encrypt / EVP_PKEY_encrypt) | QV-KEX | high | RSA |
| `C-RSA-SIGN` | RSA signature (OpenSSL RSA_sign) | QV-SIG | medium | RSA |
| `C-EC-KEY` | Elliptic-curve key creation (OpenSSL) | QV-UNK | medium | ECDSA |
| `C-ECDSA-SIGN` | ECDSA signature (OpenSSL ECDSA_sign / ECDSA_do_sign) | QV-SIG | medium | ECDSA |
| `C-ECDH-DH` | ECDH / DH key agreement (OpenSSL) | QV-KEX | high | ECDH |
| `C-EVP-PKEY-ID` | Classical public-key algorithm selected by ID (EVP_PKEY_*) | QV-UNK | medium | RSA |
| `C-EVP-PKEY-NAME` | Public-key algorithm selected by name (OpenSSL 3 EVP_PKEY_CTX_new_from_name / EVP_PKEY_Q_keygen) | QV-UNK | medium | RSA |
| `C-WEAK-HASH` | Weak hash (MD5/SHA-1/MD4) via OpenSSL or CommonCrypto | WEAK | medium | MD5 |
| `C-WEAK-CIPHER` | Broken cipher (DES, 3DES, RC4, RC2, Blowfish) | WEAK | critical | DES |
| `C-ECB` | ECB block-cipher mode | WEAK | high | AES-ECB |
| `C-TLS-LEGACY` | Legacy TLS/SSL version allowed (OpenSSL) | WEAK | critical | TLS1.0 |
| `C-TLS-GROUPS` | TLS key-exchange groups pinned without a post-quantum group (OpenSSL) | QV-KEX | high | ECDH |
| `C-LIBOQS` | liboqs post-quantum algorithm | PQ | info | ML-KEM-768 |
| `C-LIBSODIUM` | Curve25519 key exchange or Ed25519 signature (libsodium) | QV-KEX | high | X25519 |
| `C-WINCNG` | Classical public-key algorithm (Windows CNG) | QV-UNK | medium | RSA |

### Swift

| ID | Title | Category | Severity | Algorithm |
|---|---|---|---|---|
| `SW-CRYPTOKIT-SIGN` | Classical signature key (CryptoKit P256/P384/P521/Curve25519 Signing) | QV-SIG | medium | ECDSA |
| `SW-CRYPTOKIT-KEX` | Classical key agreement (CryptoKit P256/P384/P521/Curve25519 KeyAgreement) | QV-KEX | high | ECDH |
| `SW-HPKE-CLASSICAL` | HPKE with a classical ciphersuite (CryptoKit) | QV-KEX | high | ECDH |
| `SW-SECKEY` | RSA / EC key generation (Security.framework SecKeyCreateRandomKey) | QV-UNK | medium | RSA |
| `SW-SECKEY-ALGO` | RSA / ECDSA / ECDH operation (SecKeyAlgorithm) | QV-SIG | medium | RSA |
| `SW-WEAK-HASH` | Weak hash (Insecure.MD5 / Insecure.SHA1 / CC_MD5) | WEAK | medium | MD5 |
| `SW-WEAK-CIPHER` | Broken cipher or ECB mode (CommonCrypto from Swift) | WEAK | critical | DES |
| `SW-TLS-LEGACY` | Legacy TLS version allowed (URLSession / Network.framework) | WEAK | critical | TLS1.0 |
| `SW-PQ` | Post-quantum algorithm (CryptoKit MLKEM / MLDSA / X-Wing) | PQ | info | ML-KEM-768 |

### Config files

| ID | Config | Title | Category | Severity | Check |
|---|---|---|---|---|---|
| `CFG-NGINX-CURVE-NO-PQ` | nginx | nginx pins a classical-only key-exchange list | QV-KEX | high | list_lacks_all |
| `CFG-NGINX-GROUPS-NO-PQ` | nginx | nginx ssl_conf_command sets classical-only groups | QV-KEX | high | list_lacks_all |
| `CFG-NGINX-LEGACY-PROTOCOL` | nginx | nginx enables legacy TLS/SSL versions | WEAK | high | list_contains_any |
| `CFG-NGINX-WEAK-CIPHERS` | nginx | nginx allows broken cipher suites | WEAK | high | value_matches |
| `CFG-APACHE-GROUPS-NO-PQ` | apache | Apache sets classical-only TLS groups | QV-KEX | high | list_lacks_all |
| `CFG-APACHE-LEGACY-PROTOCOL` | apache | Apache enables legacy TLS/SSL versions | WEAK | high | value_matches |
| `CFG-APACHE-WEAK-CIPHERS` | apache | Apache allows broken cipher suites | WEAK | high | value_matches |
| `CFG-HAPROXY-BIND-CURVES-NO-PQ` | haproxy | HAProxy bind line pins classical-only curves | QV-KEX | high | list_lacks_all |
| `CFG-HAPROXY-CURVES-NO-PQ` | haproxy | HAProxy pins classical-only key-exchange curves | QV-KEX | high | list_lacks_all |
| `CFG-HAPROXY-LEGACY-PROTOCOL` | haproxy | HAProxy allows legacy TLS/SSL versions | WEAK | high | value_matches |
| `CFG-HAPROXY-WEAK-CIPHERS` | haproxy | HAProxy allows broken cipher suites | WEAK | high | value_matches |
| `CFG-SSH-DSS` | ssh | SSH accepts DSA (ssh-dss) keys | WEAK | critical | list_contains_any |
| `CFG-SSH-HOSTKEY-DSA-FILE` | ssh | SSH server uses a DSA host key | WEAK | critical | value_matches |
| `CFG-SSH-KEX-CLASSICAL-FIRST` | ssh | SSH prefers classical key exchange over post-quantum | QV-KEX | medium | value_matches |
| `CFG-SSH-KEX-NO-PQ` | ssh | SSH key exchange list without a post-quantum method | QV-KEX | high | list_lacks_all |
| `CFG-SSH-KEX-PQ-REMOVED` | ssh | SSH config removes post-quantum key exchange | QV-KEX | high | value_matches |
| `CFG-SSH-RSA-SHA1` | ssh | SSH accepts ssh-rsa (RSA with SHA-1) signatures | WEAK | high | list_contains_any |
| `CFG-SSH-WEAK-CIPHERS` | ssh | SSH enables broken ciphers | WEAK | high | list_contains_any |
| `CFG-SSH-WEAK-KEX` | ssh | SSH enables SHA-1 or small-group Diffie-Hellman key exchange | WEAK | high | list_contains_any |
| `CFG-SSH-WEAK-MACS` | ssh | SSH enables MD5 or truncated MACs | WEAK | medium | list_contains_any |
| `CFG-OPENSSL-GROUPS-NO-PQ` | openssl | openssl.cnf sets classical-only TLS groups | QV-KEX | high | list_lacks_all |
| `CFG-OPENSSL-MINPROTOCOL` | openssl | openssl.cnf allows legacy TLS/SSL versions | WEAK | high | value_matches |
| `CFG-OPENSSL-REQ-WEAK` | openssl | openssl.cnf creates RSA keys smaller than 2048 bits | WEAK | critical | int_lt |
| `CFG-OPENSSL-REQ-WEAK-MD` | openssl | openssl.cnf signs with MD5 or SHA-1 | WEAK | critical | value_matches |
| `CFG-OPENSSL-SECLEVEL-LOW` | openssl | openssl.cnf lowers the security level | WEAK | high | value_matches |
| `CFG-TF-ALB-DEFAULT-POLICY` | terraform | Load balancer TLS listener uses the 2016 default security policy | QV-KEX | high | missing_in_block |
| `CFG-TF-ALB-NO-PQ` | terraform | Load balancer listener security policy without post-quantum key exchange | QV-KEX | high | value_matches |
| `CFG-TF-APIGW-DEFAULT-POLICY` | terraform | API Gateway domain uses the default security policy | QV-KEX | medium | missing_in_block |
| `CFG-TF-APIGW-NO-PQ` | terraform | API Gateway domain security policy without post-quantum key exchange | QV-KEX | high | value_matches |
| `CFG-TF-CLOUDFRONT-OLD-TLS` | terraform | CloudFront allows legacy TLS versions | WEAK | high | value_matches |
| `CFG-TF-TLS-KEY-RSA-SMALL` | terraform | tls_private_key creates an RSA key smaller than 2048 bits | WEAK | critical | int_lt |

### Built-in rules

| ID | Title |
|---|---|
| `KEY-PRIVATE-COMMITTED` | Private key committed to the repository |
| `KEY-PRIVATE-ENCRYPTED` | Encrypted private key committed to the repository |
| `KEYSTORE-PRESENT` | Keystore committed to the repository |
| `KEY-WEAK` | Weak key (RSA under 2048 bits, or DSA) |
| `KEY-QV` | Quantum-vulnerable key |
| `KEY-PQ` | Post-quantum key |
| `CERT-FILE-WEAK` | Weak certificate (SHA-1/MD5 signature or small RSA key) |
| `CERT-FILE-QV-SIG` | Certificate with a quantum-vulnerable signature |
| `DEP-QV` | Dependency provides quantum-vulnerable algorithms |
| `DEP-WEAK` | Dependency provides weak or broken algorithms |
| `DEP-PQ` | Dependency provides post-quantum algorithms |
| `DEP-PYCA-PRE-PQ` | cryptography older than 47 (no ML-KEM / ML-DSA) |
| `TOOLCHAIN-GO-PRE-124` | Go version below 1.24 (no crypto/mlkem, no default hybrid TLS) |

<!-- END RULE TABLE -->
