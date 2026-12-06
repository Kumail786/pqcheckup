#include <oqs/oqs.h>
#include <sodium.h>
#include <windows.h>
#include <bcrypt.h>
#include <CommonCrypto/CommonDigest.h>

void misc(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); // expect: C-LIBOQS:info
    OQS_KEM *old = OQS_KEM_new(OQS_KEM_alg_kyber_768); // expect: C-LIBOQS:low
    crypto_box_keypair(pk, sk); // expect: C-LIBSODIUM:high
    BCryptOpenAlgorithmProvider(&h, BCRYPT_RSA_ALGORITHM, NULL, 0); // expect: C-WINCNG:medium
    CC_MD5(data, len, out); // expect: C-WEAK-HASH:medium
    EVP_PKEY *mk = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); // expect: C-EVP-PKEY-NAME:info
    const char *u = "https://example.com//x"; const EVP_MD *s1 = EVP_sha1(); // expect: C-WEAK-HASH:medium
}
