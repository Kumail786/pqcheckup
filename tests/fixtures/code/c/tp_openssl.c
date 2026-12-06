#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

void run(void) {
    RSA *r = RSA_generate_key(1024, RSA_F4, NULL, NULL); // expect: C-RSA-KEYGEN:critical
    EVP_PKEY *pk = EVP_RSA_gen(3072); // expect: C-RSA-KEYGEN:medium
    int n = RSA_public_encrypt(len, in, out, r, RSA_PKCS1_OAEP_PADDING); // expect: C-RSA-ENCRYPT:high
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // expect: C-EC-KEY:medium
    ECDSA_SIG *s = ECDSA_do_sign(dgst, dlen, ec); // expect: C-ECDSA-SIGN:medium
    int k = ECDH_compute_key(buf, sizeof(buf), peer, ec, NULL); // expect: C-ECDH-DH:high
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); // expect: C-EVP-PKEY-ID:high
    EVP_PKEY *dsa = EVP_PKEY_Q_keygen(NULL, NULL, "DSA"); // expect: C-EVP-PKEY-NAME:critical
    const EVP_MD *md = EVP_md5(); // expect: C-WEAK-HASH:medium
    const EVP_CIPHER *c = EVP_des_ede3_cbc(); // expect: C-WEAK-CIPHER:critical
    const EVP_CIPHER *e = EVP_aes_128_ecb(); // expect: C-ECB:high
    SSL_CTX_set_min_proto_version(sslctx, TLS1_VERSION); // expect: C-TLS-LEGACY:critical
    SSL_CTX_set1_groups_list(sslctx, "X25519:P-256"); // expect: C-TLS-GROUPS:high
}
