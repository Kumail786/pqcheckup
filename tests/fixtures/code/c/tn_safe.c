#include <openssl/evp.h>
#include <openssl/ssl.h>

/* RSA_generate_key(512, RSA_F4, NULL, NULL); */
// const EVP_MD *weak = EVP_md5();
void safe(SSL_CTX *ctx) {
    const EVP_MD *md = EVP_sha256();
    const EVP_CIPHER *c = EVP_aes_256_gcm();
    const char *desc = "DES_ecb_encrypt is legacy";
    const char *url = "https://example.com//EVP_md5";
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
}
