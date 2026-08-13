#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include "vault.h"

typedef struct {
    uint8_t key[VAULT_KEY_LEN];
    uint8_t salt[VAULT_SALT_LEN];
} crypto_key_t;

vault_status_t crypto_derive_key(crypto_key_t *k, const char *password, const uint8_t *salt, size_t salt_len);
vault_status_t crypto_generate_salt(uint8_t *salt, size_t salt_len);
vault_status_t crypto_encrypt(const crypto_key_t *key, const uint8_t *plaintext, size_t pt_len,
                              uint8_t *ciphertext, size_t *ct_len);
vault_status_t crypto_decrypt(const crypto_key_t *key, const uint8_t *ciphertext, size_t ct_len,
                              uint8_t *plaintext, size_t *pt_len);
vault_status_t crypto_sign_vault(const uint8_t *data, size_t len, uint8_t *sig, size_t *sig_len);
vault_status_t crypto_verify_vault(const uint8_t *data, size_t len, const uint8_t *sig, size_t sig_len);
vault_status_t crypto_init(void);
void crypto_shutdown(void);

#endif
