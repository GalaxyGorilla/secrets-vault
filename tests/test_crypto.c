#include "crypto.h"
#include "utils.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sodium.h>

int main(void)
{
    log_set_level(LOG_INFO);
    printf("=== Crypto Tests ===\n");

    vault_status_t st = crypto_init();
    assert(st == VAULT_OK);
    printf("[PASS] crypto_init\n");

    uint8_t salt[VAULT_SALT_LEN];
    st = crypto_generate_salt(salt, sizeof(salt));
    assert(st == VAULT_OK);
    printf("[PASS] crypto_generate_salt (%d bytes)\n", VAULT_SALT_LEN);

    crypto_key_t key;
    st = crypto_derive_key(&key, "test_password_123", salt, sizeof(salt));
    assert(st == VAULT_OK);
    printf("[PASS] crypto_derive_key (Argon2id)\n");

    const char *plaintext = "This is a secret message for testing!";
    size_t pt_len = strlen(plaintext);

    uint8_t ciphertext[256];
    size_t ct_len = sizeof(ciphertext);

    st = crypto_encrypt(&key, (const uint8_t *)plaintext, pt_len,
                        ciphertext, &ct_len);
    assert(st == VAULT_OK);
    assert(ct_len > pt_len);
    printf("[PASS] crypto_encrypt (%zu -> %zu bytes, XChaCha20-Poly1305)\n",
           pt_len, ct_len);

    uint8_t decrypted[256];
    size_t dec_len = sizeof(decrypted);

    st = crypto_decrypt(&key, ciphertext, ct_len, decrypted, &dec_len);
    assert(st == VAULT_OK);
    assert(dec_len == pt_len);
    assert(memcmp(plaintext, decrypted, pt_len) == 0);
    printf("[PASS] crypto_decrypt (verified plaintext match)\n");

    uint8_t sig[512];
    size_t sig_len = sizeof(sig);
    st = crypto_sign_vault((const uint8_t *)plaintext, pt_len, sig, &sig_len);
    assert(st == VAULT_OK);
    printf("[PASS] crypto_sign_vault (RSA, %zu bytes)\n", sig_len);

    st = crypto_verify_vault((const uint8_t *)plaintext, pt_len, sig, sig_len);
    assert(st == VAULT_OK);
    printf("[PASS] crypto_verify_vault (signature valid)\n");

    const char *tampered = "This is a DIFFERENT message!";
    st = crypto_verify_vault((const uint8_t *)tampered, strlen(tampered),
                             sig, sig_len);
    assert(st == VAULT_ERR_AUTH);
    printf("[PASS] crypto_verify_vault (tamper detected)\n");

    crypto_key_t wrong_key;
    st = crypto_derive_key(&wrong_key, "wrong_password", salt, sizeof(salt));
    assert(st == VAULT_OK);
    st = crypto_decrypt(&wrong_key, ciphertext, ct_len, decrypted, &dec_len);
    assert(st == VAULT_ERR_AUTH);
    printf("[PASS] crypto_decrypt (wrong key rejected)\n");

    crypto_shutdown();
    printf("\nAll crypto tests passed!\n");
    return 0;
}
