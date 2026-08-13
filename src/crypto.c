#include "crypto.h"
#include "utils.h"

#include <sodium.h>
#include <gcrypt.h>
#include <string.h>

static gcry_sexp_t signing_keypair = NULL;

vault_status_t crypto_init(void)
{
    if (sodium_init() < 0) {
        log_msg(LOG_ERROR, "libsodium initialization failed");
        return VAULT_ERR_CRYPTO;
    }

    if (!gcry_check_version(GCRYPT_VERSION)) {
        log_msg(LOG_ERROR, "libgcrypt version mismatch");
        return VAULT_ERR_CRYPTO;
    }
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    log_msg(LOG_DEBUG, "crypto subsystem initialized (sodium=%s, gcrypt=%s)",
            sodium_version_string(), GCRYPT_VERSION);
    return VAULT_OK;
}

void crypto_shutdown(void)
{
    if (signing_keypair) {
        gcry_sexp_release(signing_keypair);
        signing_keypair = NULL;
    }
}

vault_status_t crypto_generate_salt(uint8_t *salt, size_t salt_len)
{
    if (!salt || salt_len == 0)
        return VAULT_ERR_INVALID_ARGS;
    randombytes_buf(salt, salt_len);
    return VAULT_OK;
}

vault_status_t crypto_derive_key(crypto_key_t *k, const char *password,
                                 const uint8_t *salt, size_t salt_len)
{
    if (!k || !password || !salt || salt_len == 0)
        return VAULT_ERR_INVALID_ARGS;

    if (crypto_pwhash(k->key, sizeof(k->key),
                      password, strlen(password),
                      salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        log_msg(LOG_ERROR, "Argon2id key derivation failed (out of memory?)");
        return VAULT_ERR_CRYPTO;
    }

    memcpy(k->salt, salt, salt_len < VAULT_SALT_LEN ? salt_len : VAULT_SALT_LEN);
    log_msg(LOG_DEBUG, "derived %d-byte key via Argon2id", VAULT_KEY_LEN);
    return VAULT_OK;
}

vault_status_t crypto_encrypt(const crypto_key_t *key,
                              const uint8_t *plaintext, size_t pt_len,
                              uint8_t *ciphertext, size_t *ct_len)
{
    if (!key || !plaintext || !ciphertext || !ct_len)
        return VAULT_ERR_INVALID_ARGS;

    uint8_t nonce[VAULT_NONCE_LEN];
    randombytes_buf(nonce, sizeof(nonce));

    size_t needed = sizeof(nonce) + pt_len + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (*ct_len < needed) {
        *ct_len = needed;
        return VAULT_ERR_CRYPTO;
    }

    memcpy(ciphertext, nonce, sizeof(nonce));

    unsigned long long actual_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            ciphertext + sizeof(nonce), &actual_len,
            plaintext, (unsigned long long)pt_len,
            NULL, 0,
            NULL,
            nonce, key->key) != 0) {
        log_msg(LOG_ERROR, "XChaCha20-Poly1305 encryption failed");
        return VAULT_ERR_CRYPTO;
    }

    *ct_len = (size_t)actual_len + sizeof(nonce);
    log_msg(LOG_DEBUG, "encrypted %zu bytes -> %zu bytes", pt_len, *ct_len);
    return VAULT_OK;
}

vault_status_t crypto_decrypt(const crypto_key_t *key,
                              const uint8_t *ciphertext, size_t ct_len,
                              uint8_t *plaintext, size_t *pt_len)
{
    if (!key || !ciphertext || !plaintext || !pt_len)
        return VAULT_ERR_INVALID_ARGS;

    if (ct_len < VAULT_NONCE_LEN)
        return VAULT_ERR_CRYPTO;

    const uint8_t *nonce = ciphertext;
    const uint8_t *sealed = ciphertext + VAULT_NONCE_LEN;
    size_t sealed_len = ct_len - VAULT_NONCE_LEN;

    if (*pt_len < sealed_len) {
        *pt_len = sealed_len;
        return VAULT_ERR_CRYPTO;
    }

    unsigned long long actual_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plaintext, &actual_len,
            NULL,
            sealed, (unsigned long long)sealed_len,
            NULL, 0,
            nonce, key->key) != 0) {
        log_msg(LOG_ERROR, "XChaCha20-Poly1305 decryption failed (wrong key or tampered data)");
        return VAULT_ERR_AUTH;
    }

    *pt_len = (size_t)actual_len;
    log_msg(LOG_DEBUG, "decrypted %zu bytes -> %zu bytes", ct_len, *pt_len);
    return VAULT_OK;
}

static vault_status_t ensure_signing_key(void)
{
    if (signing_keypair)
        return VAULT_OK;

    gcry_error_t err;
    gcry_sexp_t params;

    err = gcry_sexp_build(&params, NULL,
                          "(genkey (rsa (nbits 4:2048)))");
    if (err) {
        log_msg(LOG_ERROR, "gcry_sexp_build failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    err = gcry_pk_genkey(&signing_keypair, params);
    gcry_sexp_release(params);
    if (err) {
        log_msg(LOG_ERROR, "RSA key generation failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    log_msg(LOG_INFO, "generated 2048-bit RSA signing key");
    return VAULT_OK;
}

vault_status_t crypto_sign_vault(const uint8_t *data, size_t len,
                                 uint8_t *sig, size_t *sig_len)
{
    if (!data || !sig || !sig_len || len == 0)
        return VAULT_ERR_INVALID_ARGS;

    vault_status_t st = ensure_signing_key();
    if (st != VAULT_OK)
        return st;

    gcry_md_hd_t hd;
    gcry_error_t err = gcry_md_open(&hd, GCRY_MD_SHA256, 0);
    if (err) {
        log_msg(LOG_ERROR, "gcry_md_open failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    gcry_md_write(hd, data, len);
    unsigned char *digest = gcry_md_read(hd, GCRY_MD_SHA256);
    size_t digest_len = gcry_md_get_algo_dlen(GCRY_MD_SHA256);

    gcry_sexp_t data_sexp;
    err = gcry_sexp_build(&data_sexp, NULL,
                          "(data (flags pkcs1) (hash sha256 %b))",
                          digest_len, digest);
    gcry_md_close(hd);
    if (err) {
        log_msg(LOG_ERROR, "gcry_sexp_build data failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    gcry_sexp_t sig_sexp;
    err = gcry_pk_sign(&sig_sexp, data_sexp, signing_keypair);
    gcry_sexp_release(data_sexp);
    if (err) {
        log_msg(LOG_ERROR, "RSA signing failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    gcry_sexp_t s_val = gcry_sexp_find_token(sig_sexp, "s", 1);
    if (!s_val) {
        gcry_sexp_release(sig_sexp);
        return VAULT_ERR_CRYPTO;
    }

    size_t s_len = 0;
    const char *s_data = gcry_sexp_nth_data(s_val, 1, &s_len);
    if (!s_data || s_len > *sig_len) {
        gcry_sexp_release(s_val);
        gcry_sexp_release(sig_sexp);
        *sig_len = s_len;
        return VAULT_ERR_CRYPTO;
    }

    memcpy(sig, s_data, s_len);
    *sig_len = s_len;

    gcry_sexp_release(s_val);
    gcry_sexp_release(sig_sexp);

    log_msg(LOG_DEBUG, "signed %zu bytes, signature=%zu bytes", len, *sig_len);
    return VAULT_OK;
}

vault_status_t crypto_verify_vault(const uint8_t *data, size_t len,
                                   const uint8_t *sig, size_t sig_len)
{
    if (!data || !sig || len == 0 || sig_len == 0)
        return VAULT_ERR_INVALID_ARGS;

    if (!signing_keypair) {
        log_msg(LOG_ERROR, "no signing key loaded");
        return VAULT_ERR_CRYPTO;
    }

    gcry_md_hd_t hd;
    gcry_error_t err = gcry_md_open(&hd, GCRY_MD_SHA256, 0);
    if (err) {
        log_msg(LOG_ERROR, "gcry_md_open failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    gcry_md_write(hd, data, len);
    unsigned char *digest = gcry_md_read(hd, GCRY_MD_SHA256);
    size_t digest_len = gcry_md_get_algo_dlen(GCRY_MD_SHA256);

    gcry_sexp_t data_sexp;
    err = gcry_sexp_build(&data_sexp, NULL,
                          "(data (flags pkcs1) (hash sha256 %b))",
                          digest_len, digest);
    gcry_md_close(hd);
    if (err) {
        log_msg(LOG_ERROR, "gcry_sexp_build data failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    gcry_sexp_t sig_sexp;
    err = gcry_sexp_build(&sig_sexp, NULL, "(sig-val (rsa (s %b)))",
                          (size_t)sig_len, sig);
    if (err) {
        gcry_sexp_release(data_sexp);
        log_msg(LOG_ERROR, "gcry_sexp_build sig failed: %s", gcry_strerror(err));
        return VAULT_ERR_CRYPTO;
    }

    err = gcry_pk_verify(sig_sexp, data_sexp, signing_keypair);
    gcry_sexp_release(sig_sexp);
    gcry_sexp_release(data_sexp);

    if (err) {
        log_msg(LOG_WARN, "signature verification FAILED");
        return VAULT_ERR_AUTH;
    }

    log_msg(LOG_DEBUG, "signature verified OK");
    return VAULT_OK;
}
