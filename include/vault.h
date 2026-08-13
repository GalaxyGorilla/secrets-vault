#ifndef VAULT_H
#define VAULT_H

#include <stddef.h>
#include <stdbool.h>

#define VAULT_VERSION_STRING "0.1.0"
#define VAULT_DEFAULT_PATH ".secrets-vault/vault.db"
#define VAULT_DEFAULT_CONFIG ".secrets-vault/config.json"
#define VAULT_KEY_LEN 32
#define VAULT_SALT_LEN 16
#define VAULT_NONCE_LEN 24

typedef enum {
    VAULT_OK = 0,
    VAULT_ERR_INVALID_ARGS,
    VAULT_ERR_NOT_INITIALIZED,
    VAULT_ERR_ALREADY_EXISTS,
    VAULT_ERR_NOT_FOUND,
    VAULT_ERR_CRYPTO,
    VAULT_ERR_STORAGE,
    VAULT_ERR_CONFIG,
    VAULT_ERR_AUTH,
    VAULT_ERR_LOCKED,
    VAULT_ERR_OFFLINE,
    VAULT_ERR_UNKNOWN
} vault_status_t;

typedef struct vault_ctx vault_ctx_t;

typedef struct {
    char key[256];
    char value[4096];
    char created_at[32];
    char modified_at[32];
} vault_entry_t;

vault_status_t vault_init(const char *path);
vault_status_t vault_open(vault_ctx_t **ctx, const char *path, const char *password);
vault_status_t vault_close(vault_ctx_t *ctx);
vault_status_t vault_add_secret(vault_ctx_t *ctx, const char *key, const char *value);
vault_status_t vault_get_secret(vault_ctx_t *ctx, const char *key, char *out, size_t out_len);
vault_status_t vault_list_secrets(vault_ctx_t *ctx, char ***keys, size_t *count);
vault_status_t vault_delete_secret(vault_ctx_t *ctx, const char *key);
vault_status_t vault_sync_status(vault_ctx_t *ctx);
const char *vault_status_str(vault_status_t status);

#endif
