#ifndef STORAGE_H
#define STORAGE_H

#include <stddef.h>
#include <stdint.h>
#include "vault.h"
#include "crypto.h"

typedef struct storage_db storage_db_t;

vault_status_t storage_open(storage_db_t **db, const char *path);
vault_status_t storage_close(storage_db_t *db);
vault_status_t storage_init_schema(storage_db_t *db);
vault_status_t storage_put(storage_db_t *db, const char *key,
                           const uint8_t *ciphertext, size_t ct_len);
vault_status_t storage_get(storage_db_t *db, const char *key,
                           uint8_t *buf, size_t *len);
vault_status_t storage_delete(storage_db_t *db, const char *key);
vault_status_t storage_list(storage_db_t *db, char ***keys, size_t *count);
vault_status_t storage_put_meta(storage_db_t *db, const char *key, const uint8_t *data, size_t len);
vault_status_t storage_get_meta(storage_db_t *db, const char *key, uint8_t *buf, size_t *len);

#endif
