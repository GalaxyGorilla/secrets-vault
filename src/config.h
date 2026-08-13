#ifndef CONFIG_H
#define CONFIG_H

#include "vault.h"

typedef struct {
    char vault_path[512];
    char sync_url[512];
    int sync_enabled;
    int auto_lock_minutes;
    int kdf_iterations;
} config_t;

vault_status_t config_load(config_t *cfg, const char *path);
vault_status_t config_save(const config_t *cfg, const char *path);
vault_status_t config_default(config_t *cfg, const char *vault_path);

#endif
