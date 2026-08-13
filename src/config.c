#include "config.h"
#include "utils.h"

#include <cjson/cJSON.h>
#include <stdio.h>
#include <string.h>

vault_status_t config_default(config_t *cfg, const char *vault_path)
{
    if (!cfg)
        return VAULT_ERR_INVALID_ARGS;

    memset(cfg, 0, sizeof(*cfg));

    if (vault_path) {
        strncpy(cfg->vault_path, vault_path, sizeof(cfg->vault_path) - 1);
    } else {
        char *home = utils_get_home_dir();
        if (home) {
            char *path = utils_join_path(home, VAULT_DEFAULT_PATH);
            if (path) {
                strncpy(cfg->vault_path, path, sizeof(cfg->vault_path) - 1);
                g_free(path);
            }
            g_free(home);
        }
    }

    strncpy(cfg->sync_url, "https://vault-sync.example.com", sizeof(cfg->sync_url) - 1);
    cfg->sync_enabled = 0;
    cfg->auto_lock_minutes = 15;
    cfg->kdf_iterations = 3;

    return VAULT_OK;
}

vault_status_t config_load(config_t *cfg, const char *path)
{
    if (!cfg || !path)
        return VAULT_ERR_INVALID_ARGS;

    FILE *f = fopen(path, "r");
    if (!f) {
        log_msg(LOG_WARN, "config file not found at %s, using defaults", path);
        return config_default(cfg, NULL);
    }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0 || fsize > 65536) {
        fclose(f);
        log_msg(LOG_ERROR, "config file size out of range: %ld", fsize);
        return VAULT_ERR_CONFIG;
    }

    char *buf = g_malloc(fsize + 1);
    size_t nread = fread(buf, 1, fsize, f);
    fclose(f);
    buf[nread] = '\0';

    cJSON *json = cJSON_Parse(buf);
    g_free(buf);

    if (!json) {
        log_msg(LOG_ERROR, "failed to parse config JSON");
        return VAULT_ERR_CONFIG;
    }

    config_default(cfg, NULL);

    cJSON *item;
    item = cJSON_GetObjectItem(json, "vault_path");
    if (item && cJSON_IsString(item))
        strncpy(cfg->vault_path, item->valuestring, sizeof(cfg->vault_path) - 1);

    item = cJSON_GetObjectItem(json, "sync_url");
    if (item && cJSON_IsString(item))
        strncpy(cfg->sync_url, item->valuestring, sizeof(cfg->sync_url) - 1);

    item = cJSON_GetObjectItem(json, "sync_enabled");
    if (item && cJSON_IsNumber(item))
        cfg->sync_enabled = item->valueint;

    item = cJSON_GetObjectItem(json, "auto_lock_minutes");
    if (item && cJSON_IsNumber(item))
        cfg->auto_lock_minutes = item->valueint;

    item = cJSON_GetObjectItem(json, "kdf_iterations");
    if (item && cJSON_IsNumber(item))
        cfg->kdf_iterations = item->valueint;

    cJSON_Delete(json);
    log_msg(LOG_DEBUG, "config loaded from %s", path);
    return VAULT_OK;
}

vault_status_t config_save(const config_t *cfg, const char *path)
{
    if (!cfg || !path)
        return VAULT_ERR_INVALID_ARGS;

    cJSON *json = cJSON_CreateObject();
    if (!json)
        return VAULT_ERR_CONFIG;

    cJSON_AddStringToObject(json, "vault_path", cfg->vault_path);
    cJSON_AddStringToObject(json, "sync_url", cfg->sync_url);
    cJSON_AddNumberToObject(json, "sync_enabled", cfg->sync_enabled);
    cJSON_AddNumberToObject(json, "auto_lock_minutes", cfg->auto_lock_minutes);
    cJSON_AddNumberToObject(json, "kdf_iterations", cfg->kdf_iterations);

    char *str = cJSON_Print(json);
    cJSON_Delete(json);

    if (!str)
        return VAULT_ERR_CONFIG;

    FILE *f = fopen(path, "w");
    if (!f) {
        free(str);
        log_msg(LOG_ERROR, "cannot write config to %s", path);
        return VAULT_ERR_CONFIG;
    }

    fputs(str, f);
    fputc('\n', f);
    fclose(f);
    free(str);

    log_msg(LOG_DEBUG, "config saved to %s", path);
    return VAULT_OK;
}
