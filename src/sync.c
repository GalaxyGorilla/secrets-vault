#include "sync.h"
#include "utils.h"

#include <string.h>

struct sync_ctx {
    char url[512];
    int is_online;
};

vault_status_t sync_init(sync_ctx_t **ctx, const char *url)
{
    if (!ctx)
        return VAULT_ERR_INVALID_ARGS;

    sync_ctx_t *c = g_new0(sync_ctx_t, 1);
    if (url)
        strncpy(c->url, url, sizeof(c->url) - 1);
    else
        strncpy(c->url, "https://vault-sync.example.com", sizeof(c->url) - 1);

    c->is_online = 0;
    *ctx = c;

    log_msg(LOG_INFO, "sync initialized (url=%s, mode=offline)", c->url);
    return VAULT_OK;
}

vault_status_t sync_close(sync_ctx_t *ctx)
{
    if (!ctx)
        return VAULT_OK;
    g_free(ctx);
    return VAULT_OK;
}

vault_status_t sync_push(sync_ctx_t *ctx)
{
    if (!ctx)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->is_online) {
        log_msg(LOG_INFO, "sync_push: offline mode, skipping");
        return VAULT_ERR_OFFLINE;
    }

    log_msg(LOG_INFO, "sync_push: pushing to %s", ctx->url);
    return VAULT_OK;
}

vault_status_t sync_pull(sync_ctx_t *ctx)
{
    if (!ctx)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->is_online) {
        log_msg(LOG_INFO, "sync_pull: offline mode, skipping");
        return VAULT_ERR_OFFLINE;
    }

    log_msg(LOG_INFO, "sync_pull: pulling from %s", ctx->url);
    return VAULT_OK;
}

vault_status_t sync_status(sync_ctx_t *ctx, int *is_online)
{
    if (!ctx || !is_online)
        return VAULT_ERR_INVALID_ARGS;

    *is_online = ctx->is_online;
    return VAULT_OK;
}
