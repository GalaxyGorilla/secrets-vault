#ifndef SYNC_H
#define SYNC_H

#include "vault.h"

typedef struct sync_ctx sync_ctx_t;

vault_status_t sync_init(sync_ctx_t **ctx, const char *url);
vault_status_t sync_close(sync_ctx_t *ctx);
vault_status_t sync_push(sync_ctx_t *ctx);
vault_status_t sync_pull(sync_ctx_t *ctx);
vault_status_t sync_status(sync_ctx_t *ctx, int *is_online);

#endif
