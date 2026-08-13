#include "cli.h"
#include "vault.h"
#include "crypto.h"
#include "storage.h"
#include "config.h"
#include "sync.h"
#include "utils.h"

#include <argtable3.h>
#include <sodium.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

struct vault_ctx {
    storage_db_t *db;
    crypto_key_t key;
    sync_ctx_t *sync;
    config_t config;
    int is_unlocked;
};

const char *vault_status_str(vault_status_t status)
{
    switch (status) {
    case VAULT_OK:                 return "ok";
    case VAULT_ERR_INVALID_ARGS:   return "invalid arguments";
    case VAULT_ERR_NOT_INITIALIZED:return "vault not initialized";
    case VAULT_ERR_ALREADY_EXISTS: return "already exists";
    case VAULT_ERR_NOT_FOUND:      return "not found";
    case VAULT_ERR_CRYPTO:         return "cryptographic error";
    case VAULT_ERR_STORAGE:        return "storage error";
    case VAULT_ERR_CONFIG:         return "config error";
    case VAULT_ERR_AUTH:           return "authentication failed";
    case VAULT_ERR_LOCKED:         return "vault is locked";
    case VAULT_ERR_OFFLINE:        return "offline mode";
    default:                       return "unknown error";
    }
}

static char *prompt_password(const char *prompt)
{
    char *pw = getpass(prompt);
    if (!pw || pw[0] == '\0')
        return NULL;
    return utils_strdup(pw);
}

static char *resolve_vault_path(const char *explicit_path)
{
    if (explicit_path)
        return utils_strdup(explicit_path);

    char *home = utils_get_home_dir();
    if (!home)
        return utils_strdup(VAULT_DEFAULT_PATH);

    char *path = utils_join_path(home, VAULT_DEFAULT_PATH);
    g_free(home);
    return path;
}

vault_status_t vault_init(const char *path)
{
    char *vpath = resolve_vault_path(path);
    if (!vpath)
        return VAULT_ERR_INVALID_ARGS;

    char *dir = g_path_get_dirname(vpath);
    g_mkdir_with_parents(dir, 0700);
    g_free(dir);

    storage_db_t *db = NULL;
    vault_status_t st = storage_open(&db, vpath);
    if (st != VAULT_OK) {
        g_free(vpath);
        return st;
    }

    st = storage_init_schema(db);
    storage_close(db);
    g_free(vpath);

    if (st != VAULT_OK)
        return st;

    log_msg(LOG_INFO, "vault initialized");
    return VAULT_OK;
}

vault_status_t vault_open(vault_ctx_t **ctx_out, const char *path, const char *password)
{
    if (!ctx_out || !password)
        return VAULT_ERR_INVALID_ARGS;

    vault_status_t st = crypto_init();
    if (st != VAULT_OK)
        return st;

    char *vpath = resolve_vault_path(path);
    if (!vpath)
        return VAULT_ERR_INVALID_ARGS;

    vault_ctx_t *ctx = g_new0(vault_ctx_t, 1);
    config_default(&ctx->config, vpath);

    st = storage_open(&ctx->db, vpath);
    g_free(vpath);
    if (st != VAULT_OK) {
        g_free(ctx);
        return st;
    }

    uint8_t salt[VAULT_SALT_LEN];
    size_t salt_len = sizeof(salt);
    st = storage_get_meta(ctx->db, "salt", salt, &salt_len);
    if (st == VAULT_ERR_NOT_FOUND) {
        crypto_generate_salt(salt, sizeof(salt));
        storage_put_meta(ctx->db, "salt", salt, sizeof(salt));
        salt_len = sizeof(salt);
    } else if (st != VAULT_OK) {
        storage_close(ctx->db);
        g_free(ctx);
        return st;
    }

    st = crypto_derive_key(&ctx->key, password, salt, salt_len);
    if (st != VAULT_OK) {
        storage_close(ctx->db);
        g_free(ctx);
        return st;
    }

    sync_init(&ctx->sync, ctx->config.sync_url);
    ctx->is_unlocked = 1;

    *ctx_out = ctx;
    log_msg(LOG_INFO, "vault unlocked");
    return VAULT_OK;
}

vault_status_t vault_close(vault_ctx_t *ctx)
{
    if (!ctx)
        return VAULT_OK;

    sodium_memzero(&ctx->key, sizeof(ctx->key));
    sync_close(ctx->sync);
    storage_close(ctx->db);
    g_free(ctx);

    log_msg(LOG_INFO, "vault locked");
    return VAULT_OK;
}

vault_status_t vault_add_secret(vault_ctx_t *ctx, const char *key, const char *value)
{
    if (!ctx || !ctx->is_unlocked || !key || !value)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->db)
        return VAULT_ERR_LOCKED;

    size_t pt_len = strlen(value);
    size_t ct_buf_len = pt_len + VAULT_NONCE_LEN + 16;
    uint8_t *ciphertext = g_malloc(ct_buf_len);

    vault_status_t st = crypto_encrypt(&ctx->key,
                                       (const uint8_t *)value, pt_len,
                                       ciphertext, &ct_buf_len);
    if (st != VAULT_OK) {
        g_free(ciphertext);
        return st;
    }

    st = storage_put(ctx->db, key, ciphertext, ct_buf_len);
    sodium_memzero(ciphertext, ct_buf_len);
    g_free(ciphertext);

    if (st == VAULT_OK)
        log_msg(LOG_INFO, "added secret '%s'", key);

    return st;
}

vault_status_t vault_get_secret(vault_ctx_t *ctx, const char *key, char *out, size_t out_len)
{
    if (!ctx || !ctx->is_unlocked || !key || !out)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->db)
        return VAULT_ERR_LOCKED;

    size_t ct_len = 65536;
    uint8_t *ciphertext = g_malloc(ct_len);

    vault_status_t st = storage_get(ctx->db, key, ciphertext, &ct_len);
    if (st != VAULT_OK) {
        g_free(ciphertext);
        return st;
    }

    size_t pt_len = ct_len;
    st = crypto_decrypt(&ctx->key, ciphertext, ct_len,
                        (uint8_t *)out, &pt_len);
    g_free(ciphertext);

    if (st != VAULT_OK)
        return st;

    if (pt_len >= out_len)
        pt_len = out_len - 1;
    out[pt_len] = '\0';

    return VAULT_OK;
}

vault_status_t vault_list_secrets(vault_ctx_t *ctx, char ***keys, size_t *count)
{
    if (!ctx || !ctx->is_unlocked || !keys || !count)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->db)
        return VAULT_ERR_LOCKED;

    return storage_list(ctx->db, keys, count);
}

vault_status_t vault_delete_secret(vault_ctx_t *ctx, const char *key)
{
    if (!ctx || !ctx->is_unlocked || !key)
        return VAULT_ERR_INVALID_ARGS;

    if (!ctx->db)
        return VAULT_ERR_LOCKED;

    return storage_delete(ctx->db, key);
}

vault_status_t vault_sync_status(vault_ctx_t *ctx)
{
    if (!ctx)
        return VAULT_ERR_INVALID_ARGS;

    int is_online = 0;
    sync_status(ctx->sync, &is_online);

    printf("Sync status: %s\n", is_online ? "online" : "offline (default)");
    printf("Sync URL:    %s\n", ctx->config.sync_url);
    return VAULT_OK;
}

static int cmd_init(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault init");
        printf("Usage: vault init");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 3);
        return nerrors > 0 ? 1 : 0;
    }

    vault_status_t st = vault_init(path->count > 0 ? path->sval[0] : NULL);
    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 3);
        return 1;
    }
    printf("Vault initialized successfully.\n");

    arg_freetable(argtable, 3);
    return 0;
}

static int cmd_add(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_str *key = arg_str1(NULL, NULL, "<key>", "secret key");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, key, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault add");
        printf("Usage: vault add");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 4);
        return nerrors > 0 ? 1 : 0;
    }

    char *password = prompt_password("Master password: ");
    if (!password) {
        fprintf(stderr, "Password required.\n");
        arg_freetable(argtable, 4);
        return 1;
    }

    vault_ctx_t *ctx = NULL;
    vault_status_t st = vault_open(&ctx, path->count > 0 ? path->sval[0] : NULL, password);
    sodium_memzero(password, strlen(password));
    g_free(password);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 4);
        return 1;
    }

    char *value = prompt_password("Secret value: ");
    if (!value) {
        fprintf(stderr, "Value required.\n");
        vault_close(ctx);
        arg_freetable(argtable, 4);
        return 1;
    }

    st = vault_add_secret(ctx, key->sval[0], value);
    sodium_memzero(value, strlen(value));
    g_free(value);

    vault_close(ctx);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 4);
        return 1;
    }
    printf("Secret '%s' added.\n", key->sval[0]);

    arg_freetable(argtable, 4);
    return 0;
}

static int cmd_get(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_str *key = arg_str1(NULL, NULL, "<key>", "secret key");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, key, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault get");
        printf("Usage: vault get");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 4);
        return nerrors > 0 ? 1 : 0;
    }

    char *password = prompt_password("Master password: ");
    if (!password) {
        fprintf(stderr, "Password required.\n");
        arg_freetable(argtable, 4);
        return 1;
    }

    vault_ctx_t *ctx = NULL;
    vault_status_t st = vault_open(&ctx, path->count > 0 ? path->sval[0] : NULL, password);
    sodium_memzero(password, strlen(password));
    g_free(password);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 4);
        return 1;
    }

    char value[4096];
    st = vault_get_secret(ctx, key->sval[0], value, sizeof(value));
    if (st == VAULT_OK)
        printf("%s\n", value);
    else
        fprintf(stderr, "Error: %s\n", vault_status_str(st));

    vault_close(ctx);
    arg_freetable(argtable, 4);
    return st == VAULT_OK ? 0 : 1;
}

static int cmd_list(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault list");
        printf("Usage: vault list");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 3);
        return nerrors > 0 ? 1 : 0;
    }

    char *password = prompt_password("Master password: ");
    if (!password) {
        fprintf(stderr, "Password required.\n");
        arg_freetable(argtable, 3);
        return 1;
    }

    vault_ctx_t *ctx = NULL;
    vault_status_t st = vault_open(&ctx, path->count > 0 ? path->sval[0] : NULL, password);
    sodium_memzero(password, strlen(password));
    g_free(password);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 3);
        return 1;
    }

    char **keys = NULL;
    size_t count = 0;
    st = vault_list_secrets(ctx, &keys, &count);

    if (st == VAULT_OK) {
        if (count == 0) {
            printf("No secrets stored.\n");
        } else {
            printf("%-30s %s\n", "KEY", "CREATED");
            printf("%-30s %s\n", "---", "-------");
            for (size_t i = 0; i < count; i++) {
                printf("%-30s\n", keys[i]);
                g_free(keys[i]);
            }
            g_free(keys);
            printf("\n%zu secret(s)\n", count);
        }
    } else {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
    }

    vault_close(ctx);
    arg_freetable(argtable, 3);
    return st == VAULT_OK ? 0 : 1;
}

static int cmd_delete(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_str *key = arg_str1(NULL, NULL, "<key>", "secret key");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, key, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault delete");
        printf("Usage: vault delete");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 4);
        return nerrors > 0 ? 1 : 0;
    }

    char *password = prompt_password("Master password: ");
    if (!password) {
        fprintf(stderr, "Password required.\n");
        arg_freetable(argtable, 4);
        return 1;
    }

    vault_ctx_t *ctx = NULL;
    vault_status_t st = vault_open(&ctx, path->count > 0 ? path->sval[0] : NULL, password);
    sodium_memzero(password, strlen(password));
    g_free(password);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 4);
        return 1;
    }

    st = vault_delete_secret(ctx, key->sval[0]);
    if (st == VAULT_OK)
        printf("Secret '%s' deleted.\n", key->sval[0]);
    else
        fprintf(stderr, "Error: %s\n", vault_status_str(st));

    vault_close(ctx);
    arg_freetable(argtable, 4);
    return st == VAULT_OK ? 0 : 1;
}

static int cmd_sync_status(int argc, char **argv)
{
    struct arg_lit *help = arg_lit0(NULL, "help", "show help");
    struct arg_str *path = arg_str0(NULL, "path", "<path>", "vault database path");
    struct arg_end *end = arg_end(20);
    void *argtable[] = { help, path, end };

    int nerrors = arg_parse(argc, argv, argtable);
    if (help->count > 0 || nerrors > 0) {
        if (nerrors > 0)
            arg_print_errors(stderr, end, "vault sync-status");
        printf("Usage: vault sync-status");
        arg_print_syntax(stdout, argtable, "\n");
        arg_print_glossary(stdout, argtable, "  %-20s %s\n");
        arg_freetable(argtable, 3);
        return nerrors > 0 ? 1 : 0;
    }

    char *password = prompt_password("Master password: ");
    if (!password) {
        fprintf(stderr, "Password required.\n");
        arg_freetable(argtable, 3);
        return 1;
    }

    vault_ctx_t *ctx = NULL;
    vault_status_t st = vault_open(&ctx, path->count > 0 ? path->sval[0] : NULL, password);
    sodium_memzero(password, strlen(password));
    g_free(password);

    if (st != VAULT_OK) {
        fprintf(stderr, "Error: %s\n", vault_status_str(st));
        arg_freetable(argtable, 3);
        return 1;
    }

    st = vault_sync_status(ctx);
    vault_close(ctx);
    arg_freetable(argtable, 3);
    return st == VAULT_OK ? 0 : 1;
}

static void print_usage(void)
{
    printf(
        "secrets-vault %s — offline CLI secrets vault\n"
        "\n"
        "Usage: vault <command> [options]\n"
        "\n"
        "Commands:\n"
        "  init          Initialize a new vault\n"
        "  add <key>     Add a secret (prompts for value)\n"
        "  get <key>     Retrieve a secret\n"
        "  list          List all secret keys\n"
        "  delete <key>  Delete a secret\n"
        "  sync-status   Show sync status (always offline)\n"
        "\n"
        "Global options:\n"
        "  --path <path>  Path to vault database (default: ~/%s)\n"
        "  --help         Show help for a command\n"
        "\n"
        "Built with: libsodium, libgcrypt, sqlite3, cjson, argtable3, glib\n",
        VAULT_VERSION_STRING, VAULT_DEFAULT_PATH);
}

int cli_run(int argc, char **argv)
{
    if (argc < 2) {
        print_usage();
        return 0;
    }

    const char *cmd = argv[1];
    int cmd_argc = argc - 1;
    char **cmd_argv = argv + 1;

    if (strcmp(cmd, "init") == 0)
        return cmd_init(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "add") == 0)
        return cmd_add(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "get") == 0)
        return cmd_get(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "list") == 0)
        return cmd_list(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "delete") == 0)
        return cmd_delete(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "sync-status") == 0)
        return cmd_sync_status(cmd_argc, cmd_argv);
    else if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 ||
             strcmp(cmd, "help") == 0) {
        print_usage();
        return 0;
    }

    fprintf(stderr, "Unknown command: %s\n", cmd);
    print_usage();
    return 1;
}
