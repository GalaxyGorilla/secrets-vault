#include "storage.h"
#include "utils.h"

#include <sqlite3.h>
#include <string.h>

struct storage_db {
    sqlite3 *db;
};

static vault_status_t exec_simple(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        log_msg(LOG_ERROR, "SQL error: %s", err ? err : "(unknown)");
        sqlite3_free(err);
        return VAULT_ERR_STORAGE;
    }
    return VAULT_OK;
}

vault_status_t storage_open(storage_db_t **db_out, const char *path)
{
    if (!db_out || !path)
        return VAULT_ERR_INVALID_ARGS;

    storage_db_t *db = g_new0(storage_db_t, 1);
    if (sqlite3_open(path, &db->db) != SQLITE_OK) {
        log_msg(LOG_ERROR, "cannot open database '%s': %s", path, sqlite3_errmsg(db->db));
        sqlite3_close(db->db);
        g_free(db);
        return VAULT_ERR_STORAGE;
    }

    *db_out = db;
    log_msg(LOG_DEBUG, "opened storage at %s", path);
    return VAULT_OK;
}

vault_status_t storage_close(storage_db_t *db)
{
    if (!db)
        return VAULT_OK;
    if (db->db) {
        sqlite3_close(db->db);
        db->db = NULL;
    }
    g_free(db);
    return VAULT_OK;
}

vault_status_t storage_init_schema(storage_db_t *db)
{
    if (!db || !db->db)
        return VAULT_ERR_INVALID_ARGS;

    vault_status_t st;
    st = exec_simple(db->db,
        "CREATE TABLE IF NOT EXISTS secrets ("
        "  key TEXT PRIMARY KEY,"
        "  ciphertext BLOB NOT NULL,"
        "  ct_len INTEGER NOT NULL,"
        "  created_at TEXT DEFAULT (datetime('now')),"
        "  modified_at TEXT DEFAULT (datetime('now'))"
        ")");
    if (st != VAULT_OK) return st;

    st = exec_simple(db->db,
        "CREATE TABLE IF NOT EXISTS meta ("
        "  key TEXT PRIMARY KEY,"
        "  value BLOB NOT NULL,"
        "  value_len INTEGER NOT NULL"
        ")");
    if (st != VAULT_OK) return st;

    log_msg(LOG_DEBUG, "database schema initialized");
    return VAULT_OK;
}

vault_status_t storage_put(storage_db_t *db, const char *key,
                           const uint8_t *ciphertext, size_t ct_len)
{
    if (!db || !db->db || !key || !ciphertext)
        return VAULT_ERR_INVALID_ARGS;

    sqlite3_stmt *stmt;
    const char *sql =
        "INSERT INTO secrets (key, ciphertext, ct_len) "
        "VALUES (?1, ?2, ?3) "
        "ON CONFLICT(key) DO UPDATE SET "
        "  ciphertext = ?2, ct_len = ?3, "
        "  modified_at = datetime('now')";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, ciphertext, (int)ct_len, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, (int)ct_len);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        log_msg(LOG_ERROR, "storage_put failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    log_msg(LOG_DEBUG, "stored secret '%s' (%zu bytes encrypted)", key, ct_len);
    return VAULT_OK;
}

vault_status_t storage_get(storage_db_t *db, const char *key,
                           uint8_t *buf, size_t *len)
{
    if (!db || !db->db || !key || !buf || !len)
        return VAULT_ERR_INVALID_ARGS;

    sqlite3_stmt *stmt;
    const char *sql = "SELECT ciphertext, ct_len FROM secrets WHERE key = ?1";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    vault_status_t st = VAULT_OK;

    if (rc == SQLITE_ROW) {
        const void *data = sqlite3_column_blob(stmt, 0);
        int data_len = sqlite3_column_int(stmt, 1);
        if (data_len > 0 && (size_t)data_len <= *len) {
            memcpy(buf, data, data_len);
            *len = (size_t)data_len;
        } else {
            *len = (size_t)data_len;
            st = VAULT_ERR_STORAGE;
        }
    } else if (rc == SQLITE_DONE) {
        st = VAULT_ERR_NOT_FOUND;
    } else {
        log_msg(LOG_ERROR, "storage_get failed: %s", sqlite3_errmsg(db->db));
        st = VAULT_ERR_STORAGE;
    }

    sqlite3_finalize(stmt);
    return st;
}

vault_status_t storage_delete(storage_db_t *db, const char *key)
{
    if (!db || !db->db || !key)
        return VAULT_ERR_INVALID_ARGS;

    sqlite3_stmt *stmt;
    const char *sql = "DELETE FROM secrets WHERE key = ?1";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        log_msg(LOG_ERROR, "storage_delete failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    if (sqlite3_changes(db->db) == 0) {
        log_msg(LOG_WARN, "no secret found for key '%s'", key);
        return VAULT_ERR_NOT_FOUND;
    }

    log_msg(LOG_DEBUG, "deleted secret '%s'", key);
    return VAULT_OK;
}

vault_status_t storage_list(storage_db_t *db, char ***keys, size_t *count)
{
    if (!db || !db->db || !keys || !count)
        return VAULT_ERR_INVALID_ARGS;

    *count = 0;
    *keys = NULL;

    sqlite3_stmt *stmt;
    const char *sql = "SELECT key FROM secrets ORDER BY key ASC";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    GPtrArray *arr = g_ptr_array_new();

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *k = (const char *)sqlite3_column_text(stmt, 0);
        g_ptr_array_add(arr, utils_strdup(k));
    }
    sqlite3_finalize(stmt);

    *count = arr->len;
    g_ptr_array_add(arr, NULL);
    *keys = (char **)g_ptr_array_free(arr, FALSE);

    log_msg(LOG_DEBUG, "listed %zu secrets", *count);
    return VAULT_OK;
}

vault_status_t storage_put_meta(storage_db_t *db, const char *key,
                                const uint8_t *data, size_t len)
{
    if (!db || !db->db || !key || !data)
        return VAULT_ERR_INVALID_ARGS;

    sqlite3_stmt *stmt;
    const char *sql =
        "INSERT INTO meta (key, value, value_len) "
        "VALUES (?1, ?2, ?3) "
        "ON CONFLICT(key) DO UPDATE SET value = ?2, value_len = ?3";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, data, (int)len, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, (int)len);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        log_msg(LOG_ERROR, "storage_put_meta failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    return VAULT_OK;
}

vault_status_t storage_get_meta(storage_db_t *db, const char *key,
                                uint8_t *buf, size_t *len)
{
    if (!db || !db->db || !key || !buf || !len)
        return VAULT_ERR_INVALID_ARGS;

    sqlite3_stmt *stmt;
    const char *sql = "SELECT value, value_len FROM meta WHERE key = ?1";

    if (sqlite3_prepare_v2(db->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_msg(LOG_ERROR, "prepare failed: %s", sqlite3_errmsg(db->db));
        return VAULT_ERR_STORAGE;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    vault_status_t st = VAULT_OK;

    if (rc == SQLITE_ROW) {
        const void *data = sqlite3_column_blob(stmt, 0);
        int data_len = sqlite3_column_int(stmt, 1);
        if (data_len > 0 && (size_t)data_len <= *len) {
            memcpy(buf, data, data_len);
            *len = (size_t)data_len;
        } else {
            *len = (size_t)data_len;
            st = VAULT_ERR_STORAGE;
        }
    } else if (rc == SQLITE_DONE) {
        st = VAULT_ERR_NOT_FOUND;
    } else {
        st = VAULT_ERR_STORAGE;
    }

    sqlite3_finalize(stmt);
    return st;
}
