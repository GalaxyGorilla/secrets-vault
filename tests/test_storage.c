#include "storage.h"
#include "utils.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    log_set_level(LOG_INFO);
    printf("=== Storage Tests ===\n");

    const char *test_db = "/tmp/test_vault_storage.db";
    unlink(test_db);

    storage_db_t *db = NULL;
    vault_status_t st = storage_open(&db, test_db);
    assert(st == VAULT_OK);
    assert(db != NULL);
    printf("[PASS] storage_open\n");

    st = storage_init_schema(db);
    assert(st == VAULT_OK);
    printf("[PASS] storage_init_schema\n");

    const char *key1 = "api_key_1";
    uint8_t data1[] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE};
    st = storage_put(db, key1, data1, sizeof(data1));
    assert(st == VAULT_OK);
    printf("[PASS] storage_put ('%s')\n", key1);

    const char *key2 = "db_password";
    uint8_t data2[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    st = storage_put(db, key2, data2, sizeof(data2));
    assert(st == VAULT_OK);
    printf("[PASS] storage_put ('%s')\n", key2);

    uint8_t buf[256];
    size_t buf_len = sizeof(buf);
    st = storage_get(db, key1, buf, &buf_len);
    assert(st == VAULT_OK);
    assert(buf_len == sizeof(data1));
    assert(memcmp(buf, data1, sizeof(data1)) == 0);
    printf("[PASS] storage_get ('%s', verified data)\n", key1);

    st = storage_get(db, "nonexistent", buf, &buf_len);
    assert(st == VAULT_ERR_NOT_FOUND);
    printf("[PASS] storage_get (nonexistent key returns NOT_FOUND)\n");

    char **keys = NULL;
    size_t count = 0;
    st = storage_list(db, &keys, &count);
    assert(st == VAULT_OK);
    assert(count == 2);
    printf("[PASS] storage_list (%zu keys)\n", count);
    for (size_t i = 0; i < count; i++)
        g_free(keys[i]);
    g_free(keys);

    uint8_t meta_data[] = {0xAA, 0xBB, 0xCC, 0xDD};
    st = storage_put_meta(db, "salt", meta_data, sizeof(meta_data));
    assert(st == VAULT_OK);
    printf("[PASS] storage_put_meta\n");

    uint8_t meta_buf[64];
    size_t meta_len = sizeof(meta_buf);
    st = storage_get_meta(db, "salt", meta_buf, &meta_len);
    assert(st == VAULT_OK);
    assert(meta_len == sizeof(meta_data));
    assert(memcmp(meta_buf, meta_data, sizeof(meta_data)) == 0);
    printf("[PASS] storage_get_meta (verified)\n");

    st = storage_delete(db, key1);
    assert(st == VAULT_OK);
    printf("[PASS] storage_delete ('%s')\n", key1);

    st = storage_get(db, key1, buf, &buf_len);
    assert(st == VAULT_ERR_NOT_FOUND);
    printf("[PASS] storage_get (deleted key returns NOT_FOUND)\n");

    st = storage_delete(db, key1);
    assert(st == VAULT_ERR_NOT_FOUND);
    printf("[PASS] storage_delete (already deleted returns NOT_FOUND)\n");

    st = storage_close(db);
    assert(st == VAULT_OK);
    printf("[PASS] storage_close\n");

    unlink(test_db);
    printf("\nAll storage tests passed!\n");
    return 0;
}
