#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>
#include <stdint.h>
#include <glib.h>

typedef enum {
    LOG_DEBUG,
    LOG_INFO,
    LOG_WARN,
    LOG_ERROR
} log_level_t;

void log_set_level(log_level_t level);
void log_msg(log_level_t level, const char *fmt, ...);

char *utils_strdup(const char *s);
char *utils_strndup(const char *s, size_t n);
void utils_hex_encode(const uint8_t *data, size_t len, char *out);
int utils_hex_decode(const char *hex, uint8_t *out, size_t out_len);
char *utils_get_home_dir(void);
char *utils_join_path(const char *a, const char *b);
char **utils_split_lines(const char *str, size_t *count);
void utils_free_strv(char **strv);

#endif
