#include "utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static log_level_t current_level = LOG_INFO;

void log_set_level(log_level_t level)
{
    current_level = level;
}

void log_msg(log_level_t level, const char *fmt, ...)
{
    if (level < current_level)
        return;

    const char *prefix;
    GLogLevelFlags glib_level;

    switch (level) {
    case LOG_DEBUG: prefix = "DEBUG"; glib_level = G_LOG_LEVEL_DEBUG; break;
    case LOG_INFO:  prefix = "INFO";  glib_level = G_LOG_LEVEL_INFO;  break;
    case LOG_WARN:  prefix = "WARN";  glib_level = G_LOG_LEVEL_WARNING; break;
    case LOG_ERROR: prefix = "ERROR"; glib_level = G_LOG_LEVEL_ERROR;  break;
    default:        prefix = "???";   glib_level = G_LOG_LEVEL_MESSAGE; break;
    }

    char buf[4096];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    g_log(G_LOG_DOMAIN, glib_level, "[%s] %s", prefix, buf);
}

char *utils_strdup(const char *s)
{
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *dup = g_malloc(len);
    memcpy(dup, s, len);
    return dup;
}

char *utils_strndup(const char *s, size_t n)
{
    if (!s) return NULL;
    size_t len = strnlen(s, n);
    char *dup = g_malloc(len + 1);
    memcpy(dup, s, len);
    dup[len] = '\0';
    return dup;
}

void utils_hex_encode(const uint8_t *data, size_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hexchars[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = hexchars[data[i] & 0xF];
    }
    out[len * 2] = '\0';
}

int utils_hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t hex_len = strlen(hex);
    if (hex_len / 2 > out_len)
        return -1;

    for (size_t i = 0; i < hex_len / 2; i++) {
        char c1 = hex[i * 2];
        char c2 = hex[i * 2 + 1];
        int hi, lo;

        if (c1 >= '0' && c1 <= '9') hi = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') hi = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') hi = c1 - 'A' + 10;
        else return -1;

        if (c2 >= '0' && c2 <= '9') lo = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') lo = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') lo = c2 - 'A' + 10;
        else return -1;

        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(hex_len / 2);
}

char *utils_get_home_dir(void)
{
    const char *home = g_getenv("HOME");
    if (!home) home = g_get_home_dir();
    return utils_strdup(home);
}

char *utils_join_path(const char *a, const char *b)
{
    return g_build_filename(a, b, NULL);
}

char **utils_split_lines(const char *str, size_t *count)
{
    gchar **lines = g_strsplit(str, "\n", -1);
    *count = 0;
    if (lines) {
        while (lines[*count])
            (*count)++;
    }
    return lines;
}

void utils_free_strv(char **strv)
{
    g_strfreev(strv);
}
