/* dense-superoptimizer - typed cJSON accessors (see dso_json.h). */
#define _POSIX_C_SOURCE 200809L

#include "dso_json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const cJSON *dso_json_find(const cJSON *obj, const char *key)
{
    const cJSON *item;
    if (obj == NULL || !cJSON_IsObject(obj)) return NULL;
    item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (item == NULL || cJSON_IsNull(item)) return NULL;
    return item;
}

int dso_json_req_str(const cJSON *obj, const char *key, const char **out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) return dso_fail(err, "missing required string '%s'", key);
    if (!cJSON_IsString(item) || item->valuestring == NULL) return dso_fail(err, "'%s' must be a string", key);
    *out = item->valuestring;
    return 0;
}

int dso_json_opt_str(const cJSON *obj, const char *key, const char *def, const char **out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) {
        *out = def;
        return 0;
    }
    if (!cJSON_IsString(item) || item->valuestring == NULL) return dso_fail(err, "'%s' must be a string", key);
    *out = item->valuestring;
    return 0;
}

static int dso_json_to_i64(const cJSON *item, const char *key, int64_t *out, dso_error *err)
{
    double v;
    if (!cJSON_IsNumber(item)) return dso_fail(err, "'%s' must be a number", key);
    v = item->valuedouble;
    if (!isfinite(v) || v != floor(v) || v > 9.0e15 || v < -9.0e15) return dso_fail(err, "'%s' must be an integer", key);
    *out = (int64_t)v;
    return 0;
}

int dso_json_req_i64(const cJSON *obj, const char *key, int64_t *out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) return dso_fail(err, "missing required integer '%s'", key);
    return dso_json_to_i64(item, key, out, err);
}

int dso_json_opt_i64(const cJSON *obj, const char *key, int64_t def, int64_t *out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) {
        *out = def;
        return 0;
    }
    return dso_json_to_i64(item, key, out, err);
}

int dso_json_req_num(const cJSON *obj, const char *key, double *out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) return dso_fail(err, "missing required number '%s'", key);
    if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble)) return dso_fail(err, "'%s' must be a finite number", key);
    *out = item->valuedouble;
    return 0;
}

int dso_json_opt_num(const cJSON *obj, const char *key, double def, double *out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) {
        *out = def;
        return 0;
    }
    if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble)) return dso_fail(err, "'%s' must be a finite number", key);
    *out = item->valuedouble;
    return 0;
}

int dso_json_opt_bool(const cJSON *obj, const char *key, bool def, bool *out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    if (item == NULL) {
        *out = def;
        return 0;
    }
    if (!cJSON_IsBool(item)) return dso_fail(err, "'%s' must be true or false", key);
    *out = cJSON_IsTrue(item) ? true : false;
    return 0;
}

int dso_json_opt_object(const cJSON *obj, const char *key, const cJSON **out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    *out = NULL;
    if (item == NULL) return 0;
    if (!cJSON_IsObject(item)) return dso_fail(err, "'%s' must be an object", key);
    *out = item;
    return 0;
}

int dso_json_opt_array(const cJSON *obj, const char *key, const cJSON **out, dso_error *err)
{
    const cJSON *item = dso_json_find(obj, key);
    *out = NULL;
    if (item == NULL) return 0;
    if (!cJSON_IsArray(item)) return dso_fail(err, "'%s' must be an array", key);
    *out = item;
    return 0;
}

int dso_json_req_array(const cJSON *obj, const char *key, const cJSON **out, dso_error *err)
{
    if (dso_json_opt_array(obj, key, out, err) != 0) return -1;
    if (*out == NULL) return dso_fail(err, "missing required array '%s'", key);
    return 0;
}

int dso_json_copy_str(const cJSON *obj, const char *key, bool required, const char *def, char *out, size_t cap,
                      dso_error *err)
{
    const char *s = NULL;
    if (required) {
        if (dso_json_req_str(obj, key, &s, err) != 0) return -1;
    } else if (dso_json_opt_str(obj, key, def, &s, err) != 0) {
        return -1;
    }
    if (s == NULL) s = "";
    if (dso_copy(out, cap, s) != 0) return dso_fail(err, "'%s' is longer than %zu bytes", key, cap - 1);
    return 0;
}

cJSON *dso_json_parse_file(const char *path, dso_error *err)
{
    size_t n = 0;
    char *text = dso_read_file(path, &n, err);
    cJSON *root;
    if (text == NULL) return NULL;
    root = cJSON_ParseWithLength(text, n);
    if (root == NULL) {
        const char *where = cJSON_GetErrorPtr();
        long offset = (where != NULL && where >= text) ? (long)(where - text) : -1;
        (void)dso_fail(err, "invalid JSON in %s near byte %ld", path, offset);
    }
    free(text);
    return root;
}

int dso_json_write_file(const char *path, const cJSON *item, dso_error *err)
{
    char *text = cJSON_Print(item);
    int rc;
    size_t n;
    char *withnl;
    if (text == NULL) return dso_fail(err, "cannot print JSON for %s", path);
    n = strlen(text);
    withnl = (char *)malloc(n + 2);
    if (withnl == NULL) {
        cJSON_free(text);
        return dso_fail(err, "out of memory");
    }
    memcpy(withnl, text, n);
    withnl[n] = '\n';
    withnl[n + 1] = '\0';
    rc = dso_write_file_atomic(path, withnl, n + 1, err);
    free(withnl);
    cJSON_free(text);
    return rc;
}

int dso_json_append_line(const char *path, const cJSON *item, dso_error *err)
{
    char *text = cJSON_PrintUnformatted(item);
    int rc;
    if (text == NULL) return dso_fail(err, "cannot print JSON for %s", path);
    rc = dso_append_file(path, text, err);
    if (rc == 0) rc = dso_append_file(path, "\n", err);
    cJSON_free(text);
    return rc;
}
