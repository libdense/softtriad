/* dense-superoptimizer - typed accessors over cJSON (from accretion 0.0.11
 * acc_json). Required accessors fail loudly; optional accessors return the
 * default only when the key is absent or null. A present key of the wrong
 * type is always an error, never a silent default. */
#ifndef DSO_JSON_H
#define DSO_JSON_H

#include "cJSON.h"
#include "dso_common.h"

#include <stdbool.h>
#include <stdint.h>

int dso_json_req_str(const cJSON *obj, const char *key, const char **out, dso_error *err);
int dso_json_opt_str(const cJSON *obj, const char *key, const char *def, const char **out, dso_error *err);
int dso_json_req_i64(const cJSON *obj, const char *key, int64_t *out, dso_error *err);
int dso_json_opt_i64(const cJSON *obj, const char *key, int64_t def, int64_t *out, dso_error *err);
int dso_json_req_num(const cJSON *obj, const char *key, double *out, dso_error *err);
int dso_json_opt_num(const cJSON *obj, const char *key, double def, double *out, dso_error *err);
int dso_json_opt_bool(const cJSON *obj, const char *key, bool def, bool *out, dso_error *err);
int dso_json_opt_object(const cJSON *obj, const char *key, const cJSON **out, dso_error *err);
int dso_json_opt_array(const cJSON *obj, const char *key, const cJSON **out, dso_error *err);
int dso_json_req_array(const cJSON *obj, const char *key, const cJSON **out, dso_error *err);
/* Copies a required/optional string into a fixed buffer; too long is an error. */
int dso_json_copy_str(const cJSON *obj, const char *key, bool required, const char *def, char *out, size_t cap,
                      dso_error *err);

cJSON *dso_json_parse_file(const char *path, dso_error *err);
/* Pretty-printed with a trailing newline, written atomically. */
int dso_json_write_file(const char *path, const cJSON *item, dso_error *err);
/* One unformatted line with a trailing newline, appended. */
int dso_json_append_line(const char *path, const cJSON *item, dso_error *err);

#endif
