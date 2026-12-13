/* dense-superoptimizer - shared definitions: version, limits, errors, time,
 * files, hashing.
 *
 * Every limit is a named constant here or a task/config value; logic files
 * carry no bare magic numbers. ASCII only. */
#ifndef DSO_COMMON_H
#define DSO_COMMON_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef DSO_VERSION_STRING
#define DSO_VERSION_STRING "unversioned" /* the Makefile passes the content of VERSION */
#endif

/* Marks a printf-style function so the compiler checks its arguments:
 * fmt_index and first_arg are 1-based parameter positions. */
#if defined(__GNUC__)
#define DSO_PRINTF(fmt_index, first_arg) __attribute__((format(printf, fmt_index, first_arg)))
#else
#define DSO_PRINTF(fmt_index, first_arg)
#endif

#define DSO_PATH_MAX 4096
#define DSO_NAME_MAX 64
#define DSO_TEXT_MAX 512
#define DSO_ERROR_MAX 1024
#define DSO_SHA256_HEX 65 /* 64 hex digits and the terminator */

/* A failure with a reason; every fallible call fills one. */
typedef struct dso_error {
    char message[DSO_ERROR_MAX];
} dso_error;

/* Fills err (when not NULL) and returns -1. */
int dso_fail(dso_error *err, const char *fmt, ...) DSO_PRINTF(2, 3);

/* Clocks. */
uint64_t dso_now_ms(void);   /* monotonic */
uint64_t dso_now_ns(void);   /* monotonic */
void dso_wall_iso(char *out, size_t cap); /* UTC, 2026-11-05T12:00:00Z */
void dso_sleep_ms(unsigned ms);

/* Strings. Truncation is reported: these return -1 when out is too small. */
int dso_copy(char *out, size_t cap, const char *text);
int dso_fmt(char *out, size_t cap, const char *fmt, ...) DSO_PRINTF(3, 4);
int dso_path_join(char *out, size_t cap, const char *a, const char *b);
bool dso_is_ascii_text(const char *text, size_t length);
bool dso_valid_name(const char *name); /* [a-z0-9_-]+, at most DSO_NAME_MAX-1 */

/* Files. Read returns a NUL-terminated heap buffer (length in *length when
 * not NULL), NULL with err on failure. */
char *dso_read_file(const char *path, size_t *length, dso_error *err);
/* For files someone else put there (the inbox): refuses anything but a
 * regular file (no symlinks, FIFOs or devices, which could block or never
 * end) and anything larger than max bytes. */
char *dso_read_regular_file(const char *path, size_t max, size_t *length, dso_error *err);
int dso_write_file(const char *path, const void *data, size_t length, dso_error *err);
/* Writes path.tmp then renames, so readers never see half a file. */
int dso_write_file_atomic(const char *path, const void *data, size_t length, dso_error *err);
int dso_append_file(const char *path, const char *text, dso_error *err);
bool dso_file_exists(const char *path);
bool dso_dir_exists(const char *path);
int dso_mkdirs(const char *path, dso_error *err);
/* Copies a file, keeping the executable bit. */
int dso_copy_file(const char *from, const char *to, dso_error *err);
/* Copies a directory tree (regular files, directories and symlinks as
 * links). skip names a directory basename to leave out (NULL none). */
int dso_copy_tree(const char *from, const char *to, const char *skip, dso_error *err);
int dso_remove_tree(const char *path, dso_error *err);
/* Absolute form of a path (realpath for existing paths). */
int dso_absolute(const char *path, char *out, size_t cap, dso_error *err);

/* SHA-256. */
typedef struct dso_sha256 {
    uint32_t state[8];
    uint64_t bytes;
    unsigned char block[64];
    size_t used;
} dso_sha256;

void dso_sha256_init(dso_sha256 *h);
void dso_sha256_update(dso_sha256 *h, const void *data, size_t length);
void dso_sha256_hex(dso_sha256 *h, char out[DSO_SHA256_HEX]);
void dso_sha256_text(const void *data, size_t length, char out[DSO_SHA256_HEX]);
int dso_sha256_file(const char *path, char out[DSO_SHA256_HEX], dso_error *err);

/* splitmix64, the generator every seeded choice in the engine uses. */
uint64_t dso_mix64(uint64_t *state);
uint64_t dso_hash_str(const char *text);

#endif
