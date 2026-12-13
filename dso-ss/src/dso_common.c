/* dense-superoptimizer - shared helpers (see dso_common.h). */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "dso_common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DSO_COPY_CHUNK 65536

int dso_fail(dso_error *err, const char *fmt, ...)
{
    if (err != NULL) {
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(err->message, sizeof(err->message), fmt, ap);
        va_end(ap);
    }
    return -1;
}

uint64_t dso_now_ms(void)
{
    return dso_now_ns() / 1000000u;
}

uint64_t dso_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

void dso_wall_iso(char *out, size_t cap)
{
    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    (void)strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

void dso_sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

int dso_copy(char *out, size_t cap, const char *text)
{
    size_t n = strlen(text);
    if (cap == 0) return -1;
    if (n >= cap) {
        memcpy(out, text, cap - 1);
        out[cap - 1] = '\0';
        return -1;
    }
    memcpy(out, text, n + 1);
    return 0;
}

int dso_fmt(char *out, size_t cap, const char *fmt, ...)
{
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

int dso_path_join(char *out, size_t cap, const char *a, const char *b)
{
    size_t la = strlen(a);
    if (la > 0 && a[la - 1] == '/') return dso_fmt(out, cap, "%s%s", a, b);
    return dso_fmt(out, cap, "%s/%s", a, b);
}

bool dso_is_ascii_text(const char *text, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c == '\t' || c == '\n' || c == '\r') continue;
        if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
}

bool dso_valid_name(const char *name)
{
    size_t i;
    size_t n = strlen(name);
    if (n == 0 || n >= DSO_NAME_MAX) return false;
    for (i = 0; i < n; ++i) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
    }
    return true;
}

char *dso_read_file(const char *path, size_t *length, dso_error *err)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    size_t cap = 0;
    size_t n = 0;
    if (f == NULL) {
        (void)dso_fail(err, "cannot open %s: %s", path, strerror(errno));
        return NULL;
    }
    for (;;) {
        size_t got;
        if (cap - n < DSO_COPY_CHUNK + 1) {
            size_t ncap = cap == 0 ? DSO_COPY_CHUNK * 2 : cap * 2;
            char *nb = (char *)realloc(buf, ncap);
            if (nb == NULL) {
                free(buf);
                fclose(f);
                (void)dso_fail(err, "out of memory reading %s", path);
                return NULL;
            }
            buf = nb;
            cap = ncap;
        }
        got = fread(buf + n, 1, cap - n - 1, f);
        n += got;
        if (got == 0) break;
    }
    if (ferror(f)) {
        free(buf);
        fclose(f);
        (void)dso_fail(err, "cannot read %s", path);
        return NULL;
    }
    fclose(f);
    buf[n] = '\0';
    if (length != NULL) *length = n;
    return buf;
}

char *dso_read_regular_file(const char *path, size_t max, size_t *length, dso_error *err)
{
    struct stat st;
    char *buf;
    size_t n = 0;
    int fd;
    if (max > SIZE_MAX - 2u) {
        (void)dso_fail(err, "file size limit is too large");
        return NULL;
    }
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        (void)dso_fail(err, "cannot open %s: %s", path, strerror(errno));
        return NULL;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        (void)dso_fail(err, "%s is not a regular file", path);
        return NULL;
    }
    if ((uint64_t)st.st_size > (uint64_t)max) {
        close(fd);
        (void)dso_fail(err, "%s is larger than %zu bytes", path, max);
        return NULL;
    }
    buf = (char *)malloc(max + 2u);
    if (buf == NULL) {
        close(fd);
        (void)dso_fail(err, "out of memory reading %s", path);
        return NULL;
    }
    /* read at most max + 1 bytes: a file that grows while it is read is refused */
    while (n <= max) {
        ssize_t got = read(fd, buf + n, max + 1u - n);
        if (got < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            (void)dso_fail(err, "cannot read %s: %s", path, strerror(errno));
            return NULL;
        }
        if (got == 0) break;
        n += (size_t)got;
    }
    close(fd);
    if (n > max) {
        free(buf);
        (void)dso_fail(err, "%s is larger than %zu bytes", path, max);
        return NULL;
    }
    buf[n] = '\0';
    if (length != NULL) *length = n;
    return buf;
}

int dso_write_file(const char *path, const void *data, size_t length, dso_error *err)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) return dso_fail(err, "cannot create %s: %s", path, strerror(errno));
    if (length > 0 && fwrite(data, 1, length, f) != length) {
        fclose(f);
        return dso_fail(err, "cannot write %s", path);
    }
    if (fclose(f) != 0) return dso_fail(err, "cannot close %s: %s", path, strerror(errno));
    return 0;
}

int dso_write_file_atomic(const char *path, const void *data, size_t length, dso_error *err)
{
    char tmp[DSO_PATH_MAX];
    if (dso_fmt(tmp, sizeof(tmp), "%s.tmp", path) != 0) return dso_fail(err, "path too long: %s", path);
    if (dso_write_file(tmp, data, length, err) != 0) return -1;
    if (rename(tmp, path) != 0) return dso_fail(err, "cannot rename %s: %s", tmp, strerror(errno));
    return 0;
}

int dso_append_file(const char *path, const char *text, dso_error *err)
{
    FILE *f = fopen(path, "ab");
    size_t n = strlen(text);
    if (f == NULL) return dso_fail(err, "cannot open %s: %s", path, strerror(errno));
    if (n > 0 && fwrite(text, 1, n, f) != n) {
        fclose(f);
        return dso_fail(err, "cannot append to %s", path);
    }
    if (fclose(f) != 0) return dso_fail(err, "cannot close %s", path);
    return 0;
}

bool dso_file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool dso_dir_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int dso_mkdirs(const char *path, dso_error *err)
{
    char tmp[DSO_PATH_MAX];
    size_t i;
    if (dso_copy(tmp, sizeof(tmp), path) != 0) return dso_fail(err, "path too long: %s", path);
    for (i = 1; tmp[i] != '\0'; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return dso_fail(err, "cannot create %s: %s", tmp, strerror(errno));
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return dso_fail(err, "cannot create %s: %s", tmp, strerror(errno));
    return 0;
}

int dso_copy_file(const char *from, const char *to, dso_error *err)
{
    int in = open(from, O_RDONLY);
    int out;
    struct stat st;
    char buf[DSO_COPY_CHUNK];
    if (in < 0) return dso_fail(err, "cannot open %s: %s", from, strerror(errno));
    if (fstat(in, &st) != 0) {
        close(in);
        return dso_fail(err, "cannot stat %s", from);
    }
    out = open(to, O_WRONLY | O_CREAT | O_TRUNC, (st.st_mode & 0111) ? 0755 : 0644);
    if (out < 0) {
        close(in);
        return dso_fail(err, "cannot create %s: %s", to, strerror(errno));
    }
    for (;;) {
        ssize_t got = read(in, buf, sizeof(buf));
        ssize_t off = 0;
        if (got < 0) {
            if (errno == EINTR) continue;
            close(in);
            close(out);
            return dso_fail(err, "cannot read %s", from);
        }
        if (got == 0) break;
        while (off < got) {
            ssize_t put = write(out, buf + off, (size_t)(got - off));
            if (put < 0) {
                if (errno == EINTR) continue;
                close(in);
                close(out);
                return dso_fail(err, "cannot write %s", to);
            }
            off += put;
        }
    }
    close(in);
    if (close(out) != 0) return dso_fail(err, "cannot close %s", to);
    return 0;
}

int dso_copy_tree(const char *from, const char *to, const char *skip, dso_error *err)
{
    DIR *d;
    struct dirent *e;
    struct stat st;
    if (lstat(from, &st) != 0) return dso_fail(err, "cannot stat %s: %s", from, strerror(errno));
    if (S_ISREG(st.st_mode)) return dso_copy_file(from, to, err);
    if (!S_ISDIR(st.st_mode)) return dso_fail(err, "%s is neither a file nor a directory", from);
    if (dso_mkdirs(to, err) != 0) return -1;
    d = opendir(from);
    if (d == NULL) return dso_fail(err, "cannot open %s: %s", from, strerror(errno));
    while ((e = readdir(d)) != NULL) {
        char a[DSO_PATH_MAX];
        char b[DSO_PATH_MAX];
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if (skip != NULL && strcmp(e->d_name, skip) == 0) continue;
        if (dso_path_join(a, sizeof(a), from, e->d_name) != 0 || dso_path_join(b, sizeof(b), to, e->d_name) != 0) {
            closedir(d);
            return dso_fail(err, "path too long under %s", from);
        }
        if (lstat(a, &st) != 0) {
            closedir(d);
            return dso_fail(err, "cannot stat %s", a);
        }
        if (S_ISLNK(st.st_mode)) {
            char target[DSO_PATH_MAX];
            ssize_t n = readlink(a, target, sizeof(target) - 1);
            if (n < 0) {
                closedir(d);
                return dso_fail(err, "cannot read link %s", a);
            }
            target[n] = '\0';
            (void)unlink(b);
            if (symlink(target, b) != 0) {
                closedir(d);
                return dso_fail(err, "cannot create link %s", b);
            }
        } else if (S_ISDIR(st.st_mode)) {
            if (dso_copy_tree(a, b, skip, err) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (dso_copy_file(a, b, err) != 0) {
                closedir(d);
                return -1;
            }
        }
    }
    closedir(d);
    return 0;
}

int dso_remove_tree(const char *path, dso_error *err)
{
    struct stat st;
    DIR *d;
    struct dirent *e;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : dso_fail(err, "cannot stat %s", path);
    if (!S_ISDIR(st.st_mode)) {
        if (unlink(path) != 0) return dso_fail(err, "cannot remove %s: %s", path, strerror(errno));
        return 0;
    }
    d = opendir(path);
    if (d == NULL) return dso_fail(err, "cannot open %s", path);
    while ((e = readdir(d)) != NULL) {
        char a[DSO_PATH_MAX];
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if (dso_path_join(a, sizeof(a), path, e->d_name) != 0) {
            closedir(d);
            return dso_fail(err, "path too long under %s", path);
        }
        if (dso_remove_tree(a, err) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    if (rmdir(path) != 0) return dso_fail(err, "cannot remove %s: %s", path, strerror(errno));
    return 0;
}

int dso_absolute(const char *path, char *out, size_t cap, dso_error *err)
{
    char buf[PATH_MAX];
    if (realpath(path, buf) != NULL) {
        if (dso_copy(out, cap, buf) != 0) return dso_fail(err, "path too long: %s", buf);
        return 0;
    }
    if (path[0] == '/') {
        if (dso_copy(out, cap, path) != 0) return dso_fail(err, "path too long: %s", path);
        return 0;
    }
    if (getcwd(buf, sizeof(buf)) == NULL) return dso_fail(err, "cannot read the working directory");
    if (dso_path_join(out, cap, buf, path) != 0) return dso_fail(err, "path too long: %s", path);
    return 0;
}

/* ---------------------------------------------------------------------- */
/* SHA-256 (FIPS 180-4)                                                    */
/* ---------------------------------------------------------------------- */

static const uint32_t dso_k256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t dso_ror(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void dso_sha256_block(dso_sha256 *h, const unsigned char *p)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, k;
    int i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = dso_ror(w[i - 15], 7) ^ dso_ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = dso_ror(w[i - 2], 17) ^ dso_ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h->state[0];
    b = h->state[1];
    c = h->state[2];
    d = h->state[3];
    e = h->state[4];
    f = h->state[5];
    g = h->state[6];
    k = h->state[7];
    for (i = 0; i < 64; ++i) {
        uint32_t s1 = dso_ror(e, 6) ^ dso_ror(e, 11) ^ dso_ror(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = k + s1 + ch + dso_k256[i] + w[i];
        uint32_t s0 = dso_ror(a, 2) ^ dso_ror(a, 13) ^ dso_ror(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + mj;
        k = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h->state[0] += a;
    h->state[1] += b;
    h->state[2] += c;
    h->state[3] += d;
    h->state[4] += e;
    h->state[5] += f;
    h->state[6] += g;
    h->state[7] += k;
}

void dso_sha256_init(dso_sha256 *h)
{
    static const uint32_t iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(h->state, iv, sizeof(iv));
    h->bytes = 0;
    h->used = 0;
}

void dso_sha256_update(dso_sha256 *h, const void *data, size_t length)
{
    const unsigned char *p = (const unsigned char *)data;
    h->bytes += length;
    while (length > 0) {
        size_t take = 64 - h->used;
        if (take > length) take = length;
        memcpy(h->block + h->used, p, take);
        h->used += take;
        p += take;
        length -= take;
        if (h->used == 64) {
            dso_sha256_block(h, h->block);
            h->used = 0;
        }
    }
}

void dso_sha256_hex(dso_sha256 *h, char out[DSO_SHA256_HEX])
{
    static const char hexd[] = "0123456789abcdef";
    uint64_t bits = h->bytes * 8u;
    unsigned char pad = 0x80;
    unsigned char zero = 0;
    unsigned char len[8];
    int i;
    dso_sha256_update(h, &pad, 1);
    while (h->used != 56) dso_sha256_update(h, &zero, 1);
    for (i = 0; i < 8; ++i) len[i] = (unsigned char)(bits >> (56 - 8 * i));
    dso_sha256_update(h, len, 8);
    for (i = 0; i < 32; ++i) {
        unsigned char b = (unsigned char)(h->state[i / 4] >> (24 - 8 * (i % 4)));
        out[2 * i] = hexd[b >> 4];
        out[2 * i + 1] = hexd[b & 15u];
    }
    out[64] = '\0';
}

void dso_sha256_text(const void *data, size_t length, char out[DSO_SHA256_HEX])
{
    dso_sha256 h;
    dso_sha256_init(&h);
    dso_sha256_update(&h, data, length);
    dso_sha256_hex(&h, out);
}

int dso_sha256_file(const char *path, char out[DSO_SHA256_HEX], dso_error *err)
{
    size_t n = 0;
    char *data = dso_read_file(path, &n, err);
    if (data == NULL) return -1;
    dso_sha256_text(data, n, out);
    free(data);
    return 0;
}

uint64_t dso_mix64(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

uint64_t dso_hash_str(const char *text)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (; *text != '\0'; ++text) {
        h ^= (unsigned char)*text;
        h *= 0x100000001b3ULL;
    }
    return h;
}
