/* dense-superoptimizer - host fingerprint and quiet check (see dso_host.h). */
#define _GNU_SOURCE

#include "dso_host.h"

#include "dso_proc.h"

#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

#define DSO_HOST_CC_TIMEOUT_S 20.0
#define DSO_HOST_NO_COMPILER "none probed"

static void dso_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = '\0';
}

static void dso_ascii_only(char *s)
{
    for (; *s != '\0'; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c > 0x7e) *s = '?';
    }
}

static void dso_read_line(const char *path, char *out, size_t cap, const char *def)
{
    FILE *f = fopen(path, "r");
    (void)dso_copy(out, cap, def);
    if (f == NULL) return;
    if (fgets(out, (int)cap, f) == NULL) (void)dso_copy(out, cap, def);
    fclose(f);
    dso_trim(out);
}

/* The set in list form ("0-3,6"); -1 when it does not fit. */
static int dso_cpuset_list(const cpu_set_t *set, char *out, size_t cap)
{
    int cpu = 0;
    size_t n = 0;
    out[0] = '\0';
    while (cpu < CPU_SETSIZE) {
        int last;
        int k;
        if (!CPU_ISSET(cpu, set)) {
            cpu++;
            continue;
        }
        last = cpu;
        while (last + 1 < CPU_SETSIZE && CPU_ISSET(last + 1, set)) last++;
        k = last > cpu ? snprintf(out + n, cap - n, "%s%d-%d", n > 0 ? "," : "", cpu, last)
                       : snprintf(out + n, cap - n, "%s%d", n > 0 ? "," : "", cpu);
        if (k < 0 || (size_t)k >= cap - n) return -1;
        n += (size_t)k;
        cpu = last + 1;
    }
    return 0;
}

/* The first line of `cc --version`; a compiler that cannot run or says
 * nothing is an error, never "unknown". */
static int dso_probe_compiler(const char *cc, char *out, size_t cap, dso_error *err)
{
    dso_proc_spec spec;
    dso_proc_result res;
    const char *argv[3];
    char tmp[DSO_PATH_MAX];
    char *text;
    char *nl;
    argv[0] = cc;
    argv[1] = "--version";
    argv[2] = NULL;
    /* a private file made by mkstemp: a predictable name in a shared
     * directory could be a link someone else put there */
    {
        const char *dir = getenv("TMPDIR");
        int fd;
        if (dir == NULL || dir[0] == '\0') dir = "/tmp";
        if (dso_fmt(tmp, sizeof(tmp), "%s/dso-cc-version-XXXXXX", dir) != 0) return dso_fail(err, "TMPDIR is too long");
        fd = mkstemp(tmp);
        if (fd < 0) return dso_fail(err, "cannot create a temporary file in %s: %s", dir, strerror(errno));
        close(fd);
    }
    dso_proc_spec_init(&spec);
    spec.argv = argv;
    spec.stdout_path = tmp;
    spec.merge_stderr = true;
    spec.timeout_s = DSO_HOST_CC_TIMEOUT_S;
    if (dso_proc_run(&spec, &res) != 0 || !dso_proc_ok(&res)) {
        char d[160];
        dso_proc_describe(&res, d, sizeof(d));
        (void)unlink(tmp);
        return dso_fail(err, "the task's compiler '%s' does not run (%s): it builds every candidate, so the evaluator cannot start", cc,
                        d);
    }
    text = dso_read_file(tmp, NULL, err);
    (void)unlink(tmp);
    if (text == NULL) return dso_fail(err, "cannot read the version of the task's compiler '%s'", cc);
    nl = strchr(text, '\n');
    if (nl != NULL) *nl = '\0';
    dso_trim(text);
    if (text[0] == '\0') {
        free(text);
        return dso_fail(err, "the task's compiler '%s' printed no version line for --version", cc);
    }
    (void)dso_copy(out, cap, text);
    free(text);
    return 0;
}

int dso_host_probe(dso_host *host, const char *cc, int measure_cpu, dso_error *err)
{
    FILE *f;
    char line[512];
    struct utsname un;
    char path[DSO_PATH_MAX];
    char text[2048];
    dso_sha256 h;
    cpu_set_t allowed;
    memset(host, 0, sizeof(*host));
    if (measure_cpu < 0 || measure_cpu >= CPU_SETSIZE) return dso_fail(err, "measurement CPU %d is out of range", measure_cpu);
    host->measure_cpu = measure_cpu;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        return dso_fail(err, "cannot read the CPUs this process may run on: %s", strerror(errno));
    }
    if (dso_cpuset_list(&allowed, host->allowed_cpus, sizeof(host->allowed_cpus)) != 0) {
        return dso_fail(err, "the allowed CPU set does not fit in %d characters", DSO_HOST_CPUSET_MAX);
    }
    (void)dso_copy(host->cpu_model, sizeof(host->cpu_model), "unknown");
    f = fopen("/proc/cpuinfo", "r");
    if (f != NULL) {
        while (fgets(line, sizeof(line), f) != NULL) {
            if (strncmp(line, "model name", 10) == 0 || strncmp(line, "Model", 5) == 0) {
                char *colon = strchr(line, ':');
                if (colon != NULL) {
                    char *v = colon + 1;
                    while (*v == ' ' || *v == '\t') ++v;
                    (void)dso_copy(host->cpu_model, sizeof(host->cpu_model), v);
                    dso_trim(host->cpu_model);
                    break;
                }
            }
        }
        fclose(f);
    }
    host->cpus = dso_cpu_count();
    if (uname(&un) == 0) {
        (void)dso_fmt(host->kernel, sizeof(host->kernel), "%s %s", un.sysname, un.release);
        (void)dso_copy(host->machine, sizeof(host->machine), un.machine);
    }
    (void)dso_fmt(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor", measure_cpu);
    dso_read_line(path, host->governor, sizeof(host->governor), "unknown");
    f = fopen("/proc/meminfo", "r");
    if (f != NULL) {
        while (fgets(line, sizeof(line), f) != NULL) {
            long kb;
            if (sscanf(line, "MemTotal: %ld kB", &kb) == 1) {
                host->mem_total_mb = kb / 1024;
                break;
            }
        }
        fclose(f);
    }
    (void)dso_copy(host->compiler, sizeof(host->compiler), DSO_HOST_NO_COMPILER);
    if (cc != NULL && cc[0] != '\0') {
        if (dso_copy(host->cc, sizeof(host->cc), cc) != 0) return dso_fail(err, "the compiler command '%.80s...' is too long", cc);
        if (dso_probe_compiler(cc, host->compiler, sizeof(host->compiler), err) != 0) return -1;
    }
    dso_ascii_only(host->cpu_model);
    dso_ascii_only(host->cc);
    dso_ascii_only(host->compiler);
    dso_ascii_only(host->kernel);
    /* the measurement setup is part of the host: a calibration on another
     * CPU, another CPU set or with another compiler does not apply */
    (void)dso_fmt(text, sizeof(text), "%s|%d|%s|%s|%s|%s|%s|%ld|cpu %d|allowed %s", host->cpu_model, host->cpus, host->kernel,
                  host->machine, host->governor, host->cc, host->compiler, host->mem_total_mb, host->measure_cpu, host->allowed_cpus);
    dso_sha256_init(&h);
    dso_sha256_update(&h, text, strlen(text));
    dso_sha256_hex(&h, host->fingerprint);
    return 0;
}

cJSON *dso_host_json(const dso_host *host)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "cpu_model", host->cpu_model);
    cJSON_AddNumberToObject(o, "cpus", host->cpus);
    cJSON_AddStringToObject(o, "kernel", host->kernel);
    cJSON_AddStringToObject(o, "machine", host->machine);
    cJSON_AddStringToObject(o, "governor", host->governor);
    cJSON_AddStringToObject(o, "cc", host->cc);
    cJSON_AddStringToObject(o, "compiler", host->compiler);
    cJSON_AddNumberToObject(o, "mem_total_mb", (double)host->mem_total_mb);
    cJSON_AddNumberToObject(o, "measure_cpu", host->measure_cpu);
    cJSON_AddStringToObject(o, "allowed_cpus", host->allowed_cpus);
    cJSON_AddStringToObject(o, "fingerprint", host->fingerprint);
    return o;
}

typedef struct dso_cpu_times {
    unsigned long long busy;
    unsigned long long total;
} dso_cpu_times;

static int dso_read_cpu_times(dso_cpu_times *t)
{
    FILE *f = fopen("/proc/stat", "r");
    unsigned long long v[10] = {0};
    int n;
    if (f == NULL) return -1;
    n = fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6],
               &v[7], &v[8], &v[9]);
    fclose(f);
    if (n < 4) return -1;
    /* user nice system idle iowait irq softirq steal: iowait counts as idle */
    t->total = v[0] + v[1] + v[2] + v[3] + v[4] + v[5] + v[6] + v[7];
    t->busy = t->total - v[3] - v[4];
    return 0;
}

void dso_host_quiet(double max_busy_pct, double settle_s, unsigned sample_ms, volatile int *cancel, dso_quiet *out)
{
    uint64_t start = dso_now_ms();
    memset(out, 0, sizeof(*out));
    {
        double l[1];
        if (getloadavg(l, 1) == 1) out->load1 = l[0];
    }
    if (max_busy_pct <= 0.0) {
        out->ok = true;
        (void)dso_copy(out->reason, sizeof(out->reason), "quiet check off");
        return;
    }
    if (sample_ms == 0) sample_ms = 500;
    for (;;) {
        dso_cpu_times a;
        dso_cpu_times b;
        if (dso_read_cpu_times(&a) != 0) {
            (void)dso_copy(out->reason, sizeof(out->reason), "cannot read /proc/stat");
            return;
        }
        dso_sleep_ms(sample_ms);
        if (dso_read_cpu_times(&b) != 0) {
            (void)dso_copy(out->reason, sizeof(out->reason), "cannot read /proc/stat");
            return;
        }
        out->samples++;
        out->busy_pct = b.total > a.total ? 100.0 * (double)(b.busy - a.busy) / (double)(b.total - a.total) : 0.0;
        out->waited_s = (double)(dso_now_ms() - start) / 1000.0;
        if (out->busy_pct <= max_busy_pct) {
            out->ok = true;
            (void)dso_fmt(out->reason, sizeof(out->reason), "quiet: %.1f%% busy", out->busy_pct);
            return;
        }
        if (out->waited_s >= settle_s || (cancel != NULL && *cancel != 0)) {
            (void)dso_fmt(out->reason, sizeof(out->reason), "host not quiet: %.1f%% busy after %.0f s (limit %.0f%%)",
                          out->busy_pct, out->waited_s, max_busy_pct);
            return;
        }
    }
}
