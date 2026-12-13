/* dense-superoptimizer - the measurement host: its stable facts (the
 * fingerprint every measurement records) and whether it is quiet enough to
 * time on (CPU busy share sampled from /proc/stat, the governor). */
#ifndef DSO_HOST_H
#define DSO_HOST_H

#include "cJSON.h"
#include "dso_common.h"

#include <stdbool.h>

#define DSO_HOST_CC_MAX 256      /* the compiler command the probe ran */
#define DSO_HOST_CPUSET_MAX 256  /* the allowed CPU set in list form, "0-3,6" */

typedef struct dso_host {
    char cpu_model[160];
    int cpus;
    char kernel[128];
    char machine[32];
    char governor[32];  /* of the measurement CPU; "unknown" when not reported */
    char cc[DSO_HOST_CC_MAX]; /* the compiler command probed (the task's build.cc); "" before a task is loaded */
    char compiler[200]; /* first line of <cc> --version */
    long mem_total_mb;
    int measure_cpu;    /* the CPU measurements are pinned to */
    /* observed process affinity, kept exactly as sched_getaffinity reports
     * it. measure_cpu is the separate intended target; it is never inserted
     * into this observed set (the GUI may keep itself off that CPU). */
    char allowed_cpus[DSO_HOST_CPUSET_MAX];
    char fingerprint[DSO_SHA256_HEX]; /* sha256 of the stable facts above */
} dso_host;

typedef struct dso_quiet {
    bool ok;
    double busy_pct;   /* last sample */
    double load1;
    int samples;
    double waited_s;
    char reason[160];
} dso_quiet;

/* Probes the host for measurements pinned to measure_cpu with programs
 * built by cc (the task's compiler). cc NULL or "" probes no compiler (the
 * compiler reads "none probed"): the state before a task is loaded, which
 * no calibration can match. A compiler that does not run or prints no
 * version, an affinity mask that cannot be read and a measurement CPU out
 * of range are errors. */
int dso_host_probe(dso_host *host, const char *cc, int measure_cpu, dso_error *err);
cJSON *dso_host_json(const dso_host *host);
/* Samples CPU busy over sample_ms until below max_busy_pct or settle_s runs
 * out. max_busy_pct <= 0 skips the check (ok). cancel stops the wait. */
void dso_host_quiet(double max_busy_pct, double settle_s, unsigned sample_ms, volatile int *cancel, dso_quiet *out);

#endif
