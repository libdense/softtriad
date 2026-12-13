/* dense-superoptimizer - child processes with bounded resources.
 *
 * Every compiler, harness and benchmark the evaluator runs goes through
 * dso_proc_run: its own process group, a wall-clock timeout, CPU time,
 * address space and file size limits, an optional CPU pin, a clean
 * environment, stdin from /dev/null or a file, output to files, and the
 * child's own CPU time from wait4. An exec failure is told apart from a
 * program that itself exits 127 by a close-on-exec pipe; a failed process
 * group, CPU pin or resource limit is reported through the same pipe, so a
 * child never runs under limits other than the ones asked for.
 *
 * A run is complete only when its whole process group has ended: when the
 * leader exits while another process of its group is still alive (a
 * background worker), that group is killed and the run is reported as not
 * ok (left_children), so a caller never publishes its sample. Every exit
 * path ends with a bounded kill of whatever is left of the group.
 *
 * With a sandbox plan (dso_sandbox.h) the child starts its own session and
 * applies the plan's layers. When the plan has namespaces, the forked child
 * enters them and starts a reaper, the init of a new PID namespace, which
 * starts the command and waits for it: whatever the command leaves behind,
 * even a process that started a session of its own, ends with the run, and
 * the reaper reports one left running as left_children. The reaper passes
 * the command's exit status and the CPU time of the command and of every
 * process it started (the ones it waited for and the orphans the reaper
 * reaped) back through a pipe the command cannot write to; when Landlock
 * is not in the plan (so nothing keeps the command from reaching the
 * reaper) the CPU time is the one the parent's own wait4 reports, which
 * covers the same processes plus the small cost of the two in between.
 * On a timeout or a cancel the command gets SIGTERM and the grace period
 * before SIGKILL, with or without namespaces. Every descriptor above
 * stderr is closed when the command execs, with or without a plan. */
#ifndef DSO_PROC_H
#define DSO_PROC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct dso_sandbox;

#define DSO_PROC_ENV_MAX 16
#define DSO_PROC_RW_DIRS 4  /* a sandboxed run's own writable directories, at most */
#define DSO_PROC_POLL_MS 2u
#define DSO_PROC_GROUP_KILL_MS 2000u /* how long a killed group may take to be gone */

typedef struct dso_proc_spec {
    const char *const *argv;       /* argv[0] is looked up on PATH */
    const char *cwd;               /* NULL: inherit */
    const char *stdin_path;        /* NULL: /dev/null */
    const char *stdout_path;       /* NULL: /dev/null */
    const char *stderr_path;       /* NULL: /dev/null unless merge_stderr */
    bool merge_stderr;             /* stderr to the stdout file */
    double timeout_s;              /* wall clock; 0 none */
    double cpu_limit_s;            /* RLIMIT_CPU; 0 none */
    uint64_t mem_limit_bytes;      /* RLIMIT_AS; 0 none */
    uint64_t file_limit_bytes;     /* RLIMIT_FSIZE; 0 none */
    int cpu;                       /* pin to this CPU; -1 none */
    bool clean_env;                /* PATH, HOME, LANG=C, LC_ALL=C, TMPDIR, plus env_extra */
    const char *env_extra[DSO_PROC_ENV_MAX]; /* "KEY=VALUE", NULL-terminated */
    volatile int *cancel;          /* when it becomes nonzero the child group is killed */
    const struct dso_sandbox *sandbox; /* NULL or an inactive plan: no containment beyond the above */
    /* with a sandbox: the run's own writable directories (real paths,
     * NULL-terminated), beside the plan's tmp and rw_paths; everything else
     * is read-only to it */
    const char *rw_dirs[DSO_PROC_RW_DIRS + 1];
} dso_proc_spec;

typedef struct dso_proc_result {
    int status;        /* exit code; -1 when killed by a signal or not started */
    int signal;        /* terminating signal, 0 none */
    bool timed_out;
    bool cancelled;
    bool spawn_failed; /* setpgid, chdir, redirection, pin, rlimit, a sandbox layer or exec failed: a host fault */
    bool left_children; /* the leader exited with other processes of its group alive; they were killed */
    uint64_t wall_ns;
    uint64_t cpu_ns;   /* user + system time of the child */
    long max_rss_kb;
    char error[256];
} dso_proc_result;

void dso_proc_spec_init(dso_proc_spec *spec);
/* Returns 0 when the child was started and waited for (whatever its exit
 * status), -1 when it could not be started (res->error says why). */
int dso_proc_run(const dso_proc_spec *spec, dso_proc_result *res);
/* True when the child exited 0 within its limits and left nothing running. */
bool dso_proc_ok(const dso_proc_result *res);
/* A short description: "exit 1", "signal 11 (SIGSEGV)", "timed out after 30 s". */
void dso_proc_describe(const dso_proc_result *res, char *out, size_t cap);
/* Pins the calling thread to cpu (-1: no change). Returns 0 or -1. */
int dso_pin_thread(int cpu);
int dso_cpu_count(void);

#endif
