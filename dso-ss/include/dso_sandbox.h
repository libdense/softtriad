#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/* dense-superoptimizer - containment of what a candidate runs.
 *
 * Every process the evaluator starts for a candidate or a baseline (the
 * compilers, nm, the oracle and its runner, the project's build, tests and
 * benchmarks, diff) can run candidate code or is fed candidate bytes. With
 * the sandbox on, each of them runs under the layers this host offers, the
 * same for the baseline as for the candidate, so the comparison stays fair:
 *
 *   1. its own session (no controlling terminal), every inherited
 *      descriptor above stderr closed at exec, no_new_privs;
 *   2. Landlock: writes only in the run's own directories (its working
 *      directory and the directories of its output files, which the
 *      caller names in the spec: a candidate's directory, its tree copy),
 *      the archive's shared tmp/ and sandbox.rw_paths (plus /dev/null,
 *      /dev/zero and /dev/full); nothing else of the archive (the oracle
 *      and baseline runners in bin/, the corpus, the calibration, other
 *      candidates); reads are not restricted. ABI 4 and later also refuse
 *      TCP bind and connect when the network is off, ABI 6 and later keep
 *      signals and abstract unix sockets inside the sandbox;
 *   3. seccomp: socket(2) refused for every family when the network is
 *      off, and for AF_UNIX unless sandbox.unix_sockets (a pathname socket
 *      such as a tmux, X11 or D-Bus server is reachable through the file
 *      system, which Landlock before ABI 6 does not cover); io_uring_setup,
 *      x32 and foreign-architecture system calls refused;
 *   4. namespaces, when the kernel allows them unprivileged: a user
 *      namespace (the same uid inside), a mount namespace in which every
 *      sandbox.ro_paths entry (default the home directory) is read-only with
 *      the writable directories bound writable on top (this also refuses
 *      truncate(2), which Landlock leaves open before ABI 3), a PID
 *      namespace whose init is a small reaper (every descendant ends with
 *      the run, signals cannot leave it, and a process left running is
 *      still reported), a network namespace with only a loopback that is
 *      down, and a private SysV IPC namespace;
 *   5. no capabilities (also when dso runs as root), and the rlimits, the
 *      timeout and the clean environment dso_proc always applies.
 *
 * The plan is made once per task when the evaluator is prepared: what the
 * kernel offers, what the settings ask for and a probe that runs `true`
 * under the plan and checks that a write to the archive itself (outside
 * the run's own directories) is refused. "auto" drops a layer the host lacks and says so; "on"
 * refuses to prepare without it. The plan's summary is part of the
 * evaluator's runtime identity, so a calibration made under one plan does
 * not apply under another.
 *
 * The two child-side functions run in a forked child of a threaded
 * program: they make system calls only and read the plan, never allocate. */
#ifndef DSO_SANDBOX_H
#define DSO_SANDBOX_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dso_common.h"

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define DSO_SANDBOX_PATHS 8          /* ro_paths and rw_paths entries each */
#define DSO_SANDBOX_RW_MAX (DSO_SANDBOX_PATHS + 1) /* the archive's tmp, then rw_paths */
#define DSO_SANDBOX_FILTER_MAX 32    /* BPF filter instruction limit */
#define DSO_SANDBOX_MAP_MAX 64       /* "uid uid 1" */
#define DSO_SANDBOX_TMP "tmp"        /* the private TMPDIR, under the archive */
#define DSO_SANDBOX_PROBE_TIMEOUT_S 20.0

typedef enum dso_sbx_mode {
    DSO_SBX_AUTO = 0, /* use it when the host has it, and say so when it does not */
    DSO_SBX_ON,       /* refuse to prepare without it */
    DSO_SBX_OFF
} dso_sbx_mode;

const char *dso_sbx_mode_name(int mode);
/* "auto", "on" or "off" to the mode; -1 for anything else. */
int dso_sbx_mode_parse(const char *text);

/* The settings (config "sandbox"). */
typedef struct dso_sandbox_cfg {
    bool enabled;                 /* false: no layer but the rlimits, timeout and clean environment */
    int landlock;                 /* dso_sbx_mode */
    int namespaces;               /* dso_sbx_mode: user, mount, PID, network and IPC namespaces */
    bool network_none;            /* "network": "none" (default) or "host" */
    bool unix_sockets;            /* allow socket(AF_UNIX); off by default */
    int ro_count;
    char ro_paths[DSO_SANDBOX_PATHS][DSO_PATH_MAX]; /* "~" and "~/x" expand to the home directory */
    int rw_count;
    char rw_paths[DSO_SANDBOX_PATHS][DSO_PATH_MAX]; /* extra writable directories */
} dso_sandbox_cfg;

void dso_sandbox_cfg_defaults(dso_sandbox_cfg *cfg);

/* One classic BPF instruction, laid out as the kernel's struct sock_filter. */
typedef struct dso_bpf_insn {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
} dso_bpf_insn;

/* The prepared plan. A zeroed plan (active false) applies nothing. */
typedef struct dso_sandbox {
    bool active;                  /* at least one layer applies */
    bool landlock;
    int landlock_abi;             /* the ABI the rulesets are made for, 0 none */
    bool seccomp;
    unsigned short filter_len;
    dso_bpf_insn filter[DSO_SANDBOX_FILTER_MAX];
    bool namespaces;              /* user, mount, PID and IPC */
    bool network_none;            /* the network is refused (seccomp, and a network namespace with namespaces) */
    bool unix_sockets;
    int ro_count;
    char ro[DSO_SANDBOX_PATHS][DSO_PATH_MAX];  /* real paths of existing directories */
    int rw_count;
    char rw[DSO_SANDBOX_RW_MAX][DSO_PATH_MAX]; /* writable in every run, real paths: the archive's tmp, then rw_paths */
    char archive[DSO_PATH_MAX];   /* the task's archive (real path): writable only where a run names its own directories */
    char tmp_dir[DSO_PATH_MAX];   /* TMPDIR of a sandboxed child with no working directory */
    char uid_map[DSO_SANDBOX_MAP_MAX];
    char gid_map[DSO_SANDBOX_MAP_MAX];
    bool writes_contained;        /* the probe's write to the archive (not a directory of its run) was refused */
    char summary[DSO_TEXT_MAX];   /* the layers in use, one line; part of the runtime identity */
    char note[DSO_TEXT_MAX];      /* layers that are off and why, "" none */
} dso_sandbox;

/* The kernel's Landlock ABI version, 0 when it has none. */
int dso_sandbox_landlock_abi(void);

/* Makes the plan for the children of the task whose archive directory is
 * archive_root (it must exist) and probes it. Returns 0, or -1 when a layer
 * set to "on" is not available or the probe fails in a way auto cannot
 * recover from (err says why). A disabled sandbox gives an inactive plan
 * and 0. */
int dso_sandbox_plan(dso_sandbox *sb, const dso_sandbox_cfg *cfg, const char *archive_root, dso_error *err);
/* The same, planned as if the kernel's Landlock ABI were at most max_abi
 * (for tests of the older ABIs on a newer kernel). */
int dso_sandbox_plan_abi(dso_sandbox *sb, const dso_sandbox_cfg *cfg, const char *archive_root, int max_abi, dso_error *err);
/* Retires a plan (it holds no descriptors: every run makes its own
 * ruleset), so a stale copy applies nothing. */
void dso_sandbox_free(dso_sandbox *sb);

/* Child side, in the forked child before anything else of the plan: the
 * namespaces (unshare, the uid and gid maps) and the mounts; run_dirs (a
 * NULL-terminated list of real paths, the run's own writable directories)
 * are bound writable where they lie beneath a read-only path. On failure
 * returns -1 with *what naming the step (errno is kept). */
int dso_sandbox_enter(const dso_sandbox *sb, const char *const *run_dirs, const char **what);
/* Child side, in the process that execs, after the rlimits: no_new_privs,
 * a Landlock ruleset for the plan's and the run's writable directories,
 * seccomp, and every capability dropped. On failure returns -1 with *what
 * naming the step. */
int dso_sandbox_restrict(const dso_sandbox *sb, const char *const *run_dirs, const char **what);

#endif
