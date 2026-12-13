/* dense-superoptimizer - child processes (see dso_proc.h). */
#define _GNU_SOURCE

#include "dso_proc.h"

#include "dso_common.h"
#include "dso_sandbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DSO_PROC_KILL_GRACE_MS 200u
#define DSO_PROC_STAT_MAX 512 /* enough of /proc/<pid>/stat to reach the process group */
#define DSO_PROC_FD_SCAN_MAX 65536 /* descriptors marked close-on-exec one by one without close_range */
#define DSO_PROC_REAPER_FAILED 125 /* the intermediate's or the reaper's exit status when the command was lost */
#define DSO_PROC_RELAY_SLACK_NS 2000000ull /* rusage rounding between the reaper's and the parent's view */
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#define DSO_CLOSE_RANGE_CLOEXEC (1u << 2)

void dso_proc_spec_init(dso_proc_spec *spec)
{
    memset(spec, 0, sizeof(*spec));
    spec->cpu = -1;
}

#define DSO_NORETURN __attribute__((noreturn))

static DSO_NORETURN void dso_child_fail(int fd, const char *what)
{
    char msg[256];
    int n = snprintf(msg, sizeof(msg), "%s: %s", what, strerror(errno));
    if (n > 0) {
        ssize_t w = write(fd, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1);
        (void)w;
    }
    _exit(127);
}

static int dso_open_out(const char *path)
{
    return open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}

/* Makes fd the child's descriptor target (0, 1 or 2). When the parent was
 * started with that descriptor closed, open() already returned it: it is
 * then in place and must not be closed again. */
static int dso_child_redirect(int fd, int target)
{
    if (fd < 0) return -1;
    if (fd == target) return 0;
    if (dup2(fd, target) < 0) return -1;
    close(fd);
    return 0;
}

static int dso_set_limit(int resource, uint64_t value)
{
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)value;
    rl.rlim_max = (rlim_t)value;
    return setrlimit(resource, &rl);
}

/* 1 when a process of group pgid other than a zombie is alive, 0 when none
 * is, -1 when /proc cannot be read (then nothing is known). */
static int dso_group_live(pid_t pgid)
{
    DIR *d;
    struct dirent *e;
    int live = 0;
    int self_pid = 0;
    FILE *self = fopen("/proc/self/stat", "r");
    if (self == NULL) return -1;
    int read_self = fscanf(self, "%d", &self_pid);
    fclose(self);
    /* Some containers expose a different PID namespace through procfs.
     * Such a view cannot prove that our group has finished. */
    if (read_self != 1 || self_pid != (int)getpid()) return -1;
    d = opendir("/proc");
    if (d == NULL) return -1;
    while (live == 0 && (e = readdir(d)) != NULL) {
        char path[64];
        char buf[DSO_PROC_STAT_MAX];
        const char *close_paren;
        char state = '?';
        int ppid = 0;
        int pgrp = 0;
        ssize_t n;
        int fd;
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        if (snprintf(path, sizeof(path), "/proc/%s/stat", e->d_name) >= (int)sizeof(path)) continue;
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue; /* it ended meanwhile */
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        /* "pid (comm) state ppid pgrp ...": comm may hold anything, the last ')' ends it */
        close_paren = strrchr(buf, ')');
        if (close_paren == NULL || sscanf(close_paren + 1, " %c %d %d", &state, &ppid, &pgrp) != 3) continue;
        if (pgrp == (int)pgid && state != 'Z' && state != 'X') live = 1;
    }
    closedir(d);
    return live;
}

/* Whether anything of the group is still running (a zombie waiting for its
 * new parent to reap it is not); unknown counts as running. */
static bool dso_group_remains(pid_t pgid)
{
    if (kill(-pgid, 0) != 0 && errno == ESRCH) return false;
    return dso_group_live(pgid) != 0;
}

/* Kills what is left of the group and waits, at most
 * DSO_PROC_GROUP_KILL_MS, until no live member is left. Returns false when
 * one still is (it ignored SIGKILL, for instance in uninterruptible sleep). */
static bool dso_group_kill(pid_t pgid)
{
    uint64_t until = dso_now_ns() + (uint64_t)DSO_PROC_GROUP_KILL_MS * 1000000u;
    for (;;) {
        (void)kill(-pgid, SIGKILL);
        if (!dso_group_remains(pgid)) return true;
        if (dso_now_ns() > until) return false;
        dso_sleep_ms(DSO_PROC_POLL_MS);
    }
}

/* The end of every run whose child was started: whatever of its group is
 * still alive is killed; on the normal exit path that makes the run not ok. */
static void dso_group_finish(pid_t pgid, dso_proc_result *res, bool leader_exited_normally)
{
    if (!dso_group_remains(pgid)) return;
    if (leader_exited_normally) {
        res->left_children = true;
        (void)dso_copy(res->error, sizeof(res->error), "processes of its group were still running after it exited; they were killed");
    }
    if (!dso_group_kill(pgid)) {
        (void)dso_fmt(res->error, sizeof(res->error), "processes of its group (%ld) were still running after it exited and survived SIGKILL",
                      (long)pgid);
        res->left_children = true;
    }
}

/* What the reaper of a sandboxed run tells the parent: the command's wait
 * status and rusage, and whether anything it started was still running. */
typedef struct dso_relay {
    uint64_t magic;
    int wait_status;
    int left_children;
    struct rusage ru;
} dso_relay;

#define DSO_RELAY_MAGIC 0x64736f72656c6179ull /* "dsorelay" */

static uint64_t dso_ru_cpu_ns(const struct rusage *ru)
{
    return (uint64_t)ru->ru_utime.tv_sec * 1000000000u + (uint64_t)ru->ru_utime.tv_usec * 1000u +
           (uint64_t)ru->ru_stime.tv_sec * 1000000000u + (uint64_t)ru->ru_stime.tv_usec * 1000u;
}

/* Every descriptor above stderr closes when the child execs (the report
 * pipe already does): a descriptor of the parent, such as a window's
 * display connection, must not reach a candidate. */
static void dso_child_cloexec(int report_fd)
{
    long max;
    int fd;
    if (syscall(SYS_close_range, 3u, ~0u, DSO_CLOSE_RANGE_CLOEXEC) == 0) return;
    max = sysconf(_SC_OPEN_MAX);
    if (max <= 0 || max > DSO_PROC_FD_SCAN_MAX) max = DSO_PROC_FD_SCAN_MAX;
    for (fd = 3; fd < (int)max; ++fd) {
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0 && !(flags & FD_CLOEXEC) && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) dso_child_fail(report_fd, "fcntl(FD_CLOEXEC)");
    }
}

/* The process that execs: CPU pin, limits, descriptors, the sandbox's
 * restrictions, the environment. Never returns. */
static DSO_NORETURN void dso_child_exec(const dso_proc_spec *spec, int report_fd)
{
    const dso_sandbox *sb = spec->sandbox;
    const char *what = "";
    if (spec->cpu >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(spec->cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) dso_child_fail(report_fd, "sched_setaffinity");
    }
    /* a limit that cannot be set is a host fault, not a silently different run */
    if (spec->cpu_limit_s > 0.0 && dso_set_limit(RLIMIT_CPU, (uint64_t)(spec->cpu_limit_s + 1.0)) != 0) {
        dso_child_fail(report_fd, "setrlimit(RLIMIT_CPU)");
    }
    if (spec->mem_limit_bytes > 0 && dso_set_limit(RLIMIT_AS, spec->mem_limit_bytes) != 0) dso_child_fail(report_fd, "setrlimit(RLIMIT_AS)");
    if (spec->file_limit_bytes > 0 && dso_set_limit(RLIMIT_FSIZE, spec->file_limit_bytes) != 0) {
        dso_child_fail(report_fd, "setrlimit(RLIMIT_FSIZE)");
    }
    if (dso_set_limit(RLIMIT_CORE, 0) != 0) dso_child_fail(report_fd, "setrlimit(RLIMIT_CORE)");
    dso_child_cloexec(report_fd);
    if (sb != NULL && dso_sandbox_restrict(sb, spec->rw_dirs, &what) != 0) dso_child_fail(report_fd, what);
    if (spec->clean_env) {
        static char *env[DSO_PROC_ENV_MAX + 8];
        static char path_var[DSO_PATH_MAX];
        static char home_var[DSO_PATH_MAX];
        static char tmp_var[DSO_PATH_MAX + 16];
        const char *p = getenv("PATH");
        const char *h = getenv("HOME");
        const char *tmp = spec->cwd != NULL ? spec->cwd : (sb != NULL && sb->active ? sb->tmp_dir : "/tmp");
        int n = 0;
        int i;
        (void)snprintf(path_var, sizeof(path_var), "PATH=%s", p != NULL ? p : "/usr/local/bin:/usr/bin:/bin");
        (void)snprintf(home_var, sizeof(home_var), "HOME=%s", h != NULL ? h : "/tmp");
        (void)snprintf(tmp_var, sizeof(tmp_var), "TMPDIR=%s", tmp);
        env[n++] = path_var;
        env[n++] = home_var;
        env[n++] = tmp_var;
        env[n++] = (char *)"LANG=C";
        env[n++] = (char *)"LC_ALL=C";
        for (i = 0; i < DSO_PROC_ENV_MAX && spec->env_extra[i] != NULL; ++i) env[n++] = (char *)spec->env_extra[i];
        env[n] = NULL;
        execvpe(spec->argv[0], (char *const *)spec->argv, env);
    } else {
        execvp(spec->argv[0], (char *const *)spec->argv);
    }
    dso_child_fail(report_fd, "exec");
}

/* The three standard descriptors. */
static void dso_child_redirect_std(const dso_proc_spec *spec, int report_fd)
{
    int fd;
    fd = open(spec->stdin_path != NULL ? spec->stdin_path : "/dev/null", O_RDONLY);
    if (dso_child_redirect(fd, 0) != 0) dso_child_fail(report_fd, "stdin");
    fd = spec->stdout_path != NULL ? dso_open_out(spec->stdout_path) : open("/dev/null", O_WRONLY);
    if (dso_child_redirect(fd, 1) != 0) dso_child_fail(report_fd, "stdout");
    if (spec->merge_stderr) {
        if (dup2(1, 2) < 0) dso_child_fail(report_fd, "stderr");
    } else {
        fd = spec->stderr_path != NULL ? dso_open_out(spec->stderr_path) : open("/dev/null", O_WRONLY);
        if (dso_child_redirect(fd, 2) != 0) dso_child_fail(report_fd, "stderr");
    }
}

/* The working directory and the three standard descriptors. */
static void dso_child_io(const dso_proc_spec *spec, int report_fd)
{
    if (spec->cwd != NULL && chdir(spec->cwd) != 0) dso_child_fail(report_fd, "chdir");
    dso_child_redirect_std(spec, report_fd);
}

/* The init of the run's PID namespace: starts the command, waits for it,
 * reaps what it orphans, and reports through relay_fd. As init it ignores
 * every signal sent from inside its namespace; SIGKILL from the parent, or
 * the end of the intermediate process (the death signal), ends it, and with
 * it everything in the namespace. Never returns. */
/* Adds the CPU time of b to a and keeps the larger peak memory. */
static void dso_ru_add(struct rusage *a, const struct rusage *b)
{
    a->ru_utime.tv_sec += b->ru_utime.tv_sec;
    a->ru_utime.tv_usec += b->ru_utime.tv_usec;
    a->ru_stime.tv_sec += b->ru_stime.tv_sec;
    a->ru_stime.tv_usec += b->ru_stime.tv_usec;
    a->ru_utime.tv_sec += a->ru_utime.tv_usec / 1000000;
    a->ru_utime.tv_usec %= 1000000;
    a->ru_stime.tv_sec += a->ru_stime.tv_usec / 1000000;
    a->ru_stime.tv_usec %= 1000000;
    if (b->ru_maxrss > a->ru_maxrss) a->ru_maxrss = b->ru_maxrss;
}

static DSO_NORETURN void dso_reaper(const dso_proc_spec *spec, int report_fd, int relay_fd)
{
    dso_relay rec;
    struct rusage ru;
    struct rusage orphans; /* the processes the command left to this one, reaped here */
    pid_t cmd;
    int st = 0;
    bool got = false;
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) dso_child_fail(report_fd, "prctl(PR_SET_PDEATHSIG)");
    cmd = fork();
    if (cmd < 0) dso_child_fail(report_fd, "fork (the command)");
    if (cmd == 0) {
        close(relay_fd); /* the command never holds the report it is judged by */
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) dso_child_fail(report_fd, "prctl(PR_SET_PDEATHSIG)");
        dso_child_exec(spec, report_fd);
    }
    close(report_fd);
    memset(&rec, 0, sizeof(rec));
    memset(&orphans, 0, sizeof(orphans));
    for (;;) {
        int ost = 0;
        pid_t w;
        memset(&ru, 0, sizeof(ru));
        w = wait4(-1, &ost, 0, &ru);
        if (w == cmd) {
            st = ost;
            got = true;
            break;
        }
        if (w > 0) dso_ru_add(&orphans, &ru);
        if (w < 0 && errno == ECHILD) break;
    }
    if (got) {
        struct rusage cmd_ru = ru;
        rec.magic = DSO_RELAY_MAGIC;
        rec.wait_status = st;
        for (;;) {
            struct rusage oru;
            pid_t w;
            memset(&oru, 0, sizeof(oru));
            w = wait4(-1, NULL, WNOHANG, &oru);
            if (w > 0) {
                dso_ru_add(&orphans, &oru);
                continue;
            }
            if (w == 0) rec.left_children = 1; /* still running: it ends with this process */
            break;
        }
        /* every process of the run counts, as it does in the parent's own
         * wait4 of the intermediate */
        dso_ru_add(&cmd_ru, &orphans);
        rec.ru = cmd_ru;
        if (write(relay_fd, &rec, sizeof(rec)) != (ssize_t)sizeof(rec)) _exit(DSO_PROC_REAPER_FAILED);
    }
    _exit(got ? 0 : DSO_PROC_REAPER_FAILED);
}

/* The intermediate process of a run with namespaces: enters them, then
 * starts the reaper and waits for it. Never returns. */
static DSO_NORETURN void dso_child_namespaced(const dso_proc_spec *spec, int report_fd, int relay_fd)
{
    const char *what = "";
    char inherited[DSO_PATH_MAX];
    bool have_cwd = getcwd(inherited, sizeof(inherited)) != NULL;
    pid_t reaper;
    int st = 0;
    /* the outputs are opened before the mounts: they are the parent's
     * files, wherever they are (a log beside the oracle's work directory) */
    dso_child_redirect_std(spec, report_fd);
    if (dso_sandbox_enter(spec->sandbox, spec->rw_dirs, &what) != 0) dso_child_fail(report_fd, what);
    /* the working directory after them, so it is seen through them: a
     * directory entered before them would still be the writable view */
    if (spec->cwd != NULL) {
        if (chdir(spec->cwd) != 0) dso_child_fail(report_fd, "chdir");
    } else if (have_cwd && chdir(inherited) != 0) {
        dso_child_fail(report_fd, "chdir (the working directory, through the sandbox's mounts)");
    }
    reaper = fork();
    if (reaper < 0) dso_child_fail(report_fd, "fork (the reaper)");
    if (reaper == 0) dso_reaper(spec, report_fd, relay_fd);
    /* a timeout sends the group SIGTERM, then SIGKILL after a grace period:
     * if this process ended at SIGTERM, the reaper's death signal would end
     * the command before its grace period did */
    signal(SIGTERM, SIG_IGN);
    close(relay_fd);
    close(report_fd);
    for (;;) {
        pid_t w = waitpid(reaper, &st, 0);
        if (w == reaper) break;
        if (w < 0 && errno != EINTR) _exit(DSO_PROC_REAPER_FAILED);
    }
    _exit(WIFEXITED(st) ? WEXITSTATUS(st) : DSO_PROC_REAPER_FAILED);
}

/* Moves a pipe end the child keeps above the standard descriptors (when
 * the parent was started with one of them closed, pipe2 returned it), so
 * redirecting stdin, stdout or stderr cannot overwrite it. */
static int dso_child_lift(int fd)
{
    int moved;
    if (fd < 0 || fd > 2) return fd;
    moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0) _exit(127);
    close(fd);
    return moved;
}

/* Reads the reaper's report: 1 with rec filled, 0 when there is none, -1
 * when what arrived is not exactly one report. */
static int dso_read_relay(int fd, dso_relay *rec)
{
    unsigned char buf[2 * sizeof(dso_relay)];
    size_t have = 0;
    for (;;) {
        ssize_t n = read(fd, buf + have, sizeof(buf) - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        have += (size_t)n;
        if (have == sizeof(buf)) break;
    }
    if (have == 0) return 0;
    if (have != sizeof(*rec)) return -1;
    memcpy(rec, buf, sizeof(*rec));
    return rec->magic == DSO_RELAY_MAGIC ? 1 : -1;
}

int dso_proc_run(const dso_proc_spec *spec, dso_proc_result *res)
{
    int report[2];
    int relay[2] = {-1, -1};
    pid_t pid;
    uint64_t start = dso_now_ns();
    uint64_t deadline = spec->timeout_s > 0.0 ? start + (uint64_t)(spec->timeout_s * 1e9) : 0;
    const dso_sandbox *sb = spec->sandbox != NULL && spec->sandbox->active ? spec->sandbox : NULL;
    bool namespaced = sb != NULL && sb->namespaces;
    struct rusage ru;
    int st = 0;
    char msg[256];
    ssize_t got;
    memset(res, 0, sizeof(*res));
    memset(&ru, 0, sizeof(ru));
    res->status = -1;
    if (spec->argv == NULL || spec->argv[0] == NULL) {
        (void)dso_copy(res->error, sizeof(res->error), "no command");
        res->spawn_failed = true;
        return -1;
    }
    /* non-blocking: a process stuck in the kernel that still holds a write
     * end cannot keep the parent from returning */
    if (pipe2(report, O_CLOEXEC | O_NONBLOCK) != 0) {
        (void)dso_fmt(res->error, sizeof(res->error), "pipe: %s", strerror(errno));
        res->spawn_failed = true;
        return -1;
    }
    if (namespaced && pipe2(relay, O_CLOEXEC | O_NONBLOCK) != 0) {
        (void)dso_fmt(res->error, sizeof(res->error), "pipe: %s", strerror(errno));
        close(report[0]);
        close(report[1]);
        res->spawn_failed = true;
        return -1;
    }
    fflush(NULL);
    pid = fork();
    if (pid < 0) {
        close(report[0]);
        close(report[1]);
        if (namespaced) {
            close(relay[0]);
            close(relay[1]);
        }
        (void)dso_fmt(res->error, sizeof(res->error), "fork: %s", strerror(errno));
        res->spawn_failed = true;
        return -1;
    }
    if (pid == 0) {
        close(report[0]);
        if (namespaced) close(relay[0]);
        report[1] = dso_child_lift(report[1]);
        if (namespaced) relay[1] = dso_child_lift(relay[1]);
        /* its own group, or the group cleanup could not reach what it
         * starts; a sandboxed run gets its own session too, so it has no
         * controlling terminal to inject input into */
        if (sb != NULL) {
            if (setsid() < 0) dso_child_fail(report[1], "setsid");
        } else if (setpgid(0, 0) != 0) {
            dso_child_fail(report[1], "setpgid");
        }
        signal(SIGPIPE, SIG_DFL);
        if (namespaced) dso_child_namespaced(spec, report[1], relay[1]);
        dso_child_io(spec, report[1]);
        dso_child_exec(spec, report[1]);
    }
    close(report[1]);
    if (namespaced) close(relay[1]);
    /* a sandboxed child makes its own session; a parent's setpgid would race it */
    if (sb == NULL) (void)setpgid(pid, pid);
    for (;;) {
        pid_t w = wait4(pid, &st, WNOHANG, &ru);
        if (w == pid) break;
        if (w < 0 && errno != EINTR) {
            /* the child cannot be waited for (SIGCHLD ignored by whoever started
             * us, or a stray reaper): nothing is known about how it ended, so it
             * is never reported as a success */
            (void)dso_fmt(res->error, sizeof(res->error), "wait4: %s", strerror(errno));
            (void)kill(pid, SIGKILL);
            (void)dso_group_kill(pid);
            close(report[0]);
            if (namespaced) close(relay[0]);
            res->wall_ns = dso_now_ns() - start;
            res->spawn_failed = true;
            res->status = -1;
            return 0;
        }
        if ((deadline != 0 && dso_now_ns() > deadline) || (spec->cancel != NULL && *spec->cancel != 0)) {
            if (deadline != 0 && dso_now_ns() > deadline) res->timed_out = true;
            else res->cancelled = true;
            (void)kill(-pid, SIGTERM);
            dso_sleep_ms(DSO_PROC_KILL_GRACE_MS);
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL); /* in case it had not made its group yet */
            while (wait4(pid, &st, 0, &ru) < 0 && errno == EINTR) {
            }
            dso_group_finish(pid, res, false);
            break;
        }
        dso_sleep_ms(DSO_PROC_POLL_MS);
    }
    res->wall_ns = dso_now_ns() - start;
    if (!res->timed_out && !res->cancelled) dso_group_finish(pid, res, true);
    res->cpu_ns = dso_ru_cpu_ns(&ru);
    res->max_rss_kb = ru.ru_maxrss;
    got = read(report[0], msg, sizeof(msg) - 1);
    close(report[0]);
    if (got > 0) {
        msg[got] = '\0';
        (void)dso_copy(res->error, sizeof(res->error), msg);
        res->spawn_failed = true;
        res->status = -1;
        if (namespaced) close(relay[0]);
        return 0;
    }
    if (namespaced) {
        dso_relay rec;
        int r;
        if (res->timed_out || res->cancelled) {
            close(relay[0]);
            return 0;
        }
        r = dso_read_relay(relay[0], &rec);
        close(relay[0]);
        if (r <= 0) {
            (void)dso_copy(res->error, sizeof(res->error),
                           r == 0 ? "the sandbox's reaper ended without reporting the command" : "the sandbox's reaper sent a malformed report");
            res->spawn_failed = true;
            res->status = -1;
            return 0;
        }
        /* the command's own CPU time can include no more than all of the
         * run: a larger one is not a report the reaper wrote */
        if (dso_ru_cpu_ns(&rec.ru) > res->cpu_ns + DSO_PROC_RELAY_SLACK_NS) {
            (void)dso_copy(res->error, sizeof(res->error), "the sandbox's reaper reported more CPU time than the whole run used");
            res->spawn_failed = true;
            res->status = -1;
            return 0;
        }
        st = rec.wait_status;
        if (sb->landlock) res->cpu_ns = dso_ru_cpu_ns(&rec.ru);
        res->max_rss_kb = rec.ru.ru_maxrss;
        if (rec.left_children) {
            res->left_children = true;
            (void)dso_copy(res->error, sizeof(res->error), "processes it started were still running after it exited; they were killed");
        }
    }
    if (WIFEXITED(st)) {
        res->status = WEXITSTATUS(st);
    } else if (WIFSIGNALED(st)) {
        res->signal = WTERMSIG(st);
        res->status = -1;
    }
    return 0;
}

bool dso_proc_ok(const dso_proc_result *res)
{
    return !res->spawn_failed && !res->timed_out && !res->cancelled && !res->left_children && res->signal == 0 && res->status == 0;
}

void dso_proc_describe(const dso_proc_result *res, char *out, size_t cap)
{
    if (res->spawn_failed) {
        (void)dso_fmt(out, cap, "could not start: %s", res->error);
    } else if (res->timed_out) {
        (void)dso_fmt(out, cap, "timed out after %.1f s", (double)res->wall_ns / 1e9);
    } else if (res->cancelled) {
        (void)dso_copy(out, cap, "cancelled");
    } else if (res->signal != 0) {
        (void)dso_fmt(out, cap, "killed by signal %d (%s)", res->signal, strsignal(res->signal));
    } else if (res->left_children) {
        (void)dso_fmt(out, cap, "exit %d, but %s", res->status, res->error);
    } else {
        (void)dso_fmt(out, cap, "exit %d", res->status);
    }
}

int dso_pin_thread(int cpu)
{
    cpu_set_t set;
    if (cpu < 0) return 0;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : -1;
}

int dso_cpu_count(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
}
