/* dense-superoptimizer - containment of what a candidate runs (see
 * dso_sandbox.h). */
#define _GNU_SOURCE

#include "dso_sandbox.h"

#include "dso_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

/* Landlock, defined here rather than taken from <linux/landlock.h>, whose
 * copy on an older system lacks the later ABIs. */
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif

#define DSO_LL_CREATE_VERSION (1u << 0)
#define DSO_LL_RULE_PATH_BENEATH 1
#define DSO_LL_FS_WRITE_FILE (1ull << 1)
#define DSO_LL_FS_REMOVE_DIR (1ull << 4)
#define DSO_LL_FS_REMOVE_FILE (1ull << 5)
#define DSO_LL_FS_MAKE_CHAR (1ull << 6)
#define DSO_LL_FS_MAKE_DIR (1ull << 7)
#define DSO_LL_FS_MAKE_REG (1ull << 8)
#define DSO_LL_FS_MAKE_SOCK (1ull << 9)
#define DSO_LL_FS_MAKE_FIFO (1ull << 10)
#define DSO_LL_FS_MAKE_BLOCK (1ull << 11)
#define DSO_LL_FS_MAKE_SYM (1ull << 12)
#define DSO_LL_FS_REFER (1ull << 13)    /* ABI 2 */
#define DSO_LL_FS_TRUNCATE (1ull << 14) /* ABI 3 */
#define DSO_LL_NET_BIND_TCP (1ull << 0) /* ABI 4 */
#define DSO_LL_NET_CONNECT_TCP (1ull << 1)
#define DSO_LL_SCOPE_ABSTRACT_UNIX (1ull << 0) /* ABI 6 */
#define DSO_LL_SCOPE_SIGNAL (1ull << 1)
#define DSO_LL_ABI_REFER 2
#define DSO_LL_ABI_TRUNCATE 3
#define DSO_LL_ABI_NET 4
#define DSO_LL_ABI_SCOPE 6
#define DSO_LL_ATTR_FS_SIZE 8u   /* handled_access_fs only: ABI 1 to 3 */
#define DSO_LL_ATTR_NET_SIZE 16u /* and handled_access_net: ABI 4 and 5 */
#define DSO_LL_ATTR_SCOPE_SIZE 24u

typedef struct dso_ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
} dso_ll_ruleset_attr;

typedef struct __attribute__((packed)) dso_ll_path_beneath {
    uint64_t allowed_access;
    int32_t parent_fd;
} dso_ll_path_beneath;

/* Every write right of the ABI: what the sandbox handles, so it is refused
 * outside the writable directories. Reads and execution are not handled. */
static uint64_t dso_ll_write_rights(int abi)
{
    uint64_t r = DSO_LL_FS_WRITE_FILE | DSO_LL_FS_REMOVE_DIR | DSO_LL_FS_REMOVE_FILE | DSO_LL_FS_MAKE_CHAR | DSO_LL_FS_MAKE_DIR |
                 DSO_LL_FS_MAKE_REG | DSO_LL_FS_MAKE_SOCK | DSO_LL_FS_MAKE_FIFO | DSO_LL_FS_MAKE_BLOCK | DSO_LL_FS_MAKE_SYM;
    if (abi >= DSO_LL_ABI_REFER) r |= DSO_LL_FS_REFER;
    if (abi >= DSO_LL_ABI_TRUNCATE) r |= DSO_LL_FS_TRUNCATE;
    return r;
}

/* The devices every child may write: rights that apply to a file. */
static const char *const dso_sbx_devices[] = {"/dev/null", "/dev/zero", "/dev/full"};

/* The mount flags a remount must keep: in a new user namespace the
 * kernel locks nosuid, nodev and noexec on every mount copied from the
 * parent namespace, and nosymfollow would otherwise be cleared. Without
 * atime flags a remount keeps the atime mode as it is. */
#ifndef ST_NOSYMFOLLOW
#define ST_NOSYMFOLLOW 0x2000
#endif
#ifndef MS_NOSYMFOLLOW
#define MS_NOSYMFOLLOW 256
#endif
#define DSO_SBX_KEEP_FLAGS(f)                                                                                                  \
    ((((f) & ST_NOSUID) ? MS_NOSUID : 0ul) | (((f) & ST_NODEV) ? MS_NODEV : 0ul) | (((f) & ST_NOEXEC) ? MS_NOEXEC : 0ul) | \
     (((f) & ST_NOSYMFOLLOW) ? MS_NOSYMFOLLOW : 0ul))

_Static_assert(sizeof(dso_bpf_insn) == sizeof(struct sock_filter), "dso_bpf_insn must match struct sock_filter");

static const char *const dso_sbx_modes[] = {"auto", "on", "off"};

const char *dso_sbx_mode_name(int mode)
{
    return mode >= 0 && mode <= DSO_SBX_OFF ? dso_sbx_modes[mode] : "?";
}

int dso_sbx_mode_parse(const char *text)
{
    int i;
    for (i = 0; i <= DSO_SBX_OFF; ++i) {
        if (strcmp(text, dso_sbx_modes[i]) == 0) return i;
    }
    return -1;
}

void dso_sandbox_cfg_defaults(dso_sandbox_cfg *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = true;
    cfg->landlock = DSO_SBX_AUTO;
    cfg->namespaces = DSO_SBX_AUTO;
    cfg->network_none = true;
    cfg->unix_sockets = false;
    cfg->ro_count = 1;
    (void)dso_copy(cfg->ro_paths[0], sizeof(cfg->ro_paths[0]), "~");
}

int dso_sandbox_landlock_abi(void)
{
    long v = syscall(SYS_landlock_create_ruleset, NULL, 0, DSO_LL_CREATE_VERSION);
    return v > 0 && v < INT_MAX ? (int)v : 0;
}

/* ---------------------------------------------------------------------- */
/* Child side: system calls only                                           */
/* ---------------------------------------------------------------------- */

static int dso_sbx_write_proc(const char *path, const char *text)
{
    size_t n = strlen(text);
    ssize_t w;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    w = write(fd, text, n);
    if (w < 0 || (size_t)w != n) {
        int e = errno;
        close(fd);
        errno = w < 0 ? e : EIO;
        return -1;
    }
    return close(fd);
}

/* Whether path is dir or lies beneath it ("/" holds everything). */
static bool dso_sbx_beneath(const char *path, const char *dir)
{
    size_t n = strlen(dir);
    if (n == 1 && dir[0] == '/') return true;
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* Binds every writable directory beneath ro onto itself, so it stays
 * writable when ro is remounted read-only (the remount changes the top
 * mount only). */
static int dso_sbx_bind_writable(const char *ro, const char *const *dirs, int count, const char **what)
{
    int k;
    for (k = 0; dirs != NULL && (count < 0 ? dirs[k] != NULL : k < count); ++k) {
        if (!dso_sbx_beneath(dirs[k], ro)) continue;
        *what = "binding a writable path";
        if (mount(dirs[k], dirs[k], NULL, MS_BIND | MS_REC, NULL) != 0) return -1;
    }
    return 0;
}

int dso_sandbox_enter(const dso_sandbox *sb, const char *const *run_dirs, const char **what)
{
    int flags;
    int i;
    const char *base[DSO_SANDBOX_RW_MAX];
    *what = "";
    if (!sb->active || !sb->namespaces) return 0;
    for (i = 0; i < sb->rw_count; ++i) base[i] = sb->rw[i];
    flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | (sb->network_none ? CLONE_NEWNET : 0);
    *what = "unshare (user, mount, PID, IPC and network namespaces)";
    if (unshare(flags) != 0) return -1;
    *what = "/proc/self/setgroups";
    if (dso_sbx_write_proc("/proc/self/setgroups", "deny") != 0 && errno != ENOENT) return -1;
    *what = "/proc/self/uid_map";
    if (dso_sbx_write_proc("/proc/self/uid_map", sb->uid_map) != 0) return -1;
    *what = "/proc/self/gid_map";
    if (dso_sbx_write_proc("/proc/self/gid_map", sb->gid_map) != 0) return -1;
    *what = "making the mounts private";
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return -1;
    for (i = 0; i < sb->ro_count; ++i) {
        struct statfs st;
        const char *ro = sb->ro[i];
        *what = "binding a read-only path";
        if (mount(ro, ro, NULL, MS_BIND | MS_REC, NULL) != 0) return -1;
        if (dso_sbx_bind_writable(ro, base, sb->rw_count, what) != 0 || dso_sbx_bind_writable(ro, run_dirs, -1, what) != 0) return -1;
        *what = "statfs of a read-only path";
        if (statfs(ro, &st) != 0) return -1;
        *what = "remounting a path read-only";
        if (mount(NULL, ro, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | DSO_SBX_KEEP_FLAGS((unsigned long)st.f_flags), NULL) != 0) return -1;
    }
    *what = "";
    return 0;
}

/* The rights a writable directory or device gets, and what a ruleset
 * handles: every write right of the ABI; TCP when the network is off (ABI
 * 4); signals and abstract unix sockets kept inside the domain (ABI 6). */
static unsigned dso_ll_attr(const dso_sandbox *sb, dso_ll_ruleset_attr *attr)
{
    unsigned size = DSO_LL_ATTR_FS_SIZE;
    memset(attr, 0, sizeof(*attr));
    attr->handled_access_fs = dso_ll_write_rights(sb->landlock_abi);
    if (sb->landlock_abi >= DSO_LL_ABI_NET) {
        size = DSO_LL_ATTR_NET_SIZE;
        if (sb->network_none) attr->handled_access_net = DSO_LL_NET_BIND_TCP | DSO_LL_NET_CONNECT_TCP;
    }
    if (sb->landlock_abi >= DSO_LL_ABI_SCOPE) {
        size = DSO_LL_ATTR_SCOPE_SIZE;
        attr->scoped = DSO_LL_SCOPE_ABSTRACT_UNIX | DSO_LL_SCOPE_SIGNAL;
    }
    return size;
}

static int dso_sbx_add_rule(int ruleset, const char *path, uint64_t rights, bool directory)
{
    dso_ll_path_beneath rule;
    int fd = open(path, O_PATH | O_CLOEXEC | (directory ? O_DIRECTORY : 0));
    long rc;
    if (fd < 0) return -1;
    memset(&rule, 0, sizeof(rule));
    rule.allowed_access = rights;
    rule.parent_fd = fd;
    rc = syscall(SYS_landlock_add_rule, ruleset, DSO_LL_RULE_PATH_BENEATH, &rule, 0);
    close(fd);
    return rc == 0 ? 0 : -1;
}

/* A ruleset for the plan's and the run's writable directories (run_dirs
 * NULL-terminated, may be NULL). Returns the descriptor, or -1 with *what. */
static int dso_sbx_ruleset(const dso_sandbox *sb, const char *const *run_dirs, const char **what)
{
    dso_ll_ruleset_attr attr;
    unsigned size = dso_ll_attr(sb, &attr);
    uint64_t dir_rights = attr.handled_access_fs;
    uint64_t file_rights = DSO_LL_FS_WRITE_FILE | (sb->landlock_abi >= DSO_LL_ABI_TRUNCATE ? DSO_LL_FS_TRUNCATE : 0);
    long fd;
    int i;
    *what = "landlock_create_ruleset";
    fd = syscall(SYS_landlock_create_ruleset, &attr, (size_t)size, 0);
    if (fd < 0) return -1;
    *what = "landlock_add_rule (a writable directory)";
    for (i = 0; i < sb->rw_count; ++i) {
        if (dso_sbx_add_rule((int)fd, sb->rw[i], dir_rights, true) != 0) goto fail;
    }
    for (i = 0; run_dirs != NULL && run_dirs[i] != NULL; ++i) {
        if (dso_sbx_add_rule((int)fd, run_dirs[i], dir_rights, true) != 0) goto fail;
    }
    *what = "landlock_add_rule (a device)";
    for (i = 0; i < (int)(sizeof(dso_sbx_devices) / sizeof(dso_sbx_devices[0])); ++i) {
        if (dso_sbx_add_rule((int)fd, dso_sbx_devices[i], file_rights, false) != 0) goto fail;
    }
    return (int)fd;
fail: {
    int e = errno;
    close((int)fd);
    errno = e;
    return -1;
}
}

int dso_sandbox_restrict(const dso_sandbox *sb, const char *const *run_dirs, const char **what)
{
    *what = "";
    if (!sb->active) return 0;
    *what = "prctl(PR_SET_NO_NEW_PRIVS)";
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (sb->landlock) {
        int fd = dso_sbx_ruleset(sb, run_dirs, what);
        long rc;
        if (fd < 0) return -1;
        *what = "landlock_restrict_self";
        rc = syscall(SYS_landlock_restrict_self, fd, 0);
        close(fd);
        if (rc != 0) return -1;
    }
    if (sb->seccomp) {
        struct sock_fprog prog;
        prog.len = sb->filter_len;
        prog.filter = (struct sock_filter *)(void *)sb->filter;
        *what = "seccomp";
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) return -1;
    }
    /* no capabilities: in a user namespace the child holds all of them
     * until it execs, and as root it would keep them through exec (enough
     * to unmount the read-only paths); with no_new_privs exec cannot give
     * any back */
    {
        struct __user_cap_header_struct head;
        struct __user_cap_data_struct data[2];
        memset(&head, 0, sizeof(head));
        memset(data, 0, sizeof(data));
        head.version = _LINUX_CAPABILITY_VERSION_3;
        head.pid = 0;
        *what = "capset (dropping every capability)";
        if (syscall(SYS_capset, &head, data) != 0) return -1;
    }
    *what = "";
    return 0;
}

/* ---------------------------------------------------------------------- */
/* The plan                                                                */
/* ---------------------------------------------------------------------- */

#define DSO_BPF_STMT(c, value) ((dso_bpf_insn){(uint16_t)(c), 0, 0, (uint32_t)(value)})
#define DSO_BPF_JUMP(c, value, t, f) ((dso_bpf_insn){(uint16_t)(c), (uint8_t)(t), (uint8_t)(f), (uint32_t)(value)})
#define DSO_SECCOMP_X32_BIT 0x40000000u
#define DSO_SECCOMP_DENY(e) (SECCOMP_RET_ERRNO | ((uint32_t)(e) & SECCOMP_RET_DATA))

/* socket(2) of a refused family fails with EACCES, an io_uring ring (which
 * could open and connect sockets past this filter), an x32 or a foreign
 * system call with EPERM; everything else is allowed. */
static int dso_sbx_filter(dso_sandbox *sb)
{
#if defined(__x86_64__)
    dso_bpf_insn *f = sb->filter;
    int n = 0;
    uint32_t unix_ret = sb->unix_sockets ? SECCOMP_RET_ALLOW : DSO_SECCOMP_DENY(EACCES);
    uint32_t other_ret = sb->network_none ? DSO_SECCOMP_DENY(EACCES) : SECCOMP_RET_ALLOW;
    f[n++] = DSO_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[n++] = DSO_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, DSO_SECCOMP_DENY(EPERM));
    f[n++] = DSO_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    f[n++] = DSO_BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, DSO_SECCOMP_X32_BIT, 0, 1);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, DSO_SECCOMP_DENY(EPERM));
    f[n++] = DSO_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_setup, 0, 1);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, DSO_SECCOMP_DENY(EPERM));
    f[n++] = DSO_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 1, 0);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    /* the low 32 bits of the first argument, the address family */
    f[n++] = DSO_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[n++] = DSO_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 1);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, unix_ret);
    f[n++] = DSO_BPF_STMT(BPF_RET | BPF_K, other_ret);
    sb->filter_len = (unsigned short)n;
    return 0;
#else
    (void)sb;
    return -1;
#endif
}

/* Whether a ruleset for this plan can be made (the child makes its own
 * for every run). */
static int dso_sbx_ruleset_check(const dso_sandbox *sb, char *why, size_t cap)
{
    const char *what = "";
    int fd = dso_sbx_ruleset(sb, NULL, &what);
    if (fd < 0) return dso_fmt(why, cap, "%s: %s", what, strerror(errno)), -1;
    close(fd);
    return 0;
}

/* "~" or "~/x" with the home directory. */
static int dso_sbx_expand(const char *in, char *out, size_t cap)
{
    const char *home;
    if (in[0] != '~') return dso_copy(out, cap, in);
    if (in[1] != '\0' && in[1] != '/') return -1; /* ~user is not supported */
    home = getenv("HOME");
    if (home == NULL || home[0] != '/') {
        struct passwd *pw = getpwuid(geteuid());
        home = pw != NULL ? pw->pw_dir : NULL;
    }
    if (home == NULL || home[0] != '/') return -1;
    return dso_fmt(out, cap, "%s%s", home, in + 1);
}

static void dso_sbx_append(char *out, size_t cap, const char *fmt, ...) DSO_PRINTF(3, 4);
static void dso_sbx_append(char *out, size_t cap, const char *fmt, ...)
{
    size_t n = strlen(out);
    va_list ap;
    if (n + 1 >= cap) return;
    va_start(ap, fmt);
    (void)vsnprintf(out + n, cap - n, fmt, ap);
    va_end(ap);
}

static void dso_sbx_note(dso_sandbox *sb, const char *fmt, ...) DSO_PRINTF(2, 3);
static void dso_sbx_note(dso_sandbox *sb, const char *fmt, ...)
{
    char text[DSO_TEXT_MAX];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    dso_sbx_append(sb->note, sizeof(sb->note), "%s%s", sb->note[0] ? "; " : "", text);
}

/* Runs argv under the plan; 0 when it could be started (res filled). */
static int dso_sbx_run(const dso_sandbox *sb, const char *const *argv, const char *log, dso_proc_result *res)
{
    dso_proc_spec spec;
    dso_proc_spec_init(&spec);
    spec.argv = argv;
    spec.cwd = sb->tmp_dir;
    spec.stdout_path = log;
    spec.merge_stderr = true;
    spec.timeout_s = DSO_SANDBOX_PROBE_TIMEOUT_S;
    spec.clean_env = true;
    spec.sandbox = sb;
    spec.rw_dirs[0] = sb->tmp_dir;
    return dso_proc_run(&spec, res);
}

/* true under the plan: whether every layer can be entered. */
static bool dso_sbx_try(const dso_sandbox *sb, const char *log, char *why, size_t cap)
{
    static const char *const argv[] = {"true", NULL};
    dso_proc_result res;
    char d[DSO_TEXT_MAX];
    if (dso_sbx_run(sb, argv, log, &res) != 0 || !dso_proc_ok(&res)) {
        dso_proc_describe(&res, d, sizeof(d));
        (void)dso_copy(why, cap, d);
        return false;
    }
    return true;
}

/* Tries to create a file in the archive itself, which no run names as its
 * own: 1 refused, 0 written (it is removed again), -1 not probed. */
static int dso_sbx_write_probe(const dso_sandbox *sb, const char *log)
{
    char path[DSO_PATH_MAX];
    const char *argv[6];
    dso_proc_result res;
    int rc;
    int i;
    for (i = 0; i < sb->rw_count; ++i) {
        if (dso_sbx_beneath(sb->archive, sb->rw[i])) return -1; /* rw_paths makes the archive writable */
    }
    if (dso_fmt(path, sizeof(path), "%s/.dso-sandbox-probe-%ld", sb->archive, (long)getpid()) != 0) return -1;
    (void)unlink(path);
    argv[0] = "sh";
    argv[1] = "-c";
    argv[2] = "( : > \"$1\" ) 2>/dev/null && exit 3; exit 0";
    argv[3] = "sh";
    argv[4] = path;
    argv[5] = NULL;
    if (dso_sbx_run(sb, argv, log, &res) != 0 || res.spawn_failed || res.timed_out) return -1;
    rc = (dso_file_exists(path) || res.status == 3) ? 0 : (res.status == 0 ? 1 : -1);
    (void)unlink(path);
    return rc;
}

static void dso_sbx_summary(dso_sandbox *sb, int probe)
{
    int i;
    sb->summary[0] = '\0';
    if (!sb->active) {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "off: no layer can be used on this host (see the note); rlimits, timeouts "
                                                         "and a clean environment only");
        return;
    }
    if (sb->landlock) {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "Landlock ABI %d: writes only in each run's own directories and tmp/%s", sb->landlock_abi,
                       sb->rw_count > 1 ? " and sandbox.rw_paths" : "");
    } else {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "no Landlock");
    }
    if (sb->seccomp) {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "; seccomp: %s",
                       sb->network_none && !sb->unix_sockets ? "no sockets"
                       : sb->network_none                    ? "no network sockets"
                       : !sb->unix_sockets                   ? "no unix sockets"
                                                             : "no io_uring");
    }
    if (sb->namespaces) {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "; user, PID, mount, IPC%s namespaces", sb->network_none ? " and network" : "");
        if (sb->ro_count > 0) {
            dso_sbx_append(sb->summary, sizeof(sb->summary), "; read-only:");
            for (i = 0; i < sb->ro_count; ++i) dso_sbx_append(sb->summary, sizeof(sb->summary), " %s", sb->ro[i]);
        }
    } else {
        dso_sbx_append(sb->summary, sizeof(sb->summary), "; no namespaces");
    }
    dso_sbx_append(sb->summary, sizeof(sb->summary), "; no capabilities; network %s",
                   sb->network_none && (sb->seccomp || sb->namespaces) ? "none" : "host");
    if (probe == 0) dso_sbx_append(sb->summary, sizeof(sb->summary), "; WRITES ARE NOT CONTAINED");
}

/* Which layer a failed probe names: the child reports the step that
 * failed ("landlock_...", "seccomp", "unshare ...", a mount, a map). */
typedef enum { DSO_SBX_LAYER_NS = 0, DSO_SBX_LAYER_LANDLOCK, DSO_SBX_LAYER_SECCOMP, DSO_SBX_LAYER_UNKNOWN } dso_sbx_layer;

static int dso_sbx_failed_layer(const dso_sandbox *sb, const char *why)
{
    if (sb->landlock && strstr(why, "landlock") != NULL) return DSO_SBX_LAYER_LANDLOCK;
    if (sb->seccomp && strstr(why, "seccomp") != NULL) return DSO_SBX_LAYER_SECCOMP;
    if (sb->namespaces) return DSO_SBX_LAYER_NS; /* unshare, a map, a mount, a fork of the reaper */
    if (sb->landlock) return DSO_SBX_LAYER_LANDLOCK;
    if (sb->seccomp) return DSO_SBX_LAYER_SECCOMP;
    return DSO_SBX_LAYER_UNKNOWN;
}

static int dso_sbx_plan(dso_sandbox *sb, const dso_sandbox_cfg *cfg, const char *archive_root, int max_abi, dso_error *err)
{
    char path[DSO_PATH_MAX];
    char log[DSO_PATH_MAX];
    char why[DSO_TEXT_MAX];
    int i;
    int k;
    int probe;
    memset(sb, 0, sizeof(*sb));
    if (!cfg->enabled) {
        (void)dso_copy(sb->summary, sizeof(sb->summary),
                       "off (sandbox.enabled is false): rlimits, timeouts and a clean environment only");
        return 0;
    }
    sb->active = true;
    sb->network_none = cfg->network_none;
    sb->unix_sockets = cfg->unix_sockets;
    /* the archive, writable only in a run's own directories; its tmp and
     * rw_paths, writable in every run */
    if (realpath(archive_root, sb->archive) == NULL) return dso_fail(err, "sandbox: the archive %s: %s", archive_root, strerror(errno));
    if (dso_path_join(sb->tmp_dir, sizeof(sb->tmp_dir), sb->archive, DSO_SANDBOX_TMP) != 0 || dso_mkdirs(sb->tmp_dir, err) != 0) return -1;
    (void)dso_copy(sb->rw[0], sizeof(sb->rw[0]), sb->tmp_dir);
    sb->rw_count = 1;
    for (i = 0; i < cfg->rw_count; ++i) {
        if (dso_sbx_expand(cfg->rw_paths[i], path, sizeof(path)) != 0) return dso_fail(err, "sandbox.rw_paths: cannot expand %s", cfg->rw_paths[i]);
        if (realpath(path, sb->rw[sb->rw_count]) == NULL || !dso_dir_exists(sb->rw[sb->rw_count])) {
            return dso_fail(err, "sandbox.rw_paths: %s is not a directory", path);
        }
        sb->rw_count++;
    }
    /* the read-only paths: existing directories that are not themselves
     * writable (a writable directory stays writable) */
    for (i = 0; i < cfg->ro_count; ++i) {
        char real[DSO_PATH_MAX];
        bool writable = false;
        if (dso_sbx_expand(cfg->ro_paths[i], path, sizeof(path)) != 0) return dso_fail(err, "sandbox.ro_paths: cannot expand %s", cfg->ro_paths[i]);
        if (realpath(path, real) == NULL || !dso_dir_exists(real)) {
            dso_sbx_note(sb, "read-only path %s does not exist", path);
            continue;
        }
        /* a bind over / would not change the root the children resolve
         * from: a home directory of / is skipped, a literal / refused */
        if (strcmp(real, "/") == 0) {
            if (cfg->ro_paths[i][0] != '~') return dso_fail(err, "sandbox.ro_paths cannot hold /: name the directories to make read-only");
            dso_sbx_note(sb, "%s is /, which cannot be remounted read-only by a bind; name the directories in sandbox.ro_paths", cfg->ro_paths[i]);
            continue;
        }
        for (k = 0; k < sb->rw_count; ++k) {
            if (dso_sbx_beneath(real, sb->rw[k])) writable = true;
        }
        if (writable) {
            dso_sbx_note(sb, "read-only path %s is inside a writable directory and stays writable", real);
            continue;
        }
        (void)dso_copy(sb->ro[sb->ro_count++], sizeof(sb->ro[0]), real);
    }
    (void)dso_fmt(sb->uid_map, sizeof(sb->uid_map), "%lu %lu 1", (unsigned long)geteuid(), (unsigned long)geteuid());
    (void)dso_fmt(sb->gid_map, sizeof(sb->gid_map), "%lu %lu 1", (unsigned long)getegid(), (unsigned long)getegid());
    sb->seccomp = dso_sbx_filter(sb) == 0;
    if (!sb->seccomp) dso_sbx_note(sb, "seccomp is off: its filter is written for x86-64 only");
    sb->landlock_abi = dso_sandbox_landlock_abi();
    if (sb->landlock_abi > max_abi) sb->landlock_abi = max_abi;
    if (cfg->landlock != DSO_SBX_OFF) {
        if (sb->landlock_abi < 1) {
            if (cfg->landlock == DSO_SBX_ON) return dso_fail(err, "sandbox.landlock is on, but this kernel has no Landlock (5.13 or later with CONFIG_SECURITY_LANDLOCK)");
            dso_sbx_note(sb, "this kernel has no Landlock");
        } else if (dso_sbx_ruleset_check(sb, why, sizeof(why)) != 0) {
            if (cfg->landlock == DSO_SBX_ON) return dso_fail(err, "sandbox.landlock is on, but %s", why);
            dso_sbx_note(sb, "Landlock is off: %s", why);
        } else {
            sb->landlock = true;
        }
    }
    sb->namespaces = cfg->namespaces != DSO_SBX_OFF;
    /* in the archive itself, which no run can write: a run can plant a
     * link in tmp/, and the parent opens a log before any layer applies */
    if (dso_path_join(log, sizeof(log), sb->archive, "sandbox-probe.log") != 0) return dso_fail(err, "sandbox: path too long");
    /* the probe: auto drops the layer whose step failed, and tries again */
    for (;;) {
        int layer;
        if (dso_sbx_try(sb, log, why, sizeof(why))) break;
        layer = dso_sbx_failed_layer(sb, why);
        if (layer == DSO_SBX_LAYER_NS) {
            if (cfg->namespaces == DSO_SBX_ON) return dso_fail(err, "sandbox.namespaces is on, but they cannot be used here: %s", why);
            dso_sbx_note(sb, "namespaces are off: %s", why);
            sb->namespaces = false;
        } else if (layer == DSO_SBX_LAYER_LANDLOCK) {
            if (cfg->landlock == DSO_SBX_ON) return dso_fail(err, "sandbox.landlock is on, but it cannot be applied: %s", why);
            dso_sbx_note(sb, "Landlock is off: %s", why);
            sb->landlock = false;
        } else if (layer == DSO_SBX_LAYER_SECCOMP) {
            dso_sbx_note(sb, "seccomp is off: %s", why);
            sb->seccomp = false;
        } else {
            return dso_fail(err, "sandbox: even with every layer off, `true` could not run: %s", why);
        }
    }
    if (!sb->namespaces && cfg->namespaces != DSO_SBX_OFF && sb->ro_count > 0) dso_sbx_note(sb, "without namespaces nothing is remounted read-only");
    if (!sb->namespaces) sb->ro_count = 0;
    probe = dso_sbx_write_probe(sb, log);
    sb->writes_contained = probe == 1;
    if (probe == 0) {
        if (sb->landlock) return dso_fail(err, "sandbox: Landlock is applied, yet a write to the archive succeeded");
        dso_sbx_note(sb, "a write to the archive succeeded: nothing contains writes on this host");
    } else if (probe < 0) {
        dso_sbx_note(sb, "the write probe could not run");
    }
    if (!sb->landlock && !sb->namespaces && !sb->seccomp) sb->active = false;
    dso_sbx_summary(sb, probe);
    return 0;
}

int dso_sandbox_plan_abi(dso_sandbox *sb, const dso_sandbox_cfg *cfg, const char *archive_root, int max_abi, dso_error *err)
{
    if (dso_sbx_plan(sb, cfg, archive_root, max_abi, err) == 0) return 0;
    dso_sandbox_free(sb);
    return -1;
}

int dso_sandbox_plan(dso_sandbox *sb, const dso_sandbox_cfg *cfg, const char *archive_root, dso_error *err)
{
    return dso_sandbox_plan_abi(sb, cfg, archive_root, INT_MAX, err);
}

void dso_sandbox_free(dso_sandbox *sb)
{
    sb->landlock = false;
    sb->active = false;
}
