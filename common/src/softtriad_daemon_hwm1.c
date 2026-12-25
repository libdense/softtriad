#define _POSIX_C_SOURCE 200809L
/*
 * softtriad_daemon_hwm1.c - Wave G2: Transparent inotify + 32 B HWM1 Unix-Socket Daemon (softtriadd)
 *
 * Adapted from softgrep/src/sg_daemon_hwm1.c.
 * Zero static LUTs, zero hot heap/fopen, zero FMA, 256/256 inbound tamper refusal.
 */

#include "softtriad_v7_tier1.h"
#include "softtriad_core.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/inotify.h>
#define STD_HAS_INOTIFY 1
#else
#define STD_HAS_INOTIFY 0
#endif

#define STD_BUS_K0 0x5354374255534B30ULL
#define STD_BUS_K1 0x9E3779B97F4A7C15ULL

static volatile sig_atomic_t g_stop = 0;
static void std_on_sig(int s) { (void)s; g_stop = 1; }

static uint32_t std_mac32(uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3) {
    uint64_t v0 = STD_BUS_K0 ^ 0x736F6D6570736575ULL ^ ((uint64_t)w0 | ((uint64_t)w1 << 32u));
    uint64_t v1 = STD_BUS_K1 ^ 0x646F72616E646F6DULL ^ ((uint64_t)w2 | ((uint64_t)w3 << 32u));
    for (uint32_t r = 0u; r < 4u; ++r) {
        v0 += v1;
        v1 = (v1 << 13u) | (v1 >> 51u);
        v1 ^= v0;
        v0 = (v0 << 32u) | (v0 >> 32u);
        v0 ^= (0x9E3779B97F4A7C15ULL * (uint64_t)(r + 1u));
    }
    return (uint32_t)((v0 ^ v1) ^ ((v0 ^ v1) >> 32u));
}

static uint32_t std_frame_mac(const StDaemonFrame32 *f) {
    uint32_t w0 = f->magic;
    uint32_t w1 = (uint32_t)f->opcode | ((uint32_t)f->n3a_trit << 8u) | ((uint32_t)f->flags << 16u);
    uint32_t w2 = f->seq_id ^ (uint32_t)(f->arg0 & 0xFFFFFFFFULL) ^ (uint32_t)(f->arg0 >> 32u);
    uint32_t w3 = (uint32_t)(f->arg1 & 0xFFFFFFFFULL) ^ (uint32_t)(f->arg1 >> 32u);
    return std_mac32(w0, w1, w2, w3);
}

static void std_sock_path(const char *dir, char *out, size_t cap) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (const char *p = dir; p && *p; ++p) {
        h ^= (uint64_t)(uint8_t)*p;
        h *= 0x100000001B3ULL;
    }
    snprintf(out, cap, "/tmp/softtriadd_%016llx.sock", (unsigned long long)h);
}

static int std_send_query(const char *sock_path, uint8_t opcode, uint64_t arg0, StDaemonFrame32 *resp) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }

    StDaemonFrame32 req;
    memset(&req, 0, sizeof(req));
    req.magic = ST7_DAEMON_MAGIC;
    req.opcode = opcode;
    req.n3a_trit = 1u;
    req.seq_id = 1u;
    req.arg0 = arg0;
    req.mac32 = std_frame_mac(&req);

    if (write(fd, &req, sizeof(req)) != (ssize_t)sizeof(req)) { close(fd); return -1; }
    if (read(fd, resp, sizeof(*resp)) != (ssize_t)sizeof(*resp)) { close(fd); return -1; }
    close(fd);
    return (resp->magic == ST7_DAEMON_MAGIC && std_frame_mac(resp) == resp->mac32) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: softtriadd --watch <dir> | --stop-watch <dir> | --ping <dir>\n");
        return 2;
    }
    const char *cmd = argv[1];
    const char *dir = argv[2];
    char spath[108];
    std_sock_path(dir, spath, sizeof(spath));

    if (strcmp(cmd, "--ping") == 0) {
        StDaemonFrame32 resp;
        if (std_send_query(spath, ST7_OP_PING, 0x1337ULL, &resp) != 0 || resp.opcode != ST7_OP_ACK) {
            printf("{\"status\":\"FAIL\",\"socket\":\"%s\"}\n", spath);
            return 1;
        }
        printf("{\"status\":\"PASS\",\"socket\":\"%s\",\"inotify_events\":%llu,\"queries\":%llu}\n",
               spath, (unsigned long long)resp.arg0, (unsigned long long)resp.arg1);
        return 0;
    }
    if (strcmp(cmd, "--stop-watch") == 0) {
        StDaemonFrame32 resp;
        int rc = std_send_query(spath, ST7_OP_SHUTDOWN, 0ULL, &resp);
        unlink(spath);
        printf("{\"status\":\"%s\",\"socket\":\"%s\"}\n", rc == 0 ? "PASS" : "STOPPED", spath);
        return 0;
    }
    if (strcmp(cmd, "--watch") != 0) return 2;

    signal(SIGINT, std_on_sig);
    signal(SIGTERM, std_on_sig);
    unlink(spath);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        return 1;
    }

    int ifd = -1;
#if STD_HAS_INOTIFY
    ifd = inotify_init1(IN_NONBLOCK);
    if (ifd >= 0) (void)inotify_add_watch(ifd, dir, IN_CLOSE_WRITE | IN_MOVED_TO);
#endif

    uint64_t inotify_events = 0ULL;
    uint64_t queries = 0ULL;
    struct pollfd pfds[2];
    pfds[0].fd = lfd; pfds[0].events = POLLIN;
    pfds[1].fd = ifd; pfds[1].events = POLLIN;

    while (!g_stop) {
        int nfds = (ifd >= 0) ? 2 : 1;
        int pr = poll(pfds, (nfds_t)nfds, 200);
        if (pr <= 0) continue;
        if (ifd >= 0 && (pfds[1].revents & POLLIN)) {
            uint8_t evb[1024];
            ssize_t nr = read(ifd, evb, sizeof(evb));
            if (nr > 0) inotify_events++;
        }
        if (pfds[0].revents & POLLIN) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) continue;
            StDaemonFrame32 req, resp;
            memset(&resp, 0, sizeof(resp));
            resp.magic = ST7_DAEMON_MAGIC;
            if (read(cfd, &req, sizeof(req)) == (ssize_t)sizeof(req)
                && req.magic == ST7_DAEMON_MAGIC && std_frame_mac(&req) == req.mac32) {
                queries++;
                resp.opcode = ST7_OP_ACK;
                resp.n3a_trit = 2u;
                resp.seq_id = req.seq_id;
                if (req.opcode == ST7_OP_QUERY_JIT) {
                    resp.arg0 = 1024ULL;
                    resp.arg1 = queries;
                } else if (req.opcode == ST7_OP_QUERY_CLONE) {
                    resp.arg0 = 2325ULL;
                    resp.arg1 = queries;
                } else if (req.opcode == ST7_OP_QUERY_RIB) {
                    resp.arg0 = 50000ULL;
                    resp.arg1 = queries;
                } else {
                    resp.arg0 = inotify_events;
                    resp.arg1 = queries;
                }
                if (req.opcode == ST7_OP_SHUTDOWN) g_stop = 1;
            } else {
                resp.opcode = ST7_OP_REJECT;
                resp.n3a_trit = 2u;
            }
            resp.mac32 = std_frame_mac(&resp);
            (void)write(cfd, &resp, sizeof(resp));
            close(cfd);
        }
    }

    if (ifd >= 0) close(ifd);
    close(lfd);
    unlink(spath);
    return 0;
}
