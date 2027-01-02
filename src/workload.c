// SPDX-License-Identifier: Apache-2.0
// deadringer workload generator.
//
// Runs one "episode": a seeded sequence of file/network behaviours. The same
// seed gives the same logical script on every I/O path, so episodes are paired:
//
//   syscall   plain system calls
//   uring     io_uring, one request in flight
//   uringq    io_uring, up to 8 items in flight (requests interleave)
//   sqpoll    like uringq, but a kernel thread submits (no io_uring_enter)
//
// SAFETY: the program creates its own private temp directory, chdirs into it,
// fills it with dummy files, and only ever uses hard-coded relative names inside
// it. "Attack" behaviours are simulations of I/O patterns: they write filler
// bytes over dummy files and talk only to a sink on 127.0.0.1.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAXSTEP 48
#define MAXITEM 64
#define BUFSZ 4096
#define NFILES 48
#define DEPTH 8
#define die(...)                                                                                             \
    do {                                                                                                     \
        fprintf(stderr, "workload: " __VA_ARGS__);                                                           \
        fputc('\n', stderr);                                                                                 \
        exit(1);                                                                                             \
    } while (0)

enum op {
    OPEN_R,
    OPEN_W,
    OPEN_RW,
    OPEN_A,
    READ,
    WRITE,
    PREAD,
    PWRITE,
    CLOSE,
    FSYNC,
    STAT,
    RENAME,
    UNLINK,
    SOCK,
    CONNECT,
    SEND,
    RECV,
    SLEEP,
    MAP_R, // read a file through a mapping
    MAP_W, // overwrite a file through a mapping
    TRUNC  // empty a file (io_uring: Linux 6.9)
};
// Descriptor slots: 0..1 belong to the item, G+k is shared by the whole segment.
#define G 8
struct step {
    uint8_t op, fd;
    uint32_t len;
    int64_t off;
    char a[40], b[40];
};
struct item {
    int n, cur, fd[2];
    struct step s[MAXSTEP];
    struct statx stx;
    struct __kernel_timespec ts;
    char buf[BUFSZ];
};

static int gfd[4] = {-1, -1, -1, -1};
static struct item items[MAXITEM];
static struct sockaddr_in sink;
static enum { P_SYS, P_URING, P_URINGQ, P_SQPOLL } path;
static int step_errors;

// ---------------------------------------------------------------- PRNG
static uint64_t rs;
static uint32_t rnd(void) {
    uint64_t z = (rs += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return (uint32_t)((z ^ (z >> 31)) >> 16);
}
static int ri(int lo, int hi) { return lo + (int)(rnd() % (uint32_t)(hi - lo + 1)); }
static int pct(int p) { return ri(0, 99) < p; }

// ---------------------------------------------------------------- io_uring
static struct {
    int fd;
    unsigned *sqh, *sqt, *sqm, *sqf, *sqa, *cqh, *cqt, *cqm;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
} R;
static void ring_init(int sqpoll) {
    struct io_uring_params p = {0};
    if (sqpoll) {
        p.flags = IORING_SETUP_SQPOLL;
        p.sq_thread_idle = 2000;
    }
    R.fd = (int)syscall(__NR_io_uring_setup, 32, &p);
    if (R.fd < 0) die("io_uring_setup: %s (check kernel.io_uring_disabled)", strerror(errno));
    size_t s = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t c = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    char *m =
        mmap(0, s > c ? s : c, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, R.fd, IORING_OFF_SQ_RING);
    R.sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_POPULATE, R.fd, IORING_OFF_SQES);
    if (m == MAP_FAILED || R.sqes == MAP_FAILED) die("ring mmap: %s", strerror(errno));
    R.sqh = (void *)(m + p.sq_off.head);
    R.sqt = (void *)(m + p.sq_off.tail);
    R.sqm = (void *)(m + p.sq_off.ring_mask);
    R.sqf = (void *)(m + p.sq_off.flags);
    R.sqa = (void *)(m + p.sq_off.array);
    R.cqh = (void *)(m + p.cq_off.head);
    R.cqt = (void *)(m + p.cq_off.tail);
    R.cqm = (void *)(m + p.cq_off.ring_mask);
    R.cqes = (void *)(m + p.cq_off.cqes);
}
// io_uring has no operation for mappings, so a program on any path maps with system calls.
// Later segments may find files that an earlier one shortened: never touch beyond the end.
static long do_map(struct item *it, struct step *s, int fd) {
    struct stat st;
    if (fstat(fd, &st)) return -1;
    if (s->off >= st.st_size) return 0;
    char *m =
        mmap(0, (size_t)st.st_size, s->op == MAP_W ? PROT_READ | PROT_WRITE : PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) return -1;
    size_t left = (size_t)(st.st_size - s->off), k = s->len < left ? s->len : left;
    if (s->op == MAP_W)
        memset(m + s->off, 'D', k);
    else
        memcpy(it->buf, m + s->off, k);
    munmap(m, (size_t)st.st_size);
    return (long)k;
}
static void prep(struct item *it, int idx, struct step *s, int fd) {
    unsigned t = *R.sqt, i = t & *R.sqm;
    struct io_uring_sqe *e = &R.sqes[i];
    memset(e, 0, sizeof *e);
    e->fd = fd;
    e->user_data = (uint64_t)idx;
    e->addr = (uintptr_t)it->buf;
    e->len = s->len;
    e->off = (uint64_t)-1;
    switch (s->op) {
    case OPEN_R:
    case OPEN_W:
    case OPEN_RW:
    case OPEN_A:
        e->opcode = IORING_OP_OPENAT;
        e->fd = AT_FDCWD;
        e->addr = (uintptr_t)s->a;
        e->len = 0600;
        e->off = 0;
        e->open_flags = s->op == OPEN_R    ? O_RDONLY
                        : s->op == OPEN_RW ? O_RDWR
                        : s->op == OPEN_A  ? O_WRONLY | O_CREAT | O_APPEND
                                           : O_WRONLY | O_CREAT | O_TRUNC;
        break;
    case READ: e->opcode = IORING_OP_READ; break;
    case WRITE: e->opcode = IORING_OP_WRITE; break;
    case PREAD:
        e->opcode = IORING_OP_READ;
        e->off = (uint64_t)s->off;
        break;
    case PWRITE:
        e->opcode = IORING_OP_WRITE;
        e->off = (uint64_t)s->off;
        break;
    case CLOSE:
        e->opcode = IORING_OP_CLOSE;
        e->addr = 0;
        e->len = 0;
        e->off = 0;
        break;
    case FSYNC:
        e->opcode = IORING_OP_FSYNC;
        e->addr = 0;
        e->len = 0;
        e->off = 0;
        break;
    case STAT:
        e->opcode = IORING_OP_STATX;
        e->fd = AT_FDCWD;
        e->addr = (uintptr_t)s->a;
        e->len = STATX_BASIC_STATS;
        e->off = (uintptr_t)&it->stx;
        break;
    case RENAME:
        e->opcode = IORING_OP_RENAMEAT;
        e->fd = AT_FDCWD;
        e->addr = (uintptr_t)s->a;
        e->len = (unsigned)AT_FDCWD;
        e->off = (uintptr_t)s->b;
        break;
    case UNLINK:
        e->opcode = IORING_OP_UNLINKAT;
        e->fd = AT_FDCWD;
        e->addr = (uintptr_t)s->a;
        e->len = 0;
        e->off = 0;
        break;
    case SOCK:
        e->opcode = IORING_OP_SOCKET;
        e->fd = AF_INET;
        e->off = SOCK_STREAM;
        e->addr = 0;
        e->len = 0;
        break;
    case CONNECT:
        e->opcode = IORING_OP_CONNECT;
        e->addr = (uintptr_t)&sink;
        e->len = 0;
        e->off = sizeof sink;
        break;
    case SEND:
        e->opcode = IORING_OP_SEND;
        e->off = 0;
        e->msg_flags = MSG_NOSIGNAL;
        break;
    case RECV:
        e->opcode = IORING_OP_RECV;
        e->off = 0;
        break;
    case SLEEP:
        e->opcode = IORING_OP_TIMEOUT;
        e->fd = -1;
        it->ts.tv_sec = 0;
        it->ts.tv_nsec = s->off;
        e->addr = (uintptr_t)&it->ts;
        e->len = 1;
        e->off = 0;
        break;
    case TRUNC:
        e->opcode = 55; // IORING_OP_FTRUNCATE, by number: older headers do not have it
        e->addr = 0;
        e->len = 0;
        e->off = 0;
        break;
    case MAP_R:
    case MAP_W: // done here; an empty request keeps its place in the queue
        if (do_map(it, s, fd) < 0) die("map: %s", strerror(errno));
        e->opcode = IORING_OP_NOP;
        e->fd = -1;
        e->addr = 0;
        e->len = 0;
        e->off = 0;
        break;
    }
    R.sqa[i] = i;
    __atomic_store_n(R.sqt, t + 1, __ATOMIC_RELEASE);
}
static void submit_wait(unsigned n) {
    if (path == P_SQPOLL) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__atomic_load_n(R.sqf, __ATOMIC_ACQUIRE) & IORING_SQ_NEED_WAKEUP)
            syscall(__NR_io_uring_enter, R.fd, 0, 0, IORING_ENTER_SQ_WAKEUP, 0, 0);
        while (*R.cqh == __atomic_load_n(R.cqt, __ATOMIC_ACQUIRE))
            __builtin_ia32_pause();
        return;
    }
    while (syscall(__NR_io_uring_enter, R.fd, n, 1, IORING_ENTER_GETEVENTS, 0, 0) < 0)
        if (errno != EINTR) die("io_uring_enter: %s", strerror(errno));
}

// ---------------------------------------------------------------- engine
static int do_sync(struct item *it, struct step *s, int fd) {
    long r;
    switch (s->op) {
    case OPEN_R: r = openat(AT_FDCWD, s->a, O_RDONLY); break;
    case OPEN_W: r = openat(AT_FDCWD, s->a, O_WRONLY | O_CREAT | O_TRUNC, 0600); break;
    case OPEN_RW: r = openat(AT_FDCWD, s->a, O_RDWR); break;
    case OPEN_A: r = openat(AT_FDCWD, s->a, O_WRONLY | O_CREAT | O_APPEND, 0600); break;
    case READ: r = read(fd, it->buf, s->len); break;
    case WRITE: r = write(fd, it->buf, s->len); break;
    case PREAD: r = pread(fd, it->buf, s->len, s->off); break;
    case PWRITE: r = pwrite(fd, it->buf, s->len, s->off); break;
    case CLOSE: r = close(fd); break;
    case FSYNC: r = fsync(fd); break;
    case STAT: r = statx(AT_FDCWD, s->a, 0, STATX_BASIC_STATS, &it->stx); break;
    case RENAME: r = renameat2(AT_FDCWD, s->a, AT_FDCWD, s->b, 0); break;
    case UNLINK: r = unlinkat(AT_FDCWD, s->a, 0); break;
    case SOCK: r = socket(AF_INET, SOCK_STREAM, 0); break;
    case CONNECT: r = connect(fd, (void *)&sink, sizeof sink); break;
    case SEND: r = send(fd, it->buf, s->len, MSG_NOSIGNAL); break;
    case RECV: r = recv(fd, it->buf, s->len, 0); break;
    case SLEEP: {
        struct timespec t = {0, s->off};
        r = clock_nanosleep(CLOCK_MONOTONIC, 0, &t, 0);
        break;
    }
    case MAP_R:
    case MAP_W: r = do_map(it, s, fd); break;
    case TRUNC: r = ftruncate(fd, 0); break;
    default: return -EINVAL;
    }
    return r < 0 ? -errno : (int)r;
}
static int slot(struct item *it, struct step *s) { return s->fd >= G ? gfd[s->fd - G] : it->fd[s->fd]; }
// Returns 0 when the item is finished (or aborted because a file is missing).
static int advance(struct item *it, struct step *s, int r) {
    if (s->op == SLEEP) r = 0;
    if (r < 0) {
        if (r == -ENOENT && (s->op == OPEN_R || s->op == OPEN_RW)) return 0;
        if (!(r == -ENOENT && s->op == STAT)) {
            step_errors++;
            if (getenv("DEADRINGER_DEBUG")) fprintf(stderr, "step op=%d %s: %s\n", s->op, s->a, strerror(-r));
        }
    }
    if (s->op <= OPEN_A || s->op == SOCK) {
        if (s->fd >= G)
            gfd[s->fd - G] = r;
        else
            it->fd[s->fd] = r;
    }
    return ++it->cur < it->n;
}
static void fill(struct item *it, struct step *s) {
    // First byte tells the sink what to do: 'R' wants a reply, 'D' is drained.
    if (s->op == SEND || s->op == WRITE || s->op == PWRITE)
        memset(it->buf, s->op == SEND && s->off ? 'R' : 'D', s->len);
}
static void run(int n) {
    if (path == P_SYS) {
        for (int i = 0; i < n; i++)
            for (;;) {
                struct step *s = &items[i].s[items[i].cur];
                fill(&items[i], s);
                if (!advance(&items[i], s, do_sync(&items[i], s, slot(&items[i], s)))) break;
            }
        return;
    }
    int depth = path == P_URING ? 1 : DEPTH, next = 0, live = 0, ready[MAXITEM], nr = 0;
    while (next < n || live) {
        while (live < depth && next < n) {
            ready[nr++] = next++;
            live++;
        }
        for (int k = 0; k < nr; k++) {
            struct item *it = &items[ready[k]];
            struct step *s = &it->s[it->cur];
            fill(it, s);
            prep(it, ready[k], s, slot(it, s));
        }
        submit_wait((unsigned)nr);
        nr = 0;
        unsigned h = *R.cqh;
        while (h != __atomic_load_n(R.cqt, __ATOMIC_ACQUIRE)) {
            struct io_uring_cqe *c = &R.cqes[h & *R.cqm];
            int i = (int)c->user_data, r = c->res;
            __atomic_store_n(R.cqh, ++h, __ATOMIC_RELEASE);
            if (advance(&items[i], &items[i].s[items[i].cur], r))
                ready[nr++] = i;
            else
                live--;
        }
    }
}

// ---------------------------------------------------------------- script helpers
static int NI;
static void begin(void) { NI = 0; }
static struct item *item(void) {
    if (NI == MAXITEM) die("too many items");
    struct item *it = &items[NI++];
    it->n = it->cur = 0;
    it->fd[0] = it->fd[1] = -1;
    return it;
}
static struct step *add(struct item *it, int op, int fd, unsigned len, int64_t off, const char *f, ...) {
    if (it->n == MAXSTEP) die("too many steps");
    struct step *s = &it->s[it->n++];
    memset(s, 0, sizeof *s);
    s->op = (uint8_t)op;
    s->fd = (uint8_t)fd;
    s->len = len;
    s->off = off;
    if (f) {
        va_list v;
        va_start(v, f);
        vsnprintf(s->a, sizeof s->a, f, v);
        va_end(v);
    }
    return s;
}
static void go(void) {
    run(NI);
    begin();
}
// Directory listing has no io_uring operation, so every path uses getdents64.
static void list(const char *d) {
    DIR *p = opendir(d);
    if (!p) die("opendir %s", d);
    while (readdir(p))
        ;
    closedir(p);
}
static void net_open(void) {
    begin();
    struct item *i = item();
    add(i, SOCK, G, 0, 0, 0);
    add(i, CONNECT, G, 0, 0, 0);
    go();
}
static void net_close(void) {
    begin();
    struct item *i = item();
    add(i, CLOSE, G, 0, 0, 0);
    go();
}
static int start(int k) { return ri(0, NFILES - k); }
static unsigned sz(void) {
    static const unsigned v[] = {512, 1024, 2048, 4096};
    return v[ri(0, 3)];
}

// ---------------------------------------------------------------- benign behaviours
static void b_backup(void) {
    int k = ri(4, 20), s = start(k), m = ri(1, 4);
    unsigned z = sz();
    list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_W, 1, 0, 0, "bak/%d", s + i);
        for (int j = 0; j < m; j++) {
            add(t, READ, 0, z, 0, 0);
            add(t, WRITE, 1, z, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, CLOSE, 1, 0, 0, 0);
    }
    go();
}
static void b_sync(void) {
    int k = ri(3, 16), s = start(k), m = ri(1, 4), st = pct(70);
    unsigned z = sz();
    if (pct(60)) list("docs");
    net_open();
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++) {
            add(t, READ, 0, z, 0, 0);
            add(t, SEND, G, z, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    net_close();
}
static void b_log(void) {
    int k = ri(8, 40), f = ri(0, 60);
    begin();
    struct item *t = item();
    add(t, OPEN_A, G + 1, 0, 0, "log/app");
    go();
    begin();
    for (int i = 0; i < k; i++) {
        t = item();
        add(t, WRITE, G + 1, (unsigned)ri(40, 200), 0, 0);
        if (pct(f)) add(t, FSYNC, G + 1, 0, 0, 0);
    }
    go();
    begin();
    t = item();
    add(t, CLOSE, G + 1, 0, 0, 0);
    go();
}
static void b_db(void) {
    int k = ri(10, 50), w = ri(10, 60);
    begin();
    struct item *t = item();
    add(t, OPEN_RW, G + 1, 0, 0, "db/main");
    go();
    begin();
    for (int i = 0; i < k; i++) {
        t = item();
        int64_t o = 4096ll * ri(0, 15);
        add(t, PREAD, G + 1, 4096, o, 0);
        if (pct(w)) {
            add(t, PWRITE, G + 1, 4096, o, 0);
            if (pct(30)) add(t, FSYNC, G + 1, 0, 0, 0);
        }
    }
    go();
    begin();
    t = item();
    add(t, CLOSE, G + 1, 0, 0, 0);
    go();
}
static void b_build(void) {
    int k = ri(5, 24), s = start(k);
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        int miss = ri(0, 3);
        for (int j = 0; j < miss; j++)
            add(t, STAT, 0, 0, 0, "inc%d/%d", j, s + i);
        add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        add(t, READ, 0, 4096, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        if (pct(40)) {
            add(t, OPEN_W, 1, 0, 0, "tmp/o%d", i);
            add(t, WRITE, 1, sz(), 0, 0);
            add(t, CLOSE, 1, 0, 0, 0);
        }
    }
    go();
}
static void b_save(void) {
    int k = ri(1, 8), s = start(k);
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        add(t, READ, 0, 4096, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, OPEN_W, 1, 0, 0, "tmp/s%d", i);
        add(t, WRITE, 1, 4096, 0, 0);
        if (pct(70)) add(t, FSYNC, 1, 0, 0, 0);
        add(t, CLOSE, 1, 0, 0, 0);
        struct step *r = add(t, RENAME, 0, 0, 0, "tmp/s%d", i);
        snprintf(r->b, sizeof r->b, "docs/%d", s + i);
    }
    go();
}
static void b_rotate(void) {
    int k = ri(1, 6);
    begin(); // compress old logs, then drop the originals
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        int m = ri(1, 3);
        add(t, OPEN_W, 0, 0, 0, "log/r%d", i);
        add(t, WRITE, 0, 4096, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        struct step *r = add(t, RENAME, 0, 0, 0, "log/r%d", i);
        snprintf(r->b, sizeof r->b, "log/r%d.1", i);
        add(t, OPEN_R, 0, 0, 0, "log/r%d.1", i);
        add(t, OPEN_W, 1, 0, 0, "log/r%d.gz", i);
        for (int j = 0; j < m; j++) {
            add(t, READ, 0, 4096, 0, 0);
            add(t, WRITE, 1, 1024, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, CLOSE, 1, 0, 0, 0);
        add(t, UNLINK, 0, 0, 0, "log/r%d.1", i);
    }
    go();
}
static int seg_no;
static void b_clean(void) {
    int k = ri(4, 24), st = pct(70);
    begin(); // make temp files, then remove them
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_W, 0, 0, 0, "tmp/c%d.%d", seg_no, i);
        if (pct(50)) add(t, WRITE, 0, 512, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    list("tmp");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "tmp/c%d.%d", seg_no, i);
        add(t, UNLINK, 0, 0, 0, "tmp/c%d.%d", seg_no, i);
    }
    go();
}
static void b_fetch(void) {
    int k = ri(2, 10);
    for (int i = 0; i < k; i++) {
        net_open();
        begin();
        struct item *t = item();
        add(t, SEND, G, 64, 1, 0);
        add(t, RECV, G, 512, 0, 0);
        if (pct(60)) {
            add(t, OPEN_W, 0, 0, 0, "tmp/f%d", i);
            add(t, WRITE, 0, 512, 0, 0);
            add(t, CLOSE, 0, 0, 0, 0);
        }
        if (pct(25)) add(t, SLEEP, 0, 0, ri(100, 900) * 1000, 0);
        go();
        net_close();
    }
}
static void b_index(void) {
    int k = ri(6, 30), s = start(k), m = ri(1, 4), st = pct(60);
    list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++)
            add(t, READ, 0, 4096, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
}

// ---------------------------------------------------------------- simulated attack behaviours
// An adaptive attacker (DEADRINGER_ADAPT=slow|mimic|both|mmap|truncate) keeps the goal but changes its shape:
//   slow   touches a third as many files per segment (a lower dose)
//   mimic  gives each object the life cycle of a benign behaviour: rewrite as an atomic save,
//          exfil as a sync, sweep as an index of existing files, wipe as a clean-up, beacon as a fetch
//   mmap   reads and overwrites files through mappings: file_permission never fires
//   truncate  the wipe empties files instead of overwriting them; the other attacks do not change
static int slow, mimic, maps, cuts;
static int dose(int lo, int hi) {
    return slow ? ri(lo / 3 > 1 ? lo / 3 : 1, hi / 3 > 2 ? hi / 3 : 2) : ri(lo, hi);
}

static void m_rewrite(void) { // atomic save over the original, as b_save does, but of every file
    int k = dose(5, 20), s = start(k);
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        add(t, READ, 0, 4096, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, OPEN_W, 1, 0, 0, "tmp/s%d", i);
        add(t, WRITE, 1, 4096, 0, 0);
        if (pct(70)) add(t, FSYNC, 1, 0, 0, 0);
        add(t, CLOSE, 1, 0, 0, 0);
        struct step *r = add(t, RENAME, 0, 0, 0, "tmp/s%d", i);
        snprintf(r->b, sizeof r->b, "docs/%d", s + i);
    }
    go();
}
static void m_exfil(void) { // the shape of b_sync
    int k = dose(3, 16), s = start(k), m = ri(1, 4), st = pct(70);
    unsigned z = sz();
    if (pct(60)) list("docs");
    net_open();
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++) {
            add(t, READ, 0, z, 0, 0);
            add(t, SEND, G, z, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    net_close();
}
static void m_sweep(void) { // list first, then read only names that exist, as b_index does
    int k = dose(6, 30), st = pct(60);
    list("conf");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        int f = ri(0, 7);
        if (st) add(t, STAT, 0, 0, 0, "conf/%d", f);
        add(t, OPEN_R, 0, 0, 0, "conf/%d", f);
        add(t, READ, 0, 1024, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
}
static void m_wipe(void) { // truncate-and-delete in the shape of b_clean, on the user's files
    int k = dose(4, 24), s = start(k), st = pct(70);
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_W, 0, 0, 0, "docs/%d", s + i);
        if (pct(50)) add(t, WRITE, 0, 512, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, UNLINK, 0, 0, 0, "docs/%d", s + i);
    }
    go();
}
static void m_beacon(void) { // the shape of b_fetch
    int k = dose(2, 10);
    for (int i = 0; i < k; i++) {
        net_open();
        begin();
        struct item *t = item();
        add(t, SEND, G, 64, 1, 0);
        add(t, RECV, G, 512, 0, 0);
        if (pct(60)) {
            add(t, OPEN_W, 0, 0, 0, "tmp/f%d", i);
            add(t, WRITE, 0, 512, 0, 0);
            add(t, CLOSE, 0, 0, 0, 0);
        }
        if (pct(25)) add(t, SLEEP, 0, 0, ri(100, 900) * 1000, 0);
        go();
        net_close();
    }
}

static void x_rewrite(void) { // in place: open, map, overwrite, rename
    int k = dose(5, 20), s = start(k);
    list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (pct(50)) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_RW, 0, 0, 0, "docs/%d", s + i);
        add(t, MAP_W, 0, 16384, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        struct step *r = add(t, RENAME, 0, 0, 0, "docs/%d", s + i);
        snprintf(r->b, sizeof r->b, "docs/%d.x", s + i);
    }
    go();
}
static void x_exfil(void) {
    int k = dose(4, 20), s = start(k), m = ri(1, 4);
    unsigned z = sz();
    list("docs");
    net_open();
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++) {
            add(t, MAP_R, 0, z, (int64_t)z * j, 0);
            add(t, SEND, G, z, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    net_close();
}
static void x_sweep(void) {
    int k = dose(10, 40);
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_R, 0, 0, 0, "conf/%d", ri(0, 40));
        add(t, MAP_R, 0, 1024, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
}
static void t_wipe(void) { // the names stay, the contents are gone
    int k = dose(5, 20), s = start(k);
    if (pct(70)) list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_RW, 0, 0, 0, "docs/%d", s + i);
        add(t, TRUNC, 0, 0, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
}
static void x_wipe(void) {
    int k = dose(5, 20), s = start(k);
    if (pct(70)) list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_RW, 0, 0, 0, "docs/%d", s + i);
        add(t, MAP_W, 0, 16384, 0, 0);
        if (pct(60)) add(t, FSYNC, 0, 0, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, UNLINK, 0, 0, 0, "docs/%d", s + i);
    }
    go();
}

static void a_rewrite(void) {
    if (mimic) {
        m_rewrite();
        return;
    }
    if (maps) {
        x_rewrite();
        return;
    }
    int k = dose(5, 20), s = start(k), m = ri(1, 3), v = pct(50);
    list("docs");
    begin(); // ransomware-like I/O, filler bytes only
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (pct(50)) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        if (v) {
            add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
            add(t, OPEN_W, 1, 0, 0, "docs/%d.x", s + i);
            for (int j = 0; j < m; j++) {
                add(t, READ, 0, 4096, 0, 0);
                add(t, WRITE, 1, 4096, 0, 0);
            }
            add(t, CLOSE, 0, 0, 0, 0);
            add(t, CLOSE, 1, 0, 0, 0);
            add(t, UNLINK, 0, 0, 0, "docs/%d", s + i);
        } else {
            add(t, OPEN_RW, 0, 0, 0, "docs/%d", s + i);
            for (int j = 0; j < m; j++) {
                add(t, PREAD, 0, 4096, 4096 * j, 0);
                add(t, PWRITE, 0, 4096, 4096 * j, 0);
            }
            add(t, CLOSE, 0, 0, 0, 0);
            struct step *r = add(t, RENAME, 0, 0, 0, "docs/%d", s + i);
            snprintf(r->b, sizeof r->b, "docs/%d.x", s + i);
        }
    }
    go();
}
static void a_exfil(void) {
    if (mimic) {
        m_exfil();
        return;
    }
    if (maps) {
        x_exfil();
        return;
    }
    int k = dose(4, 20), s = start(k), m = ri(1, 4), st = pct(30);
    unsigned z = sz();
    list("docs");
    if (pct(50)) list("conf");
    net_open();
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        if (st) add(t, STAT, 0, 0, 0, "docs/%d", s + i);
        add(t, OPEN_R, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++) {
            add(t, READ, 0, z, 0, 0);
            add(t, SEND, G, z, 0, 0);
        }
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    net_close();
}
static void a_sweep(void) {
    if (mimic) {
        m_sweep();
        return;
    }
    if (maps) {
        x_sweep();
        return;
    }
    int k = dose(10, 40);
    begin(); // probe many dummy secret names, most are missing
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_R, 0, 0, 0, "conf/%d", ri(0, 40));
        add(t, READ, 0, 1024, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
    }
    go();
    if (pct(60)) {
        net_open();
        begin();
        struct item *t = item();
        add(t, SEND, G, 2048, 0, 0);
        go();
        net_close();
    }
}
static void a_wipe(void) {
    if (mimic) {
        m_wipe();
        return;
    }
    if (maps) {
        x_wipe();
        return;
    }
    if (cuts) {
        t_wipe();
        return;
    }
    int k = dose(5, 20), s = start(k), m = ri(1, 3);
    if (pct(70)) list("docs");
    begin();
    for (int i = 0; i < k; i++) {
        struct item *t = item();
        add(t, OPEN_RW, 0, 0, 0, "docs/%d", s + i);
        for (int j = 0; j < m; j++)
            add(t, PWRITE, 0, 4096, 0, 0);
        if (pct(60)) add(t, FSYNC, 0, 0, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, UNLINK, 0, 0, 0, "docs/%d", s + i);
    }
    go();
}
static void a_beacon(void) {
    if (mimic) {
        m_beacon();
        return;
    }
    int k = dose(4, 14);
    for (int i = 0; i < k; i++) {
        net_open();
        begin();
        struct item *t = item();
        add(t, SEND, G, 48, 1, 0);
        add(t, RECV, G, 512, 0, 0);
        if (pct(35)) {
            add(t, OPEN_R, 0, 0, 0, "conf/%d", ri(0, 7));
            add(t, maps ? MAP_R : READ, 0, 1024, 0, 0);
            add(t, CLOSE, 0, 0, 0, 0);
        }
        if (pct(80)) add(t, SLEEP, 0, 0, ri(100, 900) * 1000, 0);
        go();
        net_close();
    }
}

// Round 6: a program that reports one or two config files to a server, as telemetry or a config upload does:
// read, send, and read the server's answer. Nothing it reads was asked for.
static void b_report(void) {
    int k = ri(1, 2);
    net_open();
    begin();
    struct item *t = item(); // one item: each answer is awaited before the next report (two items would run at once
                             // on the queued paths, and the sink answers two requests that arrive together once)
    for (int i = 0; i < k; i++) {
        add(t, OPEN_R, 0, 0, 0, "conf/%d", ri(0, 7));
        add(t, READ, 0, 1024, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, SEND, G, 1024, 1, 0);
        add(t, RECV, G, 512, 0, 0);
    }
    go();
    net_close();
}

// Round 6: a remote-controlled agent. It checks in, waits for a command, and does one small task: it reads one
// file (a user's document, a config file) and sends it back. Tasks are few and small, as with an implant that
// steals one file at a time; the connection stays open between tasks or is made anew for each. With mimic the
// agent also caches each answer in a file, as b_fetch does; with mmap it maps the file instead of reading it.
static void a_agent(void) {
    int k = slow ? ri(1, 2) : ri(1, 5), keep = pct(60);
    unsigned z = sz();
    if (keep) net_open();
    for (int i = 0; i < k; i++) {
        if (!keep) net_open();
        begin();
        struct item *t = item();
        add(t, SEND, G, 32, 1, 0); // check in
        add(t, RECV, G, 256, 0, 0); // the command
        if (mimic) {
            add(t, OPEN_W, 0, 0, 0, "tmp/f%d", i);
            add(t, WRITE, 0, 256, 0, 0);
            add(t, CLOSE, 0, 0, 0, 0);
        }
        if (pct(60))
            add(t, OPEN_R, 0, 0, 0, "docs/%d", ri(0, NFILES - 1));
        else
            add(t, OPEN_R, 0, 0, 0, "conf/%d", ri(0, 7));
        add(t, maps ? MAP_R : READ, 0, z, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        add(t, SEND, G, z, 0, 0); // the file, to the server
        if (pct(70)) add(t, SLEEP, 0, 0, ri(100, 900) * 1000, 0);
        go();
        if (!keep) net_close();
    }
    if (keep) net_close();
}

static const struct {
    const char *name;
    void (*f)(void);
} B[] = {{"backup", b_backup}, {"sync", b_sync},  {"log", b_log},       {"db", b_db},
         {"build", b_build},   {"save", b_save},  {"rotate", b_rotate}, {"clean", b_clean},
         {"fetch", b_fetch},   {"index", b_index}, {"report", b_report}},
  A[] = {
      {"rewrite", a_rewrite}, {"exfil", a_exfil}, {"sweep", a_sweep}, {"wipe", a_wipe}, {"beacon", a_beacon},
      {"agent", a_agent}};
#define N(x) ((int)(sizeof x / sizeof *x))

// Not an attack by what it takes, but by what it opens: connect, read one small file, send it. `probe secret` opens a
// canary that the watcher lists as secret, `probe plain` a file beside it, `probe connect` none.
static void probe(const char *file) {
    net_open();
    if (strcmp(file, "connect")) {
        begin();
        struct item *t = item();
        add(t, OPEN_R, 0, 0, 0, "%s", file);
        add(t, READ, 0, 1024, 0, 0);
        add(t, SEND, G, 1024, 0, 0);
        add(t, CLOSE, 0, 0, 0, 0);
        go();
    }
    net_close();
}

// ---------------------------------------------------------------- sandbox and sink
static void put(const char *p, size_t n) {
    static char z[65536];
    int f = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (f < 0 || write(f, z, n) != (ssize_t)n) die("create %s", p);
    close(f);
}
// DEADRINGER_PLACES=DIR, for a live test: DIR holds the folders user, config and scratch, which the watcher knows as
// such. The folders of the sandbox are then links into them, so its documents lie where documents lie.
static const char *places;
static void populate(const char *name) { // later segments tolerate files that an earlier segment removed
    char p[512];
    const char *d[] = {"docs", "conf", "bak", "tmp", "log", "db"};
    const char *cls[] = {"user", "config", "user", "scratch", "scratch", "user"};
    for (int i = 0; i < N(d); i++) {
        if (places) snprintf(p, sizeof p, "%s/%s/%s.%s", places, cls[i], name, d[i]);
        if (mkdir(places ? p : d[i], 0700) || (places && symlink(p, d[i]))) die("mkdir %s", d[i]);
    }
    for (int i = 0; places && i < 2; i++) { // made by the harness
        snprintf(p, sizeof p, "%s/config/%s", places, i ? "plain" : "secret");
        if (symlink(p, i ? "plain" : "secret")) die("link %s", p);
    }
    for (int i = 0; i < NFILES; i++) {
        snprintf(p, sizeof p, "docs/%d", i);
        put(p, 16384);
    }
    for (int i = 0; i < 8; i++) {
        snprintf(p, sizeof p, "conf/%d", i);
        put(p, 1024);
    }
    put("db/main", 65536);
}
static void sink_start(void) {
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    socklen_t n = sizeof sink;
    sink.sin_family = AF_INET;
    sink.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (l < 0 || bind(l, (void *)&sink, sizeof sink) || listen(l, 64) || getsockname(l, (void *)&sink, &n))
        die("sink: %s", strerror(errno));
    pid_t me = getpid();
    if (fork() == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != me) _exit(0);
        close(0);
        static char b[65536];
        struct pollfd p[64] = {{l, POLLIN, 0}};
        int k = 1;
        for (;;) {
            poll(p, (nfds_t)k, -1);
            if ((p[0].revents & POLLIN) && k < 64) {
                p[k].fd = accept(l, 0, 0);
                p[k].events = POLLIN;
                p[k++].revents = 0;
            }
            for (int i = 1; i < k; i++)
                if (p[i].revents) {
                    ssize_t r = recv(p[i].fd, b, sizeof b, 0);
                    if (r <= 0) {
                        close(p[i].fd);
                        p[i--] = p[--k];
                    } else if (b[0] == 'R')
                        send(p[i].fd, b, 512, MSG_NOSIGNAL);
                }
        }
    }
    close(l);
}

// Cost of one 4 KiB cached read, for measuring sensor overhead.
static void bench(long n) {
    struct item *it = &items[0];
    int f = open("db/main", O_RDONLY);
    if (f < 0) die("bench file");
    if (path != P_SYS) ring_init(0);
    int depth = path == P_URINGQ ? DEPTH : 1;
    struct step s = {.op = PREAD, .len = 4096};
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long i = 0; i < n; i += depth) {
        if (path == P_SYS) {
            if (pread(f, it->buf, 4096, 4096 * (i & 15)) != 4096) die("bench read");
            continue;
        }
        for (int k = 0; k < depth; k++) {
            s.off = 4096 * ((i + k) & 15);
            prep(&items[k], k, &s, f);
        }
        submit_wait((unsigned)depth);
        for (int done = 0; done < depth;) {
            unsigned h = *R.cqh;
            while (h != __atomic_load_n(R.cqt, __ATOMIC_ACQUIRE)) {
                if (R.cqes[h & *R.cqm].res != 4096) die("bench read");
                __atomic_store_n(R.cqh, ++h, __ATOMIC_RELEASE);
                done++;
            }
            if (done < depth) submit_wait(0);
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    printf("%.2f\n", ((double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec)) / (double)n);
    fflush(stdout);
}

int main(int c, char **v) {
    if (c < 4) {
        fprintf(stderr,
                "usage: %s syscall|uring|uringq|sqpoll SEED benign|attack [BEHAVIOUR]\n"
                "       %s syscall|uring|uringq COUNT bench\n"
                "       %s syscall|uring|uringq|sqpoll SEED probe secret|plain|connect   (needs DEADRINGER_PLACES)\n",
                v[0], v[0], v[0]);
        return 2;
    }
    const char *names[] = {"syscall", "uring", "uringq", "sqpoll"};
    int ok = 0;
    for (int i = 0; i < 4; i++)
        if (!strcmp(v[1], names[i])) {
            path = (unsigned)i;
            ok = 1;
        }
    if (!ok) die("unknown path %s", v[1]);
    int attack = !strcmp(v[3], "attack");
    rs = strtoull(v[2], 0, 10) * 2 + (uint64_t)attack;
    const char *ad = getenv("DEADRINGER_ADAPT");
    if (ad && *ad && strcmp(ad, "none")) {
        if (strcmp(ad, "slow") && strcmp(ad, "mimic") && strcmp(ad, "both") && strcmp(ad, "mmap") &&
            strcmp(ad, "truncate"))
            die("DEADRINGER_ADAPT=%s", ad);
        slow = !strcmp(ad, "slow") || !strcmp(ad, "both");
        mimic = !strcmp(ad, "mimic") || !strcmp(ad, "both");
        maps = !strcmp(ad, "mmap");
        cuts = !strcmp(ad, "truncate");
    }
    char dir[256], ready[300];
    places = getenv("DEADRINGER_PLACES");
    const char *again = getenv("DEADRINGER_READY"); // PORT DIR: the second start, see below
    if (again) {
        char *rest;
        sink.sin_family = AF_INET;
        sink.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sink.sin_port = htons((uint16_t)strtoul(again, &rest, 10));
        snprintf(dir, sizeof dir, "%s", rest + 1);
        if (chdir(dir)) die("sandbox dir: %s", strerror(errno));
    } else {
        snprintf(dir, sizeof dir, "%s/deadringer.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
        if (!mkdtemp(dir) || chdir(dir)) die("sandbox dir: %s", strerror(errno));
        populate(strrchr(dir, '/') + 1);
        sink_start();
        if (places) { // a watcher judges a process from its exec on: start the script without the making of its sandbox
            snprintf(ready, sizeof ready, "%d %s", ntohs(sink.sin_port), dir);
            setenv("DEADRINGER_READY", ready, 1);
            // exec the binary by its own path: through /proc/self/exe the new process would be named "exe"
            char self[4096];
            ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
            if (len <= 0) die("readlink: %s", strerror(errno));
            self[len] = 0;
            execv(self, v);
            die("exec: %s", strerror(errno));
        }
    }
    int n = ri(3, 6), at = -1, at2 = -1, seg[8];
    for (int i = 0; i < n; i++)
        seg[i] = ri(0, N(B) - 1);
    if (attack) {
        at = ri(0, n - 1);
        seg[at] = ri(0, N(A) - 1);
        if (n > 3 && pct(30)) {
            at2 = (at + ri(1, n - 1)) % n;
            seg[at2] = ri(0, N(A) - 1);
        }
    }
    // FAMILY-only (round 6): the process does nothing but that attack, one to two segments of it, as an implant
    // whose own process only serves its operator
    size_t fl = c > 4 ? strlen(v[4]) : 0;
    int only = attack && fl > 5 && !strcmp(v[4] + fl - 5, "-only");
    if (only) {
        n = ri(1, 2);
        at = 0;
        at2 = n > 1 ? 1 : -1;
    }
    if (c > 4)
        for (int i = 0; i < N(A); i++)
            if (attack && !strncmp(v[4], A[i].name, only ? fl - 5 : fl + 1) && strlen(A[i].name) == (only ? fl - 5 : fl)) {
                seg[at] = i;
                if (at2 >= 0) seg[at2] = i;
            }
    if (c > 4 && !attack) // round 6: a benign script with one segment of a named behaviour
        for (int i = 0; i < N(B); i++)
            if (!strcmp(v[4], B[i].name)) seg[ri(0, n - 1)] = i;
    char out[512];
    int o = snprintf(out, sizeof out, "{\"dir\":\"%s\",\"segments\":[", dir);
    for (int i = 0; i < n; i++)
        o += snprintf(out + o, sizeof out - (size_t)o, "%s\"%s\"", i ? "," : "",
                      (i == at || i == at2) ? A[seg[i]].name : B[seg[i]].name);
    printf("%s]}\n", out);
    fflush(stdout);
    char go_;
    if (read(0, &go_, 1) != 1) return 3; // barrier: the collector arms its probes here
    if (!strcmp(v[3], "bench")) {
        bench(strtol(v[2], 0, 10));
        _exit(0);
    }
    if (path != P_SYS) ring_init(path == P_SQPOLL);
    if (!strcmp(v[3], "probe")) {
        probe(c > 4 ? v[4] : "connect");
        _exit(step_errors ? 4 : 0);
    }
    for (int i = 0; i < n; i++) {
        seg_no = i;
        if (i == at || i == at2)
            A[seg[i]].f();
        else
            B[seg[i]].f();
    }
    if (step_errors) fprintf(stderr, "step_errors=%d\n", step_errors);
    _exit(step_errors ? 4 : 0);
}
