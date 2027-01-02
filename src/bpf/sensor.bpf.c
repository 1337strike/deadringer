// SPDX-License-Identifier: GPL-2.0-only
// Three views of the same process: syscall entry, io_uring submission, LSM hooks.
//
// Filtering is by thread group id. An SQPOLL kernel thread belongs to the thread
// group that created the ring, so its requests are attributed to that process.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "../event.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, u8);
} targets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

// Directories and files that stand for something (`m` on stdin): inode address -> mark. The loader keeps them open, so
// an address stays with its inode. A file takes the mark of the nearest marked directory above it, so directories
// made later need no look-up, and it makes no difference which path of the kernel opened the file.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);
    __type(value, u32);
} marks SEC(".maps");

__u64 lost = 0;
__u32 learn = 0;  // the loader sets this, then stats a file: on_inode_getattr notes its address
__u32 loader = 0; // tgid of the loader
const volatile int programs = 0; // set by `sensor programs` before loading
const volatile int enforce = 0;  // `sensor enforce...`, see on_file_open
const volatile int kill_refused = 0; // round 7, `sensor kill`: a process refused a secret file is killed on the spot

// Round 7: which programs may open secret files under enforce 2 and 3, by the path they were executed by. An
// allow list by executable file cannot tell apart the programs of a multi-call binary (uutils coreutils and busybox
// make cat and head one file); the path of the exec can. trust: thread group -> 1 allowed, 2 not; a process that
// ran before the sensor has no entry, and the allow list by file decides for it.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u64); // FNV-1a of the path, as the loader computes it (sensor.c: fnv)
    __type(value, u8);
} allow_path SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, u8);
} trust SEC(".maps");

#define PATHMAX 256
struct pathbuf {
    char s[PATHMAX];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct pathbuf);
} scratch SEC(".maps");

static __always_inline u64 fnv(const char *s) {
    u64 h = 14695981039346656037ULL;
    for (int i = 0; i < PATHMAX; i++) {
        if (!s[i]) break;
        h = (h ^ (u8)s[i]) * 1099511628211ULL;
    }
    return h;
}

// Which program a process runs, for a watcher that judges each process on its own.
static __always_inline void tell(u32 tgid, int id, u64 a, u64 b) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost, 1);
        return;
    }
    e->ts = bpf_ktime_get_ns();
    e->obj = a;
    e->dir = b;
    e->tgid = tgid;
    e->tid = tgid;
    e->id = id;
    e->src = SRC_PROGRAM;
    e->place = e->size = 0;
    bpf_ringbuf_submit(e, 0);
}

#define DEPTH 24

// Mark of a file: its own or that of the nearest marked directory above it.
static __always_inline u32 place_of(struct dentry *d) {
    for (int i = 0; i < DEPTH && d; i++) {
        u64 inode = (u64)BPF_CORE_READ(d, d_inode);
        u32 *m = bpf_map_lookup_elem(&marks, &inode);
        if (m) return *m;
        struct dentry *up = BPF_CORE_READ(d, d_parent);
        if (up == d) break;
        d = up;
    }
    return 0;
}

static __always_inline int recorded(void) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return bpf_map_lookup_elem(&targets, &tgid) != 0;
}

static __always_inline void emit(u32 src, int id, const void *obj, u64 dir, u32 place, u32 size) {
    u64 p = bpf_get_current_pid_tgid();
    u32 tgid = p >> 32;
    if (!bpf_map_lookup_elem(&targets, &tgid)) return;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost, 1);
        return;
    }
    e->ts = bpf_ktime_get_ns();
    e->obj = (u64)obj;
    e->dir = dir;
    e->tgid = tgid;
    e->tid = (u32)p;
    e->id = id;
    e->src = src;
    e->place = place;
    e->size = size;
    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_syscall(struct trace_event_raw_sys_enter *ctx) {
    emit(SRC_SYSCALL, (int)ctx->id, 0, 0, 0, 0);
    return 0;
}

SEC("tracepoint/io_uring/io_uring_submit_req")
int on_uring(struct trace_event_raw_io_uring_submit_req *ctx) {
    emit(SRC_URING, ctx->opcode, 0, 0, 0, 0);
    return 0;
}

// A process started by a recorded process is recorded too.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child) {
    u32 from = parent->tgid, to = child->tgid;
    u8 one = 1;
    if (enforce >= 2 && from != to) { // a copy of its parent runs its parent's program until it executes another
        u8 *t = bpf_map_lookup_elem(&trust, &from);
        if (t) bpf_map_update_elem(&trust, &to, t, BPF_ANY);
    }
    if (from == to || !bpf_map_lookup_elem(&targets, &from)) return 0;
    if (bpf_map_update_elem(&targets, &to, &one, BPF_ANY))
        __sync_fetch_and_add(&lost, 1); // too many live processes: say so, never go blind in silence
    if (programs) tell(to, PROGRAM_FORK, from, 0);
    return 0;
}

// Loaded on request (`sensor programs`). The file that is executed names a program better than its command
// name, which any program can choose.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old, struct linux_binprm *bprm) {
    u32 tgid = p->tgid;
    u64 name[2] = {0, 0};
    if (!bpf_map_lookup_elem(&targets, &tgid)) return 0;
    struct inode *exe = BPF_CORE_READ(p, mm, exe_file, f_inode);
    tell(tgid, PROGRAM_FILE, BPF_CORE_READ(exe, i_ino), BPF_CORE_READ(exe, i_sb, s_dev));
    bpf_core_read_str(name, sizeof(name), &p->comm);
    tell(tgid, PROGRAM_NAME, name[0], name[1]);
    return 0;
}

// Loaded with enforce 2 and 3: whether the program a process now runs is allowed, by the path it was executed by.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec_trust, struct task_struct *p, int old, struct linux_binprm *bprm) {
    u32 tgid = p->tgid, zero = 0;
    struct pathbuf *b = bpf_map_lookup_elem(&scratch, &zero);
    if (!b) return 0;
    if (bpf_probe_read_kernel_str(b->s, sizeof(b->s), BPF_CORE_READ(bprm, filename)) < 0) b->s[0] = 0;
    u64 h = fnv(b->s);
    u8 v = bpf_map_lookup_elem(&allow_path, &h) ? 1 : 2;
    bpf_map_update_elem(&trust, &tgid, &v, BPF_ANY);
    return 0;
}

// Forget a process once its last thread has gone, or a long watch fills the map and misses new children.
SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p) {
    u32 tgid = p->tgid;
    if (!BPF_CORE_READ(p, signal, live.counter)) {
        bpf_map_delete_elem(&targets, &tgid);
        bpf_map_delete_elem(&trust, &tgid);
    }
    return 0;
}

// LSM programs only observe: they always return the verdict they were given.
#define OBSERVE(id_, obj_, dir_, dentry_)                                                                    \
    do {                                                                                                     \
        if (recorded()) emit(SRC_LSM, id_, obj_, dir_, place_of(dentry_), 0);                                \
        return ret;                                                                                          \
    } while (0)

// Inode number of the directory a dentry sits in: which kind of files a process touches.
static __always_inline u64 parent_ino(struct dentry *d) {
    return d ? BPF_CORE_READ(d, d_parent, d_inode, i_ino) : 0;
}

// With `sensor enforce`: an open of a file marked secret is refused (EPERM) before the file is open, so nothing
// can be read from it, whichever path of the kernel asked (open(2), openat2, io_uring, in SQPOLL or io-wq threads).
//   1  refuse it to watched processes (targets)
//   2  refuse it to every process whose executable is not allowed (`a PATH`), the loader excepted
//   3  as 2, but only report what would be refused (to build the list of allowed programs)
// Each refusal (or would-be refusal) is reported as SRC_SECRET with id 1, for any process.
__u32 learn_allow = 0; // the loader sets this, then stats an executable: on_inode_getattr allows it

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u64); // inode address of an allowed executable (the loader holds it open)
    __type(value, u8);
} allow SEC(".maps");

static __always_inline int allowed_program(void) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    u8 *v = bpf_map_lookup_elem(&trust, &tgid);
    if (v) return *v == 1; // executed since the sensor started: by the path of its exec
    struct task_struct *t = bpf_get_current_task_btf();
    u64 exe = (u64)BPF_CORE_READ(t, mm, exe_file, f_inode);
    return exe && bpf_map_lookup_elem(&allow, &exe);
}

// A refusal, for any process: not only watched ones.
static __always_inline void refused(struct file *file, struct dentry *d, u32 place) {
    u64 p = bpf_get_current_pid_tgid();
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost, 1);
        return;
    }
    e->ts = bpf_ktime_get_ns();
    e->obj = BPF_CORE_READ(file, f_inode, i_ino);
    e->dir = parent_ino(d);
    e->tgid = p >> 32;
    e->tid = (u32)p;
    e->id = 1;
    e->src = SRC_SECRET;
    e->place = place;
    e->size = 0;
    bpf_ringbuf_submit(e, 0);
}

SEC("lsm/file_open")
int BPF_PROG(on_file_open, struct file *file, int ret) {
    int rec = recorded();
    if (ret || (!rec && enforce < 2)) return ret;
    struct dentry *d = file->f_path.dentry;
    u32 place = place_of(d);
    int refuse = 0;
    if (enforce && (place & MARK_SECRET) && (u32)(bpf_get_current_pid_tgid() >> 32) != loader)
        refuse = enforce == 1 ? rec : !allowed_program();
    if (rec) {
        emit(SRC_LSM, LSM_FILE_OPEN, file->f_inode, parent_ino(d), place, 0);
        if ((place & MARK_SECRET) && !refuse) emit(SRC_SECRET, 0, (void *)file->f_inode->i_ino, parent_ino(d), place, 0);
    }
    if (refuse) {
        refused(file, d, place);
        if (enforce != 3) {
            if (kill_refused) bpf_send_signal(9); // SIGKILL to the process that asked
            return -1; // -EPERM
        }
    }
    return ret;
}

// With `sensor sizes`: how many bytes a read or write asks for. rw_verify_area runs on every read and write,
// through read(2), write(2) and their vector forms and through io_uring alike, just before file_permission.
const volatile int sizes = 0;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, u64);
} asked SEC(".maps");

SEC("fentry/rw_verify_area")
int BPF_PROG(on_rw_verify_area, int rw, struct file *file, const loff_t *ppos, size_t count) {
    if (!recorded()) return 0;
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u64 c = count;
    bpf_map_update_elem(&asked, &tid, &c, BPF_ANY);
    return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(on_file_permission, struct file *file, int mask, int ret) {
    if (!recorded()) return ret;
    u32 size = 0;
    if (sizes) {
        u32 tid = (u32)bpf_get_current_pid_tgid();
        u64 *c = bpf_map_lookup_elem(&asked, &tid);
        if (c) {
            size = *c > 0xffffffff ? 0xffffffff : (u32)*c;
            bpf_map_delete_elem(&asked, &tid);
        }
    }
    emit(SRC_LSM, mask & 2 /* MAY_WRITE */ ? LSM_FILE_WRITE : LSM_FILE_READ, file->f_inode,
         parent_ino(file->f_path.dentry), place_of(file->f_path.dentry), size);
    return ret;
}

// Reads and writes through a mapping never reach file_permission, so without this hook a
// program that maps its files shows only their opens. Loaded on request (`sensor mmap`):
// it adds tokens that recordings made without it do not have.
// Only regular files count: the rings of io_uring are mapped too, and they are transport.
// A shared mapping of a file opened for writing counts as a write whatever its protection,
// because mprotect can make it writable later.
SEC("lsm/mmap_file")
int BPF_PROG(on_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags,
             int ret) {
    if (!file) return ret; // anonymous memory
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || (BPF_CORE_READ(inode, i_mode) & 0170000) != 0100000) return ret;
    int writes = (flags & 1 /* MAP_SHARED */) && ((u32)BPF_CORE_READ(file, f_mode) & 2 /* FMODE_WRITE */);
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    OBSERVE(writes ? LSM_FILE_MMAP_WRITE : LSM_FILE_MMAP, inode, parent_ino(d), d);
}

// Emptying a file is no write to file_permission either. Loaded on request (`sensor truncate`).
// file_truncate (Linux 6.2) sees ftruncate and O_TRUNC, path_truncate sees truncate by name.
SEC("lsm/file_truncate")
int BPF_PROG(on_file_truncate, struct file *file, int ret) {
    OBSERVE(LSM_FILE_TRUNCATE, file->f_inode, parent_ino(file->f_path.dentry), file->f_path.dentry);
}

SEC("lsm/path_truncate")
int BPF_PROG(on_path_truncate, const struct path *path, int ret) {
    OBSERVE(LSM_FILE_TRUNCATE, path->dentry->d_inode, parent_ino(path->dentry), path->dentry);
}

SEC("lsm/inode_getattr")
int BPF_PROG(on_inode_getattr, const struct path *path, int ret) {
    u32 m = learn;
    if ((m || learn_allow) && bpf_get_current_pid_tgid() >> 32 == loader) {
        u64 inode = (u64)path->dentry->d_inode;
        u8 one = 1;
        if (learn_allow)
            bpf_map_update_elem(&allow, &inode, &one, BPF_ANY);
        else
            bpf_map_update_elem(&marks, &inode, &m, BPF_ANY);
        return ret;
    }
    OBSERVE(LSM_INODE_GETATTR, path->dentry->d_inode, parent_ino(path->dentry), path->dentry);
}

SEC("lsm/inode_rename")
int BPF_PROG(on_inode_rename, struct inode *od, struct dentry *o, struct inode *nd, struct dentry *n,
             int ret) {
    OBSERVE(LSM_INODE_RENAME, o->d_inode, nd ? nd->i_ino : 0, n); // where the file goes
}

SEC("lsm/inode_unlink")
int BPF_PROG(on_inode_unlink, struct inode *dir, struct dentry *d, int ret) {
    OBSERVE(LSM_INODE_UNLINK, d->d_inode, dir ? dir->i_ino : 0, d);
}

SEC("lsm/socket_create")
int BPF_PROG(on_socket_create, int family, int type, int protocol, int kern, int ret) {
    OBSERVE(LSM_SOCKET_CREATE, 0, 0, (struct dentry *)0);
}

// Round 6: connects and sends carry the socket's address family in place, with PLACE_NET set, so that a rule can
// tell the network from a local socket. No mark has that bit (marks count up from 1).
static __always_inline u32 family_of(struct socket *s) {
    return PLACE_NET | (u32)BPF_CORE_READ(s, sk, __sk_common.skc_family);
}

SEC("lsm/socket_connect")
int BPF_PROG(on_socket_connect, struct socket *s, struct sockaddr *a, int len, int ret) {
    if (recorded()) emit(SRC_LSM, LSM_SOCKET_CONNECT, s->file ? s->file->f_inode : 0, 0, family_of(s), 0);
    return ret;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(on_socket_sendmsg, struct socket *s, struct msghdr *m, int size, int ret) {
    if (recorded())
        emit(SRC_LSM, LSM_SOCKET_SENDMSG, s->file ? s->file->f_inode : 0, 0, family_of(s), sizes && size > 0 ? size : 0);
    return ret;
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(on_socket_recvmsg, struct socket *s, struct msghdr *m, int size, int flags, int ret) {
    OBSERVE(LSM_SOCKET_RECVMSG, s->file ? s->file->f_inode : 0, 0, (struct dentry *)0);
}
