"""Event tokens and the mapping that puts both I/O paths in one vocabulary.

A raw event is a string "<source>:<name>":

    s:openat         a system call
    u:OPENAT         an io_uring request
    l:file_open      an LSM hook (eBPF sensor only)

The detectors never see raw events directly; they see one of the VIEWS below.
"""

from .tables import SYSCALLS, URING_OPS

LSM_HOOKS = [
    "file_open", "file_read", "file_write", "inode_getattr", "inode_rename", "inode_unlink",
    "socket_create", "socket_connect", "socket_sendmsg", "socket_recvmsg",
    "file_mmap", "file_mmap_write",  # only from a sensor started with the mmap hook
    "file_truncate",                 # only from a sensor started with the truncate hooks
]

# One meaning per row: system calls first, io_uring opcodes second.
_SEMANTIC = {
    "open": ("open openat openat2 creat", "OPENAT OPENAT2"),
    "read": ("read pread64 readv preadv preadv2", "READ READV READ_FIXED READV_FIXED READ_MULTISHOT"),
    "write": ("write pwrite64 writev pwritev pwritev2", "WRITE WRITEV WRITE_FIXED WRITEV_FIXED"),
    "close": ("close", "CLOSE"),
    "sync": ("fsync fdatasync sync_file_range", "FSYNC SYNC_FILE_RANGE"),
    "stat": ("stat lstat fstat newfstatat statx", "STATX"),
    "rename": ("rename renameat renameat2", "RENAMEAT"),
    "unlink": ("unlink unlinkat rmdir", "UNLINKAT"),
    "mkdir": ("mkdir mkdirat", "MKDIRAT"),
    "link": ("link linkat symlink symlinkat", "LINKAT SYMLINKAT"),
    "truncate": ("truncate ftruncate", "FTRUNCATE"),
    "allocate": ("fallocate", "FALLOCATE"),
    "splice": ("splice tee sendfile", "SPLICE TEE"),
    "xattr": ("setxattr fsetxattr getxattr fgetxattr", "SETXATTR FSETXATTR GETXATTR FGETXATTR"),
    "socket": ("socket", "SOCKET"),
    "bind": ("bind", "BIND"),
    "listen": ("listen", "LISTEN"),
    "accept": ("accept accept4", "ACCEPT"),
    "connect": ("connect", "CONNECT"),
    "send": ("sendto sendmsg sendmmsg", "SEND SENDMSG SEND_ZC SENDMSG_ZC"),
    "recv": ("recvfrom recvmsg recvmmsg", "RECV RECVMSG RECV_ZC"),
    "shutdown": ("shutdown", "SHUTDOWN"),
    "poll": ("poll ppoll select pselect6 epoll_wait epoll_pwait epoll_pwait2", "POLL_ADD EPOLL_WAIT"),
    "sleep": ("nanosleep clock_nanosleep", "TIMEOUT"),
}
SEMANTIC = {}
for _name, (_sys, _ring) in _SEMANTIC.items():
    SEMANTIC.update({f"s:{x}": _name for x in _sys.split()})
    SEMANTIC.update({f"u:{x}": _name for x in _ring.split()})

# Plumbing of the ring itself. Which transport a program uses is not behaviour.
TRANSPORT = {"s:io_uring_setup", "s:io_uring_enter", "s:io_uring_register", "u:NOP"}


def token(src: int, ident: int) -> str:
    """Turn a numeric sensor event into a raw event string."""
    if src == 0:
        return "s:" + SYSCALLS.get(ident, f"sys_{ident}")
    if src == 1:
        return "u:" + URING_OPS.get(ident, f"OP_{ident}")
    return "l:" + LSM_HOOKS[ident]


def _calls(ep):
    """Syscalls and io_uring requests, one process after the other."""
    ev = ep["events"]
    if "procs" in ep and len(set(ep["procs"])) > 1:
        ev = [e for _, e in sorted(zip(ep["procs"], ev), key=lambda x: x[0])]  # stable: keeps time order
    return [e for e in ev if e[0] in "su"]


def view_syscall(ep):
    """What a classic syscall-based detector sees."""
    return [e[2:] for e in _calls(ep) if e[0] == "s"]


def view_concat(ep):
    """Both streams, but without a shared vocabulary (ablation)."""
    return _calls(ep)


def view_unified(ep):
    """Both streams in time order, mapped to shared names, ring plumbing removed."""
    return [SEMANTIC.get(e, e[2:]) for e in _calls(ep) if e not in TRANSPORT]


# io_uring retries these internally when a socket is not ready yet.
_RETRIED = {"socket_connect", "socket_recvmsg"}


_SEP = ["|", "|"]  # keeps n-grams with n <= 3 inside one group


def view_object(ep, dirs=False):
    """What happened to each kernel object, instead of what happened in time order.

    Requests in flight at the same time interleave freely, but the steps applied
    to one file keep their order. The view has three parts:

    1. per object, the chain of LSM hooks and a word for its whole life cycle;
    2. opens that failed: they are requested, but never reach the file_open hook;
    3. operation counts, sorted so that they carry no order.

    With dirs (view "objdir", recordings with directory classes), each object also
    carries the class of the directory it lives in or is moved to (user, config,
    scratch, ...), and the life-cycle word is qualified by it.
    """
    chains, where = {}, {}
    cls = ep.get("dirs") if dirs else None
    for k, (e, o) in enumerate(zip(ep["events"], ep["objects"])):
        if e[0] == "l":
            c = chains.setdefault(o, [])
            if not (c and c[-1] == e[2:] and e[2:] in _RETRIED):
                c.append(e[2:])
            if cls and cls[k]:
                where[o] = cls[k]  # the last one: a rename moves the file
    out = []
    for o, c in chains.items():
        steps = [x for i, x in enumerate(c) if i == 0 or c[i - 1] != x]
        life = ">".join(steps[:12])
        if dirs:
            w = where.get(o, "none")
            out += c + _SEP + ["in:" + w, f"life@{w}:" + life] + _SEP
        else:
            out += c + _SEP + ["life:" + life] + _SEP
    ops = view_unified(ep)
    failed = ops.count("open") - ep["events"].count("l:file_open")
    tail = ["open_failed"] * max(0, failed) + _SEP + sorted("op:" + x for x in ops)
    if dirs:  # how many objects of each class the episode touched
        tail += _SEP + sorted("touch:" + where.get(o, "none") for o in chains)
    return out + tail


def view_objdir(ep):
    return view_object(ep, dirs=True)


def view_lsm(ep):
    """Only the LSM hooks, in time order: what a policy engine hooked on LSM functions sees
    (Tetragon-style). Used by the rule baselines, not by the learned detectors."""
    return [e[2:] for e in ep["events"] if e[0] == "l"]


def view_lsm_once(ep):
    """view_lsm, with a hook that io_uring repeats on the same socket counted once. A connect
    through io_uring calls socket_connect twice, so counts learned on system calls do not fit."""
    out, last = [], {}
    for e, o in zip(ep["events"], ep["objects"]):
        if e[0] == "l":
            if not (last.get(o) == e and e[2:] in _RETRIED):
                out.append(e[2:])
            last[o] = e
    return out


MAIN_VIEWS = ["syscall", "concat", "unified", "object"]  # the views every detector is evaluated on
def view_object_nocount(ep):
    """The first part of the object view alone: no failed opens, no operation counts. For live windows."""
    ops = view_unified(ep)
    failed = max(0, ops.count("open") - ep["events"].count("l:file_open"))
    return view_object(ep)[:-(failed + 2 + len(ops))]  # 2: the separator


VIEWS = {"syscall": view_syscall, "concat": view_concat, "unified": view_unified, "object": view_object,
         "lsm": view_lsm, "lsm_once": view_lsm_once, "objdir": view_objdir,
         "object_nocount": view_object_nocount}


def available_views(ep):
    return [v for v in MAIN_VIEWS if v != "object" or "objects" in ep]
