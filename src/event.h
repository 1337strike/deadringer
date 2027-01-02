/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
#ifndef DEADRINGER_EVENT_H
#define DEADRINGER_EVENT_H

enum source { SRC_SYSCALL = 0, SRC_URING = 1, SRC_LSM = 2, SRC_PROGRAM = 3, /* on request: which program a process runs */
              SRC_SECRET = 4 /* a file marked secret was opened (id 0), or refused by `sensor enforce` (id 1): obj = inode
                                number, place = which mark */ };

enum program_event {
    PROGRAM_FILE, /* exec: obj = inode number of the executable, dir = its device */
    PROGRAM_NAME, /* exec: obj and dir hold the 16 bytes of the command name */
    PROGRAM_FORK, /* a new process: obj = thread group id of its parent */
};

enum lsm_hook {
    LSM_FILE_OPEN,
    LSM_FILE_READ,
    LSM_FILE_WRITE,
    LSM_INODE_GETATTR,
    LSM_INODE_RENAME,
    LSM_INODE_UNLINK,
    LSM_SOCKET_CREATE,
    LSM_SOCKET_CONNECT,
    LSM_SOCKET_SENDMSG,
    LSM_SOCKET_RECVMSG,
    LSM_FILE_MMAP,       /* optional hook: a file mapped for reading */
    LSM_FILE_MMAP_WRITE, /* optional hook: a shared mapping that can change the file */
    LSM_FILE_TRUNCATE,   /* optional hooks: ftruncate, truncate and O_TRUNC on an existing file */
};

#define MARK_SECRET 0x80000000u
#define PLACE_NET 0x40000000u /* place of a connect or send: PLACE_NET | address family (round 6) */

struct event {
    unsigned long long ts;
    unsigned long long obj; /* inode or socket address for LSM events, else 0 */
    unsigned long long dir; /* inode number of the parent directory for file LSM events, else 0 */
    unsigned int tgid;
    unsigned int tid;
    int id; /* syscall number, io_uring opcode, or enum lsm_hook */
    unsigned int src;
    unsigned int place; /* mark of the nearest marked directory above a file, 0: none (see `m` in sensor.c) */
    unsigned int size; /* bytes asked of a read or write, or given to a send (`sensor sizes`), else 0 */
};
#endif
