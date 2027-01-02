// SPDX-License-Identifier: Apache-2.0
// Loader for the eBPF sensor. Line protocol, one command per line on stdin:
//   +PID   start recording this process and its children   (reply: "ok")
//   -      stop and print the recording                    (reply: events, "end LOST")
//   .      print what was recorded so far, keep recording  (reply: events, "end LOST")
// Events are kept in memory until "-", so a slow reader cannot cause losses.
// They are printed as "SRC ID OBJ TGID TS DIR PLACE". See event.h for SRC and ID.
//   mMARK PATH  let PATH and everything below it carry the number MARK; with "!" before PATH, opens of it are
//               also reported apart (SRC_SECRET)                        (reply: "ok", or "no" if it cannot be read)
//   u      forget all marks                                             (reply: "ok")
//   aPATH  with "sensor enforce-all" or "audit-all": the executable PATH may open secret files (reply: "ok"/"no")
// "sensor mmap" also loads the hook on file mappings, "sensor truncate" those on truncation;
// "sensor enforce" refuses opens of secret files to watched processes, "enforce-all" to every program not allowed
// with "a" (by the path it is executed by, and by file), "audit-all" only reports what "enforce-all" would refuse;
// "sensor kill" with an enforce mode also kills a process that it refuses a secret file (round 7);
// "sensor programs" also reports forks and which program each process executes (SRC_PROGRAM);
// they can be combined (see src/bpf/sensor.bpf.c).
#define _GNU_SOURCE // O_PATH
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "event.h"
#include "sensor.skel.h"

static struct event *log_;
static size_t used, cap;

static int quiet(enum libbpf_print_level l, const char *f, va_list a) {
    return l == LIBBPF_WARN || getenv("DEADRINGER_DEBUG") ? vfprintf(stderr, f, a) : 0;
}

static int on_event(void *ctx, void *data, size_t n) {
    (void)ctx;
    if (n < sizeof *log_) return 0;
    if (used == cap) {
        cap = cap ? 2 * cap : 1 << 16;
        struct event *p = realloc(log_, cap * sizeof *p);
        if (!p) {
            fprintf(stderr, "sensor: out of memory\n");
            exit(1);
        }
        log_ = p;
    }
    log_[used++] = *(struct event *)data;
    return 0;
}

static void clear_targets(int map) {
    unsigned pid;
    while (!bpf_map_get_next_key(map, NULL, &pid))
        bpf_map_delete_elem(map, &pid);
}

// FNV-1a of a path, as the kernel side computes it (sensor.bpf.c: fnv)
static unsigned long long fnv(const char *p) {
    unsigned long long h = 14695981039346656037ULL;
    for (int i = 0; p[i] && i < 256; i++)
        h = (h ^ (unsigned char)p[i]) * 1099511628211ULL;
    return h;
}

static int held[4096], nheld;

// Hold the file open, so that its inode keeps its address, and let the getattr hook note that address:
// as a mark m, or (m = 0) as an allowed program.
static int mark(struct sensor_bpf *s, unsigned m, const char *path) {
    struct stat st;
    int fd = nheld < 4096 ? open(path, O_PATH | O_CLOEXEC) : -1;
    if (fd < 0) return 0;
    s->bss->learn = m;
    s->bss->learn_allow = !m;
    int ok = !fstat(fd, &st);
    s->bss->learn = 0;
    s->bss->learn_allow = 0;
    if (ok)
        held[nheld++] = fd;
    else
        close(fd);
    return ok;
}

static void unmark(int map) {
    unsigned long long k;
    while (!bpf_map_get_next_key(map, NULL, &k))
        bpf_map_delete_elem(map, &k);
    while (nheld)
        close(held[--nheld]);
}

int main(int argc, char **argv) {
    int maps = 0, cuts = 0, names = 0, bytes = 0, guard = 0, kill = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "mmap"))
            maps = 1;
        else if (!strcmp(argv[i], "truncate"))
            cuts = 1;
        else if (!strcmp(argv[i], "programs"))
            names = 1;
        else if (!strcmp(argv[i], "sizes"))
            bytes = 1;
        else if (!strcmp(argv[i], "enforce"))
            guard = 1;
        else if (!strcmp(argv[i], "enforce-all"))
            guard = 2;
        else if (!strcmp(argv[i], "audit-all"))
            guard = 3;
        else if (!strcmp(argv[i], "kill"))
            kill = 1;
        else {
            fprintf(stderr, "usage: %s [mmap] [truncate] [programs] [sizes] [enforce|enforce-all|audit-all] [kill]\n", argv[0]);
            return 2;
        }
    }
    libbpf_set_print(quiet);
    struct sensor_bpf *s = sensor_bpf__open();
    if (s) {
        bpf_program__set_autoload(s->progs.on_mmap_file, maps);
        bpf_program__set_autoload(s->progs.on_file_truncate, cuts);
        bpf_program__set_autoload(s->progs.on_path_truncate, cuts);
        bpf_program__set_autoload(s->progs.on_exec, names);
        s->rodata->programs = names;
        bpf_program__set_autoload(s->progs.on_rw_verify_area, bytes);
        s->rodata->sizes = bytes;
        s->rodata->enforce = guard;
        s->rodata->kill_refused = kill;
        bpf_program__set_autoload(s->progs.on_exec_trust, guard >= 2);
    }
    if (!s || sensor_bpf__load(s)) {
        fprintf(stderr, "sensor: load failed: %s (root? BTF? kernel >= 6.0?)\n", strerror(errno));
        return 1;
    }
    if (sensor_bpf__attach(s)) {
        fprintf(stderr, "sensor: attach failed: %s (is \"bpf\" in /sys/kernel/security/lsm?)\n",
                strerror(errno));
        return 1;
    }
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(s->maps.events), on_event, NULL, NULL);
    if (!rb) return 1;
    int targets = bpf_map__fd(s->maps.targets), marks = bpf_map__fd(s->maps.marks);
    s->bss->loader = (unsigned)getpid();
    struct pollfd p[2] = {{0, POLLIN, 0}, {ring_buffer__epoll_fd(rb), POLLIN, 0}};
    setvbuf(stdin, NULL, _IONBF, 0); // poll() must see every pending command
    printf("ready\n");
    fflush(stdout);

    char line[4200];
    for (;;) {
        if (poll(p, 2, -1) < 0 && errno != EINTR) return 1;
        if (p[1].revents) ring_buffer__consume(rb);
        if (!p[0].revents) continue;
        if (!fgets(line, sizeof line, stdin)) break;
        if (line[0] == '+') {
            unsigned pid = (unsigned)strtoul(line + 1, NULL, 10);
            unsigned char one = 1;
            used = 0;
            s->bss->lost = 0;
            if (bpf_map_update_elem(targets, &pid, &one, BPF_ANY)) return 1;
            printf("ok\n");
        } else if (line[0] == 'm') {
            char *path;
            unsigned m = (unsigned)strtoul(line + 1, &path, 10);
            path[strcspn(path, "\n")] = 0;
            while (*path == ' ')
                path++;
            if (*path == '!') {
                m |= MARK_SECRET;
                path++;
            }
            printf(mark(s, m, path) ? "ok\n" : "no\n");
        } else if (line[0] == 'a') {
            char *path = line + 1, real[4096];
            path[strcspn(path, "\n")] = 0;
            while (*path == ' ')
                path++;
            // by path (round 7): as written, and where its links lead; and by file, for processes already running
            unsigned char one = 1;
            unsigned long long h = fnv(path);
            bpf_map_update_elem(bpf_map__fd(s->maps.allow_path), &h, &one, BPF_ANY);
            if (realpath(path, real)) {
                h = fnv(real);
                bpf_map_update_elem(bpf_map__fd(s->maps.allow_path), &h, &one, BPF_ANY);
            }
            printf(mark(s, 0, path) ? "ok\n" : "no\n");
        } else if (line[0] == 'u') {
            unmark(marks);
            printf("ok\n");
        } else if (line[0] == '-' || line[0] == '.') {
            if (line[0] == '-') clear_targets(targets);
            ring_buffer__consume(rb);
            for (size_t i = 0; i < used; i++)
                printf("%u %d %llx %u %llu %llu %u %u\n", log_[i].src, log_[i].id, log_[i].obj, log_[i].tgid,
                       log_[i].ts, log_[i].dir, log_[i].place, log_[i].size);
            printf("end %llu\n", (unsigned long long)s->bss->lost);
            used = 0;
            s->bss->lost = 0;
        }
        fflush(stdout);
    }
    ring_buffer__free(rb);
    sensor_bpf__destroy(s);
    return 0;
}
