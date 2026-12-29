/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * Linux ptrace backend for x86 (i386 host: 32-bit targets; x86-64 host:
 * 64-bit and 32-bit targets).
 *
 * All-stop model: when one thread reports an event every other traced
 * thread is stopped with SIGSTOP before wait_event returns. A status that
 * another thread reports while being stopped is queued and returned by a
 * later wait_event without resuming that thread.
 *
 * ptrace requests must come from the thread that launched or attached, so
 * a debugger object must be driven from one host thread (xxdebug_break() is
 * the exception and only sends a signal).
 */
#include "../xxdebug_internal.h"
#include "xxdebug_pages_protocol.h"

#include <xxfclib/io/xx_io.h>

#include <dirent.h>
#include <elf.h>
#include <link.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) && !defined(__i386__)
#error "the Linux backend supports x86 hosts only"
#endif

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif
#ifndef TRAP_BRKPT
#define TRAP_BRKPT 1
#endif
#ifndef TRAP_TRACE
#define TRAP_TRACE 2
#endif
#ifndef TRAP_HWBKPT
#define TRAP_HWBKPT 4
#endif

typedef struct lx_thread {
    pid_t tid;
    int stopped;     /* currently in a ptrace stop */
    int allocator_stop; /* rewound an internal INT3 before detach */
    int has_pending; /* queued status not reported yet */
    int pending_status;
    int sigstops_expected; /* SIGSTOPs we sent and must swallow */
    int new_thread;        /* clone child: its first stop is a SIGSTOP */
    xxdebug_step_sample sample; /* belongs to this TID until its stop is decoded */
    int monitored;
    int stepping;          /* last resumed with PTRACE_SINGLESTEP */
    uint64_t exec_ip;      /* actual initial PC until the first stop after exec */
    int exit_reported; /* PTRACE_EVENT_EXIT already delivered */
    int zombie;            /* exiting; only its exit status is left */
    int deliver_signal;    /* signal to pass on the next resume */
} lx_thread;

typedef struct lx_state {
    xxdebug *owner;
    pid_t pid;
    int attached;
    int exited;
    int initial_pending; /* report PROCESS_CREATED on the next wait */
    int exit_pending;    /* PROCESS_EXITED already collected */
    int exit_code;
    int exit_signaled;
    xx_io_device *mem_io; /* process memory via xxfclib xx_io */
    volatile sig_atomic_t break_requested;
    pid_t event_tid;
    pid_t step_tid;      /* single-stepping thread, reported first */
    size_t poll_next;
    int group_step;
    pid_t service, page_retry;
    uint64_t mailbox, page_base, page_length;
    uint64_t auto_base, auto_length, service_stack, service_size;
    xxpage_plan pages, armed;
    xxdebug_page_stats page_stats;
    int auto_requested, auto_enabled;
    unsigned guard;
    long monitor, requested;
    int exitkill;
    xxdebug_vec images;
    xxdebug_vec threads; /* lx_thread */
    char exe_path[PATH_MAX];
    char event_path[PATH_MAX];
    xxdebug_mode mode;
    uint64_t entry;
    uint64_t base;
} lx_state;

/* ------------------------------------------------------------------------ */

static xxdebug_status os_fail(lx_state *st)
{
    xxdebug_backend_set_os_error(st->owner, (uint32_t)errno);
    return XXDEBUG_E_OS;
}

static lx_thread *lx_find(lx_state *st, pid_t tid)
{
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        if (t->tid == tid) return t;
    }
    return NULL;
}

static lx_thread *lx_add(lx_state *st, pid_t tid)
{
    lx_thread *t = lx_find(st, tid);
    if (t != NULL) return t;
    t = (lx_thread *)xxdebug_vec_push(&st->threads);
    if (t != NULL) t->tid = tid;
    return t;
}

static void lx_remove(lx_state *st, pid_t tid)
{
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        if (XXDEBUG_VEC_AT(&st->threads, lx_thread, i)->tid == tid) {
            xxdebug_vec_remove(&st->threads, i);
            return;
        }
    }
}

static int lx_tgkill(pid_t pid, pid_t tid, int sig)
{
    return (int)syscall(SYS_tgkill, pid, tid, sig);
}

static xxdebug_mode lx_read_mode(pid_t pid, const char *exe)
{
    unsigned char ident[EI_NIDENT];
    char path[64];
    FILE *file;
    size_t got;

    (void)pid;
    file = fopen(exe, "rb");
    if (file == NULL) {
        snprintf(path, sizeof(path), "/proc/%d/exe", (int)pid);
        file = fopen(path, "rb");
    }
    if (file == NULL) return XXDEBUG_MODE_UNKNOWN;
    got = fread(ident, 1, sizeof(ident), file);
    fclose(file);
    if (got != sizeof(ident) || memcmp(ident, ELFMAG, SELFMAG) != 0) return XXDEBUG_MODE_UNKNOWN;
    return ident[EI_CLASS] == ELFCLASS64 ? XXDEBUG_MODE_X86_64 : XXDEBUG_MODE_X86_32;
}

/* AT_ENTRY from the auxiliary vector (entries are target word sized). */
static uint64_t lx_read_entry(pid_t pid, xxdebug_mode mode)
{
    char path[64];
    FILE *file;
    uint64_t entry = 0;

    snprintf(path, sizeof(path), "/proc/%d/auxv", (int)pid);
    file = fopen(path, "rb");
    if (file == NULL) return 0;
    if (mode == XXDEBUG_MODE_X86_64) {
        uint64_t pair[2];
        while (fread(pair, sizeof(pair), 1, file) == 1 && pair[0] != AT_NULL)
            if (pair[0] == AT_ENTRY) {
                entry = pair[1];
                break;
            }
    } else {
        uint32_t pair[2];
        while (fread(pair, sizeof(pair), 1, file) == 1 && pair[0] != AT_NULL)
            if (pair[0] == AT_ENTRY) {
                entry = pair[1];
                break;
            }
    }
    fclose(file);
    return entry;
}

/* Lowest mapping of the executable file. */
static uint64_t lx_read_base(pid_t pid, const char *exe)
{
    char path[64];
    char line[PATH_MAX + 128];
    FILE *file;
    uint64_t base = 0;

    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    file = fopen(path, "r");
    if (file == NULL) return 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        unsigned long long start;
        char *name = strchr(line, '/');
        if (name == NULL) continue;
        name[strcspn(name, "\n")] = '\0';
        if (strcmp(name, exe) != 0) continue;
        if (sscanf(line, "%llx-", &start) == 1) {
            base = start;
            break;
        }
    }
    fclose(file);
    return base;
}

static void lx_refresh_image(lx_state *st)
{
    char link[64];
    ssize_t n;

    snprintf(link, sizeof(link), "/proc/%d/exe", (int)st->pid);
    n = readlink(link, st->exe_path, sizeof(st->exe_path) - 1);
    st->exe_path[n > 0 ? n : 0] = '\0';
    st->mode = lx_read_mode(st->pid, st->exe_path);
    st->entry = lx_read_entry(st->pid, st->mode);
    st->base = lx_read_base(st->pid, st->exe_path);
}

static void lx_open_mem(lx_state *st)
{
    /* The xx_io process device opens /proc/<pid>/mem; the PEEK/POKE path in
     * the read/write callbacks covers a kernel that refuses it. */
    if (st->mem_io) xx_io_close(st->mem_io);
    st->mem_io = xx_io_process_open((uint64_t)st->pid);
}

/* Observe changes to executable file mappings at mapping syscall exits.
 * No syscall tracing or maps scans when both module stops are disabled. */
typedef struct lx_image {
    uint64_t base, end, code;
    char *path;
} lx_image;

static void lx_free_images(xxdebug_vec *images)
{
    size_t i;
    for (i = 0; i < images->count; ++i) free(XXDEBUG_VEC_AT(images, lx_image, i)->path);
    xxdebug_vec_free(images);
    xxdebug_vec_init(images, sizeof(lx_image));
}

static int lx_has_image(const xxdebug_vec *v, uint64_t base, const char *path)
{
    size_t i;
    for (i = 0; i < v->count; ++i) {
        lx_image *m = XXDEBUG_VEC_AT(v, lx_image, i);
        if (m->base == base && !strcmp(m->path, path)) return 1;
    }
    return 0;
}

/* A data-only shared library has no executable map. Check the ELF header
 * already in the target, only for adjacent private RO and RW file mappings.
 * Ordinary mapped data and executable images with temporarily removed X
 * permissions must not become data-only modules. */
static int lx_data_image(lx_state *st, uint64_t base, uint64_t span)
{
    unsigned char page[4096];
    if (!st->mem_io || span < sizeof(page) ||
        xxdebug_io_read((struct xx_io_device *)st->mem_io, base, page, sizeof(page)) != sizeof(page) ||
        memcmp(page, ELFMAG, SELFMAG) || page[EI_DATA] != ELFDATA2LSB || page[EI_VERSION] != EV_CURRENT) return 0;
    uint64_t offset;
    size_t count, size;
    if (page[EI_CLASS] == ELFCLASS64) {
        Elf64_Ehdr h;
        memcpy(&h, page, sizeof(h));
        if (h.e_type != ET_DYN || h.e_machine != EM_X86_64 || h.e_ehsize != sizeof(h) ||
            h.e_phoff < sizeof(h) || h.e_phentsize != sizeof(Elf64_Phdr)) return 0;
        offset = h.e_phoff;
        count = h.e_phnum;
        size = sizeof(Elf64_Phdr);
    } else if (page[EI_CLASS] == ELFCLASS32) {
        Elf32_Ehdr h;
        memcpy(&h, page, sizeof(h));
        if (h.e_type != ET_DYN || h.e_machine != EM_386 || h.e_ehsize != sizeof(h) ||
            h.e_phoff < sizeof(h) || h.e_phentsize != sizeof(Elf32_Phdr)) return 0;
        offset = h.e_phoff;
        count = h.e_phnum;
        size = sizeof(Elf32_Phdr);
    } else return 0;
    if (offset > sizeof(page) || count > (sizeof(page) - offset) / size) return 0;
    int dynamic = 0, header = 0, writable = 0;
    for (size_t i = 0; i < count; ++i, offset += size) {
        uint32_t type, flags;
        uint64_t address, bytes;
        if (page[EI_CLASS] == ELFCLASS64) {
            Elf64_Phdr p;
            memcpy(&p, page + offset, sizeof(p));
            type = p.p_type;
            flags = p.p_flags;
            address = p.p_vaddr;
            bytes = p.p_filesz;
        } else {
            Elf32_Phdr p;
            memcpy(&p, page + offset, sizeof(p));
            type = p.p_type;
            flags = p.p_flags;
            address = p.p_vaddr;
            bytes = p.p_filesz;
        }
        if (type == PT_INTERP) return 0;
        if (type != PT_LOAD && type != PT_DYNAMIC) continue;
        if (address > span || bytes > span - address) return 0;
        if (type == PT_DYNAMIC) dynamic = bytes != 0;
        else {
            if (flags & PF_X) return 0;
            if (!address && bytes) header = 1;
            if ((flags & PF_W) && bytes) writable = 1;
        }
    }
    return dynamic && header && writable;
}

static int lx_read_images(lx_state *st, xxdebug_vec *result, int full)
{
    char path[64], line[PATH_MAX + 256];
    xxdebug_vec now;
    char candidate[PATH_MAX + 256];
    uint64_t first = 0, next = 0;
    FILE *fp;
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)st->pid);
    fp = fopen(path, "r");
    if (!fp) return 0;
    xxdebug_vec_init(&now, sizeof(lx_image));
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end, offset;
        char perms[5], *file;
        lx_image *m;
        int pos = 0;
        if (sscanf(line, "%llx-%llx %4s %llx %*s %*s %n", &start, &end, perms, &offset, &pos) != 4 ||
            !pos || line[pos] != '/' || start < offset) continue;
        file = line + pos;
        file[strcspn(file, "\n")] = 0;
        /* Maps are ordered. Include later data/RELRO mappings of the same
         * file in the displayed span, but keep the event baseline unchanged. */
        if (full && now.count && offset) {
            lx_image *last = XXDEBUG_VEC_AT(&now, lx_image, now.count - 1);
            if (!strcmp(last->path, file) && (start == last->end || start - offset == last->base)) {
                last->end = end;
                continue;
            }
        }
        uint64_t base = start - offset;
        if (full && !strcmp(perms, "r--p")) {
            if (!offset) {
                first = start;
                next = end;
                strcpy(candidate, file);
            } else if (next && start == next && !strcmp(candidate, file)) next = end;
            continue;
        }
        if (perms[2] != 'x') {
            if (!full || !next || start != next || strcmp(perms, "rw-p") || strcmp(candidate, file) ||
                !lx_data_image(st, first, end - first)) continue;
            base = first;
        }
        if ((!full && !strcmp(file, st->exe_path)) || lx_has_image(&now, base, file)) continue;
        m = xxdebug_vec_push(&now);
        if (!m || !(m->path = xxdebug_strdup(file))) goto failed;
        m->base = base;
        m->code = perms[2] == 'x' ? start : 0;
        m->end = end;
    }
    if (ferror(fp)) goto failed;
    fclose(fp);
    *result = now;
    return 1;
failed:
    fclose(fp);
    lx_free_images(&now);
    return 0;
}

/* File identity survives path changes, mapping splits and protection changes.
 * Reject incomplete scans so an I/O failure cannot retire a live breakpoint. */
int xxdebug_linux_file_ranges(void *state, xxdebug_file_range_fn visit, void *user)
{
    lx_state *st = state;
    char path[64], line[PATH_MAX + 256];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)st->pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    int seen = 0;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end, offset, inode;
        unsigned major_id, minor_id;
        if (sscanf(line, "%llx-%llx %*4s %llx %x:%x %llu", &start, &end, &offset, &major_id, &minor_id, &inode) != 6 ||
            start >= end || !strchr(line, '\n')) {
            fclose(fp);
            return 0;
        }
        seen = 1;
        if (inode) {
            xxdebug_file_range range = {start, end, offset, ((uint64_t)major_id << 32) | minor_id, inode};
            visit(user, &range);
        }
    }
    int ok = seen && !ferror(fp);
    fclose(fp);
    return ok;
}

int xxdebug_linux_images(void *state, xxdebug_image_fn visit, void *user, int full, xxdebug_module_fn extended)
{
    xxdebug_vec images;
    size_t i;
    if (!lx_read_images(state, &images, full)) return 0;
    for (i = 0; i < images.count; ++i) {
        const lx_image *m = XXDEBUG_VEC_AT(&images, lx_image, i);
        if (extended) extended(user, m->path, m->base, m->end, m->code);
        else visit(user, m->path, m->base, m->end);
    }
    lx_free_images(&images);
    return 1;
}

static int lx_scan_images(lx_state *st, xxdebug_event *event)
{
    xxdebug_vec now;
    int kind = 0, pass;
    if (!lx_read_images(st, &now, 0)) return 0;
    for (pass = 0; event && pass < 2 && !kind; ++pass) {
        xxdebug_vec *from = pass ? &now : &st->images;
        xxdebug_vec *to = pass ? &st->images : &now;
        size_t i;
        for (i = 0; i < from->count; ++i) {
            lx_image *m = XXDEBUG_VEC_AT(from, lx_image, i);
            if (lx_has_image(to, m->base, m->path)) continue;
            kind = pass ? XXDEBUG_EVENT_MODULE_LOADED : XXDEBUG_EVENT_MODULE_UNLOADED;
            event->kind = kind;
            event->u.module.base = m->base;
            event->u.module.size = m->end - m->base;
            event->u.module.mode = st->mode;
            snprintf(st->event_path, sizeof(st->event_path), "%s", m->path);
            event->u.module.path = st->event_path;
            break;
        }
    }
    lx_free_images(&st->images);
    st->images = now;
    return kind != 0;
}

int xxdebug_linux_mapping_changed(void *state, uint64_t thread)
{
    lx_state *st = state;
    pid_t tid = (pid_t)thread;
    struct user_regs_struct r;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &r) != 0) return 0;
#ifdef __x86_64__
    if (st->mode == XXDEBUG_MODE_X86_64) {
        if (r.rax >= (unsigned long long)-4095) return 0;
        return r.orig_rax == SYS_mmap || r.orig_rax == SYS_munmap ||
               r.orig_rax == SYS_mprotect || r.orig_rax == SYS_mremap;
    }
    unsigned nr = (unsigned)r.orig_rax, result = (unsigned)r.rax;
#else
    (void)st;
    unsigned nr = r.orig_eax, result = r.eax;
#endif
    /* i386 mmap, mmap2, munmap, mprotect and mremap. */
    return result < (unsigned)-4095 && (nr == 90 || nr == 192 || nr == 91 || nr == 125 || nr == 163);
}

void xxdebug_linux_events(void *state, int forks, int modules, int exits)
{
    lx_state *st = state;
    st->requested = (forks ? PTRACE_O_TRACEFORK : 0) | (modules ? PTRACE_O_TRACESYSGOOD : 0) |
                    (exits ? PTRACE_O_TRACEEXIT : 0);
}

static int lx_cont(const lx_state *st)
{
    return (st->monitor & PTRACE_O_TRACESYSGOOD) || (st->guard && st->auto_base) ? PTRACE_SYSCALL : PTRACE_CONT;
}

static int lx_detach_fork(lx_state *st, pid_t parent, unsigned long *child)
{
    int status;
    pid_t got;
    lx_state copy = {0};
    if (ptrace(PTRACE_GETEVENTMSG, parent, NULL, child) != 0 || !*child) return -1;
    do got = waitpid((pid_t)*child, &status, __WALL); while (got < 0 && errno == EINTR);
    if (got < 0) return -1;
    if (!WIFSTOPPED(status)) return 0;
    copy.pid = copy.event_tid = got;
    copy.owner = st->owner;
    xxdebug_status restored = xxdebug_restore_fork_patches(st->owner, &copy);
    if (ptrace(PTRACE_DETACH, got, NULL, NULL) < 0 && errno != ESRCH) return -1;
    if (restored != XXDEBUG_OK) { errno = EIO; return -1; }
    return 0;
}

static int lx_setoptions(pid_t tid, int exitkill, long monitor)
{
    /* Tag syscall stops independently of module notifications. Only
     * request those stops while tracking modules or automatic guards. */
    long options = PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD | monitor;
    if (exitkill) options |= PTRACE_O_EXITKILL;
    return (int)ptrace(PTRACE_SETOPTIONS, tid, NULL, (void *)options);
}

/* ------------------------------------------------------------------------ */

static xxdebug_status lx_open(void **state, xxdebug *owner)
{
    lx_state *st = (lx_state *)calloc(1, sizeof(*st));
    if (st == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    st->owner = owner;
    st->mem_io = NULL;
    xxdebug_vec_init(&st->threads, sizeof(lx_thread));
    *state = st;
    return XXDEBUG_OK;
}

static void lx_reset(lx_state *st)
{
    if (st->mem_io) xx_io_close(st->mem_io);
    st->mem_io = NULL;
    lx_free_images(&st->images);
    st->monitor = st->exitkill = 0;
    st->threads.count = 0;
    st->pid = 0;
    st->exited = 0;
    st->attached = 0;
    memset(&st->page_stats, 0, sizeof(st->page_stats));
    st->auto_requested = st->auto_enabled = 0;
    st->auto_base = st->auto_length = 0;
    st->initial_pending = 0;
    st->exit_pending = 0;
    st->break_requested = 0;
    st->step_tid = 0;
    st->group_step = 0;
    st->poll_next = 0;
    st->page_retry = st->service = st->guard = 0;
}

/* Only the matching debugger runtime beside this executable is supported.
 * Never modify the debugger environment or replace a user's loader setup. */
static int lx_auto_runtime(const char *path, char *env, size_t cap)
{
    if (!path || *path != '/' || getenv("LD_PRELOAD")) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat target;
    ElfW(Ehdr) hdr;
    int valid = !fstat(fd, &target) && S_ISREG(target.st_mode) && !(target.st_mode & (S_ISUID | S_ISGID)) &&
                read(fd, &hdr, sizeof(hdr)) == sizeof(hdr) && !memcmp(hdr.e_ident, ELFMAG, SELFMAG) &&
                hdr.e_ident[EI_CLASS] == (sizeof(void *) == 8 ? ELFCLASS64 : ELFCLASS32) &&
                hdr.e_phentsize == sizeof(ElfW(Phdr)) && hdr.e_phnum <= 1024;
    int dynamic = 0;
    for (unsigned i = 0; valid && i < hdr.e_phnum; ++i) {
        ElfW(Phdr) ph;
        if (pread(fd, &ph, sizeof(ph), hdr.e_phoff + i * sizeof(ph)) != sizeof(ph)) break;
        if (ph.p_type == PT_INTERP) {
            char interp[PATH_MAX];
            if (ph.p_filesz > 1 && ph.p_filesz <= sizeof(interp) &&
                pread(fd, interp, ph.p_filesz, ph.p_offset) == (ssize_t)ph.p_filesz && !interp[ph.p_filesz - 1])
                dynamic = strstr(interp, "/ld-linux") != NULL;
            break;
        }
    }
    close(fd);
    if (!dynamic) return 0;
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe));
    if (n <= 0 || (size_t)n >= sizeof(exe)) return 0;
    exe[n] = 0;
    char *slash = strrchr(exe, '/');
    if (!slash) return 0;
    *slash = 0;
    if (strpbrk(exe, " :\t\n$")) return 0;
    const char prefix[] = "LD_PRELOAD=";
    int written = snprintf(env, cap, "%s%s/libxxdebug_autopages.so", prefix, exe);
    struct stat helper;
    return written > 0 && (size_t)written < cap && !stat(env + sizeof(prefix) - 1, &helper) && S_ISREG(helper.st_mode) &&
           !(helper.st_mode & (S_IWGRP | S_IWOTH)) && (helper.st_uid == geteuid() || helper.st_uid == 0);
}

static xxdebug_status lx_launch(void *state, const xxdebug_launch_options *opts)
{
    lx_state *st = (lx_state *)state;
    const char *const *argv = opts->argv;
    const char *self_argv[2];
    char resolved[PATH_MAX];
    const char *path = opts->path;
    int err_pipe[2];
    int stdio_copy[3] = {-1, -1, -1};
    pid_t pid;
    int status;
    int child_errno = 0;
    lx_thread *t;

    if (st->pid != 0 && !st->exited) return XXDEBUG_E_STATE;
    if (opts->image_base != 0) return XXDEBUG_E_UNSUPPORTED;
    if ((opts->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO) && (opts->stdin_fd < 0 || opts->stdout_fd < 0 || opts->stderr_fd < 0)) return XXDEBUG_E_INVALID_ARGUMENT;
    lx_reset(st);
    /* Relative paths are relative to our directory, not the target's. */
    if (strchr(path, '/') != NULL && realpath(path, resolved) != NULL) path = resolved;
    if (opts->argc <= 0 || argv == NULL) {
        self_argv[0] = opts->path;
        self_argv[1] = NULL;
        argv = self_argv;
    }
    if (opts->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO) {
        const int source[3] = {opts->stdin_fd, opts->stdout_fd, opts->stderr_fd};
        /* Private sources above fd2 avoid aliasing, source clobbering, and
         * dup2(fd, fd) retaining FD_CLOEXEC. Parent stdio is never changed. */
        for (int i = 0; i < 3; ++i) {
            stdio_copy[i] = fcntl(source[i], F_DUPFD_CLOEXEC, 3);
            if (stdio_copy[i] < 0) {
                int error = errno;
                for (int j = 0; j < i; ++j) close(stdio_copy[j]);
                errno = error;
                return os_fail(st);
            }
        }
    }
    if (pipe(err_pipe) != 0) {
        int error = errno;
        for (int i = 0; i < 3; ++i)
            if (stdio_copy[i] >= 0) close(stdio_copy[i]);
        errno = error;
        return os_fail(st);
    }
    /* Even if the caller has a closed standard descriptor, keep the child
     * error channel out of the three destinations that redirection replaces. */
    for (int i = 0; i < 2; ++i) {
        if (err_pipe[i] < 3) {
            int copy = fcntl(err_pipe[i], F_DUPFD_CLOEXEC, 3);
            if (copy >= 0) {
                close(err_pipe[i]);
                err_pipe[i] = copy;
            } else {
                int error = errno;
                close(err_pipe[0]);
                close(err_pipe[1]);
                for (int j = 0; j < 3; ++j)
                    if (stdio_copy[j] >= 0) close(stdio_copy[j]);
                errno = error;
                return os_fail(st);
            }
        }
    }
    if (fcntl(err_pipe[1], F_SETFD, FD_CLOEXEC) != 0) {
        int error = errno;
        close(err_pipe[0]);
        close(err_pipe[1]);
        for (int i = 0; i < 3; ++i)
            if (stdio_copy[i] >= 0) close(stdio_copy[i]);
        errno = error;
        return os_fail(st);
    }
    char runtime[PATH_MAX + 32];
    char **child_env = NULL;
    st->auto_enabled = !!(opts->flags & XXDEBUG_LAUNCH_AUTO_PAGES);
    if (st->auto_enabled && lx_auto_runtime(path, runtime, sizeof(runtime))) {
        extern char **environ;
        size_t count = 0;
        while (environ[count]) ++count;
        child_env = calloc(count + 2, sizeof(*child_env));
        if (child_env) {
            memcpy(child_env, environ, count * sizeof(*child_env));
            child_env[count] = runtime;
            st->auto_requested = 1;
        }
    }
    pid = fork();
    if (pid < 0) {
        int error = errno;
        free(child_env);
        close(err_pipe[0]);
        close(err_pipe[1]);
        for (int i = 0; i < 3; ++i)
            if (stdio_copy[i] >= 0) close(stdio_copy[i]);
        errno = error;
        return os_fail(st);
    }
    if (pid == 0) {
        int e = 0;
        close(err_pipe[0]);
        if (opts->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO) {
            for (int i = 0; i < 3; ++i)
                if (dup2(stdio_copy[i], i) < 0 && !e) e = errno;
            for (int i = 0; i < 3; ++i) close(stdio_copy[i]);
        }
        if (e) {
            /* Preserve the redirection error for the parent below. */
        } else if (opts->working_directory != NULL && chdir(opts->working_directory) != 0) {
            e = errno;
        } else if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
            e = errno;
        } else {
            if (child_env) execve(path, (char *const *)argv, child_env);
            else if (strchr(path, '/') != NULL) execv(path, (char *const *)argv);
            else execvp(path, (char *const *)argv);
            e = errno;
        }
        if (write(err_pipe[1], &e, sizeof(e)) < 0) { /* nothing to do */
        }
        _exit(127);
    }
    for (int i = 0; i < 3; ++i)
        if (stdio_copy[i] >= 0) close(stdio_copy[i]);
    free(child_env);
    close(err_pipe[1]);
    if (read(err_pipe[0], &child_errno, sizeof(child_errno)) != (ssize_t)sizeof(child_errno)) {
        child_errno = 0; /* EOF: exec succeeded */
    }
    close(err_pipe[0]);
    if (waitpid(pid, &status, __WALL) != pid) return os_fail(st);
    if (child_errno != 0 || !WIFSTOPPED(status)) {
        if (WIFSTOPPED(status)) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, __WALL);
        }
        errno = child_errno != 0 ? child_errno : ECHILD;
        return os_fail(st);
    }
    st->exitkill = !(opts->flags & XXDEBUG_LAUNCH_NO_EXITKILL);
    if (lx_setoptions(pid, st->exitkill, 0) != 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, __WALL);
        return os_fail(st);
    }
    st->pid = pid;
    t = lx_add(st, pid);
    if (t == NULL) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, __WALL);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    t->stopped = 1;
    lx_open_mem(st);
    lx_refresh_image(st);
    st->initial_pending = 1;
    return XXDEBUG_OK;
}

static xxdebug_status lx_attach(void *state, uint64_t pid64)
{
    lx_state *st = (lx_state *)state;
    pid_t pid;
    char path[64];
    DIR *dir;
    struct dirent *entry;
    int progress = 1;

    if (pid64 == 0 || pid64 > INT_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->pid != 0 && !st->exited) return XXDEBUG_E_STATE;
    pid = (pid_t)pid64;
    lx_reset(st);
    st->pid = pid;
    st->attached = 1;
    snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
    /* Threads may appear while attaching: repeat until the set is stable. */
    while (progress) {
        progress = 0;
        dir = opendir(path);
        if (dir == NULL) {
            lx_reset(st);
            return os_fail(st);
        }
        while ((entry = readdir(dir)) != NULL) {
            pid_t tid = (pid_t)atoi(entry->d_name);
            int status;
            lx_thread *t;
            if (tid <= 0 || lx_find(st, tid) != NULL) continue;
            if (ptrace(PTRACE_ATTACH, tid, NULL, NULL) != 0) continue;
            if (waitpid(tid, &status, __WALL) != tid || !WIFSTOPPED(status)) continue;
            t = lx_add(st, tid);
            if (t == NULL) break;
            t->stopped = 1;
            if (WSTOPSIG(status) != SIGSTOP) {
                /* Some other signal won the race; keep it for later. */
                t->has_pending = 1;
                t->pending_status = status;
                t->sigstops_expected = 1;
            }
            lx_setoptions(tid, 0, 0);
            progress = 1;
        }
        closedir(dir);
    }
    if (lx_find(st, pid) == NULL) {
        errno = EPERM;
        lx_reset(st);
        return os_fail(st);
    }
    lx_open_mem(st);
    lx_refresh_image(st);
    st->initial_pending = 1;
    return XXDEBUG_OK;
}

static int lx_restore_guard(lx_state *st);

static int lx_guard_contains(const lx_state *st, uint64_t address)
{
    if (!st->auto_base) return address - st->page_base < st->page_length;
    for (unsigned i = 0; i < st->armed.count; ++i)
        if (address - st->armed.address[i] < st->page_length) return 1;
    return 0;
}

/* The event loop normally rewinds an INT3 before resuming the thread.
 * At detach a sibling may still have its raw, unreported allocator trap. */
int xxdebug_linux_retire_heap_stop(void *state, uint64_t address)
{
    lx_state *st = state;
    for (size_t i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        if (!t->has_pending || t->zombie || !WIFSTOPPED(t->pending_status) ||
            WSTOPSIG(t->pending_status) != SIGTRAP || (t->pending_status >> 16)) continue;
        siginfo_t info;
        if (ptrace(PTRACE_GETSIGINFO, t->tid, NULL, &info) < 0 ||
            (info.si_code != SI_KERNEL && info.si_code != TRAP_BRKPT)) continue;
        xxdebug_x86_regs regs;
        if (xxdebug_get_regs(st->owner, t->tid, &regs) != XXDEBUG_OK) return 0;
        if (regs.pc != address + 1) continue;
        regs.pc = address;
        if (xxdebug_set_regs(st->owner, t->tid, &regs) != XXDEBUG_OK) return 0;
        t->has_pending = 0;
        t->allocator_stop = 1;
    }
    return 1;
}

/* A sibling may reach its own page fault before our all-stop SIGSTOP
 * arrives. Restoring the page suppresses that fault, but simply detaching
 * would let the queued SIGSTOP suspend the whole untraced process.
 * Consume only a thread-directed stop sent by this debugger. Do not send
 * SIGCONT to the group: it could override an independent job-control stop. */
static int lx_drain_debugger_stop(lx_state *st, lx_thread *t)
{
#ifdef PTRACE_PEEKSIGINFO
    if (!t->sigstops_expected || t->zombie || !t->stopped) return 1;
    int syscall_stop = t->has_pending && WIFSTOPPED(t->pending_status) &&
                       WSTOPSIG(t->pending_status) == (SIGTRAP | 0x80);
    siginfo_t info;
    /* The event loop may already have reported this hardware trap.
     * Its has_pending flag then no longer describes the kernel stop. */
    int watch_stop = ptrace(PTRACE_GETSIGINFO, t->tid, NULL, &info) == 0 &&
                     info.si_signo == SIGTRAP && info.si_code == TRAP_HWBKPT;
    if (!syscall_stop && !watch_stop && !t->allocator_stop && (!st->service || t->has_pending || ptrace(PTRACE_GETSIGINFO, t->tid, NULL, &info) < 0 ||
        info.si_signo != SIGSEGV || info.si_code != SEGV_ACCERR ||
        !lx_guard_contains(st, (uintptr_t)info.si_addr))) return 1;

    /* With automatic guards, a sibling may stop at syscall entry before
     * it receives our SIGSTOP. The kernel can report the return from
     * that syscall first. Recheck ownership before a second resume. */
    for (int attempt = 0; attempt < (syscall_stop ? 2 : 1); ++attempt) {
        struct { uint64_t off; uint32_t flags; int32_t nr; } peek = {0, 0, 1};
        if (ptrace(PTRACE_PEEKSIGINFO, t->tid, &peek, &info) != 1 || info.si_signo != SIGSTOP ||
            info.si_code != SI_TKILL || info.si_pid != getpid()) return 1;
        if (ptrace(PTRACE_SINGLESTEP, t->tid, NULL, NULL) < 0) return 0;
        int status;
        pid_t got;
        do got = waitpid(t->tid, &status, __WALL); while (got < 0 && errno == EINTR);
        if (got < 0) return 0;
        if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP && !(status >> 16)) {
            --t->sigstops_expected;
            t->has_pending = 0;
            break;
        }
        t->has_pending = 1;
        t->pending_status = status;
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP || (status >> 16)) break;
    }
#else
    (void)st;
    (void)t;
#endif
    return 1;
}

static xxdebug_status lx_detach(void *state)
{
    lx_state *st = (lx_state *)state;
    size_t i;
    int failure = 0;

    if (!lx_restore_guard(st)) return os_fail(st);
    for (i = 0; i < st->threads.count; ++i) {
        if (!lx_drain_debugger_stop(st, XXDEBUG_VEC_AT(&st->threads, lx_thread, i))) return os_fail(st);
    }
    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        int sig = t->has_pending && WIFSTOPPED(t->pending_status) && WSTOPSIG(t->pending_status) != SIGSTOP && WSTOPSIG(t->pending_status) != (SIGTRAP | 0x80) && WSTOPSIG(t->pending_status) != SIGTRAP
                      ? WSTOPSIG(t->pending_status)
                      : 0;
        if (t->has_pending && (t->pending_status >> 16) == PTRACE_EVENT_FORK) {
            unsigned long child = 0;
            lx_detach_fork(st, t->tid, &child);
        }
        /* Detach every thread best-effort, but never hide a real kernel error.
         * The caller can still terminate the launched target on failure. */
        if (ptrace(PTRACE_DETACH, t->tid, NULL, (void *)(long)sig) < 0 && errno != ESRCH && !failure) failure = errno;
    }
    if (failure) {
        errno = failure;
        return os_fail(st);
    }
    lx_reset(st);
    return XXDEBUG_OK;
}

/* Collects remaining zombies after the target is gone. */
static void lx_reap_all(lx_state *st)
{
    int status;
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        pid_t tid = XXDEBUG_VEC_AT(&st->threads, lx_thread, i)->tid;
        if (tid != st->pid) waitpid(tid, &status, __WALL | WNOHANG);
    }
}

static xxdebug_status lx_terminate(void *state, int exit_code)
{
    lx_state *st = (lx_state *)state;
    int status;
    pid_t got;

    (void)exit_code;
    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    kill(st->pid, SIGKILL);
    /* Linux defers the leader's final wait status while a traced sibling
     * is still a zombie, even without TRACEEXIT. Reap only our own TIDs.
     * With TRACEEXIT we must continue the intermediate exit stops too. */
    for (size_t i = 0; i < st->threads.count; ++i) {
        pid_t tid = XXDEBUG_VEC_AT(&st->threads, lx_thread, i)->tid;
        if (tid == st->pid) continue;
        do {
            got = waitpid(tid, &status, __WALL);
            if (got == tid && WIFSTOPPED(status)) ptrace(PTRACE_CONT, tid, NULL, NULL);
        } while ((got < 0 && errno == EINTR) || (got == tid && WIFSTOPPED(status)));
    }
    /* Drain until the thread-group leader is reaped. */
    for (;;) {
        got = waitpid(st->pid, &status, __WALL);
        if (got == st->pid && (WIFEXITED(status) || WIFSIGNALED(status))) break;
        if (got == st->pid && WIFSTOPPED(status)) ptrace(PTRACE_CONT, got, NULL, NULL);
        if (got < 0 && errno != EINTR) break;
    }
    lx_reap_all(st);
    st->exited = 1;
    st->exit_pending = 1;
    st->exit_code = got == st->pid && WIFEXITED(status) ? WEXITSTATUS(status) : SIGKILL;
    st->exit_signaled = !(got == st->pid && WIFEXITED(status));
    st->threads.count = 0;
    return XXDEBUG_OK;
}

static void lx_close(void *state)
{
    lx_state *st = (lx_state *)state;
    if (st == NULL) return;
    if (st->pid != 0 && !st->exited) {
        if (st->attached) lx_detach(st);
        else lx_terminate(st, -1);
    }
    lx_reset(st);
    xxdebug_vec_free(&st->threads);
    free(st);
}

/* ------------------------------------------------------------------------ */
/*  Waiting                                                                 */
/* ------------------------------------------------------------------------ */

static void lx_sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

/* Non-blocking poll of every known thread. Returns the tid or 0. */
static pid_t lx_poll(lx_state *st, int *status)
{
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, (st->poll_next + i) % st->threads.count);
        pid_t got;
        if (t->stopped && !t->zombie && t->tid != st->service) continue;
        got = waitpid(t->tid, status, __WALL | WNOHANG);
        if (got == t->tid) {
            /* A busy leader must not starve a runnable worker. */
            st->poll_next = (st->poll_next + i + 1) % st->threads.count;
            return got;
        }
    }
    return 0;
}

/* Scheduler state letter of a thread ('R', 'S', 't', 'Z', ...), or 0. */
static char lx_task_state(pid_t pid, pid_t tid)
{
    char path[64];
    char buffer[512];
    FILE *file;
    char *close_paren;
    size_t n;

    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", (int)pid, (int)tid);
    file = fopen(path, "r");
    if (file == NULL) return 0;
    n = fread(buffer, 1, sizeof(buffer) - 1, file);
    fclose(file);
    buffer[n] = '\0';
    close_paren = strrchr(buffer, ')');
    return close_paren != NULL && close_paren[1] == ' ' ? close_paren[2] : 0;
}

/* Stop every running thread except `except`. Statuses that are not our
 * SIGSTOP are queued on the thread. Never blocks on a single thread: a
 * zombie group leader reports nothing until its siblings are reaped. */
static void lx_stop_others(lx_state *st, pid_t except)
{
    size_t i;
    int remaining;
    long idle = 0;

    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        if (t->tid == except || t->stopped) continue;
        if (!t->new_thread) {
            if (!t->sigstops_expected && lx_tgkill(st->pid, t->tid, SIGSTOP) == 0) ++t->sigstops_expected;
        } else {
            t->new_thread = 0;
            ++t->sigstops_expected; /* its initial clone SIGSTOP */
        }
    }
    do {
        remaining = 0;
        for (i = 0; i < st->threads.count; ++i) {
            lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
            int status;
            pid_t got;
            char state;
            if (t->tid == except || t->stopped) continue;
            got = waitpid(t->tid, &status, __WALL | WNOHANG);
            if (got == t->tid) {
                t->stopped = 1;
                if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP && (status >> 16) == 0 && t->sigstops_expected > 0) {
                    --t->sigstops_expected;
                    continue;
                }
                t->has_pending = 1;
                t->pending_status = status;
                continue;
            }
            state = lx_task_state(st->pid, t->tid);
            if (got < 0 || state == 0 || state == 'Z' || state == 'X') {
                /* Gone or exiting: it cannot run any more. Its status (if
                 * any) is collected by a later poll. */
                t->stopped = 1;
                t->zombie = 1;
                continue;
            }
            ++remaining;
        }
        if (remaining != 0) lx_sleep_ms(idle++ < 50 ? 0 : 1);
    } while (remaining != 0);
}

static int lx_fill_regs_ip(lx_state *st, pid_t tid, uint64_t *ip)
{
    struct user_regs_struct regs;
    *ip = 0;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &regs) != 0) return 0;
#if defined(__x86_64__)
    *ip = regs.rip;
#else
    *ip = (uint32_t)regs.eip;
#endif
    (void)st;
    return 1;
}

static uint64_t lx_peek_dr(pid_t tid, int index)
{
    long value;
    errno = 0;
    value = ptrace(PTRACE_PEEKUSER, tid, (void *)(offsetof(struct user, u_debugreg) + index * sizeof(long)), NULL);
    return errno != 0 ? 0 : (uint64_t)(unsigned long)value;
}

static void lx_exception_from_signal(xxdebug_event *event, int sig, const siginfo_t *info)
{
    event->kind = XXDEBUG_EVENT_EXCEPTION;
    event->u.exception.os_code = (uint32_t)sig;
    event->u.exception.first_chance = 1;
    switch (sig) {
        case SIGSEGV:
        case SIGBUS:
            event->u.exception.code = XXDEBUG_EXC_ACCESS_VIOLATION;
            if (info != NULL) event->u.exception.fault_address = (uint64_t)(uintptr_t)info->si_addr;
            break;
        case SIGILL: event->u.exception.code = XXDEBUG_EXC_ILLEGAL_INSTRUCTION; break;
        case SIGFPE:
            event->u.exception.code =
                info != NULL && (info->si_code == FPE_INTDIV || info->si_code == FPE_FLTDIV) ? XXDEBUG_EXC_DIVIDE_BY_ZERO : XXDEBUG_EXC_FLOATING_POINT;
            break;
        case SIGABRT: event->u.exception.code = XXDEBUG_EXC_ABORT; break;
        case SIGTRAP: event->u.exception.code = XXDEBUG_EXC_BREAKPOINT; break;
        default: event->u.exception.code = XXDEBUG_EXC_SIGNAL; break;
    }
}

static long lx_now_ms(void);

/* A cooperating target parks its page service at a queued, self-directed
 * SIGTRAP. Only an explicit registration from that thread is accepted. */
static int lx_page_signal(pid_t tid, pid_t pid, uint64_t mailbox)
{
    siginfo_t info;
    return ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) == 0 && info.si_signo == SIGTRAP &&
           info.si_code == SI_QUEUE && info.si_pid == pid && (uintptr_t)info.si_value.sival_ptr == mailbox;
}

static int lx_page_command(lx_state *st, unsigned command)
{
    pid_t tid = st->service;
    if (!tid) return 0;
    uintptr_t slot = st->mailbox + offsetof(xxpage_message, command);
    if (st->auto_base && command != XXPAGE_RESTORE) {
        if (xxdebug_io_write((struct xx_io_device *)st->mem_io, st->mailbox + offsetof(xxpage_auto, plan),
                             &st->pages, sizeof(st->pages)) != sizeof(st->pages)) return 0;
        st->armed = st->pages;
    }
    if (ptrace(PTRACE_POKEDATA, tid, (void *)slot, (void *)(uintptr_t)command) < 0 ||
        ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) return 0;
    long start = lx_now_ms();
    int status;
    for (;;) {
        pid_t got = waitpid(tid, &status, __WALL | WNOHANG);
        if (got == tid) break;
        if (got < 0 && errno != EINTR) return 0;
        if (lx_now_ms() - start > 1000) { errno = ETIMEDOUT; return 0; }
        lx_sleep_ms(0);
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP || !lx_page_signal(tid, st->pid, st->mailbox)) {
        errno = EPROTO;
        return 0;
    }
    uint32_t err = 0;
    if (xxdebug_io_read((struct xx_io_device *)st->mem_io, st->mailbox + offsetof(xxpage_message, error), &err, sizeof(err)) != sizeof(err)) return 0;
    if (err) { errno = (int)err; return 0; }
    st->guard = command == XXPAGE_RESTORE ? 0 : command & 0xff;
    if (st->guard) ++st->page_stats.arms;
    return 1;
}

static int lx_registered_rw(lx_state *st, uint64_t base, uint64_t length)
{
    char path[64], line[1024];
    snprintf(path, sizeof(path), "/proc/%d/maps", st->pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long lo, hi;
    char perms[5];
    int ok = 0;
    uint64_t cursor = base;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%llx-%llx %4s", &lo, &hi, perms) == 3 && lo <= cursor && cursor < hi) {
            if (strcmp(perms, "rw-p")) break;
            cursor = hi;
            if (cursor >= base + length) { ok = 1; break; }
        }
    }
    fclose(f);
    return ok;
}

static int lx_register_service(lx_state *st, pid_t tid, const siginfo_t *info)
{
    if (st->service || st->attached || info->si_code != SI_QUEUE || info->si_pid != st->pid || tid == st->pid) return 0;
    char path[96], name[32] = {0};
    snprintf(path, sizeof(path), "/proc/%d/task/%d/comm", st->pid, tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int match = fgets(name, sizeof(name), f) && !strcmp(name, XXDEBUG_PAGE_SERVICE "\n");
    fclose(f);
    if (!match) return 0;
    uintptr_t mailbox = (uintptr_t)info->si_value.sival_ptr;
    xxpage_message msg;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || mailbox > UINTPTR_MAX - sizeof(msg) || mailbox % sizeof(long) ||
        !lx_registered_rw(st, mailbox, sizeof(msg)) ||
        xxdebug_io_read((struct xx_io_device *)st->mem_io, mailbox, &msg, sizeof(msg)) != sizeof(msg) ||
        (msg.magic != XXDEBUG_PAGE_MAGIC && !(st->auto_requested && msg.magic == XXDEBUG_AUTO_MAGIC)) || !msg.base || !msg.length || msg.length > UINTPTR_MAX - msg.base ||
        msg.base % page || msg.length % page || !lx_registered_rw(st, msg.base, msg.length) ||
        (mailbox < msg.base + msg.length && msg.base < mailbox + sizeof(msg))) return 0;
    if (msg.magic == XXDEBUG_AUTO_MAGIC) {
        xxpage_auto channel;
        if (mailbox > UINTPTR_MAX - sizeof(channel) || !lx_registered_rw(st, mailbox, sizeof(channel)) ||
            xxdebug_io_read((struct xx_io_device *)st->mem_io, mailbox, &channel, sizeof(channel)) != sizeof(channel) ||
            !channel.stack || !channel.stack_size || channel.stack_size > UINTPTR_MAX - channel.stack) return 0;
        st->service_stack = channel.stack;
        st->service_size = channel.stack_size;
        st->armed.count = 0;
    }
    st->service = tid;
    st->mailbox = mailbox;
    st->auto_base = msg.magic == XXDEBUG_AUTO_MAGIC ? msg.base : 0;
    st->auto_length = msg.length;
    st->page_base = msg.base;
    st->page_length = msg.length;
    return lx_page_command(st, XXPAGE_RESTORE) ? 1 : -1;
}

static int lx_guard_fault(lx_state *st, pid_t tid)
{
    siginfo_t info;
    uint64_t ip;
    if (!st->guard || ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) < 0 ||
        info.si_signo != SIGSEGV || info.si_code != SEGV_ACCERR ||
        !lx_guard_contains(st, (uintptr_t)info.si_addr)) return 0;
    /* The original mapping was not executable. Never consume a real NX fault. */
    return lx_fill_regs_ip(st, tid, &ip) && !lx_guard_contains(st, ip);
}

static int lx_restore_guard(lx_state *st)
{
    if (!st->guard) return 1;
    lx_thread *leader = lx_find(st, st->pid);
    /* Siblings can fault on the same page before the all-stop barrier.
     * Their instructions have not executed. Retry them on the next Run. */
    for (size_t i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        if (t->has_pending && WIFSTOPPED(t->pending_status) && WSTOPSIG(t->pending_status) == SIGSEGV &&
            lx_guard_fault(st, t->tid)) t->has_pending = 0;
    }
    if (lx_page_command(st, XXPAGE_RESTORE)) return 1;
    /* exit_group can reap the address space before the last worker exit.
     * Keep polling the dying service for its final wait status. */
    if (leader && leader->zombie && errno == ESRCH) {
        lx_thread *service = lx_find(st, st->service);
        if (service) service->zombie = 1;
        st->guard = st->service = 0;
        return 1;
    }
    return 0;
}

xxdebug_page_stats xxdebug_linux_page_stats(const void *state)
{
    const lx_state *st = state;
    return st->page_stats;
}

int xxdebug_linux_page_mode(void *state, xxdebug_page_info *info, xxdebug_page_issue *issue)
{
    lx_state *st = state;
    info->page_count = 0;
    if (!st->service || st->exited) {
        if (st->exited) info->reason = "Process exited";
        else if (st->attached) info->reason = "Attached session";
        else if (!st->auto_enabled) info->reason = "Page helper disabled";
        else if (!st->auto_requested) info->reason = "Page helper unavailable";
        else info->reason = "Waiting for page helper";
        return 0;
    }
    long page = sysconf(_SC_PAGESIZE);
    info->reason = "Page size unavailable";
    if (page <= 0) return 0;
    if (st->guard) {
        info->page_count = st->auto_base ? st->armed.count : st->page_length / page;
        info->reason = NULL;
        return st->guard;
    }
    info->reason = "No active data points";
    if (!st->auto_base) {
        int command = xxdebug_monitor_pages(st->owner, st->page_base, st->page_length, NULL, info, issue);
        if (command) {
            info->page_count = st->page_length / page;
            info->reason = NULL;
        }
        return command;
    }
    int command = xxdebug_monitor_pages(st->owner, 0, page, &st->pages, info, issue);
    if (!command) return 0;

    /* Validate the whole plan against one snapshot while peers are stopped.
     * pthread stacks and large malloc allocations are anonymous on Linux. */
    char path[64], line[4096];
    snprintf(path, sizeof(path), "/proc/%d/maps", st->pid);
    FILE *f = fopen(path, "r");
    info->reason = "Memory map unavailable";
    if (!f) return 0;
    const char *problems[XXPAGE_LIMIT];
    for (unsigned i = 0; i < st->pages.count; ++i) problems[i] = "Page is unmapped";
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo, hi;
        char perms[5], name[64] = "";
        int n = sscanf(line, "%llx-%llx %4s %*s %*s %*s %63s", &lo, &hi, perms, name);
        if (n < 3) continue;
        int local = !name[0] || !strcmp(name, "[heap]") || !strcmp(name, "[stack]") ||
                    !strncmp(name, "[anon:", 6) || !strncmp(name, "[stack:", 7);
        for (unsigned i = 0; i < st->pages.count; ++i) {
            uint64_t a = st->pages.address[i];
            if (!a || a < lo || a >= hi || hi - a < (uint64_t)page) continue;
            if (perms[3] != 'p') problems[i] = "Shared mapping";
            else if (perms[2] == 'x') problems[i] = "Executable mapping";
            else if (perms[0] != 'r' || perms[1] != 'w') problems[i] = "Page is not read-write";
            else if (!local && a - st->auto_base >= st->auto_length) problems[i] = "Unsupported memory mapping";
            else if ((a < st->service_stack + st->service_size && a + page > st->service_stack) ||
                     (a < st->mailbox + sizeof(xxpage_auto) && a + page > st->mailbox)) problems[i] = "Monitor memory";
            else problems[i] = NULL;
        }
    }
    int failed = ferror(f);
    fclose(f);
    if (failed) return 0;
    /* Report the first failing page in watch order, independent of how
     * the kernel sorts mappings or whether a mapping was removed. */
    for (unsigned i = 0; i < st->pages.count; ++i) {
        if (!problems[i]) continue;
        info->reason = problems[i];
        if (issue) {
            issue->page_address = st->pages.address[i];
            issue->page_size = (uint64_t)page;
        }
        return 0;
    }
    info->page_count = st->pages.count;
    info->reason = NULL;
    return command;
}

/* The kernel rounds the end of these operations up to a page. An
 * unaligned start is invalid except for brk, handled separately. */
static int lx_guard_overlap(const lx_state *st, uint64_t base, uint64_t length)
{
    for (unsigned i = 0; i < st->armed.count; ++i)
        if (st->armed.address[i] - base < length) return 1;
    return 0;
}

/* Linux reports -ENOSYS in the return register at syscall entry on x86.
 * Restore guards BEFORE a mapping change: a maps snapshot afterwards
 * cannot distinguish our read-only guard from a program's own PROT_READ.
 * Keep the mapping operation isolated until its return, then re-plan. */
static int lx_guard_mapping_entry(lx_state *st, pid_t tid)
{
    struct user_regs_struct r;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &r) < 0) return -1;
#ifdef __x86_64__
    if (st->mode == XXDEBUG_MODE_X86_64) {
        if ((long long)r.rax != -ENOSYS) return 0;
        switch (r.orig_rax) {
            case SYS_mprotect:
            case SYS_munmap:
#ifdef SYS_pkey_mprotect
            case SYS_pkey_mprotect:
#endif
                return lx_guard_overlap(st, r.rdi, r.rsi);
            case SYS_mremap:
                return lx_guard_overlap(st, r.rdi, r.rsi) ||
                       ((r.r10 & MREMAP_FIXED) && lx_guard_overlap(st, r.r8, r.rdx));
            case SYS_brk:
                return r.rdi != 0;
            case SYS_mmap:
                return (r.r10 & MAP_FIXED) && lx_guard_overlap(st, r.rdi, r.rsi);
            default:
                return 0;
        }
    }
    unsigned nr = (unsigned)r.orig_rax, result = (unsigned)r.rax;
#else
    (void)st;
    unsigned nr = r.orig_eax, result = r.eax;
#endif
    /* i386 brk, mmap, munmap, mprotect, mremap, mmap2, pkey_mprotect. */
    return result == (unsigned)-ENOSYS && (nr == 45 || nr == 90 || nr == 91 ||
           nr == 125 || nr == 163 || nr == 192 || nr == 380);
}

static xxdebug_status lx_run_thread(lx_state *st, lx_thread *t, int sig);

/*
 * Turn one wait status into an event. Returns 1 when an event was produced,
 * 0 when the status was consumed internally (the thread may have been
 * resumed).
 */
static int lx_decode(lx_state *st, pid_t tid, int status, xxdebug_event *event)
{
    lx_thread *t = lx_find(st, tid);
    int sig;
    int ptrace_event;

    event->pid = (uint64_t)st->pid;
    event->tid = (uint64_t)tid;

    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status);
        int signaled = WIFSIGNALED(status);
        if (tid == st->pid) {
            lx_remove(st, tid);
            lx_reap_all(st);
            st->threads.count = 0;
            st->exited = 1;
            event->kind = XXDEBUG_EVENT_PROCESS_EXITED;
            event->u.exit.exit_code = code;
            event->u.exit.signaled = signaled;
            return 1;
        }
        int reported = t && t->exit_reported;
        if (tid == st->service) {
            st->page_retry = st->service = st->guard = 0;
            reported = 1;
        }
        lx_remove(st, tid);
        if (reported) return 0;
        event->kind = XXDEBUG_EVENT_THREAD_EXITED;
        event->u.exit.exit_code = code;
        event->u.exit.signaled = signaled;
        return 1;
    }
    if (!WIFSTOPPED(status) || t == NULL) return 0;
    t->stopped = 1;
    int was_stepping = t->stepping;
    uint64_t exec_ip = t->exec_ip;
    if (WSTOPSIG(status) != SIGSTOP || t->sigstops_expected == 0) {
        t->stepping = 0;
        t->exec_ip = 0;
    }
    sig = WSTOPSIG(status);
    ptrace_event = status >> 16;

    if (sig == (SIGTRAP | 0x80)) {
        if (st->guard && st->auto_base) {
            int mapping = lx_guard_mapping_entry(st, tid);
            if (mapping < 0) {
                if (errno != ESRCH) return -1;
                t->zombie = 1;
                return 0;
            }
            if (mapping) {
                lx_stop_others(st, tid);
                if (!lx_restore_guard(st)) return -1;
                memset(&t->sample, 0, sizeof(t->sample));
                if (ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL) < 0) return -1;
                t->stopped = 0;
                t->stepping = 1;
                t->monitored = 0;
                ++st->page_stats.mapping_checks;
                st->step_tid = st->page_retry = tid;
                return 0;
            }
        }
        if ((st->monitor & PTRACE_O_TRACESYSGOOD) && xxdebug_linux_mapping_changed(st, tid) && lx_scan_images(st, event)) {
            lx_fill_regs_ip(st, tid, &event->address);
            return 1;
        }
        /* A peer can have queued this syscall stop under page protection,
         * then switched to group stepping after a mapping change. Honor
         * the current policy rather than resuming it without monitoring. */
        return lx_run_thread(st, t, 0) == XXDEBUG_OK ? 0 : -1;
    }
    /* Stop before a joining thread can return and exit the whole process. */
    if (ptrace_event == PTRACE_EVENT_EXIT && tid == st->service) {
        t->exit_reported = 1;
        t->stopped = 0;
        st->guard = st->service = 0;
        ptrace(PTRACE_CONT, tid, NULL, NULL);
        return 0;
    }
    if (ptrace_event == PTRACE_EVENT_EXIT && tid != st->pid) {
        unsigned long code = 0;
        ptrace(PTRACE_GETEVENTMSG, tid, NULL, &code);
        event->kind = XXDEBUG_EVENT_THREAD_EXITED;
        event->u.exit.signaled = WIFSIGNALED(code);
        event->u.exit.exit_code = WIFSIGNALED(code) ? WTERMSIG(code) : WEXITSTATUS(code);
        t->exit_reported = 1;
        return 1;
    }
    if (ptrace_event == PTRACE_EVENT_FORK) {
        unsigned long child = 0;
        if (lx_detach_fork(st, tid, &child) < 0) return -1;
        event->kind = XXDEBUG_EVENT_FORK;
        event->u.forked.child_pid = child;
        lx_fill_regs_ip(st, tid, &event->address);
        return 1;
    }
    if (ptrace_event == PTRACE_EVENT_CLONE) {
        unsigned long child = 0;
        lx_thread *nt;
        ptrace(PTRACE_GETEVENTMSG, tid, NULL, &child);
        nt = lx_find(st, (pid_t)child);
        if (nt == NULL) {
            nt = lx_add(st, (pid_t)child);
            if (nt != NULL) nt->new_thread = 1; /* running until 1st stop */
        }
        event->kind = XXDEBUG_EVENT_THREAD_CREATED;
        event->tid = (uint64_t)child;
        return 1;
    }
    if (ptrace_event == PTRACE_EVENT_EXEC) {
        st->page_retry = st->service = st->guard = 0;
        /* Every other thread is gone; the leader now carries the image. */
        size_t i;
        for (i = 0; i < st->threads.count;) {
            lx_thread *other = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
            if (other->tid != st->pid) xxdebug_vec_remove(&st->threads, i);
            else ++i;
        }
        t = lx_add(st, st->pid);
        if (t != NULL) {
            t->stopped = 1;
            /* For dynamically linked ELF this is the interpreter, not st->entry. */
            lx_fill_regs_ip(st, st->pid, &t->exec_ip);
        }
        lx_open_mem(st);
        lx_refresh_image(st);
        if (st->monitor & PTRACE_O_TRACESYSGOOD) lx_scan_images(st, NULL);
        event->tid = (uint64_t)st->pid;
        event->kind = XXDEBUG_EVENT_MODULE_LOADED;
        event->address = st->entry;
        event->u.module.base = st->base;
        event->u.module.entry = st->entry;
        event->u.module.mode = st->mode;
        event->u.module.is_exec = 1;
        memcpy(st->event_path, st->exe_path, sizeof(st->event_path));
        event->u.module.path = st->event_path;
        return 1;
    }
    if (ptrace_event != 0) {
        /* Unrequested ptrace event: just keep going. */
        ptrace(lx_cont(st), tid, NULL, NULL);
        t->stopped = 0;
        return 0;
    }
    if (sig == SIGSTOP) {
        if (t->new_thread) {
            /* Initial stop of a new clone. */
            t->new_thread = 0;
            ptrace(lx_cont(st), tid, NULL, NULL);
            t->stopped = 0;
            return 0;
        }
        if (t->sigstops_expected > 0) {
            /* Our own stop request arriving late: resume exactly as before,
             * re-issuing an interrupted single step. */
            --t->sigstops_expected;
            ptrace(t->stepping ? PTRACE_SINGLESTEP : lx_cont(st), tid, NULL, NULL);
            t->stopped = 0;
            return 0;
        }
        if (st->break_requested) {
            st->break_requested = 0;
            event->kind = XXDEBUG_EVENT_BREAK_IN;
            lx_fill_regs_ip(st, tid, &event->address);
            return 1;
        }
    }
    if (sig == SIGTRAP) {
        siginfo_t info;
        int have_info;
        uint64_t ip;
        /* exit_group can invalidate a queued step before we decode it.
         * Reap the exit instead of synthesizing a trap at IP - 1. */
        if (!lx_fill_regs_ip(st, tid, &ip) && errno == ESRCH) {
            t->zombie = 1;
            return 0;
        }
        memset(&info, 0, sizeof(info));
        have_info = ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) == 0;
        if (!have_info && errno == ESRCH) {
            t->zombie = 1;
            return 0;
        }
        if (have_info && info.si_code == SI_QUEUE) {
            int registered = lx_register_service(st, tid, &info);
            if (registered) return registered > 0 ? 0 : -1;
        }
        if (have_info && (info.si_code == SI_KERNEL || info.si_code == TRAP_BRKPT)) {
            /* PTRACE_EVENT_EXEC precedes syscall exit. On x86 the first
             * step may finish execve without executing any user code.
             * Retry only that stop, never a trap from the first instruction
             * (which advances IP) or a real single-step back to the same IP. */
            if (was_stepping && exec_ip && ip == exec_ip && info.si_code == TRAP_BRKPT) {
                if (ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL) < 0) return -1;
                t->stopped = 0;
                t->stepping = 1;
                return 0;
            }
            /* Linux can report a completed syscall step as TRAP_BRKPT.
             * Check the instruction ending at IP before classifying it as
             * ICEBP. Neither F1 nor an INT3 encoding ends in 05 or 80. */
            if (was_stepping && info.si_code == TRAP_BRKPT && ip >= sizeof(long)) {
                errno = 0;
                unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, tid,
                                                           (void *)(uintptr_t)(ip - sizeof(long)), NULL);
                if (errno == ESRCH) {
                    t->zombie = 1;
                    return 0;
                }
                unsigned opcode = (unsigned)(word >> ((sizeof(word) - 2) * 8));
                if (opcode == 0x050f || opcode == 0x80cd) {
                    event->kind = XXDEBUG_EVENT_SINGLE_STEP;
                    event->address = ip;
                    event->u.step.dr6 = lx_peek_dr(tid, 6) | UINT64_C(0x4000);
                    return 1;
                }
            }
            event->kind = XXDEBUG_EVENT_BREAKPOINT;
            /* x86 Linux reports CC/CD03 as SI_KERNEL, but ICEBP as
             * TRAP_BRKPT. Keep the origins distinct so an unowned F1 trap
             * cannot be swallowed as a stale debugger INT3. The core uses
             * live registers and the installed encoding for exact rewind. */
            event->reserved = info.si_code == SI_KERNEL ? XXDEBUG_EVENT_ORIGIN_X86_INT3 : XXDEBUG_EVENT_ORIGIN_X86_ICEBP;
            event->address = ip - 1u; /* historical address for unowned traps */
            return 1;
        }
        if (have_info && (info.si_code == TRAP_TRACE || info.si_code == TRAP_HWBKPT)) {
            event->kind = XXDEBUG_EVENT_SINGLE_STEP;
            event->u.step.dr6 = lx_peek_dr(tid, 6);
            if (info.si_code == TRAP_TRACE) event->u.step.dr6 |= UINT64_C(0x4000); /* DR6.BS */
            event->address = ip;
            return 1;
        }
        if (!have_info || info.si_code > 0) {
            /* Older kernels: consult DR6 directly. A user-generated
             * SIGTRAP is never a hardware/TF event, even if DR6 is stale. */
            uint64_t dr6 = lx_peek_dr(tid, 6);
            if ((dr6 & UINT64_C(0x400F)) != 0) {
                event->kind = XXDEBUG_EVENT_SINGLE_STEP;
                event->u.step.dr6 = dr6;
                event->address = ip;
                return 1;
            }
        }
        t->deliver_signal = sig;
        lx_exception_from_signal(event, sig, &info);
        event->address = ip;
        return 1;
    }
    {
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        ptrace(PTRACE_GETSIGINFO, tid, NULL, &info);
        t->deliver_signal = sig;
        lx_exception_from_signal(event, sig, &info);
        lx_fill_regs_ip(st, tid, &event->address);
        if (sig == SIGILL && (info.si_code == ILL_ILLOPC || info.si_code == ILL_ILLOPN) && (uint64_t)(uintptr_t)info.si_addr == event->address) {
            event->reserved = XXDEBUG_EVENT_ORIGIN_X86_UD;
        }
        if (event->u.exception.code == XXDEBUG_EXC_ACCESS_VIOLATION && event->u.exception.fault_address == 0 && sig == SIGSEGV && info.si_code == SI_KERNEL) {
            /* HLT raises #GP with no data address. Preserve the exception;
             * only an installed HLT at this exact PC may consume it. An NX
             * instruction-fetch fault uses SEGV_ACCERR and is excluded. */
            event->reserved = XXDEBUG_EVENT_ORIGIN_X86_GP;
        }
    }
    return 1;
}

static long lx_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* Keep at most one instruction in flight per thread. A blocking syscall
 * in one tracee must not prevent a peer from waking it. */
static xxdebug_status lx_run_thread(lx_state *st, lx_thread *t, int sig)
{
    t->monitored = st->group_step && !t->exit_reported;
    t->stepping = t->monitored;
    if (t->monitored) xxdebug_monitor_capture(st->owner, t->tid, &t->sample);
    if (ptrace(t->monitored ? PTRACE_SINGLESTEP : lx_cont(st), t->tid, NULL, (void *)(long)sig) == 0) {
        t->stopped = 0;
    } else if (errno == ESRCH) {
        t->zombie = 1;
    } else {
        return os_fail(st);
    }
    return XXDEBUG_OK;
}

static xxdebug_status lx_wait_event(void *state, xxdebug_event *event, uint32_t timeout_ms)
{
    lx_state *st = (lx_state *)state;
    long start = lx_now_ms();
    long idle = 0;
    size_t i;

    if (st->initial_pending) {
        st->initial_pending = 0;
        st->event_tid = st->pid;
        event->kind = XXDEBUG_EVENT_PROCESS_CREATED;
        event->pid = (uint64_t)st->pid;
        event->tid = (uint64_t)st->pid;
        event->address = st->entry;
        event->u.module.base = st->base;
        event->u.module.entry = st->attached ? 0 : st->entry;
        event->u.module.mode = st->mode;
        memcpy(st->event_path, st->exe_path, sizeof(st->event_path));
        event->u.module.path = st->event_path;
        return XXDEBUG_OK;
    }
    if (st->exit_pending) {
        st->exit_pending = 0;
        event->kind = XXDEBUG_EVENT_PROCESS_EXITED;
        event->pid = (uint64_t)st->pid;
        event->tid = (uint64_t)st->pid;
        event->u.exit.exit_code = st->exit_code;
        event->u.exit.signaled = st->exit_signaled;
        return XXDEBUG_OK;
    }
    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;

    for (;;) {
        pid_t tid = 0;
        int status = 0;
        lx_thread *stepping = st->step_tid != 0 ? lx_find(st, st->step_tid) : NULL;

        /* A single step (usually a breakpoint step-over) completes before
         * anything else is reported, so no other thread runs or reports
         * while an INT3 is lifted. */
        if (stepping && stepping->has_pending) {
            tid = stepping->tid;
            status = stepping->pending_status;
            stepping->has_pending = 0;
        } else if (stepping != NULL && !stepping->stopped && stepping->stepping) {
            pid_t got = waitpid(stepping->tid, &status, __WALL | WNOHANG);
            if (got == stepping->tid) {
                tid = got;
            } else if (got < 0) {
                st->step_tid = 0;
            } else {
                if (timeout_ms != XXDEBUG_INFINITE && lx_now_ms() - start >= (long)timeout_ms) return XXDEBUG_E_TIMEOUT;
                lx_sleep_ms(idle < 20 ? 0 : 1);
                ++idle;
                continue;
            }
        } else {
            st->step_tid = 0;
        }

        /* Queued statuses first; their threads were never resumed. */
        for (i = 0; tid == 0 && i < st->threads.count; ++i) {
            lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
            if (t->has_pending) {
                tid = t->tid;
                status = t->pending_status;
                t->has_pending = 0;
                break;
            }
        }
        if (tid == 0) {
            tid = lx_poll(st, &status);
            if (tid == 0) {
                if (st->threads.count == 0) {
                    /* Every thread vanished without a leader status. */
                    int leader;
                    if (waitpid(st->pid, &leader, __WALL) == st->pid) {
                        tid = st->pid;
                        status = leader;
                    } else {
                        return os_fail(st);
                    }
                } else {
                    if (timeout_ms != XXDEBUG_INFINITE && lx_now_ms() - start >= (long)timeout_ms) return XXDEBUG_E_TIMEOUT;
                    /* An active guard generates short bursts of syscall
                     * stops. Yield briefly before sleeping, with bounded
                     * backoff when the tracee is genuinely idle. */
                    if (st->guard && idle < 6) sched_yield();
                    else lx_sleep_ms(idle < 20 ? 0 : 1);
                    ++idle;
                    continue;
                }
            }
        }
        idle = 0; /* Back off on consecutive empty polls only. */
        memset(event, 0, sizeof(*event));
        int decoded = lx_decode(st, tid, status, event);
        if (decoded < 0) return os_fail(st);
        if (decoded && event->kind == XXDEBUG_EVENT_EXCEPTION && event->u.exception.os_code == SIGSEGV &&
            lx_guard_fault(st, tid)) {
            /* Open the data pages only while every other tracee is parked.
             * Retry exactly one instruction. A second fault is genuine. */
            lx_stop_others(st, tid);
            if (!lx_restore_guard(st)) return os_fail(st);
            lx_thread *t = lx_find(st, tid);
            xxdebug_monitor_capture(st->owner, tid, &t->sample);
            t->deliver_signal = 0;
            if (ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL) < 0) return os_fail(st);
            t->stopped = 0;
            t->stepping = 1;
            t->monitored = 0;
            st->step_tid = tid;
            ++st->page_stats.retries;
            st->page_retry = tid;
            decoded = 0;
        } else if (decoded && st->page_retry == tid) {
            st->page_retry = 0;
            if (event->kind == XXDEBUG_EVENT_SINGLE_STEP) {
                lx_thread *t = lx_find(st, tid);
                /* Publish even an unrelated same-page access to the core
                 * as an internal step, so it re-arms before resuming. */
                xxdebug_monitor_retry(st->owner, tid, &t->sample);
            }
        }
        if (decoded && event->kind == XXDEBUG_EVENT_SINGLE_STEP) {
            lx_thread *t = lx_find(st, tid);
            if (t && t->monitored && !(event->u.step.dr6 & 15u)) {
                t->monitored = 0;
                /* Drain queued steps with their original sample, even after
                 * another thread hit a breakpoint or the user disabled it. */
                int exclusive = st->step_tid == tid;
                if ((!st->group_step && !st->guard && !exclusive) || !xxdebug_monitor_candidate(st->owner, event, &t->sample)) {
                    /* A selected peer may already have completed a queued
                     * monitor step. Honor the new Step without running peers. */
                    xxdebug_status result = XXDEBUG_OK;
                    if (exclusive) {
                        if (ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL) != 0) return os_fail(st);
                        t->stepping = 1;
                        t->stopped = 0;
                    } else {
                        result = lx_run_thread(st, t, 0);
                    }
                    if (result != XXDEBUG_OK) {
                        lx_stop_others(st, tid);
                        return result;
                    }
                    decoded = 0;
                    idle = 0;
                }
            }
        }
        if (!decoded && timeout_ms != XXDEBUG_INFINITE && lx_now_ms() - start >= (long)timeout_ms)
            return XXDEBUG_E_TIMEOUT;
        if (decoded) {
            st->event_tid = (pid_t)event->tid;
            if (event->kind != XXDEBUG_EVENT_PROCESS_EXITED) {
                /* A new thread may still be running: THREAD_CREATED keeps
                 * the creator as the stopped reference. */
                lx_stop_others(st, event->kind == XXDEBUG_EVENT_THREAD_CREATED || event->kind == XXDEBUG_EVENT_THREAD_EXITED ? 0 : tid);
                if (!lx_restore_guard(st)) return os_fail(st);
                if (event->kind == XXDEBUG_EVENT_THREAD_CREATED) {
                    lx_thread *nt = lx_find(st, (pid_t)event->tid);
                    uint64_t ip = 0;
                    if (nt != NULL && nt->stopped) {
                        lx_fill_regs_ip(st, nt->tid, &ip);
                        event->u.thread.start_address = ip;
                    }
                }
            }
            return XXDEBUG_OK;
        }
    }
}

static xxdebug_status lx_resume(void *state, xxdebug_resume_mode mode, uint64_t tid64, int pass_exception)
{
    lx_state *st = (lx_state *)state;
    pid_t tid = (pid_t)tid64;
    size_t i;
    lx_thread *t;

    if (st->pid == 0) return XXDEBUG_E_STATE;
    if (st->exited) return XXDEBUG_OK; /* exit already collected */
    if (st->requested != st->monitor) {
        for (i = 0; i < st->threads.count; ++i) {
            lx_thread *th = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
            if (th->stopped && !th->zombie && lx_setoptions(th->tid, st->exitkill, st->requested) < 0 && errno != ESRCH)
                return os_fail(st);
        }
        if ((st->requested ^ st->monitor) & PTRACE_O_TRACESYSGOOD) {
            if (st->requested & PTRACE_O_TRACESYSGOOD) lx_scan_images(st, NULL);
            else lx_free_images(&st->images);
        }
        st->monitor = st->requested;
    }
    st->step_tid = 0;
    st->group_step = mode == XXDEBUG_RESUME_MONITOR;
    if (st->group_step) {
        xxdebug_page_info info;
        int command = xxdebug_linux_page_mode(st, &info, NULL);
        if (command) {
            if (st->auto_base) st->page_length = (uint64_t)sysconf(_SC_PAGESIZE);
            if (!lx_page_command(st, command)) return os_fail(st);
            st->group_step = 0;
        }
    }
    if (tid == 0) tid = st->event_tid;
    t = lx_find(st, tid);
    if (mode == XXDEBUG_RESUME_STEP) {
        int sig;
        if (t == NULL) return XXDEBUG_E_NOT_FOUND;
        sig = pass_exception ? t->deliver_signal : 0;
        t->deliver_signal = 0;
        if (t->has_pending) {
            st->step_tid = tid;
            return XXDEBUG_OK;
        }
        t->monitored = 0;
        if (!t->stopped) return XXDEBUG_OK;    /* step still in flight */
        if (ptrace(PTRACE_SINGLESTEP, tid, NULL, (void *)(long)sig) != 0) return os_fail(st);
        t->stopped = 0;
        t->stepping = 1;
        st->step_tid = tid;
        return XXDEBUG_OK;
    }
    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *th = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        int sig = 0;
        if (th->tid == st->service || !th->stopped || th->has_pending || th->zombie) continue;
        if (th->tid == tid && pass_exception) sig = th->deliver_signal;
        th->deliver_signal = 0;
        xxdebug_status result = lx_run_thread(st, th, sig);
        if (result != XXDEBUG_OK) {
            lx_stop_others(st, 0);
            (void)lx_restore_guard(st);
            return result;
        }
    }
    return XXDEBUG_OK;
}

static xxdebug_status lx_break_in(void *state)
{
    lx_state *st = (lx_state *)state;
    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    st->break_requested = 1;
    if (lx_tgkill(st->pid, st->pid, SIGSTOP) != 0) {
        st->break_requested = 0;
        return XXDEBUG_E_OS;
    }
    return XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Memory                                                                  */
/* ------------------------------------------------------------------------ */

static xxdebug_status lx_read_memory(void *state, uint64_t address, void *buffer, size_t size, size_t *done)
{
    lx_state *st = (lx_state *)state;
    uint8_t *out = (uint8_t *)buffer;
    size_t total = 0;

    *done = 0;
    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    total = xxdebug_io_read((struct xx_io_device *)st->mem_io, address, out, size);
    /* Fallback word by word (also covers a missing /proc/pid/mem). */
    while (total < size) {
        uint64_t at = address + total;
        uint64_t aligned = at & ~(uint64_t)(sizeof(long) - 1u);
        size_t skip = (size_t)(at - aligned);
        size_t n;
        long word;
        errno = 0;
        word = ptrace(PTRACE_PEEKDATA, st->event_tid, (void *)(uintptr_t)aligned, NULL);
        if (errno != 0) break;
        n = sizeof(long) - skip;
        if (n > size - total) n = size - total;
        memcpy(out + total, (uint8_t *)&word + skip, n);
        total += n;
    }
    *done = total;
    return total == 0 && size != 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

static xxdebug_status lx_write_memory(void *state, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    lx_state *st = (lx_state *)state;
    const uint8_t *in = (const uint8_t *)buffer;
    size_t total = 0;

    *done = 0;
    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    total = xxdebug_io_write((struct xx_io_device *)st->mem_io, address, in, size);
    while (total < size) {
        uint64_t at = address + total;
        uint64_t aligned = at & ~(uint64_t)(sizeof(long) - 1u);
        size_t skip = (size_t)(at - aligned);
        size_t n;
        long word;
        errno = 0;
        word = ptrace(PTRACE_PEEKDATA, st->event_tid, (void *)(uintptr_t)aligned, NULL);
        if (errno != 0) break;
        n = sizeof(long) - skip;
        if (n > size - total) n = size - total;
        memcpy((uint8_t *)&word + skip, in + total, n);
        if (ptrace(PTRACE_POKEDATA, st->event_tid, (void *)(uintptr_t)aligned, (void *)word) != 0) break;
        total += n;
    }
    *done = total;
    return total == 0 && size != 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Registers                                                               */
/* ------------------------------------------------------------------------ */

xxdebug_status xxdebug_linux_fxsave(void *state, uint64_t tid, uint8_t bytes[512])
{
    lx_state *st = state;
    lx_thread *thread = lx_find(st, (pid_t)tid);
    if (!thread || (uint64_t)(pid_t)tid != tid) return XXDEBUG_E_NOT_FOUND;
    if (!thread->stopped) return XXDEBUG_E_STATE;
#if defined(__x86_64__)
    struct user_fpregs_struct fp;
    if (ptrace(PTRACE_GETFPREGS, (pid_t)tid, NULL, &fp) != 0) return os_fail(st);
#else
    struct user_fpxregs_struct fp;
    if (ptrace(PTRACE_GETFPXREGS, (pid_t)tid, NULL, &fp) != 0) return os_fail(st);
#endif
    _Static_assert(sizeof(fp) == 512, "Expected FXSAVE layout");
    memcpy(bytes, &fp, sizeof(fp));
    return XXDEBUG_OK;
}

static xxdebug_status lx_get_regs(void *state, uint64_t tid64, xxdebug_x86_regs *out)
{
    lx_state *st = (lx_state *)state;
    pid_t tid = (pid_t)tid64;
    struct user_regs_struct r;
    lx_thread *t;
    int i;

    if (tid == 0) tid = st->event_tid;
    t = lx_find(st, tid);
    if (t == NULL) return XXDEBUG_E_NOT_FOUND;
    if (!t->stopped) return XXDEBUG_E_STATE;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &r) != 0) return os_fail(st);
    memset(out, 0, sizeof(*out));
#if defined(__x86_64__)
    out->mode = r.cs == 0x23 ? XXDEBUG_MODE_X86_32 : XXDEBUG_MODE_X86_64;
    out->gpr[XXDEBUG_X86_RAX] = r.rax;
    out->gpr[XXDEBUG_X86_RCX] = r.rcx;
    out->gpr[XXDEBUG_X86_RDX] = r.rdx;
    out->gpr[XXDEBUG_X86_RBX] = r.rbx;
    out->gpr[XXDEBUG_X86_RSP] = r.rsp;
    out->gpr[XXDEBUG_X86_RBP] = r.rbp;
    out->gpr[XXDEBUG_X86_RSI] = r.rsi;
    out->gpr[XXDEBUG_X86_RDI] = r.rdi;
    out->gpr[XXDEBUG_X86_R8] = r.r8;
    out->gpr[XXDEBUG_X86_R9] = r.r9;
    out->gpr[XXDEBUG_X86_R10] = r.r10;
    out->gpr[XXDEBUG_X86_R11] = r.r11;
    out->gpr[XXDEBUG_X86_R12] = r.r12;
    out->gpr[XXDEBUG_X86_R13] = r.r13;
    out->gpr[XXDEBUG_X86_R14] = r.r14;
    out->gpr[XXDEBUG_X86_R15] = r.r15;
    out->ip = r.rip;
    out->flags = r.eflags;
    out->seg[XXDEBUG_X86_ES] = (uint16_t)r.es;
    out->seg[XXDEBUG_X86_CS] = (uint16_t)r.cs;
    out->seg[XXDEBUG_X86_SS] = (uint16_t)r.ss;
    out->seg[XXDEBUG_X86_DS] = (uint16_t)r.ds;
    out->seg[XXDEBUG_X86_FS] = (uint16_t)r.fs;
    out->seg[XXDEBUG_X86_GS] = (uint16_t)r.gs;
    out->seg_base[XXDEBUG_X86_FS] = r.fs_base;
    out->seg_base[XXDEBUG_X86_GS] = r.gs_base;
    if (out->mode == XXDEBUG_MODE_X86_32) {
        for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i) out->gpr[i] = i < 8 ? out->gpr[i] & 0xFFFFFFFFu : 0;
        out->ip &= 0xFFFFFFFFu;
    }
#else
    out->mode = XXDEBUG_MODE_X86_32;
    out->gpr[XXDEBUG_X86_RAX] = (uint32_t)r.eax;
    out->gpr[XXDEBUG_X86_RCX] = (uint32_t)r.ecx;
    out->gpr[XXDEBUG_X86_RDX] = (uint32_t)r.edx;
    out->gpr[XXDEBUG_X86_RBX] = (uint32_t)r.ebx;
    out->gpr[XXDEBUG_X86_RSP] = (uint32_t)r.esp;
    out->gpr[XXDEBUG_X86_RBP] = (uint32_t)r.ebp;
    out->gpr[XXDEBUG_X86_RSI] = (uint32_t)r.esi;
    out->gpr[XXDEBUG_X86_RDI] = (uint32_t)r.edi;
    out->ip = (uint32_t)r.eip;
    out->flags = (uint32_t)r.eflags;
    out->seg[XXDEBUG_X86_ES] = (uint16_t)r.xes;
    out->seg[XXDEBUG_X86_CS] = (uint16_t)r.xcs;
    out->seg[XXDEBUG_X86_SS] = (uint16_t)r.xss;
    out->seg[XXDEBUG_X86_DS] = (uint16_t)r.xds;
    out->seg[XXDEBUG_X86_FS] = (uint16_t)r.xfs;
    out->seg[XXDEBUG_X86_GS] = (uint16_t)r.xgs;
    {
        /* TLS base of the GS descriptor (glibc i386 uses GS). */
        struct {
            unsigned int entry, base, limit, flags;
        } desc;
        desc.entry = (unsigned int)(r.xgs >> 3);
        if (r.xgs != 0 && ptrace(PTRACE_GET_THREAD_AREA, tid, (void *)(uintptr_t)desc.entry, &desc) == 0) out->seg_base[XXDEBUG_X86_GS] = desc.base;
    }
#endif
    out->pc = out->ip;
    for (i = 0; i < 8; ++i) {
        if (i == 4 || i == 5) continue;
        out->dr[i] = lx_peek_dr(tid, i);
    }
    return XXDEBUG_OK;
}

static int lx_poke_dr(pid_t tid, int index, uint64_t value)
{
    return (int)ptrace(PTRACE_POKEUSER, tid, (void *)(offsetof(struct user, u_debugreg) + index * sizeof(long)), (void *)(uintptr_t)value);
}

static xxdebug_status lx_set_regs(void *state, uint64_t tid64, const xxdebug_x86_regs *in)
{
    lx_state *st = (lx_state *)state;
    pid_t tid = (pid_t)tid64;
    struct user_regs_struct r;
    lx_thread *t;
    int i;
    uint64_t old_dr7;

    if (tid == 0) tid = st->event_tid;
    t = lx_find(st, tid);
    if (t == NULL) return XXDEBUG_E_NOT_FOUND;
    if (!t->stopped) return XXDEBUG_E_STATE;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &r) != 0) return os_fail(st);
#if defined(__x86_64__)
    {
        uint64_t mask = r.cs == 0x23 ? 0xFFFFFFFFu : UINT64_MAX;
        r.rax = in->gpr[XXDEBUG_X86_RAX] & mask;
        r.rcx = in->gpr[XXDEBUG_X86_RCX] & mask;
        r.rdx = in->gpr[XXDEBUG_X86_RDX] & mask;
        r.rbx = in->gpr[XXDEBUG_X86_RBX] & mask;
        r.rsp = in->gpr[XXDEBUG_X86_RSP] & mask;
        r.rbp = in->gpr[XXDEBUG_X86_RBP] & mask;
        r.rsi = in->gpr[XXDEBUG_X86_RSI] & mask;
        r.rdi = in->gpr[XXDEBUG_X86_RDI] & mask;
        if (r.cs != 0x23) {
            r.r8 = in->gpr[XXDEBUG_X86_R8];
            r.r9 = in->gpr[XXDEBUG_X86_R9];
            r.r10 = in->gpr[XXDEBUG_X86_R10];
            r.r11 = in->gpr[XXDEBUG_X86_R11];
            r.r12 = in->gpr[XXDEBUG_X86_R12];
            r.r13 = in->gpr[XXDEBUG_X86_R13];
            r.r14 = in->gpr[XXDEBUG_X86_R14];
            r.r15 = in->gpr[XXDEBUG_X86_R15];
        }
        r.rip = in->ip & mask;
        r.eflags = in->flags;
    }
#else
    r.eax = (long)(uint32_t)in->gpr[XXDEBUG_X86_RAX];
    r.ecx = (long)(uint32_t)in->gpr[XXDEBUG_X86_RCX];
    r.edx = (long)(uint32_t)in->gpr[XXDEBUG_X86_RDX];
    r.ebx = (long)(uint32_t)in->gpr[XXDEBUG_X86_RBX];
    r.esp = (long)(uint32_t)in->gpr[XXDEBUG_X86_RSP];
    r.ebp = (long)(uint32_t)in->gpr[XXDEBUG_X86_RBP];
    r.esi = (long)(uint32_t)in->gpr[XXDEBUG_X86_RSI];
    r.edi = (long)(uint32_t)in->gpr[XXDEBUG_X86_RDI];
    r.eip = (long)(uint32_t)in->ip;
    r.eflags = (long)(uint32_t)in->flags;
#endif
    if (ptrace(PTRACE_SETREGS, tid, NULL, &r) != 0) return os_fail(st);

    /* Debug registers: addresses first, DR7 last; DR6 when changed. */
    old_dr7 = lx_peek_dr(tid, 7);
    if ((in->dr[7] & 0xFFu) != 0 || (old_dr7 & 0xFFu) != 0) {
        if (lx_poke_dr(tid, 7, 0) != 0 && old_dr7 != 0) return os_fail(st);
        for (i = 0; i < 4; ++i) {
            int slot_on = (in->dr[7] >> (i * 2)) & 3u;
            if (slot_on && lx_poke_dr(tid, i, in->dr[i]) != 0) return os_fail(st);
        }
        if (lx_poke_dr(tid, 7, in->dr[7]) != 0) return os_fail(st);
    }
    if (in->dr[6] != lx_peek_dr(tid, 6)) lx_poke_dr(tid, 6, in->dr[6]);
    return XXDEBUG_OK;
}

static xxdebug_status lx_list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    lx_state *st = (lx_state *)state;
    size_t i;
    size_t n = 0;

    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        if (t->new_thread || t->tid == st->service) continue; /* not an application thread */
        /* The all-stop barrier may have collected a peer's final status
         * before the event loop can deliver it. Keep the pending event,
         * but do not offer a dead TID for register or stack inspection.
         * A PTRACE_EVENT_EXIT stop is still inspectable. */
        if (t->zombie || (t->has_pending && (WIFEXITED(t->pending_status) || WIFSIGNALED(t->pending_status)))) continue;
        if (tids != NULL && n < capacity) tids[n] = (uint64_t)t->tid;
        ++n;
    }
    *count = n;
    return XXDEBUG_OK;
}

static const xxdebug_backend lx_backend = {XXDEBUG_BACKEND_ABI,
                                           "linux-ptrace",
                                           XXDEBUG_CAP_ATTACH | XXDEBUG_CAP_THREADS | XXDEBUG_CAP_DEBUG_REGS | XXDEBUG_CAP_BREAK_IN | XXDEBUG_CAP_SOFTWARE_ENCODINGS | XXDEBUG_CAP_STEP_POINTS,
                                           lx_open,
                                           lx_close,
                                           lx_launch,
                                           lx_attach,
                                           lx_detach,
                                           lx_terminate,
                                           lx_wait_event,
                                           lx_resume,
                                           lx_break_in,
                                           lx_read_memory,
                                           lx_write_memory,
                                           lx_get_regs,
                                           lx_set_regs,
                                           lx_list_threads,
                                           NULL,
                                           NULL,
                                           NULL,
                                           NULL,
                                           NULL, /* ARM64 registers */
                                           NULL,
                                           NULL,
                                           NULL, /* ARM32 registers */
                                           NULL,
                                           NULL,  /* MIPS get */
                                           NULL,  /* MIPS32 set */
                                           NULL,  /* MIPS64 get */
                                           NULL,  /* MIPS64 set */
                                           NULL,  /* MC68000 get */
                                           NULL,  /* MC68000 set */
                                           NULL,  /* Z80 get */
                                           NULL,  /* Z80 set */
                                           NULL,  /* PPC get */
                                           NULL,  /* PPC set */
                                           NULL,  /* IA-64 get */
                                           NULL,  /* IA-64 set */
                                           NULL,  /* SPU get */
                                           NULL,  /* SPU set */
                                           NULL,  /* 6502 get */
                                           NULL,  /* 6502 set */
                                           NULL,  /* M680x get */
                                           NULL, /* M680x set */
                                           NULL, /* RISC-V get */
                                           NULL, /* RISC-V set */
                                           NULL}; /* memory query: strict capture fallback */

const xxdebug_backend *xxdebug_backend_linux(void)
{
    return &lx_backend;
}
