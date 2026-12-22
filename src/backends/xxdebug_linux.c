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

#include <xxfclib/io/xx_io.h>

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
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
    int has_pending; /* queued status not reported yet */
    int pending_status;
    int sigstops_expected; /* SIGSTOPs we sent and must swallow */
    int new_thread;        /* clone child: its first stop is a SIGSTOP */
    int stepping;          /* last resumed with PTRACE_SINGLESTEP */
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

static int lx_read_images(lx_state *st, xxdebug_vec *result, int full)
{
    char path[64], line[PATH_MAX + 256];
    xxdebug_vec now;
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
        if (perms[2] != 'x' || (!full && !strcmp(file, st->exe_path)) || lx_has_image(&now, start - offset, file)) continue;
        m = xxdebug_vec_push(&now);
        if (!m || !(m->path = xxdebug_strdup(file))) goto failed;
        m->base = start - offset;
        m->code = start;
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

static int lx_mapping_changed(lx_state *st, pid_t tid)
{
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
    return st->monitor & PTRACE_O_TRACESYSGOOD ? PTRACE_SYSCALL : PTRACE_CONT;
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
    long options = PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | monitor;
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
    st->initial_pending = 0;
    st->exit_pending = 0;
    st->break_requested = 0;
    st->step_tid = 0;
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
    pid = fork();
    if (pid < 0) {
        int error = errno;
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
            if (strchr(path, '/') != NULL) execv(path, (char *const *)argv);
            else execvp(path, (char *const *)argv);
            e = errno;
        }
        if (write(err_pipe[1], &e, sizeof(e)) < 0) { /* nothing to do */
        }
        _exit(127);
    }
    for (int i = 0; i < 3; ++i)
        if (stdio_copy[i] >= 0) close(stdio_copy[i]);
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

static xxdebug_status lx_detach(void *state)
{
    lx_state *st = (lx_state *)state;
    size_t i;

    for (i = 0; i < st->threads.count; ++i) {
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        int sig = t->has_pending && WIFSTOPPED(t->pending_status) && WSTOPSIG(t->pending_status) != SIGSTOP && WSTOPSIG(t->pending_status) != (SIGTRAP | 0x80) && WSTOPSIG(t->pending_status) != SIGTRAP
                      ? WSTOPSIG(t->pending_status)
                      : 0;
        if (t->has_pending && (t->pending_status >> 16) == PTRACE_EVENT_FORK) {
            unsigned long child = 0;
            lx_detach_fork(st, t->tid, &child);
        }
        ptrace(PTRACE_DETACH, t->tid, NULL, (void *)(long)sig);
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
        lx_thread *t = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
        pid_t got;
        if (t->stopped && !t->zombie) continue;
        got = waitpid(t->tid, status, __WALL | WNOHANG);
        if (got == t->tid) return got;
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
            if (lx_tgkill(st->pid, t->tid, SIGSTOP) == 0) ++t->sigstops_expected;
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

static void lx_fill_regs_ip(lx_state *st, pid_t tid, uint64_t *ip)
{
    struct user_regs_struct regs;
    *ip = 0;
    if (ptrace(PTRACE_GETREGS, tid, NULL, &regs) != 0) return;
#if defined(__x86_64__)
    *ip = regs.rip;
#else
    *ip = (uint32_t)regs.eip;
#endif
    (void)st;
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
    if (WSTOPSIG(status) != SIGSTOP || t->sigstops_expected == 0) t->stepping = 0;
    sig = WSTOPSIG(status);
    ptrace_event = status >> 16;

    if (sig == (SIGTRAP | 0x80)) {
        if ((st->monitor & PTRACE_O_TRACESYSGOOD) && lx_mapping_changed(st, tid) && lx_scan_images(st, event)) {
            lx_fill_regs_ip(st, tid, &event->address);
            return 1;
        }
        if (ptrace(lx_cont(st), tid, NULL, NULL) < 0 && errno != ESRCH) return -1;
        t->stopped = 0;
        return 0;
    }
    /* Stop before a joining thread can return and exit the whole process. */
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
        /* Every other thread is gone; the leader now carries the image. */
        size_t i;
        for (i = 0; i < st->threads.count;) {
            lx_thread *other = XXDEBUG_VEC_AT(&st->threads, lx_thread, i);
            if (other->tid != st->pid) xxdebug_vec_remove(&st->threads, i);
            else ++i;
        }
        t = lx_add(st, st->pid);
        if (t != NULL) t->stopped = 1;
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
        memset(&info, 0, sizeof(info));
        have_info = ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) == 0;
        if (have_info && (info.si_code == SI_KERNEL || info.si_code == TRAP_BRKPT)) {
            uint64_t ip;
            lx_fill_regs_ip(st, tid, &ip);
            /* Linux can report a completed syscall step as TRAP_BRKPT.
             * Check the instruction ending at IP before classifying it as
             * ICEBP. Neither F1 nor an INT3 encoding ends in 05 or 80. */
            if (was_stepping && info.si_code == TRAP_BRKPT && ip >= sizeof(long)) {
                unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, tid,
                                                           (void *)(uintptr_t)(ip - sizeof(long)), NULL);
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
            lx_fill_regs_ip(st, tid, &event->address);
            return 1;
        }
        if (!have_info || info.si_code > 0) {
            /* Older kernels: consult DR6 directly. A user-generated
             * SIGTRAP is never a hardware/TF event, even if DR6 is stale. */
            uint64_t dr6 = lx_peek_dr(tid, 6);
            if ((dr6 & UINT64_C(0x400F)) != 0) {
                event->kind = XXDEBUG_EVENT_SINGLE_STEP;
                event->u.step.dr6 = dr6;
                lx_fill_regs_ip(st, tid, &event->address);
                return 1;
            }
        }
        t->deliver_signal = sig;
        lx_exception_from_signal(event, sig, &info);
        lx_fill_regs_ip(st, tid, &event->address);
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
        if (stepping != NULL && !stepping->stopped && stepping->stepping) {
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
                    lx_sleep_ms(idle < 20 ? 0 : 1);
                    ++idle;
                    continue;
                }
            }
        }
        memset(event, 0, sizeof(*event));
        int decoded = lx_decode(st, tid, status, event);
        if (decoded < 0) return os_fail(st);
        if (!decoded && timeout_ms != XXDEBUG_INFINITE && lx_now_ms() - start >= (long)timeout_ms)
            return XXDEBUG_E_TIMEOUT;
        if (decoded) {
            st->event_tid = (pid_t)event->tid;
            if (event->kind != XXDEBUG_EVENT_PROCESS_EXITED) {
                /* A new thread may still be running: THREAD_CREATED keeps
                 * the creator as the stopped reference. */
                lx_stop_others(st, event->kind == XXDEBUG_EVENT_THREAD_CREATED || event->kind == XXDEBUG_EVENT_THREAD_EXITED ? 0 : tid);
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
    if (tid == 0) tid = st->event_tid;
    t = lx_find(st, tid);
    if (mode == XXDEBUG_RESUME_STEP) {
        int sig;
        if (t == NULL) return XXDEBUG_E_NOT_FOUND;
        sig = pass_exception ? t->deliver_signal : 0;
        t->deliver_signal = 0;
        if (t->has_pending) return XXDEBUG_OK; /* reported next */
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
        if (!th->stopped || th->has_pending || th->zombie) continue;
        if (th->tid == tid && pass_exception) sig = th->deliver_signal;
        th->deliver_signal = 0;
        th->stepping = 0;
        if (ptrace(lx_cont(st), th->tid, NULL, (void *)(long)sig) == 0) {
            th->stopped = 0;
        } else if (errno == ESRCH) {
            th->zombie = 1; /* died while stopped; exit status follows */
        } else {
            return os_fail(st);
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
        if (t->new_thread) continue; /* not stopped/usable yet */
        if (tids != NULL && n < capacity) tids[n] = (uint64_t)t->tid;
        ++n;
    }
    *count = n;
    return XXDEBUG_OK;
}

static const xxdebug_backend lx_backend = {XXDEBUG_BACKEND_ABI,
                                           "linux-ptrace",
                                           XXDEBUG_CAP_ATTACH | XXDEBUG_CAP_THREADS | XXDEBUG_CAP_DEBUG_REGS | XXDEBUG_CAP_BREAK_IN | XXDEBUG_CAP_SOFTWARE_ENCODINGS,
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
                                           NULL}; /* MIPS64 set */

const xxdebug_backend *xxdebug_backend_linux(void)
{
    return &lx_backend;
}
