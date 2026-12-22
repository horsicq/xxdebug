/* Optional cooperative target library. No debugger runtime dependencies. */
#define _GNU_SOURCE
#include "xxdebug/xxdebug_pages.h"
#include "xxdebug_pages_protocol.h"
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

static atomic_int started;
static xxpage_message box;

static void *page_service(void *unused)
{
    (void)unused;
    sigset_t mask;
    sigfillset(&mask);
    sigdelset(&mask, SIGTRAP);
    pthread_sigmask(SIG_SETMASK, &mask, NULL);
    prctl(PR_SET_NAME, XXDEBUG_PAGE_SERVICE);
    /* Commands only restrict this allocation, never grant new permissions.
     * Command zero also lets an ordinary detach release this thread. */
    const size_t n = box.length;
    void *base = (void *)(uintptr_t)box.base;
    const union sigval info = {.sival_ptr = &box};
    int restricted = 0;
    for (;;) {
        if (pthread_sigqueue(pthread_self(), SIGTRAP, info)) break;
        unsigned command = box.command;
        box.command = XXPAGE_QUIT;
        if (command < XXPAGE_RESTORE || command > XXPAGE_ACCESS) break;
        int prot = command == XXPAGE_ACCESS ? PROT_NONE : command == XXPAGE_WRITE ? PROT_READ : PROT_READ | PROT_WRITE;
        box.error = mprotect(base, n, prot) == 0 ? 0 : (unsigned)errno;
        if (!box.error) restricted = command != XXPAGE_RESTORE;
        atomic_store(&started, 2);
    }
    if (restricted) (void)mprotect(base, n, PROT_READ | PROT_WRITE);
    atomic_store(&started, -1);
    return NULL;
}

int xxdebug_register_pages(void *base, size_t length)
{
    long page = sysconf(_SC_PAGESIZE);
    if (!base || page <= 0 || !length || (uintptr_t)base % page || length % page || length > UINTPTR_MAX - (uintptr_t)base)
        return EINVAL;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return errno;
    int traced = 0;
    char line[256];
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "TracerPid: %d", &traced) == 1) break;
    fclose(f);
    if (!traced) return ENOTCONN;
    /* Do not offer a shared, read-only or executable mapping. */
    f = fopen("/proc/self/maps", "r");
    if (!f) return errno;
    int valid = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo, hi;
        char flags[5];
        if (sscanf(line, "%llx-%llx %4s", &lo, &hi, flags) == 3 && lo <= (uintptr_t)base && hi >= (uintptr_t)base + length) {
            valid = !strcmp(flags, "rw-p");
            break;
        }
    }
    fclose(f);
    if (!valid || ((uintptr_t)&box < (uintptr_t)base + length && (uintptr_t)base < (uintptr_t)&box + sizeof box)) return EACCES;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&started, &expected, 1)) return EALREADY;
    box.magic = XXDEBUG_PAGE_MAGIC;
    box.base = (uintptr_t)base;
    box.length = length;
    pthread_t thread;
    int err = pthread_create(&thread, NULL, page_service, NULL);
    if (err) {
        atomic_store(&started, 0);
        return err;
    }
    pthread_detach(thread);
    while (atomic_load(&started) == 1) usleep(1000);
    return atomic_load(&started) == 2 ? 0 : ENOTCONN;
}
