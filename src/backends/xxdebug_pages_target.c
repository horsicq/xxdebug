/* Linux page monitor, built as an explicit static library or an opt-in launch helper. */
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
#ifdef XXDEBUG_AUTO_PAGES
static xxpage_auto channel;
#define box (channel.header)

/* Keep the rollback list on the monitor's own stack. Never use a new
 * request to decide which mappings to restore. */
static int restore_pages(xxpage_plan *active, size_t n)
{
    unsigned left = 0;
    int error = 0;
    for (unsigned i = 0; i < active->count; ++i) {
        if (mprotect((void *)(uintptr_t)active->address[i], n, PROT_READ | PROT_WRITE)) {
            error = errno;
            active->address[left++] = active->address[i];
        }
    }
    active->count = left;
    return error;
}

static int arm_pages(xxpage_plan *active, size_t n)
{
    if (active->count) return EBUSY;
    xxpage_plan request = channel.plan;
    if (!request.count || request.count > XXPAGE_LIMIT) return EINVAL;
    for (unsigned i = 0; i < request.count; ++i) {
        uintptr_t addr = request.address[i];
        unsigned mode = request.mode[i];
        if (!addr || addr % n || addr > UINTPTR_MAX - n ||
            (mode != XXPAGE_WRITE && mode != XXPAGE_ACCESS) ||
            (addr < channel.stack + channel.stack_size && addr + n > channel.stack) ||
            (addr < (uintptr_t)&channel + sizeof(channel) && addr + n > (uintptr_t)&channel)) return EINVAL;
    }
    for (unsigned i = 0; i < request.count; ++i) {
        void *base = (void *)(uintptr_t)request.address[i];
        if (mprotect(base, n, request.mode[i] == XXPAGE_WRITE ? PROT_READ : PROT_NONE)) {
            int error = errno;
            int rollback = restore_pages(active, n);
            return rollback ? rollback : error;
        }
        active->address[active->count++] = request.address[i];
    }
    return 0;
}
#else
static xxpage_message box;
#endif

static void *page_service(void *unused)
{
    (void)unused;
    sigset_t mask;
    sigfillset(&mask);
    sigdelset(&mask, SIGTRAP);
    pthread_sigmask(SIG_SETMASK, &mask, NULL);
    prctl(PR_SET_NAME, XXDEBUG_PAGE_SERVICE);
#ifdef XXDEBUG_AUTO_PAGES
    size_t n = (size_t)sysconf(_SC_PAGESIZE);
    xxpage_plan active = {0};
    pthread_attr_t attr;
    void *stack = NULL;
    size_t length = 0;
    if (!pthread_getattr_np(pthread_self(), &attr)) {
        pthread_attr_getstack(&attr, &stack, &length);
        pthread_attr_destroy(&attr);
    }
    if (!stack || !length) {
        atomic_store(&started, -1);
        return NULL;
    }
    channel.stack = (uintptr_t)stack;
    channel.stack_size = length;
#else
    size_t n = box.length;
    void *base = (void *)(uintptr_t)box.base;
    int restricted = 0;
#endif
    const union sigval info = {.sival_ptr = &box};
    for (;;) {
        if (pthread_sigqueue(pthread_self(), SIGTRAP, info)) break;
        unsigned command = box.command;
        box.command = XXPAGE_QUIT;
        if (command < XXPAGE_RESTORE || command > XXPAGE_ACCESS) break;
#ifdef XXDEBUG_AUTO_PAGES
        box.error = command == XXPAGE_RESTORE ? restore_pages(&active, n) : arm_pages(&active, n);
#else
        int prot = command == XXPAGE_ACCESS ? PROT_NONE : command == XXPAGE_WRITE ? PROT_READ : PROT_READ | PROT_WRITE;
        box.error = mprotect(base, n, prot) == 0 ? 0 : (unsigned)errno;
        if (!box.error) restricted = command != XXPAGE_RESTORE;
#endif
        atomic_store(&started, 2);
    }
#ifdef XXDEBUG_AUTO_PAGES
    (void)restore_pages(&active, n);
#else
    if (restricted) (void)mprotect(base, n, PROT_READ | PROT_WRITE);
#endif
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
    uintptr_t cursor = (uintptr_t)base;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo, hi;
        char flags[5];
        if (sscanf(line, "%llx-%llx %4s", &lo, &hi, flags) == 3 && lo <= cursor && cursor < hi) {
            if (strcmp(flags, "rw-p")) break;
            cursor = hi;
            if (cursor >= (uintptr_t)base + length) { valid = 1; break; }
        }
    }
    fclose(f);
    if (!valid || ((uintptr_t)&box < (uintptr_t)base + length && (uintptr_t)base < (uintptr_t)&box + sizeof box)) return EACCES;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&started, &expected, 1)) return EALREADY;
#ifdef XXDEBUG_AUTO_PAGES
    box.magic = XXDEBUG_AUTO_MAGIC;
#else
    box.magic = XXDEBUG_PAGE_MAGIC;
#endif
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

#ifdef XXDEBUG_AUTO_PAGES
#include <link.h>
#include <stdlib.h>

/* The main executable is the first object. Only offer its private data,
 * excluding loader-protected RELRO and all executable segments. */
static int main_data(struct dl_phdr_info *image, size_t size, void *arg)
{
    (void)size;
    uintptr_t *range = arg;
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    if (!page || page > UINT32_MAX || (page & (page - 1))) return 1;
    uintptr_t relro = 0;
    for (unsigned i = 0; i < image->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = image->dlpi_phdr + i;
        uintptr_t lo = image->dlpi_addr + ph->p_vaddr;
        if (!ph->p_memsz || lo > UINTPTR_MAX - (page - 1) || ph->p_memsz > UINTPTR_MAX - lo - (page - 1)) continue;
        uintptr_t end = lo + ph->p_memsz;
        if (ph->p_type == PT_GNU_RELRO) relro = end & ~(page - 1);
        if (ph->p_type == PT_LOAD && (ph->p_flags & (PF_R | PF_W | PF_X)) == (PF_R | PF_W)) {
            range[0] = lo & ~(page - 1);
            range[1] = (end + page - 1) & ~(page - 1);
        }
    }
    if (relro > range[0] && relro <= range[1]) range[0] = relro;
    return 1;
}

__attribute__((constructor)) static void start_page_monitor(void)
{
    /* Launch-only instrumentation. Never pass the helper on to a child exec. */
    const char *path = getenv("LD_PRELOAD");
    const char *name = path ? strrchr(path, '/') : NULL;
    if (!name || strcmp(name, "/libxxdebug_autopages.so") || unsetenv("LD_PRELOAD")) return;
    uintptr_t range[2] = {0};
    dl_iterate_phdr(main_data, range);
    if (range[0] && range[1] > range[0])
        (void)xxdebug_register_pages((void *)range[0], range[1] - range[0]);
}
#endif
