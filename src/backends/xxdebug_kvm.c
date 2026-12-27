/* KVM backend for the two CXDebugger real-mode arithmetic fixtures.
 * No disk, device emulation, host process access, or mutable guest code. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../xxdebug_internal.h"

#if defined(__linux__) && defined(__x86_64__) && defined(__has_include)
#if __has_include(<linux/kvm.h>)
#define XXDEBUG_BUILD_KVM_GUEST
#endif
#endif

#ifdef XXDEBUG_BUILD_KVM_GUEST
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

enum { RAM = 65536, ENTRY = 0x100, MAX_IMAGE = 32 };
/* MOV AX,7; MOV BX,5; ADD AX,BX; PUSH AX; POP CX; INT 20h */
static const unsigned char sum[] = {0xb8,7,0,0xbb,5,0,0x01,0xd8,0x50,0x59,0xcd,0x20};
/* MOV AX,FFFF; INC AX; PUSHF; POP DX; MOV BX,42; INT 20h */
static const unsigned char flags[] = {0xb8,0xff,0xff,0x40,0x9c,0x5a,0xbb,42,0,0xcd,0x20};

int xxdebug_kvm_test_image(const void *data, size_t size)
{
    return data && ((size == sizeof(sum) && !memcmp(data, sum, size)) ||
                    (size == sizeof(flags) && !memcmp(data, flags, size)));
}

typedef struct {
    xxdebug *owner;
    int vm, cpu;
    unsigned char *ram;
    struct kvm_run *run;
    size_t run_size, size;
    struct kvm_regs regs;
    uint32_t points[MAX_IMAGE], skip;
    xxdebug_event_kind pending;
    int exit_code;
    char *path;
} guest;

static void release(guest *g)
{
    if (g->run) munmap(g->run, g->run_size);
    if (g->cpu >= 0) close(g->cpu);
    if (g->vm >= 0) close(g->vm);
    if (g->ram) munmap(g->ram, RAM);
    free(g->path);
    xxdebug *owner = g->owner;
    *g = (guest){.owner = owner, .vm = -1, .cpu = -1};
}

static xxdebug_status create(void **out, xxdebug *owner)
{
    guest *g = calloc(1, sizeof(*g));
    if (!g) return XXDEBUG_E_OUT_OF_MEMORY;
    g->owner = owner;
    g->vm = g->cpu = -1;
    *out = g;
    return XXDEBUG_OK;
}

static void destroy(void *state)
{
    release(state);
    free(state);
}

static xxdebug_status os_error(guest *g)
{
    xxdebug_backend_set_os_error(g->owner, errno);
    return XXDEBUG_E_OS;
}

static int init_cpu(guest *g, int kvm)
{
    g->vm = ioctl(kvm, KVM_CREATE_VM, 0UL);
    if (g->vm < 0) return 0;
    if (ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_SET_TSS_ADDR) > 0 &&
        ioctl(g->vm, KVM_SET_TSS_ADDR, 0xfffbd000UL) < 0) return 0;
    void *ram = mmap(NULL, RAM, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ram == MAP_FAILED) return 0;
    g->ram = ram;
    struct kvm_userspace_memory_region slot = {.memory_size = RAM, .userspace_addr = (uintptr_t)ram};
    if (ioctl(g->vm, KVM_SET_USER_MEMORY_REGION, &slot) < 0) return 0;
    g->cpu = ioctl(g->vm, KVM_CREATE_VCPU, 0UL);
    if (g->cpu < 0) return 0;
    int size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0UL);
    if (size < 0) return 0;
    if ((size_t)size < sizeof(struct kvm_run)) { errno = EINVAL; return 0; }
    void *run = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, g->cpu, 0);
    if (run == MAP_FAILED) return 0;
    g->run = run;
    g->run_size = (size_t)size;
    struct kvm_sregs s;
    if (ioctl(g->cpu, KVM_GET_SREGS, &s) < 0) return 0;
    s.cs.base = 0;
    s.cs.selector = 0;
    if (ioctl(g->cpu, KVM_SET_SREGS, &s) < 0) return 0;
    g->regs = (struct kvm_regs){.rip = ENTRY, .rsp = 0xfffe, .rflags = 0x202};
    if (ioctl(g->cpu, KVM_SET_REGS, &g->regs) < 0) return 0;
    struct kvm_guest_debug debug = {.control = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP};
    return ioctl(g->cpu, KVM_SET_GUEST_DEBUG, &debug) == 0;
}

static xxdebug_status launch(void *state, const xxdebug_launch_options *opts)
{
    guest *g = state;
    release(g);
    if (opts->format != XXDEBUG_FORMAT_AUTO && opts->format != XXDEBUG_FORMAT_COM) return XXDEBUG_E_UNSUPPORTED;
    if (opts->argc > 1) return XXDEBUG_E_NO_COMMAND_LINE;
    unsigned char image[MAX_IMAGE + 1];
    int fd = open(opts->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return os_error(g);
    struct stat st;
    ssize_t n = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= MAX_IMAGE)
        n = read(fd, image, sizeof(image));
    close(fd);
    if (n <= 0 || n != st.st_size || !xxdebug_kvm_test_image(image, (size_t)n)) return XXDEBUG_E_BAD_IMAGE;
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) return os_error(g);
    xxdebug_status result = XXDEBUG_OK;
    if (ioctl(kvm, KVM_GET_API_VERSION, 0UL) != KVM_API_VERSION ||
        ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_SET_GUEST_DEBUG) <= 0) result = XXDEBUG_E_UNSUPPORTED;
    else if (!init_cpu(g, kvm)) result = os_error(g);
    close(kvm);
    if (result == XXDEBUG_OK && !(g->path = strdup(opts->path))) result = XXDEBUG_E_OUT_OF_MEMORY;
    if (result != XXDEBUG_OK) { release(g); return result; }
    memcpy(g->ram + ENTRY, image, (size_t)n);
    g->size = (size_t)n;
    g->pending = XXDEBUG_EVENT_PROCESS_CREATED;
    return XXDEBUG_OK;
}

static xxdebug_status terminate(void *state, int code)
{
    guest *g = state;
    g->exit_code = code;
    g->pending = XXDEBUG_EVENT_PROCESS_EXITED;
    return XXDEBUG_OK;
}

static xxdebug_status resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass)
{
    guest *g = state;
    (void)pass;
    if (tid > 1 || mode > XXDEBUG_RESUME_STEP) return XXDEBUG_E_INVALID_ARGUMENT;
    /* Both fixtures are straight-line. The final INT 20h denotes completion.
     * Each KVM_RUN executes just one instruction, including during Run. */
    for (size_t i = 0; i < g->size; ++i) {
        uint64_t pc = g->regs.rip;
        if (pc < ENTRY || pc > ENTRY + g->size - 2) return XXDEBUG_E_STATE;
        uint32_t id = g->points[pc - ENTRY];
        if (id && id != g->skip) {
            g->skip = id;
            g->pending = XXDEBUG_EVENT_BREAKPOINT;
            return XXDEBUG_OK;
        }
        g->skip = 0;
        if (pc == ENTRY + g->size - 2) return terminate(g, 0);
        if (ioctl(g->cpu, KVM_RUN, 0UL) < 0) return os_error(g);
        if (g->run->exit_reason != KVM_EXIT_DEBUG || g->run->debug.arch.exception != 1) return XXDEBUG_E_STATE;
        if (ioctl(g->cpu, KVM_GET_REGS, &g->regs) < 0) return os_error(g);
        if (g->regs.rip <= pc || g->regs.rip > ENTRY + g->size - 2) return XXDEBUG_E_STATE;
        /* KVM single stepping can inject TF into the saved PUSHF image.
         * Neither fixture sets TF. Restore the architectural flags word. */
        if (g->ram[pc] == 0x9c && g->regs.rsp < RAM - 1) g->ram[g->regs.rsp + 1] &= (unsigned char)~1u;
        if (mode == XXDEBUG_RESUME_STEP) {
            g->pending = XXDEBUG_EVENT_SINGLE_STEP;
            return XXDEBUG_OK;
        }
    }
    return XXDEBUG_E_STATE;
}

static xxdebug_status wait_event(void *state, xxdebug_event *event, uint32_t timeout)
{
    guest *g = state;
    (void)timeout;
    if (!g->pending) return XXDEBUG_E_TIMEOUT;
    *event = (xxdebug_event){.kind = g->pending, .pid = 1, .tid = 1, .address = g->regs.rip};
    g->pending = 0;
    if (event->kind == XXDEBUG_EVENT_PROCESS_CREATED) {
        event->u.module.base = event->u.module.entry = ENTRY;
        event->u.module.size = g->size;
        event->u.module.mode = XXDEBUG_MODE_X86_16;
        event->u.module.path = g->path;
    } else if (event->kind == XXDEBUG_EVENT_BREAKPOINT) {
        event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
        event->u.breakpoint.id = g->skip;
    } else if (event->kind == XXDEBUG_EVENT_PROCESS_EXITED) {
        event->u.exit.exit_code = g->exit_code;
        release(g);
    }
    return XXDEBUG_OK;
}

static xxdebug_status read_memory(void *state, uint64_t address, void *dst, size_t size, size_t *done)
{
    guest *g = state;
    *done = 0;
    if (!g->ram || address >= RAM) return XXDEBUG_E_ACCESS;
    *done = size > RAM - address ? RAM - address : size;
    if (*done) memcpy(dst, g->ram + address, *done);
    return *done == size ? XXDEBUG_OK : XXDEBUG_E_ACCESS;
}

static xxdebug_status write_memory(void *state, uint64_t addr, const void *data, size_t size, size_t *done)
{
    (void)state; (void)addr; (void)data; (void)size;
    *done = 0;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status regs(void *state, uint64_t tid, xxdebug_x86_regs *out)
{
    guest *g = state;
    if (tid > 1) return XXDEBUG_E_NOT_FOUND;
    *out = (xxdebug_x86_regs){.mode = XXDEBUG_MODE_X86_16, .pc = g->regs.rip, .ip = g->regs.rip,
                              .flags = g->regs.rflags & ~XXDEBUG_X86_FLAG_TF};
    out->gpr[XXDEBUG_X86_RAX] = g->regs.rax;
    out->gpr[XXDEBUG_X86_RBX] = g->regs.rbx;
    out->gpr[XXDEBUG_X86_RCX] = g->regs.rcx;
    out->gpr[XXDEBUG_X86_RDX] = g->regs.rdx;
    out->gpr[XXDEBUG_X86_RSP] = g->regs.rsp;
    return XXDEBUG_OK;
}

static xxdebug_status set_regs(void *state, uint64_t tid, const xxdebug_x86_regs *in)
{
    (void)state; (void)tid; (void)in;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status threads(void *state, uint64_t *ids, size_t capacity, size_t *count)
{
    (void)state;
    *count = 1;
    if (capacity && ids) ids[0] = 1;
    return XXDEBUG_OK;
}

static xxdebug_status add_point(void *state, const xxdebug_breakpoint *bp)
{
    guest *g = state;
    if (!g->ram || bp->type != XXDEBUG_BP_SOFTWARE || bp->address < ENTRY || bp->address >= ENTRY + g->size - 1)
        return XXDEBUG_E_UNSUPPORTED;
    g->points[bp->address - ENTRY] = bp->id;
    return XXDEBUG_OK;
}

static xxdebug_status remove_point(void *state, const xxdebug_breakpoint *bp)
{
    guest *g = state;
    if (bp->address >= ENTRY && bp->address - ENTRY < MAX_IMAGE && g->points[bp->address - ENTRY] == bp->id)
        g->points[bp->address - ENTRY] = 0;
    return XXDEBUG_OK;
}

const xxdebug_backend *xxdebug_backend_kvm(void)
{
    static const xxdebug_backend backend = {
        .abi = XXDEBUG_BACKEND_ABI, .name = "KVM (x86 test)", .caps = XXDEBUG_CAP_EMULATED | XXDEBUG_CAP_OWN_BREAKPOINTS,
        .open = create, .close = destroy, .launch = launch, .terminate = terminate, .wait_event = wait_event,
        .resume = resume, .read_memory = read_memory, .write_memory = write_memory, .get_regs = regs, .set_regs = set_regs,
        .list_threads = threads, .set_breakpoint = add_point, .remove_breakpoint = remove_point
    };
    return &backend;
}
#else
const xxdebug_backend *xxdebug_backend_kvm(void) { return NULL; }
int xxdebug_kvm_test_image(const void *data, size_t size) { (void)data; (void)size; return 0; }
#endif
