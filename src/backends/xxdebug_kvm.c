/* KVM backend for CXDebugger real-mode COM and MZ fixtures.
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

enum { COM_RAM = 65536, MZ_RAM = 128 * 1024, ENTRY = 0x100, MAX_IMAGE = 192, PSP = 0x814, LOAD = PSP + 16 };
/* MOV AX,7; MOV BX,5; ADD AX,BX; PUSH AX; POP CX; INT 20h */
static const unsigned char sum[] = {0xb8,7,0,0xbb,5,0,0x01,0xd8,0x50,0x59,0xcd,0x20};
/* MOV AX,FFFF; INC AX; PUSHF; POP DX; MOV BX,42; INT 20h */
static const unsigned char flags[] = {0xb8,0xff,0xff,0x40,0x9c,0x5a,0xbb,42,0,0xcd,0x20};

/* Only the known relocation-free MZ fixtures. Check the entire header,
 * zero padding, register initializers and instruction bytes. Never infer
 * permission from a filename, an MZ signature or an exit instruction. */
static unsigned mz_word(const unsigned char *p) { return p[0] | ((unsigned)p[1] << 8); }

static int test_mz(const unsigned char *p, size_t n)
{
    if (n <= 64 || n > MAX_IMAGE) return 0;
    unsigned ss, sp, cs = 0, ip = 0, extra = 0x1100;
    const unsigned char *code;
    size_t length;
    if (n == 74) {
        static const unsigned char call[] = {0xe8, 4, 0, 0xb4, 0x4c, 0xcd, 0x21, 0xb0, 0x25, 0xc3};
        ss = 16;
        sp = 512;
        extra = 0x100;
        code = call;
        length = sizeof(call);
    } else {
        /* All remaining tests load their fixture number into AL on exit. */
        static const unsigned char end[] = {0x4c, 0xcd, 0x21};
        if (p[n - 5] != 0xb8 || memcmp(p + n - 3, end, sizeof(end))) return 0;
        unsigned id = p[n - 4];
        if (mz_word(p + 14) == 48) {
            static const unsigned short tops[] = {0xfffe, 0xfffd, 0x200, 0x301, 0xfffc, 0x3fe, 0x420, 0x201};
            static const unsigned char boundary[] = {0xb8, 0xff, 0x7f, 0x05, 1, 0, 0x50, 0x9c, 0x59, 0x5b, 0x2d, 1, 0};
            if (id < 20 || id > 27) return 0;
            cs = 3;
            ip = id - 19;
            ss = 48;
            sp = tops[id - 20];
            code = boundary;
            length = sizeof(boundary);
        } else {
            if (!id || id > 48) return 0;
            unsigned index = id - 1, group = index % 24 / 8;
            static const unsigned short stacks[] = {0x20, 0x24, 0x40};
            static const unsigned short tops[] = {512, 1024, 0xfffe};
            ss = stacks[group];
            sp = tops[group];
            if (index >= 24) {
                cs = index % 4 + 1;
                ip = 7 + index % 11;
            }
            size_t start = 64 + cs * 16 + ip;
            if (n < start + 21 + 5) return 0;
            const unsigned char *q = p + start;
            for (unsigned r = 0; r < 8; ++r) {
                if (r == 4) continue;
                if (*q != 0xb8 + r || mz_word(q + 1) != ((id * 0x101 + r * 0x2135) & 0xffff)) return 0;
                q += 3;
            }
            /* Register order, calls, carry, loop, segment transfers,
             * flags, byte operations, PUSHA/POPA and nested calls. */
            static const struct {
                unsigned length;
                unsigned char bytes[18];
            } bodies[] = {{14, {0x50, 0x51, 0x53, 0x57, 0x56, 0x55, 0x52, 0x58, 0x59, 0x5b, 0x5f, 0x5e, 0x5d, 0x5a}},
                          {12, {0xe8, 2, 0, 0xeb, 7, 0x55, 0x89, 0xe5, 0x56, 0x5a, 0x5d, 0xc3}},
                          {11, {0xb8, 0xff, 0xff, 5, 1, 0, 0x9c, 0x5b, 0x15, 0, 0}},
                          {7, {0xb9, 3, 0, 0x51, 0x5a, 0xe2, 0xfc}},
                          {8, {0x1e, 0x5e, 6, 0x5f, 0x0e, 0x58, 0x16, 0x5a}},
                          {7, {0xf9, 0xfd, 0x9c, 0xf8, 0xfc, 0x9d, 0xfc}},
                          {7, {0xb4, 0xfe, 0xb0, 0x80, 0x93, 0x53, 0x5f}},
                          {8, {0x60, 0xbb, 0, 0, 0xbd, 0, 0, 0x61}},
                          {18, {0xe8, 2, 0, 0xeb, 13, 0x55, 0x89, 0xe5, 0x56, 0xe8, 3, 0, 0x5a, 0x5d, 0xc3, 0x57, 0x58, 0xc3}}};
            unsigned kind = index % 8;
            if (kind == 1 && index >= 24) kind = 8;
            if (n != start + 21 + bodies[kind].length + 5) return 0;
            for (unsigned i = 0; i < bodies[kind].length; ++i) {
                unsigned expected = bodies[kind].bytes[i];
                if (kind == 3 && i == 1) expected += group;
                if (q[i] != expected) return 0;
            }
            code = NULL;
            length = 0;
        }
    }
    const unsigned char header[64] = {'M', 'Z', n, 0,        1,       0, 0, 0,  4, 0,  extra & 255, extra >> 8, 255,
                                      255, ss,  0, sp & 255, sp >> 8, 0, 0, ip, 0, cs, 0,           64};
    size_t start = 64 + cs * 16 + ip;
    if (start > n || memcmp(p, header, sizeof(header))) return 0;
    for (size_t i = 64; i < start; ++i)
        if (p[i]) return 0;
    return !code || (n == start + length + (n == 74 ? 0 : 5) && !memcmp(p + start, code, length));
}

int xxdebug_kvm_test_image(const void *data, size_t size)
{
    return data && ((size == sizeof(sum) && !memcmp(data, sum, size)) ||
                    (size == sizeof(flags) && !memcmp(data, flags, size)) || test_mz(data, size));
}

typedef struct {
    xxdebug *owner;
    int vm, cpu;
    unsigned char *ram;
    struct kvm_run *run;
    size_t run_size, size, ram_size;
    unsigned base, entry, cs, ss, ds, ip, sp;
    struct kvm_regs regs;
    uint32_t points[MAX_IMAGE], hit_id;
    uint64_t skip_pc;
    xxdebug_event_kind pending;
    int exit_code;
    char *path;
} guest;

static void release(guest *g)
{
    if (g->run) munmap(g->run, g->run_size);
    if (g->cpu >= 0) close(g->cpu);
    if (g->vm >= 0) close(g->vm);
    if (g->ram) munmap(g->ram, g->ram_size);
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

static int arm_step(guest *g)
{
    struct kvm_guest_debug debug = {.control = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP};
    return ioctl(g->cpu, KVM_SET_GUEST_DEBUG, &debug) == 0;
}

static int init_cpu(guest *g, int kvm)
{
    g->vm = ioctl(kvm, KVM_CREATE_VM, 0UL);
    if (g->vm < 0) return 0;
    if (ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_SET_TSS_ADDR) > 0 &&
        ioctl(g->vm, KVM_SET_TSS_ADDR, 0xfffbd000UL) < 0) return 0;
    void *ram = mmap(NULL, g->ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ram == MAP_FAILED) return 0;
    g->ram = ram;
    struct kvm_userspace_memory_region slot = {.memory_size = g->ram_size, .userspace_addr = (uintptr_t)ram};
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
    s.cs.selector = g->cs;
    s.cs.base = g->cs * 16;
    s.ss.selector = g->ss;
    s.ss.base = g->ss * 16;
    s.ds.selector = s.es.selector = g->ds;
    s.ds.base = s.es.base = g->ds * 16;
    if (ioctl(g->cpu, KVM_SET_SREGS, &s) < 0) return 0;
    g->regs = (struct kvm_regs){.rip = g->ip, .rsp = g->sp, .rflags = 0x202};
    if (ioctl(g->cpu, KVM_SET_REGS, &g->regs) < 0) return 0;
    return arm_step(g);
}

/* The core retains user breakpoints across launches. A new VM has a
 * fresh address index, so restore only enabled points in this image. */
static xxdebug_status restore_points(guest *g)
{
    size_t count = 0;
    xxdebug_status status = xxdebug_list_breakpoints(g->owner, NULL, 0, &count);
    if (status != XXDEBUG_OK || !count) return status;
    xxdebug_breakpoint *points = calloc(count, sizeof(*points));
    if (!points) return XXDEBUG_E_OUT_OF_MEMORY;
    status = xxdebug_list_breakpoints(g->owner, points, count, &count);
    if (status == XXDEBUG_OK) {
        for (size_t i = 0; i < count; ++i) {
            const xxdebug_breakpoint *bp = &points[i];
            if (bp->enabled && bp->type == XXDEBUG_BP_SOFTWARE && bp->address >= g->entry && bp->address < g->base + g->size)
                g->points[bp->address - g->base] = bp->id;
        }
    }
    free(points);
    return status;
}

static xxdebug_status launch(void *state, const xxdebug_launch_options *opts)
{
    guest *g = state;
    release(g);
    if (opts->format != XXDEBUG_FORMAT_AUTO && opts->format != XXDEBUG_FORMAT_COM &&
        opts->format != XXDEBUG_FORMAT_MZ && opts->format != XXDEBUG_FORMAT_DOS_EXE) return XXDEBUG_E_UNSUPPORTED;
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
    int mz = image[0] == 'M';
    if ((mz && opts->format == XXDEBUG_FORMAT_COM) ||
        (!mz && (opts->format == XXDEBUG_FORMAT_MZ || opts->format == XXDEBUG_FORMAT_DOS_EXE)))
        return XXDEBUG_E_BAD_IMAGE;
    /* Validated MZ fixtures have four header paragraphs and no relocations.
     * Match xxemul's empty-command-line PSP and load segment. */
    g->ram_size = mz ? MZ_RAM : COM_RAM;
    g->base = mz ? LOAD * 16 : ENTRY;
    g->size = (size_t)n - (mz ? 64 : 0);
    g->ds = mz ? PSP : 0;
    g->cs = mz ? LOAD + mz_word(image + 22) : 0;
    g->ss = mz ? LOAD + mz_word(image + 14) : 0;
    g->ip = mz ? mz_word(image + 20) : ENTRY;
    g->sp = mz ? mz_word(image + 16) : 0xfffe;
    g->entry = g->cs * 16 + g->ip;
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) return os_error(g);
    xxdebug_status result = XXDEBUG_OK;
    if (ioctl(kvm, KVM_GET_API_VERSION, 0UL) != KVM_API_VERSION ||
        ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_SET_GUEST_DEBUG) <= 0) result = XXDEBUG_E_UNSUPPORTED;
    else if (!init_cpu(g, kvm)) result = os_error(g);
    close(kvm);
    if (result == XXDEBUG_OK && !(g->path = strdup(opts->path))) result = XXDEBUG_E_OUT_OF_MEMORY;
    if (result != XXDEBUG_OK) { release(g); return result; }
    memcpy(g->ram + g->base, image + (mz ? 64 : 0), g->size);
    result = restore_points(g);
    if (result != XXDEBUG_OK) { release(g); return result; }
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
    /* The longest fixture takes fewer than 64 steps, including loops. */
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t pc = g->cs * 16 + g->regs.rip;
        if (pc < g->entry || pc >= g->base + g->size) return XXDEBUG_E_STATE;
        uint32_t id = g->points[pc - g->base];
        /* Like xxemul, resume past the reported instruction even if the
         * user replaced its breakpoint while stopped. */
        if (id && pc != g->skip_pc) {
            g->skip_pc = pc;
            g->hit_id = id;
            g->pending = XXDEBUG_EVENT_BREAKPOINT;
            return XXDEBUG_OK;
        }
        g->skip_pc = 0;
        /* Only the fixtures' DOS exit services are modeled. */
        if (g->ram[pc] == 0xcd) {
            if (g->ram[pc+1] == 0x20) return terminate(g, 0);
            if (g->ram[pc+1] == 0x21 && (g->regs.rax & 0xff00) == 0x4c00)
                return terminate(g, g->regs.rax & 0xff);
            return XXDEBUG_E_UNSUPPORTED;
        }
        if (ioctl(g->cpu, KVM_RUN, 0UL) < 0) return os_error(g);
        if (g->run->exit_reason != KVM_EXIT_DEBUG || g->run->debug.arch.exception != 1) return XXDEBUG_E_STATE;
        if (ioctl(g->cpu, KVM_GET_REGS, &g->regs) < 0) return os_error(g);
        uint64_t next = g->cs * 16 + g->regs.rip;
        if (next < g->entry || next >= g->base + g->size) return XXDEBUG_E_STATE;
        /* KVM single stepping can inject TF into the saved PUSHF image.
         * No fixture sets TF. Restore the architectural flags word. */
        uint64_t top = g->ss * 16 + g->regs.rsp;
        if (g->ram[pc] == 0x9c && top < g->ram_size - 1) g->ram[top + 1] &= (unsigned char)~1u;
        /* POPF restores the fixture's flags, including a cleared TF.
         * Re-arm host stepping before the following instruction. */
        if (g->ram[pc] == 0x9d && !arm_step(g)) return os_error(g);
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
    *event = (xxdebug_event){.kind = g->pending, .pid = 1, .tid = 1, .address = g->cs * 16 + g->regs.rip};
    g->pending = 0;
    if (event->kind == XXDEBUG_EVENT_PROCESS_CREATED) {
        event->u.module.base = g->base;
        event->u.module.entry = g->entry;
        event->u.module.size = g->size;
        event->u.module.mode = XXDEBUG_MODE_X86_16;
        event->u.module.path = g->path;
    } else if (event->kind == XXDEBUG_EVENT_BREAKPOINT) {
        event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
        event->u.breakpoint.id = g->hit_id;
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
    if (!g->ram || address >= g->ram_size) return XXDEBUG_E_ACCESS;
    *done = size > g->ram_size - address ? g->ram_size - address : size;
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
    *out = (xxdebug_x86_regs){.mode = XXDEBUG_MODE_X86_16, .pc = g->cs * 16 + g->regs.rip, .ip = g->regs.rip,
                              .flags = g->regs.rflags & ~XXDEBUG_X86_FLAG_TF};
    out->gpr[XXDEBUG_X86_RAX] = g->regs.rax;
    out->gpr[XXDEBUG_X86_RBX] = g->regs.rbx;
    out->gpr[XXDEBUG_X86_RCX] = g->regs.rcx;
    out->gpr[XXDEBUG_X86_RDX] = g->regs.rdx;
    out->gpr[XXDEBUG_X86_RSP] = g->regs.rsp;
    out->gpr[XXDEBUG_X86_RBP] = g->regs.rbp;
    out->gpr[XXDEBUG_X86_RSI] = g->regs.rsi;
    out->gpr[XXDEBUG_X86_RDI] = g->regs.rdi;
    out->seg[XXDEBUG_X86_CS] = g->cs;
    out->seg[XXDEBUG_X86_SS] = g->ss;
    out->seg[XXDEBUG_X86_DS] = out->seg[XXDEBUG_X86_ES] = g->ds;
    for (unsigned i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i) out->seg_base[i] = out->seg[i] * 16;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_kvm_fxsave(void *state, uint64_t tid, uint8_t bytes[512])
{
    guest *g = state;
    if (tid > 1) return XXDEBUG_E_NOT_FOUND;
#ifdef KVM_GET_XSAVE
    /* The legacy KVM_GET_FPU ioctl can omit MXCSR. XSAVE starts with
     * the 512-byte FXSAVE image consumed by the register view. */
    struct kvm_xsave xsave = {0};
    if (ioctl(g->cpu, KVM_GET_XSAVE, &xsave) < 0) return os_error(g);
    memcpy(bytes, xsave.region, 512);
#else
    (void)g; (void)bytes;
    return XXDEBUG_E_UNSUPPORTED;
#endif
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
    if (!g->ram || bp->type != XXDEBUG_BP_SOFTWARE || bp->address < g->entry || bp->address >= g->base + g->size)
        return XXDEBUG_E_UNSUPPORTED;
    g->points[bp->address - g->base] = bp->id;
    return XXDEBUG_OK;
}

static xxdebug_status remove_point(void *state, const xxdebug_breakpoint *bp)
{
    guest *g = state;
    if (bp->address >= g->base && bp->address - g->base < MAX_IMAGE && g->points[bp->address - g->base] == bp->id)
        g->points[bp->address - g->base] = 0;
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
xxdebug_status xxdebug_kvm_fxsave(void *state, uint64_t tid, uint8_t bytes[512])
{
    (void)state; (void)tid; (void)bytes;
    return XXDEBUG_E_UNSUPPORTED;
}
int xxdebug_kvm_test_image(const void *data, size_t size) { (void)data; (void)size; return 0; }
#endif
