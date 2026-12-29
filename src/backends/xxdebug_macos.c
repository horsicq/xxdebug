/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Native Apple Silicon debugger. Mach owns the all-stop state; ptrace is
 * used only for BSD signal delivery and tracing, never for ARM registers.
 *
 * The exception message layout below is the public mach/mach_exc.defs
 * EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES wire ABI (MIG subsystem 2405).
 * Keeping this small decoder here avoids generated global MIG callbacks,
 * which would prevent independent debugger instances in one application.
 * References: Apple's installed Mach SDK; LLVM debugserver's MachException,
 * MachVMMemory and DNBArchImplARM64 implementations for kernel API contracts.
 */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include "../xxdebug_internal.h"

#if defined(__APPLE__) && defined(__arm64__)

#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach/arm/exception.h>
#include <mach/arm/thread_status.h>
#include <mach/exc.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/mig_errors.h>
#include <mach/ndr.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define MAC_EXCEPTION_MASK (EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_ARITHMETIC | EXC_MASK_SOFTWARE | EXC_MASK_BREAKPOINT)
#define MAC_BRK UINT32_C(0xd4200000)
#define MAC_STEP_BIT UINT64_C(1)
#define MAC_MAX_MESSAGE 16384u
#define MAC_POLL_MS 20u

#pragma pack(push, 4)
typedef struct mac_exception_message {
    mach_msg_header_t head;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t thread;
    mach_msg_port_descriptor_t task;
    NDR_record_t ndr;
    exception_type_t exception;
    mach_msg_type_number_t code_count;
    int64_t code[2];
} mac_exception_message;

typedef struct mac_exception_reply {
    mach_msg_header_t head;
    NDR_record_t ndr;
    kern_return_t result;
} mac_exception_reply;
#pragma pack(pop)

_Static_assert(offsetof(mac_exception_message, code) == 68, "Mach exception code wire offset");
_Static_assert(sizeof(mac_exception_message) == 84, "Mach exception request wire size");
_Static_assert(sizeof(mac_exception_reply) == 36, "Mach exception reply wire size");

typedef struct mac_thread {
    uint64_t id;
    mach_port_t port;
    int held; /* Exactly one thread_suspend owned by us during stepping. */
    int seen;
} mac_thread;

typedef struct mac_breakpoint {
    uint32_t id;
    uint64_t address;
    uint32_t saved;
    int armed;
} mac_breakpoint;

typedef struct mac_pending {
    mac_exception_message message;
    uint64_t tid;
    int debugger_trap;
} mac_pending;

typedef struct mac_state {
    xxdebug *owner;
    pid_t pid;
    mach_port_t task;
    mach_port_t exception_port;
    exception_mask_t saved_masks[EXC_TYPES_COUNT];
    mach_port_t saved_ports[EXC_TYPES_COUNT];
    exception_behavior_t saved_behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t saved_flavors[EXC_TYPES_COUNT];
    mach_msg_type_number_t saved_count;
    int ports_installed;
    int launched;
    int traced;
    int suspended; /* One task_suspend owned by us, never external counts. */
    int stopped;
    int exited;
    int initial_pending;
    int attach_stop_pending;
    int exec_pending;
    int kq;
    atomic_int break_requested;
    xxdebug_vec threads;
    xxdebug_vec breakpoints;
    xxdebug_vec pending;
    xxdebug_vec step_queue; /* Stable thread IDs whose BRK needs step-over. */
    int current_valid;
    mac_pending current;
    uint64_t event_tid;
    uint64_t step_tid;
    uint32_t step_bp_id;
    int internal_step;
    int user_step;
    uint64_t step_debug_original;
    int step_debug_valid;
    mach_vm_address_t repair_address;
    mach_vm_size_t repair_size;
    vm_prot_t repair_protection;
    mach_vm_address_t repair_cache_address;
    mach_vm_size_t repair_cache_size;
    vm_size_t page_size;
    xxdebug_mode mode;
    uint64_t base;
    uint64_t entry;
    uint64_t image_size;
    char path[PROC_PIDPATHINFO_MAXSIZE];
} mac_state;

static xxdebug_status mac_error(mac_state *st, uint32_t code)
{
    xxdebug_backend_set_os_error(st->owner, code);
    return XXDEBUG_E_OS;
}

static xxdebug_status mac_kern(mac_state *st, kern_return_t kr)
{
    if (kr == KERN_SUCCESS) return XXDEBUG_OK;
    xxdebug_backend_set_os_error(st->owner, (uint32_t)kr);
    return kr == KERN_PROTECTION_FAILURE || kr == KERN_NO_ACCESS ? XXDEBUG_E_ACCESS : XXDEBUG_E_OS;
}

static uint64_t mac_milliseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static uint64_t mac_thread_id(mach_port_t port)
{
    thread_identifier_info_data_t info;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(port, THREAD_IDENTIFIER_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) return 0;
    return info.thread_id;
}

static mac_thread *mac_find_thread(mac_state *st, uint64_t tid)
{
    size_t i;
    if (tid == 0) tid = st->event_tid;
    for (i = 0; i < st->threads.count; ++i) {
        mac_thread *t = XXDEBUG_VEC_AT(&st->threads, mac_thread, i);
        if (t->id == tid) return t;
    }
    return NULL;
}

static xxdebug_status mac_refresh_threads(mac_state *st)
{
    thread_act_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t kr;
    xxdebug_status result = XXDEBUG_OK;
    size_t i;
    kr = task_threads(st->task, &ports, &count);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    for (i = 0; i < st->threads.count; ++i) XXDEBUG_VEC_AT(&st->threads, mac_thread, i)->seen = 0;
    for (i = 0; i < count; ++i) {
        uint64_t id = mac_thread_id(ports[i]);
        mac_thread *t = id ? mac_find_thread(st, id) : NULL;
        if (id && !t) {
            t = xxdebug_vec_push(&st->threads);
            if (!t) result = XXDEBUG_E_OUT_OF_MEMORY;
            else {
                t->id = id;
                t->port = ports[i];
                ports[i] = MACH_PORT_NULL;
            }
        }
        if (t) t->seen = 1;
        if (MACH_PORT_VALID(ports[i])) mach_port_deallocate(mach_task_self(), ports[i]);
    }
    if (ports) vm_deallocate(mach_task_self(), (vm_address_t)ports, count * sizeof(*ports));
    for (i = st->threads.count; i > 0; --i) {
        mac_thread *t = XXDEBUG_VEC_AT(&st->threads, mac_thread, i - 1);
        if (!t->seen) {
            if (t->held) thread_resume(t->port);
            mach_port_deallocate(mach_task_self(), t->port);
            xxdebug_vec_remove(&st->threads, i - 1);
        }
    }
    if (!st->event_tid && st->threads.count) st->event_tid = XXDEBUG_VEC_AT(&st->threads, mac_thread, 0)->id;
    return result;
}

static xxdebug_status mac_suspend(mac_state *st)
{
    kern_return_t kr;
    if (st->suspended) return XXDEBUG_OK;
    kr = task_suspend(st->task);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    st->suspended = 1;
    return XXDEBUG_OK;
}

static xxdebug_status mac_release_task(mac_state *st)
{
    kern_return_t kr;
    if (!st->suspended) return XXDEBUG_OK;
    kr = task_resume(st->task);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    st->suspended = 0;
    return XXDEBUG_OK;
}

static xxdebug_status mac_raw_read(mac_state *st, uint64_t address, void *buffer, size_t size, size_t *done)
{
    size_t total = 0;
    kern_return_t kr = KERN_SUCCESS;
    if (done) *done = 0;
    if (size && (address > UINT64_MAX - size || !buffer)) return XXDEBUG_E_INVALID_ARGUMENT;
    while (total < size) {
        mach_vm_size_t got = 0;
        size_t part = st->page_size - ((address + total) % st->page_size);
        if (part > size - total) part = size - total;
        kr = mach_vm_read_overwrite(st->task, address + total, part, (mach_vm_address_t)(uintptr_t)((unsigned char *)buffer + total), &got);
        total += (size_t)got;
        if (kr != KERN_SUCCESS || got != part) break;
    }
    if (done) *done = total;
    if (total == size) return XXDEBUG_OK;
    return mac_kern(st, kr == KERN_SUCCESS ? KERN_INVALID_ADDRESS : kr);
}

static xxdebug_status mac_repair_protection(mac_state *st)
{
    kern_return_t kr;
    if (st->repair_size) {
        kr = mach_vm_protect(st->task, st->repair_address, st->repair_size, FALSE, st->repair_protection);
        if (kr != KERN_SUCCESS) return mac_kern(st, kr);
        st->repair_size = 0;
    }
    if (st->repair_cache_size) {
        vm_machine_attribute_val_t value = MATTR_VAL_CACHE_FLUSH;
        kr = mach_vm_machine_attribute(st->task, st->repair_cache_address, st->repair_cache_size, MATTR_CACHE, &value);
        if (kr != KERN_SUCCESS) return mac_kern(st, kr);
        st->repair_cache_size = 0;
    }
    return XXDEBUG_OK;
}

static xxdebug_status mac_raw_write(mac_state *st, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    size_t total = 0;
    xxdebug_status result;
    if (done) *done = 0;
    if (size && (address > UINT64_MAX - size || !buffer)) return XXDEBUG_E_INVALID_ARGUMENT;
    result = mac_repair_protection(st);
    if (result != XXDEBUG_OK) return result;
    while (total < size) {
        mach_vm_address_t at = address + total, region = at;
        mach_vm_size_t region_size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        mach_vm_address_t page = at - at % st->page_size;
        size_t part = st->page_size - (size_t)(at - page);
        kern_return_t kr, flush = KERN_SUCCESS, restore = KERN_SUCCESS;
        int changed = 0;
        if (part > size - total) part = size - total;
        kr = mach_vm_region(st->task, &region, &region_size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
        if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
        if (kr != KERN_SUCCESS) return mac_kern(st, kr);
        if (region > at || region_size < at - region + part) return mac_kern(st, KERN_INVALID_ADDRESS);
        if (!(info.protection & VM_PROT_WRITE) || (info.protection & VM_PROT_EXECUTE)) {
            vm_prot_t writable = (info.protection | VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) & ~VM_PROT_EXECUTE;
            kr = mach_vm_protect(st->task, page, st->page_size, FALSE, writable);
            if (kr != KERN_SUCCESS) return mac_kern(st, kr);
            changed = 1;
        }
        kr = mach_vm_write(st->task, at, (vm_offset_t)(uintptr_t)((const unsigned char *)buffer + total), (mach_msg_type_number_t)part);
        if (kr == KERN_SUCCESS) {
            total += part;
            if (done) *done = total;
            if (info.protection & VM_PROT_EXECUTE) {
                vm_machine_attribute_val_t value = MATTR_VAL_CACHE_FLUSH;
                flush = mach_vm_machine_attribute(st->task, at, part, MATTR_CACHE, &value);
                if (flush != KERN_SUCCESS) {
                    st->repair_cache_address = at;
                    st->repair_cache_size = part;
                }
            }
        }
        if (changed) {
            restore = mach_vm_protect(st->task, page, st->page_size, FALSE, info.protection);
            if (restore != KERN_SUCCESS) {
                st->repair_address = page;
                st->repair_size = st->page_size;
                st->repair_protection = info.protection;
            }
        }
        if (restore != KERN_SUCCESS) return mac_kern(st, restore);
        if (kr != KERN_SUCCESS) return mac_kern(st, kr);
        if (flush != KERN_SUCCESS) return mac_kern(st, flush);
    }
    return XXDEBUG_OK;
}

static mac_breakpoint *mac_bp_id(mac_state *st, uint32_t id)
{
    size_t i;
    for (i = 0; i < st->breakpoints.count; ++i) {
        mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
        if (bp->id == id) return bp;
    }
    return NULL;
}

static mac_breakpoint *mac_bp_address(mac_state *st, uint64_t address)
{
    size_t i;
    for (i = 0; i < st->breakpoints.count; ++i) {
        mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
        if (bp->address == address) return bp;
    }
    return NULL;
}

static xxdebug_status mac_patch(mac_state *st, mac_breakpoint *bp, int armed)
{
    uint32_t word = armed ? MAC_BRK : bp->saved;
    size_t done = 0;
    xxdebug_status result = mac_raw_write(st, bp->address, &word, sizeof(word), &done);
    if (done == sizeof(word)) bp->armed = armed;
    return result;
}

static xxdebug_status mac_read_memory(void *state, uint64_t address, void *buffer, size_t size, size_t *done)
{
    mac_state *st = state;
    size_t got = 0, i;
    xxdebug_status result;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    result = mac_raw_read(st, address, buffer, size, &got);
    for (i = 0; i < st->breakpoints.count; ++i) {
        mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
        uint64_t begin = bp->address > address ? bp->address : address;
        uint64_t end = bp->address + 4 < address + got ? bp->address + 4 : address + got;
        if (bp->armed && begin < end)
            memcpy((unsigned char *)buffer + (size_t)(begin - address), (const unsigned char *)&bp->saved + (size_t)(begin - bp->address), (size_t)(end - begin));
    }
    if (done) *done = got;
    return result;
}

static xxdebug_status mac_write_memory(void *state, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    mac_state *st = state;
    unsigned char scratch[4096];
    size_t total = 0, i;
    if (done) *done = 0;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    if (size && (address > UINT64_MAX - size || !buffer)) return XXDEBUG_E_INVALID_ARGUMENT;
    while (total < size) {
        size_t part = size - total, written = 0;
        uint64_t at = address + total;
        xxdebug_status result;
        if (part > sizeof(scratch)) part = sizeof(scratch);
        memcpy(scratch, (const unsigned char *)buffer + total, part);
        for (i = 0; i < st->breakpoints.count; ++i) {
            mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
            uint64_t begin = bp->address > at ? bp->address : at;
            uint64_t end = bp->address + 4 < at + part ? bp->address + 4 : at + part;
            uint32_t brk = MAC_BRK;
            if (bp->armed && begin < end) memcpy(scratch + (size_t)(begin - at), (const unsigned char *)&brk + (size_t)(begin - bp->address), (size_t)(end - begin));
        }
        result = mac_raw_write(st, at, scratch, part, &written);
        for (i = 0; i < st->breakpoints.count; ++i) {
            mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
            uint64_t begin = bp->address > at ? bp->address : at;
            uint64_t end = bp->address + 4 < at + written ? bp->address + 4 : at + written;
            if (begin < end)
                memcpy((unsigned char *)&bp->saved + (size_t)(begin - bp->address), (const unsigned char *)buffer + total + (size_t)(begin - at), (size_t)(end - begin));
        }
        total += written;
        if (done) *done = total;
        if (result != XXDEBUG_OK) return result;
    }
    return XXDEBUG_OK;
}

static kern_return_t mac_get_gpr(mach_port_t thread, arm_thread_state64_t *registers)
{
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    kern_return_t kr = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)registers, &count);
    if (kr == KERN_SUCCESS) {
        arm_thread_state64_t converted;
        mach_msg_type_number_t converted_count = ARM_THREAD_STATE64_COUNT;
        kern_return_t conversion = thread_convert_thread_state(thread, THREAD_CONVERT_THREAD_STATE_TO_SELF, ARM_THREAD_STATE64, (thread_state_t)registers, count,
                                                               (thread_state_t)&converted, &converted_count);
        if (conversion == KERN_SUCCESS && converted_count == ARM_THREAD_STATE64_COUNT) *registers = converted;
#if __has_feature(ptrauth_calls)
        else return conversion == KERN_SUCCESS ? KERN_INVALID_ARGUMENT : conversion;
#endif
    }
    return kr;
}

static kern_return_t mac_set_gpr(mach_port_t thread, arm_thread_state64_t *registers)
{
    arm_thread_state64_t converted;
    arm_thread_state64_t *selected = registers;
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    kern_return_t conversion = thread_convert_thread_state(thread, THREAD_CONVERT_THREAD_STATE_FROM_SELF, ARM_THREAD_STATE64, (thread_state_t)registers,
                                                           ARM_THREAD_STATE64_COUNT, (thread_state_t)&converted, &count);
    if (conversion == KERN_SUCCESS && count == ARM_THREAD_STATE64_COUNT) selected = &converted;
#if __has_feature(ptrauth_calls)
    else return conversion == KERN_SUCCESS ? KERN_INVALID_ARGUMENT : conversion;
#endif
    return thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)selected, ARM_THREAD_STATE64_COUNT);
}

static xxdebug_status mac_get_arm64_regs(void *state, uint64_t tid, xxdebug_arm64_regs *out)
{
    mac_state *st = state;
    mac_thread *t;
    arm_thread_state64_t gpr;
    arm_neon_state64_t neon;
    mach_msg_type_number_t count;
    kern_return_t kr;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    t = mac_find_thread(st, tid);
    if (!t) return XXDEBUG_E_NOT_FOUND;
    kr = mac_get_gpr(t->port, &gpr);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    count = ARM_NEON_STATE64_COUNT;
    kr = thread_get_state(t->port, ARM_NEON_STATE64, (thread_state_t)&neon, &count);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    memset(out, 0, sizeof(*out));
    out->mode = st->mode;
    memcpy(out->x, gpr.__x, sizeof(gpr.__x));
    out->x[29] = arm_thread_state64_get_fp(gpr);
    out->x[30] = arm_thread_state64_get_lr(gpr);
    out->sp = arm_thread_state64_get_sp(gpr);
    out->pc = arm_thread_state64_get_pc(gpr);
    out->cpsr = gpr.__cpsr;
    memcpy(out->v, neon.__v, sizeof(out->v));
    out->fpsr = neon.__fpsr;
    out->fpcr = neon.__fpcr;
    return XXDEBUG_OK;
}

static void *mac_code_pointer(uint64_t value)
{
    void *pointer = (void *)(uintptr_t)value;
#if __has_feature(ptrauth_calls)
    pointer = ptrauth_strip(pointer, ptrauth_key_function_pointer);
    pointer = ptrauth_sign_unauthenticated(pointer, ptrauth_key_function_pointer, 0);
#endif
    return pointer;
}

static xxdebug_status mac_set_arm64_regs(void *state, uint64_t tid, const xxdebug_arm64_regs *in)
{
    mac_state *st = state;
    mac_thread *t;
    arm_thread_state64_t gpr, old_gpr;
    arm_neon_state64_t neon, old_neon;
    mach_msg_type_number_t count;
    kern_return_t kr;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    if ((in->mode && in->mode != st->mode) || (in->pc & 3)) return XXDEBUG_E_INVALID_ARGUMENT;
    t = mac_find_thread(st, tid);
    if (!t) return XXDEBUG_E_NOT_FOUND;
    kr = mac_get_gpr(t->port, &old_gpr);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    count = ARM_NEON_STATE64_COUNT;
    kr = thread_get_state(t->port, ARM_NEON_STATE64, (thread_state_t)&old_neon, &count);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    gpr = old_gpr;
    neon = old_neon;
    memcpy(gpr.__x, in->x, sizeof(gpr.__x));
    /* Leave unchanged signed pointers intact, especially the ARM64e LR. */
    if (in->x[29] != arm_thread_state64_get_fp(gpr)) arm_thread_state64_set_fp(gpr, in->x[29]);
    if (in->x[30] != arm_thread_state64_get_lr(gpr)) arm_thread_state64_set_lr_fptr(gpr, mac_code_pointer(in->x[30]));
    if (in->sp != arm_thread_state64_get_sp(gpr)) arm_thread_state64_set_sp(gpr, in->sp);
    if (in->pc != arm_thread_state64_get_pc(gpr)) arm_thread_state64_set_pc_fptr(gpr, mac_code_pointer(in->pc));
    gpr.__cpsr = in->cpsr;
    memcpy(neon.__v, in->v, sizeof(in->v));
    neon.__fpsr = in->fpsr;
    neon.__fpcr = in->fpcr;
    kr = thread_set_state(t->port, ARM_NEON_STATE64, (thread_state_t)&neon, ARM_NEON_STATE64_COUNT);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    kr = mac_set_gpr(t->port, &gpr);
    if (kr != KERN_SUCCESS) {
        thread_set_state(t->port, ARM_NEON_STATE64, (thread_state_t)&old_neon, ARM_NEON_STATE64_COUNT);
        return mac_kern(st, kr);
    }
    return XXDEBUG_OK;
}

static uint64_t mac_pc(mach_port_t thread)
{
    arm_thread_state64_t regs;
    if (mac_get_gpr(thread, &regs) != KERN_SUCCESS) return 0;
    return arm_thread_state64_get_pc(regs);
}

static xxdebug_status mac_get_mode(void *state, uint64_t tid, xxdebug_mode *mode)
{
    mac_state *st = state;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    if (!mac_find_thread(st, tid)) return XXDEBUG_E_NOT_FOUND;
    *mode = st->mode;
    return XXDEBUG_OK;
}

static xxdebug_status mac_get_x86(void *state, uint64_t tid, xxdebug_x86_regs *regs)
{
    (void)state;
    (void)tid;
    (void)regs;
    return XXDEBUG_E_UNSUPPORTED;
}
static xxdebug_status mac_set_x86(void *state, uint64_t tid, const xxdebug_x86_regs *regs)
{
    (void)state;
    (void)tid;
    (void)regs;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status mac_list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    mac_state *st = state;
    size_t i;
    xxdebug_status result;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    result = mac_refresh_threads(st);
    if (result != XXDEBUG_OK) return result;
    *count = st->threads.count;
    for (i = 0; tids && i < capacity && i < *count; ++i) tids[i] = XXDEBUG_VEC_AT(&st->threads, mac_thread, i)->id;
    return XXDEBUG_OK;
}

static xxdebug_status mac_set_breakpoint(void *state, const xxdebug_breakpoint *in)
{
    mac_state *st = state;
    mac_breakpoint *bp;
    xxdebug_status result;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    if (in->type != XXDEBUG_BP_SOFTWARE) return XXDEBUG_E_UNSUPPORTED;
    if ((in->size != 1 && in->size != 4) || (in->address & 3) || in->address > UINT64_MAX - 4) return XXDEBUG_E_INVALID_ARGUMENT;
    if (mac_bp_id(st, in->id) || mac_bp_address(st, in->address)) return XXDEBUG_E_EXISTS;
    bp = xxdebug_vec_push(&st->breakpoints);
    if (!bp) return XXDEBUG_E_OUT_OF_MEMORY;
    bp->id = in->id;
    bp->address = in->address;
    result = mac_raw_read(st, bp->address, &bp->saved, sizeof(bp->saved), NULL);
    if (result == XXDEBUG_OK) result = mac_patch(st, bp, 1);
    if (result != XXDEBUG_OK) {
        /* Roll back even when cache sync/protection restoration failed after
         * the write. Retain the record if restoration fails for safe detach. */
        if (!bp->armed || mac_patch(st, bp, 0) == XXDEBUG_OK) --st->breakpoints.count;
    }
    return result;
}

static xxdebug_status mac_remove_breakpoint(void *state, const xxdebug_breakpoint *in)
{
    mac_state *st = state;
    size_t i;
    if (!st->stopped || st->exited) return XXDEBUG_E_STATE;
    for (i = 0; i < st->breakpoints.count; ++i) {
        mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
        xxdebug_status result;
        if (bp->id != in->id) continue;
        if (bp->armed) {
            result = mac_patch(st, bp, 0);
            if (result != XXDEBUG_OK) return result;
        }
        if (st->step_bp_id == bp->id) st->step_bp_id = 0;
        xxdebug_vec_remove(&st->breakpoints, i);
        return XXDEBUG_OK;
    }
    return XXDEBUG_OK;
}

/* Read the selected, mapped Mach-O slice, so universal executables and
 * ARM64e capability bits are classified by what the kernel actually loaded. */
static xxdebug_status mac_refresh_image(mac_state *st)
{
    mach_vm_address_t address = 0;
    unsigned regions;
    proc_pidpath(st->pid, st->path, (uint32_t)sizeof(st->path));
    st->base = st->entry = st->image_size = 0;
    st->mode = XXDEBUG_MODE_UNKNOWN;
    for (regions = 0; regions < 65536; ++regions) {
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        struct mach_header_64 header;
        kern_return_t kr = mach_vm_region(st->task, &address, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
        if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
        if (kr != KERN_SUCCESS || !size || address > UINT64_MAX - size) break;
        if ((info.protection & VM_PROT_READ) && mac_raw_read(st, address, &header, sizeof(header), NULL) == XXDEBUG_OK && header.magic == MH_MAGIC_64 &&
            header.filetype == MH_EXECUTE) {
            unsigned char *commands;
            size_t offset = 0;
            uint64_t preferred = 0, end = 0, entryoff = 0;
            int found_text = 0, found_entry = 0;
            uint32_t i;
            if (header.cputype != CPU_TYPE_ARM64) return XXDEBUG_E_UNSUPPORTED;
            if (!header.sizeofcmds || header.sizeofcmds > 1024u * 1024u || header.ncmds > header.sizeofcmds / sizeof(struct load_command)) return XXDEBUG_E_BAD_IMAGE;
            commands = malloc(header.sizeofcmds);
            if (!commands) return XXDEBUG_E_OUT_OF_MEMORY;
            if (mac_raw_read(st, address + sizeof(header), commands, header.sizeofcmds, NULL) != XXDEBUG_OK) {
                free(commands);
                return XXDEBUG_E_BAD_IMAGE;
            }
            for (i = 0; i < header.ncmds; ++i) {
                struct load_command load;
                if (offset > header.sizeofcmds - sizeof(load)) break;
                memcpy(&load, commands + offset, sizeof(load));
                if (load.cmdsize < sizeof(load) || load.cmdsize > header.sizeofcmds - offset) break;
                if (load.cmd == LC_SEGMENT_64 && load.cmdsize >= sizeof(struct segment_command_64)) {
                    struct segment_command_64 segment;
                    memcpy(&segment, commands + offset, sizeof(segment));
                    if (segment.fileoff == 0 && segment.filesize >= sizeof(header)) {
                        preferred = segment.vmaddr;
                        found_text = 1;
                    }
                    if (segment.vmaddr <= UINT64_MAX - segment.vmsize && segment.vmaddr + segment.vmsize > end) end = segment.vmaddr + segment.vmsize;
                } else if (load.cmd == LC_MAIN && load.cmdsize >= sizeof(struct entry_point_command)) {
                    struct entry_point_command main_command;
                    memcpy(&main_command, commands + offset, sizeof(main_command));
                    entryoff = main_command.entryoff;
                    found_entry = 1;
                }
                offset += load.cmdsize;
            }
            if (i != header.ncmds || !found_text || address < preferred) {
                free(commands);
                return XXDEBUG_E_BAD_IMAGE;
            }
            st->base = address;
            st->mode = (header.cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E ? XXDEBUG_MODE_ARM64E : XXDEBUG_MODE_ARM64;
            if (end >= preferred) st->image_size = end - preferred;
            if (found_entry) {
                /* LC_MAIN uses a file offset. Translate it through its own
                 * segment instead of assuming every image uses __TEXT+off. */
                offset = 0;
                for (i = 0; i < header.ncmds; ++i) {
                    struct load_command load;
                    memcpy(&load, commands + offset, sizeof(load));
                    if (load.cmd == LC_SEGMENT_64 && load.cmdsize >= sizeof(struct segment_command_64)) {
                        struct segment_command_64 segment;
                        memcpy(&segment, commands + offset, sizeof(segment));
                        if ((segment.initprot & VM_PROT_EXECUTE) && entryoff >= segment.fileoff && entryoff - segment.fileoff < segment.filesize &&
                            segment.vmaddr <= UINT64_MAX - (address - preferred) && segment.vmaddr + (address - preferred) <= UINT64_MAX - (entryoff - segment.fileoff)) {
                            st->entry = segment.vmaddr + (address - preferred) + (entryoff - segment.fileoff);
                            break;
                        }
                    }
                    offset += load.cmdsize;
                }
            }
            free(commands);
            return XXDEBUG_OK;
        }
        address += size;
    }
    return XXDEBUG_E_BAD_IMAGE;
}

static xxdebug_status mac_release_threads(mac_state *st)
{
    size_t i;
    xxdebug_status result = XXDEBUG_OK;
    for (i = 0; i < st->threads.count; ++i) {
        mac_thread *t = XXDEBUG_VEC_AT(&st->threads, mac_thread, i);
        if (t->held) {
            kern_return_t kr = thread_resume(t->port);
            if (kr == KERN_SUCCESS || kr == MACH_SEND_INVALID_DEST || kr == KERN_TERMINATED) t->held = 0;
            else result = mac_kern(st, kr);
        }
    }
    return result;
}

static xxdebug_status mac_end_step(mac_state *st)
{
    xxdebug_status result = XXDEBUG_OK, other;
    mac_thread *thread = mac_find_thread(st, st->step_tid);
    if (st->step_debug_valid && thread) {
        arm_debug_state64_t debug;
        mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
        kern_return_t kr = thread_get_state(thread->port, ARM_DEBUG_STATE64, (thread_state_t)&debug, &count);
        if (kr == KERN_SUCCESS) {
            debug.__mdscr_el1 = (debug.__mdscr_el1 & ~MAC_STEP_BIT) | (st->step_debug_original & MAC_STEP_BIT);
            kr = thread_set_state(thread->port, ARM_DEBUG_STATE64, (thread_state_t)&debug, ARM_DEBUG_STATE64_COUNT);
        }
        if (kr != KERN_SUCCESS && kr != KERN_TERMINATED && kr != MACH_SEND_INVALID_DEST) result = mac_kern(st, kr);
        else st->step_debug_valid = 0;
    } else if (!thread) st->step_debug_valid = 0;
    if (st->step_bp_id) {
        mac_breakpoint *bp = mac_bp_id(st, st->step_bp_id);
        if (bp && !bp->armed) {
            other = mac_patch(st, bp, 1);
            if (other != XXDEBUG_OK) result = other;
        }
        if (result == XXDEBUG_OK) st->step_bp_id = 0;
    }
    other = mac_release_threads(st);
    if (other != XXDEBUG_OK) result = other;
    return result;
}

static xxdebug_status mac_begin_step(mac_state *st, uint64_t tid, mac_breakpoint *bp, int user_step)
{
    mac_thread *thread;
    arm_debug_state64_t debug;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    xxdebug_status result;
    kern_return_t kr;
    size_t i;
    result = mac_refresh_threads(st);
    if (result != XXDEBUG_OK) return result;
    thread = mac_find_thread(st, tid);
    if (!thread) return XXDEBUG_E_NOT_FOUND;
    kr = thread_get_state(thread->port, ARM_DEBUG_STATE64, (thread_state_t)&debug, &count);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    st->step_tid = thread->id;
    st->step_debug_original = debug.__mdscr_el1;
    /* Preserve the user's existing suspend counts and every HW debug slot. */
    for (i = 0; i < st->threads.count; ++i) {
        mac_thread *other = XXDEBUG_VEC_AT(&st->threads, mac_thread, i);
        if (other->id != thread->id && !other->held) {
            kr = thread_suspend(other->port);
            if (kr != KERN_SUCCESS) {
                mac_release_threads(st);
                return mac_kern(st, kr);
            }
            other->held = 1;
        }
    }
    if (bp) {
        st->step_bp_id = bp->id;
        result = mac_patch(st, bp, 0);
        if (result != XXDEBUG_OK) {
            mac_end_step(st);
            return result;
        }
    }
    debug.__mdscr_el1 |= MAC_STEP_BIT;
    kr = thread_set_state(thread->port, ARM_DEBUG_STATE64, (thread_state_t)&debug, ARM_DEBUG_STATE64_COUNT);
    if (kr != KERN_SUCCESS) {
        mac_end_step(st);
        return mac_kern(st, kr);
    }
    st->step_debug_valid = 1;
    st->internal_step = bp != NULL;
    st->user_step = user_step;
    return XXDEBUG_OK;
}

static int mac_signal(const mac_pending *pending)
{
    const mac_exception_message *m = &pending->message;
    return m->exception == EXC_SOFTWARE && m->code_count >= 2 && m->code[0] == EXC_SOFT_SIGNAL ? (int)m->code[1] : 0;
}

static kern_return_t mac_send_reply(mac_exception_message *message, kern_return_t result)
{
    mac_exception_reply reply;
    mach_msg_return_t kr;
    memset(&reply, 0, sizeof(reply));
    reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(message->head.msgh_bits), 0);
    reply.head.msgh_size = sizeof(reply);
    reply.head.msgh_remote_port = message->head.msgh_remote_port;
    reply.head.msgh_id = message->head.msgh_id + 100;
    reply.ndr = NDR_record;
    reply.result = result;
    kr = mach_msg(&reply.head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(reply), 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL);
    if (kr == MACH_MSG_SUCCESS) message->head.msgh_remote_port = MACH_PORT_NULL;
    return kr;
}

static void mac_destroy_message(mac_exception_message *message)
{
    /* A received request owns both descriptor send rights and its send-once
     * reply right. mach_msg_destroy releases exactly those still present. */
    mach_msg_destroy(&message->head);
    memset(message, 0, sizeof(*message));
}

/* Forward a Mach exception using the SDK's variable-length MIG wire format.
 * Both legacy and 64-bit handlers have bounded send/receive timeouts.
 * No target addresses are narrowed when a handler accepts 64-bit codes. */
static kern_return_t mac_forward_wire(mac_state *st, const mac_pending *pending, mach_port_t port, exception_behavior_t behavior, thread_state_flavor_t flavor,
                                      int wide_codes)
{
    union {
        mach_msg_header_t head;
        uint64_t alignment;
        unsigned char bytes[MAC_MAX_MESSAGE];
    } message;
    const mac_exception_message *source = &pending->message;
    thread_state_data_t state;
    mach_msg_type_number_t state_count = THREAD_STATE_MAX;
    mach_port_t reply_port = MACH_PORT_NULL;
    size_t offset = sizeof(mach_msg_header_t);
    int identity = behavior == EXCEPTION_DEFAULT || behavior == EXCEPTION_STATE_IDENTITY;
    kern_return_t kr;
    int request_id = (wide_codes ? 2405 : 2401) + (behavior == EXCEPTION_DEFAULT ? 0 : behavior == EXCEPTION_STATE ? 1 : 2);
    if (behavior != EXCEPTION_DEFAULT && behavior != EXCEPTION_STATE && behavior != EXCEPTION_STATE_IDENTITY) return KERN_FAILURE;
    if (behavior != EXCEPTION_DEFAULT) {
        kr = thread_get_state(source->thread.name, flavor, state, &state_count);
        if (kr != KERN_SUCCESS) return kr;
    }
    memset(&message, 0, sizeof(message));
    if (identity) {
        mach_msg_body_t body;
        mach_msg_port_descriptor_t descriptor;
        body.msgh_descriptor_count = 2;
        memcpy(message.bytes + offset, &body, sizeof(body));
        offset += sizeof(body);
        memset(&descriptor, 0, sizeof(descriptor));
        descriptor.name = source->thread.name;
        descriptor.disposition = MACH_MSG_TYPE_COPY_SEND;
        descriptor.type = MACH_MSG_PORT_DESCRIPTOR;
        memcpy(message.bytes + offset, &descriptor, sizeof(descriptor));
        offset += sizeof(descriptor);
        descriptor.name = st->task;
        memcpy(message.bytes + offset, &descriptor, sizeof(descriptor));
        offset += sizeof(descriptor);
    }
    memcpy(message.bytes + offset, &NDR_record, sizeof(NDR_record));
    offset += sizeof(NDR_record);
    memcpy(message.bytes + offset, &source->exception, sizeof(source->exception));
    offset += sizeof(source->exception);
    memcpy(message.bytes + offset, &source->code_count, sizeof(source->code_count));
    offset += sizeof(source->code_count);
    if (wide_codes) {
        memcpy(message.bytes + offset, source->code, source->code_count * sizeof(int64_t));
        offset += source->code_count * sizeof(int64_t);
    } else {
        mach_msg_type_number_t i;
        for (i = 0; i < source->code_count; ++i) {
            exception_data_type_t code = (exception_data_type_t)source->code[i];
            memcpy(message.bytes + offset, &code, sizeof(code));
            offset += sizeof(code);
        }
    }
    if (behavior != EXCEPTION_DEFAULT) {
        memcpy(message.bytes + offset, &flavor, sizeof(flavor));
        offset += sizeof(flavor);
        memcpy(message.bytes + offset, &state_count, sizeof(state_count));
        offset += sizeof(state_count);
        if (offset + state_count * sizeof(natural_t) > sizeof(message.bytes)) return KERN_FAILURE;
        memcpy(message.bytes + offset, state, state_count * sizeof(natural_t));
        offset += state_count * sizeof(natural_t);
    }
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply_port);
    if (kr != KERN_SUCCESS) return kr;
    message.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE) | (identity ? MACH_MSGH_BITS_COMPLEX : 0);
    message.head.msgh_size = (mach_msg_size_t)offset;
    message.head.msgh_remote_port = port;
    message.head.msgh_local_port = reply_port;
    message.head.msgh_id = request_id;
    kr = mach_msg(&message.head, MACH_SEND_MSG | MACH_RCV_MSG | MACH_SEND_TIMEOUT | MACH_RCV_TIMEOUT, (mach_msg_size_t)offset, sizeof(message.bytes), reply_port, 1000,
                  MACH_PORT_NULL);
    mach_port_mod_refs(mach_task_self(), reply_port, MACH_PORT_RIGHT_RECEIVE, -1);
    if (kr != MACH_MSG_SUCCESS) return kr;
    if (message.head.msgh_id != request_id + 100 || message.head.msgh_size < sizeof(mac_exception_reply) || (message.head.msgh_bits & MACH_MSGH_BITS_COMPLEX)) {
        mach_msg_destroy(&message.head);
        return MIG_REPLY_MISMATCH;
    }
    memcpy(&kr, message.bytes + sizeof(mach_msg_header_t) + sizeof(NDR_record_t), sizeof(kr));
    if (kr == KERN_SUCCESS && behavior != EXCEPTION_DEFAULT) {
        offset = sizeof(mac_exception_reply);
        if (message.head.msgh_size < offset + sizeof(flavor) + sizeof(state_count)) return MIG_TYPE_ERROR;
        memcpy(&flavor, message.bytes + offset, sizeof(flavor));
        offset += sizeof(flavor);
        memcpy(&state_count, message.bytes + offset, sizeof(state_count));
        offset += sizeof(state_count);
        if (state_count > THREAD_STATE_MAX || message.head.msgh_size != offset + state_count * sizeof(natural_t)) return MIG_TYPE_ERROR;
        memcpy(state, message.bytes + offset, state_count * sizeof(natural_t));
        kr = thread_set_state(source->thread.name, flavor, state, state_count);
    }
    return kr;
}

static kern_return_t mac_forward(mac_state *st, const mac_pending *pending)
{
    mach_msg_type_number_t i;
    const mac_exception_message *m = &pending->message;
    for (i = 0; i < st->saved_count; ++i) {
        exception_behavior_t behavior = st->saved_behaviors[i];
        mach_port_t port = st->saved_ports[i];
        int flavor = st->saved_flavors[i];
        if (!(st->saved_masks[i] & (1u << m->exception)) || !MACH_PORT_VALID(port) || port == st->exception_port) continue;
        return mac_forward_wire(st, pending, port, behavior & ~MACH_EXCEPTION_CODES, flavor, (behavior & MACH_EXCEPTION_CODES) != 0);
    }
    /* Returning failure lets Mach try the host/Unix exception handler. */
    return KERN_FAILURE;
}

static xxdebug_status mac_reply_pending(mac_state *st, mac_pending *pending, int pass)
{
    int signal_number = mac_signal(pending);
    kern_return_t result = KERN_SUCCESS, kr;
    if (signal_number) {
        if (st->traced && ptrace(PT_THUPDATE, st->pid, (caddr_t)(uintptr_t)pending->message.thread.name, pass ? signal_number : 0) == -1)
            return mac_error(st, (uint32_t)errno);
    } else if (pass) result = mac_forward(st, pending);
    kr = mac_send_reply(&pending->message, result);
    if (kr != KERN_SUCCESS && kr != MACH_SEND_INVALID_DEST) return mac_kern(st, kr);
    mac_destroy_message(&pending->message);
    return XXDEBUG_OK;
}

static xxdebug_status mac_receive(mac_state *st, uint32_t timeout_ms, int *received)
{
    union {
        mach_msg_header_t head;
        uint64_t alignment;
        unsigned char bytes[MAC_MAX_MESSAGE];
    } buffer;
    mac_exception_message *message = (mac_exception_message *)buffer.bytes;
    mac_pending *pending;
    mach_msg_return_t kr;
    xxdebug_status result;
    uint64_t tid;
    *received = 0;
    memset(&buffer, 0, sizeof(buffer));
    kr = mach_msg(&buffer.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_INTERRUPT, 0, sizeof(buffer.bytes), st->exception_port, timeout_ms, MACH_PORT_NULL);
    if (kr == MACH_RCV_TIMED_OUT || kr == MACH_RCV_INTERRUPTED) return XXDEBUG_OK;
    if (kr != MACH_MSG_SUCCESS) return mac_kern(st, kr);
    if (buffer.head.msgh_id != 2405 || !(buffer.head.msgh_bits & MACH_MSGH_BITS_COMPLEX) || buffer.head.msgh_size < offsetof(mac_exception_message, code) ||
        message->body.msgh_descriptor_count != 2 || message->thread.type != MACH_MSG_PORT_DESCRIPTOR || message->task.type != MACH_MSG_PORT_DESCRIPTOR ||
        message->code_count > 2 || buffer.head.msgh_size != offsetof(mac_exception_message, code) + message->code_count * sizeof(int64_t) ||
        message->ndr.int_rep != NDR_record.int_rep || message->exception <= 0 || message->exception >= EXC_TYPES_COUNT) {
        mach_msg_destroy(&buffer.head);
        return mac_error(st, MIG_TYPE_ERROR);
    }
    if (message->task.name != st->task) {
        int pid = 0;
        /* A successful exec can replace the Mach task. Only adopt the task
         * of the exact PID this debugger was asked to launch or attach. */
        if (pid_for_task(message->task.name, &pid) != KERN_SUCCESS || pid != st->pid || message->exception != EXC_SOFTWARE || message->code_count < 2 ||
            message->code[0] != EXC_SOFT_SIGNAL || message->code[1] != SIGTRAP) {
            mac_send_reply(message, KERN_FAILURE);
            mac_destroy_message(message);
            return XXDEBUG_OK;
        }
        kr = mach_port_mod_refs(mach_task_self(), message->task.name, MACH_PORT_RIGHT_SEND, 1);
        if (kr != KERN_SUCCESS) {
            mac_destroy_message(message);
            return mac_kern(st, kr);
        }
        mach_port_deallocate(mach_task_self(), st->task);
        st->task = message->task.name;
        st->suspended = 0;
        st->breakpoints.count = 0;
        st->step_bp_id = 0;
        st->step_debug_valid = 0;
        st->exec_pending = 1;
    }
    result = mac_suspend(st);
    if (result != XXDEBUG_OK) {
        mac_send_reply(message, KERN_FAILURE);
        mac_destroy_message(message);
        return result;
    }
    st->stopped = 1;
    tid = mac_thread_id(message->thread.name);
    if (!tid) {
        mac_send_reply(message, KERN_FAILURE);
        mac_destroy_message(message);
        return mac_kern(st, KERN_TERMINATED);
    }
    pending = xxdebug_vec_push(&st->pending);
    if (!pending) {
        mac_send_reply(message, KERN_FAILURE);
        mac_destroy_message(message);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    memset(&pending->message, 0, sizeof(pending->message));
    memcpy(&pending->message, message, message->head.msgh_size);
    pending->tid = tid;
    *received = 1;
    return XXDEBUG_OK;
}

static xxdebug_status mac_drain(mac_state *st)
{
    int got = 1;
    xxdebug_status result;
    while (got) {
        result = mac_receive(st, 0, &got);
        if (result != XXDEBUG_OK) return result;
    }
    return mac_refresh_threads(st);
}

/* PT_DENY_ATTACH sends SIGSEGV to the debugger on Darwin rather than merely
 * returning errno. Serialize the brief ptrace call, catch only the thread
 * executing it, and restore the application's original signal disposition. */
static pthread_mutex_t mac_attach_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sigaction mac_old_segv;
static _Thread_local sigjmp_buf mac_attach_jump;
static _Thread_local volatile sig_atomic_t mac_attach_armed;

static int mac_attach_thread_supported(void)
{
    sigset_t mask;
    return pthread_main_np() && pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0 && !sigismember(&mask, SIGSEGV);
}

static void mac_attach_segv(int signal_number, siginfo_t *info, void *context)
{
    if (mac_attach_armed) {
        mac_attach_armed = 0;
        siglongjmp(mac_attach_jump, 1);
    }
    if (mac_old_segv.sa_handler == SIG_IGN) return;
    if (mac_old_segv.sa_handler == SIG_DFL) {
        sigaction(SIGSEGV, &mac_old_segv, NULL);
        raise(SIGSEGV);
    } else if (mac_old_segv.sa_flags & SA_SIGINFO) mac_old_segv.sa_sigaction(signal_number, info, context);
    else mac_old_segv.sa_handler(signal_number);
}

static int mac_ptrace_attach(pid_t pid)
{
    struct sigaction action;
    int result, saved_errno, lock_error;
    lock_error = pthread_mutex_lock(&mac_attach_lock);
    if (lock_error) {
        errno = lock_error;
        return -1;
    }
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = mac_attach_segv;
    action.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, &mac_old_segv) != 0) {
        saved_errno = errno;
        pthread_mutex_unlock(&mac_attach_lock);
        errno = saved_errno;
        return -1;
    }
    if (sigsetjmp(mac_attach_jump, 1) == 0) {
        mac_attach_armed = 1;
        result = ptrace(PT_ATTACHEXC, pid, NULL, 0);
        saved_errno = errno;
        mac_attach_armed = 0;
    } else {
        result = -1;
        saved_errno = EPERM;
    }
    sigaction(SIGSEGV, &mac_old_segv, NULL);
    pthread_mutex_unlock(&mac_attach_lock);
    errno = saved_errno;
    return result;
}

static xxdebug_status mac_restore_ports(mac_state *st)
{
    mach_msg_type_number_t i;
    xxdebug_status result = XXDEBUG_OK;
    if (!st->ports_installed) return XXDEBUG_OK;
    for (i = 0; i < st->saved_count; ++i) {
        kern_return_t kr = task_set_exception_ports(st->task, st->saved_masks[i], st->saved_ports[i], st->saved_behaviors[i], st->saved_flavors[i]);
        if (kr != KERN_SUCCESS) result = mac_kern(st, kr);
    }
    if (result == XXDEBUG_OK) st->ports_installed = 0;
    return result;
}

static void mac_dispose(mac_state *st)
{
    size_t i;
    if (st->current_valid) mac_destroy_message(&st->current.message);
    for (i = 0; i < st->pending.count; ++i) mac_destroy_message(&XXDEBUG_VEC_AT(&st->pending, mac_pending, i)->message);
    for (i = 0; i < st->threads.count; ++i) mach_port_deallocate(mach_task_self(), XXDEBUG_VEC_AT(&st->threads, mac_thread, i)->port);
    for (i = 0; i < st->saved_count; ++i)
        if (MACH_PORT_VALID(st->saved_ports[i])) mach_port_deallocate(mach_task_self(), st->saved_ports[i]);
    if (MACH_PORT_VALID(st->exception_port)) {
        mach_port_deallocate(mach_task_self(), st->exception_port);
        mach_port_mod_refs(mach_task_self(), st->exception_port, MACH_PORT_RIGHT_RECEIVE, -1);
    }
    if (MACH_PORT_VALID(st->task)) mach_port_deallocate(mach_task_self(), st->task);
    if (st->kq >= 0) close(st->kq);
    st->kq = -1;
    st->task = st->exception_port = MACH_PORT_NULL;
    st->threads.count = st->breakpoints.count = st->pending.count = st->step_queue.count = 0;
    st->saved_count = 0;
    st->ports_installed = st->traced = st->suspended = st->stopped = st->current_valid = 0;
    st->initial_pending = st->attach_stop_pending = st->exec_pending = 0;
    st->step_tid = st->event_tid = 0;
    st->step_bp_id = 0;
    st->step_debug_valid = st->internal_step = st->user_step = 0;
    st->repair_size = 0;
    st->repair_cache_size = 0;
    st->pid = 0;
    atomic_store(&st->break_requested, 0);
}

static xxdebug_status mac_check_exit(mac_state *st, xxdebug_event *event, int *found)
{
    struct kevent change;
    struct timespec zero = {0, 0};
    int status = 0, have_status = 0;
    pid_t waited;
    int n;
    *found = 0;
    /* waitpid supplies exact child/traced status; kqueue covers attached
     * targets even when another parent owns their final wait status. */
    waited = waitpid(st->pid, &status, WNOHANG);
    if (waited == st->pid && (WIFEXITED(status) || WIFSIGNALED(status))) have_status = 1;
    n = st->kq >= 0 ? kevent(st->kq, NULL, 0, &change, 1, &zero) : 0;
    if (n > 0 && (change.fflags & NOTE_EXEC)) st->exec_pending = 1;
    if (!have_status && n > 0 && (change.fflags & NOTE_EXIT)) {
        if (!(change.fflags & NOTE_EXITSTATUS)) return mac_error(st, ENODATA);
        status = (int)change.data;
        have_status = 1;
        if (st->launched) (void)waitpid(st->pid, NULL, WNOHANG);
    }
    if (!have_status) return XXDEBUG_OK;
    memset(event, 0, sizeof(*event));
    event->kind = XXDEBUG_EVENT_PROCESS_EXITED;
    event->pid = (uint64_t)st->pid;
    event->tid = st->event_tid;
    event->u.exit.signaled = WIFSIGNALED(status);
    event->u.exit.exit_code = WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status);
    st->exited = 1;
    mac_dispose(st);
    *found = 1;
    return XXDEBUG_OK;
}

static xxdebug_status mac_setup(mac_state *st, pid_t pid, int launched)
{
    kern_return_t kr;
    xxdebug_status result;
    task_basic_info_data_t info;
    mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;
    struct kevent change;
    uint64_t start;
    st->pid = pid;
    st->launched = launched;
    st->exited = 0;
    kr = task_for_pid(mach_task_self(), pid, &st->task);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    /* PT_ATTACHEXC consumes one preexisting user stop on Darwin. Never
     * consume an external suspension on an attached target. The launch
     * suspension, on the other hand, belongs to POSIX_SPAWN_START_SUSPENDED. */
    kr = task_info(st->task, TASK_BASIC_INFO, (task_info_t)&info, &count);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    if (!launched && info.suspend_count != 0) return XXDEBUG_E_STATE;
    st->saved_count = EXC_TYPES_COUNT;
    kr = task_get_exception_ports(st->task, MAC_EXCEPTION_MASK, st->saved_masks, &st->saved_count, st->saved_ports, st->saved_behaviors, st->saved_flavors);
    if (kr != KERN_SUCCESS) {
        st->saved_count = 0;
        return mac_kern(st, kr);
    }
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &st->exception_port);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    kr = mach_port_insert_right(mach_task_self(), st->exception_port, st->exception_port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    kr = task_set_exception_ports(st->task, MAC_EXCEPTION_MASK, st->exception_port, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
    if (kr != KERN_SUCCESS) return mac_kern(st, kr);
    st->ports_installed = 1;
    st->kq = kqueue();
    if (st->kq < 0) return mac_error(st, (uint32_t)errno);
    (void)fcntl(st->kq, F_SETFD, FD_CLOEXEC);
    EV_SET(&change, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR, NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXEC, 0, NULL);
    if (kevent(st->kq, &change, 1, NULL, 0, NULL) != 0) return mac_error(st, (uint32_t)errno);
    if (mac_ptrace_attach(pid) != 0) return mac_error(st, (uint32_t)errno);
    st->traced = 1;
    st->attach_stop_pending = 1;
    start = mac_milliseconds();
    while (!st->pending.count) {
        int got, exited;
        xxdebug_event event;
        result = mac_receive(st, MAC_POLL_MS, &got);
        if (result != XXDEBUG_OK) return result;
        result = mac_check_exit(st, &event, &exited);
        if (result != XXDEBUG_OK) return result;
        if (exited) return XXDEBUG_E_STATE;
        if (mac_milliseconds() - start >= 10000) return XXDEBUG_E_TIMEOUT;
    }
    result = mac_drain(st);
    if (result != XXDEBUG_OK) return result;
    result = mac_refresh_image(st);
    if (result != XXDEBUG_OK) return result;
    st->event_tid = XXDEBUG_VEC_AT(&st->pending, mac_pending, 0)->tid;
    /* Preserve a genuine exception that raced attachment: PROCESS_CREATED
     * is synthetic; the queued exception is reported on the next wait. */
    if (mac_signal(XXDEBUG_VEC_AT(&st->pending, mac_pending, 0)) == SIGSTOP) {
        st->current = *XXDEBUG_VEC_AT(&st->pending, mac_pending, 0);
        xxdebug_vec_remove(&st->pending, 0);
        st->current_valid = 1;
        st->attach_stop_pending = 0;
    }
    st->initial_pending = 1;
    st->stopped = 1;
    return XXDEBUG_OK;
}

static xxdebug_status mac_resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass_exception);
static xxdebug_status mac_detach(void *state);

static xxdebug_status mac_open(void **state, xxdebug *owner)
{
    mac_state *st = calloc(1, sizeof(*st));
    if (!st) return XXDEBUG_E_OUT_OF_MEMORY;
    st->owner = owner;
    st->kq = -1;
    st->page_size = (vm_size_t)getpagesize();
    atomic_init(&st->break_requested, 0);
    xxdebug_vec_init(&st->threads, sizeof(mac_thread));
    xxdebug_vec_init(&st->breakpoints, sizeof(mac_breakpoint));
    xxdebug_vec_init(&st->pending, sizeof(mac_pending));
    xxdebug_vec_init(&st->step_queue, sizeof(uint64_t));
    *state = st;
    return XXDEBUG_OK;
}

static void mac_setup_failure(mac_state *st)
{
    if (st->launched && st->pid > 0) {
        kill(st->pid, SIGKILL);
        if (MACH_PORT_VALID(st->task)) task_terminate(st->task);
        while (waitpid(st->pid, NULL, 0) < 0 && errno == EINTR) {
        }
        mac_dispose(st);
    } else if (st->traced) {
        /* Keep the state intact on failure so destroy can retry detaching.
         * In particular, never kill an attached process on any error path. */
        (void)mac_detach(st);
    } else {
        if (mac_restore_ports(st) != XXDEBUG_OK) return;
        if (mac_release_task(st) != XXDEBUG_OK) return;
        mac_dispose(st);
    }
}

static xxdebug_status mac_launch(void *state, const xxdebug_launch_options *options)
{
    mac_state *st = state;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    char resolved[PATH_MAX];
    const char *path = options->path;
    char **argv = NULL;
    size_t argc, i;
    pid_t pid = 0;
    int error;
    int stdio_copy[3] = {-1, -1, -1};
    xxdebug_status result;
    cpu_type_t preference = CPU_TYPE_ARM64;
    size_t selected = 0;
    sigset_t empty, defaults;
    if (st->pid || st->traced) return XXDEBUG_E_STATE;
    if (options->image_base != 0) return XXDEBUG_E_UNSUPPORTED;
    if ((options->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO) && (options->stdin_fd < 0 || options->stdout_fd < 0 || options->stderr_fd < 0))
        return XXDEBUG_E_INVALID_ARGUMENT;
    if (!mac_attach_thread_supported()) return XXDEBUG_E_UNSUPPORTED;
    if (options->flags & (XXDEBUG_LAUNCH_NEW_CONSOLE | XXDEBUG_LAUNCH_CAPTURE_OUTPUT)) return XXDEBUG_E_UNSUPPORTED;
    if (strchr(path, '/') && realpath(path, resolved)) path = resolved;
    argc = options->argc > 0 && options->argv ? (size_t)options->argc : 1;
    if (argc > 65535) return XXDEBUG_E_INVALID_ARGUMENT;
    argv = calloc(argc + 1, sizeof(*argv));
    if (!argv) return XXDEBUG_E_OUT_OF_MEMORY;
    for (i = 0; i < argc; ++i) {
        argv[i] = (char *)(options->argc > 0 && options->argv ? options->argv[i] : path);
        if (!argv[i]) {
            free(argv);
            return XXDEBUG_E_INVALID_ARGUMENT;
        }
    }
    error = posix_spawnattr_init(&attr);
    if (error) {
        free(argv);
        return mac_error(st, (uint32_t)error);
    }
    error = posix_spawn_file_actions_init(&actions);
    if (error) {
        posix_spawnattr_destroy(&attr);
        free(argv);
        return mac_error(st, (uint32_t)error);
    }
    sigemptyset(&empty);
    sigfillset(&defaults);
    error = posix_spawnattr_setsigmask(&attr, &empty);
    if (!error) error = posix_spawnattr_setsigdefault(&attr, &defaults);
    if (!error) error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    if (!error) error = posix_spawnattr_setbinpref_np(&attr, 1, &preference, &selected);
    if (!error && selected != 1) error = ENOEXEC;
    if (!error && options->working_directory) error = posix_spawn_file_actions_addchdir_np(&actions, options->working_directory);
    if (!error && (options->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO)) {
        const int source[3] = {options->stdin_fd, options->stdout_fd, options->stderr_fd};
        /* Keep every source separate from the child destinations, including
         * caller-supplied fd0/1/2, aliases, and descriptors with CLOEXEC set. */
        for (int index = 0; index < 3 && !error; ++index) {
            stdio_copy[index] = fcntl(source[index], F_DUPFD_CLOEXEC, 3);
            if (stdio_copy[index] < 0) error = errno;
        }
        for (int index = 0; index < 3 && !error; ++index) error = posix_spawn_file_actions_adddup2(&actions, stdio_copy[index], index);
        for (int index = 0; index < 3 && !error; ++index) error = posix_spawn_file_actions_addclose(&actions, stdio_copy[index]);
    }
    if (!error) error = posix_spawnp(&pid, path, &actions, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    for (int index = 0; index < 3; ++index)
        if (stdio_copy[index] >= 0) close(stdio_copy[index]);
    free(argv);
    if (error) return mac_error(st, (uint32_t)error);
    result = mac_setup(st, pid, 1);
    if (result != XXDEBUG_OK) {
        uint32_t saved_error = xxdebug_os_error(st->owner);
        mac_setup_failure(st);
        xxdebug_backend_set_os_error(st->owner, saved_error);
    }
    return result;
}

static xxdebug_status mac_attach(void *state, uint64_t pid)
{
    mac_state *st = state;
    xxdebug_status result;
    if (!pid || pid > INT_MAX || pid == (uint64_t)getpid()) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->pid || st->traced) return XXDEBUG_E_STATE;
    if (!mac_attach_thread_supported()) return XXDEBUG_E_UNSUPPORTED;
    result = mac_setup(st, (pid_t)pid, 0);
    if (result != XXDEBUG_OK) {
        uint32_t saved_error = xxdebug_os_error(st->owner);
        mac_setup_failure(st);
        xxdebug_backend_set_os_error(st->owner, saved_error);
    }
    return result;
}

static void mac_module_event(mac_state *st, xxdebug_event *event, xxdebug_event_kind kind)
{
    memset(event, 0, sizeof(*event));
    event->kind = kind;
    event->pid = (uint64_t)st->pid;
    event->tid = st->event_tid;
    {
        mac_thread *thread = mac_find_thread(st, st->event_tid);
        event->address = thread ? mac_pc(thread->port) : 0;
    }
    event->u.module.base = st->base;
    event->u.module.entry = st->entry;
    event->u.module.size = st->image_size;
    event->u.module.path = st->path;
    event->u.module.mode = st->mode;
    event->u.module.is_exec = kind == XXDEBUG_EVENT_MODULE_LOADED;
}

static xxdebug_status mac_wait_event(void *state, xxdebug_event *event, uint32_t timeout_ms)
{
    mac_state *st = state;
    uint64_t start = mac_milliseconds();
    if (!st->pid || st->exited) return XXDEBUG_E_STATE;
    if (st->initial_pending) {
        st->initial_pending = 0;
        mac_module_event(st, event, XXDEBUG_EVENT_PROCESS_CREATED);
        return XXDEBUG_OK;
    }
    if (st->current_valid) return XXDEBUG_E_STATE;
    for (;;) {
        xxdebug_status result;
        int exited, got = 0;
        uint32_t wait_ms = MAC_POLL_MS;
        mac_pending *pending;
        mac_exception_message *message;
        int signal_number, expected_step, silent_step;
        uint64_t pc;
        result = mac_check_exit(st, event, &exited);
        if (result != XXDEBUG_OK || exited) return result;
        if (!st->pending.count) {
            uint64_t elapsed = mac_milliseconds() - start;
            if (timeout_ms != XXDEBUG_INFINITE) {
                if (elapsed >= timeout_ms) wait_ms = 0;
                else if (wait_ms > timeout_ms - elapsed) wait_ms = (uint32_t)(timeout_ms - elapsed);
            }
            result = mac_receive(st, wait_ms, &got);
            if (result != XXDEBUG_OK) return result;
            if (!got) {
                if (timeout_ms != XXDEBUG_INFINITE && mac_milliseconds() - start >= timeout_ms) return XXDEBUG_E_TIMEOUT;
                continue;
            }
        }
        result = mac_drain(st);
        if (result != XXDEBUG_OK) return result;
        if (!st->pending.count) continue;
        st->current = *XXDEBUG_VEC_AT(&st->pending, mac_pending, 0);
        xxdebug_vec_remove(&st->pending, 0);
        st->current_valid = 1;
        st->stopped = 1;
        pending = &st->current;
        message = &pending->message;
        st->event_tid = pending->tid;
        signal_number = mac_signal(pending);
        pc = mac_pc(message->thread.name);
        if (signal_number == SIGTRAP) {
            result = mac_check_exit(st, event, &exited);
            if (result != XXDEBUG_OK || exited) return result;
            if (st->exec_pending) {
                /* An exec may retain its task port. Retire old-image traps
                 * before step cleanup could write to the replacement image. */
                st->breakpoints.count = st->step_queue.count = 0;
                st->step_bp_id = 0;
                st->step_debug_valid = 0;
                st->step_tid = 0;
                st->internal_step = st->user_step = 0;
                result = mac_release_threads(st);
                if (result != XXDEBUG_OK) return result;
                st->exec_pending = 0;
                st->current.debugger_trap = 1;
                result = mac_refresh_image(st);
                if (result != XXDEBUG_OK) return result;
                mac_module_event(st, event, XXDEBUG_EVENT_MODULE_LOADED);
                return XXDEBUG_OK;
            }
        }
        expected_step = st->step_tid == pending->tid && message->exception == EXC_BREAKPOINT && message->code_count == 2 && message->code[0] == EXC_ARM_BREAKPOINT &&
                        message->code[1] == 0;
        if (expected_step) pending->debugger_trap = 1;
        silent_step = expected_step && st->internal_step && !st->user_step;
        /* An exception already in flight on another thread does not cancel
         * the selected thread's step. Keep its SS state and isolation until
         * that thread reports, and expose the unrelated event first. */
        if (st->step_tid == pending->tid) {
            result = mac_end_step(st);
            if (result != XXDEBUG_OK) return result;
            st->step_tid = 0;
            st->internal_step = st->user_step = 0;
        }
        if (signal_number == SIGSTOP && st->attach_stop_pending) {
            st->attach_stop_pending = 0;
            result = mac_resume(st, XXDEBUG_RESUME_CONTINUE, 0, 0);
            if (result != XXDEBUG_OK) return result;
            continue;
        }
        if (silent_step) {
            result = mac_resume(st, XXDEBUG_RESUME_CONTINUE, 0, 0);
            if (result != XXDEBUG_OK) return result;
            continue;
        }
        memset(event, 0, sizeof(*event));
        event->pid = (uint64_t)st->pid;
        event->tid = pending->tid;
        event->address = pc;
        if (signal_number == SIGSTOP && atomic_exchange(&st->break_requested, 0)) event->kind = XXDEBUG_EVENT_BREAK_IN;
        else if (expected_step) event->kind = XXDEBUG_EVENT_SINGLE_STEP;
        else if (message->exception == EXC_BREAKPOINT && message->code_count && message->code[0] == EXC_ARM_BREAKPOINT) {
            mac_breakpoint *bp = mac_bp_address(st, pc);
            event->kind = XXDEBUG_EVENT_BREAKPOINT;
            event->u.breakpoint.id = bp && bp->armed ? bp->id : 0;
            if (bp && bp->armed) pending->debugger_trap = 1;
            event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
        } else {
            event->kind = XXDEBUG_EVENT_EXCEPTION;
            event->u.exception.first_chance = 1;
            event->u.exception.os_code = signal_number ? (uint32_t)signal_number : (uint32_t)message->exception;
            event->u.exception.fault_address = message->code_count > 1 ? (uint64_t)message->code[1] : 0;
            if (signal_number) event->u.exception.code = signal_number == SIGABRT ? XXDEBUG_EXC_ABORT : XXDEBUG_EXC_SIGNAL;
            else if (message->exception == EXC_BAD_ACCESS) {
                arm_exception_state64_t fault;
                mach_msg_type_number_t count = ARM_EXCEPTION_STATE64_COUNT;
                event->u.exception.code = XXDEBUG_EXC_ACCESS_VIOLATION;
                if (thread_get_state(message->thread.name, ARM_EXCEPTION_STATE64, (thread_state_t)&fault, &count) == KERN_SUCCESS)
                    event->u.exception.is_write = (((fault.__esr >> 26) & 0x3fu) == 0x24u || ((fault.__esr >> 26) & 0x3fu) == 0x25u) && (fault.__esr & (1u << 6));
            } else if (message->exception == EXC_BAD_INSTRUCTION) event->u.exception.code = XXDEBUG_EXC_ILLEGAL_INSTRUCTION;
            else if (message->exception == EXC_ARITHMETIC) event->u.exception.code = XXDEBUG_EXC_FLOATING_POINT;
            else if (message->exception == EXC_BREAKPOINT) event->u.exception.code = XXDEBUG_EXC_BREAKPOINT;
            else event->u.exception.code = XXDEBUG_EXC_OTHER;
        }
        return XXDEBUG_OK;
    }
}

static xxdebug_status mac_queue_step(mac_state *st, uint64_t tid)
{
    size_t i;
    uint64_t *entry;
    for (i = 0; i < st->step_queue.count; ++i)
        if (*XXDEBUG_VEC_AT(&st->step_queue, uint64_t, i) == tid) return XXDEBUG_OK;
    entry = xxdebug_vec_push(&st->step_queue);
    if (!entry) return XXDEBUG_E_OUT_OF_MEMORY;
    *entry = tid;
    return XXDEBUG_OK;
}

static xxdebug_status mac_resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass_exception)
{
    mac_state *st = state;
    xxdebug_status result;
    mac_thread *thread;
    mac_breakpoint *bp = NULL;
    int want_step = mode == XXDEBUG_RESUME_STEP;
    int existing_step = st->step_tid != 0;
    uint64_t selected = tid ? tid : st->event_tid;
    if (!st->stopped || st->exited || st->initial_pending) return XXDEBUG_E_STATE;
    if (mode != XXDEBUG_RESUME_CONTINUE && mode != XXDEBUG_RESUME_STEP) return XXDEBUG_E_INVALID_ARGUMENT;
    /* Surface simultaneous exceptions before executing another instruction. */
    if (want_step && st->pending.count) return XXDEBUG_E_STATE;
    if (want_step && existing_step && selected != st->step_tid) return XXDEBUG_E_STATE;
    result = mac_repair_protection(st);
    if (result != XXDEBUG_OK) return result;
    if (st->current_valid && st->current.message.exception == EXC_BREAKPOINT && st->current.message.code_count == 2 && st->current.message.code[1] != 0 &&
        !pass_exception) {
        uint64_t pc = mac_pc(st->current.message.thread.name);
        bp = mac_bp_address(st, pc);
        if (bp && bp->armed) {
            result = mac_queue_step(st, st->current.tid);
            if (result != XXDEBUG_OK) return result;
        } else if (st->current.message.code[0] == EXC_ARM_BREAKPOINT) {
            /* A BRK compiled into the program has no saved instruction.
             * Handling it continues at the following instruction. */
            arm_thread_state64_t registers;
            uint32_t instruction = 0;
            if (mac_raw_read(st, pc, &instruction, sizeof(instruction), NULL) == XXDEBUG_OK && (instruction & UINT32_C(0xffe0001f)) == MAC_BRK &&
                mac_get_gpr(st->current.message.thread.name, &registers) == KERN_SUCCESS) {
                arm_thread_state64_set_pc_fptr(registers, mac_code_pointer(pc + 4));
                result = mac_kern(st, mac_set_gpr(st->current.message.thread.name, &registers));
                if (result != XXDEBUG_OK) return result;
            }
        }
    }
    bp = NULL;
    if (existing_step) {
        if (want_step) st->user_step = 1;
    } else if (!st->pending.count) {
        if (want_step) {
            size_t i;
            thread = mac_find_thread(st, selected);
            if (!thread) return XXDEBUG_E_NOT_FOUND;
            bp = mac_bp_address(st, mac_pc(thread->port));
            if (bp && !bp->armed) bp = NULL;
            for (i = st->step_queue.count; i > 0; --i)
                if (*XXDEBUG_VEC_AT(&st->step_queue, uint64_t, i - 1) == selected) xxdebug_vec_remove(&st->step_queue, i - 1);
        } else {
            while (st->step_queue.count) {
                selected = *XXDEBUG_VEC_AT(&st->step_queue, uint64_t, 0);
                xxdebug_vec_remove(&st->step_queue, 0);
                thread = mac_find_thread(st, selected);
                bp = thread ? mac_bp_address(st, mac_pc(thread->port)) : NULL;
                if (bp && bp->armed) break;
                bp = NULL;
            }
        }
        if (want_step || bp) {
            result = mac_begin_step(st, selected, bp, want_step);
            if (result != XXDEBUG_OK) return result;
        }
    }
    if (st->current_valid) {
        result = mac_reply_pending(st, &st->current, pass_exception);
        if (result != XXDEBUG_OK) {
            if (!existing_step) mac_end_step(st);
            return result;
        }
        st->current_valid = 0;
    }
    if (!st->pending.count) {
        result = mac_release_task(st);
        if (result != XXDEBUG_OK) {
            if (!existing_step) mac_end_step(st);
            return result;
        }
    }
    st->stopped = 0;
    return XXDEBUG_OK;
}

static xxdebug_status mac_break_in(void *state)
{
    mac_state *st = state;
    if (st->pid <= 0 || st->exited) return XXDEBUG_E_STATE;
    if (atomic_exchange(&st->break_requested, 1)) return XXDEBUG_OK;
    if (kill(st->pid, SIGSTOP) != 0) {
        atomic_store(&st->break_requested, 0);
        return mac_error(st, (uint32_t)errno);
    }
    return XXDEBUG_OK;
}

static int mac_our_trap(mac_state *st, const mac_pending *pending)
{
    const mac_exception_message *message = &pending->message;
    mac_breakpoint *bp;
    if (pending->debugger_trap) return 1;
    if (message->exception != EXC_BREAKPOINT || message->code_count < 2 || message->code[0] != EXC_ARM_BREAKPOINT) return 0;
    if (message->code[1] == 0) return pending->tid == st->step_tid;
    bp = mac_bp_address(st, mac_pc(message->thread.name));
    return bp && bp->armed;
}

static xxdebug_status mac_detach(void *state)
{
    mac_state *st = state;
    xxdebug_status result;
    size_t i;
    uint64_t start;
    uint64_t detached_step_tid = st->step_tid;
    if (!st->pid || st->exited) {
        mac_dispose(st);
        return XXDEBUG_OK;
    }
    result = mac_suspend(st);
    if (result != XXDEBUG_OK) return result;
    st->stopped = 1;
    result = mac_drain(st);
    if (result != XXDEBUG_OK) return result;
    if (st->current_valid) st->current.debugger_trap = mac_our_trap(st, &st->current);
    for (i = 0; i < st->pending.count; ++i) {
        mac_pending *pending = XXDEBUG_VEC_AT(&st->pending, mac_pending, i);
        pending->debugger_trap = mac_our_trap(st, pending);
    }
    result = mac_end_step(st);
    if (result != XXDEBUG_OK) return result;
    st->step_tid = 0;
    for (i = 0; i < st->breakpoints.count; ++i) {
        mac_breakpoint *bp = XXDEBUG_VEC_AT(&st->breakpoints, mac_breakpoint, i);
        if (bp->armed) {
            result = mac_patch(st, bp, 0);
            if (result != XXDEBUG_OK) return result;
        }
    }
    st->step_queue.count = 0;
    result = mac_repair_protection(st);
    if (result != XXDEBUG_OK) return result;
    if (st->traced) {
        int have_stop = st->current_valid && mac_signal(&st->current) == SIGSTOP;
        for (i = 0; i < st->pending.count; ++i)
            if (mac_signal(XXDEBUG_VEC_AT(&st->pending, mac_pending, i)) == SIGSTOP) have_stop = 1;
        if (!have_stop && kill(st->pid, SIGSTOP) != 0) return mac_error(st, (uint32_t)errno);
        /* Deliver retained real exceptions; suppress only debugger-generated
         * SIGSTOP. A SIGSTOP reply deliberately skips PT_THUPDATE, preserving
         * BSD SSTOP until PT_DETACH, as required by Darwin's ptrace contract. */
        if (st->current_valid) {
            if (mac_signal(&st->current) != SIGSTOP) {
                result = mac_reply_pending(st, &st->current, !st->current.debugger_trap);
                if (result != XXDEBUG_OK) return result;
                st->current_valid = 0;
            }
        }
        for (i = 0; i < st->pending.count;) {
            mac_pending *pending = XXDEBUG_VEC_AT(&st->pending, mac_pending, i);
            if (mac_signal(pending) == SIGSTOP) {
                ++i;
                continue;
            }
            result = mac_reply_pending(st, pending, !pending->debugger_trap);
            if (result != XXDEBUG_OK) return result;
            xxdebug_vec_remove(&st->pending, i);
        }
        start = mac_milliseconds();
        while (!have_stop) {
            int got = 0, exited;
            xxdebug_event event;
            result = mac_release_task(st);
            if (result != XXDEBUG_OK) return result;
            st->stopped = 0;
            result = mac_receive(st, MAC_POLL_MS, &got);
            if (result != XXDEBUG_OK) return result;
            result = mac_check_exit(st, &event, &exited);
            if (result != XXDEBUG_OK || exited) return result;
            for (i = 0; i < st->pending.count;) {
                mac_pending *pending = XXDEBUG_VEC_AT(&st->pending, mac_pending, i);
                if (mac_signal(pending) == SIGSTOP) {
                    have_stop = 1;
                    ++i;
                    continue;
                }
                /* A trap already in flight before suspension can arrive
                 * after its instruction/SS bit was restored. Retain the
                 * address table and selected TID through the whole detach. */
                if (pending->message.exception == EXC_BREAKPOINT && pending->message.code_count == 2 && pending->message.code[0] == EXC_ARM_BREAKPOINT &&
                    ((pending->message.code[1] == 0 && pending->tid == detached_step_tid) ||
                     (pending->message.code[1] != 0 && mac_bp_address(st, mac_pc(pending->message.thread.name)))))
                    pending->debugger_trap = 1;
                result = mac_reply_pending(st, pending, !pending->debugger_trap);
                if (result != XXDEBUG_OK) return result;
                xxdebug_vec_remove(&st->pending, i);
            }
            if (mac_milliseconds() - start >= 5000) return XXDEBUG_E_TIMEOUT;
        }
        result = mac_restore_ports(st);
        if (result != XXDEBUG_OK) return result;
        /* Keep the Mach exception blocked until the BSD trace state is
         * detached, so no instruction runs between detach and restoration. */
        if (ptrace(PT_DETACH, st->pid, (caddr_t)1, 0) != 0) return mac_error(st, (uint32_t)errno);
        st->traced = 0;
    } else {
        result = mac_restore_ports(st);
        if (result != XXDEBUG_OK) return result;
    }
    if (st->current_valid) {
        result = mac_reply_pending(st, &st->current, 0);
        if (result != XXDEBUG_OK) return result;
        st->current_valid = 0;
    }
    for (i = 0; i < st->pending.count; ++i) {
        result = mac_reply_pending(st, XXDEBUG_VEC_AT(&st->pending, mac_pending, i), 0);
        if (result != XXDEBUG_OK) return result;
    }
    st->pending.count = 0;
    result = mac_release_task(st);
    if (result != XXDEBUG_OK) return result;
    mac_dispose(st);
    return XXDEBUG_OK;
}

static xxdebug_status mac_terminate(void *state, int exit_code)
{
    mac_state *st = state;
    kern_return_t kr;
    (void)exit_code; /* Darwin SIGKILL has no caller-selected exit status. */
    if (!st->pid || st->exited) return XXDEBUG_E_STATE;
    if (kill(st->pid, SIGKILL) != 0) return mac_error(st, (uint32_t)errno);
    kr = task_terminate(st->task);
    if (kr != KERN_SUCCESS && kr != KERN_TERMINATED && kr != MACH_SEND_INVALID_DEST) return mac_kern(st, kr);
    st->stopped = 0;
    st->initial_pending = 0;
    if (st->current_valid) {
        mac_destroy_message(&st->current.message);
        st->current_valid = 0;
    }
    return XXDEBUG_OK;
}

static void mac_close(void *state)
{
    mac_state *st = state;
    if (!st) return;
    if (st->pid && !st->exited) {
        if (st->launched) {
            pid_t pid = st->pid;
            (void)mac_terminate(st, 0);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
            }
        } else {
            xxdebug_status result = mac_detach(st);
            if (result != XXDEBUG_OK) {
                /* Do not kill or blindly resume an attached target after a
                 * failed trap/protection repair. Retain the backend state and
                 * its ports, rather than discard the only restoration data.
                 * The public detach call is the recoverable/error-reporting
                 * API; destroy remains best-effort and never kills attaches. */
                st->owner = NULL;
                return;
            }
        }
    }
    mac_dispose(st);
    xxdebug_vec_free(&st->threads);
    xxdebug_vec_free(&st->breakpoints);
    xxdebug_vec_free(&st->pending);
    xxdebug_vec_free(&st->step_queue);
    free(st);
}

static const xxdebug_backend mac_backend = {XXDEBUG_BACKEND_ABI,
                                            "macos-mach-arm64",
                                            XXDEBUG_CAP_ATTACH | XXDEBUG_CAP_THREADS | XXDEBUG_CAP_OWN_BREAKPOINTS | XXDEBUG_CAP_BREAK_IN,
                                            mac_open,
                                            mac_close,
                                            mac_launch,
                                            mac_attach,
                                            mac_detach,
                                            mac_terminate,
                                            mac_wait_event,
                                            mac_resume,
                                            mac_break_in,
                                            mac_read_memory,
                                            mac_write_memory,
                                            mac_get_x86,
                                            mac_set_x86,
                                            mac_list_threads,
                                            mac_set_breakpoint,
                                            mac_remove_breakpoint,
                                            NULL,
                                            NULL,
                                            mac_get_arm64_regs,
                                            mac_set_arm64_regs,
                                            mac_get_mode,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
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

const xxdebug_backend *xxdebug_backend_macos(void)
{
    return &mac_backend;
}

#else
const xxdebug_backend *xxdebug_backend_macos(void)
{
    return NULL;
}
#endif
