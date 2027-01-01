/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "xxdebug_internal.h"
#include "backends/xxdebug_pages_protocol.h"

#include <cdisasm/cdisasm.h>
#include <cdisasm/cdisasm_format.h>

#include <xxfclib/data/xx_data.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XXDEBUG_INT3 0xCCu
#define XXDEBUG_DR7_ENABLE_MASK UINT64_C(0xFF)
#define XXDEBUG_DR6_HIT_MASK UINT64_C(0xF)
#define XXDEBUG_MORIBUND 32u

typedef enum xxdebug_target_state {
    XXDEBUG_TARGET_NONE = 0, /* nothing launched or attached */
    XXDEBUG_TARGET_RUNNING,  /* resumed; an event is expected */
    XXDEBUG_TARGET_STOPPED,  /* an event was reported, target frozen */
    XXDEBUG_TARGET_EXITED
} xxdebug_target_state;

typedef struct xxdebug_bp_entry {
    xxdebug_breakpoint pub;
    char condition[XXDEBUG_CONDITION_SIZE];
    char log_template[XXDEBUG_LOG_TEMPLATE_SIZE];
    xxdebug_bp_policy policy; /* Core-owned; does not alter backend/public ABI. */
    xxdebug_sw_encoding encoding;
    uint8_t saved[2]; /* Original bytes under the software patch. */
    uint8_t patch[2];
    uint8_t width;
    uint8_t inserted;      /* Patch currently in memory (or awaiting recovery). */
    uint8_t backend_owned; /* handled by backend->set_breakpoint */
    uint8_t internal;      /* entry-point break, invisible to listings */
    int hw_slot;           /* DR0-DR3 slot, -1 when none */
    int patch_lost;
#ifdef XXDEBUG_HAVE_LINUX
    uint64_t file_device, file_inode, file_offset;
    int file_seen;
#endif
} xxdebug_bp_entry;

typedef struct xxdebug_retired_patch {
    uint64_t address;
    xxdebug_sw_encoding encoding;
    uint8_t saved[2], patch[2], width;
} xxdebug_retired_patch;

typedef struct {
    uint32_t exp_rva, exp_size, nfunc, nnames;
    uint32_t *func;  /* AddressOfFunctions */
    uint32_t *names; /* AddressOfNames */
    uint16_t *ords;  /* AddressOfNameOrdinals */
} sym_table;

typedef struct {
    uint64_t base, size;
    int exports_checked;
    sym_table exports;
} xxdebug_module;

struct xxdebug {
    xxdebug_log_sink log_sink;
    void *log_user;
    int skip_condition;
    char condition_error[128];
    xxdebug_x86_profile profile;
    int att_syntax;
    const xxdebug_backend *backend;
    void *state;
    xxdebug_callbacks callbacks;
    xxdebug_target_state target;
    uint64_t pid;
    uint64_t current_tid;
    xxdebug_mode mode;
    xxdebug_vec breakpoints; /* xxdebug_bp_entry */
    uint32_t next_id;
    uint32_t entry_bp_id;
    xxdebug_heap_observer heap_observer;
    void *heap_user;
    int break_on_entry;
    int attached;
    int last_was_exception;
    /* Thread and IP of the last reported stop; resuming a thread still
     * there steps over an execute breakpoint instead of re-hitting it. */
    uint64_t parked_tid;
    uint64_t parked_ip;
    /* Step-over of a breakpoint the current thread is sitting on. */
    int stepover_active;
    uint64_t stepover_tid;
    uint32_t stepover_bp_id;
    uint64_t stepover_address;
    int stepover_software;
    xxdebug_resume_mode stepover_then;
    struct {
        uint64_t tid;
        xxdebug_step_sample sample;
        int running, data;
    } monitor;
    int user_step_pending;
    uint64_t user_step_tid;
    volatile int break_requested;
    xxdebug_poll_fn poll;
    void *poll_context;
    uint32_t os_error;
    /* Addresses whose INT3 was recently taken out of memory. A thread may
     * have trapped on one just before (its event still queued); such a
     * stale trap is rewound and swallowed. */
    xxdebug_retired_patch moribund[XXDEBUG_MORIBUND];
    unsigned moribund_next;
    unsigned moribund_count;
    xxdebug_vec modules; /* xxdebug_module, including cached PE exports */
    char sym_name[256]; /* the last name xxdebug_symbol_name returned */
};

static void xxdebug_note_module(xxdebug *d, uint64_t base, uint64_t size);
static void xxdebug_forget_module(xxdebug *d, uint64_t base);
static void xxdebug_forget_modules(xxdebug *d);

/* ------------------------------------------------------------------------ */
/*  Helpers                                                                 */
/* ------------------------------------------------------------------------ */

void xxdebug_vec_init(xxdebug_vec *vec, size_t item_size)
{
    memset(vec, 0, sizeof(*vec));
    vec->item_size = item_size;
}

void xxdebug_vec_free(xxdebug_vec *vec)
{
    free(vec->data);
    vec->data = NULL;
    vec->count = 0;
    vec->capacity = 0;
}

void *xxdebug_vec_push(xxdebug_vec *vec)
{
    void *slot;

    if (vec->count == vec->capacity) {
        size_t capacity = vec->capacity == 0 ? 8u : vec->capacity * 2u;
        void *data = realloc(vec->data, capacity * vec->item_size);
        if (data == NULL) return NULL;
        vec->data = data;
        vec->capacity = capacity;
    }
    slot = (uint8_t *)vec->data + vec->count * vec->item_size;
    memset(slot, 0, vec->item_size);
    ++vec->count;
    return slot;
}

void xxdebug_vec_remove(xxdebug_vec *vec, size_t index)
{
    uint8_t *base = (uint8_t *)vec->data;

    if (index >= vec->count) return;
    memmove(base + index * vec->item_size, base + (index + 1u) * vec->item_size, (vec->count - index - 1u) * vec->item_size);
    --vec->count;
}

char *xxdebug_strdup(const char *text)
{
    size_t length;
    char *copy;

    if (text == NULL) return NULL;
    length = strlen(text);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) memcpy(copy, text, length + 1u);
    return copy;
}

uint64_t xxdebug_mode_mask(xxdebug_mode mode)
{
    if (mode == XXDEBUG_MODE_X86_16 || mode == XXDEBUG_MODE_Z80 || mode == XXDEBUG_MODE_8080) return UINT64_C(0xFFFF);
    if (mode == XXDEBUG_MODE_SPARC32 || mode == XXDEBUG_MODE_RISCV32 || mode == XXDEBUG_MODE_PPC32_BE || mode == XXDEBUG_MODE_PPC32_LE ||
        mode == XXDEBUG_MODE_M68K || mode == XXDEBUG_MODE_X86_32 || mode == XXDEBUG_MODE_ARM_A32 || mode == XXDEBUG_MODE_ARM_T32 || mode == XXDEBUG_MODE_MIPS32 || mode == XXDEBUG_MODE_MIPS32_BE)
        return UINT64_C(0xFFFFFFFF);
    return UINT64_MAX;
}

void xxdebug_backend_set_os_error(xxdebug *owner, uint32_t code)
{
    if (owner != NULL) owner->os_error = code;
}

uint32_t xxdebug_os_error(const xxdebug *debugger)
{
    return debugger == NULL ? 0u : debugger->os_error;
}

const char *xxdebug_os_error_text(const xxdebug *debugger)
{
#ifdef XXDEBUG_HAVE_LINUX
    if (debugger && debugger->backend == xxdebug_backend_linux() && debugger->os_error)
        return strerror((int)debugger->os_error);
#else
    (void)debugger;
#endif
    return NULL;
}

static xxdebug_bp_entry *bp_at(xxdebug *debugger, size_t index)
{
    return XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, index);
}

static xxdebug_bp_entry *bp_find_id(xxdebug *debugger, uint32_t id, size_t *index)
{
    size_t i;

    for (i = 0; i < debugger->breakpoints.count; ++i) {
        if (bp_at(debugger, i)->pub.id == id) {
            if (index != NULL) *index = i;
            return bp_at(debugger, i);
        }
    }
    return NULL;
}

/* Enabled core-managed execute breakpoint (software or debug-register)
 * placed at address. */
static xxdebug_bp_entry *bp_find_exec(xxdebug *debugger, uint64_t address, int want_software)
{
    size_t i;

    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (bp->backend_owned || !bp->pub.enabled || bp->pub.address != address) continue;
        if (want_software && bp->pub.type == XXDEBUG_BP_SOFTWARE && bp->inserted) return bp;
        if (!want_software && bp->pub.type == XXDEBUG_BP_HW_EXECUTE && bp->hw_slot >= 0) return bp;
    }
    return NULL;
}

static int target_live(const xxdebug *debugger)
{
    return debugger->target == XXDEBUG_TARGET_RUNNING || debugger->target == XXDEBUG_TARGET_STOPPED;
}

static int target_created(const xxdebug *debugger)
{
    /* The process exists in memory once its first event was seen. */
    return target_live(debugger) && debugger->pid != 0;
}

/* ------------------------------------------------------------------------ */
/*  Raw backend memory                                                      */
/* ------------------------------------------------------------------------ */

static xxdebug_status raw_read(xxdebug *debugger, uint64_t address, void *buffer, size_t size, size_t *done)
{
    size_t local = 0;
    if (done == NULL) done = &local;
    *done = 0;
    return debugger->backend->read_memory(debugger->state, address, buffer, size, done);
}

static xxdebug_status raw_write(xxdebug *debugger, uint64_t address, const void *buffer, size_t size)
{
    size_t done = 0;
    xxdebug_status status = debugger->backend->write_memory(debugger->state, address, buffer, size, &done);
    if (status == XXDEBUG_OK && done != size) status = XXDEBUG_E_ACCESS;
    return status;
}

/* ------------------------------------------------------------------------ */
/*  Software breakpoints                                                    */
/* ------------------------------------------------------------------------ */

static int sw_bytes(xxdebug_sw_encoding encoding, uint8_t bytes[2])
{
    switch (encoding) {
        case XXDEBUG_SW_DEFAULT:
        case XXDEBUG_SW_INT3: bytes[0] = 0xCC; return 1;
        case XXDEBUG_SW_ICEBP: bytes[0] = 0xF1; return 1;
        case XXDEBUG_SW_INT3_LONG:
            bytes[0] = 0xCD;
            bytes[1] = 0x03;
            return 2;
        case XXDEBUG_SW_UD2:
            bytes[0] = 0x0F;
            bytes[1] = 0x0B;
            return 2;
        case XXDEBUG_SW_HLT: bytes[0] = 0xF4; return 1;
        default: return 0;
    }
}

static int sw_conflict(xxdebug *debugger, const xxdebug_bp_entry *ignore, uint64_t address, const uint8_t patch[2], uint8_t width)
{
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *other = bp_at(debugger, i);
        if (other == ignore || other->backend_owned || other->pub.type != XXDEBUG_BP_SOFTWARE) continue;
        if (address <= other->pub.address ? other->pub.address - address >= width : address - other->pub.address >= other->width) continue;
        if (address == other->pub.address && width == other->width && !memcmp(patch, other->patch, width)) continue;
        return 1;
    }
    return 0;
}

/* Two-byte patches must fit within one original instruction so reinserting
 * after a single-step cannot overwrite the next instruction's current PC. */
static xxdebug_status sw_instruction_valid(xxdebug *debugger, uint64_t address, uint64_t write_address, const uint8_t *write_data, size_t write_size)
{
    uint8_t code[15];
    size_t got = 0;
    xxdebug_mode mode;
    cdisasm_mode decode_mode;
    cdisasm_x86_instruction instruction;
    cdisasm_x86_decode_flags flags;
    xxdebug_status status;
    uint32_t length;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    status = xxdebug_get_mode(debugger, 0, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_X86_16 && mode != XXDEBUG_MODE_X86_32 && mode != XXDEBUG_MODE_X86_64) return XXDEBUG_E_UNSUPPORTED;
    decode_mode = mode == XXDEBUG_MODE_X86_16 ? CDISASM_X86_MODE_16 : mode == XXDEBUG_MODE_X86_32 ? CDISASM_X86_MODE_32 : CDISASM_X86_MODE_64;
    (void)xxdebug_read_memory(debugger, address, code, sizeof(code), &got);
    if (got < 2) return XXDEBUG_E_ACCESS;
    for (size_t byte = 0; byte < got; ++byte) {
        if (byte > UINT64_MAX - address) break;
        uint64_t location = address + byte;
        if (write_data && location >= write_address && location - write_address < write_size) code[byte] = write_data[location - write_address];
    }
    memset(&instruction, 0, sizeof(instruction));
    int have_flags = cdisasm_x86_cpu_decode_flag_mask(CDISASM_CPU_X86, decode_mode, &flags) == CDISASM_STATUS_OK;
    length = cdisasm_x86_decode(CDISASM_CPU_X86, decode_mode, code, got, address, have_flags ? &flags : NULL, &instruction);
    if (!length && got >= 4 && code[0] == 0xF3 && code[1] == 0x0F && code[2] == 0x1E && (code[3] == 0xFA || code[3] == 0xFB)) length = 4;
    return length >= 2 ? XXDEBUG_OK : XXDEBUG_E_INVALID_ARGUMENT;
}

#ifdef XXDEBUG_HAVE_LINUX
static void remember_file(void *user, const xxdebug_file_range *range)
{
    xxdebug_bp_entry *bp = user;
    uint64_t address = bp->pub.address;
    if (address < range->start || address >= range->end || range->end - address < bp->width) return;
    bp->file_inode = range->inode;
    bp->file_device = range->device;
    bp->file_offset = range->offset + (address - range->start);
}

static void match_file(void *user, const xxdebug_file_range *range)
{
    xxdebug *d = user;
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(d, i);
        uint64_t address = bp->pub.address;
        if (bp->file_inode == range->inode && bp->file_device == range->device &&
            address >= range->start && address < range->end &&
            bp->file_offset == range->offset + (address - range->start)) bp->file_seen = 1;
    }
}

static int patch_missing(xxdebug *d, const xxdebug_bp_entry *bp)
{
    uint8_t bytes[2];
    size_t done = 0;
    return raw_read(d, bp->pub.address, bytes, bp->width, &done) == XXDEBUG_OK &&
           done == bp->width && memcmp(bytes, bp->patch, done) != 0;
}

/* A dlclose can discard a private text page and a later dlopen can reuse
 * its address, even for the same inode. Never write the original bytes into
 * the replacement. Keep the public record disabled for inspection/removal. */
static int tracked_patch(const xxdebug *d, const xxdebug_bp_entry *bp)
{
    if (!bp->file_inode) return 0;
    if (bp->inserted == 1) return 1;
    return !bp->inserted && bp->pub.enabled && d->stepover_active && d->stepover_software &&
           d->stepover_address == bp->pub.address;
}

static void reconcile_file_patches(xxdebug *d, const xxdebug_event *event)
{
    if (d->backend != xxdebug_backend_linux() || event->kind == XXDEBUG_EVENT_PROCESS_EXITED ||
        event->kind == XXDEBUG_EVENT_PROCESS_CREATED || (event->kind == XXDEBUG_EVENT_MODULE_LOADED && event->u.module.is_exec)) return;
    int tracked = 0;
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(d, i);
        bp->file_seen = 0;
        if (tracked_patch(d, bp)) tracked = 1;
    }
    if (!tracked) return;
    /* Avoid walking /proc for ordinary single-step and trace instructions. */
    if (event->kind == XXDEBUG_EVENT_SINGLE_STEP && !xxdebug_linux_mapping_changed(d->state, event->tid)) return;
    if (!xxdebug_linux_file_ranges(d->state, match_file, d)) return;
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(d, i);
        if (!tracked_patch(d, bp) || (bp->file_seen && (!bp->inserted || !patch_missing(d, bp)))) continue;
        bp->inserted = 0;
        bp->pub.enabled = 0;
        bp->patch_lost = 1;
        for (unsigned j = 0; j < d->moribund_count; ++j)
            if (d->moribund[j].address == bp->pub.address) d->moribund[j].width = 0;
    }
}
#endif

static xxdebug_status sw_insert(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    xxdebug_status status;
    size_t i, done = 0;

    if (bp->inserted) return bp->inserted == 1 ? XXDEBUG_OK : XXDEBUG_E_STATE;
    if (sw_conflict(debugger, bp, bp->pub.address, bp->patch, bp->width)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (bp->width == 2) {
        status = sw_instruction_valid(debugger, bp->pub.address, 0, NULL, 0);
        if (status != XXDEBUG_OK) return status;
    }
    /* An identical breakpoint at the same address already owns the patch. */
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *other = bp_at(debugger, i);
        if (other != bp && other->inserted && other->pub.address == bp->pub.address) {
            if (other->inserted != 1) return XXDEBUG_E_STATE;
            memcpy(bp->saved, other->saved, bp->width);
            bp->inserted = 1;
            return XXDEBUG_OK;
        }
    }
    status = raw_read(debugger, bp->pub.address, bp->saved, bp->width, &done);
    if (status == XXDEBUG_OK && done != bp->width) status = XXDEBUG_E_ACCESS;
    if (status != XXDEBUG_OK) return status;
    status = raw_write(debugger, bp->pub.address, bp->patch, bp->width);
    if (status != XXDEBUG_OK) {
        /* A backend can modify a prefix before reporting failure. Never
         * forget the saved originals if restoration also fails. */
        if (raw_write(debugger, bp->pub.address, bp->saved, bp->width) != XXDEBUG_OK) bp->inserted = 2;
        return status;
    }
    bp->inserted = 1;
    return XXDEBUG_OK;
}

static xxdebug_status sw_arm(xxdebug *d, xxdebug_bp_entry *bp)
{
    xxdebug_status status = sw_insert(d, bp);
    if (status != XXDEBUG_OK) return status;
    bp->patch_lost = 0;
#ifdef XXDEBUG_HAVE_LINUX
    bp->file_inode = 0;
    if (bp->internal != 1 && d->backend == xxdebug_backend_linux())
        (void)xxdebug_linux_file_ranges(d->state, remember_file, bp);
#endif
    return status;
}

static xxdebug_status sw_restore_bytes(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    xxdebug_status status;
    if (debugger->target == XXDEBUG_TARGET_EXITED) {
        bp->inserted = 0;
        return XXDEBUG_OK;
    }
    status = raw_write(debugger, bp->pub.address, bp->saved, bp->width);
    if (status != XXDEBUG_OK) {
        /* Keep a failed restore represented and try to leave the installed
         * patch coherent. A subsequent removal can retry the saved bytes. */
        if (raw_write(debugger, bp->pub.address, bp->patch, bp->width) != XXDEBUG_OK) bp->inserted = 2;
        return status;
    }
    bp->inserted = 0;
    if (bp->encoding <= XXDEBUG_SW_INT3_LONG) {
        xxdebug_retired_patch *retired = &debugger->moribund[debugger->moribund_next];
        retired->address = bp->pub.address;
        retired->encoding = bp->encoding;
        retired->width = bp->width;
        memcpy(retired->saved, bp->saved, bp->width);
        memcpy(retired->patch, bp->patch, bp->width);
        debugger->moribund_next = (debugger->moribund_next + 1u) % XXDEBUG_MORIBUND;
        if (debugger->moribund_count < XXDEBUG_MORIBUND) ++debugger->moribund_count;
    }
    return XXDEBUG_OK;
}

static xxdebug_status sw_remove(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    if (!bp->inserted) return XXDEBUG_OK;
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *other = bp_at(debugger, i);
        if (other != bp && other->inserted && other->pub.address == bp->pub.address) {
            bp->inserted = 0;
            return XXDEBUG_OK; /* Still needed by the other identical entry. */
        }
    }
    return sw_restore_bytes(debugger, bp);
}

static xxdebug_status sw_lift_address(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    xxdebug_status status = sw_restore_bytes(debugger, bp);
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *other = bp_at(debugger, i);
        if (other->backend_owned || other->pub.type != XXDEBUG_BP_SOFTWARE || other->pub.address != bp->pub.address || !other->inserted) continue;
        if (status == XXDEBUG_OK) other->inserted = 0;
        else if (bp->inserted == 2) other->inserted = 2;
    }
    return status;
}

static int sw_origin_matches(const xxdebug *debugger, const xxdebug_event *event, xxdebug_sw_encoding encoding)
{
    switch (encoding) {
        case XXDEBUG_SW_DEFAULT:
        case XXDEBUG_SW_INT3:
        case XXDEBUG_SW_INT3_LONG:
            return event->kind == XXDEBUG_EVENT_BREAKPOINT &&
                   ((event->reserved & XXDEBUG_EVENT_ORIGIN_X86_INT3) || (!(debugger->backend->caps & XXDEBUG_CAP_SOFTWARE_ENCODINGS) && !event->reserved));
        case XXDEBUG_SW_ICEBP:
            return (event->kind == XXDEBUG_EVENT_BREAKPOINT || event->kind == XXDEBUG_EVENT_SINGLE_STEP) && (event->reserved & XXDEBUG_EVENT_ORIGIN_X86_ICEBP) &&
                   (event->kind != XXDEBUG_EVENT_SINGLE_STEP || !(event->u.step.dr6 & UINT64_C(0xE00F)));
        case XXDEBUG_SW_UD2:
            return event->kind == XXDEBUG_EVENT_EXCEPTION && event->u.exception.code == XXDEBUG_EXC_ILLEGAL_INSTRUCTION &&
                   (event->reserved & XXDEBUG_EVENT_ORIGIN_X86_UD);
        case XXDEBUG_SW_HLT:
            return event->kind == XXDEBUG_EVENT_EXCEPTION &&
                   (event->u.exception.code == XXDEBUG_EXC_PRIVILEGED || event->u.exception.code == XXDEBUG_EXC_ACCESS_VIOLATION) &&
                   (event->reserved & XXDEBUG_EVENT_ORIGIN_X86_GP);
        default: return 0;
    }
}

static xxdebug_bp_entry *sw_match_event(xxdebug *debugger, xxdebug_event *event, xxdebug_x86_regs *regs)
{
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        uint8_t bytes[2];
        size_t done = 0;
        if (bp->backend_owned || !bp->pub.enabled || bp->inserted != 1 || bp->pub.type != XXDEBUG_BP_SOFTWARE || !sw_origin_matches(debugger, event, bp->encoding))
            continue;
        unsigned advance = bp->encoding == XXDEBUG_SW_UD2 || bp->encoding == XXDEBUG_SW_HLT ? 0 : bp->width;
        if (regs->pc < advance || regs->pc - advance != bp->pub.address) continue;
        if (raw_read(debugger, bp->pub.address, bytes, bp->width, &done) != XXDEBUG_OK || done != bp->width || memcmp(bytes, bp->patch, bp->width)) continue;
        if (advance) {
            regs->ip -= advance;
            if (debugger->backend->set_regs(debugger->state, event->tid, regs) != XXDEBUG_OK) return NULL;
        }
        return bp;
    }
    return NULL;
}

/* Only trap encodings advance PC. Fault encodings remain visible exceptions
 * after removal, already at the original instruction, avoiding false matches
 * against an unrelated illegal-instruction or protection fault. */
static int sw_stale_trap(xxdebug *debugger, const xxdebug_event *event, xxdebug_x86_regs *regs)
{
    for (unsigned i = 0; i < debugger->moribund_count; ++i) {
        const xxdebug_retired_patch *retired = &debugger->moribund[i];
        uint8_t bytes[2];
        size_t done = 0;
        if (!retired->width || !sw_origin_matches(debugger, event, retired->encoding) || regs->pc < retired->width || regs->pc - retired->width != retired->address)
            continue;
        if (raw_read(debugger, retired->address, bytes, retired->width, &done) != XXDEBUG_OK || done != retired->width || memcmp(bytes, retired->saved, retired->width) ||
            !memcmp(bytes, retired->patch, retired->width))
            continue;
        regs->ip -= retired->width;
        return debugger->backend->set_regs(debugger->state, event->tid, regs) == XXDEBUG_OK;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/*  Debug-register breakpoints                                              */
/* ------------------------------------------------------------------------ */

static uint64_t dr7_len_bits(uint32_t size)
{
    switch (size) {
        case 2: return 1u;
        case 4: return 3u;
        case 8: return 2u;
        default: return 0u;
    }
}

static uint64_t dr7_rw_bits(xxdebug_bp_type type)
{
    switch (type) {
        case XXDEBUG_BP_HW_WRITE: return 1u;
        case XXDEBUG_BP_HW_ACCESS: return 3u;
        default: return 0u;
    }
}

static void hw_compose(xxdebug *debugger, xxdebug_x86_regs *regs)
{
    uint64_t dr7 = regs->dr[7];
    size_t i;
    int slot;

    for (slot = 0; slot < 4; ++slot) {
        dr7 &= ~(UINT64_C(3) << (slot * 2));
        dr7 &= ~(UINT64_C(0xF) << (16 + slot * 4));
    }
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (bp->backend_owned || bp->hw_slot < 0 || !bp->pub.enabled) continue;
        slot = bp->hw_slot;
        regs->dr[slot] = bp->pub.address;
        dr7 |= UINT64_C(1) << (slot * 2);
        dr7 |= (dr7_rw_bits(bp->pub.type) | (bp->pub.type == XXDEBUG_BP_HW_EXECUTE ? 0u : dr7_len_bits(bp->pub.size) << 2)) << (16 + slot * 4);
    }
    regs->dr[7] = dr7;
}

static xxdebug_status hw_apply_thread(xxdebug *debugger, uint64_t tid)
{
    xxdebug_x86_regs regs;
    xxdebug_status status;

    if (debugger->backend->get_regs == NULL || debugger->backend->set_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    status = debugger->backend->get_regs(debugger->state, tid, &regs);
    if (status != XXDEBUG_OK) return status;
    hw_compose(debugger, &regs);
    return debugger->backend->set_regs(debugger->state, tid, &regs);
}

static xxdebug_status hw_apply_all(xxdebug *debugger)
{
    uint64_t tids[256];
    size_t count = 0;
    size_t i;
    xxdebug_status status;
    xxdebug_status result = XXDEBUG_OK;

    if (!target_created(debugger) || (debugger->backend->caps & XXDEBUG_CAP_DEBUG_REGS) == 0 || (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0) {
        return XXDEBUG_OK;
    }
    status = debugger->backend->list_threads(debugger->state, tids, sizeof(tids) / sizeof(tids[0]), &count);
    if (status != XXDEBUG_OK) return status;
    if (count > sizeof(tids) / sizeof(tids[0])) count = sizeof(tids) / sizeof(tids[0]);
    for (i = 0; i < count; ++i) {
        status = hw_apply_thread(debugger, tids[i]);
        if (status != XXDEBUG_OK) result = status;
    }
    return result;
}

static int hw_free_slot(xxdebug *debugger)
{
    int used[4] = {0, 0, 0, 0};
    size_t i;
    int slot;

    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->backend_owned && bp->hw_slot >= 0) used[bp->hw_slot] = 1;
    }
    for (slot = 0; slot < 4; ++slot) {
        if (!used[slot]) return slot;
    }
    return -1;
}

/* ------------------------------------------------------------------------ */
/*  Breakpoint placement                                                    */
/* ------------------------------------------------------------------------ */

static int bp_is_monitored(xxdebug_bp_type type)
{
    return type >= XXDEBUG_BP_TRACE && type <= XXDEBUG_BP_MEMORY_ACCESS;
}

static xxdebug_status bp_arm(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    if (bp->backend_owned) {
        return debugger->backend->set_breakpoint(debugger->state, &bp->pub);
    }
    if (bp->pub.type == XXDEBUG_BP_SOFTWARE) {
        return target_created(debugger) ? sw_arm(debugger, bp) : XXDEBUG_OK;
    }
    return bp_is_monitored(bp->pub.type) ? XXDEBUG_OK : hw_apply_all(debugger);
}

static xxdebug_status bp_disarm(xxdebug *debugger, xxdebug_bp_entry *bp)
{
    if (bp->backend_owned) {
        return debugger->backend->remove_breakpoint(debugger->state, &bp->pub);
    }
    if (bp->pub.type == XXDEBUG_BP_SOFTWARE) {
        return target_created(debugger) ? sw_remove(debugger, bp) : XXDEBUG_OK;
    }
    return XXDEBUG_OK; /* caller re-applies debug registers */
}

static int bp_is_execute(xxdebug_bp_type type)
{
    return type == XXDEBUG_BP_SOFTWARE || type == XXDEBUG_BP_HW_EXECUTE || type == XXDEBUG_BP_HIDDEN ||
           type == XXDEBUG_BP_TRACE || type == XXDEBUG_BP_MEMORY_EXECUTE || type == XXDEBUG_BP_EXECUTE_WRITTEN;
}

static int bp_is_hidden(xxdebug_bp_type type)
{
    return type == XXDEBUG_BP_HIDDEN || type == XXDEBUG_BP_HIDDEN_READ || type == XXDEBUG_BP_HIDDEN_WRITE || type == XXDEBUG_BP_HIDDEN_ACCESS;
}

xxdebug_status xxdebug_get_breakpoint_support(xxdebug *debugger, uint64_t tid, xxdebug_bp_type type, xxdebug_bp_support *support)
{
    xxdebug_caps caps;
    xxdebug_mode mode;
    int own;
    if (support) memset(support, 0, sizeof(*support));
    if (!debugger || !support || type < XXDEBUG_BP_SOFTWARE || type > XXDEBUG_BP_EXECUTE_WRITTEN) return XXDEBUG_E_INVALID_ARGUMENT;
    if (type == XXDEBUG_BP_EXECUTE_WRITTEN) {
#ifdef XXDEBUG_HAVE_EMUL
        if (debugger->backend != xxdebug_backend_emul()) return XXDEBUG_E_UNSUPPORTED;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    caps = debugger->backend->caps;
    own = (caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0;
    if (bp_is_monitored(type)) {
        if (!(caps & XXDEBUG_CAP_STEP_POINTS) || own) return XXDEBUG_E_UNSUPPORTED;
        support->sizes = bp_is_execute(type) ? 1u : 1u | 2u | 4u | 8u;
        return XXDEBUG_OK;
    }
    if (bp_is_hidden(type)) {
        if (!own || !(caps & XXDEBUG_CAP_HIDDEN_BREAKPOINTS) || (type != XXDEBUG_BP_HIDDEN && !(caps & XXDEBUG_CAP_HIDDEN_DATA_BREAKPOINTS)))
            return XXDEBUG_E_UNSUPPORTED;
    } else if (type == XXDEBUG_BP_HW_EXECUTE) {
        if (!(caps & (own ? XXDEBUG_CAP_HW_EXECUTE_BREAKPOINTS : XXDEBUG_CAP_DEBUG_REGS))) return XXDEBUG_E_UNSUPPORTED;
    } else if (type != XXDEBUG_BP_SOFTWARE) {
        if (own) {
            if (!(caps & XXDEBUG_CAP_DATA_BREAKPOINTS) || (type == XXDEBUG_BP_HW_READ && !(caps & XXDEBUG_CAP_READ_BREAKPOINTS))) return XXDEBUG_E_UNSUPPORTED;
        } else if (type == XXDEBUG_BP_HW_READ || !(caps & XXDEBUG_CAP_DEBUG_REGS)) return XXDEBUG_E_UNSUPPORTED;
    }
    /* Owned data checks are independent of CPU register width and need no
     * register reads. Native data width follows the selected stopped thread. */
    if (!bp_is_execute(type) && own) {
        support->sizes = 1u | 2u | 4u | 8u;
        return XXDEBUG_OK;
    }
    mode = debugger->mode;
    if (debugger->target == XXDEBUG_TARGET_STOPPED) {
        xxdebug_status status = xxdebug_get_mode(debugger, tid, &mode);
        if (status != XXDEBUG_OK) return status;
    }
    if (bp_is_execute(type)) {
        support->sizes = 1u;
        if (own && (mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM64E || mode == XXDEBUG_MODE_ARM_A32 || mode == XXDEBUG_MODE_MIPS32 ||
                    mode == XXDEBUG_MODE_MIPS32_BE || mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE ||
                    mode == XXDEBUG_MODE_RISCV32 || mode == XXDEBUG_MODE_RISCV64 ||
                    mode == XXDEBUG_MODE_PPC32_BE || mode == XXDEBUG_MODE_PPC32_LE || mode == XXDEBUG_MODE_PPC64_BE || mode == XXDEBUG_MODE_PPC64_LE))
            support->sizes |= 4u;
        if (own && (mode == XXDEBUG_MODE_ARM_T32 || mode == XXDEBUG_MODE_M68K || mode == XXDEBUG_MODE_RISCV32 || mode == XXDEBUG_MODE_RISCV64)) support->sizes |= 2u;
    } else {
        support->sizes = 1u | 2u | 4u;
        if (mode == XXDEBUG_MODE_X86_64) support->sizes |= 8u;
        support->aligned = 1;
    }
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_get_software_breakpoint_encodings(xxdebug *debugger, uint64_t tid, uint32_t *mask)
{
    xxdebug_mode mode;
    if (mask) *mask = 0;
    if (!debugger || !mask) return XXDEBUG_E_INVALID_ARGUMENT;
    if ((debugger->backend->caps & (XXDEBUG_CAP_OWN_BREAKPOINTS | XXDEBUG_CAP_EMULATED)) == 0 && (debugger->backend->caps & XXDEBUG_CAP_SOFTWARE_ENCODINGS)) {
        mode = debugger->mode;
        if (debugger->target == XXDEBUG_TARGET_STOPPED) {
            xxdebug_status status = xxdebug_get_mode(debugger, tid, &mode);
            if (status != XXDEBUG_OK) return status;
        }
        if (mode == XXDEBUG_MODE_UNKNOWN || mode == XXDEBUG_MODE_X86_16 || mode == XXDEBUG_MODE_X86_32 || mode == XXDEBUG_MODE_X86_64) {
            *mask = UINT32_C(0x3F);
            return XXDEBUG_OK;
        }
    }
    *mask = 1u << XXDEBUG_SW_DEFAULT;
    return XXDEBUG_OK;
}

static xxdebug_status bp_prepare(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags, const xxdebug_bp_policy *policy,
                             xxdebug_sw_encoding encoding, const xxdebug_bp_entry *old, xxdebug_bp_entry *bp)
{
    xxdebug_status status;
    int own = (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0;
    int slot = -1;
    uint32_t encodings;
    uint8_t patch[2] = {0, 0}, width = 0;

    xxdebug_bp_support support;
    /* Capability, width, alignment and overflow checks happen before any
     * slot, public id or vector allocation, including disabled creation. */
    status = xxdebug_get_breakpoint_support(debugger, 0, type, &support);
    if (status != XXDEBUG_OK) return status;
    if (encoding > XXDEBUG_SW_HLT || (type != XXDEBUG_BP_SOFTWARE && encoding != XXDEBUG_SW_DEFAULT)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (type == XXDEBUG_BP_SOFTWARE) {
        status = xxdebug_get_software_breakpoint_encodings(debugger, 0, &encodings);
        if (status != XXDEBUG_OK) return status;
        if (!(encodings & (1u << encoding))) return XXDEBUG_E_UNSUPPORTED;
        if (!own) width = (uint8_t)sw_bytes(encoding, patch);
        if (width && ((uint64_t)(width - 1u) > UINT64_MAX - address || sw_conflict(debugger, old, address, patch, width))) return XXDEBUG_E_INVALID_ARGUMENT;
        if (width == 2) {
            status = sw_instruction_valid(debugger, address, 0, NULL, 0);
            if (status != XXDEBUG_OK) return status;
        }
    }
    if (bp_is_execute(type) && size == 0) size = 1u;
    if (own && (debugger->backend->caps & XXDEBUG_CAP_EMULATED) &&
        (type == XXDEBUG_BP_HW_WRITE || type == XXDEBUG_BP_HW_ACCESS)) {
        /* Emulated data watches are checked by interval overlap in the backend
         * (bp->size is a byte span), not by DR7 LEN bits: a write range of any
         * positive length is valid, as in the direct emulator script adapter. */
        if (!size || (uint64_t)(size - 1u) > UINT64_MAX - address) return XXDEBUG_E_INVALID_ARGUMENT;
    } else {
        if ((size != 1u && size != 2u && size != 4u && size != 8u) || !(support.sizes & size)) return XXDEBUG_E_INVALID_ARGUMENT;
        if ((uint64_t)(size - 1u) > UINT64_MAX - address || (support.aligned && (address & (uint64_t)(size - 1u)))) return XXDEBUG_E_INVALID_ARGUMENT;
    }
    if (!own && type != XXDEBUG_BP_SOFTWARE && !bp_is_monitored(type)) {
        slot = old && old->hw_slot >= 0 ? old->hw_slot : hw_free_slot(debugger);
        if (slot < 0) return XXDEBUG_E_NO_RESOURCES;
    }
    memset(bp, 0, sizeof(*bp));
    bp->pub.type = type;
    bp->pub.flags = flags;
    bp->pub.size = size;
    bp->pub.address = address;
    bp->pub.enabled = (flags & XXDEBUG_BPF_DISABLED) == 0;
    bp->policy = *policy;
    bp->encoding = encoding;
    bp->width = width;
    memcpy(bp->patch, patch, sizeof(patch));
    bp->backend_owned = (uint8_t)own;
    bp->hw_slot = slot;
    return XXDEBUG_OK;
}

static xxdebug_status bp_add(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags, const xxdebug_bp_policy *policy,
                             xxdebug_sw_encoding encoding, int internal, uint32_t *id)
{
    xxdebug_bp_entry prepared, *bp;
    uint32_t new_id;
    xxdebug_status status = bp_prepare(debugger, type, address, size, flags, policy, encoding, NULL, &prepared);
    if (status != XXDEBUG_OK) return status;
    bp = (xxdebug_bp_entry *)xxdebug_vec_push(&debugger->breakpoints);
    if (bp == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    *bp = prepared;
    bp->internal = (uint8_t)internal;
    new_id = debugger->next_id++;
    bp->pub.id = new_id;
    status = bp->pub.enabled ? bp_arm(debugger, bp) : XXDEBUG_OK;
    if (status != XXDEBUG_OK) {
        if (bp->inserted) {
            bp->internal = 0; /* Failed entry patches must be discoverable for recovery. */
            if (id) *id = new_id;
            return status; /* Retain saved bytes for a failed rollback. */
        }
        size_t index;
        if (bp_find_id(debugger, new_id, &index) != NULL) xxdebug_vec_remove(&debugger->breakpoints, index);
        if (prepared.hw_slot >= 0) hw_apply_all(debugger);
        return status;
    }
    if (id != NULL) *id = new_id;
    return XXDEBUG_OK;
}

void xxdebug_set_heap_observer(xxdebug *d, xxdebug_heap_observer observer, void *user)
{
    if (!d) return;
    d->heap_observer = observer;
    d->heap_user = user;
}

xxdebug_status xxdebug_heap_stop(xxdebug *d, uint64_t address, uint32_t pointer_width, uint32_t *id)
{
    if (!d || !id || !address || !d->heap_observer || d->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_LINUX
    if (d->backend == xxdebug_backend_linux() && d->mode == XXDEBUG_MODE_X86_64) {
        xxdebug_bp_policy policy = {0, 0};
        if (pointer_width && pointer_width != 8) return XXDEBUG_E_INVALID_ARGUMENT;
        return bp_add(d, pointer_width ? XXDEBUG_BP_HW_WRITE : XXDEBUG_BP_SOFTWARE, address,
                      pointer_width ? pointer_width : 1, 0, &policy, XXDEBUG_SW_DEFAULT, 2, id);
    }
#else
    (void)pointer_width;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status bp_delete(xxdebug *debugger, uint32_t id)
{
    size_t index;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, &index);
    xxdebug_status status = XXDEBUG_OK;
    int was_hw;

    if (bp == NULL) return XXDEBUG_E_NOT_FOUND;
    was_hw = !bp->backend_owned && bp->hw_slot >= 0;
    if ((bp->pub.enabled || bp->inserted) && target_live(debugger)) {
        status = bp_disarm(debugger, bp);
    } else if (bp->backend_owned) {
        status = debugger->backend->remove_breakpoint(debugger->state, &bp->pub);
        if (status == XXDEBUG_E_NOT_FOUND) status = XXDEBUG_OK;                       /* disabled or already exited */
        if (status == XXDEBUG_E_STATE && !target_live(debugger)) status = XXDEBUG_OK; /* native teardown discarded it */
    }
    if (status != XXDEBUG_OK) return status;
    xxdebug_vec_remove(&debugger->breakpoints, index);
    if (was_hw) hw_apply_all(debugger);
    if (debugger->stepover_bp_id == id) debugger->stepover_bp_id = 0;
    return status;
}

/* ------------------------------------------------------------------------ */
/*  Lifecycle                                                               */
/* ------------------------------------------------------------------------ */

xxdebug_status xxdebug_create(const xxdebug_backend *backend, const xxdebug_callbacks *callbacks, xxdebug **out)
{
    xxdebug *debugger;
    xxdebug_status status;

    if (out != NULL) *out = NULL;
    if (backend == NULL || out == NULL || backend->abi != XXDEBUG_BACKEND_ABI || backend->open == NULL || backend->close == NULL || backend->launch == NULL ||
        backend->wait_event == NULL || backend->resume == NULL || backend->read_memory == NULL || backend->write_memory == NULL || backend->list_threads == NULL ||
        backend->terminate == NULL) {
        return XXDEBUG_E_INVALID_ARGUMENT;
    }
    if ((backend->get_regs == NULL || backend->set_regs == NULL) &&
        (((backend->get_arm64_regs == NULL || backend->set_arm64_regs == NULL) && (backend->get_arm32_regs == NULL || backend->set_arm32_regs == NULL) &&
          (backend->get_mips_regs == NULL || backend->set_mips_regs == NULL) && (backend->get_mips64_regs == NULL || backend->set_mips64_regs == NULL) &&
          (backend->get_m68k_regs == NULL || backend->set_m68k_regs == NULL) &&
          (backend->get_z80_regs == NULL || backend->set_z80_regs == NULL) &&
          (backend->get_riscv_regs == NULL || backend->set_riscv_regs == NULL) &&
          (backend->get_ppc_regs == NULL || backend->set_ppc_regs == NULL) &&
          (backend->get_ia64_regs == NULL || backend->set_ia64_regs == NULL) &&
          (backend->get_spu_regs == NULL || backend->set_spu_regs == NULL) &&
          (backend->get_mos6502_regs == NULL || backend->set_mos6502_regs == NULL) &&
          (backend->get_m680x_regs == NULL || backend->set_m680x_regs == NULL)) ||
         (backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0)) {
        return XXDEBUG_E_INVALID_ARGUMENT;
    }
    if ((backend->caps & XXDEBUG_CAP_DEBUG_REGS) != 0 && (backend->get_regs == NULL || backend->set_regs == NULL)) return XXDEBUG_E_INVALID_ARGUMENT;
    if ((backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0 && (backend->set_breakpoint == NULL || backend->remove_breakpoint == NULL)) {
        return XXDEBUG_E_INVALID_ARGUMENT;
    }
    debugger = (xxdebug *)calloc(1, sizeof(*debugger));
    if (debugger == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    debugger->backend = backend;
    debugger->next_id = 1u;
    xxdebug_vec_init(&debugger->breakpoints, sizeof(xxdebug_bp_entry));
    xxdebug_vec_init(&debugger->modules, sizeof(xxdebug_module));
    if (callbacks != NULL) debugger->callbacks = *callbacks;
    status = backend->open(&debugger->state, debugger);
    if (status != XXDEBUG_OK) {
        free(debugger);
        return status;
    }
    *out = debugger;
    return XXDEBUG_OK;
}

void xxdebug_destroy(xxdebug *debugger)
{
    if (debugger == NULL) return;
    if (debugger->attached && debugger->target == XXDEBUG_TARGET_RUNNING && xxdebug_break(debugger) == XXDEBUG_OK) {
        /* An attached process is left running: stop it to detach. */
        xxdebug_event event;
        while (debugger->target == XXDEBUG_TARGET_RUNNING && xxdebug_wait_event(debugger, &event, 5000) == XXDEBUG_OK && event.kind != XXDEBUG_EVENT_BREAK_IN &&
               debugger->target == XXDEBUG_TARGET_STOPPED) {
            if (xxdebug_continue(debugger, 0) != XXDEBUG_OK) break;
        }
    }
    if (target_live(debugger)) {
        if (debugger->attached) {
            /* A failed detach never grants permission to kill an attached
             * process. close performs backend-specific best-effort cleanup. */
            if (debugger->target == XXDEBUG_TARGET_STOPPED) (void)xxdebug_detach(debugger);
        } else {
            debugger->backend->terminate(debugger->state, -1);
        }
    }
    debugger->backend->close(debugger->state);
    xxdebug_forget_modules(debugger);
    xxdebug_vec_free(&debugger->modules);
    xxdebug_vec_free(&debugger->breakpoints);
    free(debugger);
}

const xxdebug_backend *xxdebug_get_backend(const xxdebug *debugger)
{
    return debugger == NULL ? NULL : debugger->backend;
}

void xxdebug_set_callbacks(xxdebug *debugger, const xxdebug_callbacks *callbacks)
{
    if (debugger == NULL) return;
    if (callbacks == NULL) memset(&debugger->callbacks, 0, sizeof(debugger->callbacks));
    else debugger->callbacks = *callbacks;
}

static void reset_target(xxdebug *debugger)
{
    size_t i;

    debugger->pid = 0;
    debugger->current_tid = 0;
    debugger->mode = XXDEBUG_MODE_UNKNOWN;
    debugger->entry_bp_id = 0;
    debugger->heap_observer = NULL;
    debugger->heap_user = NULL;
    debugger->stepover_active = 0;
    debugger->user_step_pending = 0;
    debugger->last_was_exception = 0;
    debugger->break_requested = 0;
    debugger->parked_tid = 0;
    debugger->attached = 0;
    memset(&debugger->monitor, 0, sizeof(debugger->monitor));
    debugger->moribund_count = 0;
    debugger->moribund_next = 0;
    xxdebug_forget_modules(debugger);
    for (i = debugger->breakpoints.count; i > 0; --i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i - 1u);
        bp->inserted = 0;
        bp->patch_lost = 0;
        if (bp->internal) {
            if (bp->backend_owned) (void)debugger->backend->remove_breakpoint(debugger->state, &bp->pub);
            xxdebug_vec_remove(&debugger->breakpoints, i - 1u);
        } else if (bp->backend_owned && (debugger->backend->caps & XXDEBUG_CAP_EMULATED) == 0) {
            /* Native backend teardown discards physical trap records. The
             * emulator intentionally retains address checks across launches. */
            bp->pub.enabled = 0;
        }
    }
}

xxdebug_status xxdebug_launch(xxdebug *debugger, const xxdebug_launch_options *options)
{
    xxdebug_status status;

    if (debugger == NULL || options == NULL || options->path == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (target_live(debugger)) return XXDEBUG_E_STATE;
    reset_target(debugger);
    debugger->break_on_entry = (options->flags & XXDEBUG_LAUNCH_BREAK_ON_ENTRY) != 0;
    status = debugger->backend->launch(debugger->state, options);
    if (status == XXDEBUG_OK) debugger->target = XXDEBUG_TARGET_RUNNING;
    return status;
}

xxdebug_status xxdebug_attach(xxdebug *debugger, uint64_t pid)
{
    xxdebug_status status;

    if (debugger == NULL || pid == 0) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->backend->attach == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (target_live(debugger)) return XXDEBUG_E_STATE;
    reset_target(debugger);
    debugger->break_on_entry = 0;
    status = debugger->backend->attach(debugger->state, pid);
    if (status == XXDEBUG_OK) {
        debugger->target = XXDEBUG_TARGET_RUNNING;
        debugger->attached = 1;
    }
    return status;
}

xxdebug_status xxdebug_detach(xxdebug *debugger)
{
    size_t i;
    xxdebug_status status;

    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->backend->detach == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_LINUX
    if (debugger->heap_observer && debugger->backend == xxdebug_backend_linux()) {
        for (i = 0; i < debugger->breakpoints.count; ++i) {
            xxdebug_bp_entry *bp = bp_at(debugger, i);
            if (bp->internal == 2 && bp->pub.type == XXDEBUG_BP_SOFTWARE && bp->inserted && bp->width == 1 &&
                !xxdebug_linux_retire_heap_stop(debugger->state, bp->pub.address)) return XXDEBUG_E_OS;
        }
    }
#endif
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (bp->backend_owned) continue;
        if (bp->pub.type == XXDEBUG_BP_SOFTWARE) {
            status = sw_remove(debugger, bp);
            if (status != XXDEBUG_OK) return status;
        } else bp->pub.enabled = 0;
    }
    status = hw_apply_all(debugger);
    if (status != XXDEBUG_OK) return status;
    status = debugger->backend->detach(debugger->state);
    if (status == XXDEBUG_OK) {
        debugger->target = XXDEBUG_TARGET_NONE;
        reset_target(debugger);
    }
    return status;
}

xxdebug_status xxdebug_terminate(xxdebug *debugger, int exit_code)
{
    xxdebug_status status;

    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_live(debugger)) return XXDEBUG_E_STATE;
    status = debugger->backend->terminate(debugger->state, exit_code);
    if (status == XXDEBUG_OK) {
        /* The exit is still reported through wait_event. */
        debugger->target = XXDEBUG_TARGET_RUNNING;
        debugger->stepover_active = 0;
        debugger->user_step_pending = 0;
    }
    return status;
}

/* ------------------------------------------------------------------------ */
/*  Resume                                                                  */
/* ------------------------------------------------------------------------ */

/* Capture addresses before the instruction can overwrite a base/index
 * register. Publish the access only on its successful single-step stop. */
static int monitor_reg(const xxdebug_x86_regs *regs, unsigned id, uint64_t next, uint64_t *value, unsigned *bits)
{
    if (!id) *value = 0;
    else if (id == CDISASM_X86_REG_RIP) *value = next;
    else if (id == CDISASM_X86_REG_EIP) { *value = next; *bits = 32; }
    else if (id >= CDISASM_X86_REG_RAX && id <= CDISASM_X86_REG_R15) *value = regs->gpr[id - CDISASM_X86_REG_RAX];
    else if (id >= CDISASM_X86_REG_EAX && id <= CDISASM_X86_REG_R15D) {
        *value = regs->gpr[id - CDISASM_X86_REG_EAX];
        *bits = 32;
    } else if (id >= CDISASM_X86_REG_AX && id <= CDISASM_X86_REG_R15W) {
        *value = regs->gpr[id - CDISASM_X86_REG_AX];
        *bits = 16;
    } else return 0;
    return 1;
}

static int monitor_matches_data(const xxdebug_breakpoint *bp, const xxdebug_step_sample *sample)
{
    if (!bp->enabled || bp->type < XXDEBUG_BP_MEMORY_READ || bp->type > XXDEBUG_BP_MEMORY_ACCESS) return 0;
    if (bp->type == XXDEBUG_BP_MEMORY_READ && !sample->read) return 0;
    if (bp->type == XXDEBUG_BP_MEMORY_WRITE && !sample->write) return 0;
    return sample->address <= bp->address ? bp->address - sample->address < sample->size
                                          : sample->address - bp->address < bp->size;
}

void xxdebug_monitor_capture(xxdebug *d, uint64_t tid, xxdebug_step_sample *sample)
{
    memset(sample, 0, sizeof(*sample));
    if (!d->monitor.data) return;
    xxdebug_x86_regs regs;
    uint8_t bytes[15];
    size_t got = 0;
    if (xxdebug_get_regs(d, tid, &regs) != XXDEBUG_OK) return;
    (void)xxdebug_read_memory(d, regs.pc, bytes, sizeof(bytes), &got);
    if (!got) return;
    cdisasm_mode mode = regs.mode == XXDEBUG_MODE_X86_64 ? CDISASM_X86_MODE_64 : CDISASM_X86_MODE_32;
    cdisasm_x86_instruction ins = {0};
    cdisasm_x86_decode_flags flags;
    int have = cdisasm_x86_cpu_decode_flag_mask(CDISASM_CPU_X86, mode, &flags) == CDISASM_STATUS_OK;
    uint32_t len = cdisasm_x86_decode(CDISASM_CPU_X86, mode, bytes, got, regs.pc, have ? &flags : NULL, &ins);
    if (!len || len > got || ins.name_id == CDISASM_X86_NAME_LEA) return;
    for (unsigned i = 0; i < ins.operand_count; ++i) {
        const cdisasm_opcode *op = &ins.opcode[i];
        if (op->type != CDISASM_OPERAND_MEMORY || !op->access || !op->size || op->size == CDISASM_X86_OPERAND_SIZE_VARIABLE) continue;
        unsigned bits = regs.mode == XXDEBUG_MODE_X86_64 ? 64 : 32;
        uint64_t base, index;
        if (!monitor_reg(&regs, op->base_reg, regs.pc + len, &base, &bits) ||
            !monitor_reg(&regs, op->index_reg, regs.pc + len, &index, &bits)) continue;
        uint64_t address = base + index * op->scale + op->imm;
        if (op->flags & CDISASM_OPERAND_FLAG_HAS_ADDRESS) address = op->address;
        if (bits < 64) address &= (UINT64_C(1) << bits) - 1;
        if (op->segment_reg == CDISASM_X86_REG_FS) address += regs.seg_base[XXDEBUG_X86_FS];
        if (op->segment_reg == CDISASM_X86_REG_GS) address += regs.seg_base[XXDEBUG_X86_GS];
        xxdebug_step_sample operand = {0};
        operand.address = address;
        operand.size = op->size;
        operand.read = !!(op->access & CDISASM_OPERAND_ACCESS_READ);
        operand.write = !!(op->access & CDISASM_OPERAND_ACCESS_WRITE);
        for (size_t j = 0; j < d->breakpoints.count; ++j) {
            const xxdebug_breakpoint *bp = &bp_at(d, j)->pub;
            if (!monitor_matches_data(bp, &operand)) continue;
            *sample = operand;
            sample->data_id = bp->id;
            return;
        }
    }
}

/* Use page protection only when the entire enabled set can be covered.
 * A mixed Trace session still needs every instruction. */
int xxdebug_monitor_pages(xxdebug *d, uint64_t base, uint64_t size, xxpage_plan *plan, xxdebug_page_info *info, xxdebug_page_issue *issue)
{
    int command = 0;
    if (plan) memset(plan, 0, sizeof(*plan));
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        const xxdebug_breakpoint *bp = &bp_at(d, i)->pub;
        if (!bp->enabled || !bp_is_monitored(bp->type)) continue;
        if (bp_is_execute(bp->type)) {
            if (issue) issue->breakpoint_id = bp->id;
            info->reason = "Trace or execute point enabled";
            return 0;
        }
        if (!bp->size || !size) return 0;
        int mode = bp->type == XXDEBUG_BP_MEMORY_WRITE ? XXPAGE_WRITE : XXPAGE_ACCESS;
        if (mode > command) command = mode;
        if (!plan) {
            if (bp->size > size || bp->address - base > size - bp->size) {
                if (issue) issue->breakpoint_id = bp->id;
                info->reason = "Outside registered range";
                return 0;
            }
            continue;
        }
        /* Automatic mode uses size as the page stride. Merge overlapping
         * watches, including both halves of an unaligned operand. */
        if (bp->address > UINT64_MAX - (bp->size - 1)) return 0;
        uint64_t last = (bp->address + (bp->size - 1)) / size;
        for (uint64_t index = bp->address / size; index <= last; ++index) {
            unsigned j = 0;
            while (j < plan->count && plan->address[j] != index * size) ++j;
            if (j == XXPAGE_LIMIT) {
                if (issue) {
                    issue->page_address = index * size;
                    issue->page_size = size;
                    issue->breakpoint_id = bp->id;
                }
                info->reason = "Page limit exceeded";
                return 0;
            }
            if (j == plan->count) {
                plan->address[j] = index * size;
                ++plan->count;
            }
            if (plan->mode[j] < (unsigned)mode) plan->mode[j] = mode;
        }
    }
    return command;
}

int xxdebug_get_page_info(const xxdebug *d, xxdebug_page_info *info)
{
    return xxdebug_get_page_info_ex(d, info, NULL);
}

int xxdebug_get_page_info_ex(const xxdebug *d, xxdebug_page_info *info, xxdebug_page_issue *issue)
{
    if (issue) memset(issue, 0, sizeof(*issue));
    if (!info) return 0;
    info->page_count = 0;
    info->reason = "Unsupported backend";
#ifdef XXDEBUG_HAVE_LINUX
    if (d && d->backend == xxdebug_backend_linux()) {
        int enabled = xxdebug_linux_page_mode(d->state, info, issue) != 0;
        if (!enabled && issue && issue->page_size && !issue->breakpoint_id) {
            /* The plan already identified the rejected page. Include
             * watches whose final bytes straddle its lower boundary. */
            for (size_t i = 0; i < d->breakpoints.count; ++i) {
                const xxdebug_bp_entry *entry = XXDEBUG_VEC_AT(&d->breakpoints, xxdebug_bp_entry, i);
                const xxdebug_breakpoint *bp = &entry->pub;
                if (!bp->enabled || bp->type < XXDEBUG_BP_MEMORY_READ || bp->type > XXDEBUG_BP_MEMORY_ACCESS) continue;
                if (bp->address >= issue->page_address ? bp->address - issue->page_address < issue->page_size
                                                       : issue->page_address - bp->address < bp->size) {
                    issue->breakpoint_id = bp->id;
                    break;
                }
            }
        }
        return enabled;
    }
#else
    (void)d;
#endif
    return 0;
}

xxdebug_page_stats xxdebug_get_page_stats(const xxdebug *d)
{
#ifdef XXDEBUG_HAVE_LINUX
    if (d && d->backend == xxdebug_backend_linux()) return xxdebug_linux_page_stats(d->state);
#else
    (void)d;
#endif
    xxdebug_page_stats empty = {0};
    return empty;
}

int xxdebug_uses_page_breakpoints(const xxdebug *d)
{
    xxdebug_page_info info;
    return xxdebug_get_page_info(d, &info);
}

static void monitor_prepare(xxdebug *d, uint64_t tid, xxdebug_resume_mode *mode)
{
    memset(&d->monitor, 0, sizeof(d->monitor));
    if (!(d->backend->caps & XXDEBUG_CAP_STEP_POINTS)) return;
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        const xxdebug_breakpoint *bp = &bp_at(d, i)->pub;
        if (!bp->enabled || !bp_is_monitored(bp->type)) continue;
        d->monitor.tid = tid;
        if (!bp_is_execute(bp->type)) d->monitor.data = 1;
    }
    if (d->monitor.tid && *mode == XXDEBUG_RESUME_CONTINUE) {
        d->monitor.running = 1;
        *mode = XXDEBUG_RESUME_STEP;
    }
}

static xxdebug_status do_resume(xxdebug *debugger, xxdebug_resume_mode mode, uint64_t tid, int pass)
{
    xxdebug_x86_regs regs;
    xxdebug_bp_entry *bp = NULL;
    xxdebug_status status;

    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
    for (size_t i = 0; i < debugger->breakpoints.count; ++i)
        if (bp_at(debugger, i)->inserted == 2) return XXDEBUG_E_STATE;
    if (tid == 0) tid = debugger->current_tid;
    if (!debugger->last_was_exception) pass = 0;
    monitor_prepare(debugger, tid, &mode);

    if (debugger->stepover_active) {
        /* Another event was reported while a breakpoint is lifted for a
         * step-over: only the stepping thread may run until it completes;
         * the requested mode applies afterwards. */
        if (debugger->monitor.tid) {
            debugger->monitor.tid = debugger->stepover_tid;
            xxdebug_monitor_capture(debugger, debugger->stepover_tid, &debugger->monitor.sample);
        }
        if (mode == XXDEBUG_RESUME_STEP && tid == debugger->stepover_tid) {
            debugger->stepover_then = XXDEBUG_RESUME_STEP;
            debugger->user_step_pending = 1;
            debugger->user_step_tid = tid;
        }
        status = debugger->backend->resume(debugger->state, XXDEBUG_RESUME_STEP, debugger->stepover_tid, pass);
        if (status == XXDEBUG_OK) {
            debugger->parked_tid = 0;
            debugger->target = XXDEBUG_TARGET_RUNNING;
            debugger->last_was_exception = 0;
        }
        return status;
    }

    /* A thread parked on one of our execute breakpoints must first step
     * past it with the breakpoint lifted, or it would trap again. */
    /* A step on a different thread leaves the original thread parked.
     * On a group continue, step it off the trap before resuming the group.
     * Never redirect a signal intended for the current event thread. */
    uint64_t parked = debugger->parked_tid;
    if (parked && (tid == parked || (mode == XXDEBUG_RESUME_CONTINUE && !pass)) &&
        (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0 && debugger->backend->get_regs != NULL &&
        debugger->backend->get_regs(debugger->state, parked, &regs) == XXDEBUG_OK && regs.pc == debugger->parked_ip) {
        bp = bp_find_exec(debugger, regs.pc, 1);
        if (bp == NULL) bp = bp_find_exec(debugger, regs.pc, 0);
        if (bp != NULL) tid = parked;
    }
    if (bp != NULL) {
        if (bp->pub.type == XXDEBUG_BP_SOFTWARE) {
            status = sw_lift_address(debugger, bp);
        } else {
            bp->pub.enabled = 0;
            status = hw_apply_thread(debugger, tid);
            bp->pub.enabled = 1;
        }
        if (status != XXDEBUG_OK) return status;
        debugger->stepover_active = 1;
        debugger->stepover_tid = tid;
        debugger->stepover_bp_id = bp->pub.id;
        debugger->stepover_address = bp->pub.address;
        debugger->stepover_software = bp->pub.type == XXDEBUG_BP_SOFTWARE;
        debugger->stepover_then = mode;
        mode = XXDEBUG_RESUME_STEP;
    } else if (debugger->monitor.running) {
        mode = XXDEBUG_RESUME_MONITOR;
    } else if (mode == XXDEBUG_RESUME_STEP) {
        debugger->user_step_pending = 1;
        debugger->user_step_tid = tid;
    }
    if (bp != NULL && debugger->stepover_then == XXDEBUG_RESUME_STEP) {
        debugger->user_step_pending = 1;
        debugger->user_step_tid = tid;
    }
    if (mode == XXDEBUG_RESUME_STEP && debugger->monitor.tid)
        xxdebug_monitor_capture(debugger, tid, &debugger->monitor.sample);
    status = debugger->backend->resume(debugger->state, mode, tid, pass);
    if (status == XXDEBUG_OK) {
        if (mode != XXDEBUG_RESUME_STEP || tid == debugger->parked_tid) debugger->parked_tid = 0;
        debugger->target = XXDEBUG_TARGET_RUNNING;
        debugger->last_was_exception = 0;
    }
    return status;
}

/* Put back the breakpoint that a completed step-over lifted. */
static void finish_stepover(xxdebug *debugger)
{
    xxdebug_bp_entry *bp;

    debugger->stepover_active = 0;
    if (debugger->stepover_software) {
        debugger->stepover_bp_id = 0;
        for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
            bp = bp_at(debugger, i);
            if (!bp->backend_owned && bp->pub.enabled && bp->pub.type == XXDEBUG_BP_SOFTWARE && bp->pub.address == debugger->stepover_address)
                (void)sw_insert(debugger, bp);
        }
        return;
    }
    bp = bp_find_id(debugger, debugger->stepover_bp_id, NULL);
    debugger->stepover_bp_id = 0;
    if (bp == NULL || !bp->pub.enabled) return;
    if (bp->pub.type == XXDEBUG_BP_SOFTWARE) sw_insert(debugger, bp);
    else hw_apply_thread(debugger, debugger->stepover_tid);
}

xxdebug_status xxdebug_continue(xxdebug *debugger, int pass_exception)
{
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    return do_resume(debugger, XXDEBUG_RESUME_CONTINUE, 0, pass_exception);
}

xxdebug_status xxdebug_step(xxdebug *debugger, uint64_t tid)
{
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    return do_resume(debugger, XXDEBUG_RESUME_STEP, tid, 0);
}

xxdebug_status xxdebug_break(xxdebug *debugger)
{
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->backend->break_in == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (debugger->target != XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    debugger->break_requested = 1;
    return debugger->backend->break_in(debugger->state);
}

/* ------------------------------------------------------------------------ */
/*  Event translation                                                       */
/* ------------------------------------------------------------------------ */

static void clear_dr6(xxdebug *debugger, uint64_t tid)
{
    xxdebug_x86_regs regs;

    if ((debugger->backend->caps & XXDEBUG_CAP_DEBUG_REGS) == 0 || (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0 || debugger->backend->get_regs == NULL ||
        debugger->backend->set_regs == NULL)
        return;
    if (debugger->backend->get_regs(debugger->state, tid, &regs) != XXDEBUG_OK) return;
    if (regs.dr[6] == 0) return;
    regs.dr[6] = 0;
    debugger->backend->set_regs(debugger->state, tid, &regs);
}

static void on_process_created(xxdebug *debugger, const xxdebug_event *event)
{
    size_t i;

    debugger->pid = event->pid;
    debugger->mode = event->u.module.mode;
    xxdebug_note_module(debugger, event->u.module.base, event->u.module.size);
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->backend_owned && bp->pub.enabled && bp->pub.type == XXDEBUG_BP_SOFTWARE) {
            sw_arm(debugger, bp);
        }
    }
    hw_apply_all(debugger);
    /* Flat images can start at zero. Native attach and entryless libraries
     * still use zero to signal that the loader supplied no entry point. */
    int zero_entry = !event->u.module.base && event->u.module.size && !event->address &&
                     (debugger->mode == XXDEBUG_MODE_MC6800 || debugger->mode == XXDEBUG_MODE_MC6809 ||
                      debugger->mode == XXDEBUG_MODE_MOS6502 || debugger->mode == XXDEBUG_MODE_SPU);
    if (debugger->break_on_entry && (event->u.module.entry != 0 || zero_entry)) {
        uint32_t id = 0;
        const xxdebug_bp_policy policy = {XXDEBUG_BP_HIT_ONESHOT, 1};
        if (bp_add(debugger, XXDEBUG_BP_SOFTWARE, event->u.module.entry, 1u, XXDEBUG_BPF_TEMPORARY, &policy, XXDEBUG_SW_DEFAULT, 1, &id) == XXDEBUG_OK) {
            debugger->entry_bp_id = id;
#ifdef XXDEBUG_HAVE_EMUL
            if (debugger->backend == xxdebug_backend_emul()) xxdebug_emul_note_entry(debugger->state, id);
#endif
        }
    }
}

/* Account a hit on bp and turn the raw event into its user form. */
static void report_hit(xxdebug *debugger, xxdebug_bp_entry *bp, xxdebug_event *event)
{
    uint32_t id = bp->pub.id;

    event->u.breakpoint.id = bp->internal ? 0u : id;
    event->u.breakpoint.type = bp->pub.type;
    if (bp->condition[0]) {
        int match = xxdebug_condition_matches(debugger, event->tid, bp->condition, debugger->condition_error);
        if (match <= 0) {
            debugger->skip_condition = match == 0;
            return;
        }
    }
    if (bp->log_template[0]) {
        char line[XXDEBUG_LOG_LINE_SIZE];
        if (!debugger->log_sink) {
            strcpy(debugger->condition_error, "Breakpoint log has no output sink");
            return;
        }
        if (!xxdebug_format_log(debugger, event->tid, bp->log_template, line, debugger->condition_error, NULL)) return;
        debugger->log_sink(debugger->log_user, id, line);
        debugger->skip_condition = 1;
    }
    if (bp->pub.hit_count != UINT64_MAX) ++bp->pub.hit_count;
    if (id == debugger->entry_bp_id) {
        event->kind = XXDEBUG_EVENT_ENTRY_POINT;
        debugger->entry_bp_id = 0;
    }
    if (bp->policy.mode == XXDEBUG_BP_HIT_ONESHOT || (bp->policy.mode == XXDEBUG_BP_HIT_COUNT && bp->pub.hit_count >= bp->policy.count) || bp->internal) {
        bp_delete(debugger, id);
    }
}

void xxdebug_monitor_retry(xxdebug *d, uint64_t tid, const xxdebug_step_sample *sample)
{
    d->monitor.tid = tid;
    d->monitor.sample = *sample;
}

static xxdebug_bp_entry *monitor_at_pc(xxdebug *d, uint64_t pc)
{
    for (size_t i = 0; i < d->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(d, i);
        if (bp->pub.enabled && (bp->pub.type == XXDEBUG_BP_TRACE || bp->pub.type == XXDEBUG_BP_MEMORY_EXECUTE) &&
            bp->pub.address == pc) return bp;
    }
    return NULL;
}

/* Called before the Linux all-stop barrier. Only evaluate conditions and
 * log expressions in monitor_hit, once all peers have stopped. */
int xxdebug_monitor_candidate(xxdebug *d, const xxdebug_event *event, const xxdebug_step_sample *sample)
{
    xxdebug_bp_entry *hit = sample->data_id ? bp_find_id(d, sample->data_id, NULL) : NULL;
    if (!hit || !hit->pub.enabled || hit->pub.type < XXDEBUG_BP_MEMORY_READ || hit->pub.type > XXDEBUG_BP_MEMORY_ACCESS)
        hit = NULL;
    if (!hit && !monitor_at_pc(d, event->address)) return 0;
    d->monitor.tid = event->tid;
    d->monitor.sample = *sample;
    if (!hit) d->monitor.sample.data_id = 0;
    return 1;
}

/* One instruction can satisfy several independent policies. Report a
 * single stop, with data before execution at the next PC. A false condition
 * or a log-only point must never hide a stop from another matching point. */
static int monitor_hit(xxdebug *d, xxdebug_event *event)
{
    const xxdebug_step_sample *sample = &d->monitor.sample;
    int matched = 0, stop = 0;
    char first_error[sizeof(d->condition_error)] = "";
    xxdebug_event selected = *event;
    for (int data = sample->data_id != 0; data >= 0; --data) {
        for (size_t i = 0; i < d->breakpoints.count; ) {
            xxdebug_bp_entry *hit = bp_at(d, i);
            const xxdebug_breakpoint *bp = &hit->pub;
            int match = data ? monitor_matches_data(bp, sample) :
                        bp->enabled && (bp->type == XXDEBUG_BP_TRACE || bp->type == XXDEBUG_BP_MEMORY_EXECUTE) &&
                        bp->address == event->address;
            if (!match) {
                ++i;
                continue;
            }
            xxdebug_event current = *event;
            current.kind = data ? XXDEBUG_EVENT_WATCHPOINT : XXDEBUG_EVENT_BREAKPOINT;
            memset(&current.u, 0, sizeof(current.u));
            if (data) {
                current.u.breakpoint.data_address = sample->address;
                current.u.breakpoint.data_size = sample->size;
                current.u.breakpoint.is_write = sample->write;
                current.u.breakpoint.is_read = sample->read;
            }
            size_t count = d->breakpoints.count;
            d->skip_condition = 0;
            report_hit(d, hit, &current);
            /* One-shot and exhausted count policies compact the vector. */
            if (count == d->breakpoints.count) ++i;
            /* A failing expression forces a stop, but other overlapping
             * points must still account for this instruction. Isolate the
             * error buffer for each evaluation and report the first error. */
            if (d->condition_error[0]) {
                if (!first_error[0]) {
                    memcpy(first_error, d->condition_error, sizeof(first_error));
                    selected = current;
                }
                d->condition_error[0] = 0;
                stop = 1;
            } else if (!matched || (!stop && !d->skip_condition)) selected = current;
            matched = 1;
            if (!d->skip_condition) stop = 1;
        }
    }
    if (matched) {
        if (first_error[0]) memcpy(d->condition_error, first_error, sizeof(first_error));
        *event = selected;
        d->skip_condition = !stop;
    }
    return matched;
}

/* Returns 1 when the event is reported to the user, 0 when it was consumed
 * and the target resumed again. */
static int translate(xxdebug *debugger, xxdebug_event *event)
{
    xxdebug_bp_entry *bp;
    size_t i;

    debugger->current_tid = event->tid;
    debugger->last_was_exception = 0;

    if ((debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0 &&
        (event->kind == XXDEBUG_EVENT_BREAKPOINT || event->kind == XXDEBUG_EVENT_SINGLE_STEP || event->kind == XXDEBUG_EVENT_EXCEPTION) &&
        debugger->backend->get_regs != NULL && debugger->backend->set_regs != NULL) {
        xxdebug_x86_regs regs;
        if (debugger->backend->get_regs(debugger->state, event->tid, &regs) == XXDEBUG_OK) {
            bp = sw_match_event(debugger, event, &regs);
            if (bp) {
                event->kind = XXDEBUG_EVENT_BREAKPOINT;
                event->address = bp->pub.address;
                memset(&event->u, 0, sizeof(event->u));
                if (!debugger->heap_observer && bp->internal != 2) {
                    report_hit(debugger, bp, event);
                    debugger->user_step_pending = 0;
                    return 1;
                }
                /* An allocator stop can share a site with a user breakpoint.
                 * The callback can resize the vector, so retain only IDs. */
                uint32_t service = 0, ordinary = 0;
                for (size_t j = 0; j < debugger->breakpoints.count; ++j) {
                    xxdebug_bp_entry *other = bp_at(debugger, j);
                    if (other->pub.address != event->address || !other->inserted ||
                        !other->pub.enabled || other->pub.type != XXDEBUG_BP_SOFTWARE) continue;
                    if (other->internal == 2) service = other->pub.id;
                    else if (!ordinary) ordinary = other->pub.id;
                }
                int ok = !service || (debugger->heap_observer &&
                    debugger->heap_observer(debugger->heap_user, debugger, service, event->tid));
                bp = ordinary ? bp_find_id(debugger, ordinary, NULL) : NULL;
                if (bp) report_hit(debugger, bp, event);
                else debugger->skip_condition = ok;
                if (!ok) {
                    debugger->skip_condition = 0;
                    strcpy(debugger->condition_error, "Cannot update heap watchpoint");
                }
                debugger->user_step_pending = 0;
                return 1;
            }
            int recoverable = 1;
            for (i = 0; i < debugger->breakpoints.count; ++i)
                if (bp_at(debugger, i)->inserted == 2) recoverable = 0;
            if (recoverable && sw_stale_trap(debugger, event, &regs)) {
                xxdebug_status status = debugger->backend->resume(debugger->state, debugger->stepover_active ? XXDEBUG_RESUME_STEP : XXDEBUG_RESUME_CONTINUE,
                                                                  debugger->stepover_active ? debugger->stepover_tid : event->tid, 0);
                if (status == XXDEBUG_OK) {
                    debugger->target = XXDEBUG_TARGET_RUNNING;
                    return 0;
                }
                return 1;
            }
            if ((event->reserved & XXDEBUG_EVENT_ORIGIN_X86_ICEBP) &&
                (event->kind == XXDEBUG_EVENT_BREAKPOINT || (event->kind == XXDEBUG_EVENT_SINGLE_STEP && !(event->u.step.dr6 & UINT64_C(0xE00F))))) {
                uint8_t byte = 0;
                size_t done = 0;
                if (regs.pc && raw_read(debugger, regs.pc - 1, &byte, 1, &done) == XXDEBUG_OK && done == 1 && byte == 0xF1) {
                    /* Literal ICEBP is an observable trap, not completion of
                     * our hidden step-over or a stale removed INT3. */
                    if (debugger->stepover_active && debugger->stepover_tid == event->tid) finish_stepover(debugger);
                    debugger->user_step_pending = 0;
                    return 1;
                }
            }
        }
    }

    switch (event->kind) {
        case XXDEBUG_EVENT_PROCESS_CREATED: on_process_created(debugger, event); return 1;

        case XXDEBUG_EVENT_THREAD_CREATED:
            if ((debugger->backend->caps & XXDEBUG_CAP_DEBUG_REGS) != 0 && (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0)
                hw_apply_thread(debugger, event->tid);
            return 1;

        case XXDEBUG_EVENT_MODULE_LOADED:
            if (event->u.module.is_exec) xxdebug_forget_modules(debugger);
            xxdebug_note_module(debugger, event->u.module.base, event->u.module.size);
            if (event->u.module.is_exec) {
                /* The address space was replaced: breakpoints stay listed but
                 * are no longer in memory. */
                for (i = 0; i < debugger->breakpoints.count; ++i) {
                    bp = bp_at(debugger, i);
                    if (!bp->backend_owned) {
                        bp->inserted = 0;
                    }
                    /* Own-breakpoint backends retire old-image trap records
                     * before reporting exec; never restore them into the
                     * replacement image. Keep every public entry disabled. */
                    if (bp->pub.type == XXDEBUG_BP_SOFTWARE || bp_is_hidden(bp->pub.type) || bp_is_monitored(bp->pub.type)) bp->pub.enabled = 0;
                }
                debugger->mode = event->u.module.mode;
                debugger->stepover_active = 0;
            }
            return 1;

        case XXDEBUG_EVENT_MODULE_UNLOADED:
            xxdebug_forget_module(debugger, event->u.module.base);
            return 1;

        case XXDEBUG_EVENT_PROCESS_EXITED:
            debugger->target = XXDEBUG_TARGET_EXITED;
            for (i = 0; i < debugger->breakpoints.count; ++i) bp_at(debugger, i)->inserted = 0;
            debugger->stepover_active = 0;
            debugger->user_step_pending = 0;
            return 1;

        case XXDEBUG_EVENT_BREAKPOINT:
            if (event->u.breakpoint.id != 0) {
                /* Backend-owned breakpoint: IP already at the address. */
                bp = bp_find_id(debugger, event->u.breakpoint.id, NULL);
                if (bp != NULL) report_hit(debugger, bp, event);
                /* A saved user point may have been restored after the loader
                 * installed its one-shot entry stop. Both emulators skip this
                 * address on resume. Account the user hit here, after removal
                 * of the internal record, while preserving the initial stop. */
                if (event->kind == XXDEBUG_EVENT_ENTRY_POINT && (debugger->backend->caps & XXDEBUG_CAP_EMULATED)) {
                    for (size_t j = 0; j < debugger->breakpoints.count; ++j) {
                        xxdebug_bp_entry *user = bp_at(debugger, j);
                        if (!user->internal && user->pub.enabled && bp_is_execute(user->pub.type) && user->pub.address == event->address) {
                            report_hit(debugger, user, event);
                            debugger->skip_condition = 0;
                            break;
                        }
                    }
                }
                debugger->user_step_pending = 0;
                return 1;
            }
            if (debugger->break_requested) {
                debugger->break_requested = 0;
                event->kind = XXDEBUG_EVENT_BREAK_IN;
                return 1;
            }
            event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
            return 1; /* a breakpoint compiled into the target */

        case XXDEBUG_EVENT_WATCHPOINT:
            if ((debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) != 0 && event->u.breakpoint.id != 0) {
                bp = bp_find_id(debugger, event->u.breakpoint.id, NULL);
                if (bp != NULL) report_hit(debugger, bp, event);
            }
            debugger->user_step_pending = 0;
            return 1;

        case XXDEBUG_EVENT_SINGLE_STEP: {
            uint64_t hits = (debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0 ? event->u.step.dr6 & XXDEBUG_DR6_HIT_MASK : 0;
            int was_stepover = debugger->stepover_active && debugger->stepover_tid == event->tid;
            int was_user_step = debugger->user_step_pending && debugger->user_step_tid == event->tid;

            if (was_stepover) finish_stepover(debugger);
            if (hits != 0) {
                clear_dr6(debugger, event->tid);
                for (i = 0; i < debugger->breakpoints.count; ++i) {
                    bp = bp_at(debugger, i);
                    if (bp->backend_owned || bp->hw_slot < 0 || !bp->pub.enabled || (hits & (UINT64_C(1) << bp->hw_slot)) == 0) continue;
                    if (bp->pub.type == XXDEBUG_BP_HW_EXECUTE) {
                        event->kind = XXDEBUG_EVENT_BREAKPOINT;
                        event->address = bp->pub.address;
                    } else {
                        event->kind = XXDEBUG_EVENT_WATCHPOINT;
                        event->u.breakpoint.data_address = bp->pub.address;
                        event->u.breakpoint.data_size = bp->pub.size;
                        event->u.breakpoint.is_write = bp->pub.type == XXDEBUG_BP_HW_WRITE;
                    }
                    debugger->user_step_pending = 0;
                    debugger->stepover_active = 0;
                    if (bp->internal == 2) {
                        if (debugger->heap_observer && debugger->heap_observer(debugger->heap_user, debugger, bp->pub.id, event->tid))
                            debugger->skip_condition = 1;
                        else strcpy(debugger->condition_error, "Cannot update heap pointer watch");
                    } else report_hit(debugger, bp, event);
                    return 1;
                }
            }
            if (event->u.step.dr6 != 0) clear_dr6(debugger, event->tid);
            if (was_stepover && debugger->stepover_then == XXDEBUG_RESUME_CONTINUE) {
                debugger->user_step_pending = 0;
                debugger->target = XXDEBUG_TARGET_STOPPED;
                if (do_resume(debugger, XXDEBUG_RESUME_CONTINUE, event->tid, 0) == XXDEBUG_OK) {
                    return 0;
                }
                return 1;
            }
            if (was_user_step) debugger->user_step_pending = 0;
            return 1;
        }

        case XXDEBUG_EVENT_EXCEPTION: debugger->last_was_exception = 1; return 1;

        case XXDEBUG_EVENT_BREAK_IN: debugger->break_requested = 0; return 1;

        default: return 1;
    }
}

xxdebug_status xxdebug_set_poll(xxdebug *debugger, xxdebug_poll_fn poll, void *context)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
    debugger->poll = poll;
    debugger->poll_context = context;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_wait_event(xxdebug *debugger, xxdebug_event *event, uint32_t timeout_ms)
{
    xxdebug_status status;

    if (debugger == NULL || event == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    for (;;) {
        int sliced = timeout_ms == XXDEBUG_INFINITE && debugger->poll != NULL;
        memset(event, 0, sizeof(*event));
        status = debugger->backend->wait_event(debugger->state, event, sliced ? XXDEBUG_POLL_INTERVAL_MS : timeout_ms);
        if (status == XXDEBUG_E_TIMEOUT && sliced) {
            /* Zero is intentional: execution counts are backend-specific. */
            if (debugger->poll && debugger->poll(debugger->poll_context, 0)) return XXDEBUG_E_TIMEOUT;
            continue;
        }
        if (status != XXDEBUG_OK) return status;
        debugger->target = XXDEBUG_TARGET_STOPPED;
        int monitoring = debugger->monitor.tid && debugger->monitor.tid == event->tid;
        int running = monitoring && debugger->monitor.running;
        int stepping = !running && debugger->user_step_pending && debugger->user_step_tid == event->tid;
        debugger->skip_condition = 0;
        debugger->condition_error[0] = 0;
#ifdef XXDEBUG_HAVE_LINUX
        reconcile_file_patches(debugger, event);
#endif
        if (translate(debugger, event)) {
            xxdebug_x86_regs regs;
            if (monitoring && event->kind == XXDEBUG_EVENT_SINGLE_STEP && !debugger->skip_condition &&
                !debugger->condition_error[0] && !monitor_hit(debugger, event) && running) {
                /* Return to the poller between instructions so Pause and End
                 * stay responsive. Synchronous clients wait for a real stop. */
                if (debugger->break_requested) {
                    debugger->break_requested = 0;
                    event->kind = XXDEBUG_EVENT_BREAK_IN;
                } else {
                    status = do_resume(debugger, XXDEBUG_RESUME_CONTINUE, event->tid, 0);
                    if (status != XXDEBUG_OK) return status;
                    if (timeout_ms != XXDEBUG_INFINITE) return XXDEBUG_E_TIMEOUT;
                    continue;
                }
            }
            if (event->kind == XXDEBUG_EVENT_PROCESS_EXITED) {
                debugger->target = XXDEBUG_TARGET_EXITED;
            } else if ((debugger->backend->caps & XXDEBUG_CAP_OWN_BREAKPOINTS) == 0 &&
                       (event->kind == XXDEBUG_EVENT_BREAKPOINT || event->kind == XXDEBUG_EVENT_ENTRY_POINT) &&
                       debugger->backend->get_regs != NULL && debugger->backend->get_regs(debugger->state, event->tid, &regs) == XXDEBUG_OK) {
                debugger->parked_tid = event->tid;
                debugger->parked_ip = regs.pc;
            }
            /* Resume only after recording the parked PC so execution can pass
             * the trap. An explicit step must still finish at this address. */
            if (debugger->skip_condition) {
                if (stepping || debugger->break_requested) {
                    event->kind = debugger->break_requested ? XXDEBUG_EVENT_BREAK_IN : XXDEBUG_EVENT_SINGLE_STEP;
                    debugger->break_requested = 0;
                    memset(&event->u, 0, sizeof(event->u));
                } else if (do_resume(debugger, XXDEBUG_RESUME_CONTINUE, event->tid, 0) == XXDEBUG_OK) {
                    if (timeout_ms != XXDEBUG_INFINITE) return XXDEBUG_E_TIMEOUT;
                    continue;
                } else {
                    strcpy(debugger->condition_error, "Condition: cannot resume after a skipped hit");
                }
            }
            return XXDEBUG_OK;
        }
    }
}

static xxdebug_action dispatch(xxdebug *debugger, const xxdebug_event *event)
{
    const xxdebug_callbacks *cb = &debugger->callbacks;
    xxdebug_event_fn fn = NULL;

    switch (event->kind) {
        case XXDEBUG_EVENT_PROCESS_CREATED: fn = cb->on_process_created; break;
        case XXDEBUG_EVENT_PROCESS_EXITED: fn = cb->on_process_exited; break;
        case XXDEBUG_EVENT_THREAD_CREATED: fn = cb->on_thread_created; break;
        case XXDEBUG_EVENT_THREAD_EXITED: fn = cb->on_thread_exited; break;
        case XXDEBUG_EVENT_MODULE_LOADED: fn = cb->on_module_loaded; break;
        case XXDEBUG_EVENT_MODULE_UNLOADED: fn = cb->on_module_unloaded; break;
        case XXDEBUG_EVENT_ENTRY_POINT: fn = cb->on_entry_point; break;
        case XXDEBUG_EVENT_BREAKPOINT: fn = cb->on_breakpoint; break;
        case XXDEBUG_EVENT_SINGLE_STEP: fn = cb->on_single_step; break;
        case XXDEBUG_EVENT_WATCHPOINT: fn = cb->on_watchpoint; break;
        case XXDEBUG_EVENT_EXCEPTION:
            if (cb->on_exception == NULL) return XXDEBUG_ACTION_PASS_EXCEPTION;
            fn = cb->on_exception;
            break;
        case XXDEBUG_EVENT_OUTPUT: fn = cb->on_output; break;
        case XXDEBUG_EVENT_BREAK_IN: fn = cb->on_break_in; break;
        case XXDEBUG_EVENT_INPUT_REQUIRED: fn = cb->on_input_required; break;
        default: break;
    }
    return fn == NULL ? XXDEBUG_ACTION_CONTINUE : fn(cb->user, debugger, event);
}

xxdebug_status xxdebug_run(xxdebug *debugger)
{
    xxdebug_event event;
    xxdebug_status status;
    xxdebug_action action;

    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_live(debugger)) return XXDEBUG_E_STATE;
    if (debugger->target == XXDEBUG_TARGET_STOPPED) {
        status = xxdebug_continue(debugger, 0);
        if (status != XXDEBUG_OK) return status;
    }
    for (;;) {
        status = xxdebug_wait_event(debugger, &event, XXDEBUG_INFINITE);
        if (status != XXDEBUG_OK) return status;
        action = dispatch(debugger, &event);
        if (event.kind == XXDEBUG_EVENT_PROCESS_EXITED) return XXDEBUG_OK;
        if (debugger->target != XXDEBUG_TARGET_STOPPED) {
            /* The callback resumed, terminated or detached itself. */
            if (debugger->target == XXDEBUG_TARGET_RUNNING) continue;
            return XXDEBUG_OK;
        }
        switch (action) {
            case XXDEBUG_ACTION_STOP: return XXDEBUG_OK;
            case XXDEBUG_ACTION_STEP: status = xxdebug_step(debugger, event.tid); break;
            case XXDEBUG_ACTION_PASS_EXCEPTION: status = xxdebug_continue(debugger, 1); break;
            default: status = xxdebug_continue(debugger, 0); break;
        }
        if (status != XXDEBUG_OK) return status;
    }
}

/* ------------------------------------------------------------------------ */
/*  Queries                                                                 */
/* ------------------------------------------------------------------------ */

int xxdebug_is_running(const xxdebug *debugger)
{
    return debugger != NULL && debugger->target == XXDEBUG_TARGET_RUNNING;
}

int xxdebug_is_monitoring_steps(const xxdebug *debugger)
{
    return xxdebug_is_running(debugger) && debugger->monitor.running && !xxdebug_uses_page_breakpoints(debugger);
}

int xxdebug_has_exited(const xxdebug *debugger)
{
    return debugger != NULL && debugger->target == XXDEBUG_TARGET_EXITED;
}

static int visit_images(xxdebug *debugger, xxdebug_image_fn visit, void *user, int full, xxdebug_module_fn extended)
{
#ifdef XXDEBUG_HAVE_LINUX
    if ((visit || extended) && debugger && debugger->backend == xxdebug_backend_linux())
        return xxdebug_linux_images(debugger->state, visit, user, full, extended);
#else
    (void)debugger;
    (void)visit;
    (void)user;
    (void)full;
    (void)extended;
#endif
    return 0;
}

int xxdebug_visit_linux_images(xxdebug *debugger, xxdebug_image_fn visit, void *user)
{
    return visit_images(debugger, visit, user, 0, NULL);
}

int xxdebug_visit_linux_modules(xxdebug *debugger, xxdebug_image_fn visit, void *user)
{
    return visit_images(debugger, visit, user, 1, NULL);
}

int xxdebug_visit_emulated_elf_modules(xxdebug *debugger, xxdebug_module_fn visit, void *user)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_visit_elf_modules(debugger->state, visit, user);
#else
    (void)debugger;
    (void)visit;
    (void)user;
#endif
    return 0;
}

int xxdebug_visit_emulated_pe_modules(xxdebug *debugger, xxdebug_module_fn visit, void *user)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_visit_pe_modules(debugger->state, visit, user);
#else
    (void)debugger;
    (void)visit;
    (void)user;
#endif
    return 0;
}

int xxdebug_visit_emulated_pe_modules_ex(xxdebug *debugger, xxdebug_pe_module_ex_fn visit, void *user)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_visit_pe_modules_ex(debugger->state, visit, user);
#else
    (void)debugger;
    (void)visit;
    (void)user;
#endif
    return 0;
}

int xxdebug_emulated_pe_callback_return(xxdebug *debugger, uint64_t *pc, uint64_t *sp)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_pe_callback_return(debugger->state, pc, sp);
#else
    (void)debugger;
    (void)pc;
    (void)sp;
#endif
    return 0;
}

int xxdebug_visit_linux_modules_ex(xxdebug *debugger, xxdebug_module_fn visit, void *user)
{
    return visit_images(debugger, NULL, user, 1, visit);
}

void xxdebug_set_linux_events(xxdebug *debugger, int forks, int modules, int exits)
{
#ifdef XXDEBUG_HAVE_LINUX
    if (debugger && debugger->backend == xxdebug_backend_linux())
        xxdebug_linux_events(debugger->state, forks, modules, exits);
#else
    (void)debugger;
    (void)forks;
    (void)modules;
    (void)exits;
#endif
}

/* The child inherited the parent's software traps in its private image.
 * Restore only patches still present, leaving the parent's records intact. */
xxdebug_status xxdebug_restore_fork_patches(xxdebug *debugger, void *child)
{
    size_t i;
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        uint8_t bytes[2];
        size_t done = 0;
        if (!bp->inserted || bp->backend_owned || bp->pub.type != XXDEBUG_BP_SOFTWARE) continue;
        if (debugger->backend->read_memory(child, bp->pub.address, bytes, bp->width, &done) != XXDEBUG_OK || done != bp->width ||
            memcmp(bytes, bp->patch, bp->width)) continue;
        if (debugger->backend->write_memory(child, bp->pub.address, bp->saved, bp->width, &done) != XXDEBUG_OK || done != bp->width)
            return XXDEBUG_E_ACCESS;
    }
    return XXDEBUG_OK;
}

uint64_t xxdebug_pid(const xxdebug *debugger)
{
    return debugger == NULL ? 0u : debugger->pid;
}

uint64_t xxdebug_current_thread(const xxdebug *debugger)
{
    return debugger == NULL ? 0u : debugger->current_tid;
}

xxdebug_status xxdebug_list_threads(xxdebug *debugger, uint64_t *tids, size_t capacity, size_t *count)
{
    if (debugger == NULL || count == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    return debugger->backend->list_threads(debugger->state, tids, capacity, count);
}

xxdebug_status xxdebug_query_memory(xxdebug *debugger, uint64_t address, xxdebug_memory_info *info)
{
    xxdebug_status status;
    if (info != NULL) memset(info, 0, sizeof(*info));
    if (debugger == NULL || info == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->query_memory == NULL) return XXDEBUG_E_UNSUPPORTED;
    status = debugger->backend->query_memory(debugger->state, address, info);
    if (status != XXDEBUG_OK) return status;
    if (info->base > address || info->size == 0 || info->base > UINT64_MAX - info->size || info->base + info->size <= address) {
        memset(info, 0, sizeof(*info));
        return XXDEBUG_E_IO;
    }
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_read_memory(xxdebug *debugger, uint64_t address, void *buffer, size_t size, size_t *done)
{
    size_t local = 0;
    size_t i;
    xxdebug_status status;
    uint8_t *bytes = (uint8_t *)buffer;

    if (done == NULL) done = &local;
    *done = 0;
    if (debugger == NULL || (buffer == NULL && size != 0)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    status = raw_read(debugger, address, buffer, size, done);
    if (*done > size) {
        *done = 0;
        return XXDEBUG_E_IO;
    }
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->inserted) continue;
        for (unsigned byte = 0; byte < bp->width; ++byte) {
            uint64_t location = bp->pub.address + byte;
            if (location >= address && location - address < *done) bytes[location - address] = bp->saved[byte];
        }
    }
    return status;
}

xxdebug_status xxdebug_write_memory(xxdebug *debugger, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    size_t local = 0;
    size_t i;
    uint8_t *copy = NULL;
    xxdebug_status status;

    if (done == NULL) done = &local;
    *done = 0;
    if (debugger == NULL || (buffer == NULL && size != 0)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->inserted || bp->width != 2 || !size) continue;
        if (address <= bp->pub.address ? bp->pub.address - address >= size : address - bp->pub.address >= bp->width) continue;
        status = sw_instruction_valid(debugger, bp->pub.address, address, buffer, size);
        if (status != XXDEBUG_OK) return status;
    }
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->inserted) continue;
        for (unsigned byte = 0; byte < bp->width; ++byte) {
            uint64_t location = bp->pub.address + byte;
            if (location < address || location - address >= size) continue;
            if (copy == NULL) {
                copy = (uint8_t *)malloc(size);
                if (copy == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
                memcpy(copy, buffer, size);
            }
            copy[location - address] = bp->patch[byte];
        }
    }
    status = debugger->backend->write_memory(debugger->state, address, copy != NULL ? copy : buffer, size, done);
    free(copy);
    if (*done > size) {
        *done = 0;
        return XXDEBUG_E_IO;
    }
    for (i = 0; i < debugger->moribund_count; ++i) {
        xxdebug_retired_patch *retired = &debugger->moribund[i];
        if (!retired->width || !*done) continue;
        if (address <= retired->address ? retired->address - address < *done : address - retired->address < retired->width) retired->width = 0;
    }
    /* Commit saved logical bytes only for the successfully written prefix.
     * Use the caller's data, not the overlaid patch (including duplicates). */
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        xxdebug_bp_entry *bp = bp_at(debugger, i);
        if (!bp->inserted) continue;
        for (unsigned byte = 0; byte < bp->width; ++byte) {
            uint64_t location = bp->pub.address + byte;
            if (location >= address && location - address < *done) bp->saved[byte] = ((const uint8_t *)buffer)[location - address];
        }
    }
    return status;
}

uint64_t xxdebug_emulated_range_end(xxdebug *debugger, uint64_t address, int code)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->target == XXDEBUG_TARGET_STOPPED && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_range_end(debugger->state, address, code);
#else
    (void)debugger;
    (void)address;
    (void)code;
#endif
    return 0;
}

xxdebug_status xxdebug_set_written_skip(xxdebug *debugger, uint64_t start, uint64_t end)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_set_written_skip(debugger->state, start, end);
#else
    (void)start;
    (void)end;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_reset_written_pages(xxdebug *debugger)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_reset_written_pages(debugger->state);
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_set_instruction_limit(xxdebug *debugger, uint64_t limit)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_set_instruction_limit(debugger->state, limit);
#else
    (void)limit;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

uint64_t xxdebug_flat_memory_size(const xxdebug *debugger)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->target == XXDEBUG_TARGET_STOPPED && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_flat_memory_size(debugger->state);
#else
    (void)debugger;
#endif
    return 0;
}

xxdebug_status xxdebug_get_x86_fxsave(xxdebug *debugger, uint64_t tid, uint8_t bytes[512])
{
    if (!debugger || !bytes) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
    if (!tid) tid = debugger->current_tid;
#ifdef XXDEBUG_HAVE_LINUX
    if (debugger->backend == xxdebug_backend_linux()) return xxdebug_linux_fxsave(debugger->state, tid, bytes);
#endif
#ifdef XXDEBUG_HAVE_WINDOWS
    if (debugger->backend == xxdebug_backend_windows()) return xxdebug_windows_fxsave(debugger->state, tid, bytes);
#endif
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_fxsave(debugger->state, tid, bytes);
#endif
    if (debugger->backend == xxdebug_backend_kvm()) return xxdebug_kvm_fxsave(debugger->state, tid, bytes);
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_get_regs(xxdebug *debugger, uint64_t tid, xxdebug_x86_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->get_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->get_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_regs(xxdebug *debugger, uint64_t tid, const xxdebug_x86_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->set_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->set_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_arm64_regs(xxdebug *debugger, uint64_t tid, xxdebug_arm64_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->get_arm64_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->get_arm64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_arm64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_arm64_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->set_arm64_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != XXDEBUG_MODE_ARM64 && regs->mode != XXDEBUG_MODE_ARM64E) return XXDEBUG_E_INVALID_ARGUMENT;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->set_arm64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_mode(xxdebug *debugger, uint64_t tid, xxdebug_mode *mode)
{
    xxdebug_status status;
    if (mode != NULL) *mode = XXDEBUG_MODE_UNKNOWN;
    if (debugger == NULL || mode == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (tid == 0) tid = debugger->current_tid;
    if (debugger->backend->get_mode != NULL) return debugger->backend->get_mode(debugger->state, tid, mode);
    if (debugger->backend->get_regs != NULL) {
        xxdebug_x86_regs regs;
        status = debugger->backend->get_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) {
            *mode = regs.mode;
            return XXDEBUG_OK;
        }
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_arm64_regs != NULL) {
        xxdebug_arm64_regs regs;
        status = debugger->backend->get_arm64_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_arm32_regs != NULL) {
        xxdebug_arm32_regs regs;
        status = debugger->backend->get_arm32_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_mips_regs != NULL) {
        xxdebug_mips_regs regs;
        status = debugger->backend->get_mips_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_mips64_regs != NULL) {
        xxdebug_mips64_regs regs;
        status = debugger->backend->get_mips64_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_mos6502_regs) {
        xxdebug_mos6502_regs regs;
        status = debugger->backend->get_mos6502_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = XXDEBUG_MODE_MOS6502;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_spu_regs) {
        xxdebug_spu_regs regs;
        status = debugger->backend->get_spu_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = XXDEBUG_MODE_SPU;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_ia64_regs) {
        xxdebug_ia64_regs regs;
        status = debugger->backend->get_ia64_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = XXDEBUG_MODE_IA64;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_m680x_regs) {
        xxdebug_m680x_regs regs;
        status = debugger->backend->get_m680x_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_riscv_regs) {
        xxdebug_riscv_regs regs;
        status = debugger->backend->get_riscv_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }

    if (debugger->backend->get_ppc_regs) {
        xxdebug_ppc_regs regs;
        status = debugger->backend->get_ppc_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_z80_regs) {
        xxdebug_z80_regs regs;
        status = debugger->backend->get_z80_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = regs.mode;
        if (status != XXDEBUG_E_UNSUPPORTED) return status;
    }
    if (debugger->backend->get_m68k_regs) {
        xxdebug_m68k_regs regs;
        status = debugger->backend->get_m68k_regs(debugger->state, tid, &regs);
        if (status == XXDEBUG_OK) *mode = XXDEBUG_MODE_M68K;
        return status;
    }
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_get_arm32_regs(xxdebug *debugger, uint64_t tid, xxdebug_arm32_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->get_arm32_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->get_arm32_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_arm32_regs(xxdebug *debugger, uint64_t tid, const xxdebug_arm32_regs *regs)
{
    if (debugger == NULL || regs == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (debugger->backend->set_arm32_regs == NULL) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != XXDEBUG_MODE_ARM_A32 && regs->mode != XXDEBUG_MODE_ARM_T32) return XXDEBUG_E_INVALID_ARGUMENT;
    if (tid == 0) tid = debugger->current_tid;
    return debugger->backend->set_arm32_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_mips_regs(xxdebug *debugger, uint64_t tid, xxdebug_mips_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_mips_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_mips_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_mips_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mips_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_mips_regs) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != XXDEBUG_MODE_MIPS32 && regs->mode != XXDEBUG_MODE_MIPS32_BE) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_mips_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_mips64_regs(xxdebug *debugger, uint64_t tid, xxdebug_mips64_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_mips64_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_mips64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_mips64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mips64_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_mips64_regs) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != XXDEBUG_MODE_MIPS64 && regs->mode != XXDEBUG_MODE_MIPS64_BE) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_mips64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_ia64_regs(xxdebug *debugger, uint64_t tid, xxdebug_ia64_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_ia64_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_ia64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_ia64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_ia64_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (regs->gr[0] || !(regs->predicates & 1u) || (regs->ip & 15u) > 2u || regs->sof > 96u || regs->sol > regs->sof)
        return XXDEBUG_E_INVALID_ARGUMENT;
    if (!debugger->backend->set_ia64_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_ia64_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_spu_regs(xxdebug *debugger, uint64_t tid, xxdebug_spu_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_spu_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_spu_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_spu_regs(xxdebug *debugger, uint64_t tid, const xxdebug_spu_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if ((regs->pc & 3u) || regs->pc >= 0x40000u) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!debugger->backend->set_spu_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_spu_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_mos6502_regs(xxdebug *debugger, uint64_t tid, xxdebug_mos6502_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_mos6502_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_mos6502_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_mos6502_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mos6502_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if ((regs->p & 0x30u) != 0x20u) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!debugger->backend->set_mos6502_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_mos6502_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_probe_elf_initializer(const char *path, xxdebug_format format, uint64_t *entry)
{
    return xxdebug_probe_elf_functions(path, format, entry, NULL, NULL);
}

xxdebug_status xxdebug_probe_elf_functions(const char *path, xxdebug_format format, uint64_t *entry, xxdebug_elf_function_fn visit, void *context)
{
    return xxdebug_probe_elf_image(path, format, entry, visit, context, NULL);
}

xxdebug_status xxdebug_probe_elf_image(const char *path, xxdebug_format format, uint64_t *entry, xxdebug_elf_function_fn visit, void *context, int *executable)
{
    if (executable) *executable = 0;
    if (!entry) return XXDEBUG_E_INVALID_ARGUMENT;
    *entry = 0;
    if (!path || !*path || (format != XXDEBUG_FORMAT_ELF32 && format != XXDEBUG_FORMAT_ELF64)) return XXDEBUG_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_HAVE_EMUL
    return xxdebug_emul_probe_elf_image(path, format, entry, visit, context, executable);
#else
    (void)visit;
    (void)context;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_probe_cil(const char *path, unsigned *width)
{
    if (!path || !width) return XXDEBUG_E_INVALID_ARGUMENT;
    *width = 0;
#ifdef XXDEBUG_HAVE_EMUL
    return xxdebug_emul_cil_probe(path, width);
#else
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

const char *xxdebug_emulator_error(const xxdebug *debugger)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->target == XXDEBUG_TARGET_STOPPED && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_fault_detail(debugger->state);
#else
    (void)debugger;
#endif
    return NULL;
}

uint64_t xxdebug_cil_range_end(xxdebug *debugger, uint64_t address, int code)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->target == XXDEBUG_TARGET_STOPPED && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_cil_range_end(debugger->state, address, code);
#else
    (void)debugger; (void)address; (void)code;
#endif
    return 0;
}

xxdebug_status xxdebug_get_cil_frame(xxdebug *debugger, size_t depth, xxdebug_cil_frame *frame)
{
    if (!debugger || !frame) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_cil_frame(debugger->state, depth, frame);
#else
    (void)depth;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status cil_value(xxdebug *debugger, size_t depth, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value *value, int write)
{
    if (!debugger || !value || (unsigned)slot > XXDEBUG_CIL_STACK) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_cil_value(debugger->state, depth, slot, index, value, write);
#else
    (void)depth; (void)index; (void)write;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_read_cil_value(xxdebug *debugger, size_t depth, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value *value)
{
    return cil_value(debugger, depth, slot, index, value, 0);
}

xxdebug_status xxdebug_write_cil_value(xxdebug *debugger, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value value)
{
    return cil_value(debugger, 0, slot, index, &value, 1);
}

uint64_t xxdebug_dex_range_end(xxdebug *debugger, uint64_t address, int code)
{
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger && debugger->target == XXDEBUG_TARGET_STOPPED && debugger->backend == xxdebug_backend_emul())
        return xxdebug_emul_dex_range_end(debugger->state, address, code);
#else
    (void)debugger;
    (void)address;
    (void)code;
#endif
    return 0;
}

xxdebug_status xxdebug_probe_dex(const char *path, xxdebug_format format)
{
    if (!path || (format != XXDEBUG_FORMAT_DEX && format != XXDEBUG_FORMAT_APK)) return XXDEBUG_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_HAVE_EMUL
    return xxdebug_emul_dex_probe(path, format);
#else
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_get_dex_frame(xxdebug *debugger, size_t depth, xxdebug_dex_frame *frame, size_t first, uint32_t *words, size_t capacity)
{
    return xxdebug_get_dex_frame_ex(debugger, depth, frame, first, words, capacity, NULL);
}

xxdebug_status xxdebug_get_dex_frame_ex(xxdebug *debugger, size_t depth, xxdebug_dex_frame *frame, size_t first, uint32_t *words, size_t capacity, uint16_t *input_words)
{
    if (!debugger || !frame || (!words && capacity)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_dex_frame(debugger->state, depth, frame, first, words, capacity, input_words);
#else
    (void)depth;
    (void)first;
    (void)input_words;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_set_dex_register(xxdebug *debugger, size_t index, uint32_t word)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_dex_set(debugger->state, index, word);
#else
    (void)index;
    (void)word;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_get_m680x_regs(xxdebug *debugger, uint64_t tid, xxdebug_m680x_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_m680x_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_m680x_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_m680x_regs(xxdebug *debugger, uint64_t tid, const xxdebug_m680x_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_m680x_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_m680x_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_sparc_regs(xxdebug *debugger, uint64_t tid, xxdebug_sparc_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_sparc_regs(debugger->state, tid, regs);
#else
    (void)tid;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

xxdebug_status xxdebug_get_riscv_regs(xxdebug *debugger, uint64_t tid, xxdebug_riscv_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_riscv_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_riscv_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_riscv_regs(xxdebug *debugger, uint64_t tid, const xxdebug_riscv_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_riscv_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_riscv_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_ppc_regs(xxdebug *debugger, uint64_t tid, xxdebug_ppc_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_ppc_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_ppc_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_ppc_regs(xxdebug *debugger, uint64_t tid, const xxdebug_ppc_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_ppc_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_ppc_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_z80_regs(xxdebug *debugger, uint64_t tid, xxdebug_z80_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_z80_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_z80_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_z80_regs(xxdebug *debugger, uint64_t tid, const xxdebug_z80_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_z80_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_z80_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_get_m68k_regs(xxdebug *debugger, uint64_t tid, xxdebug_m68k_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->get_m68k_regs) return XXDEBUG_E_UNSUPPORTED;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->get_m68k_regs(debugger->state, tid, regs);
}

xxdebug_status xxdebug_set_m68k_regs(xxdebug *debugger, uint64_t tid, const xxdebug_m68k_regs *regs)
{
    if (!debugger || !regs) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!debugger->backend->set_m68k_regs) return XXDEBUG_E_UNSUPPORTED;
    if (regs->pc & 1u) return XXDEBUG_E_INVALID_ARGUMENT;
    if (!tid) tid = debugger->current_tid;
    return debugger->backend->set_m68k_regs(debugger->state, tid, regs);
}

/* ------------------------------------------------------------------------ */
/*  Breakpoint API                                                          */
/* ------------------------------------------------------------------------ */

xxdebug_status xxdebug_set_breakpoint(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags, uint32_t *id)
{
    const xxdebug_bp_policy policy = {flags & XXDEBUG_BPF_TEMPORARY ? XXDEBUG_BP_HIT_ONESHOT : XXDEBUG_BP_HIT_ALWAYS, flags & XXDEBUG_BPF_TEMPORARY ? 1u : 0u};
    return xxdebug_set_breakpoint_with_policy(debugger, type, address, size, flags, &policy, id);
}

xxdebug_status xxdebug_set_breakpoint_with_policy(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags,
                                                  const xxdebug_bp_policy *policy, uint32_t *id)
{
    return xxdebug_set_breakpoint_ex(debugger, type, address, size, flags, policy, XXDEBUG_SW_DEFAULT, id);
}

xxdebug_status xxdebug_set_breakpoint_ex(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags,
                                         const xxdebug_bp_policy *policy, xxdebug_sw_encoding encoding, uint32_t *id)
{
    xxdebug_bp_policy normalized;
    if (id) *id = 0;
    if (!policy || policy->mode > XXDEBUG_BP_HIT_COUNT || (policy->mode == XXDEBUG_BP_HIT_COUNT && !policy->count) ||
        ((flags & XXDEBUG_BPF_TEMPORARY) && policy->mode != XXDEBUG_BP_HIT_ONESHOT))
        return XXDEBUG_E_INVALID_ARGUMENT;
    normalized = *policy;
    if (normalized.mode == XXDEBUG_BP_HIT_ALWAYS) normalized.count = 0;
    else if (normalized.mode == XXDEBUG_BP_HIT_ONESHOT) {
        normalized.count = 1;
        flags |= XXDEBUG_BPF_TEMPORARY;
    }
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    xxdebug_bp_support support;
    xxdebug_status status = xxdebug_get_breakpoint_support(debugger, 0, type, &support);
    if (status != XXDEBUG_OK) return status;
    if (debugger->target == XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    return bp_add(debugger, type, address, size, flags, &normalized, encoding, 0, id);
}

xxdebug_status xxdebug_edit_breakpoint(xxdebug *debugger, uint32_t id, xxdebug_bp_type type, uint64_t address, uint32_t size,
                                        const xxdebug_bp_policy *policy, xxdebug_sw_encoding encoding)
{
    if (!debugger || !policy || policy->mode > XXDEBUG_BP_HIT_COUNT) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED || debugger->stepover_active) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, NULL);
    if (!bp || bp->internal) return XXDEBUG_E_NOT_FOUND;
    xxdebug_bp_policy normalized = *policy;
    if (normalized.mode == XXDEBUG_BP_HIT_COUNT && normalized.count <= bp->pub.hit_count) return XXDEBUG_E_INVALID_ARGUMENT;
    if (normalized.mode != XXDEBUG_BP_HIT_COUNT) normalized.count = normalized.mode == XXDEBUG_BP_HIT_ONESHOT ? 1 : 0;
    xxdebug_bp_flags flags = bp->pub.flags & ~(XXDEBUG_BPF_TEMPORARY | XXDEBUG_BPF_DISABLED);
    if (normalized.mode == XXDEBUG_BP_HIT_ONESHOT) flags |= XXDEBUG_BPF_TEMPORARY;
    if (!bp->pub.enabled) flags |= XXDEBUG_BPF_DISABLED;
    xxdebug_bp_entry next;
    xxdebug_status status = bp_prepare(debugger, type, address, size, flags, &normalized, encoding, bp, &next);
    if (status != XXDEBUG_OK) return status;
    if (bp->pub.address == address && bp->pub.type == type && bp->pub.size == next.pub.size && bp->encoding == encoding) {
        bp->policy = normalized;
        bp->pub.flags = flags;
        return XXDEBUG_OK;
    }
    next.pub.id = id;
    next.pub.hit_count = bp->pub.hit_count;
    memcpy(next.log_template, bp->log_template, sizeof(next.log_template));
    memcpy(next.condition, bp->condition, sizeof(next.condition));
    if (bp->pub.enabled || bp->inserted) {
        status = bp_disarm(debugger, bp);
        if (status != XXDEBUG_OK) return status;
    }
    /* Snapshot after disarm so rollback reinstalls the original patch. */
    xxdebug_bp_entry previous = *bp;
    *bp = next;
    if (previous.hw_slot >= 0 && next.hw_slot < 0) status = hw_apply_all(debugger);
    if (status == XXDEBUG_OK && bp->pub.enabled) status = bp_arm(debugger, bp);
    if (status == XXDEBUG_OK || bp->inserted) return status;
    *bp = previous;
    if (next.hw_slot >= 0 && previous.hw_slot < 0) hw_apply_all(debugger);
    if (bp->pub.enabled) {
        xxdebug_status restored = bp_arm(debugger, bp);
        if (restored != XXDEBUG_OK) {
            if (!bp->inserted) bp->pub.enabled = 0;
            return restored;
        }
    }
    return status;
}

xxdebug_status xxdebug_restore_breakpoint_hits(xxdebug *debugger, uint32_t id, uint64_t hits)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, NULL);
    if (!bp || bp->internal) return XXDEBUG_E_NOT_FOUND;
    if (bp->pub.hit_count || (bp->policy.mode != XXDEBUG_BP_HIT_ALWAYS && hits >= bp->policy.count))
        return XXDEBUG_E_INVALID_ARGUMENT;
    bp->pub.hit_count = hits;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_set_breakpoint_condition(xxdebug *debugger, uint32_t id, const char *text)
{
    if (!debugger || xxdebug_validate_condition(text, NULL) != XXDEBUG_OK) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target == XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, NULL);
    if (!bp || bp->internal) return XXDEBUG_E_NOT_FOUND;
    memmove(bp->condition, text, strlen(text) + 1);
    return XXDEBUG_OK;
}

const char *xxdebug_get_breakpoint_condition(const xxdebug *debugger, uint32_t id)
{
    if (debugger) {
        for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
            const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
            if (!bp->internal && bp->pub.id == id) return bp->condition;
        }
    }
    return NULL;
}

void xxdebug_set_log_sink(xxdebug *debugger, xxdebug_log_sink sink, void *user)
{
    if (!debugger) return;
    debugger->log_sink = sink;
    debugger->log_user = user;
}

xxdebug_status xxdebug_set_breakpoint_log(xxdebug *debugger, uint32_t id, const char *text)
{
    if (!debugger || xxdebug_validate_log_template(text, NULL) != XXDEBUG_OK) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target == XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, NULL);
    if (!bp || bp->internal) return XXDEBUG_E_NOT_FOUND;
    memmove(bp->log_template, text, strlen(text) + 1);
    return XXDEBUG_OK;
}

const char *xxdebug_get_breakpoint_log(const xxdebug *debugger, uint32_t id)
{
    if (debugger) {
        for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
            const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
            if (!bp->internal && bp->pub.id == id) return bp->log_template;
        }
    }
    return NULL;
}

const char *xxdebug_condition_error(const xxdebug *debugger)
{
    return debugger && debugger->condition_error[0] ? debugger->condition_error : NULL;
}

xxdebug_status xxdebug_remove_heap_stop(xxdebug *d, uint32_t id)
{
    if (!d || d->target != XXDEBUG_TARGET_STOPPED) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(d, id, NULL);
    if (!bp || bp->internal != 2) return XXDEBUG_E_NOT_FOUND;
    return bp_delete(d, id);
}

xxdebug_status xxdebug_remove_breakpoint(xxdebug *debugger, uint32_t id)
{
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target == XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    xxdebug_bp_entry *bp = bp_find_id(debugger, id, NULL);
    if (!bp || bp->internal) return XXDEBUG_E_NOT_FOUND;
    return bp_delete(debugger, id);
}

xxdebug_status xxdebug_enable_breakpoint(xxdebug *debugger, uint32_t id, int enabled)
{
    xxdebug_bp_entry *bp;
    xxdebug_status status = XXDEBUG_OK;

    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target == XXDEBUG_TARGET_RUNNING) return XXDEBUG_E_STATE;
    bp = bp_find_id(debugger, id, NULL);
    if (bp == NULL || bp->internal) return XXDEBUG_E_NOT_FOUND;
    enabled = enabled != 0;
    if (bp->pub.enabled == enabled) return XXDEBUG_OK;
    if (enabled) {
        bp->pub.enabled = 1;
        status = bp_arm(debugger, bp);
        if (status != XXDEBUG_OK && !bp->inserted) bp->pub.enabled = 0;
    } else {
        status = bp_disarm(debugger, bp);
        if (status != XXDEBUG_OK) return status;
        bp->pub.enabled = 0;
        if (bp->hw_slot >= 0 && !bp->backend_owned) hw_apply_all(debugger);
    }
    return status;
}

int xxdebug_breakpoint_patch_lost(const xxdebug *debugger, uint32_t id)
{
    if (!debugger) return 0;
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
        if (bp->pub.id == id && !bp->internal) return bp->patch_lost;
    }
    return 0;
}

xxdebug_status xxdebug_get_breakpoint(const xxdebug *debugger, uint32_t id, xxdebug_breakpoint *breakpoint)
{
    size_t i;

    if (debugger == NULL || breakpoint == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
        if (bp->pub.id == id && !bp->internal) {
            *breakpoint = bp->pub;
            return XXDEBUG_OK;
        }
    }
    return XXDEBUG_E_NOT_FOUND;
}

xxdebug_status xxdebug_get_breakpoint_policy(const xxdebug *debugger, uint32_t id, xxdebug_bp_policy *policy)
{
    if (policy) memset(policy, 0, sizeof(*policy));
    if (!debugger || !policy) return XXDEBUG_E_INVALID_ARGUMENT;
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
        if (bp->pub.id == id && !bp->internal) {
            *policy = bp->policy;
            return XXDEBUG_OK;
        }
    }
    return XXDEBUG_E_NOT_FOUND;
}

xxdebug_status xxdebug_get_breakpoint_encoding(const xxdebug *debugger, uint32_t id, xxdebug_sw_encoding *encoding)
{
    if (encoding) *encoding = XXDEBUG_SW_DEFAULT;
    if (!debugger || !encoding) return XXDEBUG_E_INVALID_ARGUMENT;
    for (size_t i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
        if (bp->pub.id == id && !bp->internal) {
            *encoding = bp->encoding;
            return XXDEBUG_OK;
        }
    }
    return XXDEBUG_E_NOT_FOUND;
}

xxdebug_status xxdebug_list_breakpoints(const xxdebug *debugger, xxdebug_breakpoint *breakpoints, size_t capacity, size_t *count)
{
    size_t i;
    size_t n = 0;

    if (debugger == NULL || count == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    for (i = 0; i < debugger->breakpoints.count; ++i) {
        const xxdebug_bp_entry *bp = XXDEBUG_VEC_AT(&debugger->breakpoints, xxdebug_bp_entry, i);
        if (bp->internal) continue;
        if (breakpoints != NULL && n < capacity) breakpoints[n] = bp->pub;
        ++n;
    }
    *count = n;
    return XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Disassembly and extras                                                  */
/* ------------------------------------------------------------------------ */

xxdebug_status xxdebug_set_x86_disassembly(xxdebug *debugger, xxdebug_x86_profile profile, int att_syntax)
{
    if (!debugger || profile < XXDEBUG_X86_GENERIC || profile > XXDEBUG_X86_ZEN4) return XXDEBUG_E_INVALID_ARGUMENT;
    debugger->profile = profile;
    debugger->att_syntax = !!att_syntax;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_disassemble(xxdebug *debugger, uint64_t address, xxdebug_mode mode, char *text, size_t text_size, uint32_t *length)
{
    uint8_t code[16];
    size_t got = 0;
    cdisasm_x86_instruction instruction;
    cdisasm_mode cmode;
    uint32_t size;

    if (length != NULL) *length = 0;
    if (text != NULL && text_size != 0) text[0] = '\0';
    if (debugger == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (mode == XXDEBUG_MODE_UNKNOWN) {
        xxdebug_mode current_mode = XXDEBUG_MODE_UNKNOWN;
        xxdebug_status status = xxdebug_get_mode(debugger, 0, &current_mode);
        mode = debugger->mode;
        if (status == XXDEBUG_OK && current_mode != XXDEBUG_MODE_UNKNOWN) mode = current_mode;
        else if (mode == XXDEBUG_MODE_UNKNOWN && status != XXDEBUG_OK) return status;
        if (mode == XXDEBUG_MODE_UNKNOWN) return XXDEBUG_E_UNSUPPORTED;
    }
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) {
        const char *operation = xxdebug_emul_loader_operation(debugger->state, address);
        if (operation) {
            /* The emulator dispatches this slot without decoding guest bytes. */
            if (text && text_size) snprintf(text, text_size, "%s", operation);
            if (length) *length = mode == XXDEBUG_MODE_ARM_T32 ? 2u :
                mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM_A32 ? 4u : 1u;
            return XXDEBUG_OK;
        }
    }
#endif
    if (mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM64E || mode == XXDEBUG_MODE_ARM_A32 || mode == XXDEBUG_MODE_ARM_T32) {
#if USE_ARCH_ARM
        cdisasm_arm_instruction arm;
        uint32_t minimum = mode == XXDEBUG_MODE_ARM_T32 ? 2u : 4u;
        cdisasm_arm_mode arm_mode = mode == XXDEBUG_MODE_ARM_A32 ? CDISASM_ARM_MODE_A32 : mode == XXDEBUG_MODE_ARM_T32 ? CDISASM_ARM_MODE_T32 : CDISASM_ARM_MODE_A64;
        if ((address & (minimum - 1u)) != 0) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 4u, &got);
        if (got < minimum) return XXDEBUG_E_ACCESS;
        memset(&arm, 0, sizeof(arm));
        size = cdisasm_arm_decode(CDISASM_ARM_CPU_ANY, arm_mode, code, got, address, NULL, &arm);
        if (text != NULL && text_size != 0) {
            if (size != 0) {
                cdisasm_arm_format(&arm, CDISASM_FORMAT_SYNTAX_ARM_CANONICAL, text, text_size);
#ifdef XXDEBUG_HAVE_EMUL
                /* Darwin import thunks contain BRK #0. Keep the actual instruction
                 * visible and distinguish named services from ordinary traps. */
                if (arm_mode == CDISASM_ARM_MODE_A64 && size == 4 && code[0] == 0 && code[1] == 0 && code[2] == 0x20 &&
                    code[3] == 0xd4 && debugger->backend == xxdebug_backend_emul()) {
                    const char *name = xxdebug_symbol_qualified_name(debugger, address);
                    const char *end = (const char *)memchr(text, 0, text_size);
                    if (name && *name && end) {
                        size_t used = (size_t)(end - text);
                        size_t n = strlen(name);
                        if (text_size - used > 3 && n < text_size - used - 3 && !strpbrk(name, "\r\n\t")) {
                            memcpy(text + used, " ; ", 3);
                            memcpy(text + used + 3, name, n + 1);
                        }
                    }
                }
#endif
            } else {
                static const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1u] = '\0';
            }
        }
        if (length != NULL) *length = size != 0 ? (uint32_t)size : minimum;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_CIL32 || mode == XXDEBUG_MODE_CIL64) {
#ifdef XXDEBUG_HAVE_EMUL
        if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_cil_decode(debugger->state, address, text, text_size, length);
#endif
        return XXDEBUG_E_UNSUPPORTED;
    }
    if (mode == XXDEBUG_MODE_DALVIK) {
#ifdef XXDEBUG_HAVE_EMUL
        if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_dex_decode(debugger->state, address, text, text_size, length);
#endif
        return XXDEBUG_E_UNSUPPORTED;
    }
    if (mode == XXDEBUG_MODE_MC6800 || mode == XXDEBUG_MODE_MC6809) {
#if USE_ARCH_M680X
        cdisasm_m680x_instruction insn;
        if (address > UINT16_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
        size_t want = address > 0xfffbu ? 0x10000u - (size_t)address : 5u;
        xxdebug_read_memory(debugger, address, code, want, &got);
        if (!got) return XXDEBUG_E_ACCESS;
        if (cdisasm_m680x_decode(mode == XXDEBUG_MODE_MC6809 ? CDISASM_M680X_CPU_6809 : CDISASM_M680X_CPU_6800, CDISASM_M680X_MODE_16, code, got, address, NULL, &insn)) {
            if (text && text_size) cdisasm_m680x_format(&insn, 0, text, text_size);
            if (length) *length = insn.length;
        } else {
            if (text && text_size) {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
            if (length) *length = 1;
        }
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_MOS6502) {
#if USE_ARCH_MOS65XX
        cdisasm_mos65xx_instruction insn;
        if (address > UINT16_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
        size_t want = address > 0xfffdu ? 0x10000u - (size_t)address : 3u;
        xxdebug_read_memory(debugger, address, code, want, &got);
        if (!got) return XXDEBUG_E_ACCESS;
        if (cdisasm_mos65xx_decode(CDISASM_MOS65XX_CPU_6502, CDISASM_MOS65XX_MODE_16, code, got, address, NULL, &insn)) {
            if (text && text_size) cdisasm_mos65xx_format(&insn, 0, text, text_size);
            if (length) *length = insn.length;
        } else {
            if (text && text_size) {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
            if (length) *length = 1;
        }
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_SPU) {
#if USE_ARCH_SPU
        cdisasm_spu_instruction insn;
        if ((address & 3u) || address >= 0x40000u) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 4, &got);
        if (got < 4) return XXDEBUG_E_ACCESS;
        if (cdisasm_spu_decode(CDISASM_SPU_CPU_SPU, CDISASM_SPU_MODE_32, code, 4, address, NULL, &insn)) {
            if (text && text_size) cdisasm_spu_format(&insn, CDISASM_SPU_FORMAT_REGISTER_NAMES, text, text_size);
        } else if (text && text_size) {
            const char bad[] = "(bad)";
            size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
            memcpy(text, bad, n);
            text[n - 1] = 0;
        }
        if (length) *length = 4;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_IA64) {
#if USE_ARCH_IA64
        cdisasm_ia64_bundle bundle = {0};
        unsigned slot = (unsigned)(address & 15u);
        uint64_t base = address - slot;
        if (slot > 2) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, base, code, 16, &got);
        if (got < 16) return XXDEBUG_E_ACCESS;
        if (cdisasm_ia64_decode_bundle(CDISASM_IA64_CPU_ITANIUM, CDISASM_IA64_MODE_64, code, got, base, NULL, &bundle)) {
            for (unsigned i = 0; i < bundle.logical_count; ++i) {
                const cdisasm_ia64_instruction *op = &bundle.instruction[i];
                if (op->slot_index != slot) continue;
                if (text && text_size) cdisasm_ia64_format_instruction(op, text, text_size);
                /* Advance by logical IP distance, including the end-of-bundle gap. */
                if (length) *length = slot + op->slot_span >= 3u ? 16u - slot : op->slot_span;
                return XXDEBUG_OK;
            }
            return XXDEBUG_E_INVALID_ARGUMENT; /* continuation of a long instruction */
        }
        if (text && text_size) {
            const char bad[] = "(bad bundle)";
            size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
            memcpy(text, bad, n);
            text[n - 1] = 0;
        }
        if (length) *length = 16u - slot;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_SPARC32 || mode == XXDEBUG_MODE_SPARC64) {
#if USE_ARCH_SPARC
        cdisasm_sparc_instruction ins = {0};
        int wide = mode == XXDEBUG_MODE_SPARC64;
        if ((address & 3u) || (!wide && address > UINT32_MAX)) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 4, &got);
        if (got != 4) return XXDEBUG_E_ACCESS;
        size = cdisasm_sparc_decode(wide ? CDISASM_SPARC_CPU_V9 : CDISASM_SPARC_CPU_V8,
                                    wide ? 64 : 32, code, 4, address, NULL, &ins);
        if (text && text_size) {
            if (size) cdisasm_sparc_format(&ins, 0, text, text_size);
            else snprintf(text, text_size, "(bad)");
        }
        if (length) *length = 4;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_RISCV32 || mode == XXDEBUG_MODE_RISCV64) {
#if USE_ARCH_RISCV
        cdisasm_riscv_instruction ins = {0};
        cdisasm_decode_flags flags = {0};
        int wide = mode == XXDEBUG_MODE_RISCV64;
        if ((address & 1u) || (!wide && address > UINT32_MAX)) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 2, &got);
        if (got < 2) return XXDEBUG_E_ACCESS;
        if ((code[0] & 3u) == 3u) {
            if (address > xxdebug_mode_mask(mode) - 3u) return XXDEBUG_E_ACCESS;
            xxdebug_read_memory(debugger, address, code, 4, &got);
            if (got < 4) return XXDEBUG_E_ACCESS;
        }
        size = cdisasm_riscv_decode(wide ? CDISASM_RISCV_CPU_RISCV64 : CDISASM_RISCV_CPU_RISCV32,
                                    wide ? 64 : 32, code, got, address, &flags, &ins);
        if (text && text_size) {
            if (size) cdisasm_riscv_format(&ins, CDISASM_RISCV_FORMAT_ALIASES, text, text_size);
            else snprintf(text, text_size, "(bad)");
        }
        if (length) *length = got;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_PPC32_BE || mode == XXDEBUG_MODE_PPC32_LE || mode == XXDEBUG_MODE_PPC64_BE || mode == XXDEBUG_MODE_PPC64_LE) {
#if USE_ARCH_PPC
        cdisasm_ppc_instruction ins = {0};
        cdisasm_decode_flags flags = {0};
        int wide = mode == XXDEBUG_MODE_PPC64_BE || mode == XXDEBUG_MODE_PPC64_LE;
        if ((address & 3u) || (!wide && address > UINT32_MAX)) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 4, &got);
        if (got < 4) return XXDEBUG_E_ACCESS;
        if (mode == XXDEBUG_MODE_PPC32_LE || mode == XXDEBUG_MODE_PPC64_LE) flags.bitmap[0] = CDISASM_PPC_DECODE_LITTLE_ENDIAN;
        size = cdisasm_ppc_decode(wide ? CDISASM_PPC_CPU_PPC64 : CDISASM_PPC_CPU_PPC32, wide ? 64 : 32, code, got, address, &flags, &ins);
        if (text && text_size) {
            if (size) cdisasm_ppc_format(&ins, CDISASM_PPC_FORMAT_REGISTER_NAMES, text, text_size);
            else {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
        }
        if (length) *length = 4;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_Z80 || mode == XXDEBUG_MODE_8080) {
#if USE_ARCH_Z80
        cdisasm_z80_instruction ins = {0};
        size_t wanted;
        if (address > UINT16_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
        wanted = address > UINT16_MAX - 3u ? (size_t)(UINT16_MAX - address + 1u) : 4u;
        xxdebug_read_memory(debugger, address, code, wanted, &got);
        if (!got) return XXDEBUG_E_ACCESS;
        size = cdisasm_z80_decode(mode == XXDEBUG_MODE_Z80 ? CDISASM_Z80_CPU_Z80 : CDISASM_Z80_CPU_8080,
                                  CDISASM_Z80_MODE_16, code, got, address, NULL, &ins);
        if (text && text_size) {
            if (size) cdisasm_z80_format(&ins, 0, text, text_size);
            else {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
        }
        if (length) *length = size ? size : 1;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_M68K) {
#if USE_ARCH_M68K
        cdisasm_m68k_instruction instruction68 = {0};
        size_t wanted;
        if ((address & 1u) || address > UINT32_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
        wanted = address > UINT32_MAX - 9u ? (size_t)(UINT32_MAX - address + 1u) : 10u;
        for (; wanted >= 2u; wanted -= 2u) {
            xxdebug_read_memory(debugger, address, code, wanted, &got);
            if (got >= 2u) break;
        }
        if (got < 2u) return XXDEBUG_E_ACCESS;
        size = cdisasm_m68k_decode(CDISASM_M68K_CPU_68000, 0, code, got, address, NULL, &instruction68);
        if (text && text_size) {
            if (size) cdisasm_m68k_format(&instruction68, 0, text, text_size);
            else {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
        }
        if (length) *length = size ? size : 2;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode == XXDEBUG_MODE_MIPS32 || mode == XXDEBUG_MODE_MIPS32_BE || mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE) {
#if USE_ARCH_MIPS
        cdisasm_mips_instruction mips;
        cdisasm_mips_decode_flags flags = CDISASM_MIPS_DECODE_FLAGS_NONE_INITIALIZER;
        if (address & 3u) return XXDEBUG_E_INVALID_ARGUMENT;
        xxdebug_read_memory(debugger, address, code, 4, &got);
        if (got < 4) return XXDEBUG_E_ACCESS;
        if (mode == XXDEBUG_MODE_MIPS32_BE || mode == XXDEBUG_MODE_MIPS64_BE) cdisasm_decode_flags_set_bit(&flags, CDISASM_MIPS_DECODE_BIT_BIG_ENDIAN);
        if (mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE) cdisasm_decode_flags_set_bit(&flags, CDISASM_MIPS_DECODE_BIT_ISA_64R2);
        size = cdisasm_mips_decode(mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE ? CDISASM_MIPS_CPU_ANY : CDISASM_MIPS_CPU_24KC,
                                   mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE ? CDISASM_MIPS_MODE_64 : CDISASM_MIPS_MODE_32, code, got, address,
                                   &flags, &mips);
        if (text && text_size) {
            if (size) cdisasm_mips_format(&mips, CDISASM_FORMAT_SYNTAX_MIPS_CANONICAL, text, text_size);
            else {
                const char bad[] = "(bad)";
                size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
                memcpy(text, bad, n);
                text[n - 1] = 0;
            }
        }
        if (length) *length = size ? size : 4;
        return XXDEBUG_OK;
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    }
    if (mode != XXDEBUG_MODE_X86_16 && mode != XXDEBUG_MODE_X86_32 && mode != XXDEBUG_MODE_X86_64) return XXDEBUG_E_UNSUPPORTED;
    cmode = mode == XXDEBUG_MODE_X86_16 ? CDISASM_X86_MODE_16 : mode == XXDEBUG_MODE_X86_32 ? CDISASM_X86_MODE_32 : CDISASM_X86_MODE_64;
    xxdebug_read_memory(debugger, address, code, sizeof(code), &got);
    if (got == 0) return XXDEBUG_E_ACCESS;
    memset(&instruction, 0, sizeof(instruction));
    {
        cdisasm_x86_decode_flags flags;
        cdisasm_x86_cpu_id cpu = CDISASM_CPU_X86;
        if (debugger->profile == XXDEBUG_X86_SKYLAKE) cpu = CDISASM_CPU_SKYLAKE;
        if (debugger->profile == XXDEBUG_X86_ZEN4) cpu = CDISASM_CPU_AMD_ZEN_4;
        int have_flags = cdisasm_x86_cpu_decode_flag_mask(cpu, cmode, &flags) == CDISASM_STATUS_OK;
        size = cdisasm_x86_decode(cpu, cmode, code, got, address, have_flags ? &flags : NULL, &instruction);
        /* Some generated instructions use exact ISA bits instead of family bits.
         * Check the decoded groups to keep generic profiles generation-independent. */
        if (size && debugger->profile == XXDEBUG_X86_INTEL) {
            static const cdisasm_x86_group_id amd_groups[] = {
                CDISASM_X86_GROUP_SVM, CDISASM_X86_GROUP_3DNOW, CDISASM_X86_GROUP_3DNOW_EXT,
                CDISASM_X86_GROUP_XOP, CDISASM_X86_GROUP_FMA4, CDISASM_X86_GROUP_SSE4A
            };
            for (size_t i = 0; i < sizeof(amd_groups) / sizeof(*amd_groups); ++i)
                if (cdisasm_instruction_has_x86_group(&instruction, amd_groups[i])) size = 0;
        } else if (size && debugger->profile == XXDEBUG_X86_AMD && cdisasm_instruction_has_x86_group(&instruction, CDISASM_X86_GROUP_VMX)) {
            size = 0;
        }
    }
    if (size == 0 && got >= 4 && code[0] == 0xF3 && code[1] == 0x0F && code[2] == 0x1E && (code[3] == 0xFA || code[3] == 0xFB)) {
        /* CET markers are not in the decoder's tables. */
        if (text != NULL && text_size != 0) {
            const char *name = code[3] == 0xFA ? "endbr64" : "endbr32";
            size_t n = strlen(name) + 1u;
            if (n > text_size) n = text_size;
            memcpy(text, name, n - 1u);
            text[n - 1u] = '\0';
        }
        if (length != NULL) *length = 4;
        return XXDEBUG_OK;
    }
    if (size == 0) {
        if (text != NULL && text_size != 0) {
            static const char bad[] = "(bad)";
            size_t n = sizeof(bad) < text_size ? sizeof(bad) : text_size;
            memcpy(text, bad, n);
            text[n - 1] = '\0';
        }
        if (length != NULL) *length = 1;
        return XXDEBUG_OK;
    }
    if (text != NULL && text_size != 0) {
        cdisasm_x86_format_mode(&instruction, cmode, debugger->att_syntax ? CDISASM_FORMAT_SYNTAX_X86_ATT : CDISASM_FORMAT_SYNTAX_X86_INTEL, text, text_size);
    }
    if (length != NULL) *length = size;
    return XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Signature search                                                        */
/* ------------------------------------------------------------------------ */

#define XXDEBUG_SIG_MAX 256u
#define XXDEBUG_SIG_WINDOW (1u << 20) /* 1 MiB read window */

static int sig_nibble(char c, unsigned *value, unsigned *mask)
{
    if (c >= '0' && c <= '9') {
        *value = (unsigned)(c - '0');
        *mask = 0xFu;
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *value = (unsigned)(c - 'a' + 10);
        *mask = 0xFu;
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *value = (unsigned)(c - 'A' + 10);
        *mask = 0xFu;
        return 1;
    }
    if (c == '?' || c == '*') {
        *value = 0u;
        *mask = 0u;
        return 1;
    }
    return 0;
}

/* Parse "48 8B ?? C3" / "488B??C3" / "4?" into value and mask bytes. */
static int sig_parse(const char *sig, uint8_t *val, uint8_t *msk, size_t *len)
{
    size_t n = 0;
    while (*sig) {
        unsigned hv, hm, lv, lm;
        while (*sig == ' ' || *sig == '\t') ++sig;
        if (!*sig) break;
        if (!sig_nibble(*sig++, &hv, &hm)) return 0;
        if (*sig == ' ' || *sig == '\t' || *sig == '\0') {
            /* a lone nibble token means a whole wildcard byte only for '?' */
            return 0; /* require byte pairs, keeps parsing unambiguous */
        }
        if (!sig_nibble(*sig++, &lv, &lm)) return 0;
        if (n >= XXDEBUG_SIG_MAX) return 0;
        val[n] = (uint8_t)((hv << 4) | lv);
        msk[n] = (uint8_t)((hm << 4) | lm);
        ++n;
    }
    *len = n;
    return n != 0;
}

static int sig_match(const uint8_t *p, const uint8_t *val, const uint8_t *msk, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i)
        if (((p[i] ^ val[i]) & msk[i]) != 0) return 0;
    return 1;
}

/* Search one buffer; returns the match offset or -1. Anchors on the longest
 * fully-fixed run via xxfclib's SIMD byte search, then verifies the mask. */
static int64_t sig_search_buffer(const uint8_t *buf, size_t n, const uint8_t *val, const uint8_t *msk, size_t len, size_t aoff, size_t alen)
{
    if (n < len) return -1;
    if (alen == 0) {
        /* No fixed byte to anchor on: verify every position. */
        size_t i;
        for (i = 0; i + len <= n; ++i)
            if (sig_match(buf + i, val, msk, len)) return (int64_t)i;
        return -1;
    }
    {
        size_t pos = 0;
        for (;;) {
            int64_t rel = xx_data_find_bytes(buf, n, pos, val + aoff, alen, NULL);
            int64_t cand;
            if (rel < 0) return -1;
            cand = rel - (int64_t)aoff;
            if (cand >= 0 && (size_t)cand + len <= n && sig_match(buf + cand, val, msk, len)) {
                return cand;
            }
            pos = (size_t)rel + 1;
            if (pos + len > n + aoff) return -1;
        }
    }
}

xxdebug_status xxdebug_find_signature(xxdebug *debugger, uint64_t start, uint64_t size, const char *signature, uint64_t *found_address)
{
    uint8_t val[XXDEBUG_SIG_MAX], msk[XXDEBUG_SIG_MAX];
    size_t len = 0, aoff = 0, alen = 0, best = 0, run = 0, i;
    uint8_t *buf;
    uint64_t cur, endp;

    if (found_address == NULL || debugger == NULL || signature == NULL || size == 0) {
        return XXDEBUG_E_INVALID_ARGUMENT;
    }
    if (!target_created(debugger)) return XXDEBUG_E_STATE;
    if (!sig_parse(signature, val, msk, &len)) return XXDEBUG_E_INVALID_ARGUMENT;

    /* Longest run of fully-fixed bytes = the SIMD anchor. */
    for (i = 0; i < len; ++i) {
        if (msk[i] == 0xFF) {
            if (++run > best) {
                best = run;
                aoff = i + 1 - run;
            }
        } else {
            run = 0;
        }
    }
    alen = best;

    buf = (uint8_t *)malloc(XXDEBUG_SIG_WINDOW);
    if (buf == NULL) return XXDEBUG_E_OUT_OF_MEMORY;

    cur = start;
    endp = (size > UINT64_MAX - start) ? UINT64_MAX : start + size;
    while (cur < endp && (endp - cur) >= (uint64_t)len) {
        size_t want = (endp - cur) > XXDEBUG_SIG_WINDOW ? XXDEBUG_SIG_WINDOW : (size_t)(endp - cur);
        size_t got = 0;
        int64_t hit;

        xxdebug_read_memory(debugger, cur, buf, want, &got);
        if (got == 0) {
            cur += 0x1000u; /* unreadable page: skip it */
            continue;
        }
        hit = sig_search_buffer(buf, got, val, msk, len, aoff, alen);
        if (hit >= 0) {
            *found_address = cur + (uint64_t)hit;
            free(buf);
            return XXDEBUG_OK;
        }
        if (got == want) {
            /* Overlap by len-1 so a match spanning windows is not missed. */
            cur += (want > len - 1) ? (uint64_t)(want - (len - 1)) : want;
        } else {
            cur += got; /* short read: a hole follows */
        }
    }
    free(buf);
    return XXDEBUG_E_NOT_FOUND;
}

xxdebug_status xxdebug_send_input(xxdebug *debugger, const void *bytes, size_t size)
{
    if (debugger == NULL || (bytes == NULL && size != 0)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->backend->send_input == NULL) return XXDEBUG_E_UNSUPPORTED;
    return debugger->backend->send_input(debugger->state, bytes, size);
}

#ifdef XXDEBUG_HAVE_EMUL
extern xxdebug_status xxdebug_emul_post_window_message(void *, uint64_t, uint32_t, uint64_t, uint64_t);
extern xxdebug_status xxdebug_emul_set_windows_native_dlls(void *, const char *const *, size_t);
extern xxdebug_status xxdebug_emul_get_windows_teb(void *, uint64_t *);
extern xxdebug_status xxdebug_emul_set_windows_activation_context(void *, int);
#endif
xxdebug_status xxdebug_get_windows_teb(xxdebug *debugger, uint64_t *address)
{
    if (!debugger || !address) return XXDEBUG_E_INVALID_ARGUMENT;
    *address = 0;
    if (xxdebug_is_running(debugger) || xxdebug_has_exited(debugger)) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_get_windows_teb(debugger->state, address);
#endif
    return XXDEBUG_E_UNSUPPORTED;
}
xxdebug_status xxdebug_set_windows_native_dlls(xxdebug *debugger, const char *const *names, size_t count)
{
    if (!debugger || (count && !names)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_NONE) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_set_windows_native_dlls(debugger->state, names, count);
#else
    (void)names;
    (void)count;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}
xxdebug_status xxdebug_set_windows_activation_context(xxdebug *debugger, int enabled)
{
    if (!debugger || (enabled != 0 && enabled != 1)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (debugger->target != XXDEBUG_TARGET_NONE) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_set_windows_activation_context(debugger->state, enabled);
#else
    (void)enabled;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}
xxdebug_status xxdebug_windows_post_message(xxdebug *debugger, uint64_t window, uint32_t message, uint64_t wparam, uint64_t lparam)
{
    if (!debugger) return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxdebug_is_running(debugger) || xxdebug_has_exited(debugger)) return XXDEBUG_E_STATE;
#ifdef XXDEBUG_HAVE_EMUL
    if (debugger->backend == xxdebug_backend_emul()) return xxdebug_emul_post_window_message(debugger->state, window, message, wparam, lparam);
#else
    (void)window;
    (void)message;
    (void)wparam;
    (void)lparam;
#endif
    return XXDEBUG_E_UNSUPPORTED;
}

/* ------------------------------------------------------------------------ */
/*  Export-based symbol naming (shared by every engine)                     */
/*                                                                          */
/*  The core records loaded modules from the events each backend emits, and */
/*  names an address by parsing the PE export table of the module that      */
/*  contains it - reading the target through xxdebug_read_memory, so the same */
/*  code serves the Windows, Linux and emulator engines. Parsed export      */
/*  tables are cached per module so a whole-image IAT scan stays cheap.     */
/* ------------------------------------------------------------------------ */

#define SYM_MAX_EXPORTS 0x10000u

static int sym_rd(xxdebug *d, uint64_t a, void *buf, size_t n)
{
    size_t done = 0;
    return xxdebug_read_memory(d, a, buf, n, &done) == XXDEBUG_OK && done == n;
}
static int sym_rd32(xxdebug *d, uint64_t a, uint32_t *v)
{
    uint8_t b[4];
    if (!sym_rd(d, a, b, 4)) return 0;
    *v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return 1;
}

static xxdebug_module *mod_at(xxdebug *d, size_t i)
{
    return XXDEBUG_VEC_AT(&d->modules, xxdebug_module, i);
}

/* SizeOfImage of the module at base, read from its PE header. */
static uint64_t sym_image_size(xxdebug *d, uint64_t base)
{
    uint32_t lfanew, soi;
    uint8_t mz[2];
    if (!sym_rd(d, base, mz, 2) || mz[0] != 'M' || mz[1] != 'Z') return 0;
    if (!sym_rd32(d, base + 0x3c, &lfanew)) return 0;
    if (!sym_rd32(d, base + lfanew + 24 + 56, &soi)) return 0;
    return soi;
}

static void sym_free_table(sym_table *table)
{
    free(table->func);
    free(table->names);
    free(table->ords);
}

/* A completed read, including an image without named exports, is cached.
 * I/O and allocation failures leave the module eligible for a later retry. */
static int sym_load_table(xxdebug *d, xxdebug_module *module)
{
    const uint64_t base = module->base;
    uint64_t directory, exports;
    uint32_t lfanew, functions, names, ordinals;
    uint8_t mz[2], magic[2], signature[4];
    sym_table table = {0};

    if (!sym_rd(d, base, mz, sizeof(mz))) return 0;
    if (memcmp(mz, "MZ", sizeof(mz)) != 0) return 1;
    if (!sym_rd32(d, base + 0x3c, &lfanew) || !sym_rd(d, base + lfanew, signature, sizeof(signature))) return 0;
    if (memcmp(signature, "PE\0\0", sizeof(signature)) != 0) return 1;
    if (!sym_rd(d, base + lfanew + 24, magic, sizeof(magic))) return 0;
    if (magic[0] != 0x0b || (magic[1] != 1 && magic[1] != 2)) return 1;
    directory = base + lfanew + 24 + (magic[1] == 2 ? 112u : 96u);
    if (!sym_rd32(d, directory, &table.exp_rva) || !sym_rd32(d, directory + 4, &table.exp_size)) return 0;
    if (table.exp_rva == 0) return 1;

    exports = base + table.exp_rva;
    if (!sym_rd32(d, exports + 20, &table.nfunc) || !sym_rd32(d, exports + 24, &table.nnames)) return 0;
    if (!table.nfunc || !table.nnames || table.nfunc > SYM_MAX_EXPORTS || table.nnames > SYM_MAX_EXPORTS) return 1;
    if (!sym_rd32(d, exports + 28, &functions) || !sym_rd32(d, exports + 32, &names) || !sym_rd32(d, exports + 36, &ordinals)) return 0;

    size_t func_bytes = table.nfunc * sizeof(*table.func);
    size_t name_bytes = table.nnames * sizeof(*table.names);
    size_t ord_bytes = table.nnames * sizeof(*table.ords);
    table.func = malloc(func_bytes);
    table.names = malloc(name_bytes);
    table.ords = malloc(ord_bytes);
    if (!table.func || !table.names || !table.ords ||
        !sym_rd(d, base + functions, table.func, func_bytes) ||
        !sym_rd(d, base + names, table.names, name_bytes) ||
        !sym_rd(d, base + ordinals, table.ords, ord_bytes)) {
        sym_free_table(&table);
        return 0;
    }
    module->exports = table;
    return 1;
}

/* ARM PE exports can be Thumb pointers. Keep the table unchanged so the
 * pointer itself still resolves, and never alias neighbouring data bytes. */
static int sym_thumb_code(xxdebug *d, const xxdebug_module *m, uint32_t rva)
{
    uint32_t nt, coff, optional;
    if (!sym_rd32(d, m->base + 0x3c, &nt) || (uint64_t)nt + 24 > m->size ||
        !sym_rd32(d, m->base + nt + 4, &coff)) return 0;
    uint32_t machine = coff & 0xffffu, count = coff >> 16;
    if ((machine != 0x1c4u && machine != 0x1c2u) || !count || count > 96 ||
        !sym_rd32(d, m->base + nt + 20, &optional)) return 0;
    uint64_t sections = (uint64_t)nt + 24 + (optional & 0xffffu);
    if (sections + 40u * count > m->size) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t section = m->base + sections + 40u * i;
        uint32_t size, start, flags;
        if (!sym_rd32(d, section + 8, &size) || !sym_rd32(d, section + 12, &start)) return 0;
        if (rva >= start && rva - start < size)
            return sym_rd32(d, section + 36, &flags) && (flags & 0x20000000u);
    }
    return 0;
}

/* Name the address by finding its module and matching an export exactly. */
static const char *sym_resolve(xxdebug *d, uint64_t address)
{
    size_t i;
    for (i = 0; i < d->modules.count; ++i) {
        xxdebug_module *m = mod_at(d, i);
        const sym_table *t = &m->exports;
        uint32_t rva, fi, k;

        if (m->size == 0) m->size = sym_image_size(d, m->base);
        if (address < m->base || address - m->base >= m->size || address - m->base > UINT32_MAX) continue;
        if (!m->exports_checked) {
            if (!sym_load_table(d, m)) continue;
            m->exports_checked = 1;
        }
        rva = (uint32_t)(address - m->base);
        uint32_t tagged = t->nfunc;
        for (fi = 0; fi < t->nfunc; ++fi) {
            if (t->func[fi] == rva) break;
            if (!(rva & 1u) && t->func[fi] == rva + 1u && tagged == t->nfunc) tagged = fi;
        }
        if (fi == t->nfunc && tagged != t->nfunc && sym_thumb_code(d, m, rva)) {
            fi = tagged;
            rva = t->func[fi];
        }
        if (fi < t->nfunc) {
            /* Forwarded exports point back into the export section. */
            if (rva >= t->exp_rva && rva - t->exp_rva < t->exp_size) return NULL;
            for (k = 0; k < t->nnames; ++k) {
                if (t->ords[k] != fi) continue;
                if (sym_rd(d, m->base + t->names[k], d->sym_name, sizeof(d->sym_name) - 1)) {
                    d->sym_name[sizeof(d->sym_name) - 1] = '\0';
                    return d->sym_name;
                }
                return NULL;
            }
            return NULL; /* exported by ordinal only */
        }
    }
    return NULL;
}

static void xxdebug_note_module(xxdebug *d, uint64_t base, uint64_t size)
{
    size_t i;
    xxdebug_module *m;
    if (base == 0) return;
    for (i = 0; i < d->modules.count; ++i) {
        m = mod_at(d, i);
        if (m->base == base) {
            if (size) m->size = size;
            return;
        }
    }
    m = (xxdebug_module *)xxdebug_vec_push(&d->modules);
    if (m != NULL) {
        m->base = base;
        m->size = size;
    }
}

static void xxdebug_forget_module(xxdebug *d, uint64_t base)
{
    for (size_t i = 0; i < d->modules.count; ++i) {
        xxdebug_module *module = mod_at(d, i);
        if (module->base == base) {
            sym_free_table(&module->exports);
            xxdebug_vec_remove(&d->modules, i);
            return;
        }
    }
}

static void xxdebug_forget_modules(xxdebug *d)
{
    for (size_t i = 0; i < d->modules.count; ++i)
        sym_free_table(&mod_at(d, i)->exports);
    d->modules.count = 0;
}

const char *xxdebug_symbol_qualified_name(xxdebug *debugger, uint64_t address)
{
    const char *name;
    if (debugger == NULL) return NULL;
    if (debugger->backend->symbol_name != NULL) {
        name = debugger->backend->symbol_name(debugger->state, address);
        if (name != NULL) return name;
    }
    return sym_resolve(debugger, address);
}

const char *xxdebug_symbol_name(xxdebug *debugger, uint64_t address)
{
    const char *name = xxdebug_symbol_qualified_name(debugger, address);
    const char *separator = name ? strrchr(name, '!') : NULL;
    return separator && separator[1] ? separator + 1 : name;
}

const char *xxdebug_status_string(xxdebug_status status)
{
    switch (status) {
        case XXDEBUG_OK: return "ok";
        case XXDEBUG_E_INVALID_ARGUMENT: return "invalid argument";
        case XXDEBUG_E_UNSUPPORTED: return "unsupported";
        case XXDEBUG_E_NOT_FOUND: return "not found";
        case XXDEBUG_E_OUT_OF_MEMORY: return "out of memory";
        case XXDEBUG_E_IO: return "I/O error";
        case XXDEBUG_E_STATE: return "invalid target state";
        case XXDEBUG_E_TIMEOUT: return "timeout";
        case XXDEBUG_E_ACCESS: return "memory not accessible";
        case XXDEBUG_E_OS: return "operating system error";
        case XXDEBUG_E_EXISTS: return "already exists";
        case XXDEBUG_E_NO_RESOURCES: return "no free resources";
        case XXDEBUG_E_BAD_IMAGE: return "bad executable image";
        case XXDEBUG_E_NO_COMMAND_LINE: return "target has no command line, remove program arguments";
        default: return "unknown error";
    }
}

const char *xxdebug_event_name(xxdebug_event_kind kind)
{
    switch (kind) {
        case XXDEBUG_EVENT_PROCESS_CREATED: return "process-created";
        case XXDEBUG_EVENT_PROCESS_EXITED: return "process-exited";
        case XXDEBUG_EVENT_THREAD_CREATED: return "thread-created";
        case XXDEBUG_EVENT_THREAD_EXITED: return "thread-exited";
        case XXDEBUG_EVENT_MODULE_LOADED: return "module-loaded";
        case XXDEBUG_EVENT_MODULE_UNLOADED: return "module-unloaded";
        case XXDEBUG_EVENT_ENTRY_POINT: return "entry-point";
        case XXDEBUG_EVENT_BREAKPOINT: return "breakpoint";
        case XXDEBUG_EVENT_SINGLE_STEP: return "single-step";
        case XXDEBUG_EVENT_WATCHPOINT: return "watchpoint";
        case XXDEBUG_EVENT_EXCEPTION: return "exception";
        case XXDEBUG_EVENT_OUTPUT: return "output";
        case XXDEBUG_EVENT_BREAK_IN: return "break-in";
        case XXDEBUG_EVENT_FORK: return "fork";
        case XXDEBUG_EVENT_INPUT_REQUIRED: return "input-required";
        default: return "none";
    }
}

const char *xxdebug_exception_name(xxdebug_exception code)
{
    switch (code) {
        case XXDEBUG_EXC_ACCESS_VIOLATION: return "access violation";
        case XXDEBUG_EXC_ILLEGAL_INSTRUCTION: return "illegal instruction";
        case XXDEBUG_EXC_DIVIDE_BY_ZERO: return "divide by zero";
        case XXDEBUG_EXC_PRIVILEGED: return "privileged instruction";
        case XXDEBUG_EXC_STACK_OVERFLOW: return "stack overflow";
        case XXDEBUG_EXC_FLOATING_POINT: return "floating point";
        case XXDEBUG_EXC_BREAKPOINT: return "breakpoint";
        case XXDEBUG_EXC_SIGNAL: return "signal";
        case XXDEBUG_EXC_ABORT: return "abort";
        default: return "exception";
    }
}
