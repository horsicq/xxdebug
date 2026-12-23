/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxemul backend: debugs MS-DOS (COM/MZ), PE32/PE64 and ELF32/ELF64 x86
 * programs inside the xxemul instruction emulator. Works on every host.
 *
 * Execution is instruction-by-instruction, so breakpoints never modify guest
 * memory: an execute breakpoint is an address check before each step and a
 * watchpoint is a range check in the emulator's memory hook. Emulator-reported
 * guest traps become BREAKPOINT events with id 0; DOS handlers execute in-guest.
 */
#include "../xxdebug_internal.h"

#include <xxemul/xxemul.h>
#include <xxemul/xxemul_elf.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EMUL_PID UINT64_C(1)
#define EMUL_TID UINT64_C(1)
#define EMUL_DEFAULT_SLICE UINT64_C(20000)

typedef enum emul_phase {
    EMUL_IDLE = 0, /* nothing loaded */
    EMUL_CREATED,  /* PROCESS_CREATED not reported yet */
    EMUL_READY,    /* loaded; waiting for a resume */
    EMUL_RUNNING,  /* resumed */
    EMUL_EXITING,  /* PROCESS_EXITED not reported yet */
    EMUL_DONE
} emul_phase;

typedef struct emul_bp {
    xxdebug_breakpoint bp;
} emul_bp;

typedef struct emul_state {
    xxdebug *owner;
    xxemul *emu;
    xxdebug_format format;
    xxdebug_mode mode;
    emul_phase phase;
    char *path;
    char *working_directory;
    uint64_t slice;
    uint64_t image_entry; /* Image entry/first ELF initializer, before loader startup. */
    int capture_output;
    int exit_code;
    int step_mode;             /* current resume is a single step */
    int skip_bp_address_valid; /* do not re-hit the bp we stopped on */
    uint64_t skip_bp_address;
    int fault_pending; /* last stop was an unrecoverable fault */
    int at_start;      /* nothing executed yet: entry bp may hit */
    volatile int break_requested;
    xxdebug_vec bps; /* emul_bp */
    /* Output captured during the current step. */
    char *out_data;
    size_t out_size;
    size_t out_capacity;
    int out_stream;
    char *out_report; /* buffer handed out with an OUTPUT event */
    /* Watchpoint hit recorded by the memory hook during a step. */
    int watch_hit;
    uint32_t watch_id;
    xxdebug_bp_type watch_type;
    uint64_t watch_address;
    uint32_t watch_size;
    int watch_write;
    char module_path[1024];
    /* Event of a step whose captured output was reported first. */
    xxdebug_event pending;
    int pending_valid;
    size_t native_dll_count;
    int default_actctx;
    char native_dlls[XXEMUL_WINDOWS_NATIVE_DLL_MAX_NAMES][XXEMUL_WINDOWS_NATIVE_DLL_NAME_CAPACITY];
} emul_state;

/* ------------------------------------------------------------------------ */
/*  Format detection                                                        */
/* ------------------------------------------------------------------------ */

static uint32_t rd16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* A zero AEP in a DLL denotes no entry procedure, not executable headers. */
static int entryless_pe_dll(xxemul *emulator)
{
    uint8_t dos[64], pe[44];
    uint64_t base = xxemul_get_region_address(emulator);
    uint32_t nt;
    if (xxemul_read_memory(emulator, base, dos, sizeof(dos)) != XXEMUL_STATUS_OK || dos[0] != 'M' || dos[1] != 'Z') return 0;
    nt = rd32(dos + 0x3c);
    if (base > UINT64_MAX - nt - sizeof(pe) || xxemul_read_memory(emulator, base + nt, pe, sizeof(pe)) != XXEMUL_STATUS_OK || memcmp(pe, "PE\0\0", 4u)) return 0;
    return (rd16(pe + 22u) & 0x2000u) && rd32(pe + 40u) == 0u;
}

static int ends_with_ci(const char *text, const char *suffix)
{
    size_t a = strlen(text);
    size_t b = strlen(suffix);
    size_t i;

    if (b > a) return 0;
    for (i = 0; i < b; ++i) {
        char x = text[a - b + i];
        char y = suffix[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (x != y) return 0;
    }
    return 1;
}

static xxdebug_format detect_format(const char *path)
{
    uint8_t header[0x40];
    uint8_t pe[0x40];
    size_t got;
    FILE *file = fopen(path, "rb");
    xxdebug_format format = XXDEBUG_FORMAT_AUTO;

    if (file == NULL) return XXDEBUG_FORMAT_AUTO;
    got = fread(header, 1, sizeof(header), file);
    if (got >= 20 && header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
        uint32_t machine = header[5] == 2 ? (uint32_t)((header[18] << 8) | header[19]) : rd16(header + 18);
        if (header[4] == 1 && (machine == 3u || machine == 40u || machine == 8u)) format = XXDEBUG_FORMAT_ELF32;
        else if (header[4] == 2 && (machine == 62u || machine == 183u || machine == 8u)) format = XXDEBUG_FORMAT_ELF64;
    } else if (got >= 2 && !memcmp(header, "LX", 2)) {
        format = XXDEBUG_FORMAT_OS2_LX;
    } else if (got >= 2 && ((header[0] == 'M' && header[1] == 'Z') || (header[0] == 'Z' && header[1] == 'M'))) {
        format = XXDEBUG_FORMAT_MZ;
        if (got >= 0x40) {
            uint32_t lfanew = rd32(header + 0x3c);
            size_t count = lfanew && fseek(file, (long)lfanew, SEEK_SET) == 0 ? fread(pe, 1, sizeof(pe), file) : 0;
            if (count >= 2 && !memcmp(pe, "LX", 2)) format = XXDEBUG_FORMAT_OS2_LX;
            else if (count >= 2 && !memcmp(pe, "NE", 2)) {
                /* The Borland DOS extender starts in the MZ stub, as does LE. */
                format = count == sizeof(pe) && pe[0x36] == 5 ? XXDEBUG_FORMAT_MZ : XXDEBUG_FORMAT_WINDOWS_NE;
            }
            else if (count >= 4 && !memcmp(pe, "PE\0\0", 4) && count < 26) format = XXDEBUG_FORMAT_AUTO;
            else if (count >= 26 && !memcmp(pe, "PE\0\0", 4)) {
                uint32_t machine = rd16(pe + 4);
                uint32_t magic = rd16(pe + 24);
                if ((machine == 0x14cu || machine == 0x1c0u || machine == 0x1c2u || machine == 0x1c4u) && magic == 0x10bu) format = XXDEBUG_FORMAT_PE32;
                else if ((machine == 0x8664u || machine == 0xaa64u) && magic == 0x20bu) format = XXDEBUG_FORMAT_PE64;
                else format = XXDEBUG_FORMAT_AUTO;
            }
        }
    } else if (got >= 8 && rd32(header) == UINT32_C(0xfeedfacf)) {
        format = XXDEBUG_FORMAT_MACHO64;
    } else if (got >= 8 && rd32(header) == UINT32_C(0xfeedface)) {
        format = XXDEBUG_FORMAT_MACHO32;
    } else if (got >= 8 && (rd32(header) == UINT32_C(0xcafebabe) || rd32(header) == UINT32_C(0xbebafeca) ||
                            rd32(header) == UINT32_C(0xcafebabf) || rd32(header) == UINT32_C(0xbfbafeca))) {
        /* The Darwin loader validates the universal table and selects ARM64. */
        format = XXDEBUG_FORMAT_MACHO64;
    } else if (got >= 4 && (rd32(header) & UINT32_C(0xffffff3f)) == UINT32_C(0xf3030000)) {
        format = XXDEBUG_FORMAT_AMIGA_HUNK;
    } else if (ends_with_ci(path, ".com")) {
        format = XXDEBUG_FORMAT_COM;
    }
    fclose(file);
    return format;
}

static xxemul_image_format to_emul_format(xxdebug_format format)
{
    switch (format) {
        case XXDEBUG_FORMAT_COM: return XXEMUL_IMAGE_COM;
        case XXDEBUG_FORMAT_MZ: return XXEMUL_IMAGE_MZ;
        case XXDEBUG_FORMAT_DOS_EXE: return XXEMUL_IMAGE_DOS_EXE;
        case XXDEBUG_FORMAT_PE32: return XXEMUL_IMAGE_PE32;
        case XXDEBUG_FORMAT_PE64: return XXEMUL_IMAGE_PE64;
        case XXDEBUG_FORMAT_ELF32: return XXEMUL_IMAGE_ELF32;
        case XXDEBUG_FORMAT_ELF64: return XXEMUL_IMAGE_ELF64;
        case XXDEBUG_FORMAT_MACHO32: return XXEMUL_IMAGE_MACHO32;
        case XXDEBUG_FORMAT_OS2_LX: return XXEMUL_IMAGE_OS2_LX;
        case XXDEBUG_FORMAT_WINDOWS_NE: return XXEMUL_IMAGE_WINDOWS_NE;
        case XXDEBUG_FORMAT_AMIGA_HUNK: return XXEMUL_IMAGE_AMIGA_HUNK;
        case XXDEBUG_FORMAT_MACHO64: return XXEMUL_IMAGE_MACHO64;
        default: return 0;
    }
}

static xxdebug_mode emul_mode(const xxemul *emu)
{
    switch (xxemul_get_mode(emu)) {
        case XXEMUL_MODE_X86_16: return XXDEBUG_MODE_X86_16;
        case XXEMUL_MODE_X86_32: return XXDEBUG_MODE_X86_32;
        case XXEMUL_MODE_X86_64: return XXDEBUG_MODE_X86_64;
        case XXEMUL_MODE_ARM_A32: return XXDEBUG_MODE_ARM_A32;
        case XXEMUL_MODE_ARM_T32: return XXDEBUG_MODE_ARM_T32;
        case XXEMUL_MODE_ARM_A64: return XXDEBUG_MODE_ARM64;
        case XXEMUL_MODE_M68K_68000: return XXDEBUG_MODE_M68K;
        case XXEMUL_MODE_MIPS32: return XXDEBUG_MODE_MIPS32;
        case XXEMUL_MODE_MIPS32_BE: return XXDEBUG_MODE_MIPS32_BE;
        case XXEMUL_MODE_MIPS64: return XXDEBUG_MODE_MIPS64;
        case XXEMUL_MODE_MIPS64_BE: return XXDEBUG_MODE_MIPS64_BE;
        default: return XXDEBUG_MODE_UNKNOWN;
    }
}

static xxdebug_status from_emul_status(xxemul_status status)
{
    switch (status) {
        case XXEMUL_STATUS_OK: return XXDEBUG_OK;
        case XXEMUL_STATUS_INVALID_ARGUMENT: return XXDEBUG_E_INVALID_ARGUMENT;
        case XXEMUL_STATUS_OUT_OF_MEMORY: return XXDEBUG_E_OUT_OF_MEMORY;
        case XXEMUL_STATUS_ADDRESS_FAULT: return XXDEBUG_E_ACCESS;
        case XXEMUL_STATUS_IO_ERROR: return XXDEBUG_E_IO;
        case XXEMUL_STATUS_INVALID_IMAGE:
        case XXEMUL_STATUS_UNSUPPORTED_IMAGE: return XXDEBUG_E_BAD_IMAGE;
        default: return XXDEBUG_E_UNSUPPORTED;
    }
}

/* ------------------------------------------------------------------------ */
/*  Emulator hooks                                                          */
/* ------------------------------------------------------------------------ */

static void emul_output(void *context, int stream, const void *bytes, size_t size)
{
    emul_state *st = (emul_state *)context;

    if (!st->capture_output) {
        fwrite(bytes, 1, size, stream == 2 ? stderr : stdout);
        fflush(stream == 2 ? stderr : stdout);
        return;
    }
    if (st->out_size + size > st->out_capacity) {
        size_t capacity = st->out_capacity == 0 ? 256u : st->out_capacity;
        char *data;
        while (capacity < st->out_size + size) capacity *= 2u;
        data = (char *)realloc(st->out_data, capacity);
        if (data == NULL) return;
        st->out_data = data;
        st->out_capacity = capacity;
    }
    memcpy(st->out_data + st->out_size, bytes, size);
    st->out_size += size;
    st->out_stream = stream;
}

static void emul_memory_hook(void *context, uint64_t address, size_t size, int is_write)
{
    emul_state *st = (emul_state *)context;
    size_t i;

    if (st->watch_hit || !size) return;
    for (i = 0; i < st->bps.count; ++i) {
        const xxdebug_breakpoint *bp = &XXDEBUG_VEC_AT(&st->bps, emul_bp, i)->bp;
        int reads = bp->type == XXDEBUG_BP_HW_READ || bp->type == XXDEBUG_BP_HIDDEN_READ;
        int writes = bp->type == XXDEBUG_BP_HW_WRITE || bp->type == XXDEBUG_BP_HIDDEN_WRITE;
        int either = bp->type == XXDEBUG_BP_HW_ACCESS || bp->type == XXDEBUG_BP_HIDDEN_ACCESS;
        if (!bp->enabled) continue;
        if ((!reads && !writes && !either) || (reads && is_write) || (writes && !is_write)) continue;
        /* Difference-based overlap avoids wrapping either half-open range. */
        if (address <= bp->address ? bp->address - address >= size : address - bp->address >= bp->size) continue;
        st->watch_hit = 1;
        st->watch_id = bp->id;
        st->watch_type = bp->type;
        st->watch_address = address;
        st->watch_size = (uint32_t)size;
        st->watch_write = is_write;
        return;
    }
}

static void emul_install_hooks(emul_state *st)
{
    xxemul_set_output_callback(st->emu, emul_output, st);
    xxemul_set_memory_hook(st->emu, emul_memory_hook, st);
    xxemul_set_debug_traps(st->emu, 1);
}

/* ------------------------------------------------------------------------ */
/*  Backend entry points                                                    */
/* ------------------------------------------------------------------------ */

static xxdebug_status emul_open(void **state, xxdebug *owner)
{
    emul_state *st = (emul_state *)calloc(1, sizeof(*st));
    if (st == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    st->owner = owner;
    xxdebug_vec_init(&st->bps, sizeof(emul_bp));
    *state = st;
    return XXDEBUG_OK;
}

static void emul_unload(emul_state *st)
{
    if (st->emu != NULL) xxemul_destroy(st->emu);
    st->emu = NULL;
    free(st->path);
    free(st->working_directory);
    st->path = NULL;
    st->working_directory = NULL;
    st->phase = EMUL_IDLE;
    st->image_entry = 0u;
}

static void emul_close(void *state)
{
    emul_state *st = (emul_state *)state;
    if (st == NULL) return;
    emul_unload(st);
    xxdebug_vec_free(&st->bps);
    free(st->out_data);
    free(st->out_report);
    free(st);
}

static xxdebug_status emul_launch(void *state, const xxdebug_launch_options *opts)
{
    emul_state *st = (emul_state *)state;
    xxemul_status es = XXEMUL_STATUS_OK;
    xxdebug_format format = opts->format;
    const char *const *argv = opts->argv;
    int argc = opts->argc;
    const char *self_argv[1];
    uint64_t mapped_entry = 0u;

    if (st->phase != EMUL_IDLE && st->phase != EMUL_DONE) return XXDEBUG_E_STATE;
    emul_unload(st);
    if (format == XXDEBUG_FORMAT_AUTO) format = detect_format(opts->path);
    if (format == XXDEBUG_FORMAT_AUTO) return XXDEBUG_E_BAD_IMAGE;
    if ((st->native_dll_count || st->default_actctx) && format != XXDEBUG_FORMAT_PE32 && format != XXDEBUG_FORMAT_PE64) return XXDEBUG_E_UNSUPPORTED;
    st->emu = xxemul_create_image_file_at(to_emul_format(format), opts->path, opts->image_base, &es);
    if (st->emu == NULL) return from_emul_status(es);
    if (st->native_dll_count) {
        const char *selected[XXEMUL_WINDOWS_NATIVE_DLL_MAX_NAMES];
        size_t policy_index;
        for (policy_index = 0u; policy_index < st->native_dll_count; ++policy_index) selected[policy_index] = st->native_dlls[policy_index];
        es = xxemul_set_windows_native_dlls(st->emu, selected, st->native_dll_count);
        if (es != XXEMUL_STATUS_OK) {
            emul_unload(st);
            return from_emul_status(es);
        }
    }
    if (st->default_actctx) {
        es = xxemul_set_windows_activation_context(st->emu, 1);
        if (es != XXEMUL_STATUS_OK) {
            emul_unload(st);
            return from_emul_status(es);
        }
    }
    if (argc <= 0 || argv == NULL) {
        self_argv[0] = opts->path;
        argv = self_argv;
        argc = 1;
    }
    st->path = xxdebug_strdup(opts->path);
    st->working_directory = xxdebug_strdup(opts->working_directory != NULL ? opts->working_directory : ".");
    if (st->path == NULL || st->working_directory == NULL) {
        emul_unload(st);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    /* PE process startup may first execute loader/TLS notifications. Capture
     * its real image entry before start_process changes the initial PC. */
    if ((format == XXDEBUG_FORMAT_PE32 || format == XXDEBUG_FORMAT_PE64) && !entryless_pe_dll(st->emu)) (void)xxemul_get_current_address(st->emu, &mapped_entry);
    /* DOS_EXE selects the loader rules. The running process uses the MZ ABI. */
    if (format == XXDEBUG_FORMAT_DOS_EXE) format = XXDEBUG_FORMAT_MZ;
    es = xxemul_start_process(st->emu, to_emul_format(format), st->path, st->working_directory, argc, argv);
    if (es != XXEMUL_STATUS_OK) {
        emul_unload(st);
        return from_emul_status(es);
    }
    if (format == XXDEBUG_FORMAT_PE32 || format == XXDEBUG_FORMAT_PE64) st->image_entry = mapped_entry;
    else (void)xxemul_get_current_address(st->emu, &st->image_entry);
    if (format == XXDEBUG_FORMAT_ELF32 || format == XXDEBUG_FORMAT_ELF64) {
        uint64_t initializer = 0;
        if (xxemul_elf_primary_get_entry(st->emu, &initializer) == XXEMUL_STATUS_OK) {
            if (format == XXDEBUG_FORMAT_ELF32 && xxemul_get_arch(st->emu) == XXEMUL_ARCH_ARM) initializer &= ~UINT64_C(1);
            st->image_entry = initializer;
        }
    }
    st->format = format;
    st->mode = emul_mode(st->emu);
    st->capture_output = (opts->flags & XXDEBUG_LAUNCH_CAPTURE_OUTPUT) != 0;
    st->slice = opts->instruction_slice != 0 ? opts->instruction_slice : EMUL_DEFAULT_SLICE;
    st->exit_code = 0;
    st->skip_bp_address_valid = 0;
    st->fault_pending = 0;
    st->break_requested = 0;
    st->out_size = 0;
    st->pending_valid = 0;
    emul_install_hooks(st);
    st->phase = EMUL_CREATED;
    return XXDEBUG_OK;
}

static xxdebug_status emul_terminate(void *state, int exit_code)
{
    emul_state *st = (emul_state *)state;

    if (st->phase == EMUL_IDLE || st->phase == EMUL_DONE) return XXDEBUG_E_STATE;
    st->exit_code = exit_code;
    st->phase = EMUL_EXITING;
    return XXDEBUG_OK;
}

static const emul_bp *emul_exec_bp_at(emul_state *st, uint64_t address)
{
    size_t i;

    for (i = 0; i < st->bps.count; ++i) {
        const emul_bp *bp = XXDEBUG_VEC_AT(&st->bps, emul_bp, i);
        if (bp->bp.enabled && bp->bp.address == address &&
            (bp->bp.type == XXDEBUG_BP_SOFTWARE || bp->bp.type == XXDEBUG_BP_HW_EXECUTE || bp->bp.type == XXDEBUG_BP_HIDDEN)) {
            return bp;
        }
    }
    return NULL;
}

static uint64_t emul_current(emul_state *st)
{
    uint64_t address = 0;
    xxemul_get_current_address(st->emu, &address);
    return address;
}

/* Fill a MODULE/PROCESS payload for the currently loaded image. */
static void emul_module_event(emul_state *st, xxdebug_event *event, xxdebug_event_kind kind)
{
    event->kind = kind;
    event->pid = EMUL_PID;
    event->tid = EMUL_TID;
    event->address = emul_current(st);
    event->u.module.base = xxemul_get_region_address(st->emu);
    event->u.module.size = xxemul_get_region_size(st->emu);
    event->u.module.entry = st->image_entry;
    event->u.module.mode = st->mode;
    snprintf(st->module_path, sizeof(st->module_path), "%s", st->path != NULL ? st->path : "");
    event->u.module.path = st->module_path;
}

static int emul_take_output(emul_state *st, xxdebug_event *event)
{
    if (st->out_size == 0) return 0;
    free(st->out_report);
    st->out_report = st->out_data;
    st->out_data = NULL;
    st->out_capacity = 0;
    event->kind = XXDEBUG_EVENT_OUTPUT;
    event->pid = EMUL_PID;
    event->tid = EMUL_TID;
    event->address = emul_current(st);
    event->u.output.text = st->out_report;
    event->u.output.size = st->out_size;
    event->u.output.stream = st->out_stream;
    st->out_size = 0;
    return 1;
}

static void emul_exit_event(emul_state *st, xxdebug_event *event)
{
    event->kind = XXDEBUG_EVENT_PROCESS_EXITED;
    event->pid = EMUL_PID;
    event->tid = EMUL_TID;
    event->address = st->emu != NULL ? emul_current(st) : 0;
    event->u.exit.exit_code = st->exit_code;
}

/* The Linux layer halts to hand over an in-memory execve image. */
static int emul_try_exec(emul_state *st, xxdebug_event *event)
{
    xxemul_status es = XXEMUL_STATUS_OK;
    xxemul *successor;

    if (st->format != XXDEBUG_FORMAT_ELF32 && st->format != XXDEBUG_FORMAT_ELF64) return 0;
    successor = xxemul_create_exec_successor(st->emu, &es);
    if (successor == NULL) return 0;
    xxemul_destroy(st->emu);
    st->emu = successor;
    st->image_entry = emul_current(st);
    st->mode = emul_mode(successor);
    st->format = (st->mode == XXDEBUG_MODE_X86_64 || st->mode == XXDEBUG_MODE_ARM64) ? XXDEBUG_FORMAT_ELF64 : XXDEBUG_FORMAT_ELF32;
    emul_install_hooks(st);
    /* Hidden checks belong to the old address space. The core keeps their
     * public entries disabled when it translates this exec notification. */
    for (size_t i = 0; i < st->bps.count;) {
        xxdebug_bp_type type = XXDEBUG_VEC_AT(&st->bps, emul_bp, i)->bp.type;
        if (type == XXDEBUG_BP_HIDDEN || type == XXDEBUG_BP_HIDDEN_READ || type == XXDEBUG_BP_HIDDEN_WRITE || type == XXDEBUG_BP_HIDDEN_ACCESS)
            xxdebug_vec_remove(&st->bps, i);
        else ++i;
    }
    emul_module_event(st, event, XXDEBUG_EVENT_MODULE_LOADED);
    event->u.module.is_exec = 1;
    return 1;
}

static int deadline_passed(clock_t start, uint32_t timeout_ms)
{
    clock_t now;
    if (timeout_ms == XXDEBUG_INFINITE) return 0;
    now = clock();
    return (uint64_t)(now - start) * 1000u / CLOCKS_PER_SEC >= timeout_ms;
}

static void emul_event_base(xxdebug_event *event, xxdebug_event_kind kind, uint64_t address)
{
    event->kind = kind;
    event->pid = EMUL_PID;
    event->tid = EMUL_TID;
    event->address = address;
}

/* Execute one instruction. Returns 1 and fills event when the step ends
 * the run (trap, fault, exit, ...), 0 to keep running. */
static int emul_step_once(emul_state *st, xxdebug_event *event)
{
    xxemul_step_info info;
    xxemul_status es;
    uint64_t address = emul_current(st);

    memset(&info, 0, sizeof(info));
    st->watch_hit = 0;
    es = xxemul_step(st->emu, &info);
    switch (es) {
        case XXEMUL_STATUS_OK:
        case XXEMUL_STATUS_BREAKPOINT:
            if (st->watch_hit) {
                /* Like a debug-register trap: reported after the access. */
                emul_event_base(event, XXDEBUG_EVENT_WATCHPOINT, emul_current(st));
                event->u.breakpoint.id = st->watch_id;
                event->u.breakpoint.type = st->watch_type;
                event->u.breakpoint.data_address = st->watch_address;
                event->u.breakpoint.data_size = st->watch_size;
                event->u.breakpoint.is_write = st->watch_write;
                return 1;
            }
            if (es == XXEMUL_STATUS_BREAKPOINT) {
                /* Guest INT3: IP is past it, as on hardware. */
                emul_event_base(event, XXDEBUG_EVENT_BREAKPOINT, info.address);
                event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
                return 1;
            }
            if (st->step_mode) {
                emul_event_base(event, XXDEBUG_EVENT_SINGLE_STEP, emul_current(st));
                return 1;
            }
            return 0;
        case XXEMUL_STATUS_HALTED:
            if (emul_try_exec(st, event)) return 1;
            st->exit_code = xxemul_process_exit_code(st->emu);
            emul_exit_event(st, event);
            return 1;
        case XXEMUL_STATUS_INPUT_REQUIRED: emul_event_base(event, XXDEBUG_EVENT_INPUT_REQUIRED, address); return 1;
        default:
            emul_event_base(event, XXDEBUG_EVENT_EXCEPTION, address);
            event->u.exception.os_code = es;
            event->u.exception.first_chance = 1;
            event->u.exception.code = es == XXEMUL_STATUS_ADDRESS_FAULT ? XXDEBUG_EXC_ACCESS_VIOLATION : XXDEBUG_EXC_ILLEGAL_INSTRUCTION;
            st->fault_pending = 1;
            return 1;
    }
}

static xxdebug_status emul_deliver(emul_state *st, xxdebug_event *event)
{
    st->phase = event->kind == XXDEBUG_EVENT_PROCESS_EXITED ? EMUL_DONE : EMUL_READY;
    return XXDEBUG_OK;
}

static xxdebug_status emul_wait_event(void *state, xxdebug_event *event, uint32_t timeout_ms)
{
    emul_state *st = (emul_state *)state;
    clock_t start = clock();

    switch (st->phase) {
        case EMUL_CREATED:
            emul_module_event(st, event, XXDEBUG_EVENT_PROCESS_CREATED);
            st->phase = EMUL_READY;
            st->at_start = 1;
            return XXDEBUG_OK;
        case EMUL_EXITING: emul_exit_event(st, event); return emul_deliver(st, event);
        case EMUL_RUNNING: break;
        default: return XXDEBUG_E_STATE;
    }
    if (st->pending_valid) {
        /* Outcome of the step whose output was reported first. */
        *event = st->pending;
        st->pending_valid = 0;
        return emul_deliver(st, event);
    }

    for (;;) {
        uint64_t n;

        for (n = 0; n < st->slice; ++n) {
            uint64_t address = emul_current(st);
            int stop;

            if (st->break_requested) {
                st->break_requested = 0;
                emul_event_base(event, XXDEBUG_EVENT_BREAK_IN, address);
                return emul_deliver(st, event);
            }
            if (st->skip_bp_address_valid && st->skip_bp_address == address) {
                st->skip_bp_address_valid = 0;
            } else {
                const emul_bp *bp = emul_exec_bp_at(st, address);
                st->skip_bp_address_valid = 0;
                if (bp != NULL) {
                    /* Only an execute stop has already reported this
                     * instruction's breakpoint. A preceding write/step
                     * stop must still allow its next execute breakpoint. */
                    st->skip_bp_address = address;
                    st->skip_bp_address_valid = 1;
                    emul_event_base(event, XXDEBUG_EVENT_BREAKPOINT, address);
                    event->u.breakpoint.id = bp->bp.id;
                    event->u.breakpoint.type = bp->bp.type;
                    return emul_deliver(st, event);
                }
            }
            stop = emul_step_once(st, event);
            if (st->out_size != 0) {
                if (stop) {
                    st->pending = *event;
                    st->pending_valid = 1;
                    memset(event, 0, sizeof(*event));
                }
                emul_take_output(st, event);
                st->phase = EMUL_READY;
                return XXDEBUG_OK;
            }
            if (stop) return emul_deliver(st, event);
        }
        if (deadline_passed(start, timeout_ms)) return XXDEBUG_E_TIMEOUT;
    }
}

static xxdebug_status emul_resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass_exception)
{
    emul_state *st = (emul_state *)state;
    (void)tid;

    if (st->phase != EMUL_READY) return XXDEBUG_E_STATE;
    st->step_mode = mode == XXDEBUG_RESUME_STEP;
    if (st->pending_valid) {
        st->phase = EMUL_RUNNING;
        return XXDEBUG_OK;
    }
    if (st->fault_pending && pass_exception) {
        /* Nobody handles emulator faults: the process dies. */
        st->fault_pending = 0;
        st->exit_code = -1;
        st->phase = EMUL_EXITING;
        return XXDEBUG_OK;
    }
    st->fault_pending = 0;
    if (xxemul_is_halted(st->emu)) {
        st->exit_code = xxemul_process_exit_code(st->emu);
        st->phase = EMUL_EXITING;
        return XXDEBUG_OK;
    }
    /* Skip only the execute breakpoint already reported at this address.
     * A write/step stop may expose an unreported breakpoint at the next IP. */
    if (st->at_start || st->skip_bp_address != emul_current(st)) st->skip_bp_address_valid = 0;
    st->at_start = 0;
    st->phase = EMUL_RUNNING;
    return XXDEBUG_OK;
}

static xxdebug_status emul_break_in(void *state)
{
    emul_state *st = (emul_state *)state;
    st->break_requested = 1;
    return XXDEBUG_OK;
}

static xxdebug_status emul_read_memory(void *state, uint64_t address, void *buffer, size_t size, size_t *done)
{
    emul_state *st = (emul_state *)state;
    uint8_t *bytes = (uint8_t *)buffer;
    size_t i;

    *done = 0;
    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (size == 0) return XXDEBUG_OK;
    if (xxemul_read_memory(st->emu, address, buffer, size) == XXEMUL_STATUS_OK) {
        *done = size;
        return XXDEBUG_OK;
    }
    for (i = 0; i < size; ++i) {
        if (xxemul_read_memory(st->emu, address + i, bytes + i, 1u) != XXEMUL_STATUS_OK) break;
    }
    *done = i;
    return i == 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

static xxdebug_status emul_write_memory(void *state, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    emul_state *st = (emul_state *)state;
    const uint8_t *bytes = (const uint8_t *)buffer;
    size_t i;

    *done = 0;
    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (size == 0) return XXDEBUG_OK;
    if (xxemul_write_memory(st->emu, address, buffer, size) == XXEMUL_STATUS_OK) {
        *done = size;
        return XXDEBUG_OK;
    }
    for (i = 0; i < size; ++i) {
        if (xxemul_write_memory(st->emu, address + i, bytes + i, 1u) != XXEMUL_STATUS_OK) break;
    }
    *done = i;
    return i == 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

uint64_t xxdebug_emul_flat_memory_size(void *state)
{
    emul_state *st = (emul_state *)state;
    /* Other loaders may map stacks, libraries or runtime data outside the
     * primary image. Only report an upper bound for a single flat map. */
    if (!st || !st->emu || st->format != XXDEBUG_FORMAT_AMIGA_HUNK || xxemul_get_region_address(st->emu)) return 0;
    return xxemul_get_region_size(st->emu);
}

xxdebug_status xxdebug_emul_fxsave(void *state, uint64_t tid, uint8_t bytes[512])
{
    emul_state *st = state;
    if (!st->emu) return XXDEBUG_E_STATE;
    if (tid && tid != EMUL_TID) return XXDEBUG_E_NOT_FOUND;
    return xxemul_get_x86_fxsave(st->emu, bytes) == XXEMUL_STATUS_OK ? XXDEBUG_OK : XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status emul_get_regs(void *state, uint64_t tid, xxdebug_x86_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_x86_state x86;
    uint64_t mask;
    int i;

    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (tid != EMUL_TID && tid != 0) return XXDEBUG_E_NOT_FOUND;
    if (xxemul_get_x86_state(st->emu, &x86) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = st->mode;
    mask = st->mode == XXDEBUG_MODE_X86_64 ? UINT64_MAX : UINT64_C(0xFFFFFFFF);
    for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i) {
        regs->gpr[i] = (st->mode == XXDEBUG_MODE_X86_64 || i < 8) ? x86.gpr[i] & mask : 0;
    }
    regs->ip = x86.ip & mask;
    regs->flags = x86.flags & UINT64_C(0xFFFFFFFF);
    for (i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i) {
        regs->seg[i] = x86.segment[i];
        xxemul_x86_get_segment_base(st->emu, (unsigned)i, &regs->seg_base[i]);
    }
    regs->pc = emul_current(st);
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_regs(void *state, uint64_t tid, const xxdebug_x86_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_x86_state x86;
    uint64_t mask;
    int i;

    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (tid != EMUL_TID && tid != 0) return XXDEBUG_E_NOT_FOUND;
    if ((regs->dr[7] & 0xFFu) != 0) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_x86_state(st->emu, &x86) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    mask = st->mode == XXDEBUG_MODE_X86_64 ? UINT64_MAX : UINT64_C(0xFFFFFFFF);
    for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i) {
        if (st->mode == XXDEBUG_MODE_X86_64 || i < 8) x86.gpr[i] = regs->gpr[i] & mask;
    }
    x86.ip = regs->ip & mask;
    x86.flags = regs->flags & UINT64_C(0xFFFFFFFF);
    /* Win16 also uses 16-bit instructions, but its selectors refer to
     * descriptors. Changing only the selector would leave a stale base. */
    if (st->format == XXDEBUG_FORMAT_WINDOWS_NE || st->format == XXDEBUG_FORMAT_OS2_LX) {
        for (i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i) {
            if (regs->seg[i] != x86.segment[i]) return XXDEBUG_E_UNSUPPORTED;
        }
    } else if (st->mode == XXDEBUG_MODE_X86_16) {
        for (i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i) x86.segment[i] = regs->seg[i];
    }
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    if (xxemul_set_x86_state(st->emu, &x86) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    return XXDEBUG_OK;
}

static xxdebug_status emul_list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    emul_state *st = (emul_state *)state;

    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (tids != NULL && capacity > 0) tids[0] = EMUL_TID;
    *count = 1;
    return XXDEBUG_OK;
}

static xxdebug_status emul_get_mode(void *state, uint64_t tid, xxdebug_mode *mode)
{
    emul_state *st = (emul_state *)state;
    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (tid != EMUL_TID && tid != 0) return XXDEBUG_E_NOT_FOUND;
    *mode = emul_mode(st->emu);
    return *mode == XXDEBUG_MODE_UNKNOWN ? XXDEBUG_E_UNSUPPORTED : XXDEBUG_OK;
}

static xxdebug_status emul_get_arm32_regs(void *state, uint64_t tid, xxdebug_arm32_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_arm_state arm;
    size_t i;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_ARM_A32 && mode != XXDEBUG_MODE_ARM_T32) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_arm_state(st->emu, &arm) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    for (i = 0; i < 16; ++i) regs->r[i] = (uint32_t)arm.gpr[i];
    regs->r[13] = (uint32_t)arm.sp;
    regs->r[15] = (uint32_t)arm.pc;
    regs->cpsr = (arm.pstate & ~UINT32_C(0x20)) | (mode == XXDEBUG_MODE_ARM_T32 ? 0x20u : 0u);
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_arm32_regs(void *state, uint64_t tid, const xxdebug_arm32_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_arm_state arm;
    size_t i;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_ARM_A32 && mode != XXDEBUG_MODE_ARM_T32) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || ((regs->cpsr & 0x20u) != 0u) != (mode == XXDEBUG_MODE_ARM_T32) || (regs->r[15] & (mode == XXDEBUG_MODE_ARM_T32 ? 1u : 3u)) != 0u)
        return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    if (xxemul_get_arm_state(st->emu, &arm) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    for (i = 0; i < 16; ++i) arm.gpr[i] = regs->r[i];
    arm.sp = regs->r[13];
    arm.pc = regs->r[15];
    arm.pstate = regs->cpsr;
    return from_emul_status(xxemul_set_arm_state(st->emu, &arm));
}

static xxdebug_status emul_get_arm64_regs(void *state, uint64_t tid, xxdebug_arm64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_arm_state arm;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_ARM64) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_arm_state(st->emu, &arm) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    memcpy(regs->x, arm.gpr, sizeof(regs->x));
    memcpy(regs->v, arm.v, sizeof(regs->v));
    regs->sp = arm.sp;
    regs->pc = arm.pc;
    regs->cpsr = arm.pstate;
    regs->fpsr = arm.fpsr;
    regs->fpcr = arm.fpcr;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_arm64_regs(void *state, uint64_t tid, const xxdebug_arm64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_arm_state arm;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_ARM64) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (regs->pc & 3u) != 0u) return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    if (xxemul_get_arm_state(st->emu, &arm) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memcpy(arm.gpr, regs->x, sizeof(arm.gpr));
    memcpy(arm.v, regs->v, sizeof(arm.v));
    arm.sp = regs->sp;
    arm.pc = regs->pc;
    arm.pstate = regs->cpsr;
    arm.fpsr = regs->fpsr;
    arm.fpcr = regs->fpcr;
    return from_emul_status(xxemul_set_arm_state(st->emu, &arm));
}

static xxdebug_status emul_get_mips_regs(void *state, uint64_t tid, xxdebug_mips_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mips_state mips;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MIPS32 && mode != XXDEBUG_MODE_MIPS32_BE) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_mips_state(st->emu, &mips) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    memcpy(regs->gpr, mips.gpr, sizeof(regs->gpr));
    regs->pc = mips.pc;
    regs->hi = mips.hi;
    regs->lo = mips.lo;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_mips_regs(void *state, uint64_t tid, const xxdebug_mips_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mips_state mips;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MIPS32 && mode != XXDEBUG_MODE_MIPS32_BE) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (regs->pc & 3u)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    memcpy(mips.gpr, regs->gpr, sizeof(mips.gpr));
    mips.pc = regs->pc;
    mips.hi = regs->hi;
    mips.lo = regs->lo;
    return from_emul_status(xxemul_set_mips_state(st->emu, &mips));
}

static xxdebug_status emul_get_m68k_regs(void *state, uint64_t tid, xxdebug_m68k_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_m68k_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_M68K) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_m68k_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    memcpy(regs->d, cpu.d, sizeof(regs->d));
    memcpy(regs->a, cpu.a, sizeof(regs->a));
    regs->pc = cpu.pc;
    regs->sr = cpu.sr;
    regs->usp = cpu.usp;
    regs->ssp = cpu.ssp;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_m68k_regs(void *state, uint64_t tid, const xxdebug_m68k_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_m68k_state cpu = {0};
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_M68K) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    memcpy(cpu.d, regs->d, sizeof(cpu.d));
    memcpy(cpu.a, regs->a, sizeof(cpu.a));
    cpu.pc = regs->pc;
    cpu.sr = regs->sr;
    cpu.usp = regs->usp;
    cpu.ssp = regs->ssp;
    return from_emul_status(xxemul_set_m68k_state(st->emu, &cpu));
}

static xxdebug_status emul_get_mips64_regs(void *state, uint64_t tid, xxdebug_mips64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mips64_state mips;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MIPS64 && mode != XXDEBUG_MODE_MIPS64_BE) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_mips64_state(st->emu, &mips) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    memcpy(regs->gpr, mips.gpr, sizeof(regs->gpr));
    regs->pc = mips.pc;
    regs->hi = mips.hi;
    regs->lo = mips.lo;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_mips64_regs(void *state, uint64_t tid, const xxdebug_mips64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mips64_state mips;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MIPS64 && mode != XXDEBUG_MODE_MIPS64_BE) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (regs->pc & 3u)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    memcpy(mips.gpr, regs->gpr, sizeof(mips.gpr));
    mips.pc = regs->pc;
    mips.hi = regs->hi;
    mips.lo = regs->lo;
    return from_emul_status(xxemul_set_mips64_state(st->emu, &mips));
}

static xxdebug_status emul_set_breakpoint(void *state, const xxdebug_breakpoint *bp)
{
    emul_state *st = (emul_state *)state;
    size_t i;
    emul_bp *slot;

    for (i = 0; i < st->bps.count; ++i) {
        slot = XXDEBUG_VEC_AT(&st->bps, emul_bp, i);
        if (slot->bp.id == bp->id) {
            slot->bp = *bp;
            slot->bp.enabled = 1;
            return XXDEBUG_OK;
        }
    }
    slot = (emul_bp *)xxdebug_vec_push(&st->bps);
    if (slot == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    slot->bp = *bp;
    slot->bp.enabled = 1;
    return XXDEBUG_OK;
}

static xxdebug_status emul_remove_breakpoint(void *state, const xxdebug_breakpoint *bp)
{
    emul_state *st = (emul_state *)state;
    size_t i;

    for (i = 0; i < st->bps.count; ++i) {
        if (XXDEBUG_VEC_AT(&st->bps, emul_bp, i)->bp.id == bp->id) {
            xxdebug_vec_remove(&st->bps, i);
            return XXDEBUG_OK;
        }
    }
    return XXDEBUG_E_NOT_FOUND;
}

static xxdebug_status emul_send_input(void *state, const void *bytes, size_t size)
{
    emul_state *st = (emul_state *)state;
    const uint8_t *p = (const uint8_t *)bytes;
    size_t i;

    if (st->emu == NULL) return XXDEBUG_E_STATE;
    if (st->format != XXDEBUG_FORMAT_COM && st->format != XXDEBUG_FORMAT_MZ) return XXDEBUG_E_UNSUPPORTED;
    for (i = 0; i < size; ++i) {
        uint8_t ascii = p[i] == '\n' ? '\r' : p[i];
        if (xxemul_dos_push_key(st->emu, ascii, 0) != XXEMUL_STATUS_OK) return XXDEBUG_E_NO_RESOURCES;
    }
    return XXDEBUG_OK;
}

static const char *emul_symbol_name(void *state, uint64_t address)
{
    emul_state *st = (emul_state *)state;
    if (st->emu == NULL) return NULL;
    return xxemul_symbol_qualified_name(st->emu, address);
}

static const xxdebug_backend emul_backend = {XXDEBUG_BACKEND_ABI,
                                             "xxemul",
                                             XXDEBUG_CAP_OWN_BREAKPOINTS | XXDEBUG_CAP_BREAK_IN | XXDEBUG_CAP_INPUT | XXDEBUG_CAP_EMULATED |
                                                 XXDEBUG_CAP_HIDDEN_BREAKPOINTS | XXDEBUG_CAP_DATA_BREAKPOINTS | XXDEBUG_CAP_READ_BREAKPOINTS |
                                                 XXDEBUG_CAP_HIDDEN_DATA_BREAKPOINTS | XXDEBUG_CAP_HW_EXECUTE_BREAKPOINTS,
                                             emul_open,
                                             emul_close,
                                             emul_launch,
                                             NULL, /* attach */
                                             NULL, /* detach */
                                             emul_terminate,
                                             emul_wait_event,
                                             emul_resume,
                                             emul_break_in,
                                             emul_read_memory,
                                             emul_write_memory,
                                             emul_get_regs,
                                             emul_set_regs,
                                             emul_list_threads,
                                             emul_set_breakpoint,
                                             emul_remove_breakpoint,
                                             emul_send_input,
                                             emul_symbol_name,
                                             emul_get_arm64_regs,
                                             emul_set_arm64_regs,
                                             emul_get_mode,
                                             emul_get_arm32_regs,
                                             emul_set_arm32_regs,
                                             emul_get_mips_regs,
                                             emul_set_mips_regs,
                                             emul_get_mips64_regs,
                                             emul_set_mips64_regs,
                                             emul_get_m68k_regs,
                                             emul_set_m68k_regs};

const xxdebug_backend *xxdebug_backend_emul(void)
{
    return &emul_backend;
}

xxdebug_status xxdebug_emul_post_window_message(void *state, uint64_t window, uint32_t message, uint64_t wparam, uint64_t lparam)
{
    emul_state *st = (emul_state *)state;
    if (!st || !st->emu || st->phase == EMUL_IDLE || st->phase == EMUL_DONE) return XXDEBUG_E_STATE;
    return from_emul_status(xxemul_post_window_message(st->emu, window, message, wparam, lparam));
}

xxdebug_status xxdebug_emul_set_windows_native_dlls(void *state, const char *const *names, size_t count)
{
    emul_state *st = (emul_state *)state;
    char copied[XXEMUL_WINDOWS_NATIVE_DLL_MAX_NAMES][XXEMUL_WINDOWS_NATIVE_DLL_NAME_CAPACITY] = {{0}};
    xxemul_status status;
    size_t i;
    if (!st) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->phase != EMUL_IDLE || st->emu) return XXDEBUG_E_STATE;
    status = xxemul_validate_windows_native_dlls(names, count);
    if (status == XXEMUL_STATUS_UNSUPPORTED_IMAGE) return XXDEBUG_E_UNSUPPORTED;
    if (status != XXEMUL_STATUS_OK) return from_emul_status(status);
    for (i = 0u; i < count; ++i) memcpy(copied[i], names[i], strlen(names[i]) + 1u);
    memcpy(st->native_dlls, copied, sizeof(copied));
    st->native_dll_count = count;
    return XXDEBUG_OK;
}
xxdebug_status xxdebug_emul_set_windows_activation_context(void *state, int enabled)
{
    emul_state *st = (emul_state *)state;
    if (!st || (enabled != 0 && enabled != 1)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->phase != EMUL_IDLE || st->emu) return XXDEBUG_E_STATE;
    st->default_actctx = enabled;
    return XXDEBUG_OK;
}
