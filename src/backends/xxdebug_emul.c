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
#ifdef XXDEBUG_HAVE_CPM
#include <xxemul/xxemul_cpm.h>
#include <cdisasm/cdisasm.h>
#endif
#if XXEMUL_ENABLE_M680X
#include <cdisasm/cdisasm_m680x.h>
#endif
#include <xxemul/xxemul_legacy.h>
#include <xxemul/xxemul_elf.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EMUL_PID UINT64_C(1)
#define EMUL_TID UINT64_C(1)
#define EMUL_DEFAULT_SLICE UINT64_C(20000)
#define EMUL_WRITTEN_CAPACITY ((size_t)1u << 16)
#define EMUL_WRITTEN_SKIP_MAX 256u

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
#if XXEMUL_ENABLE_DOTNET
    struct cil_view *cil;
#endif
#if XXEMUL_ENABLE_DEX
    struct dex_view *dex;
#endif
    xxdebug *owner;
#ifdef XXDEBUG_HAVE_CPM
    xxemul_cpm *cpm; /* Owns emu until unload. */
#endif
    xxemul *emu;
    xxdebug_format format;
    xxdebug_mode mode;
    emul_phase phase;
    char *path;
    char *working_directory;
    uint64_t slice;
    uint64_t instruction_limit, instruction_count;
    uint32_t entry_id; /* Only the automatic stop belongs to the loader. */
    uint64_t image_entry; /* Image entry/first ELF initializer, before loader startup. */
    int capture_output;
    int exit_code;
    int step_mode;             /* current resume is a single step */
    int skip_bp_address_valid; /* do not re-hit the bp we stopped on */
    uint64_t skip_bp_address;
    int fault_pending; /* last stop was an unrecoverable fault */
    char fault_detail[320];
    char symbol_detail[1024];
    int at_start;      /* nothing executed yet: entry bp may hit */
    volatile int break_requested;
    xxdebug_vec bps; /* emul_bp */
    int written_tracking;
    unsigned written_skip_count;
    uint64_t written_skip_start[EMUL_WRITTEN_SKIP_MAX];
    uint64_t written_skip_end[EMUL_WRITTEN_SKIP_MAX];
    uint64_t *written_pages; /* open-addressed set of page numbers + 1 */
    size_t written_count;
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
    uint8_t pe[0x108];
    size_t got;
    FILE *file = fopen(path, "rb");
    xxdebug_format format = XXDEBUG_FORMAT_AUTO;

    if (file == NULL) return XXDEBUG_FORMAT_AUTO;
    got = fread(header, 1, sizeof(header), file);
    if (got >= 8 && !memcmp(header, "dex\n", 4)) format = XXDEBUG_FORMAT_DEX;
    else if (got >= 4 && !memcmp(header, "PK\003\004", 4)) format = XXDEBUG_FORMAT_APK;
    else if (got >= 20 && header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
        uint32_t machine = header[5] == 2 ? (uint32_t)((header[18] << 8) | header[19]) : rd16(header + 18);
        if (header[5] == 2 && header[4] == 1 && (machine == 2u || machine == 18u)) format = XXDEBUG_FORMAT_ELF32;
        else if (header[5] == 2 && header[4] == 2 && machine == 43u) format = XXDEBUG_FORMAT_ELF64;
        else if (header[4] == 1 && (machine == 3u || machine == 40u || machine == 20u || machine == 23u || machine == 243u || machine == 8u)) format = XXDEBUG_FORMAT_ELF32;
        else if (header[4] == 2 && (machine == 62u || machine == 183u || machine == 21u || machine == 243u || machine == 8u)) format = XXDEBUG_FORMAT_ELF64;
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
                format = count >= 0x40 && pe[0x36] == 5 ? XXDEBUG_FORMAT_MZ : XXDEBUG_FORMAT_WINDOWS_NE;
            }
            else if (count >= 4 && !memcmp(pe, "PE\0\0", 4) && count < 26) format = XXDEBUG_FORMAT_AUTO;
            else if (count >= 26 && !memcmp(pe, "PE\0\0", 4)) {
                uint32_t machine = rd16(pe + 4);
                uint32_t magic = rd16(pe + 24);
                size_t directory = magic == 0x10bu ? 96u : 112u;
                /* PE data directory 14 is the CLR runtime header. */
                if ((magic == 0x10bu || magic == 0x20bu) && rd16(pe + 20) >= directory + 15u * 8u &&
                    count >= 24u + directory + 15u * 8u && rd32(pe + 24u + directory - 4u) >= 15u &&
                    rd32(pe + 24u + directory + 14u * 8u) && rd32(pe + 24u + directory + 14u * 8u + 4u) >= 72u)
                    format = XXDEBUG_FORMAT_CIL;
                else if ((machine == 0x14cu || machine == 0x1c0u || machine == 0x1c2u || machine == 0x1c4u) && magic == 0x10bu) format = XXDEBUG_FORMAT_PE32;
                else if ((machine == 0x8664u || machine == 0xaa64u || machine == 0x200u) && magic == 0x20bu) format = XXDEBUG_FORMAT_PE64;
                else format = XXDEBUG_FORMAT_AUTO;
            }
        }
    } else if (got >= 8 && rd32(header) == UINT32_C(0xfeedfacf)) {
        format = XXDEBUG_FORMAT_MACHO64;
    } else if (got >= 8 && rd32(header) == UINT32_C(0xfeedface)) {
        format = XXDEBUG_FORMAT_MACHO32;
    } else if (got >= 8 && (rd32(header) == UINT32_C(0xcafebabe) || rd32(header) == UINT32_C(0xbebafeca) ||
                            rd32(header) == UINT32_C(0xcafebabf) || rd32(header) == UINT32_C(0xbfbafeca))) {
        uint8_t table[8 + 64 * 32];
        uint64_t offset, length;
        uint32_t cpu, subtype;
        if (!fseek(file, 0, SEEK_END)) {
            long end = ftell(file);
            rewind(file);
            size_t n = fread(table, 1, sizeof(table), file);
            if (end > 0) {
                int bits = xxemul_select_macho_slice(table, n, (uint64_t)end, &offset, &length, &cpu, &subtype);
                if (bits == 32) format = XXDEBUG_FORMAT_MACHO32;
                if (bits == 64) format = XXDEBUG_FORMAT_MACHO64;
            }
        }
    } else if (got >= 4 && (rd32(header) & UINT32_C(0xffffff3f)) == UINT32_C(0xf3030000)) {
        format = XXDEBUG_FORMAT_AMIGA_HUNK;
    } else if (got >= 2 && header[0] == 0x60 && header[1] == 0x1a && !ends_with_ci(path, ".com")) {
        format = XXDEBUG_FORMAT_ATARI_PRG;
    } else if (ends_with_ci(path, ".prg")) {
        format = XXDEBUG_FORMAT_CBM_PRG;
    } else if (ends_with_ci(path, ".com")) {
        format = XXDEBUG_FORMAT_COM;
#ifdef XXDEBUG_HAVE_CPM
        if (!xxdebug_emulator_supports_target(format, XXDEBUG_MODE_X86_16)) format = XXDEBUG_FORMAT_CPM_Z80;
#endif
    }
    fclose(file);
    return format;
}

static xxemul_image_format to_emul_format(xxdebug_format format)
{
    switch (format) {
        case XXDEBUG_FORMAT_COM: return XXEMUL_IMAGE_COM;
        case XXDEBUG_FORMAT_MZ: return XXEMUL_IMAGE_MZ;
        case XXDEBUG_FORMAT_S19_6800: return XXEMUL_IMAGE_S19_6800;
        case XXDEBUG_FORMAT_S19_6809: return XXEMUL_IMAGE_S19_6809;
        case XXDEBUG_FORMAT_CBM_PRG: return XXEMUL_IMAGE_CBM_PRG;
        case XXDEBUG_FORMAT_ATARI_PRG: return XXEMUL_IMAGE_ATARI_PRG;
        case XXDEBUG_FORMAT_DOS_EXE: return XXEMUL_IMAGE_DOS_EXE;
        case XXDEBUG_FORMAT_PE32: return XXEMUL_IMAGE_PE32;
        case XXDEBUG_FORMAT_PE64: return XXEMUL_IMAGE_PE64;
        case XXDEBUG_FORMAT_ELF32: return XXEMUL_IMAGE_ELF32;
        case XXDEBUG_FORMAT_ELF64: return XXEMUL_IMAGE_ELF64;
        case XXDEBUG_FORMAT_MACHO_I386: return XXEMUL_IMAGE_MACHO_I386;
        case XXDEBUG_FORMAT_MACHO_ARM: return XXEMUL_IMAGE_MACHO_ARM;
        case XXDEBUG_FORMAT_MACHO_X64: return XXEMUL_IMAGE_MACHO_X64;
        case XXDEBUG_FORMAT_MACHO_ARM64: return XXEMUL_IMAGE_MACHO_ARM64;
        case XXDEBUG_FORMAT_MACHO_ARM64E: return XXEMUL_IMAGE_MACHO_ARM64E;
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
        case XXEMUL_MODE_ARM_A64:
            return (xxemul_get_macho_cpu_subtype(emu) & UINT32_C(0xffffff)) == 2 ? XXDEBUG_MODE_ARM64E : XXDEBUG_MODE_ARM64;
#ifdef XXDEBUG_HAVE_CPM
        case XXEMUL_MODE_Z80_16: return xxemul_get_cpu(emu) == CDISASM_Z80_CPU_8080 ? XXDEBUG_MODE_8080 : XXDEBUG_MODE_Z80;
#endif
#if XXEMUL_ENABLE_M680X
        case XXEMUL_MODE_M680X_16: return xxemul_get_cpu(emu) == CDISASM_M680X_CPU_6809 ? XXDEBUG_MODE_MC6809 : XXDEBUG_MODE_MC6800;
#endif
        case XXEMUL_MODE_MOS65XX_16: return XXDEBUG_MODE_MOS6502;
        case XXEMUL_MODE_SPU_32: return XXDEBUG_MODE_SPU;
        case XXEMUL_MODE_IA64: return XXDEBUG_MODE_IA64;
#if XXEMUL_ENABLE_SPARC
        case XXEMUL_MODE_SPARC32: return XXDEBUG_MODE_SPARC32;
        case XXEMUL_MODE_SPARC64: return XXDEBUG_MODE_SPARC64;
#endif
        case XXEMUL_MODE_RISCV32: return XXDEBUG_MODE_RISCV32;
        case XXEMUL_MODE_RISCV64: return XXDEBUG_MODE_RISCV64;
        case XXEMUL_MODE_PPC32_BE: return XXDEBUG_MODE_PPC32_BE;
        case XXEMUL_MODE_PPC32_LE: return XXDEBUG_MODE_PPC32_LE;
        case XXEMUL_MODE_PPC64_BE: return XXDEBUG_MODE_PPC64_BE;
        case XXEMUL_MODE_PPC64_LE: return XXDEBUG_MODE_PPC64_LE;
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

xxdebug_status xxdebug_emul_probe_elf_image(const char *path, xxdebug_format format, uint64_t *entry, xxdebug_elf_function_fn visit, void *context, int *executable)
{
#if XXEMUL_ENABLE_ELF
    xxemul_status status;
    xxemul *image = xxemul_create_image_file_at(to_emul_format(format), path, 0, &status);
    if (!image) return from_emul_status(status);
    if (executable && !xxemul_elf_primary_get_info(image)) {
        status = xxemul_get_current_address(image, entry);
        *executable = status == XXEMUL_STATUS_OK;
        xxemul_destroy(image);
        return from_emul_status(status);
    }
    status = xxemul_elf_primary_get_entry(image, entry);
    if (visit && status == XXEMUL_STATUS_OK) {
        size_t cursor = 0;
        uint64_t address;
        const char *name;
        while ((name = xxemul_elf_primary_next_function(image, &cursor, &address)) != NULL)
            if (!visit(context, name, address)) break;
    }
    xxemul_destroy(image);
    if (status != XXEMUL_STATUS_OK) return from_emul_status(status);
    return *entry ? XXDEBUG_OK : XXDEBUG_E_NOT_FOUND;
#else
    (void)path;
    (void)format;
    (void)entry;
    (void)visit;
    (void)context;
    (void)executable;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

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

static void emul_written_add(emul_state *st, uint64_t page)
{
    size_t slot, probes;
    if (!st->written_pages || st->written_count >= EMUL_WRITTEN_CAPACITY * 3u / 4u) return;
    slot = (size_t)(page & (EMUL_WRITTEN_CAPACITY - 1u));
    for (probes = 0u; probes < EMUL_WRITTEN_CAPACITY; ++probes) {
        uint64_t value = st->written_pages[slot];
        if (!value) {
            st->written_pages[slot] = page + 1u;
            ++st->written_count;
            return;
        }
        if (value == page + 1u) return;
        slot = (slot + 1u) & (EMUL_WRITTEN_CAPACITY - 1u);
    }
}

static int emul_written_has(const emul_state *st, uint64_t page)
{
    size_t slot, probes;
    if (!st->written_pages) return 0;
    slot = (size_t)(page & (EMUL_WRITTEN_CAPACITY - 1u));
    for (probes = 0u; probes < EMUL_WRITTEN_CAPACITY; ++probes) {
        uint64_t value = st->written_pages[slot];
        if (!value) return 0;
        if (value == page + 1u) return 1;
        slot = (slot + 1u) & (EMUL_WRITTEN_CAPACITY - 1u);
    }
    return 0;
}

static int emul_written_skipped(const emul_state *st, uint64_t address)
{
    unsigned i;
    for (i = 0u; i < st->written_skip_count; ++i) {
        if (address >= st->written_skip_start[i] && address - st->written_skip_start[i] < st->written_skip_end[i] - st->written_skip_start[i]) return 1;
    }
    return 0;
}

static void emul_memory_hook(void *context, uint64_t address, size_t size, int is_write)
{
    emul_state *st = (emul_state *)context;
    size_t i;

    if (size && is_write && st->written_tracking) {
        uint64_t page = address >> 12u;
        uint64_t last = (size - 1u > UINT64_MAX - address ? UINT64_MAX : address + size - 1u) >> 12u;
        for (;;) {
            emul_written_add(st, page);
            if (page == last) break;
            ++page;
        }
    }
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

const char *xxdebug_emul_fault_detail(const void *state)
{
    const emul_state *st = (const emul_state *)state;
    /* Output can be delivered before the exception from the same step. */
    if (!st || st->phase != EMUL_READY || !st->fault_pending || st->pending_valid) return NULL;
    return st->fault_detail[0] ? st->fault_detail : NULL;
}

static void emul_capture_fault(emul_state *st)
{
    const char *detail = NULL;
#ifdef XXDEBUG_HAVE_CPM
    if (st->cpm) detail = xxemul_cpm_error(st->cpm);
    else
#endif
    if (st->emu) detail = xxemul_process_error(st->emu);
    /* Process diagnostics are borrowed and can change on the next call.
     * Keep a single line even if a guest-supplied name contains controls. */
    size_t i = 0;
    while (detail && detail[i] && i + 1 < sizeof(st->fault_detail)) {
        unsigned char ch = (unsigned char)detail[i];
        st->fault_detail[i++] = ch < 32 || ch == 127 ? ' ' : (char)ch;
    }
    st->fault_detail[i] = 0;
}

static int emul_managed(const emul_state *st)
{
    return st->mode == XXDEBUG_MODE_DALVIK || st->mode == XXDEBUG_MODE_CIL32 || st->mode == XXDEBUG_MODE_CIL64;
}

#include "xxdebug_cil.inc"
#include "xxdebug_dex.inc"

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
#if XXEMUL_ENABLE_DOTNET
    cil_close(st->cil);
    st->cil = NULL;
#endif
#if XXEMUL_ENABLE_DEX
    dex_close(st->dex);
    st->dex = NULL;
#endif
#ifdef XXDEBUG_HAVE_CPM
    if (st->cpm) {
        xxemul_cpm_destroy(st->cpm);
        st->cpm = NULL;
        st->emu = NULL;
    }
#endif
    if (st->emu != NULL) xxemul_destroy(st->emu);
    st->emu = NULL;
    free(st->path);
    free(st->working_directory);
    st->path = NULL;
    st->working_directory = NULL;
    st->phase = EMUL_IDLE;
    st->mode = XXDEBUG_MODE_UNKNOWN;
    st->image_entry = 0u;
    st->entry_id = 0;
}

static void emul_close(void *state)
{
    emul_state *st = (emul_state *)state;
    if (st == NULL) return;
    emul_unload(st);
    xxdebug_vec_free(&st->bps);
    free(st->written_pages);
    free(st->out_data);
    free(st->out_report);
    free(st);
}

static void emul_ready(emul_state *st, const xxdebug_launch_options *opts, xxdebug_format format)
{
    st->format = format;
    st->capture_output = (opts->flags & XXDEBUG_LAUNCH_CAPTURE_OUTPUT) != 0;
    st->slice = opts->instruction_slice != 0 ? opts->instruction_slice : EMUL_DEFAULT_SLICE;
    st->exit_code = 0;
    st->skip_bp_address_valid = 0;
    st->fault_pending = 0;
    st->break_requested = 0;
    st->out_size = 0;
    st->pending_valid = 0;
    if (st->written_pages) memset(st->written_pages, 0, EMUL_WRITTEN_CAPACITY * sizeof(*st->written_pages));
    st->written_count = 0u;
    st->phase = EMUL_CREATED;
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
#if XXEMUL_ENABLE_ELF
    uint64_t selected_export = 0;
    const char *guest_argv[129]; /* Same 128-string bound as ELF process startup. */
#endif

    if (st->phase != EMUL_IDLE && st->phase != EMUL_DONE) return XXDEBUG_E_STATE;
    st->instruction_count = 0u;
    emul_unload(st);
    if (format == XXDEBUG_FORMAT_AUTO) format = detect_format(opts->path);
    if (format == XXDEBUG_FORMAT_AUTO) return XXDEBUG_E_BAD_IMAGE;
    if ((st->native_dll_count || st->default_actctx) && format != XXDEBUG_FORMAT_PE32 && format != XXDEBUG_FORMAT_PE64) return XXDEBUG_E_UNSUPPORTED;
    if (format == XXDEBUG_FORMAT_DEX || format == XXDEBUG_FORMAT_APK || format == XXDEBUG_FORMAT_CIL) {
        xxdebug_status status = XXDEBUG_E_UNSUPPORTED;
#if XXEMUL_ENABLE_DOTNET
        if (format == XXDEBUG_FORMAT_CIL) status = cil_open(st, opts);
#endif
#if XXEMUL_ENABLE_DEX
        if (format != XXDEBUG_FORMAT_CIL) status = dex_open(st, opts, format, 0);
#endif
        if (status == XXDEBUG_OK && !(st->path = xxdebug_strdup(opts->path))) status = XXDEBUG_E_OUT_OF_MEMORY;
        if (status != XXDEBUG_OK) emul_unload(st);
        else emul_ready(st, opts, format);
        return status;
    }
    if (format == XXDEBUG_FORMAT_CPM_Z80 || format == XXDEBUG_FORMAT_CPM_8080) {
#ifdef XXDEBUG_HAVE_CPM
        xxemul_cpm_config config = {0};
        if (opts->image_base) return XXDEBUG_E_UNSUPPORTED;
        config.cpu = format == XXDEBUG_FORMAT_CPM_Z80 ? XXEMUL_CPM_CPU_Z80 : XXEMUL_CPM_CPU_8080;
        config.program_path = opts->path;
        config.working_directory = opts->working_directory;
        if (argc > 1 && argv) {
            config.argument_count = (size_t)(argc - 1);
            config.arguments = argv + 1;
        }
        st->cpm = xxemul_cpm_create(&config, emul_output, st, NULL, 0);
        if (!st->cpm) return XXDEBUG_E_BAD_IMAGE;
        st->emu = xxemul_cpm_get_cpu(st->cpm);
#else
        return XXDEBUG_E_UNSUPPORTED;
#endif
    } else {
        st->emu = xxemul_create_image_file_at(to_emul_format(format), opts->path, opts->image_base, &es);
    }
    if (st->emu == NULL) return from_emul_status(es);
    if (format >= XXDEBUG_FORMAT_MACHO_I386 && format <= XXDEBUG_FORMAT_MACHO_ARM64E)
        format = format <= XXDEBUG_FORMAT_MACHO_ARM ? XXDEBUG_FORMAT_MACHO32 : XXDEBUG_FORMAT_MACHO64;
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
#if XXEMUL_ENABLE_ELF
    if (format == XXDEBUG_FORMAT_ELF32 || format == XXDEBUG_FORMAT_ELF64) {
        es = xxemul_elf_primary_launch_args(st->emu, &argc, &argv, guest_argv, sizeof(guest_argv) / sizeof(*guest_argv), &selected_export);
        if (es != XXEMUL_STATUS_OK) {
            emul_unload(st);
            return es == XXEMUL_STATUS_ADDRESS_FAULT ? XXDEBUG_E_NOT_FOUND : from_emul_status(es);
        }
    }
#endif
    st->path = xxdebug_strdup(opts->path);
    st->working_directory = xxdebug_strdup(opts->working_directory != NULL ? opts->working_directory : ".");
    if (st->path == NULL || st->working_directory == NULL) {
        emul_unload(st);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    /* PE process startup may first execute loader/TLS notifications. Capture
     * its real image entry before start_process changes the initial PC. */
    if ((format == XXDEBUG_FORMAT_PE32 || format == XXDEBUG_FORMAT_PE64) && !entryless_pe_dll(st->emu)) (void)xxemul_get_current_address(st->emu, &mapped_entry);
    if (opts->flags & (XXDEBUG_LAUNCH_WINDOWS_DEP_OFF | XXDEBUG_LAUNCH_WINDOWS_DEP_ON))
        (void)xxemul_windows_set_dep(st->emu, (opts->flags & XXDEBUG_LAUNCH_WINDOWS_DEP_OFF) ? XXEMUL_WINDOWS_DEP_OFF : XXEMUL_WINDOWS_DEP_ON);
    /* DOS_EXE selects the loader rules. The running process uses the MZ ABI. */
    if (format == XXDEBUG_FORMAT_DOS_EXE) format = XXDEBUG_FORMAT_MZ;
    if (format != XXDEBUG_FORMAT_CPM_Z80 && format != XXDEBUG_FORMAT_CPM_8080)
        es = xxemul_start_process(st->emu, to_emul_format(format), st->path, st->working_directory, argc, argv);
    if (es != XXEMUL_STATUS_OK) {
        int no_command_line = format == XXDEBUG_FORMAT_CBM_PRG || format == XXDEBUG_FORMAT_S19_6800 ||
                              format == XXDEBUG_FORMAT_S19_6809 || xxemul_get_arch(st->emu) == XXEMUL_ARCH_SPU ||
                              format == XXDEBUG_FORMAT_MACHO32 || (format == XXDEBUG_FORMAT_MACHO64 && xxemul_get_arch(st->emu) == XXEMUL_ARCH_X86);
        emul_unload(st);
        if (es == XXEMUL_STATUS_INVALID_ARGUMENT && argc > 1 && no_command_line) return XXDEBUG_E_NO_COMMAND_LINE;
        return from_emul_status(es);
    }
    if (format == XXDEBUG_FORMAT_PE32 || format == XXDEBUG_FORMAT_PE64) st->image_entry = mapped_entry;
    else (void)xxemul_get_current_address(st->emu, &st->image_entry);
#if XXEMUL_ENABLE_ELF
    if (format == XXDEBUG_FORMAT_ELF32 || format == XXDEBUG_FORMAT_ELF64) {
        uint64_t initializer = 0;
        if (xxemul_elf_primary_get_entry(st->emu, &initializer) == XXEMUL_STATUS_OK) {
            if (selected_export) initializer = selected_export;
            if (format == XXDEBUG_FORMAT_ELF32 && xxemul_get_arch(st->emu) == XXEMUL_ARCH_ARM) initializer &= ~UINT64_C(1);
            st->image_entry = initializer;
        }
    }
#endif
    st->mode = emul_mode(st->emu);
    emul_install_hooks(st);
    emul_ready(st, opts, format);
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

void xxdebug_emul_note_entry(void *state, uint32_t id)
{
    emul_state *st = (emul_state *)state;
    st->entry_id = id;
}

static const emul_bp *emul_exec_bp_at(emul_state *st, uint64_t address)
{
    size_t i;

    for (i = 0; i < st->bps.count; ++i) {
        const emul_bp *bp = XXDEBUG_VEC_AT(&st->bps, emul_bp, i);
        int written = bp->bp.type == XXDEBUG_BP_EXECUTE_WRITTEN;
        int ordinary = bp->bp.type == XXDEBUG_BP_SOFTWARE || bp->bp.type == XXDEBUG_BP_HW_EXECUTE || bp->bp.type == XXDEBUG_BP_HIDDEN;
        if (bp->bp.enabled &&
            ((written && emul_written_has(st, address >> 12u) && !emul_written_skipped(st, address)) || (!written && ordinary && bp->bp.address == address))) {
#if XXEMUL_ENABLE_ELF
            /* A constructor may invoke the export, or even share its PC.
             * Keep explicit user stops independent of the loader phase. */
            if ((bp->bp.id == st->entry_id || (bp->bp.flags & XXDEBUG_BPF_AFTER_INIT)) &&
                xxemul_elf_primary_function_pending(st->emu)) continue;
#endif
            return bp;
        }
    }
    return NULL;
}

static uint64_t emul_current(emul_state *st)
{
    uint64_t address = 0;
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) return cil_pc(st->cil);
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) return dex_pc(st->dex);
#endif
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
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) {
        event->u.module.base = CIL_BASE;
        event->u.module.size = st->cil->size;
    } else
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) {
        size_t last = st->dex->count - 1;
        event->u.module.base = st->dex->base[0];
        event->u.module.size = st->dex->base[last] - st->dex->base[0] + xxemul_dex_dex_info(st->dex->program, last)->file_size;
    } else
#endif
    {
        event->u.module.base = xxemul_get_region_address(st->emu);
        event->u.module.size = xxemul_get_region_size(st->emu);
    }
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
    event->address = (st->emu || emul_managed(st)) ? emul_current(st) : 0;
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
    st->entry_id = 0;
    st->image_entry = emul_current(st);
    st->mode = emul_mode(successor);
    st->format = (st->mode == XXDEBUG_MODE_X86_64 || st->mode == XXDEBUG_MODE_ARM64) ? XXDEBUG_FORMAT_ELF64 : XXDEBUG_FORMAT_ELF32;
    emul_install_hooks(st);
    if (st->written_pages) memset(st->written_pages, 0, EMUL_WRITTEN_CAPACITY * sizeof(*st->written_pages));
    st->written_count = 0u;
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
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) {
        es = xxemul_dotnet_debug_step(st->cil->session);
        if (es == XXEMUL_STATUS_HALTED) {
            st->exit_code = (int32_t)xxemul_dotnet_debug_result(st->cil->session)->value.bits;
            emul_exit_event(st, event);
            return 1;
        }
    } else
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) {
        es = xxemul_dex_debug_step(st->dex->session);
        if (es == XXEMUL_STATUS_HALTED) {
            st->exit_code = (int32_t)xxemul_dex_debug_result(st->dex->session)->value;
            emul_exit_event(st, event);
            return 1;
        }
    } else
#endif
#ifdef XXDEBUG_HAVE_CPM
    if (st->cpm) {
        switch (xxemul_cpm_run(st->cpm, 1, NULL)) {
            case XXEMUL_CPM_EXITED:
                st->exit_code = xxemul_cpm_exit_code(st->cpm);
                emul_exit_event(st, event);
                return 1;
            case XXEMUL_CPM_WAITING: es = XXEMUL_STATUS_INPUT_REQUIRED; break;
            case XXEMUL_CPM_RUNNING: es = XXEMUL_STATUS_OK; break;
            default: es = XXEMUL_STATUS_UNSUPPORTED_INSTRUCTION; break;
        }
    } else
#endif
    {
        es = xxemul_step(st->emu, &info);
    }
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
            event->u.exception.code = es == XXEMUL_STATUS_ADDRESS_FAULT ? XXDEBUG_EXC_ACCESS_VIOLATION :
                                      es == XXEMUL_STATUS_INVALID_IMAGE ? XXDEBUG_EXC_OTHER : XXDEBUG_EXC_ILLEGAL_INSTRUCTION;
            emul_capture_fault(st);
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
            if (st->instruction_limit && st->instruction_count >= st->instruction_limit) {
                emul_event_base(event, XXDEBUG_EVENT_EXCEPTION, address);
                event->u.exception.os_code = XXEMUL_STATUS_LIMIT_REACHED;
                event->u.exception.first_chance = 1;
                event->u.exception.code = XXDEBUG_EXC_OTHER;
                snprintf(st->fault_detail, sizeof(st->fault_detail), "guest instruction limit reached");
                st->fault_pending = 1;
                return emul_deliver(st, event);
            }
            ++st->instruction_count;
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
    if (st->fault_pending && (pass_exception || emul_managed(st) || (st->emu && xxemul_is_halted(st->emu)))) {
        /* A failed loader callback can already have halted the CPU.
         * Suppressing that stop cannot turn the fault into a normal exit. */
        st->fault_pending = 0;
        st->exit_code = -1;
        st->phase = EMUL_EXITING;
        return XXDEBUG_OK;
    }
    st->fault_pending = 0;
    if (st->emu && xxemul_is_halted(st->emu)) {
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
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) {
        *done = cil_read(st->cil, address, buffer, size);
        return *done || !size ? XXDEBUG_OK : XXDEBUG_E_ACCESS;
    }
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) {
        *done = dex_read(st->dex, address, buffer, size);
        return *done || !size ? XXDEBUG_OK : XXDEBUG_E_ACCESS;
    }
#endif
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
    if (emul_managed(st)) return XXDEBUG_E_ACCESS;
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

int xxdebug_emul_visit_elf_modules(void *state, xxdebug_module_fn visit, void *user)
{
#if XXEMUL_ENABLE_ELF
    emul_state *st = (emul_state *)state;
    return st && xxemul_elf_visit_images(st->emu, visit, user);
#else
    (void)state;
    (void)visit;
    (void)user;
    return 0;
#endif
}

int xxdebug_emul_visit_pe_modules(void *state, xxdebug_module_fn visit, void *user)
{
#if XXEMUL_ENABLE_WINDOWS
    emul_state *st = (emul_state *)state;
    return st && xxemul_windows_visit_images(st->emu, visit, user);
#else
    (void)state;
    (void)visit;
    (void)user;
    return 0;
#endif
}

int xxdebug_emul_visit_pe_modules_ex(void *state, xxdebug_pe_module_ex_fn visit, void *user)
{
#if XXEMUL_ENABLE_WINDOWS
    emul_state *st = (emul_state *)state;
    return st && xxemul_windows_visit_images_ex(st->emu, visit, user);
#else
    (void)state;
    (void)visit;
    (void)user;
    return 0;
#endif
}

int xxdebug_emul_pe_callback_return(void *state, uint64_t *pc, uint64_t *sp)
{
#if XXEMUL_ENABLE_WINDOWS
    emul_state *st = (emul_state *)state;
    return st && xxemul_windows_callback_return(st->emu, pc, sp);
#else
    (void)state;
    (void)pc;
    (void)sp;
    return 0;
#endif
}

const char *xxdebug_emul_loader_operation(void *state, uint64_t address)
{
#if XXEMUL_ENABLE_ELF
    emul_state *elf = (emul_state *)state;
    if (elf && (elf->format == XXDEBUG_FORMAT_ELF32 || elf->format == XXDEBUG_FORMAT_ELF64) &&
        xxemul_elf_primary_is_dispatch(elf->emu, address)) return "<ELF loader>";
#endif
#if XXEMUL_ENABLE_WINDOWS
    emul_state *st = (emul_state *)state;
    if (st && (st->format == XXDEBUG_FORMAT_PE32 || st->format == XXDEBUG_FORMAT_PE64))
        return xxemul_windows_loader_operation(st->emu, address);
#else
    (void)state;
    (void)address;
#endif
    return NULL;
}

uint64_t xxdebug_emul_range_end(void *state, uint64_t address, int code)
{
    emul_state *st = (emul_state *)state;
    if (code && xxdebug_emul_loader_operation(state, address)) {
        xxemul_mode mode = xxemul_get_mode(st->emu);
        return address + (mode == XXEMUL_MODE_ARM_T32 ? 2u :
                          mode == XXEMUL_MODE_ARM_A32 || mode == XXEMUL_MODE_ARM_A64 ? 4u : 1u);
    }
    if (!st) return 0;
    if (st->mode == XXDEBUG_MODE_DALVIK) return xxdebug_emul_dex_range_end(state, address, code);
    if (st->mode == XXDEBUG_MODE_CIL32 || st->mode == XXDEBUG_MODE_CIL64) return xxdebug_emul_cil_range_end(state, address, code);
    /* Stop linear previews at the end of local store or flat guest RAM.
     * A separate guest mapping outside the primary arena has no known bound. */
    if (!st->emu) return 0;
    switch (st->mode) {
        case XXDEBUG_MODE_SPU:
        case XXDEBUG_MODE_MC6800:
        case XXDEBUG_MODE_MC6809:
        case XXDEBUG_MODE_MOS6502:
        case XXDEBUG_MODE_M68K:
        case XXDEBUG_MODE_SPARC32:
        case XXDEBUG_MODE_SPARC64:
        case XXDEBUG_MODE_RISCV32:
        case XXDEBUG_MODE_RISCV64: break;
        default: if (st->format != XXDEBUG_FORMAT_MACHO32 && st->format != XXDEBUG_FORMAT_MACHO64) return 0;
    }
    uint64_t base = xxemul_get_region_address(st->emu);
    uint64_t size = xxemul_get_region_size(st->emu);
    return size <= UINT64_MAX - base && address >= base && address - base < size ? base + size : 0;
}

xxdebug_status xxdebug_emul_set_written_skip(void *state, uint64_t start, uint64_t end)
{
    emul_state *st = (emul_state *)state;
    if (!st) return XXDEBUG_E_INVALID_ARGUMENT;
    if (end <= start) return XXDEBUG_OK;
    if (st->written_skip_count >= EMUL_WRITTEN_SKIP_MAX) return XXDEBUG_E_UNSUPPORTED;
    st->written_skip_start[st->written_skip_count] = start;
    st->written_skip_end[st->written_skip_count] = end;
    ++st->written_skip_count;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_emul_reset_written_pages(void *state)
{
    emul_state *st = (emul_state *)state;
    if (!st) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->written_pages) memset(st->written_pages, 0, EMUL_WRITTEN_CAPACITY * sizeof(*st->written_pages));
    st->written_count = 0u;
    return XXDEBUG_OK;
}

xxdebug_status xxdebug_emul_set_instruction_limit(void *state, uint64_t limit)
{
    emul_state *st = (emul_state *)state;
    if (!st) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->phase != EMUL_IDLE) return XXDEBUG_E_STATE;
    st->instruction_limit = limit;
    st->instruction_count = 0u;
    return XXDEBUG_OK;
}

uint64_t xxdebug_emul_flat_memory_size(void *state)
{
    emul_state *st = (emul_state *)state;
    /* Other loaders may map stacks, libraries or runtime data outside the
     * primary image. Only report an upper bound for a single flat map. */
    if (!st || !st->emu || (st->format != XXDEBUG_FORMAT_AMIGA_HUNK && st->format != XXDEBUG_FORMAT_ATARI_PRG) || xxemul_get_region_address(st->emu)) return 0;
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
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    if (xxemul_set_x86_state(st->emu, &x86) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    return XXDEBUG_OK;
}

static xxdebug_status emul_list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    emul_state *st = (emul_state *)state;

    if (!st->emu && !emul_managed(st)) return XXDEBUG_E_STATE;
    if (tids != NULL && capacity > 0) tids[0] = EMUL_TID;
    *count = 1;
    return XXDEBUG_OK;
}

static xxdebug_status emul_get_mode(void *state, uint64_t tid, xxdebug_mode *mode)
{
    emul_state *st = (emul_state *)state;
    if (!st->emu && !emul_managed(st)) return XXDEBUG_E_STATE;
    if (tid != EMUL_TID && tid != 0) return XXDEBUG_E_NOT_FOUND;
    *mode = st->emu ? emul_mode(st->emu) : st->mode;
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
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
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
    if (mode != XXDEBUG_MODE_ARM64 && mode != XXDEBUG_MODE_ARM64E) return XXDEBUG_E_UNSUPPORTED;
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
    if (mode != XXDEBUG_MODE_ARM64 && mode != XXDEBUG_MODE_ARM64E) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (regs->pc & 3u) != 0u) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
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
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    memcpy(mips.gpr, regs->gpr, sizeof(mips.gpr));
    mips.pc = regs->pc;
    mips.hi = regs->hi;
    mips.lo = regs->lo;
    return from_emul_status(xxemul_set_mips_state(st->emu, &mips));
}

static xxdebug_status emul_get_ia64_regs(void *state, uint64_t tid, xxdebug_ia64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_ia64_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_IA64 || xxemul_get_ia64_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    if (cpu.rse_sof > 96u || cpu.rse_base > 96u - cpu.rse_sof) return XXDEBUG_E_STATE;
    memset(regs, 0, sizeof(*regs));
    memcpy(regs->gr, cpu.gr, 32u * sizeof(uint64_t));
    memcpy(regs->gr + 32, cpu.gr + 32 + cpu.rse_base, cpu.rse_sof * sizeof(uint64_t));
    memcpy(regs->br, cpu.br, sizeof(cpu.br));
    regs->ip = cpu.ip;
    regs->predicates = cpu.predicates;
    regs->pfs = cpu.pfs;
    regs->sof = cpu.rse_sof;
    regs->sol = cpu.rse_sol;
    return XXDEBUG_OK;
}

static xxdebug_status ia64_check_ip(emul_state *st, uint64_t ip)
{
    uint32_t length;
    if ((ip & 15u) > 2u) return XXDEBUG_E_INVALID_ARGUMENT;
    /* Slot 2 may belong to a two-slot instruction starting at slot 1. */
    if ((ip & 15u) == 2u) return xxdebug_disassemble(st->owner, ip, XXDEBUG_MODE_IA64, NULL, 0, &length);
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_ia64_regs(void *state, uint64_t tid, const xxdebug_ia64_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_ia64_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_IA64 || xxemul_get_ia64_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    if (cpu.rse_sof > 96u || cpu.rse_base > 96u - cpu.rse_sof || regs->sof != cpu.rse_sof || regs->sol != cpu.rse_sol)
        return XXDEBUG_E_INVALID_ARGUMENT;
    for (unsigned i = 32u + regs->sof; i < 128u; ++i) if (regs->gr[i]) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
    if (regs->ip != cpu.ip && (status = ia64_check_ip(st, regs->ip)) != XXDEBUG_OK) return status;
    memcpy(cpu.gr, regs->gr, 32u * sizeof(uint64_t));
    memcpy(cpu.gr + 32 + cpu.rse_base, regs->gr + 32, regs->sof * sizeof(uint64_t));
    memcpy(cpu.br, regs->br, sizeof(cpu.br));
    cpu.ip = regs->ip;
    cpu.predicates = regs->predicates;
    cpu.pfs = regs->pfs;
    return from_emul_status(xxemul_set_ia64_state(st->emu, &cpu));
}

static xxdebug_status emul_get_spu_regs(void *state, uint64_t tid, xxdebug_spu_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_spu_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_SPU || xxemul_get_spu_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memcpy(regs->gpr, cpu.gpr, sizeof(cpu.gpr));
    regs->pc = cpu.pc;
    regs->stop_code = cpu.stop_code;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_spu_regs(void *state, uint64_t tid, const xxdebug_spu_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_spu_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_SPU || xxemul_get_spu_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    if (regs->stop_code != cpu.stop_code) return XXDEBUG_E_INVALID_ARGUMENT;
    memcpy(cpu.gpr, regs->gpr, sizeof(cpu.gpr));
    cpu.pc = regs->pc;
    return from_emul_status(xxemul_set_spu_state(st->emu, &cpu));
}

static xxdebug_status emul_get_mos6502_regs(void *state, uint64_t tid, xxdebug_mos6502_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mos65xx_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MOS6502 || xxemul_get_mos65xx_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    regs->pc = (uint16_t)cpu.pc;
    regs->a = (uint8_t)cpu.a;
    regs->x = (uint8_t)cpu.x;
    regs->y = (uint8_t)cpu.y;
    regs->s = (uint8_t)cpu.sp;
    regs->p = cpu.p;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_mos6502_regs(void *state, uint64_t tid, const xxdebug_mos6502_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_mos65xx_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_MOS6502 || xxemul_get_mos65xx_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    cpu.pc = regs->pc;
    cpu.a = regs->a;
    cpu.x = regs->x;
    cpu.y = regs->y;
    cpu.sp = 0x100u | regs->s;
    cpu.p = regs->p;
    return from_emul_status(xxemul_set_mos65xx_state(st->emu, &cpu));
}

static xxdebug_status emul_get_m680x_regs(void *state, uint64_t tid, xxdebug_m680x_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_m680x_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if ((mode != XXDEBUG_MODE_MC6800 && mode != XXDEBUG_MODE_MC6809) ||
        xxemul_get_m680x_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    regs->mode = mode;
    regs->pc = cpu.pc;
    regs->s = cpu.sp;
    regs->a = cpu.a;
    regs->b = cpu.b;
    regs->cc = cpu.cc;
    regs->x = cpu.x;
    regs->y = cpu.y;
    regs->u = cpu.u;
    regs->dp = cpu.dp;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_m680x_regs(void *state, uint64_t tid, const xxdebug_m680x_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_m680x_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if ((mode != XXDEBUG_MODE_MC6800 && mode != XXDEBUG_MODE_MC6809) ||
        xxemul_get_m680x_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (mode == XXDEBUG_MODE_MC6800 && (regs->y || regs->u || regs->dp || ((cpu.cc ^ regs->cc) & 0xc0u))))
        return XXDEBUG_E_INVALID_ARGUMENT;
    cpu.pc = regs->pc;
    cpu.sp = regs->s;
    cpu.a = regs->a;
    cpu.b = regs->b;
    cpu.cc = regs->cc;
    cpu.x = regs->x;
    cpu.y = regs->y;
    cpu.u = regs->u;
    cpu.dp = regs->dp;
    return from_emul_status(xxemul_set_m680x_state(st->emu, &cpu));
}

xxdebug_status xxdebug_emul_sparc_regs(void *state, uint64_t tid, xxdebug_sparc_regs *regs)
{
#if XXEMUL_ENABLE_SPARC
    emul_state *st = (emul_state *)state;
    xxemul_sparc_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_SPARC32 && mode != XXDEBUG_MODE_SPARC64) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_sparc_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    uint64_t mask = xxdebug_mode_mask(mode);
    regs->mode = mode;
    regs->pc = cpu.pc & mask;
    regs->npc = cpu.npc & mask;
    for (unsigned i = 0; i < 32; ++i) regs->r[i] = cpu.r[i] & mask;
    regs->sp = regs->r[14] + (mode == XXDEBUG_MODE_SPARC64 ? 2047u : 0u);
    regs->y = cpu.y;
    regs->fsr = cpu.fsr & mask;
    regs->ccr = cpu.ccr & (mode == XXDEBUG_MODE_SPARC64 ? 0xffu : 0x0fu);
    memcpy(regs->f, cpu.f, sizeof(regs->f));
    return XXDEBUG_OK;
#else
    (void)state;
    (void)tid;
    (void)regs;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

#if XXEMUL_ENABLE_RISCV
static xxdebug_status emul_get_riscv_regs(void *state, uint64_t tid, xxdebug_riscv_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_riscv_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_RISCV32 && mode != XXDEBUG_MODE_RISCV64) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_riscv_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    uint64_t mask = xxdebug_mode_mask(mode);
    regs->mode = mode;
    regs->pc = cpu.pc & mask;
    for (unsigned i = 0; i < 32; ++i) regs->x[i] = cpu.x[i] & mask;
    memcpy(regs->f, cpu.f, sizeof(regs->f));
    regs->fcsr = cpu.fcsr;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_riscv_regs(void *state, uint64_t tid, const xxdebug_riscv_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_riscv_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_RISCV32 && mode != XXDEBUG_MODE_RISCV64) return XXDEBUG_E_UNSUPPORTED;
    uint64_t mask = xxdebug_mode_mask(mode);
    if (regs->mode != mode || regs->x[0] || regs->pc > mask || (regs->pc & 1u) || regs->fcsr > 255u)
        return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_get_riscv_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    cpu.pc = regs->pc;
    for (unsigned i = 1; i < 32; ++i) {
        if (regs->x[i] > mask) return XXDEBUG_E_INVALID_ARGUMENT;
        cpu.x[i] = mode == XXDEBUG_MODE_RISCV32 ? (uint64_t)(int64_t)(int32_t)regs->x[i] : regs->x[i];
    }
    memcpy(cpu.f, regs->f, sizeof(cpu.f));
    cpu.fcsr = regs->fcsr;
    return from_emul_status(xxemul_set_riscv_state(st->emu, &cpu));
}
#else
#define emul_get_riscv_regs NULL
#define emul_set_riscv_regs NULL
#endif

static int ppc_mode(xxdebug_mode mode)
{
    return mode == XXDEBUG_MODE_PPC32_BE || mode == XXDEBUG_MODE_PPC32_LE || mode == XXDEBUG_MODE_PPC64_BE || mode == XXDEBUG_MODE_PPC64_LE;
}

static xxdebug_status emul_get_ppc_regs(void *state, uint64_t tid, xxdebug_ppc_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_ppc_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (!ppc_mode(mode) || xxemul_get_ppc_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    memcpy(regs->gpr, cpu.gpr, sizeof(cpu.gpr));
    regs->pc = cpu.pc;
    regs->lr = cpu.lr;
    regs->ctr = cpu.ctr;
    regs->cr = cpu.cr;
    regs->xer = cpu.xer;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_ppc_regs(void *state, uint64_t tid, const xxdebug_ppc_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_ppc_state cpu = {0};
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (!ppc_mode(mode)) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (regs->pc & 3u)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (mode == XXDEBUG_MODE_PPC32_BE || mode == XXDEBUG_MODE_PPC32_LE) {
        if ((regs->pc | regs->lr | regs->ctr) > UINT32_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
        for (unsigned i = 0; i < 32; ++i) if (regs->gpr[i] > UINT32_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
    }
    memcpy(cpu.gpr, regs->gpr, sizeof(cpu.gpr));
    cpu.pc = regs->pc;
    cpu.lr = regs->lr;
    cpu.ctr = regs->ctr;
    cpu.cr = regs->cr;
    cpu.xer = regs->xer;
    return from_emul_status(xxemul_set_ppc_state(st->emu, &cpu));
}

static xxdebug_status emul_get_z80_regs(void *state, uint64_t tid, xxdebug_z80_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_z80_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_Z80 && mode != XXDEBUG_MODE_8080) return XXDEBUG_E_UNSUPPORTED;
    if (xxemul_get_z80_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    memset(regs, 0, sizeof(*regs));
    regs->mode = mode;
    regs->pc = (uint16_t)cpu.pc;
    regs->sp = (uint16_t)cpu.sp;
    regs->bc = (uint16_t)cpu.bc;
    regs->de = (uint16_t)cpu.de;
    regs->hl = (uint16_t)cpu.hl;
    if (mode == XXDEBUG_MODE_Z80) {
        regs->ix = (uint16_t)cpu.ix;
        regs->iy = (uint16_t)cpu.iy;
    }
    regs->a = cpu.a;
    regs->f = cpu.f;
    return XXDEBUG_OK;
}

static xxdebug_status emul_set_z80_regs(void *state, uint64_t tid, const xxdebug_z80_regs *regs)
{
    emul_state *st = (emul_state *)state;
    xxemul_z80_state cpu;
    xxdebug_mode mode;
    xxdebug_status status = emul_get_mode(state, tid, &mode);
    if (status != XXDEBUG_OK) return status;
    if (mode != XXDEBUG_MODE_Z80 && mode != XXDEBUG_MODE_8080) return XXDEBUG_E_UNSUPPORTED;
    if (regs->mode != mode || (mode == XXDEBUG_MODE_8080 && (regs->ix || regs->iy))) return XXDEBUG_E_INVALID_ARGUMENT;
    if (xxemul_get_z80_state(st->emu, &cpu) != XXEMUL_STATUS_OK) return XXDEBUG_E_UNSUPPORTED;
    cpu.pc = regs->pc;
    cpu.sp = regs->sp;
    cpu.bc = regs->bc;
    cpu.de = regs->de;
    cpu.hl = regs->hl;
    cpu.ix = regs->ix;
    cpu.iy = regs->iy;
    cpu.a = regs->a;
    cpu.f = regs->f;
    return from_emul_status(xxemul_set_z80_state(st->emu, &cpu));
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
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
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
    if (st->emu && xxemul_is_halted(st->emu)) return XXDEBUG_E_STATE;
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
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) {
        if (bp->type != XXDEBUG_BP_SOFTWARE && bp->type != XXDEBUG_BP_HIDDEN && bp->type != XXDEBUG_BP_HW_EXECUTE)
            return XXDEBUG_E_UNSUPPORTED;
        if (!cil_valid(st->cil, cil_at(st->cil, bp->address), bp->address)) return XXDEBUG_E_INVALID_ARGUMENT;
    }
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) {
        if (bp->type != XXDEBUG_BP_SOFTWARE && bp->type != XXDEBUG_BP_HIDDEN && bp->type != XXDEBUG_BP_HW_EXECUTE)
            return XXDEBUG_E_UNSUPPORTED;
        if (!dex_valid_stop(st->dex, bp->address)) return XXDEBUG_E_INVALID_ARGUMENT;
    }
#endif
    if ((st->mode == XXDEBUG_MODE_MC6800 || st->mode == XXDEBUG_MODE_MC6809) && bp->address > UINT16_MAX)
        return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->mode == XXDEBUG_MODE_MOS6502 && bp->address > UINT16_MAX) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->mode == XXDEBUG_MODE_SPU &&
        (bp->type == XXDEBUG_BP_SOFTWARE || bp->type == XXDEBUG_BP_HW_EXECUTE || bp->type == XXDEBUG_BP_HIDDEN) &&
        ((bp->address & 3u) || bp->address >= 0x40000u)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->mode == XXDEBUG_MODE_IA64 &&
        (bp->type == XXDEBUG_BP_SOFTWARE || bp->type == XXDEBUG_BP_HW_EXECUTE || bp->type == XXDEBUG_BP_HIDDEN)) {
        xxdebug_status status = ia64_check_ip(st, bp->address);
        if (status != XXDEBUG_OK) return status;
    }
    emul_bp *slot;

    if (bp->type == XXDEBUG_BP_EXECUTE_WRITTEN && !st->written_tracking) {
        if (!st->written_pages) {
            st->written_pages = (uint64_t *)calloc(EMUL_WRITTEN_CAPACITY, sizeof(*st->written_pages));
            if (!st->written_pages) return XXDEBUG_E_OUT_OF_MEMORY;
        } else {
            memset(st->written_pages, 0, EMUL_WRITTEN_CAPACITY * sizeof(*st->written_pages));
        }
        st->written_count = 0u;
        st->written_skip_count = 0u;
        st->written_tracking = 1;
    }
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
            if (bp->id == st->entry_id) st->entry_id = 0;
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
#ifdef XXDEBUG_HAVE_CPM
    if (st->cpm) {
        for (i = 0; i < size; ++i)
            if (!xxemul_cpm_push_key(st->cpm, p[i] == '\n' ? '\r' : p[i])) return XXDEBUG_E_NO_RESOURCES;
        return XXDEBUG_OK;
    }
#endif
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
#if XXEMUL_ENABLE_DOTNET
    if (st->cil) {
        const cil_range *range = cil_at(st->cil, address);
        return range ? xxemul_dotnet_method_info_at(st->cil->program, range->index)->selector : NULL;
    }
#endif
#if XXEMUL_ENABLE_DEX
    if (st->dex) {
        const dex_range *range = dex_at(st->dex, address);
        return range ? xxemul_dex_method_info_at(st->dex->program, range->index)->selector : NULL;
    }
#endif
    if (st->emu == NULL) return NULL;
#if XXEMUL_ENABLE_ELF
    const char *name = xxemul_elf_describe_symbol(st->emu, address, st->symbol_detail, sizeof(st->symbol_detail));
    if (name) return name;
#endif
#if XXEMUL_ENABLE_MSDOS
    const char *timer = xxemul_dos_timer_label(st->emu, address, st->symbol_detail, sizeof(st->symbol_detail));
    if (timer) return timer;
#endif
    return xxemul_symbol_qualified_name(st->emu, address);
}

static const xxdebug_backend emul_backend = {XXDEBUG_BACKEND_ABI,
                                             "xxemul",
#if XXEMUL_ENABLE_DOTNET
                                             XXDEBUG_CAP_CIL |
#endif
#if XXEMUL_ENABLE_DEX
                                             XXDEBUG_CAP_DALVIK |
#endif
#ifdef XXDEBUG_HAVE_CPM
                                             XXDEBUG_CAP_CPM |
#endif
#if XXEMUL_ENABLE_M680X
                                             XXDEBUG_CAP_S19 |
#endif
#if XXEMUL_ENABLE_MOS65XX
                                             XXDEBUG_CAP_CBM_PRG |
#endif
#if XXEMUL_ENABLE_SPU && XXEMUL_ENABLE_ELF
                                             XXDEBUG_CAP_SPU_ELF |
#endif
#if XXEMUL_ENABLE_IA64 && XXEMUL_ENABLE_WINDOWS
                                             XXDEBUG_CAP_IA64_PE |
#endif
#if XXEMUL_ENABLE_SPARC && XXEMUL_ENABLE_ELF
                                             XXDEBUG_CAP_SPARC_ELF |
#endif
#if XXEMUL_ENABLE_RISCV && XXEMUL_ENABLE_ELF
                                             XXDEBUG_CAP_RISCV_ELF |
#endif
#if XXEMUL_ENABLE_PPC && XXEMUL_ENABLE_ELF
                                             XXDEBUG_CAP_PPC_ELF |
#endif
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
                                             emul_set_m68k_regs,
                                             emul_get_z80_regs,
                                             emul_set_z80_regs,
                                             emul_get_ppc_regs,
                                             emul_set_ppc_regs,
                                             emul_get_ia64_regs,
                                             emul_set_ia64_regs,
                                             emul_get_spu_regs,
                                             emul_set_spu_regs,
                                             emul_get_mos6502_regs,
                                             emul_set_mos6502_regs,
                                             emul_get_m680x_regs,
                                             emul_set_m680x_regs,
                                             emul_get_riscv_regs,
                                             emul_set_riscv_regs,
                                             NULL}; /* memory query: strict capture fallback */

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
xxdebug_status xxdebug_emul_get_windows_teb(void *state, uint64_t *address)
{
    emul_state *st = (emul_state *)state;
    xxemul_status status;
    if (!st || !address) return XXDEBUG_E_INVALID_ARGUMENT;
    *address = 0;
    if (!st->emu || st->phase == EMUL_IDLE || st->phase == EMUL_DONE) return XXDEBUG_E_STATE;
    status = xxemul_get_windows_teb(st->emu, address);
    if (status == XXEMUL_STATUS_UNSUPPORTED_IMAGE) return XXDEBUG_E_UNSUPPORTED;
    return from_emul_status(status);
}
xxdebug_status xxdebug_emul_set_windows_activation_context(void *state, int enabled)
{
    emul_state *st = (emul_state *)state;
    if (!st || (enabled != 0 && enabled != 1)) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->phase != EMUL_IDLE || st->emu) return XXDEBUG_E_STATE;
    st->default_actctx = enabled;
    return XXDEBUG_OK;
}
