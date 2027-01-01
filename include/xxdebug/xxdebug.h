/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUG_XXDEBUG_H
#define XXDEBUG_XXDEBUG_H

/*
 * xxdebug - an architecture-aware debugger interface in C11.
 *
 * The interface has two halves, both plain structs of function pointers:
 *
 *   xxdebug_backend    What a debugger engine implements (launch, wait for
 *                     an event, resume, memory, registers, ...). Five
 *                     engines ship with the library:
 *                       - Windows Debug API     (x86 / x86-64, WOW64)
 *                       - Linux ptrace          (x86 / x86-64, 32-on-64)
 *                       - macOS Mach / ptrace   (ARM64 / ARM64e)
 *                       - xxemul emulator       (MS-DOS COM/MZ, PE32/PE64,
 *                                                ELF32/ELF64 on any host)
 *                       - KVM test guest       (Linux x86-64, fixed COM tests)
 *                     A caller may supply its own backend as well.
 *
 *   xxdebug_callbacks  What the client implements to observe debug events
 *                     (process/thread/module life cycle, breakpoints,
 *                     single steps, watchpoints, exceptions, output).
 *                     Each callback returns an xxdebug_action that decides
 *                     how the target is resumed.
 *
 * The xxdebug object ties one backend to one target and adds the logic every
 * engine shares: the breakpoint table, INT3 insertion and step-over, x86
 * debug-register (hardware) breakpoints, entry-point breaks, shadowed memory
 * reads, and disassembly through cdisasm.
 *
 * Threading: an xxdebug object is not thread safe. xxdebug_break() is the only
 * function that may be called from another thread while xxdebug_run() or
 * xxdebug_wait_event() blocks. Native macOS launch/attach must be called on
 * the main thread with SIGSEGV unblocked; other callers receive
 * XXDEBUG_E_UNSUPPORTED before the target is changed. This lets the backend
 * recover from Darwin's PT_DENY_ATTACH denial signal.
 */

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(XXDEBUG_STATIC)
#define XXDEBUG_API
#elif defined(XXDEBUG_BUILDING_LIBRARY)
#define XXDEBUG_API __declspec(dllexport)
#else
#define XXDEBUG_API __declspec(dllimport)
#endif
#else
#define XXDEBUG_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XXDEBUG_VERSION_MAJOR 0
#define XXDEBUG_VERSION_MINOR 2
/* ABI 14 adds RISC-V register callbacks. ABI 13 added M680x callbacks. ABI 12 added MOS 6502. ABI 11 added SPU. ABI 10 added IA-64. ABI 9 added PowerPC, ABI 8 Z80/8080, ABI 7 MC68000,
 * ABI 6 MIPS64, ABI 5 MIPS32,
 * ABI 4 ARM32, and ABI 3 the image-base override. Recompile backends/clients. */
#define XXDEBUG_BACKEND_ABI 15u

typedef struct xxdebug xxdebug;

/* ------------------------------------------------------------------------ */
/*  Status codes                                                            */
/* ------------------------------------------------------------------------ */

typedef int32_t xxdebug_status;
#define XXDEBUG_OK 0
#define XXDEBUG_E_INVALID_ARGUMENT (-1)
#define XXDEBUG_E_UNSUPPORTED (-2)
#define XXDEBUG_E_NOT_FOUND (-3)
#define XXDEBUG_E_OUT_OF_MEMORY (-4)
#define XXDEBUG_E_IO (-5)
#define XXDEBUG_E_STATE (-6) /* wrong target state for call */
#define XXDEBUG_E_TIMEOUT (-7)
#define XXDEBUG_E_ACCESS (-8) /* memory not accessible */
#define XXDEBUG_E_OS (-9)     /* see xxdebug_os_error() */
#define XXDEBUG_E_EXISTS (-10)
#define XXDEBUG_E_NO_RESOURCES (-11) /* e.g. all debug registers used */
#define XXDEBUG_E_BAD_IMAGE (-12)
#define XXDEBUG_E_NO_COMMAND_LINE (-13) /* format has no guest argument interface */

#define XXDEBUG_INFINITE UINT32_C(0xFFFFFFFF)
#define XXDEBUG_POLL_INTERVAL_MS UINT32_C(200)

/* ------------------------------------------------------------------------ */
/*  Target description                                                      */
/* ------------------------------------------------------------------------ */

/* Architecture and execution width of a thread. */
typedef uint32_t xxdebug_mode;
#define XXDEBUG_MODE_UNKNOWN UINT32_C(0)
#define XXDEBUG_MODE_X86_16 UINT32_C(16)
#define XXDEBUG_MODE_X86_32 UINT32_C(32)
#define XXDEBUG_MODE_X86_64 UINT32_C(64)
#define XXDEBUG_MODE_ARM_A32 UINT32_C(0x101)
#define XXDEBUG_MODE_ARM_T32 UINT32_C(0x102)
#define XXDEBUG_MODE_ARM64 UINT32_C(0x1040)
#define XXDEBUG_MODE_ARM64E UINT32_C(0x2040)
#define XXDEBUG_MODE_M68K UINT32_C(0x301)
#define XXDEBUG_MODE_CIL32 UINT32_C(0xa02)
#define XXDEBUG_MODE_CIL64 UINT32_C(0xa03)
#define XXDEBUG_MODE_DALVIK UINT32_C(0xa01)
#define XXDEBUG_MODE_MC6800 UINT32_C(0x901)
#define XXDEBUG_MODE_MC6809 UINT32_C(0x902)
#define XXDEBUG_MODE_MOS6502 UINT32_C(0x801)
#define XXDEBUG_MODE_SPU UINT32_C(0x701)
#define XXDEBUG_MODE_IA64 UINT32_C(0x601)
#define XXDEBUG_MODE_SPARC32 UINT32_C(0xc01)
#define XXDEBUG_MODE_SPARC64 UINT32_C(0xc02)
#define XXDEBUG_MODE_RISCV32 UINT32_C(0xb01)
#define XXDEBUG_MODE_RISCV64 UINT32_C(0xb02)
#define XXDEBUG_MODE_PPC32_BE UINT32_C(0x501)
#define XXDEBUG_MODE_PPC32_LE UINT32_C(0x502)
#define XXDEBUG_MODE_PPC64_BE UINT32_C(0x503)
#define XXDEBUG_MODE_PPC64_LE UINT32_C(0x504)
#define XXDEBUG_MODE_Z80 UINT32_C(0x401)
#define XXDEBUG_MODE_8080 UINT32_C(0x402)
#define XXDEBUG_MODE_MIPS32 UINT32_C(0x201)
#define XXDEBUG_MODE_MIPS32_BE UINT32_C(0x202)
#define XXDEBUG_MODE_MIPS64 UINT32_C(0x203)
#define XXDEBUG_MODE_MIPS64_LE XXDEBUG_MODE_MIPS64
#define XXDEBUG_MODE_MIPS64_BE UINT32_C(0x204)

/* Executable format selectors. Individual backends may return
 * XXDEBUG_E_UNSUPPORTED for formats they do not implement. */
typedef uint32_t xxdebug_format;
#define XXDEBUG_FORMAT_AUTO UINT32_C(0)
#define XXDEBUG_FORMAT_COM UINT32_C(1)
#define XXDEBUG_FORMAT_MZ UINT32_C(2)
#define XXDEBUG_FORMAT_PE32 UINT32_C(3)
#define XXDEBUG_FORMAT_PE64 UINT32_C(4)
#define XXDEBUG_FORMAT_ELF32 UINT32_C(5)
#define XXDEBUG_FORMAT_ELF64 UINT32_C(6)
#define XXDEBUG_FORMAT_MACHO32 UINT32_C(7)
#define XXDEBUG_FORMAT_MACHO64 UINT32_C(8)
#define XXDEBUG_FORMAT_AMIGA_HUNK UINT32_C(9)
#define XXDEBUG_FORMAT_OS2_LX UINT32_C(10)
#define XXDEBUG_FORMAT_WINDOWS_NE UINT32_C(11)
#define XXDEBUG_FORMAT_DOS_EXE UINT32_C(12) /* Explicit MS-DOS loader, even for an extended MZ image. */
#define XXDEBUG_FORMAT_ATARI_PRG UINT32_C(13)
#define XXDEBUG_FORMAT_CPM_Z80 UINT32_C(14)
#define XXDEBUG_FORMAT_CPM_8080 UINT32_C(15)
#define XXDEBUG_FORMAT_CBM_PRG UINT32_C(16)
/* Dalvik accepts an optional static method selector in argv[1], e.g.
 * LDemo;->main()I. Default is the first static main()I or main()V. */
#define XXDEBUG_FORMAT_DEX UINT32_C(19)
#define XXDEBUG_FORMAT_APK UINT32_C(20)
#define XXDEBUG_FORMAT_CIL UINT32_C(21)
/* Explicit Mach-O CPU selection, for thin and universal executables. */
#define XXDEBUG_FORMAT_MACHO_I386 UINT32_C(22)
#define XXDEBUG_FORMAT_MACHO_ARM UINT32_C(23)
#define XXDEBUG_FORMAT_MACHO_X64 UINT32_C(24)
#define XXDEBUG_FORMAT_MACHO_ARM64 UINT32_C(25)
#define XXDEBUG_FORMAT_MACHO_ARM64E UINT32_C(26)
#define XXDEBUG_FORMAT_S19_6800 UINT32_C(17)
#define XXDEBUG_FORMAT_S19_6809 UINT32_C(18)

/* General-purpose register indices; x86 encoding order. */
enum {
    XXDEBUG_X86_RAX = 0,
    XXDEBUG_X86_RCX,
    XXDEBUG_X86_RDX,
    XXDEBUG_X86_RBX,
    XXDEBUG_X86_RSP,
    XXDEBUG_X86_RBP,
    XXDEBUG_X86_RSI,
    XXDEBUG_X86_RDI,
    XXDEBUG_X86_R8,
    XXDEBUG_X86_R9,
    XXDEBUG_X86_R10,
    XXDEBUG_X86_R11,
    XXDEBUG_X86_R12,
    XXDEBUG_X86_R13,
    XXDEBUG_X86_R14,
    XXDEBUG_X86_R15,
    XXDEBUG_X86_GPR_COUNT
};

enum {
    XXDEBUG_X86_ES = 0,
    XXDEBUG_X86_CS,
    XXDEBUG_X86_SS,
    XXDEBUG_X86_DS,
    XXDEBUG_X86_FS,
    XXDEBUG_X86_GS,
    XXDEBUG_X86_SEG_COUNT
};

#define XXDEBUG_X86_FLAG_CF UINT64_C(0x0001)
#define XXDEBUG_X86_FLAG_PF UINT64_C(0x0004)
#define XXDEBUG_X86_FLAG_AF UINT64_C(0x0010)
#define XXDEBUG_X86_FLAG_ZF UINT64_C(0x0040)
#define XXDEBUG_X86_FLAG_SF UINT64_C(0x0080)
#define XXDEBUG_X86_FLAG_TF UINT64_C(0x0100)
#define XXDEBUG_X86_FLAG_IF UINT64_C(0x0200)
#define XXDEBUG_X86_FLAG_DF UINT64_C(0x0400)
#define XXDEBUG_X86_FLAG_OF UINT64_C(0x0800)
#define XXDEBUG_X86_FLAG_RF UINT64_C(0x10000)

/*
 * Register file of one thread. Narrow modes use the low bits; the upper bits
 * are zero on read and ignored on write. dr[] holds DR0-DR7 (DR4/DR5 are
 * unused); backends without debug registers report zeros and reject writes
 * that enable them.
 *
 * All debugger addresses (memory, breakpoints, events) are linear. pc is the
 * linear address of the next instruction (CS base + ip) and seg_base[] the
 * linear base of each segment register; in flat 32/64-bit code pc == ip and
 * only the FS/GS bases are non-zero. pc and seg_base are read-only: set_regs
 * ignores them. In real mode seg_base[i] == seg[i] * 16.
 */
typedef struct xxdebug_x86_regs {
    xxdebug_mode mode;
    uint32_t reserved;
    uint64_t gpr[XXDEBUG_X86_GPR_COUNT];
    uint64_t ip;
    uint64_t flags;
    uint16_t seg[XXDEBUG_X86_SEG_COUNT];
    uint16_t reserved2[2];
    uint64_t pc;
    uint64_t seg_base[XXDEBUG_X86_SEG_COUNT];
    uint64_t dr[8];
} xxdebug_x86_regs;

/* ARM64 register file. x[29] is FP and x[30] is LR. v[] holds the 128-bit
 * SIMD/FP registers in little-endian byte order. ARM64e uses the same ISA
 * register layout; the macOS backend uses the OS's authenticated thread-state
 * accessors for control pointers. PC/SP are writable and must meet the
 * backend's alignment rules. PAC keys are not exposed by this interface. */
typedef struct xxdebug_arm64_regs {
    xxdebug_mode mode;
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t fpsr;
    uint32_t fpcr;
    uint8_t v[32][16];
} xxdebug_arm64_regs;

/* ARM32 scalar state. R13 is SP, R14 LR, and R15 the current instruction
 * address without the instruction-set selection bit. CPSR.T identifies
 * Thumb mode. Adapters preserve the engine's vector/FP state on writes. */
typedef struct xxdebug_arm32_regs {
    xxdebug_mode mode;
    uint32_t r[16];
    uint32_t cpsr;
} xxdebug_arm32_regs;

/* MIPS32 o32 scalar state; endian selection is part of mode. GPR 0 is zero,
 * GPR 29 is SP, and GPR 31 is RA. PC is the next instruction, including a
 * pending branch's delay slot. A same-PC write preserves that pending branch. */
typedef struct xxdebug_mips_regs {
    xxdebug_mode mode;
    uint32_t gpr[32];
    uint32_t pc, hi, lo;
} xxdebug_mips_regs;

/* MIPS64 n64 scalar state. All registers and addresses retain 64 bits.
 * Same-PC writes preserve a pending branch, as for MIPS32. */
typedef struct xxdebug_mips64_regs {
    xxdebug_mode mode;
    uint64_t gpr[32];
    uint64_t pc, hi, lo;
} xxdebug_mips64_regs;

/* MC68000 scalar state. A7 is the active stack pointer selected by SR.S. */
typedef struct xxdebug_m68k_regs {
    uint32_t d[8], a[8], pc, usp, ssp;
    uint16_t sr;
} xxdebug_m68k_regs;

/* Primary 8-bit register bank. IX and IY only exist on Z80. */
typedef struct xxdebug_z80_regs {
    xxdebug_mode mode;
    uint16_t pc, sp, bc, de, hl, ix, iy;
    uint8_t a, f;
} xxdebug_z80_regs;

/* Current register window in G, O, L, I order. O6 retains its ABI bias.
 * sp is the effective memory address. npc includes pending delay slots. */
typedef struct xxdebug_sparc_regs {
    xxdebug_mode mode;
    uint64_t pc, npc, sp, r[32], y, fsr;
    uint32_t f[64], ccr;
} xxdebug_sparc_regs;

/* Integer registers are zero extended on RV32. Floating registers are raw bits. */
typedef struct xxdebug_riscv_regs {
    xxdebug_mode mode;
    uint64_t pc, x[32], f[32];
    uint32_t fcsr;
} xxdebug_riscv_regs;

/* Classic PowerPC scalar state. PPC32 values are zero extended. */
typedef struct xxdebug_ppc_regs {
    xxdebug_mode mode;
    uint64_t gpr[32], pc, lr, ctr;
    uint32_t cr, xer;
} xxdebug_ppc_regs;

/* Logical IA-64 frame. R32..R(31+sof) address the current stacked registers.
 * IP is the 16-byte bundle base plus slot 0, 1 or 2. SOF and SOL are read-only. */
typedef struct xxdebug_ia64_regs {
    uint64_t gr[128], br[8], ip, predicates, pfs;
    uint8_t sof, sol;
} xxdebug_ia64_regs;

/* SPU vector bytes are big-endian. The preferred scalar is in bytes 0..3.
 * STOP is a read-only indication of the last stop instruction. */
typedef struct xxdebug_spu_regs {
    uint8_t gpr[128][16];
    uint32_t pc, stop_code;
} xxdebug_spu_regs;

/* S is the 8-bit stack register. The next push writes to $0100 + S. */
typedef struct xxdebug_mos6502_regs {
    uint16_t pc;
    uint8_t a, x, y, s, p;
} xxdebug_mos6502_regs;

/* S holds the architectural stack register. Y/U/DP are MC6809 only. */
typedef struct xxdebug_m680x_regs {
    xxdebug_mode mode;
    uint16_t pc, s, x, y, u;
    uint8_t a, b, cc, dp;
} xxdebug_m680x_regs;

/* ------------------------------------------------------------------------ */
/*  Breakpoints                                                             */
/* ------------------------------------------------------------------------ */

typedef uint32_t xxdebug_bp_type;
#define XXDEBUG_BP_SOFTWARE UINT32_C(1)   /* INT3, ARM64 BRK, or emulated */
#define XXDEBUG_BP_HW_EXECUTE UINT32_C(2) /* debug register, execute */
#define XXDEBUG_BP_HW_WRITE UINT32_C(3)   /* data watchpoint, writes */
#define XXDEBUG_BP_HW_ACCESS UINT32_C(4)  /* data watchpoint, reads/writes */
#define XXDEBUG_BP_HIDDEN UINT32_C(5)     /* backend-owned execution check; no guest trap/DR changes */
#define XXDEBUG_BP_HW_READ UINT32_C(6)    /* data watchpoint, reads only (never widened to read/write) */
#define XXDEBUG_BP_HIDDEN_READ UINT32_C(7)
#define XXDEBUG_BP_HIDDEN_WRITE UINT32_C(8)
#define XXDEBUG_BP_HIDDEN_ACCESS UINT32_C(9)
/* Native Linux x86 instruction monitoring. Data hits describe decoded
 * operands of a completed instruction, not page-permission faults. */
#define XXDEBUG_BP_TRACE UINT32_C(10)
#define XXDEBUG_BP_MEMORY_EXECUTE UINT32_C(11)
#define XXDEBUG_BP_MEMORY_READ UINT32_C(12)
#define XXDEBUG_BP_MEMORY_WRITE UINT32_C(13)
#define XXDEBUG_BP_MEMORY_ACCESS UINT32_C(14)
/* Emulator-only execution stop on the first instruction reached in a page
 * written by the guest. Address is ignored; size follows execute aliases. */
#define XXDEBUG_BP_EXECUTE_WRITTEN UINT32_C(15)

/* sizes is the OR of literal supported byte counts: 1 | 2 | 4 | 8.
 * aligned means that data addresses must be naturally aligned to size. */
typedef struct xxdebug_bp_support {
    uint32_t sizes;
    int aligned;
} xxdebug_bp_support;

typedef uint32_t xxdebug_bp_flags;
#define XXDEBUG_BPF_TEMPORARY UINT32_C(1) /* delete after the first hit */
#define XXDEBUG_BPF_AFTER_INIT UINT32_C(4) /* ELF emulator: defer until selected export dispatch */
#define XXDEBUG_BPF_DISABLED UINT32_C(2)  /* create disabled */

typedef uint32_t xxdebug_bp_hit_mode;
#define XXDEBUG_BP_HIT_ALWAYS UINT32_C(0)
#define XXDEBUG_BP_HIT_ONESHOT UINT32_C(1)
#define XXDEBUG_BP_HIT_COUNT UINT32_C(2)

typedef struct xxdebug_bp_policy {
    xxdebug_bp_hit_mode mode;
    uint64_t count; /* Normalized: Always 0, One-shot 1, Count >= 1. */
} xxdebug_bp_policy;

typedef uint32_t xxdebug_sw_encoding;
#define XXDEBUG_SW_DEFAULT UINT32_C(0)
#define XXDEBUG_SW_INT3 UINT32_C(1)      /* CC */
#define XXDEBUG_SW_ICEBP UINT32_C(2)     /* F1 */
#define XXDEBUG_SW_INT3_LONG UINT32_C(3) /* CD 03 */
#define XXDEBUG_SW_UD2 UINT32_C(4)       /* 0F 0B */
#define XXDEBUG_SW_HLT UINT32_C(5)       /* F4 */

typedef struct xxdebug_breakpoint {
    uint32_t id; /* assigned by the core, never 0 */
    xxdebug_bp_type type;
    xxdebug_bp_flags flags;
    uint32_t size; /* watch length: 1, 2, 4 or 8; execute: 1, or ARM64 4 */
    uint64_t address;
    uint64_t hit_count;
    int enabled;
    int reserved;
} xxdebug_breakpoint;

/* ------------------------------------------------------------------------ */
/*  Events                                                                  */
/* ------------------------------------------------------------------------ */

typedef uint32_t xxdebug_event_kind;
#define XXDEBUG_EVENT_NONE UINT32_C(0)
#define XXDEBUG_EVENT_PROCESS_CREATED UINT32_C(1)
#define XXDEBUG_EVENT_PROCESS_EXITED UINT32_C(2)
#define XXDEBUG_EVENT_THREAD_CREATED UINT32_C(3)
#define XXDEBUG_EVENT_THREAD_EXITED UINT32_C(4)
#define XXDEBUG_EVENT_MODULE_LOADED UINT32_C(5)
#define XXDEBUG_EVENT_MODULE_UNLOADED UINT32_C(6)
#define XXDEBUG_EVENT_ENTRY_POINT UINT32_C(7) /* launch flag BREAK_ON_ENTRY */
#define XXDEBUG_EVENT_BREAKPOINT UINT32_C(8)
#define XXDEBUG_EVENT_SINGLE_STEP UINT32_C(9)
#define XXDEBUG_EVENT_WATCHPOINT UINT32_C(10)
#define XXDEBUG_EVENT_EXCEPTION UINT32_C(11)
#define XXDEBUG_EVENT_OUTPUT UINT32_C(12)         /* debug string / console */
#define XXDEBUG_EVENT_BREAK_IN UINT32_C(13)       /* after xxdebug_break() */
#define XXDEBUG_EVENT_FORK UINT32_C(15) /* Linux: parent stopped, child detached */
#define XXDEBUG_EVENT_INPUT_REQUIRED UINT32_C(14) /* emulator waits for keys */

/* Portable exception classes; os_code keeps the native value (Windows
 * exception code, POSIX signal number, or xxemul status). */
typedef uint32_t xxdebug_exception;
#define XXDEBUG_EXC_OTHER UINT32_C(0)
#define XXDEBUG_EXC_ACCESS_VIOLATION UINT32_C(1)
#define XXDEBUG_EXC_ILLEGAL_INSTRUCTION UINT32_C(2)
#define XXDEBUG_EXC_DIVIDE_BY_ZERO UINT32_C(3)
#define XXDEBUG_EXC_PRIVILEGED UINT32_C(4)
#define XXDEBUG_EXC_STACK_OVERFLOW UINT32_C(5)
#define XXDEBUG_EXC_FLOATING_POINT UINT32_C(6)
#define XXDEBUG_EXC_BREAKPOINT UINT32_C(7)
#define XXDEBUG_EXC_SIGNAL UINT32_C(8) /* other POSIX signal */
#define XXDEBUG_EXC_ABORT UINT32_C(9)

/* Backend-confirmed native x86 exception origins in event.reserved.
 * These are evidence for opcode matching, not breakpoint ids. Backends must
 * not set them for user-raised signals, ordinary single-step/HW traps, or
 * instruction-fetch permission faults. INT3 covers CC/CD03; ICEBP covers F1. */
#define XXDEBUG_EVENT_ORIGIN_X86_INT3 UINT32_C(0x01)
#define XXDEBUG_EVENT_ORIGIN_X86_ICEBP UINT32_C(0x02)
#define XXDEBUG_EVENT_ORIGIN_X86_UD UINT32_C(0x04)
#define XXDEBUG_EVENT_ORIGIN_X86_GP UINT32_C(0x08)

typedef struct xxdebug_event {
    xxdebug_event_kind kind;
    uint32_t reserved; /* Optional XXDEBUG_EVENT_ORIGIN_* metadata. */
    uint64_t pid;
    uint64_t tid;
    /* Linear instruction address associated with the event: the breakpoint
     * or entry address (the thread is stopped there), the faulting
     * instruction, the instruction after a single step, or - for a
     * WATCHPOINT, which traps after the access like DR hardware does - the
     * instruction following the one that touched the data on x86. ARM64
     * watchpoints report the faulting PC. A BREAKPOINT with id 0 was not
     * placed by this debugger: x86 is past INT3, ARM64 remains at BRK. */
    uint64_t address;
    union {
        struct { /* PROCESS_CREATED, MODULE_*          */
            uint64_t base;
            uint64_t size; /* 0 when unknown                     */
            uint64_t entry;
            const char *path; /* UTF-8, valid during dispatch only  */
            xxdebug_mode mode;
            int is_exec; /* image replaced by exec             */
        } module;
        struct { /* PROCESS_EXITED, THREAD_EXITED      */
            int64_t exit_code;
            int signaled; /* POSIX: killed by signal exit_code  */
        } exit;
        struct {
            uint64_t child_pid;
        } forked;
        struct { /* THREAD_CREATED                     */
            uint64_t start_address;
            uint64_t tls_base;
        } thread;
        struct {         /* BREAKPOINT, WATCHPOINT             */
            uint32_t id; /* 0: not placed by this debugger     */
            xxdebug_bp_type type;
            uint64_t data_address; /* WATCHPOINT: accessed address       */
            uint32_t data_size;
            int is_write;
            /* Decoded Memory watchpoints only. Both flags are set for
             * read-modify-write operands. Hardware may lack this detail. */
            int is_read;
        } breakpoint;
        struct {          /* SINGLE_STEP (raw, backend-level)   */
            uint64_t dr6; /* debug status; 0 when unknown       */
        } step;
        struct { /* EXCEPTION                          */
            xxdebug_exception code;
            uint32_t os_code;
            int first_chance;
            int is_write; /* ACCESS_VIOLATION on a store        */
            uint64_t fault_address;
        } exception;
        struct {              /* OUTPUT                             */
            const char *text; /* not NUL-terminated; see size       */
            size_t size;
            int stream; /* 0 debug string, 1 stdout, 2 stderr */
        } output;
    } u;
} xxdebug_event;

/* How the target is resumed after an event. */
typedef uint32_t xxdebug_action;
#define XXDEBUG_ACTION_CONTINUE UINT32_C(0)       /* run; exceptions handled */
#define XXDEBUG_ACTION_STEP UINT32_C(1)           /* single-step event thread */
#define XXDEBUG_ACTION_STOP UINT32_C(2)           /* leave stopped, return   */
#define XXDEBUG_ACTION_PASS_EXCEPTION UINT32_C(3) /* run; deliver exception  */

/*
 * Client-side interface. Unset members default to CONTINUE, except
 * on_exception, which defaults to PASS_EXCEPTION. The event pointer and the
 * strings it references are valid only for the duration of the call. Inside
 * a callback the target is stopped and every query/modify function
 * (memory, registers, breakpoints, disassembly) may be used.
 */
typedef xxdebug_action (*xxdebug_event_fn)(void *user, xxdebug *debugger, const xxdebug_event *event);

typedef struct xxdebug_callbacks {
    void *user;
    xxdebug_event_fn on_process_created;
    xxdebug_event_fn on_process_exited;
    xxdebug_event_fn on_thread_created;
    xxdebug_event_fn on_thread_exited;
    xxdebug_event_fn on_module_loaded;
    xxdebug_event_fn on_module_unloaded;
    xxdebug_event_fn on_entry_point;
    xxdebug_event_fn on_breakpoint;
    xxdebug_event_fn on_single_step;
    xxdebug_event_fn on_watchpoint;
    xxdebug_event_fn on_exception;
    xxdebug_event_fn on_output;
    xxdebug_event_fn on_break_in;
    xxdebug_event_fn on_input_required;
} xxdebug_callbacks;

/* ------------------------------------------------------------------------ */
/*  Launch options                                                          */
/* ------------------------------------------------------------------------ */

typedef uint32_t xxdebug_launch_flags;
#define XXDEBUG_LAUNCH_BREAK_ON_ENTRY UINT32_C(1) /* ENTRY_POINT event      */
#define XXDEBUG_LAUNCH_NEW_CONSOLE UINT32_C(2)    /* Windows only          */
#define XXDEBUG_LAUNCH_CAPTURE_OUTPUT                                        \
    UINT32_C(4)                                   /* emulator: OUTPUT events \
                                                     instead of host stdout */
#define XXDEBUG_LAUNCH_AUTO_PAGES UINT32_C(32) /* Linux: opt in to launch-time ELF data page monitoring */
#define XXDEBUG_LAUNCH_WINDOWS_DEP_OFF UINT32_C(64) /* emulator: Windows data pages run code; a real process ignores it */
#define XXDEBUG_LAUNCH_WINDOWS_DEP_ON UINT32_C(128) /* emulator: they never do; neither flag: as Windows decides */
#define XXDEBUG_LAUNCH_NO_EXITKILL UINT32_C(16) /* Linux: omit PTRACE_O_EXITKILL */
#define XXDEBUG_LAUNCH_REDIRECT_STDIO UINT32_C(8) /* native POSIX: child-only stdio descriptors */

typedef struct xxdebug_launch_options {
    const char *path; /* UTF-8 executable path             */
    int argc;         /* argv[0] included; 0 => path       */
    const char *const *argv;
    const char *working_directory; /* NULL: current directory           */
    xxdebug_launch_flags flags;
    xxdebug_format format;      /* emulator only; AUTO detects       */
    uint64_t instruction_slice; /* emulator: steps between polls;
                                   0 => default                      */
    /* Used only with REDIRECT_STDIO. All three must be valid descriptors >=0
     * and remain open until launch returns. The POSIX backend duplicates
     * them before spawning: aliases, descriptors 0/1/2 and FD_CLOEXEC are
     * supported without changing the calling process's descriptors. The
     * caller retains ownership. Windows does not support this flag. */
    int stdin_fd, stdout_fd, stderr_fd;
    /* Emulator PE32/PE64: actual load address; the loader applies base
     * relocations. Emulator COM/MZ: first program/module byte (PSP:0100),
     * paragraph aligned in the loader's safe conventional-RAM range.
     * Zero uses the PE preferred base or DOS default module address 0x8240
     * (PSP segment 0x814). DOS event image bases remain flat physical zero.
     * Native backends reject nonzero overrides. */
    uint64_t image_base;
} xxdebug_launch_options;

/* ------------------------------------------------------------------------ */
/*  Backend interface                                                       */
/* ------------------------------------------------------------------------ */

typedef uint32_t xxdebug_caps;
#define XXDEBUG_CAP_ATTACH UINT32_C(0x01)
#define XXDEBUG_CAP_THREADS UINT32_C(0x02)
#define XXDEBUG_CAP_DEBUG_REGS UINT32_C(0x04) /* core may program DR0-7 */
#define XXDEBUG_CAP_OWN_BREAKPOINTS          \
    UINT32_C(0x08) /* set_breakpoint handles \
                     all breakpoint types  */
#define XXDEBUG_CAP_BREAK_IN UINT32_C(0x10)
#define XXDEBUG_CAP_INPUT UINT32_C(0x20)
#define XXDEBUG_CAP_EMULATED UINT32_C(0x40)
#define XXDEBUG_CAP_HIDDEN_BREAKPOINTS UINT32_C(0x80)       /* requires OWN_BREAKPOINTS; hidden execution checks */
#define XXDEBUG_CAP_DATA_BREAKPOINTS UINT32_C(0x100)        /* owned HW write/read-write checks */
#define XXDEBUG_CAP_READ_BREAKPOINTS UINT32_C(0x200)        /* owned HW read-only checks; requires DATA_BREAKPOINTS */
#define XXDEBUG_CAP_HIDDEN_DATA_BREAKPOINTS UINT32_C(0x400) /* owned hidden read/write/read-write; requires HIDDEN_BREAKPOINTS */
#define XXDEBUG_CAP_HW_EXECUTE_BREAKPOINTS UINT32_C(0x800)  /* owned HW execution checks */
#define XXDEBUG_CAP_CIL UINT32_C(0x200000)
#define XXDEBUG_CAP_DALVIK UINT32_C(0x100000)
#define XXDEBUG_CAP_S19 UINT32_C(0x80000)
#define XXDEBUG_CAP_CBM_PRG UINT32_C(0x40000)
#define XXDEBUG_CAP_SPU_ELF UINT32_C(0x20000) /* Standalone SPU ELF32 */
#define XXDEBUG_CAP_IA64_PE UINT32_C(0x10000) /* IA-64 PE32+ entry descriptors */
#define XXDEBUG_CAP_SPARC_ELF UINT32_C(0x800000) /* Static big-endian SPARC ELF */
#define XXDEBUG_CAP_RISCV_ELF UINT32_C(0x400000) /* Static RISC-V Linux ELF */
#define XXDEBUG_CAP_PPC_ELF UINT32_C(0x8000) /* Static PowerPC Linux ELF */
#define XXDEBUG_CAP_CPM UINT32_C(0x4000) /* CP/M COM on Z80 and Intel 8080 */
#define XXDEBUG_CAP_STEP_POINTS UINT32_C(0x2000) /* per-thread instruction monitoring, native x86 */
#define XXDEBUG_CAP_SOFTWARE_ENCODINGS UINT32_C(0x1000)     /* native x86 core patches; verified origin metadata */

typedef uint32_t xxdebug_resume_mode;
#define XXDEBUG_RESUME_CONTINUE UINT32_C(0)
#define XXDEBUG_RESUME_STEP UINT32_C(1)

/*
 * A debugger engine. All entries receive the opaque state created by open.
 * Entries marked optional may be NULL and then report XXDEBUG_E_UNSUPPORTED.
 *
 * Event contract for wait_event:
 *   - The whole target is stopped when wait_event returns XXDEBUG_OK and
 *     stays stopped until resume is called.
 *   - BREAKPOINT for an INT3 reports address = address of the INT3 byte and
 *     leaves the thread IP unchanged (normally address + 1). Backends with
 *     XXDEBUG_CAP_OWN_BREAKPOINTS fill u.breakpoint.id for their own hits and
 *     leave IP at the breakpoint.
 *   - HIDDEN_BREAKPOINTS requires OWN_BREAKPOINTS. Hidden execution stops
 *     use BREAKPOINT with the original hidden id/type, before execution,
 *     without modifying guest code or debug registers. On exec, retire old
 *     software/hidden address checks before reporting MODULE_LOADED.
 *   - Debug-register traps are reported as SINGLE_STEP with u.step.dr6.
 *   - The core translates both into user-level events.
 *
 * resume: tid selects the thread to step in XXDEBUG_RESUME_STEP mode;
 *   pass_exception delivers the pending exception/signal to the target.
 */
/* Memory-map queries describe the region containing an address. State and
 * protection values intentionally match Windows VirtualQuery constants so a
 * native adapter can preserve the operating-system reason without translation. */
#define XXDEBUG_MEMORY_COMMIT UINT32_C(0x1000)
#define XXDEBUG_MEMORY_RESERVE UINT32_C(0x2000)
#define XXDEBUG_MEMORY_FREE UINT32_C(0x10000)
#define XXDEBUG_MEMORY_PAGE_NOACCESS UINT32_C(0x01)
#define XXDEBUG_MEMORY_PAGE_READONLY UINT32_C(0x02)
#define XXDEBUG_MEMORY_PAGE_READWRITE UINT32_C(0x04)
#define XXDEBUG_MEMORY_PAGE_WRITECOPY UINT32_C(0x08)
#define XXDEBUG_MEMORY_PAGE_EXECUTE UINT32_C(0x10)
#define XXDEBUG_MEMORY_PAGE_EXECUTE_READ UINT32_C(0x20)
#define XXDEBUG_MEMORY_PAGE_EXECUTE_READWRITE UINT32_C(0x40)
#define XXDEBUG_MEMORY_PAGE_EXECUTE_WRITECOPY UINT32_C(0x80)
#define XXDEBUG_MEMORY_PAGE_GUARD UINT32_C(0x100)
typedef struct xxdebug_memory_info {
    uint64_t base, size;
    uint32_t state, protection;
} xxdebug_memory_info;

typedef struct xxdebug_backend {
    uint32_t abi; /* XXDEBUG_BACKEND_ABI */
    const char *name;
    xxdebug_caps caps;

    xxdebug_status (*open)(void **state, xxdebug *owner);
    void (*close)(void *state);

    xxdebug_status (*launch)(void *state, const xxdebug_launch_options *opts);
    xxdebug_status (*attach)(void *state, uint64_t pid); /* optional */
    xxdebug_status (*detach)(void *state);               /* optional */
    xxdebug_status (*terminate)(void *state, int exit_code);

    xxdebug_status (*wait_event)(void *state, xxdebug_event *event, uint32_t timeout_ms);
    xxdebug_status (*resume)(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass_exception);
    xxdebug_status (*break_in)(void *state); /* optional */

    xxdebug_status (*read_memory)(void *state, uint64_t address, void *buffer, size_t size, size_t *done);
    xxdebug_status (*write_memory)(void *state, uint64_t address, const void *buffer, size_t size, size_t *done);

    /* x86 register callbacks; optional for ARM-only backends. */
    xxdebug_status (*get_regs)(void *state, uint64_t tid, xxdebug_x86_regs *regs);
    xxdebug_status (*set_regs)(void *state, uint64_t tid, const xxdebug_x86_regs *regs);
    xxdebug_status (*list_threads)(void *state, uint64_t *tids, size_t capacity, size_t *count);

    /* optional: required with XXDEBUG_CAP_OWN_BREAKPOINTS */
    xxdebug_status (*set_breakpoint)(void *state, const xxdebug_breakpoint *bp);
    xxdebug_status (*remove_breakpoint)(void *state, const xxdebug_breakpoint *bp);

    /* optional */
    xxdebug_status (*send_input)(void *state, const void *bytes, size_t size);
    const char *(*symbol_name)(void *state, uint64_t address);

    /* ABI 2 optional architecture callbacks. An ARM-only backend supplies
     * get/set_arm64_regs and owns its breakpoint implementation. get_mode
     * reports the requested thread's architecture without reading registers. */
    xxdebug_status (*get_arm64_regs)(void *state, uint64_t tid, xxdebug_arm64_regs *regs);
    xxdebug_status (*set_arm64_regs)(void *state, uint64_t tid, const xxdebug_arm64_regs *regs);
    xxdebug_status (*get_mode)(void *state, uint64_t tid, xxdebug_mode *mode);
    /* ABI 4 optional ARM32 callbacks. */
    xxdebug_status (*get_arm32_regs)(void *state, uint64_t tid, xxdebug_arm32_regs *regs);
    xxdebug_status (*set_arm32_regs)(void *state, uint64_t tid, const xxdebug_arm32_regs *regs);
    /* ABI 5 optional MIPS32 callbacks. */
    xxdebug_status (*get_mips_regs)(void *state, uint64_t tid, xxdebug_mips_regs *regs);
    xxdebug_status (*set_mips_regs)(void *state, uint64_t tid, const xxdebug_mips_regs *regs);
    /* ABI 6 optional MIPS64 callbacks; the MIPS32 layout is unchanged. */
    xxdebug_status (*get_mips64_regs)(void *state, uint64_t tid, xxdebug_mips64_regs *regs);
    xxdebug_status (*set_mips64_regs)(void *state, uint64_t tid, const xxdebug_mips64_regs *regs);
    /* ABI 7 optional MC68000 callbacks. */
    xxdebug_status (*get_m68k_regs)(void *state, uint64_t tid, xxdebug_m68k_regs *regs);
    xxdebug_status (*set_m68k_regs)(void *state, uint64_t tid, const xxdebug_m68k_regs *regs);
    xxdebug_status (*get_z80_regs)(void *state, uint64_t tid, xxdebug_z80_regs *regs);
    xxdebug_status (*set_z80_regs)(void *state, uint64_t tid, const xxdebug_z80_regs *regs);
    xxdebug_status (*get_ppc_regs)(void *state, uint64_t tid, xxdebug_ppc_regs *regs);
    xxdebug_status (*set_ppc_regs)(void *state, uint64_t tid, const xxdebug_ppc_regs *regs);
    xxdebug_status (*get_ia64_regs)(void *state, uint64_t tid, xxdebug_ia64_regs *regs);
    xxdebug_status (*set_ia64_regs)(void *state, uint64_t tid, const xxdebug_ia64_regs *regs);
    xxdebug_status (*get_spu_regs)(void *state, uint64_t tid, xxdebug_spu_regs *regs);
    xxdebug_status (*set_spu_regs)(void *state, uint64_t tid, const xxdebug_spu_regs *regs);
    xxdebug_status (*get_mos6502_regs)(void *state, uint64_t tid, xxdebug_mos6502_regs *regs);
    xxdebug_status (*set_mos6502_regs)(void *state, uint64_t tid, const xxdebug_mos6502_regs *regs);
    xxdebug_status (*get_m680x_regs)(void *state, uint64_t tid, xxdebug_m680x_regs *regs);
    xxdebug_status (*set_m680x_regs)(void *state, uint64_t tid, const xxdebug_m680x_regs *regs);
    xxdebug_status (*get_riscv_regs)(void *state, uint64_t tid, xxdebug_riscv_regs *regs);
    xxdebug_status (*set_riscv_regs)(void *state, uint64_t tid, const xxdebug_riscv_regs *regs);
    /* ABI 15 optional memory protection/commitment query. */
    xxdebug_status (*query_memory)(void *state, uint64_t address, xxdebug_memory_info *info);
} xxdebug_backend;

/* Built-in engines. A backend that is not compiled for this host returns
 * NULL (for example the Windows backend on Linux). */
XXDEBUG_API const xxdebug_backend *xxdebug_backend_windows(void);
XXDEBUG_API const xxdebug_backend *xxdebug_backend_linux(void);
XXDEBUG_API const xxdebug_backend *xxdebug_backend_macos(void);
/* Compile-time availability of a concrete guest format and CPU pair.
 * Does not load the file or validate its ABI, entry point or dependencies. */
XXDEBUG_API int xxdebug_emulator_supports_target(xxdebug_format format, xxdebug_mode mode);
/* Check the Amiga Hunk segment table, bodies and relocations without
 * allocating guest memory. read_at returns nonzero on a complete read. */
XXDEBUG_API int xxdebug_probe_hunk_layout(uint64_t size, int (*read_at)(void *, uint64_t, void *, size_t), void *context);
/* Check NE metadata and the entry segment. read_at returns nonzero on
 * a complete read. Header begins at the NE signature. */
XXDEBUG_API int xxdebug_probe_ne_layout(uint64_t size, uint32_t offset, const void *header, size_t length,
                                 int (*read_at)(void *, uint64_t, void *, size_t), void *context);
/* Inspect the OS/2 LX object layout and entry page on a borrowed xxfclib device. */
struct xx_io_device;
XXDEBUG_API int xxdebug_probe_lx_layout(struct xx_io_device *io, uint32_t offset);
/* Inspect a GEMDOS relocation stream without creating a guest. */
XXDEBUG_API int xxdebug_atari_relocations_valid(uint32_t length, const void *stream, size_t size);
/* Validate a complete S19 or Commodore PRG using the selected loader.
 * Returns the initial PC without executing guest instructions. */
XXDEBUG_API xxdebug_status xxdebug_probe_8bit_image(xxdebug_format format, const void *data, size_t size, uint64_t *entry);
/* Select only the requested Mach-O CPU. A zero request accepts any supported CPU. */
XXDEBUG_API int xxdebug_select_macho_slice_for(xxdebug_format requested, const void *prefix, size_t prefix_size, uint64_t file_size,
                                  uint64_t *offset_out, uint64_t *length_out, uint32_t *cpu_out, uint32_t *subtype_out);
/* Inspect a universal Mach-O table, preferring enabled ARM64e, ARM64, x86-64,
 * ARM32, then i386. Return 32/64 on selection, 0 if unsupported, -1 if invalid.
 * Outputs are written only on success. Validate the thin header separately. */
XXDEBUG_API int xxdebug_select_macho_slice(const void *prefix, size_t prefix_size, uint64_t file_size,
                              uint64_t *offset_out, uint64_t *length_out, uint32_t *cpu_out, uint32_t *subtype_out);
/* Structural entry probe for a thin Mach-O image or a selected universal slice. */
XXDEBUG_API int xxdebug_probe_macho_entry(const void *prefix, size_t prefix_size, uint64_t file_size);
/* Optional runtime detail for the currently delivered emulator exception.
 * Borrowed until resume or teardown. NULL for other stops and backends. */
XXDEBUG_API const char *xxdebug_emulator_error(const xxdebug *debugger);
/* Linux x86-64 KVM sandbox, limited to built-in real-mode test images.
 * A non-NULL backend indicates build support. Launch checks device access. */
XXDEBUG_API const xxdebug_backend *xxdebug_backend_kvm(void);
XXDEBUG_API int xxdebug_kvm_test_image(const void *data, size_t size);
XXDEBUG_API const xxdebug_backend *xxdebug_backend_emul(void);
/* The native engine of this host (Windows, Linux, or macOS ARM64), or NULL. */
XXDEBUG_API const xxdebug_backend *xxdebug_backend_native(void);

/* ------------------------------------------------------------------------ */
/*  Debugger object                                                         */
/* ------------------------------------------------------------------------ */

XXDEBUG_API xxdebug_status xxdebug_create(const xxdebug_backend *backend, const xxdebug_callbacks *callbacks, xxdebug **debugger);
/* Kills a launched target, detaches from an attached one, frees memory. */
XXDEBUG_API void xxdebug_destroy(xxdebug *debugger);

XXDEBUG_API const xxdebug_backend *xxdebug_get_backend(const xxdebug *debugger);
XXDEBUG_API void xxdebug_set_callbacks(xxdebug *debugger, const xxdebug_callbacks *callbacks);

XXDEBUG_API xxdebug_status xxdebug_launch(xxdebug *debugger, const xxdebug_launch_options *options);
/* Built-in emulator only, before the first successful launch. Selected DLLs
 * require genuine guest images; empty selection restores the default policy.
 * Names are copied. Native backends return UNSUPPORTED. No launch ABI change. */
XXDEBUG_API xxdebug_status xxdebug_set_windows_native_dlls(xxdebug *debugger, const char *const *names, size_t count);
/* Current Windows thread-environment block in the built-in emulator.
 * Other backends and non-Windows guests return UNSUPPORTED. */
XXDEBUG_API xxdebug_status xxdebug_get_windows_teb(xxdebug *debugger, uint64_t *address);
/** Enable/unset the emulator's default EXE activation profile before launch.
 * Other backends/builds return UNSUPPORTED; launch/vtable ABI is unchanged. */
XXDEBUG_API xxdebug_status xxdebug_set_windows_activation_context(xxdebug *debugger, int enabled);
XXDEBUG_API xxdebug_status xxdebug_attach(xxdebug *debugger, uint64_t pid);
XXDEBUG_API xxdebug_status xxdebug_detach(xxdebug *debugger);
XXDEBUG_API xxdebug_status xxdebug_terminate(xxdebug *debugger, int exit_code);

/*
 * Callback-driven loop: waits for events, dispatches them to the callbacks
 * and resumes the target as the callbacks request. Returns XXDEBUG_OK when a
 * callback answered STOP (target left stopped) or when the process exited.
 */
XXDEBUG_API xxdebug_status xxdebug_run(xxdebug *debugger);

/*
 * Polling API. xxdebug_wait_event returns the next user-level event without
 * invoking callbacks; the target then stays stopped until xxdebug_continue or
 * xxdebug_step, and waiting on a stopped target fails with XXDEBUG_E_STATE.
 * After launch/attach the first wait returns PROCESS_CREATED. Returns
 * XXDEBUG_E_TIMEOUT when nothing happened within timeout_ms (the target keeps
 * running). Resuming a thread that stopped on one of the debugger's
 * breakpoints executes that instruction first (step-over) instead of
 * trapping again.
 */
XXDEBUG_API xxdebug_status xxdebug_wait_event(xxdebug *debugger, xxdebug_event *event, uint32_t timeout_ms);
/* With an infinite wait, invoke poll on the waiting thread after each bounded
 * no-event interval. The instruction count is zero because the generic core
 * cannot observe backend execution counts. A nonzero return cancels the wait
 * with XXDEBUG_E_TIMEOUT; the target remains running for the caller to stop.
 * Events already available are returned before polling. NULL restores ordinary
 * event-driven infinite waits. Finite waits retain their existing behavior. */
typedef int (*xxdebug_poll_fn)(void *context, uint64_t instructions);
XXDEBUG_API xxdebug_status xxdebug_set_poll(xxdebug *debugger, xxdebug_poll_fn poll, void *context);
XXDEBUG_API xxdebug_status xxdebug_continue(xxdebug *debugger, int pass_exception);
XXDEBUG_API xxdebug_status xxdebug_step(xxdebug *debugger, uint64_t tid);
/* Asynchronous interrupt; safe from any thread. Produces BREAK_IN. */
XXDEBUG_API xxdebug_status xxdebug_break(xxdebug *debugger);

XXDEBUG_API int xxdebug_is_running(const xxdebug *debugger);
/* Snapshot for the next Run. A fallback reason is a static string, or NULL
 * when mprotect is available. The count excludes duplicate pages. */
typedef struct xxdebug_page_info {
    uint64_t page_count;
    const char *reason;
} xxdebug_page_info;
XXDEBUG_API int xxdebug_get_page_info(const xxdebug *debugger, xxdebug_page_info *info);
/* Optional first blocker in breakpoint order. Zero page_size means that
 * the fallback is unrelated to a specific page. Address zero is valid. */
typedef struct xxdebug_page_issue {
    uint64_t page_address, page_size;
    uint32_t breakpoint_id;
} xxdebug_page_issue;
XXDEBUG_API int xxdebug_get_page_info_ex(const xxdebug *debugger, xxdebug_page_info *info, xxdebug_page_issue *issue);
/* Per-session totals, independent of individual breakpoint hit counts.
 * Read on the owner thread. Queries never scan or modify the target. */
typedef struct xxdebug_page_stats {
    uint64_t arms;            /* Successful protection batches, not pages. */
    uint64_t retries;         /* Instruction retries after a guard fault. */
    uint64_t mapping_checks;  /* Mapping operations stepped without guards. */
} xxdebug_page_stats;
XXDEBUG_API xxdebug_page_stats xxdebug_get_page_stats(const xxdebug *debugger);
/* Whether the next native Run can use a target-registered data range. */
XXDEBUG_API int xxdebug_uses_page_breakpoints(const xxdebug *debugger);
/* True while Continue is advancing per-thread Memory/Trace steps. */
XXDEBUG_API int xxdebug_is_monitoring_steps(const xxdebug *debugger);
XXDEBUG_API int xxdebug_has_exited(const xxdebug *debugger);
/* Optional native Linux monitoring. Takes effect on the next resume. */
/* Native Linux heap tracking. The observer runs on the stopped owner
 * thread, may update watchpoints, and returns zero on failure. Clear it
 * before releasing user storage. Internal stops never consume user hits. */
typedef int (*xxdebug_heap_observer)(void *user, xxdebug *d, uint32_t id, uint64_t tid);
XXDEBUG_API void xxdebug_set_heap_observer(xxdebug *d, xxdebug_heap_observer observer, void *user);
XXDEBUG_API xxdebug_status xxdebug_remove_heap_stop(xxdebug *d, uint32_t id);
XXDEBUG_API xxdebug_status xxdebug_heap_stop(xxdebug *d, uint64_t address, uint32_t pointer_width, uint32_t *id);

XXDEBUG_API void xxdebug_set_linux_events(xxdebug *debugger, int forks, int modules, int exits);
/* Enumerate the current Linux shared images without changing the event baseline.
 * Paths are borrowed for the callback. Returns zero if the scan failed. */
typedef void (*xxdebug_image_fn)(void *user, const char *path, uint64_t base, uint64_t end);
XXDEBUG_API int xxdebug_visit_linux_images(xxdebug *debugger, xxdebug_image_fn visit, void *user);
/* Includes the main ELF. End is exclusive and includes file-backed data. */
XXDEBUG_API int xxdebug_visit_linux_modules(xxdebug *debugger, xxdebug_image_fn visit, void *user);
/* As above, also reports the first executable mapping for code navigation.
 * A recognized data-only ELF shared object has code == 0. */
typedef void (*xxdebug_module_fn)(void *user, const char *path, uint64_t base, uint64_t end, uint64_t code);
XXDEBUG_API int xxdebug_visit_linux_modules_ex(xxdebug *debugger, xxdebug_module_fn visit, void *user);
/* Guest ELF image spans, excluding the emulator's stack and scratch arena. */
XXDEBUG_API int xxdebug_visit_emulated_elf_modules(xxdebug *debugger, xxdebug_module_fn visit, void *user);
XXDEBUG_API int xxdebug_visit_emulated_pe_modules(xxdebug *debugger, xxdebug_module_fn visit, void *user);
/* The load identifier is zero for the primary image and stable for the
 * lifetime of each DLL mapping, including repeated LoadLibrary references. */
typedef void (*xxdebug_pe_module_ex_fn)(void *user, const char *path, uint64_t base, uint64_t end, uint64_t code, uint32_t load_id);
XXDEBUG_API int xxdebug_visit_emulated_pe_modules_ex(xxdebug *debugger, xxdebug_pe_module_ex_fn visit, void *user);
/* Verified return PC and minimum post-return SP for the active TLS
 * callback or DllMain. Returns zero outside a loader callback. */
XXDEBUG_API int xxdebug_emulated_pe_callback_return(xxdebug *debugger, uint64_t *pc, uint64_t *sp);
XXDEBUG_API uint64_t xxdebug_pid(const xxdebug *debugger);
/* Thread of the last reported event. */
XXDEBUG_API uint64_t xxdebug_current_thread(const xxdebug *debugger);
XXDEBUG_API xxdebug_status xxdebug_list_threads(xxdebug *debugger, uint64_t *tids, size_t capacity, size_t *count);

/* Memory. Reads hide debugger-inserted traps; writes keep them in place.
 * query_memory is optional and reports the region containing an address. */
XXDEBUG_API xxdebug_status xxdebug_query_memory(xxdebug *debugger, uint64_t address, xxdebug_memory_info *info);
XXDEBUG_API xxdebug_status xxdebug_read_memory(xxdebug *debugger, uint64_t address, void *buffer, size_t size, size_t *done);
XXDEBUG_API xxdebug_status xxdebug_write_memory(xxdebug *debugger, uint64_t address, const void *buffer, size_t size, size_t *done);

/* Registers. tid 0 means the current thread. The architecture-specific
 * accessor returns XXDEBUG_E_UNSUPPORTED for a different architecture. */
/* Read x87 and SSE state for a stopped thread in little-endian FXSAVE
 * layout. Optional, independent of the writable general register file. */
XXDEBUG_API xxdebug_status xxdebug_get_x86_fxsave(xxdebug *debugger, uint64_t tid, uint8_t bytes[512]);
XXDEBUG_API xxdebug_status xxdebug_get_regs(xxdebug *debugger, uint64_t tid, xxdebug_x86_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_regs(xxdebug *debugger, uint64_t tid, const xxdebug_x86_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_arm64_regs(xxdebug *debugger, uint64_t tid, xxdebug_arm64_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_arm64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_arm64_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_arm32_regs(xxdebug *debugger, uint64_t tid, xxdebug_arm32_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_arm32_regs(xxdebug *debugger, uint64_t tid, const xxdebug_arm32_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_mips_regs(xxdebug *debugger, uint64_t tid, xxdebug_mips_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_mips_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mips_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_mips64_regs(xxdebug *debugger, uint64_t tid, xxdebug_mips64_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_mips64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mips64_regs *regs);
/* Exclusive end of the emulated range containing address, or zero when
 * unknown. For managed code the range is limited to the current method. */
XXDEBUG_API uint64_t xxdebug_emulated_range_end(xxdebug *debugger, uint64_t address, int code);
/* Exclude [start, end) from written-page execution stops. At most 256 ranges
 * may be retained; an empty range is ignored. Only the built-in emulator
 * supports this operation. Other backends return XXDEBUG_E_UNSUPPORTED. */
XXDEBUG_API xxdebug_status xxdebug_set_written_skip(xxdebug *debugger, uint64_t start, uint64_t end);
/* Clear all recorded guest writes while keeping written-page breakpoints and
 * skip ranges installed. Only the built-in emulator supports this operation. */
XXDEBUG_API xxdebug_status xxdebug_reset_written_pages(xxdebug *debugger);

/* Set a hard guest-instruction budget before launching the built-in emulator.
 * Zero disables the limit. Other backends return XXDEBUG_E_UNSUPPORTED. */
XXDEBUG_API xxdebug_status xxdebug_set_instruction_limit(xxdebug *debugger, uint64_t limit);

/* Exclusive end of a known zero-based emulated address space. Zero means
 * no bound is known. A nonzero value does not guarantee read permissions. */
XXDEBUG_API uint64_t xxdebug_flat_memory_size(const xxdebug *debugger);

XXDEBUG_API xxdebug_status xxdebug_get_m68k_regs(xxdebug *debugger, uint64_t tid, xxdebug_m68k_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_m68k_regs(xxdebug *debugger, uint64_t tid, const xxdebug_m68k_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_z80_regs(xxdebug *debugger, uint64_t tid, xxdebug_z80_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_z80_regs(xxdebug *debugger, uint64_t tid, const xxdebug_z80_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_sparc_regs(xxdebug *debugger, uint64_t tid, xxdebug_sparc_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_riscv_regs(xxdebug *debugger, uint64_t tid, xxdebug_riscv_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_riscv_regs(xxdebug *debugger, uint64_t tid, const xxdebug_riscv_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_ppc_regs(xxdebug *debugger, uint64_t tid, xxdebug_ppc_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_ppc_regs(xxdebug *debugger, uint64_t tid, const xxdebug_ppc_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_ia64_regs(xxdebug *debugger, uint64_t tid, xxdebug_ia64_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_ia64_regs(xxdebug *debugger, uint64_t tid, const xxdebug_ia64_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_spu_regs(xxdebug *debugger, uint64_t tid, xxdebug_spu_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_spu_regs(xxdebug *debugger, uint64_t tid, const xxdebug_spu_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_mos6502_regs(xxdebug *debugger, uint64_t tid, xxdebug_mos6502_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_mos6502_regs(xxdebug *debugger, uint64_t tid, const xxdebug_mos6502_regs *regs);
/* The CIL virtual image starts at 0x10000 and uses PE file offsets.
 * A synthetic stack contains the PC of each frame, youngest first.
 * Evaluation slots use bottom-based indices. BYREF has no exposed address. */
typedef struct xxdebug_cil_frame {
    uint32_t pc, sp, method_base, code_size, token;
    unsigned pointer_size, stack_words;
    size_t arguments, locals, values;
} xxdebug_cil_frame;
typedef enum xxdebug_cil_slot {
    XXDEBUG_CIL_ARGUMENT, XXDEBUG_CIL_LOCAL, XXDEBUG_CIL_STACK
} xxdebug_cil_slot;
typedef enum xxdebug_cil_kind {
    XXDEBUG_CIL_VOID, XXDEBUG_CIL_I4, XXDEBUG_CIL_I8, XXDEBUG_CIL_F, XXDEBUG_CIL_OBJECT, XXDEBUG_CIL_NATIVE, XXDEBUG_CIL_BYREF
} xxdebug_cil_kind;
typedef struct xxdebug_cil_value {
    uint64_t bits;
    xxdebug_cil_kind kind;
} xxdebug_cil_value;

/* The callback receives borrowed function names, returning zero to stop
 * enumeration. NOT_FOUND indicates no constructor, even if exports exist.
 * For a standalone ELF library, --export=NAME as the first argument selects
 * a function after initialization and is stripped from the guest argv. */
typedef int (*xxdebug_elf_function_fn)(void *context, const char *name, uint64_t address);
XXDEBUG_API xxdebug_status xxdebug_probe_elf_functions(const char *path, xxdebug_format format, uint64_t *entry,
                                                       xxdebug_elf_function_fn visit, void *context);

/* As above, but also accept a loadable executable when executable is supplied.
 * For executables return its initial PC and set *executable to one. */
XXDEBUG_API xxdebug_status xxdebug_probe_elf_image(const char *path, xxdebug_format format, uint64_t *entry,
                                                   xxdebug_elf_function_fn visit, void *context, int *executable);

/* Validate a primary ELF shared object without executing guest code.
 * The first initializer retains the Thumb tag. NOT_FOUND means no initializer. */
XXDEBUG_API xxdebug_status xxdebug_probe_elf_initializer(const char *path, xxdebug_format format, uint64_t *entry);

XXDEBUG_API xxdebug_status xxdebug_probe_cil(const char *path, unsigned *pointer_size);
XXDEBUG_API uint64_t xxdebug_cil_range_end(xxdebug *debugger, uint64_t address, int code);
XXDEBUG_API xxdebug_status xxdebug_get_cil_frame(xxdebug *debugger, size_t depth, xxdebug_cil_frame *frame);
XXDEBUG_API xxdebug_status xxdebug_read_cil_value(xxdebug *debugger, size_t depth, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value *value);
XXDEBUG_API xxdebug_status xxdebug_write_cil_value(xxdebug *debugger, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value value);

/* Dalvik addresses are byte offsets in the mapped DEX members. The virtual
 * stack contains one little-endian instruction address per live frame,
 * current first. Read a window of vN words starting at first, clipped to
 * register_count. Pass NULL and zero capacity to query frame metadata. */
typedef struct xxdebug_dex_frame {
    uint32_t pc, sp, method_base, code_size, image_base, image_size;
    uint16_t register_count, stack_words;
} xxdebug_dex_frame;

/* Validate a Dalvik container and locate its default entry without running
 * any guest code. NOT_FOUND indicates that an explicit selector is needed. */
XXDEBUG_API xxdebug_status xxdebug_probe_dex(const char *path, xxdebug_format format);
/* Exclusive boundary for an instruction stream or a readable image/stack.
 * Returns zero when the address has no known Dalvik range. */
XXDEBUG_API uint64_t xxdebug_dex_range_end(xxdebug *debugger, uint64_t address, int code);
XXDEBUG_API xxdebug_status xxdebug_get_dex_frame(xxdebug *debugger, size_t depth, xxdebug_dex_frame *frame, size_t first,
                                                uint32_t *words, size_t capacity);
/* Optional input_words counts incoming argument words at the end of the
 * frame, including the receiver and both halves of wide parameters. */
XXDEBUG_API xxdebug_status xxdebug_get_dex_frame_ex(xxdebug *debugger, size_t depth, xxdebug_dex_frame *frame, size_t first, uint32_t *words, size_t capacity, uint16_t *input_words);
XXDEBUG_API xxdebug_status xxdebug_set_dex_register(xxdebug *debugger, size_t index, uint32_t word);

XXDEBUG_API xxdebug_status xxdebug_get_m680x_regs(xxdebug *debugger, uint64_t tid, xxdebug_m680x_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_set_m680x_regs(xxdebug *debugger, uint64_t tid, const xxdebug_m680x_regs *regs);
XXDEBUG_API xxdebug_status xxdebug_get_mode(xxdebug *debugger, uint64_t tid, xxdebug_mode *mode);

/* Breakpoints. Callable while the target is stopped; x86 native/emulator
 * backends also accept them before launch and arm them on process creation.
 * macOS ARM64 requires a stopped process with a known address space.
 * Native x86 backends insert INT3 for XXDEBUG_BP_SOFTWARE and use DR0-DR3 for
 * HW execute/write/read-write (execute: size 1; data: size 1/2/4, plus 8 in
 * x86-64, naturally aligned). Native x86 read-only is unsupported. Native ARM64
 * uses 4-byte BRK; execute addresses are 4-byte aligned and size 1 (default)
 * or 4 is accepted. Its hardware breakpoints/watchpoints currently return
 * XXDEBUG_E_UNSUPPORTED. HIDDEN requires both OWN_BREAKPOINTS and
 * HIDDEN_BREAKPOINTS capabilities, and hidden data types additionally require
 * HIDDEN_DATA_BREAKPOINTS, including when creating them disabled;
 * unsupported creation leaves the breakpoint table and next id unchanged.
 * The emulator implements every type with external address/access checks,
 * without touching guest code or debug registers. Hidden execution checks
 * stop before the instruction and use the normal id/hit/enable/temp rules.
 * Emulator data checks accept sizes 1/2/4/8 with no alignment restriction,
 * exclude instruction fetches and debugger reads/writes, and report the
 * actual guest access address/size/direction after the instruction completes.
 * After an exec (MODULE_LOADED with is_exec), software and all hidden breakpoints
 * are kept in the public table but disabled. */
/* Query support without changing the target or breakpoint table. tid 0 uses
 * the current thread. Unsupported type/backend combinations return
 * UNSUPPORTED; unknown type values return INVALID_ARGUMENT. Output is zero
 * on failure. Before a native target's mode is known, data size 8 is excluded.
 * Execute size 0 remains a creation alias for size 1; only concrete supported
 * sizes appear in this result. ARM64 software execution also accepts size 4;
 * its instruction addresses must meet the backend's four-byte alignment. */
XXDEBUG_API xxdebug_status xxdebug_get_breakpoint_support(xxdebug *debugger, uint64_t tid, xxdebug_bp_type type, xxdebug_bp_support *support);
XXDEBUG_API xxdebug_status xxdebug_set_breakpoint(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags, uint32_t *id);
/* Policies stop on every hit. One-shot deletes after the first, Count after
 * the Nth, and Always is unlimited. Disabled periods and re-enabling do not
 * reset the hit counter; the core's retained records keep their policies
 * across relaunches. hit_count saturates at UINT64_MAX. The legacy setter
 * chooses One-shot for TEMPORARY and Always otherwise.
 * Explicit policy is required. Always/One-shot normalize count to 0/1;
 * Count requires a nonzero count. TEMPORARY conflicts with Always/Count;
 * One-shot sets TEMPORARY automatically. Invalid policy changes no state. */
XXDEBUG_API xxdebug_status xxdebug_set_breakpoint_with_policy(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags,
                                                              const xxdebug_bp_policy *policy, uint32_t *id);
/* Internal entry-point records are not exposed; output is zero on failure. */
XXDEBUG_API xxdebug_status xxdebug_get_breakpoint_policy(const xxdebug *debugger, uint32_t id, xxdebug_bp_policy *policy);
/* Seed a newly restored user point on a stopped target. Never reset a live
 * counter or resurrect a point whose hit policy has already expired. */
XXDEBUG_API xxdebug_status xxdebug_restore_breakpoint_hits(xxdebug *debugger, uint32_t id, uint64_t hits);
/* Explicit x86 encodings are available only on core-managed native x86
 * backends. DEFAULT preserves the backend's existing behavior. The mask
 * contains 1u << encoding; unsupported explicit choices never fall back.
 * Software execute size remains 1; encoding determines the private patch
 * width. DEFAULT retains the legacy ARM64 size-4 alias. Nonsoftware types
 * accept DEFAULT only. Identical patches at the same address may coexist;
 * conflicting or partially overlapping software ranges reject even when
 * disabled. Existing setters select DEFAULT. Query outputs are zero on
 * failure. Two-byte patches require a stopped, readable original instruction
 * of at least two bytes, including disabled creation and later enabling.
 * Writes touching an active patch must preserve this instruction boundary.
 * Explicit choices require SOFTWARE_ENCODINGS and verified event origins;
 * legacy backends retain DEFAULT only. A failed patch rollback blocks resume
 * until the recovery record is successfully removed. If patching and its
 * rollback both fail, creation returns an error
 * but retains a visible recovery record and returns its id; retry removal
 * while stopped to restore the saved bytes before resuming the target. */
XXDEBUG_API xxdebug_status xxdebug_get_software_breakpoint_encodings(xxdebug *debugger, uint64_t tid, uint32_t *mask);
XXDEBUG_API xxdebug_status xxdebug_set_breakpoint_ex(xxdebug *debugger, xxdebug_bp_type type, uint64_t address, uint32_t size, xxdebug_bp_flags flags,
                                                     const xxdebug_bp_policy *policy, xxdebug_sw_encoding encoding, uint32_t *id);
XXDEBUG_API xxdebug_status xxdebug_get_breakpoint_encoding(const xxdebug *debugger, uint32_t id, xxdebug_sw_encoding *encoding);
/* Replace a stopped target's breakpoint in place, keeping its ID, hit count and enabled state. */
XXDEBUG_API xxdebug_status xxdebug_edit_breakpoint(xxdebug *debugger, uint32_t id, xxdebug_bp_type type, uint64_t address, uint32_t size,
                                                   const xxdebug_bp_policy *policy, xxdebug_sw_encoding encoding);
/* Empty conditions match every hit. Validation never accesses the target. */
#define XXDEBUG_CONDITION_SIZE 256
#define XXDEBUG_LOG_TEMPLATE_SIZE 256
#define XXDEBUG_LOG_LINE_SIZE 2048
/* A nonempty template logs matching hits and resumes. The synchronous sink
 * must copy the borrowed message and must not re-enter the debugger. */
typedef void (*xxdebug_log_sink)(void *user, uint32_t id, const char *message);
XXDEBUG_API void xxdebug_set_log_sink(xxdebug *debugger, xxdebug_log_sink sink, void *user);
XXDEBUG_API xxdebug_status xxdebug_validate_log_template(const char *text, size_t *error_offset);
XXDEBUG_API xxdebug_status xxdebug_set_breakpoint_log(xxdebug *debugger, uint32_t id, const char *text);
XXDEBUG_API const char *xxdebug_get_breakpoint_log(const xxdebug *debugger, uint32_t id);
XXDEBUG_API xxdebug_status xxdebug_validate_condition(const char *text, size_t *error_offset);
XXDEBUG_API xxdebug_status xxdebug_set_breakpoint_condition(xxdebug *debugger, uint32_t id, const char *text);
XXDEBUG_API const char *xxdebug_get_breakpoint_condition(const xxdebug *debugger, uint32_t id);
XXDEBUG_API const char *xxdebug_condition_error(const xxdebug *debugger);
XXDEBUG_API xxdebug_status xxdebug_remove_breakpoint(xxdebug *debugger, uint32_t id);
XXDEBUG_API xxdebug_status xxdebug_enable_breakpoint(xxdebug *debugger, uint32_t id, int enabled);
XXDEBUG_API xxdebug_status xxdebug_get_breakpoint(const xxdebug *debugger, uint32_t id, xxdebug_breakpoint *breakpoint);
/* Native Linux: a file-backed software trap vanished or its mapping changed.
 * The record remains disabled until explicitly rearmed or removed. */
XXDEBUG_API int xxdebug_breakpoint_patch_lost(const xxdebug *debugger, uint32_t id);
/* Fills up to capacity entries and reports the total count. */
XXDEBUG_API xxdebug_status xxdebug_list_breakpoints(const xxdebug *debugger, xxdebug_breakpoint *breakpoints, size_t capacity, size_t *count);

typedef enum xxdebug_x86_profile {
    XXDEBUG_X86_GENERIC, XXDEBUG_X86_INTEL, XXDEBUG_X86_AMD, XXDEBUG_X86_SKYLAKE, XXDEBUG_X86_ZEN4
} xxdebug_x86_profile;

/* Display only. Does not change stepping or emulator instruction support. */
XXDEBUG_API xxdebug_status xxdebug_set_x86_disassembly(xxdebug *debugger, xxdebug_x86_profile profile, int att_syntax);

/* Disassemble one instruction (x86 Intel/AT&T or ARM canonical syntax, including
 * ARM64e pointer authentication). mode 0 uses the current thread's mode.
 * Returns the instruction length in *length. For IA-64 this is the distance
 * to the next logical slot address. The physical bundle is always 16 bytes. */
XXDEBUG_API xxdebug_status xxdebug_disassemble(xxdebug *debugger, uint64_t address, xxdebug_mode mode, char *text, size_t text_size, uint32_t *length);

/*
 * Search target memory for a byte signature and report the first match in
 * *found_address. The signature is hex, optionally spaced, with nibble
 * wildcards: "48 8B ?? C3", "488B??C3", or a nibble mask like "4?". The scan
 * reads the target in windows and anchors on the signature's longest fixed
 * run using xxfclib's SIMD byte search, verifying the mask at each candidate;
 * unreadable regions are skipped. size is required (nonzero). Returns
 * XXDEBUG_E_NOT_FOUND when the signature does not occur.
 */
XXDEBUG_API xxdebug_status xxdebug_find_signature(xxdebug *debugger, uint64_t start, uint64_t size, const char *signature, uint64_t *found_address);

/* Emulator helpers (XXDEBUG_CAP_INPUT / symbol lookup). */
XXDEBUG_API xxdebug_status xxdebug_send_input(xxdebug *debugger, const void *bytes, size_t size);
/* Ordinary PostMessage input to a stopped Windows emulator window, owned by
 * its current guest thread. Native backends return UNSUPPORTED. */
XXDEBUG_API xxdebug_status xxdebug_windows_post_message(xxdebug *debugger, uint64_t window, uint32_t message, uint64_t wparam, uint64_t lparam);
XXDEBUG_API const char *xxdebug_symbol_name(xxdebug *debugger, uint64_t address);
/* Retain module!function qualification when supplied by the backend. */
XXDEBUG_API const char *xxdebug_symbol_qualified_name(xxdebug *debugger, uint64_t address);

/* Host CPU flags are advertised capabilities, not a VM readiness test.
 * Linux device checks use stat/access only. No target is required. */
typedef struct xxdebug_host_info {
    char vendor[13], brand[49];
    int vmx, svm, kvm_device, kvm_access;
} xxdebug_host_info;
XXDEBUG_API void xxdebug_get_host_info(xxdebug_host_info *info);

/* Strings and diagnostics. */
XXDEBUG_API const char *xxdebug_status_string(xxdebug_status status);
XXDEBUG_API const char *xxdebug_event_name(xxdebug_event_kind kind);
XXDEBUG_API const char *xxdebug_exception_name(xxdebug_exception code);
/* Last OS error (errno / GetLastError) recorded for XXDEBUG_E_OS. */
XXDEBUG_API uint32_t xxdebug_os_error(const xxdebug *debugger);
/* Linux errno description for immediate display. NULL if unavailable.
 * Copy before calling other library routines or crossing threads. */
XXDEBUG_API const char *xxdebug_os_error_text(const xxdebug *debugger);

/* For backend implementations: record an OS error on the owner. */
XXDEBUG_API void xxdebug_backend_set_os_error(xxdebug *owner, uint32_t code);

#ifdef __cplusplus
}
#endif

#endif
