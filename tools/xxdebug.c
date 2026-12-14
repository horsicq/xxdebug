/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxdebug - a small command-line debugger on top of the xxdebug interface.
 *
 *   xxdebug [options] program [args...]
 *
 * Options:
 *   --emul              use the xxemul backend (default when no native one)
 *   --native            use the host backend (Windows, Linux or macOS)
 *   --format F          emulator format: com, mz, pe32, pe64, elf32, elf64
 *   --entry             stop at the program entry point
 *   --capture           emulator: report guest output as events
 *   --attach PID        attach to a running process (native)
 *   -x "cmd; cmd"       run commands in batch mode (then quit)
 *
 * Type "help" at the prompt for the command list.
 */
#include <xxdebug/xxdebug.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <windows.h>
#endif

static xxdebug *g_debugger;
static int g_stop_on_modules;

static const char *const g_reg_names64[XXDEBUG_X86_GPR_COUNT] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};
static const char *const g_reg_names32[8] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"
};
static const char *const g_reg_names16[8] = {
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di"
};
static const char *const g_seg_names[XXDEBUG_X86_SEG_COUNT] = {
    "es", "cs", "ss", "ds", "fs", "gs"
};

#if defined(_WIN32)
static BOOL WINAPI on_console_ctrl(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        if (g_debugger != NULL && xxdebug_is_running(g_debugger)) {
            xxdebug_break(g_debugger);
            return TRUE;
        }
    }
    return FALSE;
}
#else
static void on_sigint(int sig)
{
    (void)sig;
    if (g_debugger != NULL && xxdebug_is_running(g_debugger))
        xxdebug_break(g_debugger);
}
#endif

/* ------------------------------------------------------------------------ */

static unsigned mode_width(xxdebug_mode mode)
{
    return mode == XXDEBUG_MODE_X86_64 ? 16u
        : mode == XXDEBUG_MODE_X86_16 ? 4u : 8u;
}

static int current_is_arm64(void)
{
    xxdebug_mode mode = XXDEBUG_MODE_UNKNOWN;
    return xxdebug_get_mode(g_debugger, 0, &mode) == XXDEBUG_OK &&
        (mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM64E);
}

static const char *mode_name(xxdebug_mode mode)
{
    switch (mode) {
    case XXDEBUG_MODE_ARM64: return "arm64";
    case XXDEBUG_MODE_ARM64E: return "arm64e";
    case XXDEBUG_MODE_X86_16: return "x86-16";
    case XXDEBUG_MODE_X86_32: return "x86-32";
    case XXDEBUG_MODE_X86_64: return "x86-64";
    default: return "unknown";
    }
}

static int arm64_reg_index(const char *name)
{
    char *end;
    unsigned long index;
    if (name == NULL) return -1;
    if (!strcmp(name, "fp")) return 29;
    if (!strcmp(name, "lr")) return 30;
    if (!strcmp(name, "sp")) return 31;
    if (!strcmp(name, "pc")) return 32;
    if (!strcmp(name, "cpsr")) return 33;
    if (!strcmp(name, "fpsr")) return 34;
    if (!strcmp(name, "fpcr")) return 35;
    if (name[0] != 'x' || !isdigit((unsigned char)name[1])) return -1;
    index = strtoul(name + 1, &end, 10);
    return *end == '\0' && index <= 30 ? (int)index : -1;
}

static void print_location(uint64_t address)
{
    char text[128];
    uint32_t length = 0;
    const char *symbol = xxdebug_symbol_name(g_debugger, address);

    if (xxdebug_disassemble(g_debugger, address, 0, text, sizeof(text),
            &length) == XXDEBUG_OK) {
        printf("  %016" PRIx64 "  %s", address, text);
    } else {
        printf("  %016" PRIx64 "  ??", address);
    }
    if (symbol != NULL) printf("    ; %s", symbol);
    printf("\n");
}

static uint64_t current_ip(void)
{
    xxdebug_x86_regs regs;
    if (current_is_arm64()) {
        xxdebug_arm64_regs arm;
        return xxdebug_get_arm64_regs(g_debugger, 0, &arm) == XXDEBUG_OK ? arm.pc : 0;
    }
    if (xxdebug_get_regs(g_debugger, 0, &regs) != XXDEBUG_OK) return 0;
    return regs.pc;
}

/* Prints the event; returns 1 when the CLI should stop and prompt. */
static int report_event(const xxdebug_event *event)
{
    switch (event->kind) {
    case XXDEBUG_EVENT_PROCESS_CREATED:
        printf("[process %" PRIu64 " created] %s base=0x%" PRIx64
            " entry=0x%" PRIx64 " mode=%s\n", event->pid,
            event->u.module.path != NULL ? event->u.module.path : "",
            event->u.module.base, event->u.module.entry,
            mode_name(event->u.module.mode));
        return 1;
    case XXDEBUG_EVENT_PROCESS_EXITED:
        printf("[process exited] code=%" PRId64 "%s\n",
            event->u.exit.exit_code,
            event->u.exit.signaled ? " (signal)" : "");
        return 1;
    case XXDEBUG_EVENT_THREAD_CREATED:
        printf("[thread %" PRIu64 " created] start=0x%" PRIx64 "\n",
            event->tid, event->u.thread.start_address);
        return g_stop_on_modules;
    case XXDEBUG_EVENT_THREAD_EXITED:
        printf("[thread %" PRIu64 " exited] code=%" PRId64 "\n",
            event->tid, event->u.exit.exit_code);
        return g_stop_on_modules;
    case XXDEBUG_EVENT_MODULE_LOADED:
        printf("[module loaded%s] 0x%" PRIx64 " %s\n",
            event->u.module.is_exec ? " (exec)" : "",
            event->u.module.base,
            event->u.module.path != NULL ? event->u.module.path : "");
        return g_stop_on_modules || event->u.module.is_exec;
    case XXDEBUG_EVENT_MODULE_UNLOADED:
        printf("[module unloaded] 0x%" PRIx64 " %s\n", event->u.module.base,
            event->u.module.path != NULL ? event->u.module.path : "");
        return g_stop_on_modules;
    case XXDEBUG_EVENT_ENTRY_POINT:
        printf("[entry point] thread %" PRIu64 "\n", event->tid);
        print_location(event->address);
        return 1;
    case XXDEBUG_EVENT_BREAKPOINT:
        if (event->u.breakpoint.id != 0)
            printf("[breakpoint #%u] thread %" PRIu64 "\n",
                event->u.breakpoint.id, event->tid);
        else
            printf("[target breakpoint] thread %" PRIu64 " at 0x%" PRIx64 "\n",
                event->tid, event->address);
        print_location(current_ip());
        return 1;
    case XXDEBUG_EVENT_SINGLE_STEP:
        print_location(current_ip());
        return 1;
    case XXDEBUG_EVENT_WATCHPOINT:
        printf("[watchpoint #%u] %s 0x%" PRIx64 " (%u bytes) by 0x%" PRIx64
            "\n", event->u.breakpoint.id,
            event->u.breakpoint.is_write ? "write" : "access",
            event->u.breakpoint.data_address, event->u.breakpoint.data_size,
            event->address);
        print_location(current_ip());
        return 1;
    case XXDEBUG_EVENT_EXCEPTION:
        printf("[exception] %s (0x%x) at 0x%" PRIx64 "%s",
            xxdebug_exception_name(event->u.exception.code),
            event->u.exception.os_code, event->address,
            event->u.exception.first_chance ? " first-chance" : "");
        if (event->u.exception.code == XXDEBUG_EXC_ACCESS_VIOLATION)
            printf(" %s 0x%" PRIx64,
                event->u.exception.is_write ? "writing" : "reading",
                event->u.exception.fault_address);
        printf("\n");
        print_location(event->address);
        return 1;
    case XXDEBUG_EVENT_OUTPUT:
        if (event->u.output.stream == 0) printf("[debug] ");
        fwrite(event->u.output.text, 1, event->u.output.size, stdout);
        if (event->u.output.stream == 0) printf("\n");
        fflush(stdout);
        return 0;
    case XXDEBUG_EVENT_BREAK_IN:
        printf("[break] thread %" PRIu64 "\n", event->tid);
        print_location(current_ip());
        return 1;
    case XXDEBUG_EVENT_INPUT_REQUIRED:
        printf("[input required] use: input TEXT\n");
        return 1;
    default:
        printf("[%s]\n", xxdebug_event_name(event->kind));
        return 1;
    }
}

/* Wait for events until one needs the user. */
static void wait_stop(void)
{
    xxdebug_event event;
    xxdebug_status status;

    for (;;) {
        status = xxdebug_wait_event(g_debugger, &event, XXDEBUG_INFINITE);
        if (status != XXDEBUG_OK) {
            printf("wait: %s\n", xxdebug_status_string(status));
            return;
        }
        fflush(stdout);
        if (report_event(&event)) return;
        status = xxdebug_continue(g_debugger, 0);
        if (status != XXDEBUG_OK) {
            printf("continue: %s\n", xxdebug_status_string(status));
            return;
        }
    }
}

/* ------------------------------------------------------------------------ */

static int reg_index(const char *name, int *is_ip, int *is_flags, int *seg)
{
    int i;

    *is_ip = *is_flags = 0;
    *seg = -1;
    if (!strcmp(name, "pc")) { *is_ip = 2; return -1; }
    if (!strcmp(name, "rip") || !strcmp(name, "eip") || !strcmp(name, "ip"))
        { *is_ip = 1; return -1; }
    if (!strcmp(name, "rflags") || !strcmp(name, "eflags")
        || !strcmp(name, "flags")) { *is_flags = 1; return -1; }
    for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i)
        if (!strcmp(name, g_reg_names64[i])) return i;
    for (i = 0; i < 8; ++i)
        if (!strcmp(name, g_reg_names32[i]) || !strcmp(name, g_reg_names16[i]))
            return i;
    for (i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i)
        if (!strcmp(name, g_seg_names[i])) { *seg = i; return -1; }
    return -2;
}

static int parse_value(const char *text, uint64_t *value);

static int parse_number(const char *text, int base, uint64_t *value)
{
    char *end;
    uintmax_t parsed;

    errno = 0;
    parsed = strtoumax(text, &end, base);
    if (end == text || *end != '\0' || errno == ERANGE || parsed > UINT64_MAX)
        return 0;
    *value = (uint64_t)parsed;
    return 1;
}

/* SEG:OFF -> linear address; SEG is a segment register (its current base)
 * or a real-mode paragraph number. */
static int parse_far(const char *text, uint64_t *value)
{
    char left[32];
    const char *colon = strchr(text, ':');
    size_t length;
    int is_ip, is_flags, seg;
    uint64_t offset;
    xxdebug_x86_regs regs;

    length = (size_t)(colon - text);
    if (length == 0 || length >= sizeof(left)) return 0;
    memcpy(left, text, length);
    left[length] = '\0';
    if (!parse_value(colon + 1, &offset)) return 0;
    reg_index(left, &is_ip, &is_flags, &seg);
    if (seg >= 0) {
        if (xxdebug_get_regs(g_debugger, 0, &regs) != XXDEBUG_OK) return 0;
        if (regs.seg_base[seg] > UINT64_MAX - offset) return 0;
        *value = regs.seg_base[seg] + offset;
        return 1;
    }
    if (!parse_value(left, value) || *value > (UINT64_MAX - offset) / 16u) return 0;
    *value = *value * 16u + offset;
    return 1;
}

/* number (hex with 0x, decimal or bare hex), register name, or SEG:OFF */
static int parse_value(const char *text, uint64_t *value)
{
    int is_ip, is_flags, seg, index;
    xxdebug_x86_regs regs;

    if (text == NULL || *text == '\0') return 0;
    if (text[0] == '$') ++text;
    if (current_is_arm64()) {
        xxdebug_arm64_regs arm;
        index = arm64_reg_index(text);
        if (index >= 0) {
            if (xxdebug_get_arm64_regs(g_debugger, 0, &arm) != XXDEBUG_OK) return 0;
            *value = index < 31 ? arm.x[index] : index == 31 ? arm.sp :
                index == 32 ? arm.pc : index == 33 ? arm.cpsr :
                index == 34 ? arm.fpsr : arm.fpcr;
            return 1;
        }
        if (strchr(text, ':') != NULL) return 0;
    }
    if (strchr(text, ':') != NULL) return parse_far(text, value);
    index = reg_index(text, &is_ip, &is_flags, &seg);
    if (index != -2) {
        if (xxdebug_get_regs(g_debugger, 0, &regs) != XXDEBUG_OK) return 0;
        *value = is_ip == 2 ? regs.pc : is_ip ? regs.ip
            : is_flags ? regs.flags
            : seg >= 0 ? regs.seg[seg] : regs.gpr[index];
        return 1;
    }
    return parse_number(text, 0, value) || parse_number(text, 16, value);
}

static int parse_count(const char *text, uint64_t maximum, uint64_t *value)
{
    const char *number = text[0] == '$' ? text + 1 : text;
    return *number != '-' && parse_value(text, value) && *value <= maximum;
}

static void cmd_regs(void)
{
    xxdebug_x86_regs regs;
    xxdebug_status status;
    int i;
    int count;
    unsigned width;

    if (current_is_arm64()) {
        xxdebug_arm64_regs arm;
        status = xxdebug_get_arm64_regs(g_debugger, 0, &arm);
        if (status != XXDEBUG_OK) {
            printf("regs: %s\n", xxdebug_status_string(status));
            return;
        }
        for (i = 0; i < 31; ++i)
            printf("x%-2d %016" PRIx64 "%s", i, arm.x[i], i % 3 == 2 ? "\n" : "  ");
        printf("\nsp  %016" PRIx64 "  pc  %016" PRIx64
            "  cpsr %08" PRIx32 "\nfpsr %08" PRIx32 "  fpcr %08" PRIx32 "\n",
            arm.sp, arm.pc, arm.cpsr, arm.fpsr, arm.fpcr);
        return;
    }
    status = xxdebug_get_regs(g_debugger, 0, &regs);

    if (status != XXDEBUG_OK) {
        printf("regs: %s\n", xxdebug_status_string(status));
        return;
    }
    width = mode_width(regs.mode);
    count = regs.mode == XXDEBUG_MODE_X86_64 ? 16 : 8;
    for (i = 0; i < count; ++i) {
        const char *name = regs.mode == XXDEBUG_MODE_X86_64 ? g_reg_names64[i]
            : regs.mode == XXDEBUG_MODE_X86_16 ? g_reg_names16[i]
            : g_reg_names32[i];
        printf("%-4s %0*" PRIx64 "%s", name, (int)width, regs.gpr[i],
            (i % 4) == 3 ? "\n" : "  ");
    }
    printf("ip   %0*" PRIx64 "  flags %08" PRIx64 " [%s%s%s%s%s%s%s]\n",
        (int)width, regs.ip, regs.flags,
        regs.flags & XXDEBUG_X86_FLAG_CF ? " CF" : "",
        regs.flags & XXDEBUG_X86_FLAG_ZF ? " ZF" : "",
        regs.flags & XXDEBUG_X86_FLAG_SF ? " SF" : "",
        regs.flags & XXDEBUG_X86_FLAG_OF ? " OF" : "",
        regs.flags & XXDEBUG_X86_FLAG_DF ? " DF" : "",
        regs.flags & XXDEBUG_X86_FLAG_IF ? " IF" : "",
        regs.flags & XXDEBUG_X86_FLAG_TF ? " TF " : " ");
    for (i = 0; i < XXDEBUG_X86_SEG_COUNT; ++i)
        printf("%s %04x  ", g_seg_names[i], regs.seg[i]);
    printf("\n");
    if (regs.pc != regs.ip) printf("pc (linear) %" PRIx64 "\n", regs.pc);
    if (regs.seg_base[XXDEBUG_X86_FS] != 0 || regs.seg_base[XXDEBUG_X86_GS] != 0)
        printf("fs_base %" PRIx64 "  gs_base %" PRIx64 "\n",
            regs.seg_base[XXDEBUG_X86_FS], regs.seg_base[XXDEBUG_X86_GS]);
    if (regs.dr[7] != 0)
        printf("dr0 %" PRIx64 " dr1 %" PRIx64 " dr2 %" PRIx64 " dr3 %" PRIx64
            " dr6 %" PRIx64 " dr7 %" PRIx64 "\n", regs.dr[0], regs.dr[1],
            regs.dr[2], regs.dr[3], regs.dr[6], regs.dr[7]);
}

static void cmd_set(const char *name, const char *value_text)
{
    xxdebug_x86_regs regs;
    uint64_t value;
    int is_ip, is_flags, seg;
    int index = reg_index(name != NULL ? name : "", &is_ip, &is_flags, &seg);
    xxdebug_status status;

    if (current_is_arm64()) {
        xxdebug_arm64_regs arm;
        index = arm64_reg_index(name);
        if (index < 0 || !parse_value(value_text, &value)) {
            printf("usage: set x0..x30|fp|lr|sp|pc|cpsr|fpsr|fpcr VALUE\n");
            return;
        }
        if (index >= 33 && value > UINT32_MAX) {
            printf("set: status/control register value exceeds 32 bits\n");
            return;
        }
        status = xxdebug_get_arm64_regs(g_debugger, 0, &arm);
        if (status == XXDEBUG_OK) {
            if (index < 31) arm.x[index] = value;
            else if (index == 31) arm.sp = value;
            else if (index == 32) arm.pc = value;
            else if (index == 33) arm.cpsr = (uint32_t)value;
            else if (index == 34) arm.fpsr = (uint32_t)value;
            else arm.fpcr = (uint32_t)value;
            status = xxdebug_set_arm64_regs(g_debugger, 0, &arm);
        }
        if (status != XXDEBUG_OK) printf("set: %s\n", xxdebug_status_string(status));
        return;
    }

    if (index == -2 || !parse_value(value_text, &value)) {
        printf("usage: set REG VALUE\n");
        return;
    }
    status = xxdebug_get_regs(g_debugger, 0, &regs);
    if (status == XXDEBUG_OK) {
        if (is_ip == 2) regs.ip += value - regs.pc;
        else if (is_ip) regs.ip = value;
        else if (is_flags) regs.flags = value;
        else if (seg >= 0) regs.seg[seg] = (uint16_t)value;
        else regs.gpr[index] = value;
        status = xxdebug_set_regs(g_debugger, 0, &regs);
    }
    if (status != XXDEBUG_OK) printf("set: %s\n", xxdebug_status_string(status));
}

static void cmd_dump(uint64_t address, uint64_t length)
{
    uint8_t buffer[16];
    uint64_t offset;

    for (offset = 0; offset < length; offset += 16) {
        size_t chunk = length - offset < 16 ? (size_t)(length - offset) : 16;
        size_t got = 0;
        size_t i;
        xxdebug_read_memory(g_debugger, address + offset, buffer, chunk, &got);
        printf("%016" PRIx64 "  ", address + offset);
        for (i = 0; i < 16; ++i) {
            if (i < got) printf("%02x ", buffer[i]);
            else if (i < chunk) printf("?? ");
            else printf("   ");
        }
        printf(" ");
        for (i = 0; i < got; ++i)
            putchar(isprint(buffer[i]) ? buffer[i] : '.');
        printf("\n");
        if (got < chunk) break;
    }
}

static void cmd_disasm(uint64_t address, unsigned count)
{
    unsigned i;
    for (i = 0; i < count; ++i) {
        char text[128];
        uint32_t length = 0;
        const char *symbol;
        if (xxdebug_disassemble(g_debugger, address, 0, text, sizeof(text),
                &length) != XXDEBUG_OK || length == 0) {
            printf("  %016" PRIx64 "  ??\n", address);
            return;
        }
        symbol = xxdebug_symbol_name(g_debugger, address);
        printf("  %016" PRIx64 "  %s%s%s\n", address, text,
            symbol != NULL ? "    ; " : "", symbol != NULL ? symbol : "");
        address += length;
    }
}

static void cmd_breakpoints(void)
{
    xxdebug_breakpoint list[64];
    size_t count = 0;
    size_t i;
    static const char *const types[] = { "?", "sw", "hw-exec", "write",
        "access" };

    xxdebug_list_breakpoints(g_debugger, list, 64, &count);
    if (count == 0) printf("no breakpoints\n");
    for (i = 0; i < count && i < 64; ++i) {
        printf("#%u %-7s 0x%" PRIx64 " size=%u hits=%" PRIu64 "%s%s\n",
            list[i].id, types[list[i].type <= 4 ? list[i].type : 0],
            list[i].address, list[i].size, list[i].hit_count,
            list[i].enabled ? "" : " (disabled)",
            (list[i].flags & XXDEBUG_BPF_TEMPORARY) ? " (temporary)" : "");
    }
}

static void cmd_help(void)
{
    printf(
        "c | continue          run until the next stop\n"
        "s | si [N]            single-step N instructions (default 1)\n"
        "b ADDR                software breakpoint\n"
        "tb ADDR               temporary software breakpoint\n"
        "hb ADDR               hardware execute breakpoint\n"
        "wp ADDR [LEN]         write watchpoint (LEN 1/2/4/8)\n"
        "ap ADDR [LEN]         access watchpoint\n"
        "d ID | en ID | dis ID delete / enable / disable breakpoint\n"
        "bl                    list breakpoints\n"
        "r | regs              show registers\n"
        "set REG VALUE         change a register\n"
        "x ADDR [LEN]          hex dump memory\n"
        "u [ADDR] [N]          disassemble N instructions\n"
        "wm ADDR BYTE...       write bytes\n"
        "threads               list threads\n"
        "sig ADDR LEN 48 8B ?? C3   find a byte signature in a memory range\n"
        "input TEXT            queue keyboard input (emulator)\n"
        "kill                  terminate the target\n"
        "q | quit              quit\n"
        "Values: 0x-hex, decimal, bare hex, register names (rip, eax, x0, sp...),\n"
        "pc (linear instruction address) or SEG:OFF (cs:0x100, 0x814:0).\n");
}

static void check(xxdebug_status status, const char *what)
{
    if (status != XXDEBUG_OK) printf("%s: %s\n", what, xxdebug_status_string(status));
}

/* Returns 0 to quit. */
static int execute(char *line)
{
    enum { max_args = 32 };
    char *argv[max_args];
    int argc = 0;
    char *token = strtok(line, " \t\r\n");
    uint64_t a = 0, b = 0;
    uint32_t id = 0;

    while (token != NULL && argc < max_args) {
        argv[argc++] = token;
        token = strtok(NULL, " \t\r\n");
    }
    if (token != NULL) {
        printf("too many command arguments\n");
        return 1;
    }
    if (argc == 0) return 1;
    if (!strcmp(argv[0], "q") || !strcmp(argv[0], "quit")) return 0;
    if (!strcmp(argv[0], "help") || !strcmp(argv[0], "?")) {
        cmd_help();
        return 1;
    }
    if (xxdebug_has_exited(g_debugger) && strcmp(argv[0], "bl") != 0) {
        printf("the process has exited\n");
        return 1;
    }
    if (!strcmp(argv[0], "c") || !strcmp(argv[0], "continue")
        || !strcmp(argv[0], "g")) {
        xxdebug_status status = xxdebug_continue(g_debugger, 0);
        check(status, "continue");
        if (status == XXDEBUG_OK) wait_stop();
    } else if (!strcmp(argv[0], "s") || !strcmp(argv[0], "si")
               || !strcmp(argv[0], "step")) {
        uint64_t n = 1;
        if (argc > 1 && !parse_count(argv[1], UINT64_MAX, &n)) {
            printf("usage: s [COUNT]\n");
            return 1;
        }
        while (n-- > 0 && !xxdebug_has_exited(g_debugger)) {
            xxdebug_status status = xxdebug_step(g_debugger, 0);
            check(status, "step");
            if (status != XXDEBUG_OK) break;
            wait_stop();
        }
    } else if ((!strcmp(argv[0], "b") || !strcmp(argv[0], "tb")
                || !strcmp(argv[0], "hb")) && argc > 1
               && parse_value(argv[1], &a)) {
        xxdebug_status status = xxdebug_set_breakpoint(g_debugger,
            argv[0][0] == 'h' ? XXDEBUG_BP_HW_EXECUTE : XXDEBUG_BP_SOFTWARE,
            a, 1, argv[0][0] == 't' ? XXDEBUG_BPF_TEMPORARY : 0, &id);
        if (status == XXDEBUG_OK) printf("breakpoint #%u at 0x%" PRIx64 "\n",
            id, a);
        else check(status, "breakpoint");
    } else if ((!strcmp(argv[0], "wp") || !strcmp(argv[0], "ap"))
               && argc > 1 && parse_value(argv[1], &a)) {
        xxdebug_status status;
        b = 1;
        if (argc > 2 && !parse_count(argv[2], UINT32_MAX, &b)) {
            printf("invalid watchpoint length\n");
            return 1;
        }
        status = xxdebug_set_breakpoint(g_debugger,
            argv[0][0] == 'w' ? XXDEBUG_BP_HW_WRITE : XXDEBUG_BP_HW_ACCESS,
            a, (uint32_t)b, 0, &id);
        if (status == XXDEBUG_OK) printf("watchpoint #%u at 0x%" PRIx64 "\n",
            id, a);
        else check(status, "watchpoint");
    } else if (!strcmp(argv[0], "d") || !strcmp(argv[0], "en") || !strcmp(argv[0], "dis")) {
        if (argc < 2 || !parse_count(argv[1], UINT32_MAX, &a)) {
            printf("invalid breakpoint ID\n");
            return 1;
        }
        id = (uint32_t)a;
        if (!strcmp(argv[0], "d"))
            check(xxdebug_remove_breakpoint(g_debugger, id), "delete");
        else {
            int enable = !strcmp(argv[0], "en");
            check(xxdebug_enable_breakpoint(g_debugger, id, enable), enable ? "enable" : "disable");
        }
    } else if (!strcmp(argv[0], "bl")) {
        cmd_breakpoints();
    } else if (!strcmp(argv[0], "r") || !strcmp(argv[0], "regs")) {
        cmd_regs();
    } else if (!strcmp(argv[0], "set") && argc > 2) {
        cmd_set(argv[1], argv[2]);
    } else if (!strcmp(argv[0], "x") && argc > 1 && parse_value(argv[1], &a)) {
        b = 64;
        if (argc > 2 && !parse_count(argv[2], UINT64_MAX, &b)) {
            printf("usage: x ADDR [LEN]\n");
            return 1;
        }
        cmd_dump(a, b);
    } else if (!strcmp(argv[0], "u")) {
        a = current_ip();
        b = 8;
        if ((argc > 1 && !parse_value(argv[1], &a)) ||
            (argc > 2 && !parse_count(argv[2], UINT_MAX, &b))) {
            printf("usage: u [ADDR] [COUNT]\n");
            return 1;
        }
        cmd_disasm(a, (unsigned)b);
    } else if (!strcmp(argv[0], "wm") && argc > 2
               && parse_value(argv[1], &a)) {
        uint8_t bytes[max_args - 2];
        int i;
        size_t done = 0;
        for (i = 2; i < argc; ++i) {
            uint64_t byte;
            if (argv[i][0] == '-' || !parse_number(argv[i], 16, &byte) || byte > UINT8_MAX) {
                printf("invalid byte: %s\n", argv[i]);
                return 1;
            }
            bytes[i - 2] = (uint8_t)byte;
        }
        check(xxdebug_write_memory(g_debugger, a, bytes, (size_t)(argc - 2),
            &done), "write");
    } else if (!strcmp(argv[0], "sig") && argc > 3
               && parse_value(argv[1], &a) && parse_value(argv[2], &b)) {
        /* sig ADDR LEN BYTE... : the bytes after the range are the pattern */
        char joined[512];
        size_t n = 0;
        int j;
        uint64_t hit = 0;
        xxdebug_status status;
        for (j = 3; j < argc; ++j) {
            size_t l = strlen(argv[j]);
            if (n + l + 2 >= sizeof(joined)) break;
            if (n) joined[n++] = ' ';
            memcpy(joined + n, argv[j], l);
            n += l;
        }
        joined[n] = '\0';
        status = xxdebug_find_signature(g_debugger, a, b, joined, &hit);
        if (status == XXDEBUG_OK) printf("found at 0x%" PRIx64 "\n", hit);
        else printf("sig: %s\n", xxdebug_status_string(status));
    } else if (!strcmp(argv[0], "threads")) {
        uint64_t tids[64];
        size_t count = 0;
        size_t i;
        check(xxdebug_list_threads(g_debugger, tids, 64, &count), "threads");
        for (i = 0; i < count && i < 64; ++i)
            printf("%s%" PRIu64 "\n",
                tids[i] == xxdebug_current_thread(g_debugger) ? "* " : "  ",
                tids[i]);
    } else if (!strcmp(argv[0], "input") && argc > 1) {
        char text[512];
        size_t n = 0;
        int i;
        for (i = 1; i < argc && n < sizeof(text) - 2; ++i) {
            size_t len = strlen(argv[i]);
            if (n + len + 2 > sizeof(text)) break;
            if (i > 1) text[n++] = ' ';
            memcpy(text + n, argv[i], len);
            n += len;
        }
        text[n++] = '\r';
        check(xxdebug_send_input(g_debugger, text, n), "input");
    } else if (!strcmp(argv[0], "kill")) {
        check(xxdebug_terminate(g_debugger, 1), "kill");
        wait_stop();
    } else {
        printf("unknown command (try help)\n");
    }
    return 1;
}

static xxdebug_format parse_format(const char *text)
{
    if (!strcmp(text, "com")) return XXDEBUG_FORMAT_COM;
    if (!strcmp(text, "mz")) return XXDEBUG_FORMAT_MZ;
    if (!strcmp(text, "pe32")) return XXDEBUG_FORMAT_PE32;
    if (!strcmp(text, "pe64")) return XXDEBUG_FORMAT_PE64;
    if (!strcmp(text, "elf32")) return XXDEBUG_FORMAT_ELF32;
    if (!strcmp(text, "elf64")) return XXDEBUG_FORMAT_ELF64;
    return XXDEBUG_FORMAT_AUTO;
}

int main(int argc, char **argv)
{
    const xxdebug_backend *backend = NULL;
    xxdebug_launch_options options;
    const char *script = NULL;
    uint64_t attach_pid = 0;
    int use_emul = 0;
    int use_native = 0;
    int i;
    xxdebug_status status;
    char line[1024];

    /* The UCRT rejects setvbuf with size 0 (invalid parameter -> fast-fail);
     * the CLI only needs unbuffered output for its prompts and events. */
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&options, 0, sizeof(options));
    for (i = 1; i < argc && argv[i][0] == '-'; ++i) {
        if (!strcmp(argv[i], "--emul")) use_emul = 1;
        else if (!strcmp(argv[i], "--native")) use_native = 1;
        else if (!strcmp(argv[i], "--entry"))
            options.flags |= XXDEBUG_LAUNCH_BREAK_ON_ENTRY;
        else if (!strcmp(argv[i], "--capture"))
            options.flags |= XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
        else if (!strcmp(argv[i], "--modules")) g_stop_on_modules = 1;
        else if (!strcmp(argv[i], "--format") && i + 1 < argc)
            options.format = parse_format(argv[++i]);
        else if (!strcmp(argv[i], "--attach")) {
            if (++i == argc || !isdigit((unsigned char)argv[i][0]) ||
                !parse_number(argv[i], 0, &attach_pid) || attach_pid == 0) {
                fprintf(stderr, "invalid process ID for --attach\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "-x") && i + 1 < argc) script = argv[++i];
        else if (!strcmp(argv[i], "--")) { ++i; break; }
        else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    if (i >= argc && attach_pid == 0) {
        fprintf(stderr,
            "usage: xxdebug [--emul|--native] [--format F] [--entry] "
            "[--capture] [--modules]\n"
            "              [-x \"cmd; cmd\"] program [args...]\n"
            "       xxdebug --attach PID\n");
        return 2;
    }
    if (use_emul) backend = xxdebug_backend_emul();
    else if (use_native || attach_pid != 0) backend = xxdebug_backend_native();
    else {
        backend = xxdebug_backend_native();
        if (backend == NULL) backend = xxdebug_backend_emul();
    }
    if (backend == NULL) {
        fprintf(stderr, "requested backend is not available on this host\n");
        return 2;
    }
    status = xxdebug_create(backend, NULL, &g_debugger);
    if (status != XXDEBUG_OK) {
        fprintf(stderr, "create: %s\n", xxdebug_status_string(status));
        return 1;
    }
    if (attach_pid != 0) {
        status = xxdebug_attach(g_debugger, attach_pid);
    } else {
        options.path = argv[i];
        options.argc = argc - i;
        options.argv = (const char *const *)(argv + i);
        status = xxdebug_launch(g_debugger, &options);
    }
    if (status != XXDEBUG_OK) {
        fprintf(stderr, "start: %s (os error %u)\n",
            xxdebug_status_string(status), xxdebug_os_error(g_debugger));
        xxdebug_destroy(g_debugger);
        return 1;
    }
    printf("backend: %s\n", backend->name);
#if defined(_WIN32)
    SetConsoleCtrlHandler(on_console_ctrl, TRUE);
#else
    signal(SIGINT, on_sigint);
#endif
    wait_stop();

    if (script != NULL) {
        char *copy = (char *)malloc(strlen(script) + 1);
        char *cursor;
        if (copy == NULL) return 1;
        strcpy(copy, script);
        cursor = copy;
        while (cursor != NULL) {
            char *next = strchr(cursor, ';');
            if (next != NULL) *next++ = '\0';
            printf("(xxdebug) %s\n", cursor);
            if (strlen(cursor) >= sizeof(line))
                printf("command line too long\n");
            else if (!execute(cursor))
                break;
            cursor = next;
        }
        free(copy);
    } else {
        for (;;) {
            printf("(xxdebug) ");
            fflush(stdout);
            if (fgets(line, sizeof(line), stdin) == NULL) break;
            if (strchr(line, '\n') == NULL) {
                int ch = fgetc(stdin);
                if (ch != '\n' && ch != EOF) {
                    do { ch = fgetc(stdin); } while (ch != '\n' && ch != EOF);
                    printf("command line too long\n");
                    continue;
                }
            }
            if (!execute(line)) break;
        }
    }
    xxdebug_destroy(g_debugger);
    return 0;
}
