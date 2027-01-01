/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxdebug tests.
 *
 *   test_xxdebug FIXTURE_DIR [THREADS_EXE SPIN_EXE FAULTS_EXE]
 *
 * Emulator tests run everywhere. Native tests run when the host backend
 * exists and the native target programs are given.
 */
#include <xxdebug/xxdebug.h>

#include "fixtures/fixtures.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <pthread.h>
#  include <signal.h>
#  include <sys/wait.h>
#  include <time.h>
#  include <unistd.h>
#endif
#if defined(__linux__)
#  include <elf.h>
#endif

#define WAIT_MS 20000u

static int g_failures;
static int g_checks;
static const char *g_fixtures;

#define CHECK(cond) do { \
    ++g_checks; \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++g_failures; \
        goto done; \
    } \
} while (0)

#define CHECK_OK(expr) do { \
    xxdebug_status check_status_ = (expr); \
    ++g_checks; \
    if (check_status_ != XXDEBUG_OK) { \
        fprintf(stderr, "  FAIL %s:%d: %s -> %s\n", __FILE__, __LINE__, \
            #expr, xxdebug_status_string(check_status_)); \
        ++g_failures; \
        goto done; \
    } \
} while (0)

static void fixture_path(char *out, size_t size, const char *name)
{
    snprintf(out, size, "%s/%s", g_fixtures, name);
}

/* ------------------------------------------------------------------------ */
/*  Event helpers                                                           */
/* ------------------------------------------------------------------------ */

typedef struct collected {
    char output[1024];
    size_t output_size;
    int threads_created;
    int threads_exited;
    int modules;
} collected;

/* Wait for the next "interesting" event; thread, module and output events
 * are recorded and continued. */
static xxdebug_status next_event(xxdebug *d, xxdebug_event *ev, collected *c)
{
    xxdebug_status status;

    for (;;) {
        status = xxdebug_wait_event(d, ev, WAIT_MS);
        if (status != XXDEBUG_OK) return status;
        switch (ev->kind) {
        case XXDEBUG_EVENT_OUTPUT:
            if (c != NULL && ev->u.output.stream != 0) {
                size_t n = ev->u.output.size;
                if (n > sizeof(c->output) - 1 - c->output_size)
                    n = sizeof(c->output) - 1 - c->output_size;
                memcpy(c->output + c->output_size, ev->u.output.text, n);
                c->output_size += n;
                c->output[c->output_size] = '\0';
            }
            break;
        case XXDEBUG_EVENT_THREAD_CREATED:
            if (c != NULL) ++c->threads_created;
            break;
        case XXDEBUG_EVENT_THREAD_EXITED:
            if (c != NULL) ++c->threads_exited;
            break;
        case XXDEBUG_EVENT_MODULE_LOADED:
        case XXDEBUG_EVENT_MODULE_UNLOADED:
            if (c != NULL) ++c->modules;
            break;
        default:
            return XXDEBUG_OK;
        }
        status = xxdebug_continue(d, 0);
        if (status != XXDEBUG_OK) return status;
    }
}

static uint64_t read_uint(xxdebug *d, uint64_t address, uint32_t size)
{
    uint8_t bytes[8] = { 0 };
    uint64_t value = 0;
    size_t done = 0;
    uint32_t i;

    xxdebug_read_memory(d, address, bytes, size, &done);
    for (i = 0; i < size; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static uint64_t current_pc(const xxdebug_backend *backend, xxdebug *d)
{
    if (backend == xxdebug_backend_macos()) {
        xxdebug_arm64_regs regs;
        return xxdebug_get_arm64_regs(d, 0, &regs) == XXDEBUG_OK ? regs.pc : 0;
    }
    xxdebug_x86_regs regs;
    return xxdebug_get_regs(d, 0, &regs) == XXDEBUG_OK ? regs.pc : 0;
}

/* ------------------------------------------------------------------------ */
/*  Common scenario on the fixture programs                                 */
/* ------------------------------------------------------------------------ */

typedef struct scenario {
    const char *name;
    const char *file;
    xxdebug_format format;
    xxdebug_mode mode;
    uint64_t loop;        /* flat address or CS offset when segmented */
    uint64_t counter;
    uint32_t counter_size;
    int segmented;
    const char *hello;    /* expected captured output, or NULL */
} scenario;

/*
 * entry break -> breakpoint twice (step-over) -> write watchpoint ->
 * two single steps -> output -> compiled-in INT3 -> exit code 7.
 */
static void run_scenario(const xxdebug_backend *backend, const scenario *sc,
    xxdebug_bp_type loop_type)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_event ev;
    xxdebug_x86_regs regs;
    xxdebug_breakpoint info;
    collected col;
    char path[1024];
    char text[128];
    uint8_t before = 0, after = 0;
    uint32_t length = 0;
    uint32_t bp = 0, wp = 0, next_bp = 0;
    uint64_t entry, base, loop, counter, pc;
    size_t done = 0;

    printf("[%s] %s (%s, %s)\n", backend->name, sc->name,
        loop_type == XXDEBUG_BP_SOFTWARE ? "sw" : "hw",
        sc->hello != NULL ? "captured" : "direct");
    memset(&col, 0, sizeof(col));
    fixture_path(path, sizeof(path), sc->file);
    memset(&opts, 0, sizeof(opts));
    opts.path = path;
    opts.format = sc->format;
    opts.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY | XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
    opts.working_directory = g_fixtures;

    CHECK_OK(xxdebug_create(backend, NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK(ev.u.module.mode == sc->mode);
    entry = ev.u.module.entry;
    CHECK(entry != 0);

    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_ENTRY_POINT);
    CHECK(ev.address == entry);
    CHECK_OK(xxdebug_get_regs(d, 0, &regs));
    CHECK(regs.pc == entry);
    CHECK(regs.mode == sc->mode);

    base = sc->segmented ? regs.seg_base[XXDEBUG_X86_CS] : 0;
    loop = base + sc->loop;
    counter = base + sc->counter;
    CHECK_OK(xxdebug_disassemble(d, loop, 0, text, sizeof(text), &length));
    CHECK(strncmp(text, "inc", 3) == 0);
    CHECK(length >= 3);
    {
        const xxdebug_bp_policy invalid_policy = { XXDEBUG_BP_HIT_ALWAYS, 0 };
        uint32_t invalid_id = 0;
        CHECK(xxdebug_set_breakpoint_with_policy(d, XXDEBUG_BP_SOFTWARE, loop, 1,
              XXDEBUG_BPF_TEMPORARY, &invalid_policy, &invalid_id) == XXDEBUG_E_INVALID_ARGUMENT);
    }

    /* Breakpoint, hit twice: the second hit needs a working step-over. */
    CHECK_OK(xxdebug_read_memory(d, loop, &before, 1, &done));
    CHECK_OK(xxdebug_set_breakpoint(d, loop_type, loop, 1, 0, &bp));
    CHECK_OK(xxdebug_read_memory(d, loop, &after, 1, &done));
    CHECK(before == after);   /* INT3 hidden from reads */
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT);
    CHECK(ev.u.breakpoint.id == bp);
    CHECK_OK(xxdebug_get_regs(d, 0, &regs));
    CHECK(regs.pc == loop);
    CHECK(read_uint(d, counter, sc->counter_size) == 0);
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    if (ev.kind != XXDEBUG_EVENT_BREAKPOINT)
        fprintf(stderr, "  expected repeated breakpoint, got event %u at 0x%" PRIx64 "\n", (unsigned)ev.kind, ev.address);
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT);
    CHECK(ev.u.breakpoint.id == bp);
    CHECK(read_uint(d, counter, sc->counter_size) == 1);
    CHECK_OK(xxdebug_get_breakpoint(d, bp, &info));
    CHECK(info.hit_count == 2);
    CHECK_OK(xxdebug_remove_breakpoint(d, bp));
    CHECK(xxdebug_get_breakpoint(d, bp, &info) == XXDEBUG_E_NOT_FOUND);

    /* Data watchpoint on the counter. */
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_HW_WRITE, counter,
        sc->counter_size, 0, &wp));
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_SOFTWARE, loop + length, 1, 0, &next_bp));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_WATCHPOINT);
    CHECK(ev.u.breakpoint.id == wp);
    CHECK(ev.u.breakpoint.is_write);
    CHECK(read_uint(d, counter, sc->counter_size) == 2);
    CHECK_OK(xxdebug_remove_breakpoint(d, wp));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT);
    CHECK(ev.u.breakpoint.id == next_bp);
    CHECK(read_uint(d, counter, sc->counter_size) == 2);
    CHECK_OK(xxdebug_get_regs(d, 0, &regs));
    CHECK(regs.pc == loop + length);
    CHECK_OK(xxdebug_remove_breakpoint(d, next_bp));

    /* Two single steps: the loop instruction back to the top, then inc. */
    CHECK_OK(xxdebug_get_regs(d, 0, &regs));
    pc = regs.pc;
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_SOFTWARE, loop, 1, 0, &next_bp));
    CHECK_OK(xxdebug_step(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_SINGLE_STEP);
    CHECK_OK(xxdebug_get_regs(d, 0, &regs));
    CHECK(regs.pc == loop);
    CHECK(regs.pc != pc);
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT);
    CHECK(ev.u.breakpoint.id == next_bp);
    CHECK(read_uint(d, counter, sc->counter_size) == 2);
    CHECK_OK(xxdebug_remove_breakpoint(d, next_bp));
    CHECK_OK(xxdebug_step(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_SINGLE_STEP);
    CHECK(read_uint(d, counter, sc->counter_size) == 3);

    /* Memory write through the debugger. */
    {
        uint8_t value[4] = { 0x2a, 0, 0, 0 };
        CHECK_OK(xxdebug_write_memory(d, counter, value, sc->counter_size,
            &done));
        CHECK(read_uint(d, counter, sc->counter_size) == 0x2a);
    }

    /* The program's own INT3 after its output. */
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    if (ev.kind != XXDEBUG_EVENT_BREAKPOINT)
        fprintf(stderr, "  expected program breakpoint, got event %u at 0x%" PRIx64 "\n", (unsigned)ev.kind, ev.address);
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT);
    CHECK(ev.u.breakpoint.id == 0);
    if (sc->hello != NULL) CHECK(strstr(col.output, sc->hello) != NULL);

    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, &col));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED);
    CHECK(ev.u.exit.exit_code == 7);
    CHECK(xxdebug_has_exited(d));
    CHECK(xxdebug_continue(d, 0) == XXDEBUG_E_STATE);
done:
    xxdebug_destroy(d);
}

/* ------------------------------------------------------------------------ */
/*  Callback-driven run                                                     */
/* ------------------------------------------------------------------------ */

typedef struct run_ctx {
    uint64_t loop_offset;
    uint32_t bp;
    int hits;
    int stop_at_hit;
    int entry_seen;
    int64_t exit_code;
    char output[256];
    size_t output_size;
} run_ctx;

static xxdebug_action on_entry(void *user, xxdebug *d, const xxdebug_event *ev)
{
    run_ctx *ctx = (run_ctx *)user;
    xxdebug_x86_regs regs;
    (void)ev;
    ctx->entry_seen = 1;
    if (xxdebug_get_regs(d, 0, &regs) == XXDEBUG_OK)
        xxdebug_set_breakpoint(d, XXDEBUG_BP_SOFTWARE,
            regs.seg_base[XXDEBUG_X86_CS] + ctx->loop_offset, 1, 0, &ctx->bp);
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action on_bp(void *user, xxdebug *d, const xxdebug_event *ev)
{
    run_ctx *ctx = (run_ctx *)user;
    (void)d;
    if (ev->u.breakpoint.id != ctx->bp) return XXDEBUG_ACTION_CONTINUE;
    ++ctx->hits;
    return ctx->hits == ctx->stop_at_hit ? XXDEBUG_ACTION_STOP
        : XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action on_output(void *user, xxdebug *d, const xxdebug_event *ev)
{
    run_ctx *ctx = (run_ctx *)user;
    size_t n = ev->u.output.size;
    (void)d;
    if (n > sizeof(ctx->output) - 1 - ctx->output_size)
        n = sizeof(ctx->output) - 1 - ctx->output_size;
    memcpy(ctx->output + ctx->output_size, ev->u.output.text, n);
    ctx->output_size += n;
    ctx->output[ctx->output_size] = '\0';
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action on_exit_cb(void *user, xxdebug *d, const xxdebug_event *ev)
{
    (void)d;
    ((run_ctx *)user)->exit_code = ev->u.exit.exit_code;
    return XXDEBUG_ACTION_CONTINUE;
}

static void test_callbacks_com(void)
{
    xxdebug *d = NULL;
    xxdebug_callbacks cb;
    xxdebug_launch_options opts;
    run_ctx ctx;
    char path[1024];

    printf("[xxemul] callbacks: xxdebug_run on COM\n");
    memset(&ctx, 0, sizeof(ctx));
    ctx.loop_offset = FIX_COM_LOOP;
    ctx.stop_at_hit = 2;
    ctx.exit_code = -100;
    memset(&cb, 0, sizeof(cb));
    cb.user = &ctx;
    cb.on_entry_point = on_entry;
    cb.on_breakpoint = on_bp;
    cb.on_output = on_output;
    cb.on_process_exited = on_exit_cb;
    fixture_path(path, sizeof(path), "test.com");
    memset(&opts, 0, sizeof(opts));
    opts.path = path;
    opts.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY | XXDEBUG_LAUNCH_CAPTURE_OUTPUT;

    CHECK_OK(xxdebug_create(xxdebug_backend_emul(), &cb, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(xxdebug_run(d));           /* stops at the second hit */
    CHECK(ctx.entry_seen);
    CHECK(ctx.hits == 2);
    CHECK(!xxdebug_has_exited(d));
    CHECK(!xxdebug_is_running(d));
    CHECK_OK(xxdebug_run(d));           /* resumes to the end */
    CHECK(ctx.hits == 3);
    CHECK(xxdebug_has_exited(d));
    CHECK(ctx.exit_code == 7);
    CHECK(strstr(ctx.output, "hello from dos") != NULL);
done:
    xxdebug_destroy(d);
}

/* ------------------------------------------------------------------------ */
/*  Exceptions                                                              */
/* ------------------------------------------------------------------------ */

static void test_fault(const xxdebug_backend *backend, const char *path)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_event ev;
    int exceptions = 0;

    printf("[%s] access violation\n", backend->name);
    memset(&opts, 0, sizeof(opts));
    opts.path = path;
    CHECK_OK(xxdebug_create(backend, NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_EXCEPTION);
    CHECK(ev.u.exception.code == XXDEBUG_EXC_ACCESS_VIOLATION);
    CHECK(ev.u.exception.first_chance);
    /* Pass it on until the process dies (Windows adds a second chance). */
    for (;;) {
        ++exceptions;
        CHECK(exceptions < 5);
        CHECK_OK(xxdebug_continue(d, 1));
        CHECK_OK(next_event(d, &ev, NULL));
        if (ev.kind == XXDEBUG_EVENT_PROCESS_EXITED) break;
        CHECK(ev.kind == XXDEBUG_EVENT_EXCEPTION);
    }
    CHECK(xxdebug_has_exited(d));
done:
    xxdebug_destroy(d);
}

/* ------------------------------------------------------------------------ */
/*  Break-in from another thread                                            */
/* ------------------------------------------------------------------------ */

static void sleep_ms(unsigned ms)
{
#if defined(_WIN32)
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000u;
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

#if defined(_WIN32)
static DWORD WINAPI breaker(LPVOID arg)
#else
static void *breaker(void *arg)
#endif
{
    sleep_ms(300);
    xxdebug_break((xxdebug *)arg);
    return 0;
}

static void test_break_in(const xxdebug_backend *backend, const char *path)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_event ev;
    int started = 0;
#if defined(_WIN32)
    HANDLE thread = NULL;
#else
    pthread_t thread;
#endif

    printf("[%s] break-in and terminate\n", backend->name);
    memset(&opts, 0, sizeof(opts));
    opts.path = path;
    CHECK_OK(xxdebug_create(backend, NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK_OK(xxdebug_continue(d, 0));
#if defined(_WIN32)
    thread = CreateThread(NULL, 0, breaker, d, 0, NULL);
    CHECK(thread != NULL);
#else
    CHECK(pthread_create(&thread, NULL, breaker, d) == 0);
#endif
    started = 1;
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_BREAK_IN);
    CHECK(current_pc(backend, d) != 0);
    CHECK_OK(xxdebug_terminate(d, 3));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED);
done:
    if (started) {
#if defined(_WIN32)
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
#else
        pthread_join(thread, NULL);
#endif
    }
    xxdebug_destroy(d);
}

/* ------------------------------------------------------------------------ */
/*  Native: threads with a breakpoint every thread runs into               */
/* ------------------------------------------------------------------------ */

#if defined(__linux__)
/* Symbol value from the file's ELF symbol table (0 when missing). */
static uint64_t elf_symbol(const char *path, const char *name, int *pie)
{
    FILE *f = fopen(path, "rb");
    unsigned char *data;
    long size;
    uint64_t result = 0;

    *pie = 0;
    if (f == NULL) return 0;
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    data = (unsigned char *)malloc((size_t)size);
    if (data == NULL || fread(data, 1, (size_t)size, f) != (size_t)size) {
        free(data);
        fclose(f);
        return 0;
    }
    fclose(f);
    if (data[EI_CLASS] == ELFCLASS64) {
        Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
        Elf64_Shdr *sh = (Elf64_Shdr *)(data + eh->e_shoff);
        int i;
        *pie = eh->e_type == ET_DYN;
        for (i = 0; i < eh->e_shnum && result == 0; ++i) {
            Elf64_Sym *sym;
            const char *strtab;
            size_t n, k;
            if (sh[i].sh_type != SHT_SYMTAB) continue;
            sym = (Elf64_Sym *)(data + sh[i].sh_offset);
            strtab = (const char *)(data + sh[sh[i].sh_link].sh_offset);
            n = sh[i].sh_size / sizeof(*sym);
            for (k = 0; k < n; ++k)
                if (strcmp(strtab + sym[k].st_name, name) == 0) {
                    result = sym[k].st_value;
                    break;
                }
        }
    } else {
        Elf32_Ehdr *eh = (Elf32_Ehdr *)data;
        Elf32_Shdr *sh = (Elf32_Shdr *)(data + eh->e_shoff);
        int i;
        *pie = eh->e_type == ET_DYN;
        for (i = 0; i < eh->e_shnum && result == 0; ++i) {
            Elf32_Sym *sym;
            const char *strtab;
            size_t n, k;
            if (sh[i].sh_type != SHT_SYMTAB) continue;
            sym = (Elf32_Sym *)(data + sh[i].sh_offset);
            strtab = (const char *)(data + sh[sh[i].sh_link].sh_offset);
            n = sh[i].sh_size / sizeof(*sym);
            for (k = 0; k < n; ++k)
                if (strcmp(strtab + sym[k].st_name, name) == 0) {
                    result = sym[k].st_value;
                    break;
                }
        }
    }
    free(data);
    return result;
}
#elif defined(_WIN32)
/* Address of an exported function in the loaded PE image. */
static uint64_t pe_export(xxdebug *d, uint64_t base, const char *name)
{
    uint32_t lfanew = (uint32_t)read_uint(d, base + 0x3c, 4);
    uint32_t magic = (uint32_t)read_uint(d, base + lfanew + 24, 2);
    uint64_t dir = base + lfanew + 24 + (magic == 0x20b ? 112 : 96);
    uint32_t rva = (uint32_t)read_uint(d, dir, 4);
    uint32_t count, names, ordinals, functions, i;

    if (rva == 0) return 0;
    count = (uint32_t)read_uint(d, base + rva + 24, 4);
    functions = (uint32_t)read_uint(d, base + rva + 28, 4);
    names = (uint32_t)read_uint(d, base + rva + 32, 4);
    ordinals = (uint32_t)read_uint(d, base + rva + 36, 4);
    for (i = 0; i < count; ++i) {
        char text[64];
        size_t done = 0;
        uint32_t name_rva = (uint32_t)read_uint(d, base + names + i * 4, 4);
        memset(text, 0, sizeof(text));
        xxdebug_read_memory(d, base + name_rva, text, sizeof(text) - 1, &done);
        if (strcmp(text, name) == 0) {
            uint32_t ordinal = (uint32_t)read_uint(d, base + ordinals + i * 2, 2);
            return base + read_uint(d, base + functions + ordinal * 4, 4);
        }
    }
    return 0;
}
#endif

#if defined(_WIN32) || defined(__linux__)
typedef struct threads_ctx {
    uint32_t bp;
    int hits;
    int created;
    int exited;
    uint64_t tids[64];
    int tid_count;
    int64_t exit_code;
    int wrong_pc;
} threads_ctx;

static xxdebug_action th_bp(void *user, xxdebug *d, const xxdebug_event *ev)
{
    threads_ctx *ctx = (threads_ctx *)user;
    xxdebug_x86_regs regs;
    xxdebug_breakpoint info;
    int i;
    if (ev->u.breakpoint.id != ctx->bp) return XXDEBUG_ACTION_CONTINUE;
    ++ctx->hits;
    if (xxdebug_get_regs(d, ev->tid, &regs) != XXDEBUG_OK
        || xxdebug_get_breakpoint(d, ctx->bp, &info) != XXDEBUG_OK
        || regs.pc != info.address)
        ++ctx->wrong_pc;
    for (i = 0; i < ctx->tid_count; ++i)
        if (ctx->tids[i] == ev->tid) return XXDEBUG_ACTION_CONTINUE;
    if (ctx->tid_count < 64) ctx->tids[ctx->tid_count++] = ev->tid;
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action th_created(void *user, xxdebug *d, const xxdebug_event *ev)
{
    (void)d; (void)ev;
    ++((threads_ctx *)user)->created;
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action th_exited(void *user, xxdebug *d, const xxdebug_event *ev)
{
    (void)d; (void)ev;
    ++((threads_ctx *)user)->exited;
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action th_exit(void *user, xxdebug *d, const xxdebug_event *ev)
{
    (void)d;
    ((threads_ctx *)user)->exit_code = ev->u.exit.exit_code;
    return XXDEBUG_ACTION_CONTINUE;
}

static void test_threads(const xxdebug_backend *backend, const char *path)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_callbacks cb;
    xxdebug_event ev;
    threads_ctx ctx;
    uint64_t marker = 0;

    printf("[%s] threads: breakpoint hit from 4 threads\n", backend->name);
    memset(&ctx, 0, sizeof(ctx));
    ctx.exit_code = -100;
    memset(&cb, 0, sizeof(cb));
    cb.user = &ctx;
    cb.on_breakpoint = th_bp;
    cb.on_thread_created = th_created;
    cb.on_thread_exited = th_exited;
    cb.on_process_exited = th_exit;
    memset(&opts, 0, sizeof(opts));
    opts.path = path;
    CHECK_OK(xxdebug_create(backend, &cb, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(xxdebug_wait_event(d, &ev, WAIT_MS));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
#if defined(_WIN32)
    marker = pe_export(d, ev.u.module.base, "worker_marker");
#else
    {
        int pie = 0;
        marker = elf_symbol(path, "worker_marker", &pie);
        if (pie) marker += ev.u.module.base;
    }
#endif
    CHECK(marker != 0);
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_SOFTWARE, marker, 1, 0,
        &ctx.bp));
    CHECK_OK(xxdebug_run(d));
    CHECK(xxdebug_has_exited(d));
    CHECK(ctx.exit_code == 5);
    if (ctx.hits != 12)
        fprintf(stderr, "  expected 12 thread breakpoint hits, got %d from %d threads\n", ctx.hits, ctx.tid_count);
    CHECK(ctx.hits == 12);
    CHECK(ctx.wrong_pc == 0);
    CHECK(ctx.tid_count == 4);
    CHECK(ctx.created >= 4);
done:
    xxdebug_destroy(d);
}
#endif

/* ------------------------------------------------------------------------ */
/*  Native: attach / detach                                                 */
/* ------------------------------------------------------------------------ */

static void test_invalid_attach(const xxdebug_backend *backend)
{
    xxdebug *d = NULL;
    CHECK_OK(xxdebug_create(backend, NULL, &d));
    /* A 32-bit cast would turn this ID into zero on every native platform. */
    CHECK(xxdebug_attach(d, UINT64_C(0x100000000)) == XXDEBUG_E_INVALID_ARGUMENT);
done:
    xxdebug_destroy(d);
}

static void test_attach(const xxdebug_backend *backend, const char *path)
{
    xxdebug *d = NULL;
    xxdebug_event ev;
    uint64_t pid = 0;
#if defined(_WIN32)
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
#else
    pid_t child = -1;
    int status;
#endif

    printf("[%s] attach and detach\n", backend->name);
#if defined(_WIN32)
    CHECK(CreateProcessA(path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si,
        &pi));
    pid = pi.dwProcessId;
#else
    child = fork();
    if (child == 0) {
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    CHECK(child > 0);
    pid = (uint64_t)child;
#endif
    sleep_ms(200);
    CHECK_OK(xxdebug_create(backend, NULL, &d));
    CHECK_OK(xxdebug_attach(d, pid));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK(ev.pid == pid);
    CHECK(current_pc(backend, d) != 0);
    CHECK_OK(xxdebug_detach(d));
    CHECK(!xxdebug_is_running(d));
    /* Attach again and destroy while it runs: it must be detached, not
     * killed. */
    CHECK_OK(xxdebug_attach(d, pid));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK_OK(xxdebug_continue(d, 0));
    xxdebug_destroy(d);
    d = NULL;
    sleep_ms(100);
done:
    xxdebug_destroy(d);
#if defined(_WIN32)
    if (pi.hProcess != NULL) {
        /* Still alive after detach? */
        if (WaitForSingleObject(pi.hProcess, 0) != WAIT_TIMEOUT) {
            fprintf(stderr, "  FAIL target died after detach\n");
            ++g_failures;
        }
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
#else
    if (child > 0) {
        if (waitpid(child, &status, WNOHANG) != 0) {
            fprintf(stderr, "  FAIL target died after detach\n");
            ++g_failures;
        }
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
    }
#endif
}

/* ------------------------------------------------------------------------ */

/* ------------------------------------------------------------------------ */
/*  Emulated written-page execution filtering                               */
/* ------------------------------------------------------------------------ */

static int make_written_fixture(char *path, size_t capacity)
{
    uint8_t image[0x1007];
    FILE *file;
    int ok;
    snprintf(path, capacity, "xxdebug-written-pages.com");
    memset(image, 0x90, sizeof(image));
    /* mov word ptr [10ff],9090: one guest write crosses 923f/9240. */
    memcpy(image, "\xc7\x06\xff\x10\x90\x90", 6);
    /* mov ax,10ff; jmp ax. The two rewritten NOPs lead to DOS exit. */
    memcpy(image + 6, "\xb8\xff\x10\xff\xe0", 5);
    memcpy(image + 0x1002, "\xb8\x00\x4c\xcd\x21", 5);
    file = fopen(path, "wb");
    ok = file && fwrite(image, 1, sizeof(image), file) == sizeof(image);
    if (file && fclose(file) != 0) ok = 0;
    return ok;
}

static void run_written_case(uint64_t skip_start, uint64_t skip_end, uint64_t expected, int filtered)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_event ev;
    uint32_t id = 0;
    char path[128];
    memset(&opts, 0, sizeof(opts));
    CHECK(make_written_fixture(path, sizeof(path)));
    opts.path = path;
    opts.format = XXDEBUG_FORMAT_COM;
    /* Zero selects the common adapters' default COM module base 0x8240. */
    CHECK_OK(xxdebug_create(xxdebug_backend_emul(), NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK(ev.u.module.base == 0); /* DOS uses flat physical addresses. */
    if (filtered) CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_EXECUTE_WRITTEN, 0, 1, 0, &id));
    if (skip_end > skip_start) CHECK_OK(xxdebug_set_written_skip(d, skip_start, skip_end));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    if (!filtered) {
        CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED);
        goto done;
    }
    CHECK(ev.kind == XXDEBUG_EVENT_BREAKPOINT && ev.u.breakpoint.id == id && ev.u.breakpoint.type == XXDEBUG_BP_EXECUTE_WRITTEN);
    CHECK(ev.address == expected);
    /* Reset leaves the breakpoint armed but clears both pages, so executing
     * them again produces no altered control flow or duplicate stop. */
    CHECK_OK(xxdebug_reset_written_pages(d));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED && ev.u.exit.exit_code == 0);
done:
    xxdebug_destroy(d);
    remove(path);
}

static void test_emul_range_watchpoint(void)
{
    xxdebug *d = NULL;
    xxdebug_launch_options opts;
    xxdebug_event ev;
    uint32_t range_bp = 0, outside_bp = 0;
    char path[128];
    memset(&opts, 0, sizeof(opts));

    /* The written-pages fixture stores a word at linear 0x923f. A write watch
     * with a multi-byte span larger than DR7 LEN encodings must be accepted on
     * the emulated backend and fire on a write anywhere inside the span. */
    CHECK(make_written_fixture(path, sizeof(path)));
    opts.path = path;
    opts.format = XXDEBUG_FORMAT_COM;

    /* Phase 1: an outside-only range watch at 0x9300..0x9320 must not fire on
     * the word write at 0x923f; the guest runs to its natural exit. */
    CHECK_OK(xxdebug_create(xxdebug_backend_emul(), NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_HW_WRITE, 0x9300u, 32u, 0, &outside_bp));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED);
    xxdebug_destroy(d);
    d = NULL;

    /* Phase 2: a range write watch spanning 0x9230..0x9250 accepts a non-DR7
     * byte span and catches the write crossing 0x923f/0x9240. */
    CHECK(make_written_fixture(path, sizeof(path)));
    opts.path = path;
    CHECK_OK(xxdebug_create(xxdebug_backend_emul(), NULL, &d));
    CHECK_OK(xxdebug_launch(d, &opts));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK(xxdebug_set_breakpoint(d, XXDEBUG_BP_HW_WRITE, 0x9230u, 0u, 0, &range_bp) == XXDEBUG_E_INVALID_ARGUMENT);
    CHECK_OK(xxdebug_set_breakpoint(d, XXDEBUG_BP_HW_WRITE, 0x9230u, 32u, 0, &range_bp));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_WATCHPOINT && ev.u.breakpoint.id == range_bp && ev.u.breakpoint.is_write);
    CHECK_OK(xxdebug_remove_breakpoint(d, range_bp));
    CHECK_OK(xxdebug_continue(d, 0));
    CHECK_OK(next_event(d, &ev, NULL));
    CHECK(ev.kind == XXDEBUG_EVENT_PROCESS_EXITED);
done:
    xxdebug_destroy(d);
    remove(path);
}

static void test_written_pages(void)
{
    xxdebug *d = NULL;
    xxdebug_bp_support support;
    const xxdebug_backend *native = xxdebug_backend_native();
    size_t count = 99;

    CHECK_OK(xxdebug_create(xxdebug_backend_emul(), NULL, &d));
    CHECK_OK(xxdebug_get_breakpoint_support(d, 0, XXDEBUG_BP_EXECUTE_WRITTEN, &support));
    CHECK(support.sizes & 1u);
    CHECK_OK(xxdebug_set_written_skip(d, UINT64_C(0x1000), UINT64_C(0x2000)));
    CHECK_OK(xxdebug_reset_written_pages(d));
    xxdebug_destroy(d);
    d = NULL;
    if (native) {
        uint32_t id = 123;
        CHECK_OK(xxdebug_create(native, NULL, &d));
        CHECK(xxdebug_get_breakpoint_support(d, 0, XXDEBUG_BP_EXECUTE_WRITTEN, &support) == XXDEBUG_E_UNSUPPORTED);
        CHECK(xxdebug_set_breakpoint(d, XXDEBUG_BP_EXECUTE_WRITTEN, 0, 1, 0, &id) == XXDEBUG_E_UNSUPPORTED && id == 0);
        CHECK(xxdebug_set_written_skip(d, 0, 1) == XXDEBUG_E_UNSUPPORTED);
        CHECK(xxdebug_reset_written_pages(d) == XXDEBUG_E_UNSUPPORTED);
        CHECK_OK(xxdebug_list_breakpoints(d, NULL, 0, &count));
        CHECK(count == 0);
    }
    /* Full execution, no skip, each side of the page boundary skipped. */
    run_written_case(0, 0, 0, 0);
    run_written_case(0, 0, UINT64_C(0x923f), 1);
    run_written_case(UINT64_C(0x923f), UINT64_C(0x9240), UINT64_C(0x9240), 1);
    run_written_case(UINT64_C(0x9240), UINT64_C(0x9241), UINT64_C(0x923f), 1);
done:
    xxdebug_destroy(d);
}

int main(int argc, char **argv)
{
    static const scenario emul_scenarios[] = {
        { "COM", "test.com", XXDEBUG_FORMAT_COM, XXDEBUG_MODE_X86_16,
          FIX_COM_LOOP, FIX_COM_COUNTER, 2, 1, "hello from dos" },
        { "MZ", "test_mz.exe", XXDEBUG_FORMAT_AUTO, XXDEBUG_MODE_X86_16,
          FIX_MZ_LOOP, FIX_MZ_COUNTER, 2, 1, "hello from mz" },
        { "PE32", "test_pe32.exe", XXDEBUG_FORMAT_AUTO, XXDEBUG_MODE_X86_32,
          FIX_PE32_LOOP, FIX_PE32_COUNTER, 4, 0, "hello from pe" },
        { "PE64", "test_pe64.exe", XXDEBUG_FORMAT_AUTO, XXDEBUG_MODE_X86_64,
          FIX_PE64_LOOP, FIX_PE64_COUNTER, 4, 0, "hello from pe" },
        { "ELF32", "test_elf32", XXDEBUG_FORMAT_AUTO, XXDEBUG_MODE_X86_32,
          FIX_ELF32_LOOP, FIX_ELF32_COUNTER, 4, 0, "hello from elf32" },
        { "ELF64", "test_elf64", XXDEBUG_FORMAT_ELF64, XXDEBUG_MODE_X86_64,
          FIX_ELF64_LOOP, FIX_ELF64_COUNTER, 4, 0, "hello from elf64" },
    };
    const xxdebug_backend *native = xxdebug_backend_native();
    size_t i;
    char path[1024];

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: %s FIXTURE_DIR [THREADS SPIN FAULTS]\n",
            argv[0]);
        return 2;
    }
    g_fixtures = argv[1];

    /* Emulator backend: every format, on every host. */
    if (xxdebug_backend_emul() != NULL) {
        for (i = 0; i < sizeof(emul_scenarios) / sizeof(emul_scenarios[0]);
             ++i)
            run_scenario(xxdebug_backend_emul(), &emul_scenarios[i],
                XXDEBUG_BP_SOFTWARE);
        test_callbacks_com();
        test_emul_range_watchpoint();
        test_written_pages();
        fixture_path(path, sizeof(path), "test_fault64");
        test_fault(xxdebug_backend_emul(), path);
        fixture_path(path, sizeof(path), "test_spin64");
        test_break_in(xxdebug_backend_emul(), path);
    }

    /* Native backend on the fixtures this host can execute. */
    if (native != NULL) {
        scenario sc[2];
        size_t count = 0;
        test_invalid_attach(native);
#if defined(_WIN32)
#  if defined(_WIN64)
        sc[count++] = emul_scenarios[3];      /* PE64 */
#  endif
        /* PE32: native, or WOW64 under a 64-bit debugger. Set
         * XXDEBUG_TEST_NO_PE32 where 32-bit processes cannot run. */
        if (getenv("XXDEBUG_TEST_NO_PE32") == NULL)
            sc[count++] = emul_scenarios[2];
#elif defined(__linux__) && defined(__x86_64__)
        sc[count++] = emul_scenarios[5];      /* ELF64 */
        sc[count++] = emul_scenarios[4];      /* ELF32 */
#elif defined(__linux__) && defined(__i386__)
        sc[count++] = emul_scenarios[4];      /* ELF32 */
#endif
        for (i = 0; i < count; ++i) {
            sc[i].hello = NULL;   /* native output goes to the console */
            run_scenario(native, &sc[i], XXDEBUG_BP_SOFTWARE);
            run_scenario(native, &sc[i], XXDEBUG_BP_HW_EXECUTE);
        }
        if (argc >= 5) {
#if defined(_WIN32) || defined(__linux__)
            test_threads(native, argv[2]);
#endif
            test_break_in(native, argv[3]);
            test_fault(native, argv[4]);
            test_attach(native, argv[3]);
        }
    }

    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
