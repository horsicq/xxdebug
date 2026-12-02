/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include <xxdebug/xxdebug.h>

#include <stdio.h>
#include <string.h>

enum {
    MODULE_BASE = 0x10000,
    PE_OFFSET = 0x80,
    EXPORT_DIR = 0x200,
    FUNCTIONS = 0x240,
    NAMES = 0x244,
    ORDINALS = 0x248,
    NAME = 0x250
};

static struct {
    unsigned char image[0x1000];
    xxdebug_event_kind event;
    int function_reads_to_fail;
} target;

static void put32(size_t offset, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        target.image[offset + i] = (unsigned char)(value >> (8 * i));
}

/* A loaded PE32 image containing one named export. */
static void load_module(uint32_t function_rva, const char *name)
{
    const size_t optional_header = PE_OFFSET + 24;
    memset(target.image, 0, sizeof(target.image));
    memcpy(target.image, "MZ", 2);
    put32(0x3c, PE_OFFSET);
    memcpy(target.image + PE_OFFSET, "PE", 2);
    put32(optional_header, 0x10b);
    put32(optional_header + 56, sizeof(target.image));
    put32(optional_header + 92, 1);
    put32(optional_header + 96, EXPORT_DIR);
    put32(optional_header + 100, 0x80);
    put32(EXPORT_DIR + 20, 1);
    put32(EXPORT_DIR + 24, 1);
    put32(EXPORT_DIR + 28, FUNCTIONS);
    put32(EXPORT_DIR + 32, NAMES);
    put32(EXPORT_DIR + 36, ORDINALS);
    put32(FUNCTIONS, function_rva);
    put32(NAMES, NAME);
    memcpy(target.image + NAME, name, strlen(name) + 1);
}

static xxdebug_status open_target(void **state, xxdebug *owner)
{
    (void)owner;
    *state = &target;
    return XXDEBUG_OK;
}

static void close_target(void *state) { (void)state; }

static xxdebug_status launch(void *state, const xxdebug_launch_options *options)
{
    (void)state;
    (void)options;
    return XXDEBUG_OK;
}

static xxdebug_status terminate(void *state, int code)
{
    (void)state;
    (void)code;
    return XXDEBUG_OK;
}

static xxdebug_status wait_event(void *state, xxdebug_event *event, uint32_t timeout)
{
    (void)state;
    (void)timeout;
    event->kind = target.event;
    event->pid = 1;
    event->tid = 1;
    if (event->kind != XXDEBUG_EVENT_PROCESS_CREATED) {
        event->u.module.base = MODULE_BASE;
        event->address = MODULE_BASE;
        event->u.module.size = sizeof(target.image);
    }
    return XXDEBUG_OK;
}

static xxdebug_status resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass)
{
    (void)state;
    (void)mode;
    (void)tid;
    (void)pass;
    return XXDEBUG_OK;
}

static xxdebug_status read_memory(void *state, uint64_t address, void *buffer, size_t size, size_t *done)
{
    uint64_t offset = address - MODULE_BASE;
    (void)state;
    *done = 0;
    if (offset > sizeof(target.image) || size > sizeof(target.image) - offset) return XXDEBUG_E_ACCESS;
    if (offset == FUNCTIONS && target.function_reads_to_fail > 0) {
        --target.function_reads_to_fail;
        return XXDEBUG_E_IO;
    }
    memcpy(buffer, target.image + offset, size);
    *done = size;
    return XXDEBUG_OK;
}

static xxdebug_status write_memory(void *state, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    (void)state;
    (void)address;
    (void)buffer;
    (void)size;
    *done = 0;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status get_regs(void *state, uint64_t tid, xxdebug_x86_regs *regs)
{
    (void)state;
    (void)tid;
    (void)regs;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status set_regs(void *state, uint64_t tid, const xxdebug_x86_regs *regs)
{
    (void)state;
    (void)tid;
    (void)regs;
    return XXDEBUG_E_UNSUPPORTED;
}

static xxdebug_status list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    (void)state;
    if (tids && capacity) tids[0] = 1;
    *count = 1;
    return XXDEBUG_OK;
}

static const xxdebug_backend backend = {
    .abi = XXDEBUG_BACKEND_ABI,
    .name = "in-memory symbol test",
    .open = open_target,
    .close = close_target,
    .launch = launch,
    .terminate = terminate,
    .wait_event = wait_event,
    .resume = resume,
    .read_memory = read_memory,
    .write_memory = write_memory,
    .get_regs = get_regs,
    .set_regs = set_regs,
    .list_threads = list_threads
};

static int deliver(xxdebug *debugger, xxdebug_event_kind kind)
{
    xxdebug_event event;
    target.event = kind;
    if (kind != XXDEBUG_EVENT_PROCESS_CREATED && xxdebug_continue(debugger, 0) != XXDEBUG_OK) return 0;
    return xxdebug_wait_event(debugger, &event, 0) == XXDEBUG_OK && event.kind == kind;
}

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); goto done; } \
} while (0)

int main(void)
{
    const unsigned original_rva = 0x400, replacement_rva = 0x600;
    xxdebug_launch_options options = {0};
    xxdebug *debugger = NULL;
    const char *name;
    int result = 1;
    options.path = "in-memory";
    CHECK(xxdebug_create(&backend, NULL, &debugger) == XXDEBUG_OK);
    CHECK(xxdebug_launch(debugger, &options) == XXDEBUG_OK);
    CHECK(deliver(debugger, XXDEBUG_EVENT_PROCESS_CREATED));

    load_module(original_rva, "first");
    CHECK(deliver(debugger, XXDEBUG_EVENT_MODULE_LOADED));
    target.function_reads_to_fail = 2;
    CHECK(xxdebug_symbol_name(debugger, MODULE_BASE + original_rva) == NULL);
    CHECK(xxdebug_symbol_name(debugger, MODULE_BASE + original_rva) == NULL);
    CHECK(target.function_reads_to_fail == 0);
    name = xxdebug_symbol_name(debugger, MODULE_BASE + original_rva);
    CHECK(name && strcmp(name, "first") == 0);

    CHECK(deliver(debugger, XXDEBUG_EVENT_MODULE_UNLOADED));
    CHECK(xxdebug_symbol_name(debugger, MODULE_BASE + original_rva) == NULL);
    load_module(replacement_rva, "second");
    CHECK(deliver(debugger, XXDEBUG_EVENT_MODULE_LOADED));
    CHECK(xxdebug_symbol_name(debugger, MODULE_BASE + original_rva) == NULL);
    name = xxdebug_symbol_name(debugger, MODULE_BASE + replacement_rva);
    CHECK(name && strcmp(name, "second") == 0);
    result = 0;
done:
    xxdebug_destroy(debugger);
    return result;
}
