/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#if XXEMUL_ENABLE_DOTNET
#include <xxemul/xxemul_dotnet_runtime.h>
#include <xxemul/xxemul_dotnet_bcl.h>
#define CIL_BASE UINT32_C(0x10000)
#define CIL_STACK_TOP UINT32_C(0xfffe0000)

typedef struct cil_range {
    uint32_t start, size;
    size_t index;
} cil_range;
typedef struct cil_view {
    xxemul_dotnet_program *program;
    xxemul_dotnet_debug *session;
    const uint8_t *bytes;
    size_t size, count;
    unsigned width;
    cil_range *methods;
} cil_view;

static void cil_close(cil_view *view)
{
    if (!view) return;
    xxemul_dotnet_debug_destroy(view->session);
    xxemul_dotnet_destroy(view->program);
    free(view->methods);
    free(view);
}

static int cil_compare(const void *a, const void *b)
{
    uint32_t x = ((const cil_range *)a)->start, y = ((const cil_range *)b)->start;
    return (x > y) - (x < y);
}

static const cil_range *cil_at(const cil_view *view, uint64_t address)
{
    size_t lo = 0, hi = view->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const cil_range *range = &view->methods[mid];
        if (address < range->start) hi = mid;
        else if (address - range->start >= range->size) lo = mid + 1;
        else return range;
    }
    return NULL;
}

static int cil_valid(const cil_view *view, const cil_range *method, uint64_t address)
{
    return method && xxemul_dotnet_debug_instruction(view->session, method->index, (uint32_t)(address - method->start));
}

static uint32_t cil_address(const cil_view *view, size_t method, uint32_t pc)
{
    size_t offset = xxemul_dotnet_code_offset(view->program, method);
    return offset < view->size && pc < view->size - offset ? CIL_BASE + (uint32_t)offset + pc : 0;
}

static uint32_t cil_pc(const cil_view *view)
{
    const xxemul_dotnet_result *r = xxemul_dotnet_debug_result(view->session);
    return cil_address(view, r->method_index, r->pc);
}

static void cil_console_output(void *context, unsigned stream, const char *data, size_t size)
{
    if (size) emul_output(context, (int)stream, data, size);
}

static xxdebug_status cil_open(emul_state *st, const xxdebug_launch_options *opts)
{
    xxemul_status status;
    size_t i, n, entry;
    int argc = opts->argc > 1 ? opts->argc - 1 : 0;
    const char *const *argv = argc && opts->argv ? opts->argv + 1 : NULL;
    cil_view *view;
    if (opts->image_base) return XXDEBUG_E_UNSUPPORTED;
    if (argc && (!argv || !argv[0])) return XXDEBUG_E_INVALID_ARGUMENT;
    st->cil = view = (cil_view *)calloc(1, sizeof(*view));
    if (!view) return XXDEBUG_E_OUT_OF_MEMORY;
    view->program = xxemul_dotnet_create_file(opts->path, &status);
    if (!view->program) return from_emul_status(status);
    entry = xxemul_dotnet_entry_point(view->program);
    if (argc && !strncmp(argv[0], "--method=", 9)) {
        entry = xxemul_dotnet_find_method(view->program, argv[0] + 9);
        ++argv;
        --argc;
    }
    if (entry == SIZE_MAX) return XXDEBUG_E_NOT_FOUND;
    view->bytes = xxemul_dotnet_data(view->program, &view->size);
    view->width = xxemul_dotnet_pointer_size(view->program);
    if (!view->bytes || view->size > CIL_STACK_TOP - 1024u - CIL_BASE || (view->width != 4 && view->width != 8)) return XXDEBUG_E_BAD_IMAGE;
    n = xxemul_dotnet_method_count(view->program);
    view->methods = (cil_range *)calloc(n, sizeof(*view->methods));
    if (!view->methods) return XXDEBUG_E_OUT_OF_MEMORY;
    for (i = 0; i < n; ++i) {
        uint32_t start = cil_address(view, i, 0);
        const xxemul_dotnet_method_info *method = xxemul_dotnet_method_info_at(view->program, i);
        cil_range *range;
        if (!start || !method->code_size) continue;
        range = &view->methods[view->count++];
        range->index = i;
        range->start = start;
        range->size = method->code_size;
    }
    qsort(view->methods, view->count, sizeof(*view->methods), cil_compare);
    view->session = xxemul_dotnet_debug_start(view->program, entry, argv, (size_t)argc, 0, &status);
    if (!view->session) return from_emul_status(status);
    status = xxemul_dotnet_debug_enable_console(view->session, cil_console_output, st);
    if (status != XXEMUL_STATUS_OK) return from_emul_status(status);
    st->image_entry = cil_address(view, entry, 0);
    st->mode = view->width == 8 ? XXDEBUG_MODE_CIL64 : XXDEBUG_MODE_CIL32;
    return XXDEBUG_OK;
}

static uint32_t cil_stack(const cil_view *view, uint8_t *bytes)
{
    unsigned depth = 0;
    xxemul_dotnet_frame frame;
    while (depth < 128 && xxemul_dotnet_debug_frame_at(view->session, depth, &frame)) {
        if (bytes) {
            uint64_t pc = cil_address(view, frame.method_index, frame.pc);
            unsigned i;
            for (i = 0; i < view->width; ++i) bytes[depth * view->width + i] = (uint8_t)(pc >> (8 * i));
        }
        ++depth;
    }
    return CIL_STACK_TOP - depth * view->width;
}

static size_t cil_read(const cil_view *view, uint64_t address, void *buffer, size_t size)
{
    if (!size) return 0;
    if (address >= CIL_STACK_TOP - 1024u && address < CIL_STACK_TOP) {
        uint8_t bytes[1024];
        uint32_t sp = cil_stack(view, bytes);
        if (address < sp) return 0;
        if (size > CIL_STACK_TOP - address) size = (size_t)(CIL_STACK_TOP - address);
        memcpy(buffer, bytes + (size_t)(address - sp), size);
    } else {
        uint64_t offset = address - CIL_BASE;
        if (offset >= view->size) return 0;
        if (size > view->size - offset) size = view->size - (size_t)offset;
        memcpy(buffer, view->bytes + (size_t)offset, size);
    }
    return size;
}
#endif

xxdebug_status xxdebug_emul_cil_probe(const char *path, unsigned *width)
{
#if XXEMUL_ENABLE_DOTNET
    xxemul_status status;
    xxemul_dotnet_program *p = xxemul_dotnet_create_file(path, &status);
    size_t entry;
    if (!p) return from_emul_status(status);
    *width = xxemul_dotnet_pointer_size(p);
    entry = xxemul_dotnet_entry_point(p);
    xxemul_dotnet_destroy(p);
    return entry == SIZE_MAX ? XXDEBUG_E_NOT_FOUND : XXDEBUG_OK;
#else
    (void)path;
    (void)width;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

uint64_t xxdebug_emul_cil_range_end(void *state, uint64_t address, int code)
{
#if XXEMUL_ENABLE_DOTNET
    cil_view *view = ((emul_state *)state)->cil;
    if (!view) return 0;
    if (code) {
        const cil_range *method = cil_at(view, address);
        return cil_valid(view, method, address) ? (uint64_t)method->start + method->size : 0;
    }
    if (address - CIL_BASE < view->size) return CIL_BASE + view->size;
    if (address < CIL_STACK_TOP && address >= CIL_STACK_TOP - 1024u && address >= cil_stack(view, NULL)) return CIL_STACK_TOP;
#else
    (void)state;
    (void)address;
    (void)code;
#endif
    return 0;
}

xxdebug_status xxdebug_emul_cil_frame(void *state, size_t depth, xxdebug_cil_frame *frame)
{
#if XXEMUL_ENABLE_DOTNET
    cil_view *view = ((emul_state *)state)->cil;
    xxemul_dotnet_frame live;
    const xxemul_dotnet_method_info *method;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    if (!xxemul_dotnet_debug_frame_at(view->session, depth, &live)) return XXDEBUG_E_NOT_FOUND;
    method = xxemul_dotnet_method_info_at(view->program, live.method_index);
    frame->pc = cil_address(view, live.method_index, live.pc);
    frame->method_base = frame->pc - live.pc;
    frame->code_size = method->code_size;
    frame->pointer_size = view->width;
    frame->token = method->token;
    frame->sp = cil_stack(view, NULL) + (unsigned)depth * view->width;
    frame->stack_words = (CIL_STACK_TOP - frame->sp) / view->width;
    frame->arguments = live.argument_count;
    frame->locals = live.local_count;
    frame->values = live.stack_count;
    return XXDEBUG_OK;
#else
    (void)state; (void)depth; (void)frame;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_emul_cil_value(void *state, size_t depth, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value *value, int write)
{
#if XXEMUL_ENABLE_DOTNET
    cil_view *view = ((emul_state *)state)->cil;
    xxemul_dotnet_value v;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    if (write) {
        v.bits = value->bits;
        v.kind = (xxemul_dotnet_value_kind)value->kind;
        return from_emul_status(xxemul_dotnet_debug_write(view->session, (xxemul_dotnet_slot)slot, index, v));
    }
    if (!xxemul_dotnet_debug_read(view->session, depth, (xxemul_dotnet_slot)slot, index, &v)) return XXDEBUG_E_NOT_FOUND;
    value->bits = v.bits;
    value->kind = (xxdebug_cil_kind)v.kind;
    return XXDEBUG_OK;
#else
    (void)state; (void)depth; (void)slot; (void)index; (void)value; (void)write;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_emul_cil_decode(void *state, uint64_t address, char *text, size_t size, uint32_t *length)
{
#if XXEMUL_ENABLE_DOTNET
    cil_view *view = ((emul_state *)state)->cil;
    const cil_range *method;
    char scratch[1024];
    uint32_t n;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    method = cil_at(view, address);
    if (!cil_valid(view, method, address)) return XXDEBUG_E_ACCESS;
    if (!text || !size) {
        text = scratch;
        size = sizeof(scratch);
    }
    return from_emul_status(xxemul_dotnet_disassemble(view->program, method->index, (uint32_t)(address - method->start), text, size, length ? length : &n));
#else
    (void)state; (void)address; (void)text; (void)size; (void)length;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}
