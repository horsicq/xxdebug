/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Dalvik adapter for the shared emulator event loop. */
#if XXEMUL_ENABLE_DEX
#include <xxemul/xxemul_dex_runtime.h>

#define DEX_STACK_TOP UINT32_C(0xfffe0000)

typedef struct dex_range {
    uint32_t start, size;
    size_t index;
} dex_range;
/* Byte addresses for the uncompressed DEX members. Reserve the top
 * region for the live Dalvik call stack. */
typedef struct dex_view {
    xxemul_dex_program *program;
    xxemul_dex_debug *session;
    dex_range *methods;
    size_t method_count;
    uint32_t *base;
    size_t count;
} dex_view;

static int dex_view_init(dex_view *view, xxemul_dex_program *program)
{
    size_t i, n = xxemul_dex_dex_count(program);
    uint64_t next = 0x10000;
    uint32_t *base;
    if (!n) return 0;
    base = calloc(n, sizeof(*base));
    if (!base) return 0;
    for (i = 0; i < n; ++i) {
        const xxemul_dex_file_info *file = xxemul_dex_dex_info(program, i);
        if (!file || !file->file_size || file->file_size > 0xf0000000u - next) {
            free(base);
            return 0;
        }
        base[i] = (uint32_t)next;
        next = (next + file->file_size + 4095u) & ~UINT64_C(4095);
    }
    view->program = program;
    view->base = base;
    view->count = n;
    return 1;
}

static uint32_t dex_frame_address(const dex_view *view, size_t method, uint32_t pc)
{
    const xxemul_dex_method_info *info = xxemul_dex_method_info_at(view->program, method);
    size_t offset = xxemul_dex_code_offset(view->program, method);
    if (!info || offset == SIZE_MAX || pc / 2 >= info->code_units || (pc & 1)) return 0;
    return view->base[info->dex_index] + (uint32_t)offset + pc;
}

static size_t dex_image_read(const dex_view *view, uint64_t address, void *data, size_t size)
{
    size_t i = view->count;
    while (i--) {
        uint64_t offset;
        size_t length;
        if (address < view->base[i]) continue;
        offset = address - view->base[i];
        length = xxemul_dex_dex_info(view->program, i)->file_size;
        if (offset >= length || !size) return 0;
        length -= (size_t)offset;
        if (size > length) size = length;
        memcpy(data, xxemul_dex_image_bytes(view->program, i) + (size_t)offset, size);
        return size;
    }
    return 0;
}

static void dex_close(dex_view *view)
{
    if (!view) return;
    xxemul_dex_debug_destroy(view->session);
    xxemul_dex_destroy(view->program);
    free(view->base);
    free(view->methods);
    free(view);
}

static int dex_compare(const void *a, const void *b)
{
    uint32_t x = ((const dex_range *)a)->start, y = ((const dex_range *)b)->start;
    return (x > y) - (x < y);
}

static const dex_range *dex_at(const dex_view *view, uint64_t address)
{
    size_t lo = 0, hi = view->method_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const dex_range *range = &view->methods[mid];
        if (address < range->start) hi = mid;
        else if (address - range->start >= range->size) lo = mid + 1;
        else return range;
    }
    return NULL;
}

static xxdebug_status dex_open(emul_state *st, const xxdebug_launch_options *opts, xxdebug_format format, int probe)
{
    size_t i, n, entry = SIZE_MAX;
    xxemul_status status;
    xxemul_dex_program *program;
    dex_view *view;
    const char *selector = NULL;
    if (opts->image_base || opts->argc > 2) return XXDEBUG_E_UNSUPPORTED;
    if (opts->argc == 2) {
        if (!opts->argv || !opts->argv[1]) return XXDEBUG_E_INVALID_ARGUMENT;
        selector = opts->argv[1];
    }
    view = calloc(1, sizeof(*view));
    if (!view) return XXDEBUG_E_OUT_OF_MEMORY;
    st->dex = view;
    program = xxemul_dex_create_file(opts->path, &status);
    if (!program) return from_emul_status(status);
    if (!dex_view_init(view, program)) {
        xxemul_dex_destroy(program);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    if (!!xxemul_dex_is_apk(program) != (format == XXDEBUG_FORMAT_APK)) return XXDEBUG_E_BAD_IMAGE;
    n = xxemul_dex_method_count(program);
    if (!n) return XXDEBUG_E_NOT_FOUND;
    view->methods = calloc(n, sizeof(*view->methods));
    if (!view->methods) return XXDEBUG_E_OUT_OF_MEMORY;
    for (i = 0; i < n; ++i) {
        const xxemul_dex_method_info *m = xxemul_dex_method_info_at(program, i);
        uint32_t start = dex_frame_address(view, i, 0);
        dex_range *range;
        if (!start) continue;
        range = &view->methods[view->method_count++];
        range->index = i;
        range->start = start;
        range->size = m->code_units * 2u;
        if (entry != SIZE_MAX || !(m->access_flags & 8u) || m->ins_size) continue;
        if (selector ? !strcmp(selector, m->selector) :
            (!strcmp(m->name, "main") && (!strcmp(m->prototype, "()I") || !strcmp(m->prototype, "()V")))) entry = i;
    }
    if (entry == SIZE_MAX) return XXDEBUG_E_NOT_FOUND;
    if (probe) return XXDEBUG_OK;
    qsort(view->methods, view->method_count, sizeof(*view->methods), dex_compare);
    view->session = xxemul_dex_debug_start(program, entry, NULL, 0, 0, &status);
    if (!view->session) return from_emul_status(status);
    st->image_entry = dex_frame_address(view, entry, 0);
    st->mode = XXDEBUG_MODE_DALVIK;
    return XXDEBUG_OK;
}

static uint32_t dex_pc(const dex_view *view)
{
    const xxemul_dex_result *r = xxemul_dex_debug_result(view->session);
    return dex_frame_address(view, r->method_index, r->pc);
}

static uint32_t dex_stack(const dex_view *view, uint8_t *bytes)
{
    size_t depth = 0;
    xxemul_dex_frame frame;
    while (depth < 128 && xxemul_dex_debug_frame_at(view->session, depth, &frame)) {
        if (bytes) {
            uint32_t pc = dex_frame_address(view, frame.method_index, frame.pc);
            size_t i;
            for (i = 0; i < 4; ++i) bytes[depth * 4 + i] = (uint8_t)(pc >> (8 * i));
        }
        ++depth;
    }
    return DEX_STACK_TOP - (uint32_t)depth * 4;
}

static size_t dex_read(const dex_view *view, uint64_t address, void *buffer, size_t size)
{
    if (address >= DEX_STACK_TOP - 512u && address < DEX_STACK_TOP && size) {
        uint8_t bytes[512];
        uint32_t sp = dex_stack(view, bytes);
        if (address < sp) return 0;
        if (size > DEX_STACK_TOP - address) size = (size_t)(DEX_STACK_TOP - address);
        memcpy(buffer, bytes + (size_t)(address - sp), size);
        return size;
    }
    return dex_image_read(view, address, buffer, size);
}

static int dex_valid_stop(const dex_view *view, uint64_t address)
{
    const dex_range *range = dex_at(view, address);
    return range && xxemul_dex_debug_instruction(view->session, range->index, (uint32_t)(address - range->start), NULL);
}
#endif

uint64_t xxdebug_emul_dex_range_end(void *state, uint64_t address, int code)
{
#if XXEMUL_ENABLE_DEX
    dex_view *view = ((emul_state *)state)->dex;
    size_t i;
    if (!view) return 0;
    if (code) {
        const dex_range *method = dex_at(view, address);
        uint32_t end;
        if (!method || !xxemul_dex_debug_instruction(view->session, method->index, (uint32_t)(address - method->start), &end)) return 0;
        return (uint64_t)method->start + end;
    }
    if (address < DEX_STACK_TOP && address >= DEX_STACK_TOP - 512u && address >= dex_stack(view, NULL))
        return DEX_STACK_TOP;
    i = view->count;
    while (i--) {
        uint64_t end;
        if (address < view->base[i]) continue;
        end = view->base[i] + xxemul_dex_dex_info(view->program, i)->file_size;
        return address < end ? end : 0;
    }
#else
    (void)state;
    (void)address;
    (void)code;
#endif
    return 0;
}

xxdebug_status xxdebug_emul_dex_probe(const char *path, xxdebug_format format)
{
#if XXEMUL_ENABLE_DEX
    emul_state state = {0};
    xxdebug_launch_options opts = {0};
    xxdebug_status status;
    opts.path = path;
    status = dex_open(&state, &opts, format, 1);
    dex_close(state.dex);
    return status;
#else
    (void)path;
    (void)format;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_emul_dex_frame(void *state, size_t depth, xxdebug_dex_frame *frame, size_t first, uint32_t *words, size_t capacity, uint16_t *input_words)
{
#if XXEMUL_ENABLE_DEX
    dex_view *view = ((emul_state *)state)->dex;
    xxemul_dex_frame live;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    if (!xxemul_dex_debug_frame_at(view->session, depth, &live)) return XXDEBUG_E_NOT_FOUND;
    if (first > live.register_count) return XXDEBUG_E_INVALID_ARGUMENT;
    frame->method_base = dex_frame_address(view, live.method_index, 0);
    const xxemul_dex_method_info *method = xxemul_dex_method_info_at(view->program, live.method_index);
    frame->code_size = method->code_units * 2u;
    frame->image_base = view->base[method->dex_index];
    frame->image_size = (uint32_t)xxemul_dex_dex_info(view->program, method->dex_index)->file_size;
    frame->pc = frame->method_base + live.pc;
    frame->sp = dex_stack(view, NULL) + (uint32_t)depth * 4;
    frame->register_count = live.register_count;
    if (input_words) *input_words = method->ins_size;
    frame->stack_words = (uint16_t)((DEX_STACK_TOP - frame->sp) / 4);
    if (capacity > live.register_count - first) capacity = live.register_count - first;
    if (capacity) memcpy(words, live.registers + first, capacity * sizeof(*words));
    return XXDEBUG_OK;
#else
    (void)state; (void)depth; (void)frame; (void)first; (void)words; (void)capacity; (void)input_words;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_emul_dex_set(void *state, size_t index, uint32_t word)
{
#if XXEMUL_ENABLE_DEX
    dex_view *view = ((emul_state *)state)->dex;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    return from_emul_status(xxemul_dex_debug_set_register(view->session, index, word));
#else
    (void)state; (void)index; (void)word;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

xxdebug_status xxdebug_emul_dex_decode(void *state, uint64_t address, char *text, size_t size, uint32_t *length)
{
#if XXEMUL_ENABLE_DEX
    dex_view *view = ((emul_state *)state)->dex;
    const dex_range *range;
    char scratch[1024];
    uint32_t n;
    if (!view) return XXDEBUG_E_UNSUPPORTED;
    range = dex_at(view, address);
    if (!range || !xxemul_dex_debug_instruction(view->session, range->index, (uint32_t)(address - range->start), NULL))
        return XXDEBUG_E_ACCESS;
    if (!text || !size) {
        text = scratch;
        size = sizeof(scratch);
    }
    return from_emul_status(xxemul_dex_disassemble(view->program, range->index, (uint32_t)address - range->start, text, size, length ? length : &n));
#else
    (void)state; (void)address; (void)text; (void)size; (void)length;
    return XXDEBUG_E_UNSUPPORTED;
#endif
}
