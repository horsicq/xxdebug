/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUG_INTERNAL_H
#define XXDEBUG_INTERNAL_H

#include "xxdebug/xxdebug.h"

#include <stddef.h>
#include <stdint.h>

int xxdebug_format_log(xxdebug *debugger, uint64_t tid, const char *text, char *line, char error[128], size_t *offset);
int xxdebug_condition_matches(xxdebug *debugger, uint64_t tid, const char *text, char error[128]);

/* Group monitoring never uses the exclusive step-over slot. */
#define XXDEBUG_RESUME_MONITOR 2u
typedef struct xxdebug_step_sample {
    uint64_t address;
    uint32_t data_id, size;
    int read, write;
} xxdebug_step_sample;

struct xxpage_plan;
int xxdebug_monitor_pages(xxdebug *d, uint64_t base, uint64_t size, struct xxpage_plan *plan, xxdebug_page_info *info, xxdebug_page_issue *issue);
int xxdebug_linux_retire_heap_stop(void *state, uint64_t address);
int xxdebug_linux_page_mode(void *state, xxdebug_page_info *info, xxdebug_page_issue *issue);
xxdebug_page_stats xxdebug_linux_page_stats(const void *state);
void xxdebug_monitor_capture(xxdebug *d, uint64_t tid, xxdebug_step_sample *sample);
void xxdebug_monitor_retry(xxdebug *d, uint64_t tid, const xxdebug_step_sample *sample);
int xxdebug_monitor_candidate(xxdebug *d, const xxdebug_event *event, const xxdebug_step_sample *sample);

/* Small helpers shared by the backends. */

/* Growable array of plain structs. */
typedef struct xxdebug_vec {
    void *data;
    size_t count;
    size_t capacity;
    size_t item_size;
} xxdebug_vec;

void xxdebug_vec_init(xxdebug_vec *vec, size_t item_size);
void xxdebug_vec_free(xxdebug_vec *vec);
void *xxdebug_vec_push(xxdebug_vec *vec); /* zeroed slot or NULL */
void xxdebug_vec_remove(xxdebug_vec *vec, size_t index);
#define XXDEBUG_VEC_AT(vec, type, index) (&((type *)(vec)->data)[index])

char *xxdebug_strdup(const char *text);

/* Map a mode width to the address mask of that mode. */
uint64_t xxdebug_mode_mask(xxdebug_mode mode);

/* Native-backend memory transfer through an xxfclib xx_io process device
 * (src/backends/xxdebug_mem.c). Returns the number of bytes transferred -
 * 0 when io is NULL, the seek fails, or nothing moved. Each native backend
 * applies its own fallback for any remainder. */
struct xx_io_device;
size_t xxdebug_io_read(struct xx_io_device *io, uint64_t address, void *buffer, size_t size);
size_t xxdebug_io_write(struct xx_io_device *io, uint64_t address, const void *buffer, size_t size);

/* Built-in optional readers keep the public backend ABI unchanged. */
typedef struct xxdebug_file_range {
    uint64_t start, end, offset, device, inode;
} xxdebug_file_range;
typedef void (*xxdebug_file_range_fn)(void *user, const xxdebug_file_range *range);
int xxdebug_linux_file_ranges(void *state, xxdebug_file_range_fn visit, void *user);

int xxdebug_linux_images(void *state, xxdebug_image_fn visit, void *user, int full, xxdebug_module_fn extended);
int xxdebug_linux_mapping_changed(void *state, uint64_t tid);
void xxdebug_linux_events(void *state, int forks, int modules, int exits);
xxdebug_status xxdebug_restore_fork_patches(xxdebug *debugger, void *child);
xxdebug_status xxdebug_linux_fxsave(void *state, uint64_t tid, uint8_t bytes[512]);
xxdebug_status xxdebug_windows_fxsave(void *state, uint64_t tid, uint8_t bytes[512]);
int xxdebug_emul_visit_elf_modules(void *state, xxdebug_module_fn visit, void *user);
int xxdebug_emul_visit_pe_modules(void *state, xxdebug_module_fn visit, void *user);
int xxdebug_emul_visit_pe_modules_ex(void *state, xxdebug_pe_module_ex_fn visit, void *user);
int xxdebug_emul_pe_callback_return(void *state, uint64_t *pc, uint64_t *sp);
const char *xxdebug_emul_loader_operation(void *state, uint64_t address);
uint64_t xxdebug_emul_range_end(void *state, uint64_t address, int code);
xxdebug_status xxdebug_emul_set_written_skip(void *state, uint64_t start, uint64_t end);
xxdebug_status xxdebug_emul_reset_written_pages(void *state);
xxdebug_status xxdebug_emul_set_instruction_limit(void *state, uint64_t limit);
uint64_t xxdebug_emul_flat_memory_size(void *state);
xxdebug_status xxdebug_emul_probe_elf_image(const char *path, xxdebug_format format, uint64_t *entry, xxdebug_elf_function_fn visit, void *context, int *executable);
void xxdebug_emul_note_entry(void *state, uint32_t id);
const char *xxdebug_emul_fault_detail(const void *state);
xxdebug_status xxdebug_emul_cil_probe(const char *path, unsigned *width);
uint64_t xxdebug_emul_cil_range_end(void *state, uint64_t address, int code);
xxdebug_status xxdebug_emul_cil_frame(void *state, size_t depth, xxdebug_cil_frame *frame);
xxdebug_status xxdebug_emul_cil_value(void *state, size_t depth, xxdebug_cil_slot slot, size_t index, xxdebug_cil_value *value, int write);
xxdebug_status xxdebug_emul_cil_decode(void *state, uint64_t address, char *text, size_t size, uint32_t *length);
uint64_t xxdebug_emul_dex_range_end(void *state, uint64_t address, int code);
xxdebug_status xxdebug_emul_dex_probe(const char *path, xxdebug_format format);
xxdebug_status xxdebug_emul_sparc_regs(void *state, uint64_t tid, xxdebug_sparc_regs *regs);
xxdebug_status xxdebug_emul_dex_frame(void *state, size_t depth, xxdebug_dex_frame *frame, size_t first, uint32_t *words, size_t capacity, uint16_t *input_words);
xxdebug_status xxdebug_emul_dex_set(void *state, size_t index, uint32_t word);
xxdebug_status xxdebug_emul_dex_decode(void *state, uint64_t address, char *text, size_t size, uint32_t *length);
xxdebug_status xxdebug_emul_fxsave(void *state, uint64_t tid, uint8_t bytes[512]);
xxdebug_status xxdebug_kvm_fxsave(void *state, uint64_t tid, uint8_t bytes[512]);

#endif
