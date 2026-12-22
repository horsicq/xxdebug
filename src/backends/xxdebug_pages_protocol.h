#ifndef XXDEBUG_PAGES_PROTOCOL_H
#define XXDEBUG_PAGES_PROTOCOL_H
#include <stdint.h>
#define XXDEBUG_PAGE_SERVICE "xxdbg-pages-v1"
#define XXDEBUG_PAGE_MAGIC UINT64_C(0x5858504147455301)
#define XXDEBUG_AUTO_MAGIC (XXDEBUG_PAGE_MAGIC + 2)
#define XXPAGE_LIMIT 64
typedef struct xxpage_plan {
    uint64_t address[XXPAGE_LIMIT];
    uint32_t mode[XXPAGE_LIMIT];
    uint32_t count;
} xxpage_plan;
enum { XXPAGE_QUIT, XXPAGE_RESTORE, XXPAGE_WRITE, XXPAGE_ACCESS };
typedef struct xxpage_message {
    uint64_t magic, base, length;
    volatile uint32_t command, error;
} xxpage_message;

/* Keep the static registration ABI unchanged. */
typedef struct xxpage_auto {
    xxpage_message header;
    uint64_t stack, stack_size;
    xxpage_plan plan;
} xxpage_auto;
#endif
