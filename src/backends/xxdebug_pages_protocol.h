#ifndef XXDEBUG_PAGES_PROTOCOL_H
#define XXDEBUG_PAGES_PROTOCOL_H
#include <stdint.h>
#define XXDEBUG_PAGE_SERVICE "xxdbg-pages-v1"
#define XXDEBUG_PAGE_MAGIC UINT64_C(0x5858504147455301)
enum { XXPAGE_QUIT, XXPAGE_RESTORE, XXPAGE_WRITE, XXPAGE_ACCESS };
typedef struct xxpage_message {
    uint64_t magic, base, length;
    volatile uint32_t command, error;
} xxpage_message;
#endif
