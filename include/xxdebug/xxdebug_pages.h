/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef XXDEBUG_PAGES_H
#define XXDEBUG_PAGES_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Optional Linux target-side API. Call once after launch under CXDebugger.
 * The application owns this private, page-aligned RW data allocation for
 * the rest of the process. Do not fork, unmap, change permissions, or pass
 * this buffer to the kernel while monitoring it. Returns an errno value. */
int xxdebug_register_pages(void *base, size_t length);
#ifdef __cplusplus
}
#endif
#endif
