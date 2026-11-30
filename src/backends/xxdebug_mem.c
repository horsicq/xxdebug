/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxdebug_mem.c - memory transfer shared by the native backends.
 *
 * Both the Windows Debug API and Linux ptrace backends move target memory
 * through an xxfclib xx_io process device: seek to the address, then read or
 * write in a loop. That loop is the same for both, so it lives here; each
 * backend keeps only its own fallback (ptrace PEEK/POKE, or the
 * VirtualProtectEx retry for read-only pages) for whatever the device could
 * not transfer.
 */
#include "../xxdebug_internal.h"

#include <xxfclib/io/xx_io.h>

#include <stdint.h>

size_t xxdebug_io_read(struct xx_io_device *io, uint64_t address, void *buffer, size_t size)
{
    uint8_t *out = (uint8_t *)buffer;
    size_t total = 0;

    if (io == NULL || xx_io_seek64(io, (int64_t)address, SEEK_SET) != 0) return 0;
    while (total < size) {
        ssize_t n = xx_io_read(io, out + total, size - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

size_t xxdebug_io_write(struct xx_io_device *io, uint64_t address, const void *buffer, size_t size)
{
    const uint8_t *in = (const uint8_t *)buffer;
    size_t total = 0;

    if (io == NULL || xx_io_seek64(io, (int64_t)address, SEEK_SET) != 0) return 0;
    while (total < size) {
        ssize_t n = xx_io_write(io, in + total, size - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}
