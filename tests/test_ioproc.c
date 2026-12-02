/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xx_io process-memory device test: open the current process, read and write
 * its own memory through the xx_io_device interface, and check the effects.
 */
#include <xxfclib/io/xx_io.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__linux__)
#  include <fcntl.h>
#  include <unistd.h>
#endif

static int g_fail, g_checks;
#define CHECK(c) do { ++g_checks; if (!(c)) { \
    fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    ++g_fail; } } while (0)

volatile uint32_t g_marker = 0xAABBCCDDu;
static char g_text[32] = "hello-process-io";

int main(void) {
    xx_io_device *d = xx_io_process_open(0);   /* 0 = current process */
    uint32_t v = 0;
    char s[32];
    uint32_t nv = 0x11223344u;
    ssize_t w;

    CHECK(d != NULL);
    if (!d) { printf("%d checks, %d failures\n", g_checks, ++g_fail); return 1; }

    /* No fixed size for an address space. */
    CHECK(xx_io_total_size(d) == -1);

    /* Read a known 32-bit variable at its address. */
    CHECK(xx_io_seek64(d, (int64_t)(intptr_t)&g_marker, SEEK_SET) == 0);
    CHECK(xx_io_tell(d) == (int64_t)(intptr_t)&g_marker);
    CHECK(xx_io_read(d, &v, sizeof(v)) == (ssize_t)sizeof(v));
    CHECK(v == 0xAABBCCDDu);
    CHECK(xx_io_tell(d) == (int64_t)(intptr_t)&g_marker + 4);

    /* Read a known string. */
    memset(s, 0, sizeof(s));
    CHECK(xx_io_seek64(d, (int64_t)(intptr_t)g_text, SEEK_SET) == 0);
    CHECK(xx_io_read(d, s, sizeof(s)) > 0);
    CHECK(strcmp(s, "hello-process-io") == 0);

    /* Write the variable through the device and observe the real change. */
    CHECK(xx_io_seek64(d, (int64_t)(intptr_t)&g_marker, SEEK_SET) == 0);
    w = xx_io_write(d, &nv, sizeof(nv));
    CHECK(w == (ssize_t)sizeof(nv));
    CHECK(g_marker == 0x11223344u);

    /* SEEK_CUR is relative to the current address. */
    CHECK(xx_io_seek64(d, (int64_t)(intptr_t)&g_marker, SEEK_SET) == 0);
    CHECK(xx_io_seek64(d, 4, SEEK_CUR) == 0);
    CHECK(xx_io_tell(d) == (int64_t)(intptr_t)&g_marker + 4);

    xx_io_close(d);

    /* An implausible pid should fail to open (and not crash). */
    {
        xx_io_device *bad = xx_io_process_open(0x7ffffffeU);
        if (bad) xx_io_close(bad);   /* allowed, but reads would just fail */
    }

    /* Borrowed handle: the device must not close the caller's handle. */
#if defined(__linux__)
    {
        int fd = open("/proc/self/mem", O_RDWR);
        if (fd < 0) fd = open("/proc/self/mem", O_RDONLY);
        CHECK(fd >= 0);
        if (fd >= 0) {
            xx_io_device *h = xx_io_process_open_handle((void *)(intptr_t)fd);
            uint32_t hv = 0;
            CHECK(h != NULL);
            if (h) {
                CHECK(xx_io_seek64(h, (int64_t)(intptr_t)&g_marker, SEEK_SET) == 0);
                CHECK(xx_io_read(h, &hv, sizeof(hv)) == (ssize_t)sizeof(hv));
                CHECK(hv == g_marker);
                xx_io_close(h);   /* must NOT close fd */
            }
            /* fd is still usable => the device only borrowed it. */
            CHECK(lseek(fd, 0, SEEK_CUR) != (off_t)-1);
            close(fd);
        }
    }
#endif

    printf("%d checks, %d failures\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
