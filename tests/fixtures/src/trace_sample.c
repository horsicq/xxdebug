/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* A small PE32 program that is easy to trace: a short counting loop, one
 * line of output, and a deterministic exit code. Built with no CRT so the
 * emulator only needs a few kernel32 APIs. Packed with UPX for the
 * unpack-and-rebuild test (see xxdebugscript/tests/scripts/upx_unpack.ds). */
#include <windows.h>

static void put(const char *s, DWORD n) {
    DWORD w;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &w, NULL);
}

volatile unsigned counter;

void __cdecl start(void) {
    static const char msg[] = "trace sample: ";
    static const char nl[] = "\r\n";
    char digit[1];
    __asm__ volatile(
        "mov $5,%%ecx\n"
        ".globl loopmark\n"
        "loopmark:\n"
        "incl %0\n"
        "loop loopmark\n"
        : "+m"(counter) : : "ecx", "memory");
    put(msg, sizeof(msg) - 1);
    digit[0] = (char)('0' + (counter % 10));
    put(digit, 1);
    put(nl, sizeof(nl) - 1);
    ExitProcess(counter);
}
