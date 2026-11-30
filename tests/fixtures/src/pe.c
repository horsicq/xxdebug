/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* PE32/PE64 (no CRT): same logic as the other fixtures, kernel32 only */
#include <windows.h>

volatile LONG counter;

void __cdecl start(void)
{
    static const char msg[] = "hello from pe\r\n";
    DWORD written;

    __asm__ volatile(
        "mov $3, %%ecx\n"
        ".globl loop_top\n"
        "loop_top:\n"
        "incl %0\n"
        "loop loop_top\n"
        : "+m"(counter) : : "ecx", "memory");
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg, sizeof(msg) - 1,
        &written, NULL);
    __debugbreak();
    ExitProcess(7);
}
