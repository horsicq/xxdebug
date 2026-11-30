/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include <windows.h>
/* Exported so the export-based symbol resolver has something to name. */
__declspec(dllexport) int xxSecretExport(int a) { return a + 1; }
void __cdecl start(void) { ExitProcess((UINT)xxSecretExport(4)); }
