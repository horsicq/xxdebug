/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Backend lookup; each engine is compiled only where it can work. */
#include "../xxdebug_internal.h"

#ifdef XXDEBUG_HAVE_EMUL
#include <xxemul/xxemul_config.h>
#endif

int xxdebug_emulator_supports_target(xxdebug_format format, xxdebug_mode mode)
{
#ifdef XXDEBUG_HAVE_EMUL
    int arm32 = mode == XXDEBUG_MODE_ARM_A32 || mode == XXDEBUG_MODE_ARM_T32;
    switch (format) {
        case XXDEBUG_FORMAT_COM:
        case XXDEBUG_FORMAT_MZ:
        case XXDEBUG_FORMAT_DOS_EXE: return XXEMUL_ENABLE_MSDOS && XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_16;
        case XXDEBUG_FORMAT_WINDOWS_NE: return XXEMUL_ENABLE_WIN16 && XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_16;
        case XXDEBUG_FORMAT_OS2_LX: return XXEMUL_ENABLE_OS2 && XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_32;
        case XXDEBUG_FORMAT_PE32:
            return XXEMUL_ENABLE_WINDOWS && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_32) || (XXEMUL_ENABLE_ARM && arm32));
        case XXDEBUG_FORMAT_PE64:
            return XXEMUL_ENABLE_WINDOWS && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_64) ||
                (XXEMUL_ENABLE_ARM && mode == XXDEBUG_MODE_ARM64) || (XXEMUL_ENABLE_IA64 && mode == XXDEBUG_MODE_IA64));
        case XXDEBUG_FORMAT_ELF32:
            return XXEMUL_ENABLE_ELF && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_32) || (XXEMUL_ENABLE_ARM && arm32) ||
                (XXEMUL_ENABLE_MIPS && (mode == XXDEBUG_MODE_MIPS32 || mode == XXDEBUG_MODE_MIPS32_BE)) ||
                (XXEMUL_ENABLE_PPC && (mode == XXDEBUG_MODE_PPC32_LE || mode == XXDEBUG_MODE_PPC32_BE)) ||
                (XXEMUL_ENABLE_RISCV && mode == XXDEBUG_MODE_RISCV32) || (XXEMUL_ENABLE_SPU && mode == XXDEBUG_MODE_SPU));
        case XXDEBUG_FORMAT_ELF64:
            return XXEMUL_ENABLE_ELF && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_64) ||
                (XXEMUL_ENABLE_ARM && mode == XXDEBUG_MODE_ARM64) ||
                (XXEMUL_ENABLE_MIPS && (mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE)) ||
                (XXEMUL_ENABLE_PPC && (mode == XXDEBUG_MODE_PPC64_LE || mode == XXDEBUG_MODE_PPC64_BE)) ||
                (XXEMUL_ENABLE_RISCV && mode == XXDEBUG_MODE_RISCV64));
        case XXDEBUG_FORMAT_MACHO64:
            return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_ARM && (mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM64E);
        case XXDEBUG_FORMAT_AMIGA_HUNK: return XXEMUL_ENABLE_AMIGAOS && XXEMUL_ENABLE_M68K && mode == XXDEBUG_MODE_M68K;
        case XXDEBUG_FORMAT_ATARI_PRG: return XXEMUL_ENABLE_ATARIST && XXEMUL_ENABLE_M68K && mode == XXDEBUG_MODE_M68K;
        case XXDEBUG_FORMAT_CPM_Z80: return XXEMUL_ENABLE_CPM && XXEMUL_ENABLE_Z80 && mode == XXDEBUG_MODE_Z80;
        case XXDEBUG_FORMAT_CPM_8080: return XXEMUL_ENABLE_CPM && XXEMUL_ENABLE_Z80 && mode == XXDEBUG_MODE_8080;
        case XXDEBUG_FORMAT_CBM_PRG: return XXEMUL_ENABLE_MOS65XX && mode == XXDEBUG_MODE_MOS6502;
        case XXDEBUG_FORMAT_S19_6800: return XXEMUL_ENABLE_M680X && mode == XXDEBUG_MODE_MC6800;
        case XXDEBUG_FORMAT_S19_6809: return XXEMUL_ENABLE_M680X && mode == XXDEBUG_MODE_MC6809;
        case XXDEBUG_FORMAT_APK:
        case XXDEBUG_FORMAT_DEX: return XXEMUL_ENABLE_DEX && mode == XXDEBUG_MODE_DALVIK;
        case XXDEBUG_FORMAT_CIL: return XXEMUL_ENABLE_DOTNET && (mode == XXDEBUG_MODE_CIL32 || mode == XXDEBUG_MODE_CIL64);
        default: return 0;
    }
#else
    (void)format;
    (void)mode;
    return 0;
#endif
}

#if !defined(XXDEBUG_HAVE_WINDOWS)
const xxdebug_backend *xxdebug_backend_windows(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_MACOS)
const xxdebug_backend *xxdebug_backend_macos(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_LINUX)
const xxdebug_backend *xxdebug_backend_linux(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_EMUL)
const xxdebug_backend *xxdebug_backend_emul(void)
{
    return NULL;
}
#endif

const xxdebug_backend *xxdebug_backend_native(void)
{
#if defined(XXDEBUG_HAVE_WINDOWS)
    return xxdebug_backend_windows();
#elif defined(XXDEBUG_HAVE_LINUX)
    return xxdebug_backend_linux();
#elif defined(XXDEBUG_HAVE_MACOS)
    return xxdebug_backend_macos();
#else
    return NULL;
#endif
}
