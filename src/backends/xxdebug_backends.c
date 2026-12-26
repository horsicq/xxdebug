/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Backend lookup; each engine is compiled only where it can work. */
#include "../xxdebug_internal.h"

#ifdef XXDEBUG_HAVE_EMUL
#include <xxemul/xxemul_config.h>
#include <xxemul/xxemul.h>
#endif

#if defined(XXDEBUG_HAVE_EMUL) && XXEMUL_ENABLE_ATARIST
#include <xxemul/xxemul_atarist.h>
#endif

#if defined(XXDEBUG_HAVE_EMUL) && (XXEMUL_ENABLE_WIN16 || XXEMUL_ENABLE_OS2 || XXEMUL_ENABLE_AMIGAOS)
#include <xxemul/xxemul_legacy.h>
#endif

int xxdebug_probe_hunk_layout(uint64_t size, int (*read_at)(void *, uint64_t, void *, size_t), void *context)
{
#if defined(XXDEBUG_HAVE_EMUL) && XXEMUL_ENABLE_AMIGAOS
    return xxemul_probe_hunk_layout(size, read_at, context);
#else
    (void)size; (void)read_at; (void)context;
    return 0;
#endif
}

int xxdebug_probe_ne_layout(uint64_t size, uint32_t offset, const void *header, size_t length,
                                 int (*read_at)(void *, uint64_t, void *, size_t), void *context)
{
#if defined(XXDEBUG_HAVE_EMUL) && XXEMUL_ENABLE_WIN16
    return xxemul_probe_ne_layout(size, offset, header, length, read_at, context);
#else
    (void)size; (void)offset; (void)header; (void)length; (void)read_at; (void)context;
    return 0;
#endif
}

int xxdebug_probe_lx_layout(struct xx_io_device *io, uint32_t offset)
{
#if defined(XXDEBUG_HAVE_EMUL) && XXEMUL_ENABLE_OS2
    return xxemul_probe_lx_layout(io, offset);
#else
    (void)io; (void)offset;
    return 0;
#endif
}

int xxdebug_atari_relocations_valid(uint32_t length, const void *stream, size_t size)
{
#if defined(XXDEBUG_HAVE_EMUL) && XXEMUL_ENABLE_ATARIST
    return xxemul_atari_relocations_valid(length, stream, size);
#else
    (void)length;
    (void)stream;
    (void)size;
    return 0;
#endif
}

xxdebug_status xxdebug_probe_8bit_image(xxdebug_format format, const void *data, size_t size, uint64_t *entry)
{
    if (!entry || !data || (format != XXDEBUG_FORMAT_CBM_PRG && format != XXDEBUG_FORMAT_S19_6800 && format != XXDEBUG_FORMAT_S19_6809))
        return XXDEBUG_E_INVALID_ARGUMENT;
    *entry = 0;
    if (!size || size > (format == XXDEBUG_FORMAT_CBM_PRG ? 65538u : 1024u * 1024u)) return XXDEBUG_E_BAD_IMAGE;
#ifdef XXDEBUG_HAVE_EMUL
    xxemul_image_format image;
    if (format == XXDEBUG_FORMAT_CBM_PRG) {
        if (!XXEMUL_ENABLE_MOS65XX) return XXDEBUG_E_UNSUPPORTED;
        image = XXEMUL_IMAGE_CBM_PRG;
    } else {
        if (!XXEMUL_ENABLE_M680X) return XXDEBUG_E_UNSUPPORTED;
        image = format == XXDEBUG_FORMAT_S19_6809 ? XXEMUL_IMAGE_S19_6809 : XXEMUL_IMAGE_S19_6800;
    }
    xxemul_status status;
    xxemul *emu = xxemul_create_image(image, data, size, &status);
    if (!emu) return status == XXEMUL_STATUS_OUT_OF_MEMORY ? XXDEBUG_E_OUT_OF_MEMORY : XXDEBUG_E_BAD_IMAGE;
    status = xxemul_get_current_address(emu, entry);
    xxemul_destroy(emu);
    return status == XXEMUL_STATUS_OK ? XXDEBUG_OK : XXDEBUG_E_BAD_IMAGE;
#else
    return XXDEBUG_E_UNSUPPORTED;
#endif
}

int xxdebug_select_macho_slice(const void *prefix, size_t prefix_size, uint64_t file_size,
                              uint64_t *offset_out, uint64_t *length_out, uint32_t *cpu_out, uint32_t *subtype_out)
{
    return xxdebug_select_macho_slice_for(0, prefix, prefix_size, file_size, offset_out, length_out, cpu_out, subtype_out);
}

int xxdebug_select_macho_slice_for(xxdebug_format requested, const void *prefix, size_t prefix_size, uint64_t file_size,
                              uint64_t *offset_out, uint64_t *length_out, uint32_t *cpu_out, uint32_t *subtype_out)
{
#ifdef XXDEBUG_HAVE_EMUL
    xxemul_image_format image = 0;
    if (requested) {
        if (requested < XXDEBUG_FORMAT_MACHO_I386 || requested > XXDEBUG_FORMAT_MACHO_ARM64E) return 0;
        image = XXEMUL_IMAGE_MACHO_I386 + (requested - XXDEBUG_FORMAT_MACHO_I386);
    }
    return xxemul_select_macho_slice_for(image, prefix, prefix_size, file_size, offset_out, length_out, cpu_out, subtype_out);
#else
    (void)prefix;
    (void)prefix_size;
    (void)file_size;
    (void)requested;
    (void)offset_out;
    (void)length_out;
    (void)cpu_out;
    (void)subtype_out;
    return 0;
#endif
}

int xxdebug_probe_macho_entry(const void *prefix, size_t prefix_size, uint64_t file_size)
{
#ifdef XXDEBUG_HAVE_EMUL
    return xxemul_probe_macho_entry(prefix, prefix_size, file_size);
#else
    (void)prefix;
    (void)prefix_size;
    (void)file_size;
    return 0;
#endif
}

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
                (XXEMUL_ENABLE_SPARC && mode == XXDEBUG_MODE_SPARC32) ||
                (XXEMUL_ENABLE_RISCV && mode == XXDEBUG_MODE_RISCV32) || (XXEMUL_ENABLE_SPU && mode == XXDEBUG_MODE_SPU));
        case XXDEBUG_FORMAT_ELF64:
            return XXEMUL_ENABLE_ELF && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_64) ||
                (XXEMUL_ENABLE_ARM && mode == XXDEBUG_MODE_ARM64) ||
                (XXEMUL_ENABLE_MIPS && (mode == XXDEBUG_MODE_MIPS64 || mode == XXDEBUG_MODE_MIPS64_BE)) ||
                (XXEMUL_ENABLE_PPC && (mode == XXDEBUG_MODE_PPC64_LE || mode == XXDEBUG_MODE_PPC64_BE)) ||
                (XXEMUL_ENABLE_SPARC && mode == XXDEBUG_MODE_SPARC64) ||
                (XXEMUL_ENABLE_RISCV && mode == XXDEBUG_MODE_RISCV64));
        case XXDEBUG_FORMAT_MACHO_I386: return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_32;
        case XXDEBUG_FORMAT_MACHO_X64: return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_64;
        case XXDEBUG_FORMAT_MACHO_ARM: return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_ARM && arm32;
        case XXDEBUG_FORMAT_MACHO_ARM64: return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_ARM && mode == XXDEBUG_MODE_ARM64;
        case XXDEBUG_FORMAT_MACHO_ARM64E: return XXEMUL_ENABLE_DARWIN && XXEMUL_ENABLE_ARM && mode == XXDEBUG_MODE_ARM64E;
        case XXDEBUG_FORMAT_MACHO32:
            return XXEMUL_ENABLE_DARWIN && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_32) || (XXEMUL_ENABLE_ARM && arm32));
        case XXDEBUG_FORMAT_MACHO64:
            return XXEMUL_ENABLE_DARWIN && ((XXEMUL_ENABLE_X86 && mode == XXDEBUG_MODE_X86_64) ||
                (XXEMUL_ENABLE_ARM && (mode == XXDEBUG_MODE_ARM64 || mode == XXDEBUG_MODE_ARM64E)));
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
