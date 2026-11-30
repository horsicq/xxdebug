/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxcdbg_script.c - the DEBUGGER / DUMPER / DUMPER_PE script classes and the
 * init() driver. See xxcdbg_script.h.
 *
 * Built on xxfclib's embedded JavaScript interpreter (xx_js), the same one
 * die_engine uses for signature scripts. The file under debug is bound as a
 * small PE / Binary object; the process is driven through the xxcdbg API.
 */
#include "xxcdebug/xxcdbg_script.h"

#include <xxfclib/js/xx_js.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ PE view  */

/* Just enough of a PE to answer a debugger script's questions, parsed from
 * the file on disk. Non-PE files leave section_count 0. */
typedef struct {
    char name[9];
    uint32_t va;
    uint32_t vsize;
    uint32_t raw;
    uint32_t rawsize;
} PeSection;

typedef struct {
    int is_pe;
    int is64;
    uint64_t image_base;
    uint32_t entry_rva;
    uint32_t nt_offset;
    uint16_t opt_magic;
    uint16_t section_count;
    uint32_t size_of_headers;
    uint32_t section_alignment;
    uint32_t file_alignment;
    PeSection sections[96];
} PeView;

/* ------------------------------------------------------------ state  */

typedef struct {
    uint8_t *data;
    size_t size;
    int is_pe;
    uint64_t base;
} DumpEntry;

typedef struct {
    uint32_t id; /* xxcdbg breakpoint id */
    JSVal cb;    /* owned */
    int shots;   /* 0 = unlimited */
    int used;
} BpEntry;

struct xxcdbg_script {
    xxcdbg *dbg;
    JSCtx *js;

    uint8_t *file; /* target bytes on disk */
    size_t file_size;
    PeView pe;

    /* launch */
    xxcdbg_format format;
    xxcdbg_launch_flags flags;
    int argc;
    const char *const *argv;
    const char *workdir;
    char *target_path;

    /* session */
    JSVal create_cb;
    JSVal step_cb;
    int wants_debug;

    uint64_t image_base; /* from PROCESS_CREATED */
    uint64_t entry_addr;
    xxcdbg_mode mode;

    BpEntry *bps;
    int bp_count, bp_cap;

    DumpEntry *dumps;
    int dump_count, dump_cap;

    int pending_resume; /* 0 continue, 1 step, 2 stop */
    int stop;
    int exited;
    int exit_code;

    char *error;
};

/* ------------------------------------------------------------ util  */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint64_t arg_u64(JSCtx *c, int argc, JSVal *argv, int i)
{
    if (i >= argc) return 0;
    return (uint64_t)(int64_t)js_to_number(c, argv[i]);
}
static int arg_int(JSCtx *c, int argc, JSVal *argv, int i, int def)
{
    if (i >= argc || js_is_undefined(argv[i])) return def;
    return (int)js_to_int64(c, argv[i]);
}

static void set_error(xxcdbg_script *s, const char *msg)
{
    free(s->error);
    s->error = msg ? strdup(msg) : NULL;
}

/* ------------------------------------------------------------ PE parse  */

static void pe_parse(PeView *pe, const uint8_t *data, size_t size)
{
    uint32_t nt, opt, sects;
    int i;

    memset(pe, 0, sizeof(*pe));
    if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') return;
    nt = rd32(data + 0x3c);
    if ((size_t)nt + 24 > size) return;
    if (data[nt] != 'P' || data[nt + 1] != 'E' || data[nt + 2] || data[nt + 3]) return;
    pe->is_pe = 1;
    pe->nt_offset = nt;
    pe->section_count = rd16(data + nt + 6);
    opt = nt + 24;
    pe->opt_magic = rd16(data + opt);
    pe->is64 = pe->opt_magic == 0x20b;
    pe->entry_rva = rd32(data + opt + 16);
    pe->section_alignment = rd32(data + opt + 32);
    pe->file_alignment = rd32(data + opt + 36);
    if (pe->is64) {
        pe->image_base = (uint64_t)rd32(data + opt + 24) | ((uint64_t)rd32(data + opt + 28) << 32);
        pe->size_of_headers = rd32(data + opt + 60);
    } else {
        pe->image_base = rd32(data + opt + 28);
        pe->size_of_headers = rd32(data + opt + 60);
    }
    sects = opt + rd16(data + nt + 20);
    if (pe->section_count > 96) pe->section_count = 96;
    for (i = 0; i < pe->section_count; i++) {
        const uint8_t *sh = data + sects + (size_t)i * 40;
        if ((size_t)(sects + (size_t)(i + 1) * 40) > size) {
            pe->section_count = (uint16_t)i;
            break;
        }
        memcpy(pe->sections[i].name, sh, 8);
        pe->sections[i].name[8] = 0;
        pe->sections[i].vsize = rd32(sh + 8);
        pe->sections[i].va = rd32(sh + 12);
        pe->sections[i].rawsize = rd32(sh + 16);
        pe->sections[i].raw = rd32(sh + 20);
    }
}

/* ------------------------------------------------------------ registers  */

/* Map a register name to a slot in xxcdbg_x86_regs. Returns:
 * 0 gpr[idx], 1 ip, 2 flags, -1 unknown. */
static int reg_slot(const char *name, int *gpr)
{
    static const char *const g[16] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    char lower[16];
    size_t i;
    *gpr = -1;
    for (i = 0; name[i] && i < sizeof(lower) - 1; i++) {
        char c = name[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    lower[i] = 0;
    if (!strcmp(lower, "pc")) return 1;
    if (!strcmp(lower, "ip") || !strcmp(lower, "eip") || !strcmp(lower, "rip")) return 1;
    if (!strcmp(lower, "flags") || !strcmp(lower, "eflags") || !strcmp(lower, "rflags")) return 2;
    /* strip an e/r prefix on the classic eight (eax, rax, ...). */
    {
        const char *core = lower;
        if ((lower[0] == 'e' || lower[0] == 'r') && lower[1] && lower[2] && !lower[3]) core = lower + 1;
        for (i = 0; i < 16; i++) {
            if (!strcmp(core, g[i]) || !strcmp(lower, g[i])) {
                *gpr = (int)i;
                return 0;
            }
        }
    }
    return -1;
}

static int reg_get(xxcdbg_script *s, const char *name, uint64_t *out)
{
    xxcdbg_x86_regs r;
    int gpr, kind;
    if (xxcdbg_get_regs(s->dbg, 0, &r) != XXCDBG_OK) return 0;
    kind = reg_slot(name, &gpr);
    if (kind == 1) {
        *out = r.pc;
        return 1;
    }
    if (kind == 2) {
        *out = r.flags;
        return 1;
    }
    if (kind == 0) {
        *out = r.gpr[gpr];
        return 1;
    }
    return 0;
}

static int reg_set(xxcdbg_script *s, const char *name, uint64_t value)
{
    xxcdbg_x86_regs r;
    int gpr, kind;
    if (xxcdbg_get_regs(s->dbg, 0, &r) != XXCDBG_OK) return 0;
    kind = reg_slot(name, &gpr);
    if (kind == 1) r.ip += (int64_t)value - (int64_t)r.pc; /* keep seg base */
    else if (kind == 2) r.flags = value;
    else if (kind == 0) r.gpr[gpr] = value;
    else return 0;
    return xxcdbg_set_regs(s->dbg, 0, &r) == XXCDBG_OK;
}

/* ------------------------------------------------------------ dumps  */

static int dump_add(xxcdbg_script *s, uint8_t *data, size_t size, int is_pe, uint64_t base)
{
    DumpEntry *e;
    if (s->dump_count == s->dump_cap) {
        int n = s->dump_cap ? s->dump_cap * 2 : 8;
        s->dumps = (DumpEntry *)realloc(s->dumps, (size_t)n * sizeof(*s->dumps));
        s->dump_cap = n;
    }
    e = &s->dumps[s->dump_count];
    e->data = data;
    e->size = size;
    e->is_pe = is_pe;
    e->base = base;
    return s->dump_count++;
}

static DumpEntry *dump_of(xxcdbg_script *s, JSCtx *c, JSVal self)
{
    JSVal h = js_get(c, self, "_h");
    int i = (int)js_to_int64(c, h);
    js_release(c, h);
    if (i < 0 || i >= s->dump_count) return NULL;
    return &s->dumps[i];
}

/* ------------------------------------------------------------ PE rebuild  */

#define REB_MAX_IMPORTS 1024
#define REB_MAX_MODULES 32

typedef struct {
    char name[128];
    int is_crt;
} RebFunc;
typedef struct {
    uint32_t iat_rva;
    int first, count;
    char module[48];
} RebMod;

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Is a name one of the C-runtime imports the emulator maps to msvcrt? A
 * lower-case or underscore-led name is the practical signal. */
static int name_is_crt(const char *n)
{
    return n[0] == '_' || (n[0] >= 'a' && n[0] <= 'z');
}

/*
 * Rebuild a loadable PE from the running image with its entry point at oep.
 * Raw section data is taken from memory (packed sections come out unpacked),
 * and - because a dumped packer image has a bound IAT with no matching import
 * descriptors - the import table is reconstructed by scanning the image for
 * runs of pointers the debugger can name, then writing fresh descriptors,
 * import-name tables and hint/name strings into a grown final section.
 */
static uint8_t *rebuild_pe(xxcdbg_script *s, uint64_t oep, size_t *out)
{
    uint64_t base = s->image_base ? s->image_base : s->pe.image_base;
    uint8_t *img = NULL, *file = NULL;
    size_t img_size, got = 0;
    uint32_t nt, opt, soh, falign, salign, soi, dirbase, imp_rva, imp_size;
    uint32_t nsec, i, entry_rva, pstride;
    int is64;
    RebFunc funcs[REB_MAX_IMPORTS];
    uint32_t func_slot_rva[REB_MAX_IMPORTS];
    int func_count = 0;
    RebMod mods[REB_MAX_MODULES];
    int mod_count = 0;
    uint32_t stub_iat[REB_MAX_MODULES];
    int stub_iat_count = 0;
    uint8_t hdr[0x400];
    size_t hr = 0;
    uint32_t new_rva, cursor, desc_rva;
    uint32_t last_va = 0;
    int last_sec = -1;
    uint32_t reloc_rva = 0, reloc_size = 0, reloc_dest = 0;
    uint8_t *relbuf = NULL; /* the base-relocation blob, if available */

    /* headers */
    if (xxcdbg_read_memory(s->dbg, base, hdr, sizeof(hdr), &hr) != XXCDBG_OK || hr < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z') return NULL;
    nt = rd32(hdr + 0x3c);
    if (nt + 24u > sizeof(hdr) || hdr[nt] != 'P' || hdr[nt + 1] != 'E') return NULL;
    opt = nt + 24;
    is64 = rd16(hdr + opt) == 0x20b;
    pstride = is64 ? 8u : 4u;
    nsec = rd16(hdr + nt + 6);
    soi = rd32(hdr + opt + 56);
    soh = rd32(hdr + opt + 60);
    salign = rd32(hdr + opt + 32);
    falign = rd32(hdr + opt + 36);
    if (falign == 0) falign = 0x200;
    if (salign == 0) salign = 0x1000;
    dirbase = opt + (is64 ? 112u : 96u);
    imp_rva = rd32(hdr + dirbase + 8);
    imp_size = rd32(hdr + dirbase + 12);
    if (soi == 0 || soi > 256u * 1024u * 1024u) return NULL;
    img_size = soi;
    img = (uint8_t *)malloc(img_size);
    if (!img) return NULL;
    memset(img, 0, img_size);
    xxcdbg_read_memory(s->dbg, base, img, img_size, &got);

    /* Base relocations, if the unpacked image still exposes a valid table
     * (data directory 5). Validate by walking the blocks; keep a private
     * copy since the image buffer is grown (reallocated) below. */
    reloc_rva = rd32(hdr + dirbase + 40);
    reloc_size = rd32(hdr + dirbase + 44);
    if (reloc_rva != 0 && reloc_size >= 8u && (size_t)reloc_rva + reloc_size <= img_size) {
        uint32_t off = 0;
        int valid = 1;
        while (off + 8u <= reloc_size) {
            uint32_t block = rd32(img + reloc_rva + off + 4);
            if (block < 8u || off + block > reloc_size) {
                valid = (off > 0); /* accept what parsed cleanly so far */
                break;
            }
            off += block;
        }
        if (valid) {
            if (off != 0 && off < reloc_size) reloc_size = off;
            relbuf = (uint8_t *)malloc(reloc_size);
            if (relbuf) memcpy(relbuf, img + reloc_rva, reloc_size);
        }
    }
    if (relbuf == NULL) reloc_size = 0;

    /* note the stub's own IAT runs, from the existing descriptors, so the
     * scan below does not mistake them for the program's imports. */
    if (imp_rva && (size_t)imp_rva + 20 <= img_size) {
        uint32_t d = imp_rva;
        while (d + 20 <= img_size && stub_iat_count < REB_MAX_MODULES) {
            uint32_t iat = rd32(img + d + 16);
            uint32_t modrva = rd32(img + d + 12);
            if (rd32(img + d) == 0 && modrva == 0 && iat == 0) break;
            if (iat) stub_iat[stub_iat_count++] = iat;
            d += 20;
        }
    }

    /* scan for runs of nameable pointers = the program's IAT(s). */
    {
        uint32_t a = salign;
        int in_run = 0;
        while ((size_t)a + pstride <= img_size && func_count < REB_MAX_IMPORTS) {
            uint64_t v = is64 ? ((uint64_t)rd32(img + a) | ((uint64_t)rd32(img + a + 4) << 32)) : rd32(img + a);
            const char *n = v ? xxcdbg_symbol_name(s->dbg, v) : NULL;
            int is_stub = 0, k;
            for (k = 0; k < stub_iat_count; k++)
                if (a >= stub_iat[k] && a < stub_iat[k] + 256) is_stub = 1;
            if (n && !is_stub) {
                if (!in_run) {
                    if (mod_count >= REB_MAX_MODULES) break;
                    mods[mod_count].iat_rva = a;
                    mods[mod_count].first = func_count;
                    mods[mod_count].count = 0;
                    /* module chosen from the first function's flavour. */
                    snprintf(mods[mod_count].module, sizeof(mods[mod_count].module), "%s", name_is_crt(n) ? "msvcrt.dll" : "kernel32.dll");
                    in_run = 1;
                }
                snprintf(funcs[func_count].name, sizeof(funcs[func_count].name), "%s", n);
                funcs[func_count].is_crt = name_is_crt(n);
                func_slot_rva[func_count] = a;
                func_count++;
                mods[mod_count].count++;
            } else if (in_run) {
                mod_count++;
                in_run = 0;
            }
            a += pstride;
        }
        if (in_run) mod_count++;
    }

    /* find the last section (highest VA) to grow for the new import data. */
    {
        uint32_t sects = opt + rd16(hdr + nt + 20);
        for (i = 0; i < nsec && i < 96; i++) {
            uint32_t va = rd32(img + sects + i * 40 + 12);
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            if (va + vs > last_va) {
                last_va = va + vs;
                last_sec = (int)i;
            }
        }
        (void)sects;
    }

    /* lay out the new import blob at the end of the image. */
    new_rva = (img_size + salign - 1) / salign * salign;
    {
        uint32_t need;
        uint8_t *ni;
        int m, f;
        uint32_t sects = opt + rd16(hdr + nt + 20);

        desc_rva = new_rva;
        cursor = new_rva + (uint32_t)(mod_count + 1) * 20u;
        /* import name tables (one per module) */
        for (m = 0; m < mod_count; m++) {
            mods[m].iat_rva = mods[m].iat_rva; /* keep */
            /* store ILT start temporarily in stub_iat unused space via a
             * parallel array */
        }
        {
            uint32_t ilt_rva[REB_MAX_MODULES];
            uint32_t name_rva[REB_MAX_IMPORTS];
            uint32_t modname_rva[REB_MAX_MODULES];
            for (m = 0; m < mod_count; m++) {
                ilt_rva[m] = cursor;
                cursor += (uint32_t)(mods[m].count + 1) * pstride;
            }
            for (f = 0; f < func_count; f++) {
                name_rva[f] = cursor;
                cursor += 2u + (uint32_t)strlen(funcs[f].name) + 1u;
                if (cursor & 1u) cursor++;
            }
            for (m = 0; m < mod_count; m++) {
                modname_rva[m] = cursor;
                cursor += (uint32_t)strlen(mods[m].module) + 1u;
                if (cursor & 1u) cursor++;
            }
            if (reloc_size) {
                cursor = (cursor + 3u) & ~3u;
                reloc_dest = cursor;
                cursor += reloc_size;
            }
            need = cursor - new_rva;
            if (new_rva > 256u * 1024u * 1024u || need > 16u * 1024u * 1024u) {
                free(img);
                free(relbuf);
                return NULL;
            }
            /* grow the image buffer to hold the new region. */
            {
                uint32_t new_soi = (cursor + salign - 1) / salign * salign;
                uint8_t *bigger = (uint8_t *)realloc(img, new_soi);
                if (!bigger) {
                    free(img);
                    free(relbuf);
                    return NULL;
                }
                img = bigger;
                memset(img + img_size, 0, new_soi - img_size);
                ni = img;
                /* descriptors */
                for (m = 0; m < mod_count; m++) {
                    uint8_t *d = ni + desc_rva + (uint32_t)m * 20u;
                    put32(d + 0, ilt_rva[m]);       /* OriginalFirstThunk */
                    put32(d + 12, modname_rva[m]);  /* Name */
                    put32(d + 16, mods[m].iat_rva); /* FirstThunk */
                }
                /* ILT entries -> name RVAs */
                for (m = 0; m < mod_count; m++) {
                    uint32_t e = ilt_rva[m];
                    for (f = 0; f < mods[m].count; f++) {
                        put32(ni + e, name_rva[mods[m].first + f]);
                        if (is64) put32(ni + e + 4, 0);
                        e += pstride;
                    }
                }
                /* hint/name entries */
                for (f = 0; f < func_count; f++) {
                    uint8_t *e = ni + name_rva[f];
                    e[0] = 0;
                    e[1] = 0;
                    memcpy(e + 2, funcs[f].name, strlen(funcs[f].name) + 1);
                }
                for (m = 0; m < mod_count; m++) memcpy(ni + modname_rva[m], mods[m].module, strlen(mods[m].module) + 1);

                /* patch headers in img: entry, import dir, sizeofimage, and
                 * grow the last section to cover the new region. */
                entry_rva = (uint32_t)(oep - base);
                put32(img + opt + 16, entry_rva);
                put32(img + dirbase + 8, mod_count ? desc_rva : imp_rva);
                put32(img + dirbase + 12, mod_count ? (uint32_t)(mod_count + 1) * 20u : imp_size);
                put32(img + opt + 56, new_soi);
                /* Base relocations: restore the table when available, else
                 * mark the image as having its relocations stripped. */
                {
                    uint16_t ch = rd16(img + nt + 22);
                    if (reloc_size && relbuf) {
                        memcpy(img + reloc_dest, relbuf, reloc_size);
                        put32(img + dirbase + 40, reloc_dest);
                        put32(img + dirbase + 44, reloc_size);
                        ch &= (uint16_t)~0x0001u; /* not RELOCS_STRIPPED */
                    } else {
                        put32(img + dirbase + 40, 0);
                        put32(img + dirbase + 44, 0);
                        ch |= 0x0001u; /* RELOCS_STRIPPED */
                    }
                    img[nt + 22] = (uint8_t)ch;
                    img[nt + 23] = (uint8_t)(ch >> 8);
                }
                if (last_sec >= 0) {
                    uint8_t *sh = img + sects + (uint32_t)last_sec * 40;
                    uint32_t lva = rd32(sh + 12);
                    put32(sh + 8, new_soi - lva); /* VirtualSize */
                }
                img_size = new_soi;
            }
        }
    }

    /* emit the file: headers, then each section's raw = its virtual bytes. */
    {
        uint32_t sects = opt + rd16(hdr + nt + 20);
        uint32_t hdr_raw = (soh + falign - 1) / falign * falign;
        uint32_t pos = hdr_raw, cap;
        cap = hdr_raw;
        for (i = 0; i < nsec && i < 96; i++) {
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            cap += (vs + falign - 1) / falign * falign;
        }
        file = (uint8_t *)calloc(1, cap);
        if (!file) {
            free(img);
            free(relbuf);
            return NULL;
        }
        memcpy(file, img, soh);
        for (i = 0; i < nsec && i < 96; i++) {
            uint8_t *sh = file + sects + i * 40;
            uint32_t va = rd32(img + sects + i * 40 + 12);
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            uint32_t rs = (vs + falign - 1) / falign * falign;
            if (vs && (size_t)va + vs <= img_size) memcpy(file + pos, img + va, vs);
            put32(sh + 16, rs);
            put32(sh + 20, pos);
            pos += rs;
        }
        *out = cap;
        free(img);
    }
    free(relbuf);
    return file;
}

/* ------------------------------------------------------------ DUMPER  */

static JSVal dumper_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxcdbg_script *)u, c, self);
    (void)argc;
    (void)argv;
    return js_num(e ? (double)e->size : 0.0);
}
static JSVal dumper_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxcdbg_script *)u, c, self);
    size_t off = (size_t)arg_u64(c, argc, argv, 0);
    size_t w = (size_t)arg_int(c, argc, argv, 1, 1);
    uint64_t v = 0;
    size_t i;
    if (!e || w == 0 || w > 8 || off + w > e->size) return js_num(0.0);
    for (i = 0; i < w; i++) v |= (uint64_t)e->data[off + i] << (i * 8);
    return js_num((double)v);
}
static JSVal dumper_save(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxcdbg_script *)u, c, self);
    char *path;
    FILE *f;
    int ok = 0;
    if (!e || argc < 1) return js_bool(0);
    path = js_to_cstr(c, argv[0]);
    f = fopen(path, "wb");
    if (f) {
        ok = fwrite(e->data, 1, e->size, f) == e->size;
        fclose(f);
    }
    free(path);
    return js_bool(ok);
}
static JSVal dumper_is_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxcdbg_script *)u, c, self);
    (void)argc;
    (void)argv;
    return js_bool(e ? e->is_pe : 0);
}

static JSVal make_dumper(xxcdbg_script *s, int index, int is_pe)
{
    JSCtx *c = s->js;
    JSVal o = js_new_object(c);
    js_set(c, o, "_h", js_num((double)index));
    js_def_method(c, o, "size", dumper_size, 0, s);
    js_def_method(c, o, "read", dumper_read, 2, s);
    js_def_method(c, o, "save", dumper_save, 1, s);
    js_def_method(c, o, "isPE", dumper_is_pe, 0, s);
    (void)is_pe;
    return o;
}

/* ------------------------------------------------------------ breakpoints  */

static BpEntry *bp_add(xxcdbg_script *s, uint32_t id, JSVal cb, int shots)
{
    BpEntry *e;
    if (s->bp_count == s->bp_cap) {
        int n = s->bp_cap ? s->bp_cap * 2 : 8;
        s->bps = (BpEntry *)realloc(s->bps, (size_t)n * sizeof(*s->bps));
        s->bp_cap = n;
    }
    e = &s->bps[s->bp_count++];
    e->id = id;
    e->cb = js_dup(cb);
    e->shots = shots;
    e->used = 1;
    return e;
}
static BpEntry *bp_find(xxcdbg_script *s, uint32_t id)
{
    int i;
    for (i = 0; i < s->bp_count; i++)
        if (s->bps[i].used && s->bps[i].id == id) return &s->bps[i];
    return NULL;
}

static JSVal set_bp(xxcdbg_script *s, xxcdbg_bp_type type, uint64_t addr, uint32_t size, int is_entry, JSVal cb, int shots)
{
    uint32_t id = 0;
    if (!js_is_callable(cb)) return js_throw(s->js, "breakpoint callback is not a function");
    if (is_entry) addr = s->entry_addr;
    if (xxcdbg_set_breakpoint(s->dbg, type, addr, size, 0, &id) != XXCDBG_OK) return js_throw(s->js, "could not set breakpoint at %llx", (unsigned long long)addr);
    bp_add(s, id, cb, shots);
    return js_num((double)id);
}

/* ------------------------------------------------------------ DEBUGGER  */

#define S(u) ((xxcdbg_script *)(u))

static JSVal dbg_create(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (argc < 1 || !js_is_callable(argv[0])) return js_throw(c, "DEBUGGER.create expects a function");
    if (!js_is_undefined(S(u)->create_cb)) js_release(c, S(u)->create_cb);
    S(u)->create_cb = js_dup(argv[0]);
    S(u)->wants_debug = 1;
    return js_undefined();
}
static JSVal dbg_on_step(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (!js_is_undefined(S(u)->step_cb)) js_release(c, S(u)->step_cb);
    S(u)->step_cb = (argc > 0 && js_is_callable(argv[0])) ? js_dup(argv[0]) : js_undefined();
    return js_undefined();
}
static JSVal dbg_set_entry(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_SOFTWARE, 0, 1, 1, argc > 0 ? argv[0] : js_undefined(), arg_int(c, argc, argv, 1, 1));
}
static JSVal dbg_set_bp(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_SOFTWARE, arg_u64(c, argc, argv, 0), 1, 0, argc > 1 ? argv[1] : js_undefined(), arg_int(c, argc, argv, 2, 0));
}
static JSVal dbg_set_bp_once(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_SOFTWARE, arg_u64(c, argc, argv, 0), 1, 0, argc > 1 ? argv[1] : js_undefined(), 1);
}
static JSVal dbg_set_hw(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_HW_EXECUTE, arg_u64(c, argc, argv, 0), 1, 0, argc > 1 ? argv[1] : js_undefined(), arg_int(c, argc, argv, 2, 0));
}
static JSVal dbg_write_watch(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_HW_WRITE, arg_u64(c, argc, argv, 0), (uint32_t)arg_int(c, argc, argv, 1, 1), 0, argc > 2 ? argv[2] : js_undefined(),
                  arg_int(c, argc, argv, 3, 0));
}
static JSVal dbg_access_watch(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXCDBG_BP_HW_ACCESS, arg_u64(c, argc, argv, 0), (uint32_t)arg_int(c, argc, argv, 1, 1), 0, argc > 2 ? argv[2] : js_undefined(),
                  arg_int(c, argc, argv, 3, 0));
}
static JSVal dbg_remove_bp(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint32_t id = (uint32_t)arg_u64(c, argc, argv, 0);
    BpEntry *e = bp_find(S(u), id);
    (void)self;
    if (e) {
        xxcdbg_remove_breakpoint(S(u)->dbg, id);
        js_release(c, e->cb);
        e->used = 0;
    }
    return js_undefined();
}

#define READER(name, width)                                                                                       \
    static JSVal name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)                                       \
    {                                                                                                             \
        uint64_t a = arg_u64(c, argc, argv, 0);                                                                   \
        uint8_t b[8];                                                                                             \
        uint64_t v = 0;                                                                                           \
        size_t got = 0;                                                                                           \
        int i;                                                                                                    \
        (void)self;                                                                                               \
        if (xxcdbg_read_memory(S(u)->dbg, a, b, (width), &got) != XXCDBG_OK || got < (width)) return js_num(0.0); \
        for (i = 0; i < (width); i++) v |= (uint64_t)b[i] << (i * 8);                                             \
        return js_num((double)v);                                                                                 \
    }
READER(dbg_ru8, 1)
READER(dbg_ru16, 2)
READER(dbg_ru32, 4)
READER(dbg_ru64, 8)

#define WRITER(name, width)                                                                                   \
    static JSVal name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)                                   \
    {                                                                                                         \
        uint64_t a = arg_u64(c, argc, argv, 0);                                                               \
        uint64_t v = arg_u64(c, argc, argv, 1);                                                               \
        uint8_t b[8];                                                                                         \
        size_t done = 0;                                                                                      \
        int i;                                                                                                \
        (void)self;                                                                                           \
        for (i = 0; i < (width); i++) b[i] = (uint8_t)(v >> (i * 8));                                         \
        return js_bool(xxcdbg_write_memory(S(u)->dbg, a, b, (width), &done) == XXCDBG_OK && done == (width)); \
    }
WRITER(dbg_wu8, 1)
WRITER(dbg_wu16, 2)
WRITER(dbg_wu32, 4)
WRITER(dbg_wu64, 8)

static JSVal dbg_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t a = arg_u64(c, argc, argv, 0);
    size_t n = (size_t)arg_int(c, argc, argv, 1, 0);
    uint8_t *buf;
    size_t got = 0;
    int idx;
    (void)self;
    if (n == 0) return js_null();
    buf = (uint8_t *)malloc(n);
    if (!buf) return js_null();
    if (xxcdbg_read_memory(S(u)->dbg, a, buf, n, &got) != XXCDBG_OK || got == 0) {
        free(buf);
        return js_null();
    }
    idx = dump_add(S(u), buf, got, 0, a);
    return make_dumper(S(u), idx, 0);
}

static JSVal dbg_reg(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *name;
    uint64_t v = 0;
    int ok;
    (void)self;
    if (argc < 1) return js_num(0.0);
    name = js_to_cstr(c, argv[0]);
    ok = reg_get(S(u), name, &v);
    free(name);
    return ok ? js_num((double)v) : js_num(0.0);
}
static JSVal dbg_set_reg(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *name;
    int ok;
    (void)self;
    if (argc < 2) return js_bool(0);
    name = js_to_cstr(c, argv[0]);
    ok = reg_set(S(u), name, arg_u64(c, argc, argv, 1));
    free(name);
    return js_bool(ok);
}
static JSVal dbg_ip(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t v = 0;
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    reg_get(S(u), "pc", &v);
    return js_num((double)v);
}
static JSVal dbg_pointer_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxcdbg_x86_regs r;
    (void)self;
    (void)argc;
    (void)argv;
    if (xxcdbg_get_regs(S(u)->dbg, 0, &r) != XXCDBG_OK) return js_num(4.0);
    return js_num(r.mode == XXCDBG_MODE_X86_64 ? 8.0 : 4.0);
}
static JSVal dbg_image_base(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)(S(u)->image_base ? S(u)->image_base : S(u)->pe.image_base));
}
static JSVal dbg_dump(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxcdbg_script *s = S(u);
    uint64_t base = arg_u64(c, argc, argv, 0);
    uint64_t size = arg_u64(c, argc, argv, 1);
    uint8_t *buf;
    size_t got = 0;
    int idx;
    (void)self;
    if (base == 0 && size == 0) {
        base = s->image_base;
        size = 0;
        /* whole image: use SizeOfImage from the optional header in memory */
        {
            uint8_t oh[4];
            size_t r = 0;
            uint32_t nt = s->pe.nt_offset;
            if (nt && xxcdbg_read_memory(s->dbg, base + nt + 24 + 56, oh, 4, &r) == XXCDBG_OK && r == 4) size = rd32(oh);
        }
    }
    if (size == 0 || size > 256u * 1024u * 1024u) return js_null();
    buf = (uint8_t *)malloc((size_t)size);
    if (!buf) return js_null();
    if (xxcdbg_read_memory(s->dbg, base, buf, (size_t)size, &got) != XXCDBG_OK || got == 0) {
        free(buf);
        return js_null();
    }
    idx = dump_add(s, buf, got, 0, base);
    return make_dumper(s, idx, 0);
}
static JSVal dbg_dump_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxcdbg_script *s = S(u);
    uint64_t oep;
    size_t out = 0;
    uint8_t *buf;
    int idx;
    (void)self;
    if (argc > 0 && !js_is_undefined(argv[0])) oep = arg_u64(c, argc, argv, 0);
    else reg_get(s, "pc", &oep);
    buf = rebuild_pe(s, oep, &out);
    if (!buf || out == 0) return js_throw(c, "dumpAndRebuildAsPE failed");
    idx = dump_add(s, buf, out, 1, 0);
    return make_dumper(s, idx, 1);
}
static JSVal dbg_step(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 1;
    return js_undefined();
}
static JSVal dbg_cont(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 0;
    return js_undefined();
}
static JSVal dbg_stop(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 2;
    S(u)->stop = 1;
    return js_undefined();
}
static JSVal dbg_symbol_name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t a = arg_u64(c, argc, argv, 0);
    const char *n = xxcdbg_symbol_name(S(u)->dbg, a);
    (void)self;
    return n ? js_str(c, n) : js_null();
}
static JSVal dbg_find_signature(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxcdbg_script *s = S(u);
    char *sig;
    uint64_t start, size, found = 0;
    xxcdbg_status st;
    (void)self;
    if (argc < 1) return js_null();
    sig = js_to_cstr(c, argv[0]);
    if (argc >= 3 && !js_is_undefined(argv[1]) && !js_is_undefined(argv[2])) {
        start = arg_u64(c, argc, argv, 1);
        size = arg_u64(c, argc, argv, 2);
    } else {
        /* Default: the whole main image. */
        uint64_t base = s->image_base ? s->image_base : s->pe.image_base;
        uint32_t nt = s->pe.nt_offset;
        uint8_t oh[4];
        size_t r = 0;
        start = base;
        size = 0x100000u;
        if (nt && xxcdbg_read_memory(s->dbg, base + nt + 24 + 56, oh, 4, &r) == XXCDBG_OK && r == 4) {
            size = (uint32_t)oh[0] | ((uint32_t)oh[1] << 8) | ((uint32_t)oh[2] << 16) | ((uint32_t)oh[3] << 24);
        }
    }
    st = xxcdbg_find_signature(s->dbg, start, size, sig, &found);
    free(sig);
    return st == XXCDBG_OK ? js_num((double)found) : js_null();
}
static JSVal dbg_log(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *t;
    (void)self;
    (void)u;
    if (argc < 1) return js_undefined();
    t = js_to_cstr(c, argv[0]);
    printf("%s\n", t);
    fflush(stdout);
    free(t);
    return js_undefined();
}

/* ------------------------------------------------------------ PE object  */

static JSVal pe_is_section(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    PeView *pe = &S(u)->pe;
    char *name;
    int i, found = 0;
    (void)self;
    if (argc < 1) return js_bool(0);
    name = js_to_cstr(c, argv[0]);
    for (i = 0; i < pe->section_count; i++)
        if (!strcmp(pe->sections[i].name, name)) {
            found = 1;
            break;
        }
    free(name);
    return js_bool(found);
}
static JSVal pe_num_sections(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.section_count);
}
static JSVal pe_section_name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    int i = arg_int(c, argc, argv, 0, -1);
    (void)self;
    if (i < 0 || i >= S(u)->pe.section_count) return js_str(c, "");
    return js_str(c, S(u)->pe.sections[i].name);
}
static JSVal pe_is_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_bool(S(u)->pe.is_pe);
}
static JSVal pe_entry(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.entry_rva);
}
static JSVal pe_base(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.image_base);
}
static JSVal bin_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->file_size);
}
static JSVal bin_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxcdbg_script *s = S(u);
    size_t off = (size_t)arg_u64(c, argc, argv, 0);
    (void)self;
    if (off >= s->file_size) return js_num(0.0);
    return js_num((double)s->file[off]);
}

/* global hex() helper, since the interpreter's Number.toString(16) is not
 * relied upon here. */
static JSVal fn_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char buf[24];
    uint64_t v = arg_u64(c, argc, argv, 0);
    (void)self;
    (void)u;
    snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)v);
    return js_str(c, buf);
}

/* ------------------------------------------------------------ binding  */

static void install(xxcdbg_script *s)
{
    JSCtx *c = s->js;
    JSVal g = js_global(c);
    JSVal dbg = js_new_object(c);
    JSVal pe = js_new_object(c);
    void *u = s;

    js_def_method(c, dbg, "create", dbg_create, 1, u);
    js_def_method(c, dbg, "onStep", dbg_on_step, 1, u);
    js_def_method(c, dbg, "setEntryPointBreakpoint", dbg_set_entry, 2, u);
    js_def_method(c, dbg, "setBreakpoint", dbg_set_bp, 3, u);
    js_def_method(c, dbg, "setBreakpointOnce", dbg_set_bp_once, 2, u);
    js_def_method(c, dbg, "setHardwareBreakpoint", dbg_set_hw, 3, u);
    js_def_method(c, dbg, "setWriteWatch", dbg_write_watch, 4, u);
    js_def_method(c, dbg, "setAccessWatch", dbg_access_watch, 4, u);
    js_def_method(c, dbg, "removeBreakpoint", dbg_remove_bp, 1, u);
    js_def_method(c, dbg, "read", dbg_read, 2, u);
    js_def_method(c, dbg, "readU8", dbg_ru8, 1, u);
    js_def_method(c, dbg, "readU16", dbg_ru16, 1, u);
    js_def_method(c, dbg, "readU32", dbg_ru32, 1, u);
    js_def_method(c, dbg, "readU64", dbg_ru64, 1, u);
    js_def_method(c, dbg, "writeU8", dbg_wu8, 2, u);
    js_def_method(c, dbg, "writeU16", dbg_wu16, 2, u);
    js_def_method(c, dbg, "writeU32", dbg_wu32, 2, u);
    js_def_method(c, dbg, "writeU64", dbg_wu64, 2, u);
    js_def_method(c, dbg, "reg", dbg_reg, 1, u);
    js_def_method(c, dbg, "setReg", dbg_set_reg, 2, u);
    js_def_method(c, dbg, "ip", dbg_ip, 0, u);
    js_def_method(c, dbg, "imageBase", dbg_image_base, 0, u);
    js_def_method(c, dbg, "pointerSize", dbg_pointer_size, 0, u);
    js_def_method(c, dbg, "dump", dbg_dump, 2, u);
    js_def_method(c, dbg, "dumpAndRebuildAsPE", dbg_dump_pe, 1, u);
    js_def_method(c, dbg, "step", dbg_step, 0, u);
    js_def_method(c, dbg, "cont", dbg_cont, 0, u);
    js_def_method(c, dbg, "stop", dbg_stop, 0, u);
    js_def_method(c, dbg, "symbolName", dbg_symbol_name, 1, u);
    js_def_method(c, dbg, "findSignature", dbg_find_signature, 3, u);
    js_def_method(c, dbg, "log", dbg_log, 1, u);
    js_set(c, g, "DEBUGGER", dbg);

    js_def_method(c, pe, "isSectionNamePresent", pe_is_section, 1, u);
    js_def_method(c, pe, "getNumberOfSections", pe_num_sections, 0, u);
    js_def_method(c, pe, "getSectionName", pe_section_name, 1, u);
    js_def_method(c, pe, "isPE", pe_is_pe, 0, u);
    js_def_method(c, pe, "getEntryPointAddress", pe_entry, 0, u);
    js_def_method(c, pe, "getImageBase", pe_base, 0, u);
    js_def_method(c, pe, "size", bin_size, 0, u);
    js_def_method(c, pe, "readU8", bin_read, 1, u);
    js_set(c, g, "PE", js_dup(pe));
    js_set(c, g, "Binary", js_dup(pe));

    js_def_fn(c, "hex", fn_hex, 1, u);

    js_release(c, dbg);
    js_release(c, pe);
    js_release(c, g);
}

/* ------------------------------------------------------------ driver  */

static void dispatch(xxcdbg_script *s, JSVal cb)
{
    JSCtx *c = s->js;
    JSVal g = js_global(c);
    JSVal r = js_call(c, cb, g, 0, NULL);
    js_release(c, r);
    js_release(c, g);
}

static void dispatch_bp(xxcdbg_script *s, uint32_t id)
{
    BpEntry *e = bp_find(s, id);
    if (!e) return;
    dispatch(s, e->cb);
    e = bp_find(s, id);
    if (e && e->shots > 0 && --e->shots == 0) {
        xxcdbg_remove_breakpoint(s->dbg, id);
        js_release(s->js, e->cb);
        e->used = 0;
    }
}

static int drive(xxcdbg_script *s, const char **error)
{
    xxcdbg *d = s->dbg;
    xxcdbg_launch_options opt;
    const char *self_argv[1];
    xxcdbg_status st;

    memset(&opt, 0, sizeof(opt));
    opt.path = s->target_path;
    opt.format = s->format;
    opt.flags = s->flags;
    opt.working_directory = s->workdir;
    if (s->argc > 0 && s->argv) {
        opt.argc = s->argc;
        opt.argv = s->argv;
    } else {
        self_argv[0] = s->target_path;
        opt.argc = 1;
        opt.argv = self_argv;
    }

    st = xxcdbg_launch(d, &opt);
    if (st != XXCDBG_OK) {
        set_error(s, xxcdbg_status_string(st));
        if (error) *error = s->error;
        return 0;
    }

    for (;;) {
        xxcdbg_event ev;
        st = xxcdbg_wait_event(d, &ev, XXCDBG_INFINITE);
        if (st != XXCDBG_OK) {
            set_error(s, xxcdbg_status_string(st));
            if (error) *error = s->error;
            return 0;
        }
        s->pending_resume = 0;

        switch (ev.kind) {
            case XXCDBG_EVENT_PROCESS_CREATED:
                s->image_base = ev.u.module.base;
                s->entry_addr = ev.u.module.entry;
                s->mode = ev.u.module.mode;
                if (!js_is_undefined(s->create_cb)) dispatch(s, s->create_cb);
                break;
            case XXCDBG_EVENT_ENTRY_POINT:
            case XXCDBG_EVENT_BREAKPOINT:
            case XXCDBG_EVENT_WATCHPOINT: dispatch_bp(s, ev.u.breakpoint.id); break;
            case XXCDBG_EVENT_SINGLE_STEP:
                if (!js_is_undefined(s->step_cb)) dispatch(s, s->step_cb);
                break;
            case XXCDBG_EVENT_PROCESS_EXITED:
                s->exited = 1;
                s->exit_code = (int)ev.u.exit.exit_code;
                break;
            case XXCDBG_EVENT_OUTPUT:
                fwrite(ev.u.output.text, 1, ev.u.output.size, stdout);
                fflush(stdout);
                break;
            case XXCDBG_EVENT_EXCEPTION:
                printf("[script] exception %s at %llx\n", xxcdbg_exception_name(ev.u.exception.code), (unsigned long long)ev.address);
                s->stop = 1;
                break;
            default: break;
        }

        if (js_has_exception(s->js)) {
            set_error(s, js_error(s->js));
            if (error) *error = s->error;
            js_clear_error(s->js);
            xxcdbg_continue(d, 0);
            return 0;
        }
        if (s->exited) break;
        if (s->stop || s->pending_resume == 2) {
            xxcdbg_terminate(d, 0);
            /* drain to the exit */
            while (xxcdbg_wait_event(d, &ev, XXCDBG_INFINITE) == XXCDBG_OK) {
                if (ev.kind == XXCDBG_EVENT_PROCESS_EXITED) {
                    s->exited = 1;
                    s->exit_code = (int)ev.u.exit.exit_code;
                    break;
                }
                xxcdbg_continue(d, 0);
            }
            break;
        }
        if (s->pending_resume == 1) st = xxcdbg_step(d, 0);
        else st = xxcdbg_continue(d, 0);
        if (st != XXCDBG_OK) {
            set_error(s, xxcdbg_status_string(st));
            if (error) *error = s->error;
            return 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------ public  */

xxcdbg_script *xxcdbg_script_new(xxcdbg *debugger, const char *target_path)
{
    xxcdbg_script *s;
    FILE *f;
    long n;

    if (!debugger || !target_path) return NULL;
    s = (xxcdbg_script *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->dbg = debugger;
    s->format = XXCDBG_FORMAT_AUTO;
    s->flags = 0;
    s->exit_code = -1;
    s->target_path = strdup(target_path);

    f = fopen(target_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END);
        n = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (n > 0) {
            s->file = (uint8_t *)malloc((size_t)n);
            if (s->file && fread(s->file, 1, (size_t)n, f) == (size_t)n) s->file_size = (size_t)n;
        }
        fclose(f);
    }
    pe_parse(&s->pe, s->file, s->file_size);

    s->js = js_new();
    if (!s->js) {
        xxcdbg_script_free(s);
        return NULL;
    }
    s->create_cb = js_undefined();
    s->step_cb = js_undefined();
    install(s);
    return s;
}

void xxcdbg_script_set_launch(xxcdbg_script *s, xxcdbg_format format, xxcdbg_launch_flags flags, int argc, const char *const *argv, const char *working_directory)
{
    if (!s) return;
    s->format = format;
    s->flags = flags;
    s->argc = argc;
    s->argv = argv;
    s->workdir = working_directory;
}

int xxcdbg_script_run(xxcdbg_script *s, const char *source, size_t size, const char *name, const char **error)
{
    JSVal g, init, r;
    int ok;

    if (error) *error = NULL;
    if (!s) return 0;

    js_clear_error(s->js);
    if (js_is_bytecode(source, size)) ok = js_eval_nested_bytecode(s->js, source, size, name ? name : "script");
    else ok = js_eval(s->js, source, name ? name : "script", NULL);
    if (!ok) {
        set_error(s, js_error(s->js));
        if (error) *error = s->error;
        return 0;
    }

    g = js_global(s->js);
    init = js_get(s->js, g, "init");
    if (!js_is_callable(init)) {
        js_release(s->js, init);
        js_release(s->js, g);
        set_error(s, "script has no init() function");
        if (error) *error = s->error;
        return 0;
    }
    r = js_call(s->js, init, g, 0, NULL);
    js_release(s->js, r);
    js_release(s->js, init);
    js_release(s->js, g);
    if (js_has_exception(s->js)) {
        set_error(s, js_error(s->js));
        if (error) *error = s->error;
        js_clear_error(s->js);
        return 0;
    }

    if (!s->wants_debug) return 1;
    return drive(s, error);
}

int xxcdbg_script_run_file(xxcdbg_script *s, const char *script_path, const char **error)
{
    char *buf;
    long n;
    FILE *f;
    int rc;

    if (error) *error = NULL;
    if (!s || !script_path) return 0;
    f = fopen(script_path, "rb");
    if (!f) {
        set_error(s, "cannot open script");
        if (error) *error = s->error;
        return 0;
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) {
        fclose(f);
        return 0;
    }
    buf = (char *)malloc((size_t)n + 1);
    if (!buf) {
        fclose(f);
        return 0;
    }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return 0;
    }
    buf[n] = 0;
    fclose(f);
    rc = xxcdbg_script_run(s, buf, (size_t)n, script_path, error);
    free(buf);
    return rc;
}

int xxcdbg_script_exit_code(const xxcdbg_script *s)
{
    return s ? s->exit_code : -1;
}

void xxcdbg_script_free(xxcdbg_script *s)
{
    int i;
    if (!s) return;
    if (s->js) {
        for (i = 0; i < s->bp_count; i++)
            if (s->bps[i].used) js_release(s->js, s->bps[i].cb);
        if (!js_is_undefined(s->create_cb)) js_release(s->js, s->create_cb);
        if (!js_is_undefined(s->step_cb)) js_release(s->js, s->step_cb);
        js_free(s->js);
    }
    for (i = 0; i < s->dump_count; i++) free(s->dumps[i].data);
    free(s->dumps);
    free(s->bps);
    free(s->file);
    free(s->target_path);
    free(s->error);
    free(s);
}
