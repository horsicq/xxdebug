/* ARM DLL process-attach, TLS and rollback regression fixtures. */
#include <xxdebug/xxdebug.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_BASE32 UINT64_C(0x10000000)
#define IMAGE_BASE64 UINT64_C(0x180000000)
#define ENTRY_RVA UINT32_C(0x1000)
#define TLS_RVA UINT32_C(0x1040)
#define TLS_DIRECTORY_RVA UINT32_C(0x1080)
#define TLS_ARRAY_RVA UINT32_C(0x10c0)
#define TLS_INDEX_RVA UINT32_C(0x10e0)
#define RAW_RVA(rva) ((size_t)(rva) - 0x1000u + 0x200u)

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8u);
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, (uint16_t)v);
    put16(p + 2, (uint16_t)(v >> 16u));
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32u));
}

static int write_callback_dll(const char *path, int arm64, int reject_attach)
{
    uint8_t image[0x600];
    uint8_t *section;
    uint64_t base = arm64 ? IMAGE_BASE64 : IMAGE_BASE32;
    size_t optional, directories, tls_directory;
    FILE *file;
    int ok;
    memset(image, 0, sizeof(image));
    image[0] = 'M';
    image[1] = 'Z';
    put32(image + 0x3c, 0x80u);
    memcpy(image + 0x80, "PE\0\0", 4u);
    put16(image + 0x84, arm64 ? 0xaa64u : 0x01c4u); /* ARM64 / ARMNT */
    put16(image + 0x86, 1u);
    put16(image + 0x94, arm64 ? 0xf0u : 0xe0u);
    put16(image + 0x96, 0x2002u); /* executable DLL */
    optional = 0x98u;
    put16(image + optional, arm64 ? 0x20bu : 0x10bu);
    put32(image + optional + 16u, ENTRY_RVA);
    put32(image + optional + 20u, ENTRY_RVA);
    if (arm64) put64(image + optional + 24u, base);
    else {
        put32(image + optional + 24u, TLS_RVA);
        put32(image + optional + 28u, (uint32_t)base);
    }
    put32(image + optional + 32u, 0x1000u);
    put32(image + optional + 36u, 0x200u);
    put32(image + optional + 56u, 0x2000u);
    put32(image + optional + 60u, 0x200u);
    put16(image + optional + 68u, 3u);
    if (arm64) {
        put64(image + optional + 72u, 0x100000u);
        put64(image + optional + 80u, 0x1000u);
        put64(image + optional + 88u, 0x100000u);
        put64(image + optional + 96u, 0x1000u);
        put32(image + optional + 108u, 16u);
        directories = optional + 112u;
    } else {
        put32(image + optional + 72u, 0x100000u);
        put32(image + optional + 76u, 0x1000u);
        put32(image + optional + 80u, 0x100000u);
        put32(image + optional + 84u, 0x1000u);
        put32(image + optional + 92u, 16u);
        directories = optional + 96u;
    }
    put32(image + directories + 9u * 8u, TLS_DIRECTORY_RVA);
    put32(image + directories + 9u * 8u + 4u, arm64 ? 40u : 24u);
    section = image + optional + (arm64 ? 0xf0u : 0xe0u);
    memcpy(section, ".text", 5u);
    put32(section + 8u, 0x400u);
    put32(section + 12u, 0x1000u);
    put32(section + 16u, 0x400u);
    put32(section + 20u, 0x200u);
    put32(section + 36u, 0x60000020u);
    if (arm64) {
        put32(image + RAW_RVA(ENTRY_RVA), reject_attach ? 0x52800000u : 0x52800020u);
        put32(image + RAW_RVA(ENTRY_RVA) + 4u, 0xd65f03c0u);
        put32(image + RAW_RVA(TLS_RVA), 0xd65f03c0u);
    } else {
        image[RAW_RVA(ENTRY_RVA)] = reject_attach ? 0x00u : 0x01u;
        image[RAW_RVA(ENTRY_RVA) + 1u] = 0x20u; /* movs r0, #result */
        image[RAW_RVA(ENTRY_RVA) + 2u] = 0x70u;
        image[RAW_RVA(ENTRY_RVA) + 3u] = 0x47u; /* bx lr */
        image[RAW_RVA(TLS_RVA)] = 0x70u;
        image[RAW_RVA(TLS_RVA) + 1u] = 0x47u;
    }
    tls_directory = RAW_RVA(TLS_DIRECTORY_RVA);
    if (arm64) {
        put64(image + tls_directory + 16u, base + TLS_INDEX_RVA);
        put64(image + tls_directory + 24u, base + TLS_ARRAY_RVA);
        put64(image + RAW_RVA(TLS_ARRAY_RVA), base + TLS_RVA);
    } else {
        put32(image + tls_directory + 8u, (uint32_t)(base + TLS_INDEX_RVA));
        put32(image + tls_directory + 12u, (uint32_t)(base + TLS_ARRAY_RVA));
        put32(image + RAW_RVA(TLS_ARRAY_RVA), (uint32_t)(base + TLS_RVA + 1u));
    }
    file = fopen(path, "wb");
    ok = file && fwrite(image, 1u, sizeof(image), file) == sizeof(image);
    if (file && fclose(file) != 0) ok = 0;
    return ok;
}

typedef struct {
    uint64_t base;
    uint64_t sp;
    uint64_t return_pc;
    uint32_t reason;
    uint32_t reserved;
} callback_state;

static int read_callback_state(xxdebug *debugger, int arm64, callback_state *state)
{
    memset(state, 0, sizeof(*state));
    if (!xxdebug_emulated_pe_callback_return(debugger, &state->return_pc, &state->sp)) return 0;
    if (arm64) {
        xxdebug_arm64_regs regs;
        if (xxdebug_get_arm64_regs(debugger, 0u, &regs) != XXDEBUG_OK) return 0;
        state->base = regs.x[0];
        state->reason = (uint32_t)regs.x[1];
        state->reserved = (uint32_t)regs.x[2];
        if (regs.sp != state->sp || regs.x[30] != state->return_pc) return 0;
    } else {
        xxdebug_arm32_regs regs;
        if (xxdebug_get_arm32_regs(debugger, 0u, &regs) != XXDEBUG_OK) return 0;
        state->base = regs.r[0];
        state->reason = regs.r[1];
        state->reserved = regs.r[2];
        if (regs.r[13] != state->sp || regs.r[14] != state->return_pc + 1u || !(regs.cpsr & 0x20u)) return 0;
    }
    return 1;
}

static int run_case(int arm64, int reject_attach)
{
    const char *name = arm64 ? (reject_attach ? "arm64-dll-fail.dll" : "arm64-dll-ok.dll") : (reject_attach ? "arm32-dll-fail.dll" : "arm32-dll-ok.dll");
    xxdebug *debugger = NULL;
    xxdebug_launch_options options;
    xxdebug_event event;
    callback_state state;
    uint64_t base = arm64 ? IMAGE_BASE64 : IMAGE_BASE32;
    uint32_t entry_bp = 0u, tls_bp = 0u;
    unsigned stage = 0u, guard = 0u;
    int exit_code = -1, ok = 0;
    memset(&options, 0, sizeof(options));
    options.path = name;
    options.format = arm64 ? XXDEBUG_FORMAT_PE64 : XXDEBUG_FORMAT_PE32;
    if (!write_callback_dll(name, arm64, reject_attach)) goto done;
    if (xxdebug_create(xxdebug_backend_emul(), NULL, &debugger) != XXDEBUG_OK) goto done;
    if (xxdebug_launch(debugger, &options) != XXDEBUG_OK) goto done;
    if (xxdebug_wait_event(debugger, &event, 5000u) != XXDEBUG_OK || event.kind != XXDEBUG_EVENT_PROCESS_CREATED || event.u.module.base != base) goto done;
    if (xxdebug_set_breakpoint(debugger, XXDEBUG_BP_SOFTWARE, base + TLS_RVA, 1u, 0u, &tls_bp) != XXDEBUG_OK ||
        xxdebug_set_breakpoint(debugger, XXDEBUG_BP_SOFTWARE, base + ENTRY_RVA, 1u, 0u, &entry_bp) != XXDEBUG_OK) goto done;
    while (guard++ < 12u) {
        xxdebug_status continue_status = xxdebug_continue(debugger, 0);
        xxdebug_status wait_status = continue_status == XXDEBUG_OK ? xxdebug_wait_event(debugger, &event, 5000u) : XXDEBUG_E_STATE;
        if (continue_status != XXDEBUG_OK || wait_status != XXDEBUG_OK) {
            fprintf(stderr, "%s: continue=%d wait=%d at stage %u\n", name, continue_status, wait_status, stage);
            goto done;
        }
        if (event.kind == XXDEBUG_EVENT_PROCESS_EXITED) {
            exit_code = event.u.exit.exit_code;
            break;
        }
        if (event.kind != XXDEBUG_EVENT_BREAKPOINT) {
            fprintf(stderr, "%s: unexpected event %u at stage %u (address 0x%" PRIx64 ")\n", name, event.kind, stage, event.address);
            goto done;
        }
        if (stage == 0u || (reject_attach && stage == 2u)) {
            if (event.u.breakpoint.id != tls_bp || !read_callback_state(debugger, arm64, &state) ||
                state.base != base || state.reason != (stage == 0u ? 1u : 0u) || state.reserved != 0u) goto done;
        } else if (stage == 1u || (reject_attach && stage == 3u)) {
            int state_ok = read_callback_state(debugger, arm64, &state);
            if (event.u.breakpoint.id != entry_bp || !state_ok ||
                state.base != base || state.reason != (stage == 1u ? 1u : 0u) || state.reserved != 0u) {
                fprintf(stderr, "%s: bad DllMain stage=%u id=%u/%u state=%d base=0x%" PRIx64 " reason=%u reserved=%u\n",
                        name, stage, event.u.breakpoint.id, entry_bp, state_ok, state.base, state.reason, state.reserved);
                goto done;
            }
        } else goto done;
        ++stage;
    }
    ok = stage == (reject_attach ? 4u : 2u) && exit_code == (reject_attach ? 1114 : 0);
done:
    if (!ok) fprintf(stderr, "FAIL %s: stage=%u exit=%d\n", name, stage, exit_code);
    else printf("PASS %s: TLS/DllMain arguments, AAPCS link and %s\n", name, reject_attach ? "ordered attach-failure rollback" : "process attach");
    xxdebug_destroy(debugger);
    remove(name);
    return ok;
}

int main(void)
{
    int ok = 1;
    if (!xxdebug_emulator_supports_target(XXDEBUG_FORMAT_PE32, XXDEBUG_MODE_ARM_T32) ||
        !xxdebug_emulator_supports_target(XXDEBUG_FORMAT_PE64, XXDEBUG_MODE_ARM64)) {
        fprintf(stderr, "SKIP: ARM Windows emulator support is not built\n");
        return 77;
    }
    ok &= run_case(0, 0);
    ok &= run_case(0, 1);
    ok &= run_case(1, 0);
    ok &= run_case(1, 1);
    return ok ? 0 : 1;
}
