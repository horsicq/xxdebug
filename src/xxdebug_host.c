/* Host diagnostics only. No target, VM or kernel driver is started. */
#include <xxdebug/xxdebug.h>
#include <string.h>
#if defined(__linux__)
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
#include <intrin.h>
static void host_leaf(unsigned leaf, unsigned out[4])
{
    int regs[4];
    __cpuidex(regs, (int)leaf, 0);
    memcpy(out, regs, sizeof(regs));
}
#define XXDEBUG_HOST_CPUID 1
#elif (defined(__i386__) || defined(__x86_64__)) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
static void host_leaf(unsigned leaf, unsigned out[4])
{
    __cpuid_count(leaf, 0, out[0], out[1], out[2], out[3]);
}
#define XXDEBUG_HOST_CPUID 1
#endif

void xxdebug_get_host_info(xxdebug_host_info *info)
{
    if (!info) return;
    memset(info, 0, sizeof(*info));
#ifdef XXDEBUG_HOST_CPUID
#ifndef _MSC_VER
    if (__get_cpuid_max(0, NULL) >= 1)
#endif
    {
        unsigned r[4];
        host_leaf(0, r);
        memcpy(info->vendor, r + 1, 4);
        memcpy(info->vendor + 4, r + 3, 4);
        memcpy(info->vendor + 8, r + 2, 4);
        host_leaf(1, r);
        info->vmx = (r[2] >> 5) & 1;
        host_leaf(0x80000000u, r);
        unsigned last = r[0];
        if (last >= 0x80000001u) {
            host_leaf(0x80000001u, r);
            info->svm = (r[2] >> 2) & 1;
        }
        if (last >= 0x80000004u) {
            for (unsigned i = 0; i < 3; ++i) {
                host_leaf(0x80000002u + i, r);
                memcpy(info->brand + i * 16, r, 16);
            }
        }
    }
#endif
#ifdef __linux__
    struct stat st;
    info->kvm_device = stat("/dev/kvm", &st) == 0 && S_ISCHR(st.st_mode);
    info->kvm_access = info->kvm_device && access("/dev/kvm", R_OK | W_OK) == 0;
#endif
}
