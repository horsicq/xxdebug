# xxdebug reference

Commands and inline paths are relative to the project root.

An abstract debugger interface in C11, with native and emulated engines:

| Backend | Targets | Host |
|---|---|---|
| `xxdebug_backend_windows()` (Debug API) | PE32, PE64 (32-bit on WOW64) | Windows x86 / x64 |
| `xxdebug_backend_linux()` (ptrace) | ELF32, ELF64 (32-bit on x86-64 hosts too) | Linux x86 / x86-64 |
| `xxdebug_backend_macos()` (Mach / ptrace) | Mach-O ARM64 and ARM64e | macOS Apple Silicon |
| `xxdebug_backend_emul()` (xxemul) | MS-DOS COM/MZ, PE32, PE64, ELF32, ELF64 | any |
| `xxdebug_backend_kvm()` | Fixed x86-16 test guests | Linux x86-64 |

## KVM test guests

On Linux x86-64 with the KVM headers installed, `xxdebug_backend_kvm()`
uses the standard KVM API on Intel and AMD hosts. Launch requires read/write
access to `/dev/kvm` and KVM guest single stepping. Other builds return NULL.
The API accepts only the two exact COM images described in
`src/backends/xxdebug_kvm.c`. The loader checks the bytes again before creating
the VM. A filename or extension alone cannot enable execution.

In CXDebugger open a supported COM and select **KVM (x86 test)** in the
project dialog. The other engines remain available. The guest has one vCPU,
64 KiB of private RAM, zero segment bases, IP 0100 and SP FFFE. Its final
INT 20h is handled as successful completion. The example uses no DOS services.
Register and memory views are read-only. Execution breakpoints are checked
at instruction boundaries without modifying guest memory. There is no host
attach, disk, guest OS, device model or arbitrary program loader.

## Layout

```
include/xxdebug/xxdebug.h   the whole public interface
src/xxdebug.c                core: breakpoints, step-over, DR registers, run loop
src/backends/                 windows, linux, macOS and emul engines
tools/xxdebug.c                command-line debugger
tests/                        test suite, fixtures (tiny COM/MZ/PE/ELF programs)
../xxemul/ ../cdisasm/ ../xxfclib/  sibling dependency checkouts
```

## The interface

The interface is two structs of function pointers.

**`xxdebug_backend`** is what an engine implements: `open`/`close`, `launch`,
`attach`/`detach`, `terminate`, `wait_event`, `resume`, `break_in`,
`read_memory`/`write_memory`, `get_regs`/`set_regs`, `list_threads`, and
optionally `set_breakpoint`/`remove_breakpoint`, `send_input`, `symbol_name`.
You can plug in your own engine by filling this struct.

**`xxdebug_callbacks`** is what a client implements: `on_process_created`,
`on_process_exited`, `on_thread_created`/`exited`, `on_module_loaded`/`unloaded`,
`on_entry_point`, `on_breakpoint`, `on_single_step`, `on_watchpoint`,
`on_exception`, `on_output`, `on_break_in`, `on_input_required`. Each returns
an action: `CONTINUE`, `STEP`, `STOP` or `PASS_EXCEPTION`.

The `xxdebug` object sits between them. It holds the logic that every engine
shares, with architecture-specific operations delegated to the backends:
- the breakpoint table
- INT3 insertion, and stepping over a breakpoint on resume
- hardware breakpoints and watchpoints through DR0–DR7 on every thread
- explicit hidden execution breakpoints on capable backends
- the entry-point break
- memory reads with the inserted INT3 bytes hidden
- disassembly through cdisasm
- export-based symbol names: when a backend has no `symbol_name` of its
  own, `xxdebug_symbol_name` finds the loaded module covering the address
  and matches it against that module's PE export table, so the same
  resolver serves every engine (see `xxdebug_symbol_name` in
  `src/xxdebug.c`)

The ARM64 backend owns its four-byte `BRK` breakpoints. Its registers are
available through `xxdebug_get_arm64_regs` / `xxdebug_set_arm64_regs`;
`xxdebug_get_mode` distinguishes ARM64, ARM64e and the existing x86 modes.
`xxdebug_get_regs` / `xxdebug_set_regs` retain the x86 register layout and
report unsupported for ARM targets. Disassembly uses cdisasm's matching
architecture decoder, including AArch64 pointer-authentication instructions.

## Rename and API migration

Version 0.2 renames the former `xxcdebug` source directory and library to
`xxdebug`. Include `<xxdebug/xxdebug.h>`, link `xxdebug::xxdebug`, and use
the `xxdebug_` API prefix and `XXDEBUG_` constants/CMake options. The backend
ABI is now 6; custom backends and applications must be recompiled against the
updated backend structure, including independent optional MIPS32 and MIPS64 register callbacks. The
launch structure retains its optional `image_base` field. Emulator
launches can request a PE load address or a paragraph-aligned COM program/MZ
module address to exercise relocation handling. DOS module addresses default
to `0x8240` (PSP segment `0x0814`); their reported image base remains zero
because the emulator exposes flat physical memory. Native backends reject
this override. The command-line
debugger is `xxdebug`. The separate [xxdebugscript](../../xxdebugscript/README.md)
library provides the `xxdebug-script` console.

The emulator backend also runs static Linux ARM32 EABI, ARM64 and MIPS32 o32
ELF programs, including genuine UPX NRV2E/LZMA stubs. MIPS supports little
and big endian modes through `XXDEBUG_MODE_MIPS32` / `XXDEBUG_MODE_MIPS32_BE`.
`xxdebug_mips_regs`, `xxdebug_get_mips_regs` and `xxdebug_set_mips_regs`
expose all 32 general registers plus PC, HI and LO. GPR zero ignores writes;
a scalar register write preserves a pending delay slot when PC is unchanged.
Disassembly selects the matching cdisasm MIPS decoder and byte order.

MIPS64 n64 shared libraries use `XXDEBUG_MODE_MIPS64` /
`XXDEBUG_MODE_MIPS64_BE` and the separate `xxdebug_mips64_regs`,
`xxdebug_get_mips64_regs` and `xxdebug_set_mips64_regs` API. GPRs, PC, SP,
HI and LO retain 64 bits, including load addresses above 4 GB. The existing
MIPS32 register structure is unchanged. Static MIPS64 executables are not
part of this shared-library profile. Official UPX 3.96, 4.2.4 and 5.2.1 reject
ELF64 MIPS libraries; clean-image reconstruction and debugger execution are
tested independently of unavailable UPX packing.


Native FreeBSD i386 static ELF (OSABI 9) also runs through the emulator
backend, using stack arguments and carry-flag syscall results. The
[FreeBSD UPX sample](../../xxdebugscript/samples/README_FREEBSD.md) validates
unpacking and fresh execution with its supported producer and fixtures.

The emulator backend supports WinCE ARM32 and Windows ARM64 PE execution.
ARM32 register access uses `xxdebug_arm32_regs`, `xxdebug_get_arm32_regs`,
and `xxdebug_set_arm32_regs`; the mode distinguishes A32 and Thumb/T32.
ARM64 uses the existing ARM64 register interface. Scalar writes preserve
engine state outside the exposed register fields.

```c
static xxdebug_action on_entry(void *user, xxdebug *d, const xxdebug_event *ev)
{
    uint32_t id;
    xxdebug_set_breakpoint(d, XXDEBUG_BP_HW_WRITE, 0x402014, 4, 0, &id);
    return XXDEBUG_ACTION_CONTINUE;
}

static xxdebug_action on_watch(void *user, xxdebug *d, const xxdebug_event *ev)
{
    char text[64];
    xxdebug_disassemble(d, ev->address, 0, text, sizeof text, NULL);
    printf("write to %llx, next: %s\n",
           (unsigned long long)ev->u.breakpoint.data_address, text);
    return XXDEBUG_ACTION_CONTINUE;
}

xxdebug_callbacks cb = { .on_entry_point = on_entry, .on_watchpoint = on_watch };
xxdebug_launch_options opt = { .path = "prog", .flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY };
xxdebug *d;
xxdebug_create(xxdebug_backend_native(), &cb, &d);   /* or xxdebug_backend_emul() */
xxdebug_launch(d, &opt);
xxdebug_run(d);                                      /* until exit or STOP */
xxdebug_destroy(d);
```

There is also a polling API that doesn't use callbacks:
`xxdebug_wait_event` → inspect the target → `xxdebug_continue` / `xxdebug_step`.
`xxdebug_break` may be called from another thread to interrupt a running
target.

All addresses are linear. `xxdebug_x86_regs` has the raw `ip` and segment
selectors, and also `pc` (the linear address of the next instruction) and
`seg_base[]`. In real-mode DOS, `pc = CS*16 + IP`.

## Engine notes

- **Linux (ptrace)** uses an all-stop model: when one thread reports an
  event, every other thread is stopped with SIGSTOP. Events that arrive
  while threads are being stopped are queued. A single step always
  completes before any other event is reported, so no thread can run past
  a breakpoint while it is lifted.
  - Traced events: clone, exec and exit; `PTRACE_O_EXITKILL` on launched
    processes.
  - Memory reads and writes go through xxfclib's `xx_io` process device
    (`/proc/pid/mem`), with a ptrace PEEK/POKE fallback.
- **Windows (Debug API)**: the loader's initial breakpoints are hidden,
  including the extra one WOW64 adds. A single step suspends every other
  thread until the next plain continue.
  - Reports module load/unload with file paths and forwards
    `OutputDebugString` as OUTPUT events.
  - A 64-bit build debugs WOW64 processes through `Wow64Get/SetThreadContext`.
  - Memory reads and writes go through xxfclib's `xx_io` process device
    wrapping the existing debug handle (`xx_io_process_open_handle`, so no
    second `OpenProcess`); writes to read-only code pages fall back to
    `VirtualProtectEx` on that handle.
  - Break-in uses `DebugBreakProcess`.
- **macOS (Mach / ptrace)** runs natively on Apple silicon. It launches or
  attaches to ARM64 and ARM64e Mach-O processes and exposes Mach task memory,
  thread lists, ARM registers, software `BRK` breakpoints, and instruction
  stepping. ARM64e pointer-authentication instructions execute on the CPU;
  register transfer uses Mach thread-state conversion and ARM control-pointer
  accessors. Disassembly uses cdisasm's AArch64 decoder.
  - Software breakpoints require a stopped target and four-byte alignment.
    Native hardware breakpoints and watchpoints are currently unsupported.
  - Launch and attach must be called on the main thread with `SIGSEGV`
    unblocked. Attaching to an
    already task-suspended process is rejected so its existing suspension
    counts are preserved. Normal targets inherit standard input/output;
    output capture and new-console launch flags are unsupported.
  - Thread enumeration uses stable Mach thread IDs. Separate thread and
    dynamic-library lifecycle notifications are not implemented. The main
    image and subsequent `exec` replacements are reported; an `LC_MAIN`
    image provides its relocated entry address for entry-point breaks.
  - The debugger needs permission to obtain the target's Mach task port.
    Hardened debuggers use `com.apple.security.cs.debugger`; development
    targets use `com.apple.security.get-task-allow`. Protected system
    processes remain subject to macOS restrictions. See Apple's
    [debugging entitlement documentation](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger).
- **Emulator (xxemul)** executes one instruction at a time, so breakpoints
  never modify guest memory:
  - execute breakpoints are address checks before each instruction;
  - watchpoints use a memory-access hook;
  - a guest `INT3` produces a breakpoint event when xxemul returns the trap
    to the debugger. Its DOS interrupt handling and Windows exception dispatch
    can consume the trap first. This affects the COM, MZ, PE32 and PE64 test
    fixtures.

  `XXDEBUG_BP_HIDDEN` explicitly requests a host-side execution-address check
  without code patches, guest debug-register changes, or injected guest traps.
  The emulator advertises `XXDEBUG_CAP_HIDDEN_BREAKPOINTS`. Its existing
  software and hardware execution types retain their external-address-check
  implementation. Hidden has the same IDs, enable/disable state, temporary
  flag, hit counts, and resume/step behavior as those execution types.

  The core accepts Hidden only with both `XXDEBUG_CAP_OWN_BREAKPOINTS` and
  `XXDEBUG_CAP_HIDDEN_BREAKPOINTS`; otherwise creation returns
  `XXDEBUG_E_UNSUPPORTED`, including disabled creation, without allocating a
  breakpoint or touching the target. Native backends do not advertise it.
  A future hypervisor backend may implement this contract; none exists here.
  This hides breakpoint artifacts, not emulation/debugger detection or timing
  effects in general. Data watchpoints remain separate breakpoint types.

  Data types are `XXDEBUG_BP_HW_READ`, `XXDEBUG_BP_HW_WRITE`,
  `XXDEBUG_BP_HW_ACCESS` (read/write), and the corresponding
  `XXDEBUG_BP_HIDDEN_READ`, `XXDEBUG_BP_HIDDEN_WRITE`,
  `XXDEBUG_BP_HIDDEN_ACCESS`. The emulator checks `XXDEBUG_BP_HW_WRITE` and
  `XXDEBUG_BP_HW_ACCESS` watches by interval overlap and accepts any positive
  byte span (with overflow checks) at unaligned addresses, while other watched
  data types keep the 1/2/4/8-byte widths. Its memory hook ignores instruction
  fetch and debugger memory inspection/patching. Read-only ignores writes;
  read/write matches either data access. Events report after the instruction.

  `xxdebug_get_breakpoint_support(debugger, tid, type, &support)` returns a
  supported-size mask (`1 | 2 | 4 | 8`) and a natural-alignment requirement,
  or `XXDEBUG_E_UNSUPPORTED`. Native x86 hardware supports Execute, Write,
  and Read/write, with aligned 1/2/4-byte data ranges and 8-byte ranges only
  in 64-bit mode. Read-only is rejected rather than widened. Software is
  Execute-only. Unsupported combinations, invalid sizes, alignment and range
  overflow fail before table/ID/slot changes, including disabled creation.
  Owned backends explicitly advertise `DATA_BREAKPOINTS`, `READ_BREAKPOINTS`,
  `HIDDEN_DATA_BREAKPOINTS`, and `HW_EXECUTE_BREAKPOINTS` capabilities as
  appropriate; native debug-register support supplies its hardware policies.

  Guest console output can go to the host (default) or arrive as OUTPUT
  events (`XXDEBUG_LAUNCH_CAPTURE_OUTPUT`). DOS keyboard input goes through
  `xxdebug_send_input`. `xxdebug_symbol_name` names PE import thunks. For
  self-unpacking Linux programs, the in-memory `execve` is followed and
  reported as MODULE_LOADED with `is_exec`. There is one thread (tid 1).
  Faults become EXCEPTION events. Continuing a fault with `PASS_EXCEPTION`
  ends the process.

## Breakpoint hit policies

`xxdebug_set_breakpoint_with_policy` accepts `xxdebug_bp_policy {mode, count}`
for every supported execution/data type. `XXDEBUG_BP_HIT_ALWAYS` keeps the
breakpoint indefinitely; `XXDEBUG_BP_HIT_ONESHOT` removes it after the first
hit; `XXDEBUG_BP_HIT_COUNT` removes it after `count` hits (count must be
positive). Each matching hit still produces its ordinary stop event, including
the final hit. Always and One-shot normalize count to 0 and 1 respectively.

The legacy setter retains its behavior: `XXDEBUG_BPF_TEMPORARY` selects
One-shot, otherwise Always. One-shot automatically sets that flag; combining
it with an explicit Always/Count policy is invalid. Policy validation happens
before changing IDs, slots, or target state. `xxdebug_get_breakpoint_policy`
returns the configured mode/limit; `xxdebug_breakpoint.hit_count` supplies the
consumed hits. Disabling/re-enabling preserves the count, and disabled
breakpoints consume no hits. The core retains configured policies and hit
counts when reusing a debugger across launches, just as it retains the existing
breakpoint table. Frontends that create a fresh debugger start fresh.

Policies are core-managed and use the existing native/emulator hit paths.
These policy helpers keep the public breakpoint record layout unchanged.

### Linux file-backed software breakpoints

When a native Linux target stops, the core checks tracked software patches
against the backing device, inode, file offset and trap bytes. This covers
unloading and reloading shared objects between visible stops. During
single-stepping the mapping check runs on mapping-related system calls.
No syscall tracing option is required. The check depends on readable
`/proc/PID/maps`. An incomplete scan leaves existing records alone.

If the mapping changes or the patch disappears, the record becomes disabled.
`xxdebug_breakpoint_patch_lost(debugger, id)` distinguishes this case from
a user-disabled point. Deleting the disabled record does not restore stale
bytes. Verify the current symbol address before explicitly re-enabling it.
This is a stop-time check, so a call that ran before the next stop cannot
be recovered. An identical mapping with identical trap bytes is
indistinguishable from the original. Anonymous mappings and backend-owned
breakpoints are outside this check.

## Software breakpoint encodings

`xxdebug_set_breakpoint_ex` adds a `xxdebug_sw_encoding` to the existing type,
address, size, flags, and hit policy. `xxdebug_get_breakpoint_encoding` returns
the configured choice. Existing setters use `XXDEBUG_SW_DEFAULT`.

| Encoding | x86 patch |
| --- | --- |
| `XXDEBUG_SW_INT3` | `CC` |
| `XXDEBUG_SW_ICEBP` | `F1` |
| `XXDEBUG_SW_INT3_LONG` | `CD 03` |
| `XXDEBUG_SW_UD2` | `0F 0B` |
| `XXDEBUG_SW_HLT` | `F4` |

`xxdebug_get_software_breakpoint_encodings` returns a mask of `1u << encoding`.
Explicit encodings require a native core-managed x86 target and the
`XXDEBUG_CAP_SOFTWARE_ENCODINGS` capability. Linux and Windows provide the
required event-origin metadata in `xxdebug_event.reserved`; the public event
and breakpoint layouts are unchanged. Owned emulator and ARM64 backends keep
Default only. Nonsoftware breakpoints also accept only Default. The execution
size stays 1; the encoding controls the private patch width.

The core recognizes a hit only when the enabled, installed patch bytes, CPU
PC, and event origin agree. Trap encodings rewind the PC by their exact width;
UD2/HLT faults already point at the instruction. ICEBP arrives as a debug trap,
but an owned ICEBP is reported through the ordinary breakpoint/hit-policy
path. Hardware/TF stops, user-generated signals, unowned instruction faults,
and instruction-fetch access violations retain their original event handling.

Two-byte patches must fit in a decodable original instruction of at least two
bytes, checked when created on a stopped target and when enabled. Logical
memory writes touching a patch must preserve that boundary. Identical patches
at one address can share saved originals; differing or partially overlapping
software patch ranges reject before mutation, even when disabled. Logical
reads mask all patch bytes, writes update saved originals while preserving the
trap, and removal restores the full span.

Recently removed CC/F1/CD03 traps retain bounded metadata so already queued
traps can be rewound only when their exact origin and restored bytes match.
Queued UD2/HLT faults after removal remain visible exceptions at the restored
instruction; continuing with exception suppression executes that instruction.
This avoids consuming unrelated genuine faults. If a patch write and rollback
both fail, the core retains a visible recovery record and blocks resume until
successful removal restores its saved bytes. Creation returns the I/O error
and the recovery record's ID in that exceptional case.

## Build and test

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Build options:
- `XXDEBUG_WITH_EMUL`, `XXDEBUG_WITH_NATIVE`, `XXDEBUG_BUILD_TOOLS`,
  `XXDEBUG_BUILD_TESTS`
- `-DCMAKE_C_FLAGS=-m32` gives an i386 Linux build.
- Windows builds use MSVC or mingw-w64.

The existing x86 test suite:
- runs the same scenario on every format under the emulator: entry break,
  a breakpoint hit twice (step-over), a write watchpoint, single steps,
  memory write, captured output, the program's own `int3`, exit code;
- runs it again natively with software and hardware breakpoints;
- natively also tests a breakpoint hit from 4 threads, break-in from another
  thread, an access violation, and attach/detach.

Set `XXDEBUG_TEST_NO_PE32=1` on Windows hosts that can't run 32-bit
processes. `tests/fixtures/build_fixtures.sh` regenerates the fixture
binaries and `fixtures.h`. It needs binutils and mingw-w64.

## Command-line debugger

```
xxdebug [--emul|--native] [--format com|mz|pe32|pe64|elf32|elf64] [--entry]
       [--capture] [--modules] [-x "cmd; cmd"] program [args...]
xxdebug --attach PID
```

Commands:
- run control: `c`, `s [N]`
- breakpoints: `b`/`tb`/`hb ADDR`, `wp`/`ap ADDR [LEN]`,
  `d`/`en`/`dis ID`, `bl`
- inspection: `r`, `set REG VALUE`, `x ADDR [LEN]`, `u [ADDR] [N]`,
  `wm ADDR BYTES`, `threads`
- other: `input TEXT`, `kill`, `q`

Addresses can be hex, register names, `pc`, or `SEG:OFF` (for example
`cs:0x100`). Ctrl-C breaks into a running target.

## Process memory as an xx_io device

xxfclib's `xx_io` gained a process-memory device (`src/io/xx_io_process.c`):

```c
xx_io_device *d = xx_io_process_open(pid);   /* 0 = current process */
xx_io_seek64(d, address, SEEK_SET);          /* the offset is an address */
xx_io_read(d, buf, n);                       /* read target memory        */
xx_io_write(d, buf, n);                      /* write target memory       */
xx_io_close(d);
```

The stream offset is an absolute memory address, so `read`/`write` transfer
the target process's memory at the current address and advance it; there is
no total size. It uses `/proc/<pid>/mem` on POSIX and
`ReadProcessMemory`/`WriteProcessMemory` on an `OpenProcess()` handle on
Windows. `xx_io_process_open_handle(native_handle)` instead wraps a handle the
caller already holds - a Windows `HANDLE`, or a POSIX memory fd - which the
device borrows and does not close, so a debugger can share the handle it
already has. `tests/test_ioproc.c` self-tests both against the current
process.

## Dependencies

`xxemul`, `cdisasm` and `xxfclib` are sibling projects in `qt5/_mylibs`.
Set `XXDEBUG_XXEMUL_SOURCE_DIR`, `XXDEBUG_CDISASM_SOURCE_DIR` and
`XXDEBUG_XXFCLIB_SOURCE_DIR` to override their locations. Existing dependency
targets are reused when this library is included in a larger CMake project.
The emulator dependency is optional when `XXDEBUG_WITH_EMUL=OFF`.

The debugger uses these facilities:

- **xxemul**: debugger hooks.
  - `XXEMUL_STATUS_BREAKPOINT` and `xxemul_set_debug_traps`: a guest INT3
    traps instead of halting the emulator.
  - `xxemul_set_memory_hook` (watchpoints).
  - `xxemul_set_output_callback`, one stdout/stderr callback for the DOS,
    Windows and Linux layers.
  - `xxemul_get_current_address`, `xxemul_x86_linear_address`,
    `xxemul_is_halted`, `xxemul_symbol_name`.
- **xxfclib**: process-memory devices, signature searches and format readers.
- **cdisasm**: structured x86, ARM and MIPS instruction decoding and formatting.

## Scripting

The separate sibling library [xxdebugscript](../../xxdebugscript/README.md)
provides JavaScript-like debugger scripting, memory dumps, PE rebuilding and
the `xxdebug-script` command-line tool. Link `xxdebugscript::xxdebugscript`
and include `<xxdebugscript/xxdebugscript.h>` to use its `xxdebug_script_*`
C API. Its interpreter bindings, scripts and scripting tests live in
`../xxdebugscript`; the shared executable fixtures remain in
`tests/fixtures/bin`.
