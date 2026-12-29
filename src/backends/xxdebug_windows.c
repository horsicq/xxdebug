/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * Windows Debug API backend for x86 and x86-64.
 *
 * A 64-bit build debugs 64-bit and WOW64 (32-bit) processes; a 32-bit build
 * debugs 32-bit processes. The system suspends the whole process while a
 * debug event is outstanding; ContinueDebugEvent resumes it. A single step
 * additionally suspends every other thread so only the stepped thread runs.
 *
 * The Debug API ties a debuggee to the thread that created or attached to
 * it: drive the xxdebug object from that thread.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

#include "../xxdebug_internal.h"

#include <xxfclib/io/xx_io.h>

#include <stdlib.h>
#include <string.h>

#ifndef STATUS_WX86_BREAKPOINT
#define STATUS_WX86_BREAKPOINT ((DWORD)0x4000001F)
#endif
#ifndef STATUS_WX86_SINGLE_STEP
#define STATUS_WX86_SINGLE_STEP ((DWORD)0x4000001E)
#endif
#ifndef DBG_EXCEPTION_NOT_HANDLED
#define DBG_EXCEPTION_NOT_HANDLED ((DWORD)0x80010001L)
#endif

#define WIN_TF 0x100u

typedef struct win_thread {
    DWORD tid;
    HANDLE handle; /* owned by the system (debug event handle) */
    uint64_t teb;
    uint64_t start;
    int suspended; /* suspended by us for a single step */
} win_thread;

typedef struct win_module {
    uint64_t base;
    char *path;
} win_module;

typedef struct win_state {
    xxdebug *owner;
    DWORD pid;
    HANDLE process;       /* from CREATE_PROCESS_DEBUG_EVENT */
    xx_io_device *mem_io; /* process memory via xxfclib xx_io */
    int attached;
    int exited;
    int wow64;      /* 32-bit target under a 64-bit debugger */
    int have_event; /* ContinueDebugEvent pending */
    DEBUG_EVENT last;
    int last_is_exception;
    int seen_initial_bp;
    int seen_initial_wow_bp;
    int stepping_others_suspended;
    xxdebug_vec threads; /* win_thread */
    xxdebug_vec modules; /* win_module */
    char *event_text;    /* strings handed out with the last event */
    xxdebug_mode mode;
} win_state;

/* ------------------------------------------------------------------------ */
/*  Helpers                                                                 */
/* ------------------------------------------------------------------------ */

static xxdebug_status os_fail(win_state *st)
{
    xxdebug_backend_set_os_error(st->owner, (uint32_t)GetLastError());
    return XXDEBUG_E_OS;
}

static wchar_t *utf8_to_wide(const char *text)
{
    int n;
    wchar_t *wide;

    if (text == NULL) return NULL;
    n = MultiByteToWideChar(CP_UTF8, 0, text, -1, NULL, 0);
    if (n <= 0) return NULL;
    wide = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (wide != NULL) MultiByteToWideChar(CP_UTF8, 0, text, -1, wide, n);
    return wide;
}

static char *wide_to_utf8(const wchar_t *wide, int length)
{
    int n;
    char *text;

    n = WideCharToMultiByte(CP_UTF8, 0, wide, length, NULL, 0, NULL, NULL);
    if (n < 0) return NULL;
    text = (char *)malloc((size_t)n + 1u);
    if (text == NULL) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, wide, length, text, n, NULL, NULL);
    text[n] = '\0';
    return text;
}

/* Quote one argument following the MSVC runtime parsing rules. */
static void append_arg(wchar_t **cursor, const wchar_t *arg)
{
    wchar_t *out = *cursor;
    const wchar_t *p;
    int quote = *arg == L'\0' || wcspbrk(arg, L" \t\n\v\"") != NULL;

    if (!quote) {
        size_t n = wcslen(arg);
        memcpy(out, arg, n * sizeof(wchar_t));
        *cursor = out + n;
        return;
    }
    *out++ = L'"';
    for (p = arg;; ++p) {
        size_t slashes = 0;
        while (*p == L'\\') {
            ++p;
            ++slashes;
        }
        if (*p == L'\0') {
            while (slashes--) {
                *out++ = L'\\';
                *out++ = L'\\';
            }
            break;
        }
        if (*p == L'"') {
            while (slashes--) {
                *out++ = L'\\';
                *out++ = L'\\';
            }
            *out++ = L'\\';
            *out++ = L'"';
        } else {
            while (slashes--) *out++ = L'\\';
            *out++ = *p;
        }
    }
    *out++ = L'"';
    *cursor = out;
}

static wchar_t *build_command_line(int argc, const char *const *argv, const char *path)
{
    wchar_t **wargs;
    size_t total = 1;
    wchar_t *line;
    wchar_t *cursor;
    int i;
    int count = argc > 0 ? argc : 1;

    wargs = (wchar_t **)calloc((size_t)count, sizeof(*wargs));
    if (wargs == NULL) return NULL;
    for (i = 0; i < count; ++i) {
        wargs[i] = utf8_to_wide(argc > 0 ? argv[i] : path);
        if (wargs[i] == NULL) goto fail;
        total += wcslen(wargs[i]) * 2u + 3u;
    }
    line = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (line == NULL) goto fail;
    cursor = line;
    for (i = 0; i < count; ++i) {
        if (i != 0) *cursor++ = L' ';
        append_arg(&cursor, wargs[i]);
    }
    *cursor = L'\0';
    for (i = 0; i < count; ++i) free(wargs[i]);
    free(wargs);
    return line;
fail:
    for (i = 0; i < count; ++i) free(wargs[i]);
    free(wargs);
    return NULL;
}

/* Path of a file handle from a debug event (closed by the caller). */
static char *path_from_handle(HANDLE file)
{
    wchar_t buffer[MAX_PATH * 2];
    DWORD n;
    const wchar_t *p = buffer;

    if (file == NULL || file == INVALID_HANDLE_VALUE) return NULL;
    n = GetFinalPathNameByHandleW(file, buffer, (DWORD)(sizeof(buffer) / sizeof(buffer[0])), FILE_NAME_NORMALIZED);
    if (n == 0 || n >= sizeof(buffer) / sizeof(buffer[0])) return NULL;
    if (wcsncmp(p, L"\\\\?\\UNC\\", 8) == 0) {
        p += 6;
        buffer[6] = L'\\';
    } else if (wcsncmp(p, L"\\\\?\\", 4) == 0) {
        p += 4;
    }
    return wide_to_utf8(p, -1);
}

static win_thread *win_find_thread(win_state *st, DWORD tid)
{
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        win_thread *t = XXDEBUG_VEC_AT(&st->threads, win_thread, i);
        if (t->tid == tid) return t;
    }
    return NULL;
}

static void win_remove_thread(win_state *st, DWORD tid)
{
    size_t i;
    for (i = 0; i < st->threads.count; ++i) {
        if (XXDEBUG_VEC_AT(&st->threads, win_thread, i)->tid == tid) {
            xxdebug_vec_remove(&st->threads, i);
            return;
        }
    }
}

static void win_set_event_text(win_state *st, char *text)
{
    free(st->event_text);
    st->event_text = text;
}

static uint64_t win_image_size(win_state *st, uint64_t base)
{
    IMAGE_DOS_HEADER dos;
    DWORD size_of_image = 0;
    SIZE_T got = 0;
    uint64_t at;

    if (!ReadProcessMemory(st->process, (LPCVOID)(uintptr_t)base, &dos, sizeof(dos), &got) || got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    /* OptionalHeader.SizeOfImage sits at the same offset (0x50 from the NT
     * header start) in PE32 and PE32+. */
    at = base + (uint64_t)dos.e_lfanew + 0x50u;
    if (!ReadProcessMemory(st->process, (LPCVOID)(uintptr_t)at, &size_of_image, sizeof(size_of_image), &got)) return 0;
    return size_of_image;
}

static void win_resume_suspended(win_state *st)
{
    size_t i;
    if (!st->stepping_others_suspended) return;
    for (i = 0; i < st->threads.count; ++i) {
        win_thread *t = XXDEBUG_VEC_AT(&st->threads, win_thread, i);
        if (t->suspended) {
            ResumeThread(t->handle);
            t->suspended = 0;
        }
    }
    st->stepping_others_suspended = 0;
}

/* ------------------------------------------------------------------------ */
/*  Thread context                                                          */
/* ------------------------------------------------------------------------ */

#if defined(_WIN64)
static int win_get_wow(HANDLE thread, WOW64_CONTEXT *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER | WOW64_CONTEXT_SEGMENTS | WOW64_CONTEXT_DEBUG_REGISTERS;
    return Wow64GetThreadContext(thread, ctx) != 0;
}
#endif

static int win_get_native(HANDLE thread, CONTEXT *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS;
    return GetThreadContext(thread, ctx) != 0;
}

/* Set or clear TF on one thread. */
static int win_set_trap_flag(win_state *st, win_thread *t, int on)
{
#if defined(_WIN64)
    if (st->wow64) {
        WOW64_CONTEXT ctx;
        if (!win_get_wow(t->handle, &ctx)) return 0;
        ctx.EFlags = on ? (ctx.EFlags | WIN_TF) : (ctx.EFlags & ~WIN_TF);
        ctx.ContextFlags = WOW64_CONTEXT_CONTROL;
        return Wow64SetThreadContext(t->handle, &ctx) != 0;
    }
#endif
    {
        CONTEXT ctx;
        (void)st;
        if (!win_get_native(t->handle, &ctx)) return 0;
        ctx.EFlags = on ? (ctx.EFlags | WIN_TF) : (ctx.EFlags & ~WIN_TF);
        ctx.ContextFlags = CONTEXT_CONTROL;
        return SetThreadContext(t->handle, &ctx) != 0;
    }
}

static int win_dr6(win_state *st, DWORD tid, uint64_t *value)
{
    win_thread *t = win_find_thread(st, tid);
    if (t == NULL) return 0;
#if defined(_WIN64)
    if (st->wow64) {
        WOW64_CONTEXT ctx;
        if (!win_get_wow(t->handle, &ctx)) return 0;
        *value = ctx.Dr6;
        return 1;
    }
#endif
    {
        CONTEXT ctx;
        if (!win_get_native(t->handle, &ctx)) return 0;
        *value = (uint64_t)ctx.Dr6;
        return 1;
    }
}

/* ------------------------------------------------------------------------ */
/*  Lifecycle                                                               */
/* ------------------------------------------------------------------------ */

static xxdebug_status win_open(void **state, xxdebug *owner)
{
    win_state *st = (win_state *)calloc(1, sizeof(*st));
    if (st == NULL) return XXDEBUG_E_OUT_OF_MEMORY;
    st->owner = owner;
    xxdebug_vec_init(&st->threads, sizeof(win_thread));
    xxdebug_vec_init(&st->modules, sizeof(win_module));
    *state = st;
    return XXDEBUG_OK;
}

static void win_clear_modules(win_state *st)
{
    size_t i;
    for (i = 0; i < st->modules.count; ++i) free(XXDEBUG_VEC_AT(&st->modules, win_module, i)->path);
    st->modules.count = 0;
}

static void win_reset(win_state *st)
{
    if (st->mem_io) {
        xx_io_close(st->mem_io);
        st->mem_io = NULL;
    }
    win_clear_modules(st);
    st->threads.count = 0;
    st->pid = 0;
    st->process = NULL;
    st->attached = 0;
    st->exited = 0;
    st->wow64 = 0;
    st->have_event = 0;
    st->last_is_exception = 0;
    st->seen_initial_bp = 0;
    st->seen_initial_wow_bp = 0;
    st->stepping_others_suspended = 0;
    st->mode = XXDEBUG_MODE_UNKNOWN;
}

static xxdebug_status win_launch(void *state, const xxdebug_launch_options *opts)
{
    win_state *st = (win_state *)state;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t *app;
    wchar_t *cmd;
    wchar_t *cwd = NULL;
    DWORD flags = DEBUG_ONLY_THIS_PROCESS | CREATE_UNICODE_ENVIRONMENT;
    BOOL ok;

    if (st->pid != 0 && !st->exited) return XXDEBUG_E_STATE;
    if (opts->image_base != 0) return XXDEBUG_E_UNSUPPORTED;
    if (opts->flags & XXDEBUG_LAUNCH_REDIRECT_STDIO) return XXDEBUG_E_UNSUPPORTED;
    win_reset(st);
    app = utf8_to_wide(opts->path);
    cmd = build_command_line(opts->argc, opts->argv, opts->path);
    if (opts->working_directory != NULL) cwd = utf8_to_wide(opts->working_directory);
    if (app == NULL || cmd == NULL || (opts->working_directory != NULL && cwd == NULL)) {
        free(app);
        free(cmd);
        free(cwd);
        return XXDEBUG_E_OUT_OF_MEMORY;
    }
    if (opts->flags & XXDEBUG_LAUNCH_NEW_CONSOLE) flags |= CREATE_NEW_CONSOLE;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    ok = CreateProcessW(app, cmd, NULL, NULL, FALSE, flags, NULL, cwd, &si, &pi);
    free(app);
    free(cmd);
    free(cwd);
    if (!ok) return os_fail(st);
    /* The debug events carry their own handles. */
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    st->pid = pi.dwProcessId;
    return XXDEBUG_OK;
}

static xxdebug_status win_attach(void *state, uint64_t pid)
{
    win_state *st = (win_state *)state;

    if (pid == 0 || pid > MAXDWORD) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->pid != 0 && !st->exited) return XXDEBUG_E_STATE;
    win_reset(st);
    if (!DebugActiveProcess((DWORD)pid)) return os_fail(st);
    DebugSetProcessKillOnExit(FALSE);
    st->pid = (DWORD)pid;
    st->attached = 1;
    return XXDEBUG_OK;
}

static void win_continue_last(win_state *st, DWORD status)
{
    if (!st->have_event) return;
    ContinueDebugEvent(st->last.dwProcessId, st->last.dwThreadId, status);
    st->have_event = 0;
}

static xxdebug_status win_detach(void *state)
{
    win_state *st = (win_state *)state;
    size_t i;

    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    win_resume_suspended(st);
    for (i = 0; i < st->threads.count; ++i) win_set_trap_flag(st, XXDEBUG_VEC_AT(&st->threads, win_thread, i), 0);
    win_continue_last(st, DBG_CONTINUE);
    if (!DebugActiveProcessStop(st->pid)) return os_fail(st);
    win_reset(st);
    return XXDEBUG_OK;
}

static xxdebug_status win_terminate(void *state, int exit_code)
{
    win_state *st = (win_state *)state;

    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    if (st->process != NULL) {
        if (!TerminateProcess(st->process, (UINT)exit_code)) return os_fail(st);
    } else {
        HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, st->pid);
        if (process == NULL) return os_fail(st);
        TerminateProcess(process, (UINT)exit_code);
        CloseHandle(process);
    }
    win_resume_suspended(st);
    win_continue_last(st, DBG_CONTINUE);
    /* EXIT_PROCESS_DEBUG_EVENT arrives through wait_event. */
    return XXDEBUG_OK;
}

static void win_close(void *state)
{
    win_state *st = (win_state *)state;
    DEBUG_EVENT de;

    if (st == NULL) return;
    if (st->pid != 0 && !st->exited) {
        if (st->attached) {
            win_detach(st);
        } else if (win_terminate(st, 1) == XXDEBUG_OK) {
            /* Drain until the exit so the process object is released. */
            while (WaitForDebugEvent(&de, 5000)) {
                if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && de.u.CreateProcessInfo.hFile != NULL) CloseHandle(de.u.CreateProcessInfo.hFile);
                if (de.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && de.u.LoadDll.hFile != NULL) CloseHandle(de.u.LoadDll.hFile);
                ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
                if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && de.dwProcessId == st->pid) break;
            }
        }
    } else {
        win_continue_last(st, DBG_CONTINUE);
    }
    win_reset(st);
    free(st->event_text);
    xxdebug_vec_free(&st->threads);
    xxdebug_vec_free(&st->modules);
    free(st);
}

/* ------------------------------------------------------------------------ */
/*  Events                                                                  */
/* ------------------------------------------------------------------------ */

static xxdebug_exception win_map_exception(DWORD code)
{
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:
        case EXCEPTION_IN_PAGE_ERROR:
        case EXCEPTION_GUARD_PAGE:
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return XXDEBUG_EXC_ACCESS_VIOLATION;
        case EXCEPTION_ILLEGAL_INSTRUCTION:
        case EXCEPTION_INVALID_DISPOSITION: return XXDEBUG_EXC_ILLEGAL_INSTRUCTION;
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_FLT_DIVIDE_BY_ZERO: return XXDEBUG_EXC_DIVIDE_BY_ZERO;
        case EXCEPTION_PRIV_INSTRUCTION: return XXDEBUG_EXC_PRIVILEGED;
        case EXCEPTION_STACK_OVERFLOW: return XXDEBUG_EXC_STACK_OVERFLOW;
        case EXCEPTION_FLT_DENORMAL_OPERAND:
        case EXCEPTION_FLT_INEXACT_RESULT:
        case EXCEPTION_FLT_INVALID_OPERATION:
        case EXCEPTION_FLT_OVERFLOW:
        case EXCEPTION_FLT_STACK_CHECK:
        case EXCEPTION_FLT_UNDERFLOW:
        case EXCEPTION_INT_OVERFLOW: return XXDEBUG_EXC_FLOATING_POINT;
        case EXCEPTION_BREAKPOINT:
        case STATUS_WX86_BREAKPOINT: return XXDEBUG_EXC_BREAKPOINT;
        default: return XXDEBUG_EXC_OTHER;
    }
}

/* Returns 1 when an event was produced, 0 when consumed internally (the
 * debug event was continued). */
static int win_translate(win_state *st, const DEBUG_EVENT *de, xxdebug_event *event)
{
    event->pid = de->dwProcessId;
    event->tid = de->dwThreadId;
    st->last_is_exception = 0;

    switch (de->dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            const CREATE_PROCESS_DEBUG_INFO *info = &de->u.CreateProcessInfo;
            win_thread *t;
            BOOL wow = FALSE;
            st->process = info->hProcess;
#if defined(_WIN64)
            if (IsWow64Process(st->process, &wow) && wow) st->wow64 = 1;
            st->mode = st->wow64 ? XXDEBUG_MODE_X86_32 : XXDEBUG_MODE_X86_64;
#else
            (void)wow;
            st->mode = XXDEBUG_MODE_X86_32;
#endif
            t = (win_thread *)xxdebug_vec_push(&st->threads);
            if (t != NULL) {
                t->tid = de->dwThreadId;
                t->handle = info->hThread;
                t->teb = (uint64_t)(uintptr_t)info->lpThreadLocalBase;
                t->start = (uint64_t)(uintptr_t)info->lpStartAddress;
            }
            win_set_event_text(st, path_from_handle(info->hFile));
            if (info->hFile != NULL) CloseHandle(info->hFile);
            event->kind = XXDEBUG_EVENT_PROCESS_CREATED;
            event->address = (uint64_t)(uintptr_t)info->lpStartAddress;
            event->u.module.base = (uint64_t)(uintptr_t)info->lpBaseOfImage;
            event->u.module.size = win_image_size(st, event->u.module.base);
            event->u.module.entry = st->attached ? 0 : event->address;
            event->u.module.path = st->event_text;
            event->u.module.mode = st->mode;
            return 1;
        }
        case CREATE_THREAD_DEBUG_EVENT: {
            win_thread *t = (win_thread *)xxdebug_vec_push(&st->threads);
            if (t != NULL) {
                t->tid = de->dwThreadId;
                t->handle = de->u.CreateThread.hThread;
                t->teb = (uint64_t)(uintptr_t)de->u.CreateThread.lpThreadLocalBase;
                t->start = (uint64_t)(uintptr_t)de->u.CreateThread.lpStartAddress;
            }
            event->kind = XXDEBUG_EVENT_THREAD_CREATED;
            event->address = (uint64_t)(uintptr_t)de->u.CreateThread.lpStartAddress;
            event->u.thread.start_address = event->address;
            event->u.thread.tls_base = (uint64_t)(uintptr_t)de->u.CreateThread.lpThreadLocalBase;
            return 1;
        }
        case EXIT_THREAD_DEBUG_EVENT:
            win_remove_thread(st, de->dwThreadId);
            event->kind = XXDEBUG_EVENT_THREAD_EXITED;
            event->u.exit.exit_code = de->u.ExitThread.dwExitCode;
            return 1;
        case EXIT_PROCESS_DEBUG_EVENT:
            st->exited = 1;
            st->threads.count = 0;
            event->kind = XXDEBUG_EVENT_PROCESS_EXITED;
            event->u.exit.exit_code = de->u.ExitProcess.dwExitCode;
            return 1;
        case LOAD_DLL_DEBUG_EVENT: {
            win_module *m = (win_module *)xxdebug_vec_push(&st->modules);
            char *path = path_from_handle(de->u.LoadDll.hFile);
            if (de->u.LoadDll.hFile != NULL) CloseHandle(de->u.LoadDll.hFile);
            if (m != NULL) {
                m->base = (uint64_t)(uintptr_t)de->u.LoadDll.lpBaseOfDll;
                m->path = xxdebug_strdup(path);
            }
            win_set_event_text(st, path);
            event->kind = XXDEBUG_EVENT_MODULE_LOADED;
            event->address = (uint64_t)(uintptr_t)de->u.LoadDll.lpBaseOfDll;
            event->u.module.base = event->address;
            event->u.module.size = win_image_size(st, event->address);
            event->u.module.path = st->event_text;
            event->u.module.mode = st->mode;
            return 1;
        }
        case UNLOAD_DLL_DEBUG_EVENT: {
            uint64_t base = (uint64_t)(uintptr_t)de->u.UnloadDll.lpBaseOfDll;
            size_t i;
            char *path = NULL;
            for (i = 0; i < st->modules.count; ++i) {
                win_module *m = XXDEBUG_VEC_AT(&st->modules, win_module, i);
                if (m->base == base) {
                    path = m->path;
                    xxdebug_vec_remove(&st->modules, i);
                    break;
                }
            }
            win_set_event_text(st, path);
            event->kind = XXDEBUG_EVENT_MODULE_UNLOADED;
            event->address = base;
            event->u.module.base = base;
            event->u.module.path = st->event_text;
            event->u.module.mode = st->mode;
            return 1;
        }
        case OUTPUT_DEBUG_STRING_EVENT: {
            const OUTPUT_DEBUG_STRING_INFO *info = &de->u.DebugString;
            size_t length = info->nDebugStringLength;
            SIZE_T got = 0;
            char *text = NULL;
            if (length > 65536u) length = 65536u;
            if (info->fUnicode) {
                wchar_t *wide = (wchar_t *)calloc(length + 1u, sizeof(wchar_t));
                if (wide != NULL && ReadProcessMemory(st->process, info->lpDebugStringData, wide, length * sizeof(wchar_t), &got)) {
                    text = wide_to_utf8(wide, (int)(got / sizeof(wchar_t)));
                }
                free(wide);
            } else {
                text = (char *)calloc(length + 1u, 1u);
                if (text != NULL) {
                    ReadProcessMemory(st->process, info->lpDebugStringData, text, length, &got);
                    text[got] = '\0';
                }
            }
            win_set_event_text(st, text);
            event->kind = XXDEBUG_EVENT_OUTPUT;
            event->u.output.text = text != NULL ? text : "";
            event->u.output.size = text != NULL ? strlen(text) : 0;
            event->u.output.stream = 0;
            return 1;
        }
        case RIP_EVENT:
            event->kind = XXDEBUG_EVENT_EXCEPTION;
            event->u.exception.code = XXDEBUG_EXC_OTHER;
            event->u.exception.os_code = de->u.RipInfo.dwError;
            return 1;
        case EXCEPTION_DEBUG_EVENT: {
            const EXCEPTION_RECORD *rec = &de->u.Exception.ExceptionRecord;
            DWORD code = rec->ExceptionCode;
            uint64_t address = (uint64_t)(uintptr_t)rec->ExceptionAddress;

            event->address = address;
            if (code == EXCEPTION_BREAKPOINT || code == STATUS_WX86_BREAKPOINT) {
                /* The loader's initial breakpoints (one native, one more in
                 * WOW64 processes) are not interesting to clients. */
                if (code == EXCEPTION_BREAKPOINT && !st->seen_initial_bp) {
                    st->seen_initial_bp = 1;
                    win_continue_last(st, DBG_CONTINUE);
                    return 0;
                }
                if (code == STATUS_WX86_BREAKPOINT && !st->seen_initial_wow_bp && !st->attached) {
                    st->seen_initial_wow_bp = 1;
                    win_continue_last(st, DBG_CONTINUE);
                    return 0;
                }
                event->kind = XXDEBUG_EVENT_BREAKPOINT;
                event->reserved = XXDEBUG_EVENT_ORIGIN_X86_INT3;
                event->u.breakpoint.type = XXDEBUG_BP_SOFTWARE;
                return 1;
            }
            if (code == EXCEPTION_SINGLE_STEP || code == STATUS_WX86_SINGLE_STEP) {
                int have_dr6;
                event->kind = XXDEBUG_EVENT_SINGLE_STEP;
                have_dr6 = win_dr6(st, de->dwThreadId, &event->u.step.dr6);
                /* ICEBP is delivered as SINGLE_STEP without TF, debug
                 * register access, task switch, or hardware slot causes.
                 * Failed context reads are not proof
                 * of that origin. Keep normal step/HW events unmarked. */
                if (have_dr6 && (event->u.step.dr6 & UINT64_C(0xE00F)) == 0) event->reserved = XXDEBUG_EVENT_ORIGIN_X86_ICEBP;
                if (event->u.step.dr6 == 0 && !(event->reserved & XXDEBUG_EVENT_ORIGIN_X86_ICEBP)) event->u.step.dr6 = 0x4000u;
                return 1;
            }
            st->last_is_exception = 1;
            event->kind = XXDEBUG_EVENT_EXCEPTION;
            event->u.exception.code = win_map_exception(code);
            event->u.exception.os_code = code;
            event->u.exception.first_chance = de->u.Exception.dwFirstChance != 0;
            if (code == EXCEPTION_ILLEGAL_INSTRUCTION) event->reserved = XXDEBUG_EVENT_ORIGIN_X86_UD;
            else if (code == EXCEPTION_PRIV_INSTRUCTION) event->reserved = XXDEBUG_EVENT_ORIGIN_X86_GP;
            if (code == EXCEPTION_ACCESS_VIOLATION && rec->NumberParameters >= 2) {
                event->u.exception.is_write = rec->ExceptionInformation[0] == 1;
                event->u.exception.fault_address = (uint64_t)rec->ExceptionInformation[1];
            }
            return 1;
        }
        default: win_continue_last(st, DBG_CONTINUE); return 0;
    }
}

static xxdebug_status win_wait_event(void *state, xxdebug_event *event, uint32_t timeout_ms)
{
    win_state *st = (win_state *)state;
    DWORD start = GetTickCount();

    if (st->pid == 0 || st->exited) return XXDEBUG_E_STATE;
    for (;;) {
        DWORD wait = INFINITE;
        if (timeout_ms != XXDEBUG_INFINITE) {
            DWORD elapsed = GetTickCount() - start;
            if (elapsed >= timeout_ms) return XXDEBUG_E_TIMEOUT;
            wait = timeout_ms - elapsed;
        }
        if (!WaitForDebugEvent(&st->last, wait)) {
            DWORD error = GetLastError();
            if (error == ERROR_SEM_TIMEOUT || error == WAIT_TIMEOUT) return XXDEBUG_E_TIMEOUT;
            return os_fail(st);
        }
        st->have_event = 1;
        memset(event, 0, sizeof(*event));
        if (win_translate(st, &st->last, event)) return XXDEBUG_OK;
    }
}

static xxdebug_status win_resume(void *state, xxdebug_resume_mode mode, uint64_t tid, int pass_exception)
{
    win_state *st = (win_state *)state;
    DWORD status = pass_exception && st->last_is_exception ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;

    if (!st->have_event) return st->exited ? XXDEBUG_OK : XXDEBUG_E_STATE;
    if (st->exited) {
        win_continue_last(st, DBG_CONTINUE);
        return XXDEBUG_OK;
    }
    if (mode == XXDEBUG_RESUME_STEP) {
        size_t i;
        win_thread *t = win_find_thread(st, (DWORD)tid);
        if (t == NULL) return XXDEBUG_E_NOT_FOUND;
        /* Only the stepped thread runs; the others stay suspended until the
         * next plain continue (events already queued by them can still
         * arrive and are handled by the core). */
        if (t->suspended) {
            ResumeThread(t->handle);
            t->suspended = 0;
        }
        if (!win_set_trap_flag(st, t, 1)) return os_fail(st);
        for (i = 0; i < st->threads.count; ++i) {
            win_thread *other = XXDEBUG_VEC_AT(&st->threads, win_thread, i);
            if (other->tid == t->tid || other->suspended) continue;
            if (SuspendThread(other->handle) != (DWORD)-1) {
                other->suspended = 1;
                st->stepping_others_suspended = 1;
            }
        }
    } else {
        win_resume_suspended(st);
    }
    win_continue_last(st, status);
    return XXDEBUG_OK;
}

static xxdebug_status win_break_in(void *state)
{
    win_state *st = (win_state *)state;
    if (st->process == NULL || st->exited) return XXDEBUG_E_STATE;
    if (!DebugBreakProcess(st->process)) return os_fail(st);
    return XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Memory                                                                  */
/* ------------------------------------------------------------------------ */

/* The xx_io process device, wrapping the existing debug handle so no second
 * OpenProcess is needed; the device borrows it and does not close it. */
static xx_io_device *win_mem(win_state *st)
{
    if (!st->mem_io && st->process != NULL) st->mem_io = xx_io_process_open_handle(st->process);
    return st->mem_io;
}

static xxdebug_status win_read_memory(void *state, uint64_t address, void *buffer, size_t size, size_t *done)
{
    win_state *st = (win_state *)state;
    uint8_t *out = (uint8_t *)buffer;
    SIZE_T got = 0;
    size_t total = 0;

    *done = 0;
    if (st->process == NULL) return XXDEBUG_E_STATE;
    total = xxdebug_io_read((struct xx_io_device *)win_mem(st), address, out, size);
    if (total == size) {
        *done = size;
        return XXDEBUG_OK;
    }
    /* Partial / fallback: copy page by page up to the first hole. */
    while (total < size) {
        uint64_t at = address + total;
        size_t chunk = 0x1000u - (size_t)(at & 0xFFFu);
        if (chunk > size - total) chunk = size - total;
        got = 0;
        if (!ReadProcessMemory(st->process, (LPCVOID)(uintptr_t)at, out + total, chunk, &got) || got == 0) {
            total += got;
            break;
        }
        total += got;
        if (got != chunk) break;
    }
    *done = total;
    return total == 0 && size != 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

static xxdebug_status win_query_memory(void *state, uint64_t address, xxdebug_memory_info *info)
{
    win_state *st = (win_state *)state;
    MEMORY_BASIC_INFORMATION memory;
    if (info != NULL) memset(info, 0, sizeof(*info));
    if (info == NULL) return XXDEBUG_E_INVALID_ARGUMENT;
    if (st->process == NULL) return XXDEBUG_E_STATE;
    if (address > (uint64_t)(uintptr_t)-1) return XXDEBUG_E_INVALID_ARGUMENT;
    if (VirtualQueryEx(st->process, (LPCVOID)(uintptr_t)address, &memory, sizeof(memory)) == 0) return os_fail(st);
    info->base = (uint64_t)(uintptr_t)memory.BaseAddress;
    info->size = (uint64_t)memory.RegionSize;
    info->state = (uint32_t)memory.State;
    info->protection = (uint32_t)memory.Protect;
    return XXDEBUG_OK;
}

static xxdebug_status win_write_memory(void *state, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    win_state *st = (win_state *)state;
    SIZE_T wrote = 0;
    DWORD old_protect;

    *done = 0;
    if (st->process == NULL) return XXDEBUG_E_STATE;
    if (xxdebug_io_write((struct xx_io_device *)win_mem(st), address, buffer, size) == size) {
        FlushInstructionCache(st->process, (LPCVOID)(uintptr_t)address, size);
        *done = size;
        return XXDEBUG_OK;
    }
    /* Read-only code pages need the protection lifted; use the debug handle. */
    if (!WriteProcessMemory(st->process, (LPVOID)(uintptr_t)address, buffer, size, &wrote) || wrote != size) {
        /* Code pages are usually read-only: lift the protection. */
        if (!VirtualProtectEx(st->process, (LPVOID)(uintptr_t)address, size, PAGE_EXECUTE_READWRITE, &old_protect)) {
            *done = wrote;
            return wrote == 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
        }
        WriteProcessMemory(st->process, (LPVOID)(uintptr_t)address, buffer, size, &wrote);
        VirtualProtectEx(st->process, (LPVOID)(uintptr_t)address, size, old_protect, &old_protect);
    }
    FlushInstructionCache(st->process, (LPCVOID)(uintptr_t)address, size);
    *done = wrote;
    return wrote == 0 && size != 0 ? XXDEBUG_E_ACCESS : XXDEBUG_OK;
}

/* ------------------------------------------------------------------------ */
/*  Registers                                                               */
/* ------------------------------------------------------------------------ */

xxdebug_status xxdebug_windows_fxsave(void *state, uint64_t tid, uint8_t bytes[512])
{
    win_state *st = state;
    win_thread *t = win_find_thread(st, (DWORD)tid);
    CONTEXT c = {0};
    if (!t || (DWORD)tid != tid) return XXDEBUG_E_NOT_FOUND;
#ifdef _WIN64
    if (st->wow64) {
        WOW64_CONTEXT wow = {0};
        wow.ContextFlags = WOW64_CONTEXT_EXTENDED_REGISTERS;
        if (!Wow64GetThreadContext(t->handle, &wow)) return os_fail(st);
        memcpy(bytes, wow.ExtendedRegisters, 512);
        return XXDEBUG_OK;
    }
    c.ContextFlags = CONTEXT_FLOATING_POINT;
    if (!GetThreadContext(t->handle, &c)) return os_fail(st);
    memcpy(bytes, &c.FltSave, 512);
#else
    c.ContextFlags = CONTEXT_EXTENDED_REGISTERS;
    if (!GetThreadContext(t->handle, &c)) return os_fail(st);
    memcpy(bytes, c.ExtendedRegisters, 512);
#endif
    return XXDEBUG_OK;
}

static xxdebug_status win_get_regs(void *state, uint64_t tid, xxdebug_x86_regs *out)
{
    win_state *st = (win_state *)state;
    win_thread *t = win_find_thread(st, (DWORD)tid);

    if (t == NULL) return XXDEBUG_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
#if defined(_WIN64)
    if (st->wow64) {
        WOW64_CONTEXT c;
        if (!win_get_wow(t->handle, &c)) return os_fail(st);
        out->mode = XXDEBUG_MODE_X86_32;
        out->gpr[XXDEBUG_X86_RAX] = c.Eax;
        out->gpr[XXDEBUG_X86_RCX] = c.Ecx;
        out->gpr[XXDEBUG_X86_RDX] = c.Edx;
        out->gpr[XXDEBUG_X86_RBX] = c.Ebx;
        out->gpr[XXDEBUG_X86_RSP] = c.Esp;
        out->gpr[XXDEBUG_X86_RBP] = c.Ebp;
        out->gpr[XXDEBUG_X86_RSI] = c.Esi;
        out->gpr[XXDEBUG_X86_RDI] = c.Edi;
        out->ip = c.Eip;
        out->flags = c.EFlags;
        out->seg[XXDEBUG_X86_ES] = (uint16_t)c.SegEs;
        out->seg[XXDEBUG_X86_CS] = (uint16_t)c.SegCs;
        out->seg[XXDEBUG_X86_SS] = (uint16_t)c.SegSs;
        out->seg[XXDEBUG_X86_DS] = (uint16_t)c.SegDs;
        out->seg[XXDEBUG_X86_FS] = (uint16_t)c.SegFs;
        out->seg[XXDEBUG_X86_GS] = (uint16_t)c.SegGs;
        /* The 32-bit TEB follows the 64-bit one. */
        out->seg_base[XXDEBUG_X86_FS] = t->teb != 0 ? t->teb + 0x2000u : 0;
        out->dr[0] = c.Dr0;
        out->dr[1] = c.Dr1;
        out->dr[2] = c.Dr2;
        out->dr[3] = c.Dr3;
        out->dr[6] = c.Dr6;
        out->dr[7] = c.Dr7;
        out->pc = out->ip;
        return XXDEBUG_OK;
    }
    {
        CONTEXT c;
        if (!win_get_native(t->handle, &c)) return os_fail(st);
        out->mode = XXDEBUG_MODE_X86_64;
        out->gpr[XXDEBUG_X86_RAX] = c.Rax;
        out->gpr[XXDEBUG_X86_RCX] = c.Rcx;
        out->gpr[XXDEBUG_X86_RDX] = c.Rdx;
        out->gpr[XXDEBUG_X86_RBX] = c.Rbx;
        out->gpr[XXDEBUG_X86_RSP] = c.Rsp;
        out->gpr[XXDEBUG_X86_RBP] = c.Rbp;
        out->gpr[XXDEBUG_X86_RSI] = c.Rsi;
        out->gpr[XXDEBUG_X86_RDI] = c.Rdi;
        out->gpr[XXDEBUG_X86_R8] = c.R8;
        out->gpr[XXDEBUG_X86_R9] = c.R9;
        out->gpr[XXDEBUG_X86_R10] = c.R10;
        out->gpr[XXDEBUG_X86_R11] = c.R11;
        out->gpr[XXDEBUG_X86_R12] = c.R12;
        out->gpr[XXDEBUG_X86_R13] = c.R13;
        out->gpr[XXDEBUG_X86_R14] = c.R14;
        out->gpr[XXDEBUG_X86_R15] = c.R15;
        out->ip = c.Rip;
        out->flags = c.EFlags;
        out->seg[XXDEBUG_X86_ES] = c.SegEs;
        out->seg[XXDEBUG_X86_CS] = c.SegCs;
        out->seg[XXDEBUG_X86_SS] = c.SegSs;
        out->seg[XXDEBUG_X86_DS] = c.SegDs;
        out->seg[XXDEBUG_X86_FS] = c.SegFs;
        out->seg[XXDEBUG_X86_GS] = c.SegGs;
        out->seg_base[XXDEBUG_X86_GS] = t->teb;
        out->dr[0] = c.Dr0;
        out->dr[1] = c.Dr1;
        out->dr[2] = c.Dr2;
        out->dr[3] = c.Dr3;
        out->dr[6] = c.Dr6;
        out->dr[7] = c.Dr7;
    }
#else
    {
        CONTEXT c;
        if (!win_get_native(t->handle, &c)) return os_fail(st);
        out->mode = XXDEBUG_MODE_X86_32;
        out->gpr[XXDEBUG_X86_RAX] = c.Eax;
        out->gpr[XXDEBUG_X86_RCX] = c.Ecx;
        out->gpr[XXDEBUG_X86_RDX] = c.Edx;
        out->gpr[XXDEBUG_X86_RBX] = c.Ebx;
        out->gpr[XXDEBUG_X86_RSP] = c.Esp;
        out->gpr[XXDEBUG_X86_RBP] = c.Ebp;
        out->gpr[XXDEBUG_X86_RSI] = c.Esi;
        out->gpr[XXDEBUG_X86_RDI] = c.Edi;
        out->ip = c.Eip;
        out->flags = c.EFlags;
        out->seg[XXDEBUG_X86_ES] = (uint16_t)c.SegEs;
        out->seg[XXDEBUG_X86_CS] = (uint16_t)c.SegCs;
        out->seg[XXDEBUG_X86_SS] = (uint16_t)c.SegSs;
        out->seg[XXDEBUG_X86_DS] = (uint16_t)c.SegDs;
        out->seg[XXDEBUG_X86_FS] = (uint16_t)c.SegFs;
        out->seg[XXDEBUG_X86_GS] = (uint16_t)c.SegGs;
        out->seg_base[XXDEBUG_X86_FS] = t->teb;
        out->dr[0] = c.Dr0;
        out->dr[1] = c.Dr1;
        out->dr[2] = c.Dr2;
        out->dr[3] = c.Dr3;
        out->dr[6] = c.Dr6;
        out->dr[7] = c.Dr7;
    }
#endif
    out->pc = out->ip;
    return XXDEBUG_OK;
}

static xxdebug_status win_set_regs(void *state, uint64_t tid, const xxdebug_x86_regs *in)
{
    win_state *st = (win_state *)state;
    win_thread *t = win_find_thread(st, (DWORD)tid);

    if (t == NULL) return XXDEBUG_E_NOT_FOUND;
#if defined(_WIN64)
    if (st->wow64) {
        WOW64_CONTEXT c;
        if (!win_get_wow(t->handle, &c)) return os_fail(st);
        c.Eax = (DWORD)in->gpr[XXDEBUG_X86_RAX];
        c.Ecx = (DWORD)in->gpr[XXDEBUG_X86_RCX];
        c.Edx = (DWORD)in->gpr[XXDEBUG_X86_RDX];
        c.Ebx = (DWORD)in->gpr[XXDEBUG_X86_RBX];
        c.Esp = (DWORD)in->gpr[XXDEBUG_X86_RSP];
        c.Ebp = (DWORD)in->gpr[XXDEBUG_X86_RBP];
        c.Esi = (DWORD)in->gpr[XXDEBUG_X86_RSI];
        c.Edi = (DWORD)in->gpr[XXDEBUG_X86_RDI];
        c.Eip = (DWORD)in->ip;
        c.EFlags = (DWORD)in->flags;
        c.Dr0 = (DWORD)in->dr[0];
        c.Dr1 = (DWORD)in->dr[1];
        c.Dr2 = (DWORD)in->dr[2];
        c.Dr3 = (DWORD)in->dr[3];
        c.Dr6 = (DWORD)in->dr[6];
        c.Dr7 = (DWORD)in->dr[7];
        c.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER | WOW64_CONTEXT_DEBUG_REGISTERS;
        return Wow64SetThreadContext(t->handle, &c) ? XXDEBUG_OK : os_fail(st);
    }
    {
        CONTEXT c;
        if (!win_get_native(t->handle, &c)) return os_fail(st);
        c.Rax = in->gpr[XXDEBUG_X86_RAX];
        c.Rcx = in->gpr[XXDEBUG_X86_RCX];
        c.Rdx = in->gpr[XXDEBUG_X86_RDX];
        c.Rbx = in->gpr[XXDEBUG_X86_RBX];
        c.Rsp = in->gpr[XXDEBUG_X86_RSP];
        c.Rbp = in->gpr[XXDEBUG_X86_RBP];
        c.Rsi = in->gpr[XXDEBUG_X86_RSI];
        c.Rdi = in->gpr[XXDEBUG_X86_RDI];
        c.R8 = in->gpr[XXDEBUG_X86_R8];
        c.R9 = in->gpr[XXDEBUG_X86_R9];
        c.R10 = in->gpr[XXDEBUG_X86_R10];
        c.R11 = in->gpr[XXDEBUG_X86_R11];
        c.R12 = in->gpr[XXDEBUG_X86_R12];
        c.R13 = in->gpr[XXDEBUG_X86_R13];
        c.R14 = in->gpr[XXDEBUG_X86_R14];
        c.R15 = in->gpr[XXDEBUG_X86_R15];
        c.Rip = in->ip;
        c.EFlags = (DWORD)in->flags;
        c.Dr0 = in->dr[0];
        c.Dr1 = in->dr[1];
        c.Dr2 = in->dr[2];
        c.Dr3 = in->dr[3];
        c.Dr6 = in->dr[6];
        c.Dr7 = in->dr[7];
        c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
        return SetThreadContext(t->handle, &c) ? XXDEBUG_OK : os_fail(st);
    }
#else
    {
        CONTEXT c;
        if (!win_get_native(t->handle, &c)) return os_fail(st);
        c.Eax = (DWORD)in->gpr[XXDEBUG_X86_RAX];
        c.Ecx = (DWORD)in->gpr[XXDEBUG_X86_RCX];
        c.Edx = (DWORD)in->gpr[XXDEBUG_X86_RDX];
        c.Ebx = (DWORD)in->gpr[XXDEBUG_X86_RBX];
        c.Esp = (DWORD)in->gpr[XXDEBUG_X86_RSP];
        c.Ebp = (DWORD)in->gpr[XXDEBUG_X86_RBP];
        c.Esi = (DWORD)in->gpr[XXDEBUG_X86_RSI];
        c.Edi = (DWORD)in->gpr[XXDEBUG_X86_RDI];
        c.Eip = (DWORD)in->ip;
        c.EFlags = (DWORD)in->flags;
        c.Dr0 = (DWORD)in->dr[0];
        c.Dr1 = (DWORD)in->dr[1];
        c.Dr2 = (DWORD)in->dr[2];
        c.Dr3 = (DWORD)in->dr[3];
        c.Dr6 = (DWORD)in->dr[6];
        c.Dr7 = (DWORD)in->dr[7];
        c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
        return SetThreadContext(t->handle, &c) ? XXDEBUG_OK : os_fail(st);
    }
#endif
}

static xxdebug_status win_list_threads(void *state, uint64_t *tids, size_t capacity, size_t *count)
{
    win_state *st = (win_state *)state;
    size_t i;

    for (i = 0; i < st->threads.count; ++i) {
        if (tids != NULL && i < capacity) tids[i] = XXDEBUG_VEC_AT(&st->threads, win_thread, i)->tid;
    }
    *count = st->threads.count;
    return XXDEBUG_OK;
}

static const xxdebug_backend win_backend = {XXDEBUG_BACKEND_ABI,
                                            "windows-debugapi",
                                            XXDEBUG_CAP_ATTACH | XXDEBUG_CAP_THREADS | XXDEBUG_CAP_DEBUG_REGS | XXDEBUG_CAP_BREAK_IN | XXDEBUG_CAP_SOFTWARE_ENCODINGS,
                                            win_open,
                                            win_close,
                                            win_launch,
                                            win_attach,
                                            win_detach,
                                            win_terminate,
                                            win_wait_event,
                                            win_resume,
                                            win_break_in,
                                            win_read_memory,
                                            win_write_memory,
                                            win_get_regs,
                                            win_set_regs,
                                            win_list_threads,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL, /* ARM64 registers */
                                            NULL,
                                            NULL,
                                            NULL, /* ARM32 registers */
                                            NULL,
                                            NULL,  /* MIPS get */
                                            NULL,  /* MIPS32 set */
                                            NULL,  /* MIPS64 get */
                                            NULL,  /* MIPS64 set */
                                            NULL,  /* MC68000 get */
                                            NULL,  /* MC68000 set */
                                            NULL,  /* Z80 get */
                                            NULL,  /* Z80 set */
                                            NULL,  /* PPC get */
                                            NULL,  /* PPC set */
                                            NULL,  /* IA-64 get */
                                            NULL,  /* IA-64 set */
                                            NULL,  /* SPU get */
                                            NULL,  /* SPU set */
                                            NULL,  /* 6502 get */
                                            NULL,  /* 6502 set */
                                            NULL,  /* M680x get */
                                            NULL, /* M680x set */
                                            NULL, /* RISC-V get */
                                            NULL, /* RISC-V set */
                                            win_query_memory};

const xxdebug_backend *xxdebug_backend_windows(void)
{
    return &win_backend;
}
