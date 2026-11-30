/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "xxdebug/xxdebug.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct launch_case {
    xxdebug_launch_options options;
    xxdebug_status expected;
    atomic_int done;
    int ok;
    char error[160];
} launch_case;

static void *debug_thread(void *data)
{
    launch_case *test = data;
    xxdebug *debugger = NULL;
    xxdebug_status status = xxdebug_create(xxdebug_backend_native(), NULL, &debugger);
    if (status == XXDEBUG_OK) status = xxdebug_launch(debugger, &test->options);
    if (status != test->expected) {
        snprintf(test->error, sizeof(test->error), "launch status=%d expected=%d OS=%u",
            status, test->expected, debugger ? xxdebug_os_error(debugger) : 0);
        goto done;
    }
    if (test->expected != XXDEBUG_OK) { test->ok = 1; goto done; }
    for (unsigned count = 0; count < 2000; ++count) {
        xxdebug_event event = {0};
        status = xxdebug_wait_event(debugger, &event, 10);
        if (status == XXDEBUG_E_TIMEOUT) continue;
        if (status != XXDEBUG_OK) break;
        if (event.kind == XXDEBUG_EVENT_NONE) continue;
        if (event.kind == XXDEBUG_EVENT_PROCESS_EXITED) {
            test->ok = !event.u.exit.signaled && event.u.exit.exit_code == 7;
            break;
        }
        status = xxdebug_continue(debugger, 0);
        if (status != XXDEBUG_OK) break;
    }
    if (!test->ok) snprintf(test->error, sizeof(test->error), "execution status=%d; expected child exit 7", status);
done:
    xxdebug_destroy(debugger);
    atomic_store(&test->done, 1);
    return NULL;
}

static int same_fd(int fd, const struct stat *before, int flags)
{
    struct stat after;
    return fstat(fd, &after) == 0 && after.st_dev == before->st_dev &&
        after.st_ino == before->st_ino && after.st_mode == before->st_mode &&
        fcntl(fd, F_GETFD) == flags;
}

static int launch_and_check_frontend(launch_case *test)
{
    struct stat before[3];
    int flags[3], intact = 1;
    pthread_t worker;
    for (int i = 0; i < 3; ++i) {
        if (fstat(i, &before[i]) != 0 || (flags[i] = fcntl(i, F_GETFD)) < 0) return 0;
    }
    atomic_init(&test->done, 0);
    if (pthread_create(&worker, NULL, debug_thread, test) != 0) return 0;
    while (!atomic_load(&test->done)) {
        const struct timespec delay = {0, 1000000};
        for (int i = 0; i < 3; ++i) if (!same_fd(i, &before[i], flags[i])) intact = 0;
        nanosleep(&delay, NULL);
    }
    if (pthread_join(worker, NULL) != 0) return 0;
    for (int i = 0; i < 3; ++i) if (!same_fd(i, &before[i], flags[i])) intact = 0;
    return intact && test->ok;
}

static int read_text(int fd, char *text, size_t capacity)
{
    size_t size = 0;
    while (size + 1 < capacity) {
        ssize_t got = read(fd, text + size, capacity - size - 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) return 0;
        if (!got) break;
        size += (size_t)got;
    }
    text[size] = 0;
    return 1;
}

static int redirected_case(const char *self, int mode)
{
    int input[2], output[2], error[2], saved[3] = {-1, -1, -1}, saved_flags[3] = {0};
    const char *argv[] = {self, "--child", NULL};
    char stdout_text[128] = "", stderr_text[128] = "";
    launch_case test = {0};
    if (pipe(input) || pipe(output) || pipe(error)) return 0;
    for (int i = 0; i < 2; ++i) {
        if (fcntl(input[i], F_SETFD, FD_CLOEXEC) || fcntl(output[i], F_SETFD, FD_CLOEXEC) ||
            fcntl(error[i], F_SETFD, FD_CLOEXEC)) return 0;
    }
    if (write(input[1], "input", 5) != 5) return 0;
    close(input[1]);
    test.options.path = self; test.options.argc = 2; test.options.argv = argv;
    test.options.flags = XXDEBUG_LAUNCH_REDIRECT_STDIO;
    test.options.stdin_fd = input[0];
    test.options.stdout_fd = output[1];
    test.options.stderr_fd = mode == 1 ? output[1] : error[1];
    if (mode == 2) {
        /* Existing standard descriptors with CLOEXEC, crossed outputs:
         * a naive sequence dup2(2,1); dup2(1,2) would lose the stdout sink. */
        const int source[3] = {input[0], output[1], error[1]};
        for (int i = 0; i < 3; ++i) {
            saved_flags[i] = fcntl(i, F_GETFD);
            saved[i] = fcntl(i, F_DUPFD_CLOEXEC, 3);
            if (saved_flags[i] < 0 || saved[i] < 0 || dup2(source[i], i) < 0 || fcntl(i, F_SETFD, FD_CLOEXEC) < 0) return 0;
        }
        test.options.stdin_fd = 0; test.options.stdout_fd = 2; test.options.stderr_fd = 1;
    }
    int ok = launch_and_check_frontend(&test);
    if (mode == 2) for (int i = 0; i < 3; ++i) {
        if (dup2(saved[i], i) < 0 || fcntl(i, F_SETFD, saved_flags[i]) < 0) ok = 0;
        close(saved[i]);
    }
    close(input[0]); close(output[1]); close(error[1]);
    ok = read_text(output[0], stdout_text, sizeof(stdout_text)) &&
        read_text(error[0], stderr_text, sizeof(stderr_text)) && ok;
    close(output[0]); close(error[0]);
    const char *expected_out = mode == 1 ? "child stdout\nchild stderr\n" : mode == 2 ? "child stderr\n" : "child stdout\n";
    const char *expected_err = mode == 1 ? "" : mode == 2 ? "child stdout\n" : "child stderr\n";
    if (!ok || strcmp(stdout_text, expected_out) || strcmp(stderr_text, expected_err)) {
        fprintf(stderr, "mode %d: %s; stdout=%s stderr=%s\n", mode, test.error, stdout_text, stderr_text);
        return 0;
    }
    return 1;
}

static int launch_failure(const char *program, int fd, xxdebug_status expected)
{
    launch_case test = {0};
    test.options.path = program;
    test.options.flags = XXDEBUG_LAUNCH_REDIRECT_STDIO;
    test.options.stdin_fd = test.options.stdout_fd = test.options.stderr_fd = fd;
    test.expected = expected;
    int ok = launch_and_check_frontend(&test);
    if (!ok) fprintf(stderr, "launch failure case: %s\n", test.error);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--child")) {
        char input[5];
        if (read(0, input, sizeof(input)) != (ssize_t)sizeof(input) || memcmp(input, "input", 5)) return 8;
        if (write(1, "child stdout\n", 13) != 13 || write(2, "child stderr\n", 13) != 13) return 9;
        return 7;
    }
    char self[4096];
    ssize_t length = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (length < 0) return EXIT_FAILURE;
    self[length] = 0;
    for (int mode = 0; mode < 3; ++mode) if (!redirected_case(self, mode)) return EXIT_FAILURE;
    if (!launch_failure(self, -1, XXDEBUG_E_INVALID_ARGUMENT)) return EXIT_FAILURE;
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) return EXIT_FAILURE;
    if (!launch_failure("/this/path/does/not/exist/xxdebug", fd, XXDEBUG_E_OS)) return EXIT_FAILURE;
    close(fd);
    if (!launch_failure(self, fd, XXDEBUG_E_OS)) return EXIT_FAILURE;
    puts("PASS: native worker stdio capture, aliases, crossed fd0/1/2 with CLOEXEC, launch failures, unchanged frontend descriptors.");
    return EXIT_SUCCESS;
}
