/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Native test target: several threads each call worker_marker() a few
 * times, then the process exits with code 5. */
#include <stdio.h>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#define THREADS 4
#define CALLS 3

volatile int total;

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
void worker_marker(int id)
{
    /* Atomic: a debugger changes thread timing and exposes plain races. */
#if defined(_MSC_VER)
    InterlockedExchangeAdd((volatile LONG *)&total, id);
#else
    __atomic_fetch_add(&total, id, __ATOMIC_SEQ_CST);
#endif
}

#if defined(_WIN32)
static DWORD WINAPI worker(LPVOID arg)
#else
static void *worker(void *arg)
#endif
{
    int i;
    for (i = 0; i < CALLS; ++i) worker_marker((int)(size_t)arg);
    return 0;
}

int main(void)
{
    int i;
#if defined(_WIN32)
    HANDLE t[THREADS];
    for (i = 0; i < THREADS; ++i)
        t[i] = CreateThread(NULL, 0, worker, (LPVOID)(size_t)(i + 1), 0, NULL);
    WaitForMultipleObjects(THREADS, t, TRUE, INFINITE);
#else
    pthread_t t[THREADS];
    for (i = 0; i < THREADS; ++i)
        pthread_create(&t[i], NULL, worker, (void *)(size_t)(i + 1));
    for (i = 0; i < THREADS; ++i) pthread_join(t[i], NULL);
#endif
    printf("total=%d\n", total);
    return total == CALLS * (THREADS * (THREADS + 1) / 2) ? 5 : 1;
}
