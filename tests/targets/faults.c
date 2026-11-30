/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Native test target: writes through a NULL pointer. */
#include <stddef.h>

int main(void)
{
    volatile int *p = NULL;
    *p = 42;
    return 0;
}
