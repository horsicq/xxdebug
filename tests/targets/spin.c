/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Native test target: spins until killed (break-in / attach tests). */
volatile unsigned long spin_counter;

int main(void)
{
    for (;;) ++spin_counter;
}
