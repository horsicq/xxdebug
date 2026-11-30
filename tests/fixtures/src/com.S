/* MS-DOS .COM: loop on counter, print, int3, exit 7 */
    .code16
    .text
    .globl _start
_start:
    mov $3, %cx
loop_top:
    incw counter
    loop loop_top
    mov $msg, %dx
    mov $9, %ah
    int $0x21
    int3
    mov $0x4c07, %ax
    int $0x21
msg:
    .ascii "hello from dos\r\n$"
    .balign 2
counter:
    .word 0
    /* Padding so the image is large enough for UPX to pack (dos/com). The
     * bytes sit past the exit and are never executed. */
    .fill 4096, 1, 0
