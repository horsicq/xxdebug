/* MS-DOS MZ .EXE, single segment (CS=DS), same logic as com.S */
    .code16
    .text
    .globl _start
header:
    .ascii "MZ"
    .word (file_end - header) % 512       /* e_cblp   */
    .word ((file_end - header) + 511) / 512 /* e_cp   */
    .word 0                               /* e_crlc   */
    .word 2                               /* e_cparhdr: 32-byte header */
    .word 0x1000                          /* e_minalloc */
    .word 0xffff                          /* e_maxalloc */
    .word 0                               /* e_ss     */
    .word 0xfffe                          /* e_sp     */
    .word 0                               /* e_csum   */
    .word _start - image                  /* e_ip     */
    .word 0                               /* e_cs     */
    .word 0x1c                            /* e_lfarlc */
    .word 0                               /* e_ovno   */
    .word 0, 0
image:
_start:
    push %cs
    pop %ds
    mov $3, %cx
loop_top:
    incw counter - image
    loop loop_top
    mov $(msg - image), %dx
    mov $9, %ah
    int $0x21
    int3
    mov $0x4c07, %ax
    int $0x21
msg:
    .ascii "hello from mz\r\n$"
    .balign 2
counter:
    .word 0
    /* Padding so the image is large enough for UPX to pack (dos/exe). The
     * bytes sit past the exit and are never executed, but they are inside the
     * image so the MZ header's page count covers them. */
    .fill 4096, 1, 0
file_end:
