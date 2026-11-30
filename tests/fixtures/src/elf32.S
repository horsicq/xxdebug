/* ELF32 i386 Linux: same logic */
    .text
    .globl _start
_start:
    mov $3, %ecx
loop_top:
    incl counter
    loop loop_top
    mov $4, %eax
    mov $1, %ebx
    mov $msg, %ecx
    mov $(msg_end - msg), %edx
    int $0x80
    int3
    mov $1, %eax
    mov $7, %ebx
    int $0x80
    .data
msg:
    .ascii "hello from elf32\n"
msg_end:
    .balign 4
    .globl counter
counter:
    .long 0
