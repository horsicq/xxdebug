/* ELF64 x86-64 Linux: same logic */
    .text
    .globl _start
_start:
    mov $3, %ecx
loop_top:
    incl counter(%rip)
    loop loop_top
    mov $1, %eax
    mov $1, %edi
    lea msg(%rip), %rsi
    mov $(msg_end - msg), %edx
    syscall
    int3
    mov $60, %eax
    mov $7, %edi
    syscall
    .data
msg:
    .ascii "hello from elf64\n"
msg_end:
    .balign 4
    .globl counter
counter:
    .long 0
