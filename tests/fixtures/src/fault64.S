/* ELF64: stores through a NULL pointer (exception test) */
    .text
    .globl _start
_start:
    xor %eax, %eax
    movl $42, (%rax)
    mov $60, %eax
    xor %edi, %edi
    syscall
