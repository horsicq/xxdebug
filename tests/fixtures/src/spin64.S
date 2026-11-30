/* ELF64: spins forever (break-in test) */
    .text
    .globl _start
_start:
    inc %rax
    jmp _start
