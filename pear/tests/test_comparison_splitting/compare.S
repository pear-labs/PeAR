/* One function for each kind of comparison that gets split:
 *     int NAME(char *heap, uint64_t index, uint64_t value)
 * Returns 2 if the operands are equal and 1 if not, using both je and jne. */
    .file "compare.S"           /* otherwise it's gcc's temporary file, and every build is different */
    .intel_syntax noprefix

.macro compare name:req, operands:vararg
    .globl \name
    .type \name, @function
\name:
    push rbp
    mov rbp, rsi
    mov rcx, [rip + magic]
    mov [rsp - 16], rdx         /* a stack variable */
    lea rax, [rsp + rdx]        /* equal to rsp if value is magic */
    sub rax, rcx
    mov r10, 0
    mov r11, 0
    xor r8d, r8d
    cmp \operands
    je 1f
    or r8d, 1
1:  cmp \operands
    jne 2f
    or r8d, 2
2:  lea rax, [r8 + r10]         /* r10 and r11 must still be 0 */
    add rax, r11
    pop rbp
    ret
    .size \name, . - \name
.endm

    .data
magic:
    .ascii "CaSe\351End"
    .globl global
global:
    .zero 8

    .text
    compare reg_const,      edx, 0x65536143     /* "CaSe" */
    compare reg_negative,   edx, -2
    compare reg_reg,        rdx, rcx
    compare rsp_reg,        rsp, rax
    compare stack_const,    DWORD PTR [rsp - 16], 0x65536143
    compare stack_reg,      QWORD PTR [rsp - 16], rcx
    compare heap_const,     DWORD PTR [rdi + rsi*8], 0x65536143
    compare heap_reg,       cx, WORD PTR [rdi + 8]
    compare global_const,   DWORD PTR [rip + global], 0x65536143
#ifndef __PIE__
    compare global_index,   DWORD PTR [rbp + global - 1], ecx
#endif
    .section .note.GNU-stack, "", @progbits
