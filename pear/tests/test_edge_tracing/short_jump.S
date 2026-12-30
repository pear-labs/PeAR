/* Prints how often the loop ran, which is 5 times. loop can only jump 128 bytes
 * back, so the code added to the blocks in between has to be short. */
.file "short_jump.S" /* otherwise it's gcc's temporary file, and the IR cache never finds it */
.intel_syntax noprefix
.globl main
main:
    sub rsp, 8
    mov ecx, 5      /* how often loop runs the code from again */
    xor esi, esi    /* counts how often it ran */
again:
    inc esi
    /* esi never gets to 100. This is only here as a jump ends a block, so that there
     * are two blocks to add code to, and loop has to reach over both. */
    cmp esi, 100
    je done
    loop again      /* subtract 1 from rcx, go to again if it isn't 0 */
done:
    lea rdi, [rip + format]
    xor eax, eax
    call printf@PLT
    xor eax, eax
    add rsp, 8
    ret
.section .rodata
format: .string "%d\n"
.section .note.GNU-stack, "", @progbits
