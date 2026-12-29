#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* See compare.S */
typedef int compare(char *heap, uint64_t index, uint64_t value);
compare reg_const, reg_negative, reg_reg, rsp_reg, stack_const, stack_reg, heap_const, heap_reg, global_const;
#ifndef __PIE__
compare global_index;
#endif
extern char global[8];

static int sign(int x) {
    return (x > 0) - (x < 0);
}

/* Compares the first 8 bytes of a file with "CaSe\351End" in every way that gets split,
 * and prints the results. */
int main(int argc, char **argv) {
    char *heap = calloc(1, 32), *input = heap + 8;
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (!f || !heap || fread(input, 1, 8, f) != 8)
        return 1;
    fclose(f);

    uint64_t value;
    memcpy(&value, input, 8);
    memcpy(global, input, 8);

    printf("reg_const %d\n", reg_const(heap, 1, value));
    printf("reg_negative %d\n", reg_negative(heap, 1, value));
    printf("reg_reg %d\n", reg_reg(heap, 1, value));
    printf("rsp_reg %d\n", rsp_reg(heap, 1, value));
    printf("stack_const %d\n", stack_const(heap, 1, value));
    printf("stack_reg %d\n", stack_reg(heap, 1, value));
    printf("heap_const %d\n", heap_const(heap, 1, value));
    printf("heap_reg %d\n", heap_reg(heap, 1, value));
    printf("global_const %d\n", global_const(heap, 1, value));
#ifndef __PIE__
    printf("global_index %d\n", global_index(heap, 1, value));
#endif

    /* local variables, addressed by rbp */
    uint32_t low = value;
    uint64_t wanted = 0x646e45e965536143;
    if (low == 0x65536143)
        puts("local_const");
    if (value != wanted)
        puts("local_reg");

    printf("strcmp %d\n", sign(strcmp(input, "CaSe\351End")));
    printf("strncmp %d\n", sign(strncmp(input, "CaSe\351End", 8)));
    printf("strcasecmp %d\n", sign(strcasecmp(input, "cAsE\351eND")));
    printf("strncasecmp %d\n", sign(strncasecmp(input, "cAsE\351eND", 8)));
    printf("memcmp %d\n", sign(memcmp(input, "CaSe\351End", 8)));
    printf("bcmp %d\n", bcmp(input, "CaSe\351End", 8) != 0);
    return 0;
}
