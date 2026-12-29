#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Compares a number with a limit in every way that --laf-ranges gives feedback on. */
int main(int argc, char **argv) {
    uint32_t value = strtoul(argv[1], NULL, 16), limit = 0x12345678;
    int32_t svalue = value, slimit = limit;

    if (value < limit) puts("<");
    if (value <= limit) puts("<=");
    if (value > limit) puts(">");
    if (value >= limit) puts(">=");
    if (svalue < slimit) puts("signed <");
    if (svalue <= slimit) puts("signed <=");
    if (svalue > slimit) puts("signed >");
    if (svalue >= slimit) puts("signed >=");
    return 0;
}
