#include <cstdint>
#include <cstdio>
#include <cstdlib>

static void print(const char *s) { std::puts(s); }
void (*volatile report)(const char *) = print;

/* Calls covered by an exception handler get a label at their end, which a split
 * comparison must not mistake for the start of the code it jumps to. */
template <uint32_t N> void check(uint32_t value) {
    try {
        if (value == 0x65536143 + N)
            report("equal");
        else
            report("different");
    } catch (...) {
        report("caught");
    }
    if constexpr (N > 0)
        check<N - 1>(value);
}

int main(int argc, char **argv) {
    check<15>(std::strtoul(argv[1], nullptr, 16));
    return 0;
}
