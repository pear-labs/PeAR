#include <cstdio>
#include <stdexcept>

void check(int value) {
    if (value > 1)
        throw std::runtime_error("too many arguments");
    std::puts("ok");
}

int main(int argc, char **argv) {
    try {
        check(argc);
    } catch (const std::exception &e) {
        std::printf("caught: %s\n", e.what());
    }
    return 0;
}
