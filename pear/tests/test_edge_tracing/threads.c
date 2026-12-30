#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define ROUNDS 5000000

static pthread_barrier_t start;

/* Two threads that run different code at the same time */
static void *count_odd(void *arg) {
    long count = 0;
    pthread_barrier_wait(&start);
    for (int i = 0; i < ROUNDS; i++) {
        if (i & 1)
            count++;
        if (i % 1000 == 0 && memcmp(arg, "odd", 3) == 0)
            count++;
    }
    return (void *) count;
}

static void *count_thirds(void *arg) {
    long count = 0;
    pthread_barrier_wait(&start);
    for (int i = 0; i < ROUNDS; i++) {
        if (i % 3 == 0)
            count++;
        if (i % 1000 == 0 && memcmp(arg, "thirds", 6) == 0)
            count++;
    }
    return (void *) count;
}

int main(void) {
    pthread_t a, b;
    void *odd, *thirds;
    pthread_barrier_init(&start, NULL, 2);
    pthread_create(&a, NULL, count_odd, "odd");
    pthread_create(&b, NULL, count_thirds, "thirds");
    pthread_join(a, &odd);
    pthread_join(b, &thirds);
    printf("%ld %ld\n", (long) odd, (long) thirds);
    return 0;
}
