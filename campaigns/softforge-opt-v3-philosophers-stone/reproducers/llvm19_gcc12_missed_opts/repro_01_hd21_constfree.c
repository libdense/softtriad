#include <stdint.h>
__attribute__((noinline))
uint32_t kernel_fn(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return ((x | (x - 1u)) + 1u) & x;
}
