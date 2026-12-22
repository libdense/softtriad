#include <stdint.h>
__attribute__((noinline))
uint32_t kernel_fn(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t a = x & 0xFFFu;
    return ((a * 16u + 1665u) / 3329u) & 15u;
}
