#include <stdint.h>
__attribute__((noinline))
uint32_t kernel_fn(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t s = (int32_t)x;
    return (uint32_t)(s < 0 ? -s : s);
}
