#include <stdint.h>
__attribute__((noinline))
uint32_t kernel_fn(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (uint32_t)(x == 0u);
}
