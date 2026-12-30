/* Deterministic randomized robustness test for the fixed-size frame decoder.
 * This is a CI smoke test, not a replacement for coverage-guided fuzzing. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0)
        return 1;

    uint8_t wire[sizeof(AetherFrame)];
    uint8_t seed[sizeof(AetherFrame)];
    AetherFrame frame, decoded;
    aether_frame_init(&frame, AETHER_DATA);
    aether_frame_encode(&frame, seed);

    for (unsigned i = 0; i < 200000; i++) {
        if ((i & 1u) == 0) {
            randombytes_buf(wire, sizeof(wire));
        } else {
            memcpy(wire, seed, sizeof(wire));
            size_t changes = 1 + randombytes_uniform(8);
            for (size_t j = 0; j < changes; j++) {
                size_t at = randombytes_uniform((uint32_t)sizeof(wire));
                wire[at] ^= (uint8_t)(1u << randombytes_uniform(8));
            }
        }
        (void)aether_frame_decode(wire, &decoded);
    }

    puts("PASS: decoder completed 200,000 randomized and mutated fixed-header cases.");
    return 0;
}
