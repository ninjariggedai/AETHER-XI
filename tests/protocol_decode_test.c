/* Decoder boundary tests. Include the implementation so its static codec
 * functions can be exercised without opening sockets or starting a node. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0)
        return 1;

    AetherFrame frame, decoded;
    uint8_t wire[sizeof(AetherFrame)];
    aether_frame_init(&frame, AETHER_DATA);
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) != 0)
        return 2;

    frame.type = 0x7fffu;
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) == 0)
        return 3;

    frame.type = AETHER_DATA;
    frame.flags = (1u << 29); /* undefined/reserved flag */
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) == 0)
        return 4;

    frame.flags = 0;
    frame.payload_len = AETHER_MAX_PAYLOAD + 1u;
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) == 0)
        return 5;

    frame.payload_len = 0;
    frame.version = AETHER_VERSION + 1u;
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) == 0)
        return 6;

    frame.version = AETHER_VERSION;
    frame.magic ^= 1u;
    aether_frame_encode(&frame, wire);
    if (aether_frame_decode(wire, &decoded) == 0)
        return 7;

    puts("PASS: frame decoder accepts valid headers and rejects unknown types, "
         "undefined flags, oversized payloads, bad versions, and bad magic.");
    return 0;
}
