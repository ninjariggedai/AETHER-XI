/* Receiver duplicate suppression must be scoped to the authenticated
 * immediate peer, so one peer cannot suppress another peer's delivery. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0)
        return 1;

    static AetherNode node;
    memset(&node, 0, sizeof(node));

    AetherMessageID id = {{0}};
    id.bytes[0] = 0xA7;
    id.bytes[15] = 0x5C;

    uint8_t peer_a[AETHER_NODE_ID_SIZE] = {0};
    uint8_t peer_b[AETHER_NODE_ID_SIZE] = {0};
    peer_a[0] = 0x11;
    peer_b[0] = 0x22;

    if (aether_seen_before(&node, &id, peer_a) != false)
        return 2;
    if (aether_seen_before(&node, &id, peer_a) != true)
        return 3;
    if (aether_seen_before(&node, &id, peer_b) != false)
        return 4;
    if (aether_seen_before(&node, &id, peer_b) != true)
        return 5;
    if (node.seen_count != 2)
        return 6;

    puts("PASS: duplicate suppression is per authenticated peer and message ID.");
    return 0;
}
