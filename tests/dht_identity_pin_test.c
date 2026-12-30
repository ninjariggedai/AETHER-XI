/* Outbound DHT dials must authenticate as the identity advertised for
 * the endpoint. A mismatch must never be treated as a successful contact. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0) return 1;
    AetherPeer peer;
    memset(&peer, 0, sizeof(peer));
    uint8_t expected[AETHER_NODE_ID_SIZE] = {0};
    uint8_t actual[AETHER_NODE_ID_SIZE] = {0};
    expected[0] = 0x11;
    actual[0] = 0x22;

    memcpy(peer.expected_node_id, expected, sizeof(expected));
    peer.has_expected_node_id = true;
    if (!aether_peer_identity_matches_expected(&peer, expected))
        return 2; /* expected identity is accepted */

    if (aether_peer_identity_matches_expected(&peer, actual))
        return 3; /* wrong identity at the advertised endpoint must fail */

    /* Exercise the real HELLO handler: mismatch must poison/close the stream
     * before it records the identity or derives a session. */
    AetherNode node;
    memset(&node, 0, sizeof(node));
    AetherHelloPayload hello;
    memset(&hello, 0, sizeof(hello));
    memcpy(hello.node_id, actual, sizeof(actual));
    AetherFrame frame;
    aether_frame_init(&frame, AETHER_HELLO_REPLY);
    frame.payload_len = sizeof(hello);
    aether_handle_frame(&node, &peer, &frame, (const uint8_t *)&hello);
    if (!peer.send_failed || peer.identified)
        return 5;

    peer.has_expected_node_id = false;
    if (!aether_peer_identity_matches_expected(&peer, actual))
        return 4; /* operator-entered bootstrap has no pre-pinned identity */

    puts("PASS: DHT outbound identity pins accept the expected key and reject substitution.");
    return 0;
}
