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
    if (aether_peer_identity_matches_expected(&peer, expected))
        ; /* expected identity is accepted */
    else
        return 2;

    if (aether_peer_identity_matches_expected(&peer, actual))
        return 3; /* wrong identity at the advertised endpoint must fail */

    peer.has_expected_node_id = false;
    if (!aether_peer_identity_matches_expected(&peer, actual))
        return 4; /* operator-entered bootstrap has no pre-pinned identity */

    puts("PASS: DHT outbound identity pins accept the expected key and reject substitution.");
    return 0;
}
