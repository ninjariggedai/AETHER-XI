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


    /* AUTH_OK is the responder's proof of identity. A claimed HELLO identity
     * must not become an established session until this signature verifies. */
    AetherPeer responder;
    memset(&responder, 0, sizeof(responder));
    responder.fd = -1;
    responder.state = PEER_HELLO_SENT;
    uint8_t secret[AETHER_SIGN_SECRET_SIZE];
    if (crypto_sign_keypair(responder.node_id, secret) != 0)
        return 6;
    responder.identified = true;
    for (size_t i = 0; i < sizeof(responder.remote_ephemeral); i++)
        responder.remote_ephemeral[i] = (uint8_t)(i + 3);
    for (size_t i = 0; i < sizeof(responder.remote_history_root); i++)
        responder.remote_history_root[i] = (uint8_t)(i + 91);

    uint8_t transcript[AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC + AETHER_HASH_SIZE];
    memcpy(transcript, responder.node_id, AETHER_NODE_ID_SIZE);
    memcpy(transcript + AETHER_NODE_ID_SIZE, responder.remote_ephemeral, AETHER_EPHEMERAL_PUBLIC);
    memcpy(transcript + AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC,
           responder.remote_history_root, AETHER_HASH_SIZE);
    AetherAuthPayload auth;
    unsigned long long sig_len = 0;
    if (crypto_sign_detached(auth.signature, &sig_len, transcript, sizeof(transcript), secret) != 0)
        return 7;

    AetherFrame auth_ok;
    aether_frame_init(&auth_ok, AETHER_AUTH_OK);
    auth_ok.payload_len = sizeof(auth);
    memset(&node, 0, sizeof(node));
    aether_handle_frame(&node, &responder, &auth_ok, (const uint8_t *)&auth);
    if (responder.state != PEER_ESTABLISHED || responder.send_failed)
        return 8;

    responder.state = PEER_HELLO_SENT;
    responder.send_failed = false;
    auth.signature[0] ^= 0x80;
    memset(&node, 0, sizeof(node));
    aether_handle_frame(&node, &responder, &auth_ok, (const uint8_t *)&auth);
    if (responder.state == PEER_ESTABLISHED || !responder.send_failed)
        return 9;


    /* Once a node ID has an endpoint learned from a successfully
     * authenticated handshake, later DHT gossip cannot replace that address. */
    static AetherNode routing;
    memset(&routing, 0, sizeof(routing));
    routing.identity.public_key[0] = 0x44;
    uint8_t contact_id[AETHER_NODE_ID_SIZE] = {0};
    contact_id[0] = 0x55;
    aether_dht_insert(&routing, contact_id, "192.0.2.10:4100", true);
    aether_dht_insert(&routing, contact_id, "198.51.100.77:9999", false);
    size_t bucket = aether_dht_bucket_index(routing.identity.public_key, contact_id);
    bool preserved = false;
    for (size_t i = 0; i < routing.dht_buckets[bucket].count; i++) {
        AetherDHTContact *contact = &routing.dht_buckets[bucket].contacts[i];
        if (sodium_memcmp(contact->node_id, contact_id, sizeof(contact_id)) == 0) {
            preserved = contact->authenticated_endpoint &&
                        strcmp(contact->address, "192.0.2.10:4100") == 0;
        }
    }
    if (!preserved)
        return 10;

    /* Unauthenticated discovery contacts must never trigger automatic dials,
     * even though an outbound HELLO would later be identity-pinned. */
    AetherDHTContact discovered;
    memset(&discovered, 0, sizeof(discovered));
    snprintf(discovered.address, sizeof(discovered.address), "%s", "203.0.113.8:4200");
    if (aether_dht_contact_is_dialable(&discovered))
        return 11;
    discovered.authenticated_endpoint = true;
    if (!aether_dht_contact_is_dialable(&discovered))
        return 12;
    discovered.address[0] = '\\0';
    if (aether_dht_contact_is_dialable(&discovered))
        return 13;

    puts("PASS: DHT outbound identity pins accept the expected key and reject substitution.");
    return 0;
}
