/* Peer-scoped fan-out ACK accounting: one peer's ACK must never clear
 * another recipient's obligation, even when the logical message ID is shared. */
#define AETHER_JOURNAL_TESTING
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-fanout-XXXXXX";
    if (!mkdtemp(root)) return 2;

    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);

    AetherMessageID id = {{0}}, unknown = {{0}};
    id.bytes[0] = 0x51;
    unknown.bytes[0] = 0x52;
    uint8_t peer_a[AETHER_NODE_ID_SIZE] = {0};
    uint8_t peer_b[AETHER_NODE_ID_SIZE] = {0};
    uint8_t peer_wrong[AETHER_NODE_ID_SIZE] = {0};
    peer_a[0] = 0xa1; peer_b[0] = 0xb2; peer_wrong[0] = 0xc3;

    /* Exercise the exact ACK header/body gate used by the receive path.
     * A peer identity alone is insufficient: session, AEAD marker, source
     * and destination must all agree before pending state can be touched. */
    AetherPeer ack_peer;
    AetherFrame ack_frame;
    const uint8_t marker = 1, bad_marker = 2;
    memset(&ack_peer, 0, sizeof(ack_peer));
    memset(&ack_frame, 0, sizeof(ack_frame));
    ack_peer.session.established = true;
    memcpy(ack_peer.node_id, peer_a, sizeof(peer_a));
    memcpy(node.identity.public_key, peer_wrong, sizeof(peer_wrong));
    memcpy(ack_frame.source, peer_a, sizeof(peer_a));
    memcpy(ack_frame.dest, peer_wrong, sizeof(peer_wrong));
    ack_frame.flags = AETHER_FLAG_ENCRYPTED;
    if (!aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &marker, 1))
        return 8;
    ack_frame.flags = 0;
    if (aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &marker, 1))
        return 9;
    ack_frame.flags = AETHER_FLAG_ENCRYPTED;
    if (aether_ack_frame_valid(&node, &ack_peer, &ack_frame, NULL, 0) ||
        aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &bad_marker, 1))
        return 10;
    ack_frame.source[0] ^= 0xff;
    if (aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &marker, 1))
        return 11;
    ack_frame.source[0] ^= 0xff;
    ack_frame.dest[0] ^= 0xff;
    if (aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &marker, 1))
        return 12;
    ack_frame.dest[0] ^= 0xff;
    ack_peer.session.established = false;
    if (aether_ack_frame_valid(&node, &ack_peer, &ack_frame, &marker, 1))
        return 13;

    for (size_t i = 0; i < 2; i++) {
        AetherPendingDelivery *p = &node.pending_deliveries[i];
        p->used = true;
        p->id = id;
        p->payload = malloc(4);
        if (!p->payload) return 3;
        memcpy(p->payload, "data", 4);
        p->payload_len = 4;
        memcpy(p->peer_id, i == 0 ? peer_a : peer_b, AETHER_NODE_ID_SIZE);
        p->expires_wall_ms = aether_wall_ms() + 60000ULL;
    }
    node.pending_delivery_count = 2;
    node.pending_delivery_bytes = 8;

    if (aether_pending_ack(&node, &id, peer_wrong) ||
        node.pending_delivery_count != 2 || !node.pending_deliveries[0].used ||
        !node.pending_deliveries[1].used) return 4;

    if (!aether_pending_ack(&node, &id, peer_a) ||
        node.pending_delivery_count != 1 || node.pending_delivery_bytes != 4 ||
        node.pending_deliveries[0].used || !node.pending_deliveries[1].used)
        return 5;

    /* Duplicate ACK from A and unknown ID must not clear B's obligation. */
    if (aether_pending_ack(&node, &id, peer_a) ||
        aether_pending_ack(&node, &unknown, peer_b) ||
        node.pending_delivery_count != 1 || !node.pending_deliveries[1].used)
        return 6;

    /* A late ACK must not turn an expired obligation into success. */
    node.pending_deliveries[1].expires_wall_ms = aether_wall_ms() - 1;
    if (aether_pending_ack(&node, &id, peer_b) ||
        node.pending_delivery_count != 1 || !node.pending_deliveries[1].used)
        return 14;
    node.pending_deliveries[1].expires_wall_ms = aether_wall_ms() + 60000ULL;

    /* Journal removal failure must not clear the in-memory obligation.
     * Retrying after the transient failure must complete the ACK normally. */
    aether_journal_test_fail_stage = AETHER_JOURNAL_FAIL_DIR_SYNC;
    if (aether_pending_ack(&node, &id, peer_b) ||
        node.pending_delivery_count != 1 || !node.pending_deliveries[1].used ||
        node.deliveries_acked != 1) return 15;
    aether_journal_test_fail_stage = 0;
    if (!aether_pending_ack(&node, &id, peer_b) ||
        node.pending_delivery_count != 0 || node.pending_delivery_bytes != 0 ||
        node.pending_deliveries[1].used || node.deliveries_acked != 2 ||
        node.deliveries_unmatched_acks != 4) return 7;

    rmdir(root);
    puts("PASS: fan-out ACKs are peer-scoped; wrong, duplicate, unknown and expired ACKs preserve unrelated or expired obligations.");
    return 0;
}
