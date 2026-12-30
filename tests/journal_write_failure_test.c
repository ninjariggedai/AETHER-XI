/* A DATA message requiring an ACK must not be admitted for transmission
 * when its write-ahead journal cannot be committed. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0)
        return 1;

    char root[] = "/tmp/aether-journal-write-XXXXXX";
    if (!mkdtemp(root))
        return 2;

    char missing_dir[PATH_MAX];
    if (snprintf(missing_dir, sizeof(missing_dir), "%s/does-not-exist", root) >=
        (int)sizeof(missing_dir))
        return 3;

    static AetherNode node;
    static AetherPeer peer;
    memset(&node, 0, sizeof(node));
    memset(&peer, 0, sizeof(peer));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", missing_dir);
    peer.identified = true;
    peer.node_id[0] = 0x31;

    AetherFrame frame;
    aether_frame_init(&frame, AETHER_DATA);
    frame.flags = AETHER_FLAG_ACK_REQUEST;
    memcpy(frame.source, node.identity.public_key, AETHER_NODE_ID_SIZE);
    frame.causal_root[16] = 0xA9;
    const uint8_t payload[] = {0x41, 0x45, 0x54, 0x48, 0x45, 0x52};

    int rc = aether_pending_prepare(&node, &peer, &frame, payload,
                                    sizeof(payload), &frame);
    if (rc == 0)
        return 4;
    if (node.pending_delivery_count != 0 || node.pending_delivery_bytes != 0)
        return 5;
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        if (node.pending_deliveries[i].used ||
            node.pending_deliveries[i].payload != NULL)
            return 6;
    }

    rmdir(root);
    puts("PASS: failed write-ahead journal commit rejects DATA before transmission admission.");
    return 0;
}
