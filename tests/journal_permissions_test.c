/* Journal recovery rejects records with group/world permissions and accepts
 * the same record after its mode is restored to private. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-journal-perms-XXXXXX";
    if (!mkdtemp(root)) return 2;

    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);

    AetherPendingDelivery pending;
    memset(&pending, 0, sizeof(pending));
    pending.used = true;
    pending.id.bytes[0] = 0xA7;
    pending.peer_id[0] = 0x39;
    pending.frame.type = AETHER_DATA;
    pending.frame.payload_len = 3;
    memcpy(pending.frame.causal_root + 16, pending.id.bytes, sizeof(pending.id.bytes));
    pending.payload = (uint8_t *)"xyz";
    pending.payload_len = 3;
    pending.created_wall_ms = aether_wall_ms();
    pending.expires_wall_ms = pending.created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
    pending.next_retry_wall_ms = pending.created_wall_ms;
    if (aether_journal_store(&node, &pending) != 0) return 3;

    char path[PATH_MAX];
    if (aether_journal_path(&node, &pending.id, pending.peer_id, path, sizeof(path)) != 0)
        return 4;
    if (chmod(path, 0644) != 0) return 5;

    static AetherNode recovered;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", root);
    if (aether_journal_load(&recovered) != 0 || recovered.pending_delivery_count != 0)
        return 6;

    if (chmod(path, 0600) != 0) return 7;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", root);
    if (aether_journal_load(&recovered) != 0 || recovered.pending_delivery_count != 1)
        return 8;

    unlink(path);
    rmdir(root);
    puts("PASS: journal recovery rejects group/world-accessible records and accepts private records.");
    return 0;
}
