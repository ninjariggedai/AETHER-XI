/* Retry budget reservation must be durable before a retransmission is sent. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

static void init_pending(AetherPendingDelivery *p)
{
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id.bytes[0] = 0x42;
    p->peer_id[0] = 0x24;
    p->frame.type = AETHER_DATA;
    p->frame.payload_len = 3;
    memcpy(p->frame.causal_root + 16, p->id.bytes, sizeof(p->id.bytes));
    p->payload = (uint8_t *)"xyz";
    p->payload_len = 3;
    p->created_wall_ms = aether_wall_ms();
    p->expires_wall_ms = p->created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
    p->next_retry_wall_ms = p->created_wall_ms;
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-retry-reserve-XXXXXX";
    if (!mkdtemp(root)) return 2;

    static AetherNode node;
    static AetherNode recovered;
    memset(&node, 0, sizeof(node));
    memset(&recovered, 0, sizeof(recovered));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", root);
    AetherPendingDelivery pending;
    init_pending(&pending);
    if (aether_journal_store(&node, &pending) != 0) return 3;

    if (aether_pending_reserve_retry(&node, &pending) != 0 || pending.retries != 1)
        return 4;
    if (aether_journal_load(&recovered) != 0 || recovered.pending_delivery_count != 1)
        return 5;
    AetherPendingDelivery *restored = NULL;
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++)
        if (recovered.pending_deliveries[i].used) restored = &recovered.pending_deliveries[i];
    if (!restored || restored->retries != 1) return 6;

    pending.retries = AETHER_DELIVERY_MAX_RETRIES;
    if (aether_pending_reserve_retry(&node, &pending) == 0 || errno != EALREADY)
        return 7;

    char missing[PATH_MAX];
    if (snprintf(missing, sizeof(missing), "%s/missing", root) >= (int)sizeof(missing))
        return 8;
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", missing);
    pending.retries = 1;
    if (aether_pending_reserve_retry(&node, &pending) == 0 || pending.retries != 2)
        return 9;

    char path[512];
    aether_journal_path(&recovered, &restored->id, restored->peer_id, path, sizeof(path));
    unlink(path);
    free(restored->payload);
    rmdir(root);
    puts("PASS: retry reservation is persisted before send; exhausted or uncommitted reservations fail closed.");
    return 0;
}
