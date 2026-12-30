/* Delivery journal v2 persists expiry and retry scheduling across restart. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

static int put_record(const char *dir, uint8_t tag, uint64_t created,
                      uint64_t expires, uint64_t next_retry, uint8_t retries)
{
    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", dir);
    AetherPendingDelivery p;
    memset(&p, 0, sizeof(p));
    p.id.bytes[0] = tag;
    p.peer_id[0] = (uint8_t)(tag + 1);
    p.frame.type = AETHER_DATA;
    p.frame.payload_len = 3;
    memcpy(p.frame.causal_root + 16, p.id.bytes, sizeof(p.id.bytes));
    p.payload = (uint8_t *)"xyz";
    p.payload_len = 3;
    p.created_wall_ms = created;
    p.expires_wall_ms = expires;
    p.next_retry_wall_ms = next_retry;
    p.retries = retries;
    return aether_journal_store(&node, &p);
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-journal-meta-XXXXXX";
    if (!mkdtemp(root)) return 2;

    uint64_t now = aether_wall_ms();
    if (put_record(root, 0x51, now, now + AETHER_DELIVERY_TIMEOUT_MS,
                   now + 4321, 3) != 0) return 3;

    static AetherNode recovered;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", root);
    if (aether_journal_load(&recovered) != 0) return 4;
    if (recovered.pending_delivery_count != 1) return 5;
    AetherPendingDelivery *p = NULL;
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++)
        if (recovered.pending_deliveries[i].used) p = &recovered.pending_deliveries[i];
    if (!p || p->retries != 3 || p->created_wall_ms != now ||
        p->expires_wall_ms != now + AETHER_DELIVERY_TIMEOUT_MS ||
        p->next_retry_wall_ms != now + 4321) return 6;

    /* Expired records and records created in the future (clock rollback) fail closed. */
    if (put_record(root, 0x61, now - AETHER_DELIVERY_TIMEOUT_MS - 10,
                   now - 10, now - 5, 1) != 0) return 7;
    if (put_record(root, 0x71, now + 1000,
                   now + 1000 + AETHER_DELIVERY_TIMEOUT_MS,
                   now + 1500, 0) != 0) return 8;

    static AetherNode second;
    memset(&second, 0, sizeof(second));
    snprintf(second.delivery_dir, sizeof(second.delivery_dir), "%s", root);
    if (aether_journal_load(&second) != 0 || second.pending_delivery_count != 1)
        return 9;

    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *item = &recovered.pending_deliveries[i];
        if (item->used) {
            char path[512];
            aether_journal_path(&recovered, &item->id, item->peer_id, path, sizeof(path));
            unlink(path);
            if (item->payload) free(item->payload);
        }
    }
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *item = &second.pending_deliveries[i];
        if (item->used) {
            char path[512];
            aether_journal_path(&second, &item->id, item->peer_id, path, sizeof(path));
            unlink(path);
            if (item->payload) free(item->payload);
        }
    }
    rmdir(root);
    puts("PASS: journal v2 restores retry metadata and rejects expired or future-dated records.");
    return 0;
}
