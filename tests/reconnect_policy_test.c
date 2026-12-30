#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <assert.h>

static AetherNode node;

static AetherDHTContact *put_contact(const uint8_t id[AETHER_NODE_ID_SIZE],
                                     const char *address, bool authenticated)
{
    aether_dht_insert(&node, id, address, authenticated);
    return aether_dht_find_contact(&node, id);
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    memset(&node, 0, sizeof(node));
    node.identity.public_key[0] = 0x01;

    uint8_t trusted[AETHER_NODE_ID_SIZE] = {0};
    uint8_t gossip[AETHER_NODE_ID_SIZE] = {0};
    trusted[0] = 0x80;
    gossip[0] = 0x40;

    AetherDHTContact *tc = put_contact(trusted, "127.0.0.1:1", true);
    AetherDHTContact *gc = put_contact(gossip, "127.0.0.1:2", false);
    if (!tc || !gc || !aether_dht_contact_is_dialable(tc) ||
        aether_dht_contact_is_dialable(gc)) return 2;

    /* Reconnect scheduling must never dial an unverified gossip endpoint.
     * A loopback closed port makes the trusted attempt fail quickly or enter
     * the nonblocking pending table; either way it must be identity-pinned. */
    aether_dht_reconnect_round(&node);
    if (gc->dial_inflight || gc->dial_failures || gc->next_dial_ms) return 3;
    if (node.pending_connect_count) {
        bool pinned = false;
        for (size_t i = 0; i < node.pending_connect_count; i++)
            if (node.pending_connects[i].has_expected_node_id &&
                sodium_memcmp(node.pending_connects[i].expected_node_id,
                              trusted, sizeof(trusted)) == 0)
                pinned = true;
        if (!pinned) return 4;
    } else if (tc->dial_failures == 0 || tc->next_dial_ms <= aether_now_ms()) {
        return 5;
    }

    /* A failed attempt applies capped exponential backoff with jitter. */
    if (tc->dial_failures == 0) {
        aether_dht_note_dial_failure(&node, trusted);
    }
    uint64_t retry_at = tc->next_dial_ms;
    uint8_t failures = tc->dial_failures;
    aether_dht_note_dial_failure(&node, trusted);
    if (tc->dial_failures <= failures || tc->next_dial_ms <= retry_at ||
        tc->next_dial_ms - aether_now_ms() > 300000ULL) return 6;

    puts("PASS: reconnect policy dials authenticated endpoints only, pins identity, and backs off failures.");
    return 0;
}
