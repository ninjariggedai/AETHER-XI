/* Bounded exponential reconnect scheduling is attached to authenticated
 * identity-bound endpoints and resets only after a fresh authenticated session. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

int main(void)
{
    if (sodium_init() < 0) return 1;
    AetherNode node;
    memset(&node, 0, sizeof(node));
    node.identity.public_key[0] = 0x11;
    uint8_t peer_id[AETHER_NODE_ID_SIZE] = {0};
    peer_id[0] = 0x22;
    aether_dht_insert(&node, peer_id, "192.0.2.22:4222", true);
    AetherDHTContact *contact = aether_dht_find_contact(&node, peer_id);
    if (!contact || !aether_dht_contact_is_dialable(contact)) return 2;

    uint64_t before = aether_now_ms();
    aether_dht_note_dial_failure(&node, peer_id);
    if (contact->dial_inflight || contact->dial_failures != 1 ||
        contact->next_dial_ms < before + 1000 ||
        contact->next_dial_ms > before + 1250) return 3;
    uint64_t first_deadline = contact->next_dial_ms;

    aether_dht_note_dial_started(&node, peer_id);
    if (!contact->dial_inflight) return 4;
    aether_dht_note_dial_failure(&node, peer_id);
    if (contact->dial_inflight || contact->dial_failures != 2 ||
        contact->next_dial_ms < first_deadline + 750 ||
        contact->next_dial_ms > first_deadline + 1750) return 5;

    aether_dht_note_dial_failure(&node, peer_id);
    if (contact->dial_failures != 3 ||
        contact->next_dial_ms < first_deadline + 2750) return 6;

    aether_dht_note_dial_started(&node, peer_id);
    aether_dht_note_authenticated(&node, peer_id);
    if (contact->dial_inflight || contact->dial_failures != 0 ||
        contact->next_dial_ms != 0) return 7;

    /* Discovery-only contacts must not accumulate reconnect state or qualify
     * as automatic dial targets. */
    uint8_t gossip_id[AETHER_NODE_ID_SIZE] = {0};
    gossip_id[0] = 0x33;
    aether_dht_insert(&node, gossip_id, "198.51.100.33:4333", false);
    AetherDHTContact *gossip = aether_dht_find_contact(&node, gossip_id);
    if (!gossip || aether_dht_contact_is_dialable(gossip)) return 8;

    puts("PASS: authenticated DHT reconnects use bounded exponential backoff and reset after AUTH.");
    return 0;
}
