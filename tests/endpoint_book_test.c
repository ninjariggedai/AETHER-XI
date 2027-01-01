#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <assert.h>

static AetherNode node;

static int write_legacy_endpoint(AetherNode *n,
                                   const uint8_t node_id[AETHER_NODE_ID_SIZE],
                                   const char *address)
{
    AetherEndpointRecordV1 rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = AETHER_ENDPOINT_MAGIC;
    rec.version = AETHER_ENDPOINT_VERSION_LEGACY;
    memcpy(rec.node_id, node_id, AETHER_NODE_ID_SIZE);
    snprintf(rec.address, sizeof(rec.address), "%s", address);
    crypto_generichash(rec.digest, sizeof(rec.digest),
                       (const uint8_t *)&rec, offsetof(AetherEndpointRecordV1, digest),
                       NULL, 0);
    char path[512];
    if (aether_endpoint_path(n, node_id, path, sizeof(path)) != 0) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int rc = aether_write_all_fd(fd, (const uint8_t *)&rec, sizeof(rec));
    if (rc == 0) rc = fsync(fd);
    close(fd);
    return rc;
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    char dir[] = "/tmp/aether-endpoints-XXXXXX";
    if (!mkdtemp(dir)) return 2;
    memset(&node, 0, sizeof(node));
    node.identity.public_key[0] = 0x11;
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s", dir);

    uint8_t trusted[AETHER_NODE_ID_SIZE] = {0};
    trusted[0] = 0x22;
    aether_dht_insert(&node, trusted, "192.0.2.10:4100", true);
    char trusted_path[512];
    if (aether_endpoint_path(&node, trusted, trusted_path, sizeof(trusted_path)) != 0 ||
        access(trusted_path, F_OK) != 0) return 3;

    uint8_t gossip[AETHER_NODE_ID_SIZE] = {0};
    gossip[0] = 0x33;
    aether_dht_insert(&node, gossip, "198.51.100.4:4200", false);
    char gossip_path[512];
    if (aether_endpoint_path(&node, gossip, gossip_path, sizeof(gossip_path)) != 0 ||
        access(gossip_path, F_OK) == 0) return 4;

    /* Simulate restart: the in-memory table is empty, only the durable book
     * remains. A valid signed-handshake endpoint must be restored as trusted. */
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 5;
    size_t bucket = aether_dht_bucket_index(node.identity.public_key, trusted);
    bool restored = false;
    for (size_t i = 0; i < node.dht_buckets[bucket].count; i++) {
        AetherDHTContact *c = &node.dht_buckets[bucket].contacts[i];
        if (sodium_memcmp(c->node_id, trusted, sizeof(trusted)) == 0)
            restored = c->authenticated_endpoint &&
                       strcmp(c->address, "192.0.2.10:4100") == 0;
    }
    if (!restored) return 6;

    /* A failed authenticated dial persists both failure count and cooldown. */
    size_t trusted_bucket = aether_dht_bucket_index(node.identity.public_key, trusted);
    AetherDHTContact *trusted_contact = NULL;
    for (size_t i = 0; i < node.dht_buckets[trusted_bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[trusted_bucket].contacts[i].node_id,
                          trusted, sizeof(trusted)) == 0)
            trusted_contact = &node.dht_buckets[trusted_bucket].contacts[i];
    if (!trusted_contact) return 21;
    aether_dht_note_dial_failure(&node, trusted);
    uint64_t cooldown = trusted_contact->next_dial_wall_ms;
    if (trusted_contact->dial_failures != 1 || cooldown <= aether_wall_ms() ||
        cooldown - aether_wall_ms() > 300000ULL) return 22;
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 23;
    trusted_contact = NULL;
    for (size_t i = 0; i < node.dht_buckets[trusted_bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[trusted_bucket].contacts[i].node_id,
                          trusted, sizeof(trusted)) == 0)
            trusted_contact = &node.dht_buckets[trusted_bucket].contacts[i];
    if (!trusted_contact || trusted_contact->dial_failures != 1 ||
        trusted_contact->next_dial_wall_ms != cooldown ||
        trusted_contact->next_dial_ms <= aether_now_ms()) return 24;
    /* A second restart must not erase the restored cooldown from disk. */
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 35;
    trusted_contact = NULL;
    for (size_t i = 0; i < node.dht_buckets[trusted_bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[trusted_bucket].contacts[i].node_id,
                          trusted, sizeof(trusted)) == 0)
            trusted_contact = &node.dht_buckets[trusted_bucket].contacts[i];
    if (!trusted_contact || trusted_contact->dial_failures != 1 ||
        trusted_contact->next_dial_wall_ms != cooldown ||
        trusted_contact->next_dial_ms <= aether_now_ms()) return 36;
    aether_dht_note_authenticated(&node, trusted);
    if (trusted_contact->dial_failures != 0 || trusted_contact->next_dial_wall_ms != 0)
        return 25;

    /* A far-future persisted deadline is treated as a clock-rollback anomaly,
     * not an instruction to suppress reconnects indefinitely. */
    if (aether_endpoint_store(&node, trusted, "192.0.2.10:4100", 8,
                              aether_wall_ms() + 600000ULL) != 0) return 29;
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 30;
    trusted_contact = NULL;
    for (size_t i = 0; i < node.dht_buckets[trusted_bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[trusted_bucket].contacts[i].node_id,
                          trusted, sizeof(trusted)) == 0)
            trusted_contact = &node.dht_buckets[trusted_bucket].contacts[i];
    if (!trusted_contact || trusted_contact->dial_failures != 0 ||
        trusted_contact->next_dial_wall_ms != 0 || trusted_contact->next_dial_ms != 0)
        return 31;

    /* Legacy endpoint-book v1 records are accepted and rewritten as v2. */
    uint8_t legacy_id[AETHER_NODE_ID_SIZE] = {0};
    legacy_id[0] = 0x66;
    if (write_legacy_endpoint(&node, legacy_id, "192.0.2.66:4660") != 0) return 26;
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 27;
    char legacy_path[512];
    struct stat legacy_stat;
    if (aether_endpoint_path(&node, legacy_id, legacy_path, sizeof(legacy_path)) != 0 ||
        stat(legacy_path, &legacy_stat) != 0 ||
        legacy_stat.st_size != (off_t)sizeof(AetherEndpointRecord)) return 28;

    /* A gossip update must not replace the restored authenticated endpoint. */
    aether_dht_insert(&node, trusted, "203.0.113.9:9999", false);
    restored = false;
    for (size_t i = 0; i < node.dht_buckets[bucket].count; i++) {
        AetherDHTContact *c = &node.dht_buckets[bucket].contacts[i];
        if (sodium_memcmp(c->node_id, trusted, sizeof(trusted)) == 0)
            restored = c->authenticated_endpoint &&
                       strcmp(c->address, "192.0.2.10:4100") == 0;
    }
    if (!restored) return 7;

    /* A truncated record and a symlink are both ignored during recovery. */
    uint8_t corrupt[AETHER_NODE_ID_SIZE] = {0};
    corrupt[0] = 0x44;
    char corrupt_path[512];
    if (aether_endpoint_path(&node, corrupt, corrupt_path, sizeof(corrupt_path)) != 0)
        return 8;
    int fd = open(corrupt_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || write(fd, "bad", 3) != 3) return 9;
    close(fd);

    uint8_t linked[AETHER_NODE_ID_SIZE] = {0};
    linked[0] = 0x55;
    char linked_path[512];
    if (aether_endpoint_path(&node, linked, linked_path, sizeof(linked_path)) != 0 ||
        symlink(trusted_path, linked_path) != 0) return 10;

    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 11;
    bucket = aether_dht_bucket_index(node.identity.public_key, corrupt);
    for (size_t i = 0; i < node.dht_buckets[bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[bucket].contacts[i].node_id,
                          corrupt, sizeof(corrupt)) == 0) return 12;
    bucket = aether_dht_bucket_index(node.identity.public_key, linked);
    for (size_t i = 0; i < node.dht_buckets[bucket].count; i++)
        if (sodium_memcmp(node.dht_buckets[bucket].contacts[i].node_id,
                          linked, sizeof(linked)) == 0) return 13;

    /* Endpoint state must live in a private, owner-controlled directory.
     * Reject permissive modes and directory symlinks on both load and store. */
    if (chmod(dir, 0755) != 0) return 14;
    if (aether_endpoint_load(&node) == 0) return 15;
    if (aether_endpoint_store(&node, trusted, "192.0.2.10:4100", 0, 0) == 0) return 16;
    if (chmod(dir, 0700) != 0) return 17;
    char link_dir[512];
    snprintf(link_dir, sizeof(link_dir), "%s-link", dir);
    if (symlink(dir, link_dir) != 0) return 18;
    char original_dir[256];
    snprintf(original_dir, sizeof(original_dir), "%s", node.endpoint_dir);
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s", link_dir);
    if (aether_endpoint_load(&node) == 0) return 19;
    if (aether_endpoint_store(&node, trusted, "192.0.2.10:4100", 0, 0) == 0) return 20;
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s", original_dir);
    unlink(link_dir);

    /* Reject symlinks in ancestor components, not only the final directory. */
    char parent_real[512], parent_link[512], nested_dir[512], nested_path[512];
    snprintf(parent_real, sizeof(parent_real), "%s-parent", dir);
    snprintf(parent_link, sizeof(parent_link), "%s-parent-link", dir);
    snprintf(nested_dir, sizeof(nested_dir), "%s/child", parent_real);
    if (mkdir(parent_real, 0700) != 0 || mkdir(nested_dir, 0700) != 0 ||
        symlink(parent_real, parent_link) != 0) return 32;
    snprintf(nested_path, sizeof(nested_path), "%s/child", parent_link);
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s", nested_path);
    if (aether_endpoint_load(&node) == 0) return 33;
    if (aether_endpoint_store(&node, trusted, "192.0.2.10:4100", 0, 0) == 0)
        return 34;
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s", original_dir);
    unlink(parent_link);
    rmdir(nested_dir);
    rmdir(parent_real);

    /* A correctly authenticated peer may advertise a changed endpoint.
     * The update must replace the old dial target and survive a restart. */
    const char *updated_address = "203.0.113.77:4777";
    aether_dht_insert(&node, trusted, updated_address, true);
    memset(node.dht_buckets, 0, sizeof(node.dht_buckets));
    if (aether_endpoint_load(&node) != 0) return 37;
    bool updated = false;
    for (size_t i = 0; i < node.dht_buckets[trusted_bucket].count; i++) {
        AetherDHTContact *c = &node.dht_buckets[trusted_bucket].contacts[i];
        if (sodium_memcmp(c->node_id, trusted, sizeof(trusted)) == 0)
            updated = c->authenticated_endpoint &&
                      strcmp(c->address, updated_address) == 0;
    }
    if (!updated) return 38;

    unlink(trusted_path);
    unlink(corrupt_path);
    unlink(linked_path);
    rmdir(dir);
    puts("PASS: authenticated endpoint book persists, restores, and rejects corrupt or symlink records.");
    return 0;
}
