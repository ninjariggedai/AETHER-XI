/* Deterministic journal failure-boundary tests. These inject syscall failures;
 * they do not claim to emulate physical power loss or storage-controller caches. */
#define AETHER_JOURNAL_TESTING
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <dirent.h>
#include <limits.h>

static void init_pending(AetherPendingDelivery *p)
{
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id.bytes[0] = 0x91;
    p->peer_id[0] = 0x19;
    p->frame.type = AETHER_DATA;
    p->frame.payload_len = 3;
    memcpy(p->frame.causal_root + 16, p->id.bytes, sizeof(p->id.bytes));
    p->payload = (uint8_t *)"xyz";
    p->payload_len = 3;
    p->created_wall_ms = aether_wall_ms();
    p->expires_wall_ms = p->created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
    p->next_retry_wall_ms = p->created_wall_ms;
}

static int recovered_retries(const char *root, uint8_t expected)
{
    static AetherNode recovered;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", root);
    if (aether_journal_load(&recovered) != 0 || recovered.pending_delivery_count != 1)
        return -1;
    int found = -1;
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *p = &recovered.pending_deliveries[i];
        if (p->used) found = p->retries;
        if (p->payload) { sodium_memzero(p->payload, p->payload_len); free(p->payload); }
    }
    return found == expected ? 0 : -1;
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    const int stages[] = {
        AETHER_JOURNAL_FAIL_TEMP_OPEN, AETHER_JOURNAL_FAIL_RECORD_WRITE,
        AETHER_JOURNAL_FAIL_PAYLOAD_WRITE, AETHER_JOURNAL_FAIL_FILE_SYNC,
        AETHER_JOURNAL_FAIL_FILE_CLOSE, AETHER_JOURNAL_FAIL_RENAME,
        AETHER_JOURNAL_FAIL_DIR_OPEN, AETHER_JOURNAL_FAIL_DIR_SYNC,
        AETHER_JOURNAL_FAIL_DIR_CLOSE
    };
    for (size_t i = 0; i < sizeof(stages) / sizeof(stages[0]); i++) {
        char root[] = "/tmp/aether-journal-fault-XXXXXX";
        if (!mkdtemp(root)) return 2;
        static AetherNode node;
        memset(&node, 0, sizeof(node));
        snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);
        AetherPendingDelivery pending;
        init_pending(&pending);
        if (aether_journal_store(&node, &pending) != 0) return 3;
        pending.retries = 1;
        aether_journal_test_fail_stage = stages[i];
        errno = 0;
        if (aether_journal_store(&node, &pending) == 0 || errno != EIO) return 4;
        /* Failures before rename preserve the old record. Failures after
         * rename expose the complete replacement, but durability is uncertain. */
        uint8_t expected = stages[i] >= AETHER_JOURNAL_FAIL_DIR_OPEN ? 1 : 0;
        if (recovered_retries(root, expected) != 0) return 5;
        DIR *dir = opendir(root);
        if (!dir) return 6;
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char path[PATH_MAX];
            if (snprintf(path, sizeof(path), "%s/%s", root, ent->d_name) >= (int)sizeof(path))
                return 7;
            if (unlink(path) != 0) return 8;
        }
        closedir(dir);
        if (rmdir(root) != 0) return 9;
    }
    puts("PASS: all nine journal write/commit failure boundaries preserve a complete recoverable record.");
    return 0;
}
