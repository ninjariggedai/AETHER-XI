/* The journal must reject a directory with unsafe permissions and any
 * symlink in the configured directory path, before recovering records. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0) return 1;

    char root[] = "/tmp/aether-journal-dirsec-XXXXXX";
    if (!mkdtemp(root)) return 2;

    char journal_dir[PATH_MAX], alias[PATH_MAX], record_path[PATH_MAX];
    if (snprintf(journal_dir, sizeof(journal_dir), "%s/journal", root) >= (int)sizeof(journal_dir) ||
        snprintf(alias, sizeof(alias), "%s/journal-link", root) >= (int)sizeof(alias))
        return 3;
    if (mkdir(journal_dir, 0700) != 0) return 4;

    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", journal_dir);

    AetherPendingDelivery pending;
    memset(&pending, 0, sizeof(pending));
    pending.used = true;
    pending.id.bytes[0] = 0xD3;
    pending.peer_id[0] = 0x61;
    pending.frame.type = AETHER_DATA;
    pending.frame.payload_len = 4;
    memcpy(pending.frame.causal_root + 16, pending.id.bytes, sizeof(pending.id.bytes));
    pending.payload = (uint8_t *)"test";
    pending.payload_len = 4;
    pending.created_wall_ms = aether_wall_ms();
    pending.expires_wall_ms = pending.created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
    pending.next_retry_wall_ms = pending.created_wall_ms;
    if (aether_journal_store(&node, &pending) != 0) return 5;
    if (aether_journal_path(&node, &pending.id, pending.peer_id,
                            record_path, sizeof(record_path)) != 0)
        return 6;

    /* An existing journal directory that becomes group/world accessible
     * must fail closed, rather than silently treating the journal as empty. */
    if (chmod(journal_dir, 0755) != 0) return 7;
    static AetherNode recovered;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", journal_dir);
    errno = 0;
    if (aether_journal_load(&recovered) != -1 || errno != EPERM)
        return 8;

    if (chmod(journal_dir, 0700) != 0) return 9;
    if (symlink(journal_dir, alias) != 0) return 10;
    memset(&recovered, 0, sizeof(recovered));
    snprintf(recovered.delivery_dir, sizeof(recovered.delivery_dir), "%s", alias);
    errno = 0;
    if (aether_journal_load(&recovered) != -1 ||
        (errno != ELOOP && errno != ENOTDIR))
        return 11;

    unlink(alias);
    unlink(record_path);
    rmdir(journal_dir);
    rmdir(root);
    puts("PASS: journal recovery rejects insecure directories and symlinked directory paths.");
    return 0;
}
