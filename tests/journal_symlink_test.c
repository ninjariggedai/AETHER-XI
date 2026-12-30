/* Recovery must reject symlinked journal entries, even when the target is a
 * regular file containing a structurally valid, correctly hashed record. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0)
        return 1;

    char root[] = "/tmp/aether-journal-test-XXXXXX";
    if (!mkdtemp(root))
        return 2;

    char journal_dir[PATH_MAX], target[PATH_MAX], linkpath[PATH_MAX];
    if (snprintf(journal_dir, sizeof(journal_dir), "%s/journal", root) >= (int)sizeof(journal_dir) ||
        snprintf(target, sizeof(target), "%s/outside.pending", root) >= (int)sizeof(target) ||
        snprintf(linkpath, sizeof(linkpath), "%s/redirect.pending", journal_dir) >= (int)sizeof(linkpath))
        return 3;
    if (mkdir(journal_dir, 0700) != 0)
        return 4;

    AetherJournalRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = AETHER_JOURNAL_MAGIC;
    rec.version = AETHER_JOURNAL_VERSION;
    rec.peer_id[0] = 0x42;
    rec.frame.type = AETHER_DATA;
    rec.frame.payload_len = 1;
    rec.frame.causal_root[16] = 0xA5;
    rec.payload_len = 1;
    const uint8_t payload = 0x7B;

    crypto_generichash_state st;
    crypto_generichash_init(&st, NULL, 0, AETHER_HASH_SIZE);
    crypto_generichash_update(&st, (const uint8_t *)&rec, offsetof(AetherJournalRecord, digest));
    crypto_generichash_update(&st, &payload, 1);
    crypto_generichash_final(&st, rec.digest, sizeof(rec.digest));

    int fd = open(target, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return 5;
    if (aether_write_all_fd(fd, (const uint8_t *)&rec, sizeof(rec)) != 0 ||
        aether_write_all_fd(fd, &payload, 1) != 0 || close(fd) != 0)
        return 6;
    if (symlink(target, linkpath) != 0)
        return 7;

    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", journal_dir);
    if (aether_journal_load(&node) != 0)
        return 8;
    if (node.pending_delivery_count != 0 || node.pending_delivery_bytes != 0)
        return 9;

    unlink(linkpath);
    unlink(target);
    rmdir(journal_dir);
    rmdir(root);
    puts("PASS: delivery journal recovery rejects symlinked entries.");
    return 0;
}
