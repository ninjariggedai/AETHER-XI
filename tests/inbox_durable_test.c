/* Durable receiver inbox: commit before ACK, deduplicate after restart,
 * and fail closed if an existing event is corrupted. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-inbox-test-XXXXXX";
    if (!mkdtemp(root)) return 2;

    static AetherNode first;
    memset(&first, 0, sizeof(first));
    snprintf(first.inbox_dir, sizeof(first.inbox_dir), "%s", root);
    AetherMessageID id = {{0}};
    id.bytes[0] = 0x42;
    uint8_t sender[AETHER_NODE_ID_SIZE] = {0};
    sender[0] = 0x19;
    const uint8_t payload[] = "AETHER durable receiver inbox event";

    if (aether_inbox_commit(&first, sender, &id, payload,
                            (uint32_t)(sizeof(payload) - 1)) != 0)
        return 3;

    /* Simulate a receiver process restart: no in-memory seen cache survives. */
    static AetherNode restarted;
    memset(&restarted, 0, sizeof(restarted));
    snprintf(restarted.inbox_dir, sizeof(restarted.inbox_dir), "%s", root);
    if (aether_inbox_commit(&restarted, sender, &id, payload,
                            (uint32_t)(sizeof(payload) - 1)) != 1)
        return 4;

    /* Reusing a sender/message ID for different content is a conflict, not
     * a duplicate: do not ACK a payload that was never durably accepted. */
    const uint8_t conflicting[] = "different content under the same ID";
    errno = 0;
    if (aether_inbox_commit(&restarted, sender, &id, conflicting,
                            (uint32_t)(sizeof(conflicting) - 1)) != -1 || errno != EIO)
        return 15;

    char path[640];
    if (aether_inbox_path(&restarted, sender, &id, path, sizeof(path)) != 0)
        return 5;
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 6;
    if (write(fd, "x", 1) != 1) { close(fd); return 7; }
    close(fd);
    if (aether_inbox_commit(&restarted, sender, &id, payload,
                            (uint32_t)(sizeof(payload) - 1)) != -1)
        return 8;

    /* Inbox persistence must reject directories that are accessible to
     * other users, rather than falling back to path-based writes. */
    AetherMessageID other = {{0}};
    other.bytes[0] = 0x43;
    if (chmod(root, 0755) != 0) return 9;
    errno = 0;
    if (aether_inbox_commit(&restarted, sender, &other, payload,
                            (uint32_t)(sizeof(payload) - 1)) != -1 || errno != EPERM)
        return 10;
    if (chmod(root, 0700) != 0) return 11;

    char alias[PATH_MAX];
    if (snprintf(alias, sizeof(alias), "%s-link", root) >= (int)sizeof(alias))
        return 12;
    if (symlink(root, alias) != 0) return 13;
    snprintf(restarted.inbox_dir, sizeof(restarted.inbox_dir), "%s", alias);
    errno = 0;
    if (aether_inbox_commit(&restarted, sender, &other, payload,
                            (uint32_t)(sizeof(payload) - 1)) != -1 ||
        (errno != ELOOP && errno != ENOTDIR))
        return 14;
    unlink(alias);

    unlink(path);
    rmdir(root);
    puts("PASS: durable inbox survives receiver restart, suppresses duplicate IDs, and rejects corrupt records.");
    return 0;
}
