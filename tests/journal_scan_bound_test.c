/* Recovery must fail closed when the private journal directory exceeds
 * its bounded scan budget rather than silently recovering a partial set. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <dirent.h>

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-journal-scan-XXXXXX";
    if (!mkdtemp(root)) return 2;
    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);

    int dfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) return 3;
    char name[40];
    for (unsigned i = 0; i < AETHER_JOURNAL_MAX_SCAN + 16u; i++) {
        snprintf(name, sizeof(name), "untrusted-entry-%05u", i);
        int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) return 4;
        close(fd);
    }
    close(dfd);

    errno = 0;
    if (aether_journal_load(&node) != -1 || errno != E2BIG) return 5;

    DIR *dir = opendir(root);
    if (!dir) return 6;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        if (unlinkat(dirfd(dir), ent->d_name, 0) != 0) return 7;
    }
    closedir(dir);
    if (rmdir(root) != 0) return 8;
    puts("PASS: journal recovery rejects directories beyond the bounded scan budget.");
    return 0;
}
