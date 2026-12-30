/* Stale journal temp cleanup is exact-name, age, type, and owner bounded. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main
#include <limits.h>

static int make_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    return close(fd);
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-journal-temp-XXXXXX";
    if (!mkdtemp(root)) return 2;
    char stale[PATH_MAX], fresh[PATH_MAX], linkname[PATH_MAX];
    const char *base = "0123456789abcdef0123456789abcdef-0123456789abcdef.pending.tmp-";
    if (snprintf(stale, sizeof(stale), "%s/%s0123456789abcdef", root, base) >= (int)sizeof(stale) ||
        snprintf(fresh, sizeof(fresh), "%s/%sabcdef0123456789", root, base) >= (int)sizeof(fresh) ||
        snprintf(linkname, sizeof(linkname), "%s/%s1111111111111111", root, base) >= (int)sizeof(linkname))
        return 3;
    if (make_file(stale) != 0 || make_file(fresh) != 0) return 4;
    struct timespec old[2] = {{.tv_sec = time(NULL) - 48 * 60 * 60, .tv_nsec = 0},
                              {.tv_sec = time(NULL) - 48 * 60 * 60, .tv_nsec = 0}};
    if (utimensat(AT_FDCWD, stale, old, 0) != 0) return 5;
    if (symlink(fresh, linkname) != 0 || utimensat(AT_FDCWD, linkname, old, AT_SYMLINK_NOFOLLOW) != 0)
        return 6;

    static AetherNode node;
    memset(&node, 0, sizeof(node));
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s", root);
    if (aether_journal_load(&node) != 0) return 7;
    if (access(stale, F_OK) == 0 || errno != ENOENT) return 8;
    if (access(fresh, F_OK) != 0 || access(linkname, F_OK) != 0) return 9;
    unlink(fresh);
    unlink(linkname);
    if (rmdir(root) != 0) return 10;
    puts("PASS: recovery removes only stale owned regular journal temps and preserves fresh files and symlinks.");
    return 0;
}
