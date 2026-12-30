/* Identity persistence must fail closed on unsafe, corrupt, or symlinked
 * key files and must preserve the existing keypair across normal restarts. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <limits.h>

int main(void)
{
    if (sodium_init() < 0) return 1;
    char root[] = "/tmp/aether-identity-test-XXXXXX";
    if (!mkdtemp(root)) return 2;
    char path[PATH_MAX], bad_path[PATH_MAX], link_path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/identity.bin", root) >= (int)sizeof(path) ||
        snprintf(bad_path, sizeof(bad_path), "%s/corrupt.bin", root) >= (int)sizeof(bad_path) ||
        snprintf(link_path, sizeof(link_path), "%s/identity-link.bin", root) >= (int)sizeof(link_path))
        return 3;

    AetherIdentity first, second;
    memset(&first, 0, sizeof(first));
    if (aether_identity_init(&first, path) != 0) return 4;
    if (aether_identity_init(&second, path) != 0 ||
        sodium_memcmp(first.public_key, second.public_key, AETHER_NODE_ID_SIZE) != 0 ||
        sodium_memcmp(first.secret_key, second.secret_key, crypto_sign_SECRETKEYBYTES) != 0)
        return 5;

    if (chmod(path, 0644) != 0) return 6;
    errno = 0;
    if (aether_identity_load(&second, path) != -1 || errno != EPERM) return 7;
    if (chmod(path, 0600) != 0) return 8;

    int fd = open(bad_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 9;
    uint8_t short_record[8] = {0};
    if (write(fd, short_record, sizeof(short_record)) != (ssize_t)sizeof(short_record)) return 10;
    close(fd);
    errno = 0;
    if (aether_identity_init(&second, bad_path) != -1 || errno != EPERM) return 11;
    struct stat st;
    if (lstat(bad_path, &st) != 0 || st.st_size != (off_t)sizeof(short_record)) return 12;

    if (symlink(path, link_path) != 0) return 13;
    errno = 0;
    if (aether_identity_load(&second, link_path) != -1 ||
        (errno != ELOOP && errno != EPERM)) return 14;

    unlink(link_path);
    unlink(bad_path);
    unlink(path);
    rmdir(root);
    sodium_memzero(&first, sizeof(first));
    sodium_memzero(&second, sizeof(second));
    puts("PASS: identity storage rejects unsafe files and preserves existing key material.");
    return 0;
}
