/* Verify peer writes make progress and fail within a bounded interval when
 * a nonblocking socket remains backpressured. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <sys/socket.h>

int main(void)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return 1;
    if (aether_set_nonblocking(pair[0]) != 0) {
        close(pair[0]); close(pair[1]);
        return 2;
    }

    const uint8_t small[] = "AETHER_XI_SOCKET_WRITE_OK";
    if (aether_send_all(pair[0], small, sizeof(small)) != 0) {
        close(pair[0]); close(pair[1]);
        return 3;
    }
    uint8_t received[sizeof(small)];
    if (recv(pair[1], received, sizeof(received), 0) != (ssize_t)sizeof(received) ||
        memcmp(received, small, sizeof(small)) != 0) {
        close(pair[0]); close(pair[1]);
        return 4;
    }

    size_t large_len = 4u * 1024u * 1024u;
    uint8_t *large = malloc(large_len);
    if (!large) {
        close(pair[0]); close(pair[1]);
        return 5;
    }
    memset(large, 0xA5, large_len);
    uint64_t started = aether_now_ms();
    int result = aether_send_all(pair[0], large, large_len);
    uint64_t elapsed = aether_now_ms() - started;
    free(large);
    close(pair[0]);
    close(pair[1]);

    if (result == 0) {
        fputs("backpressured write unexpectedly completed without a reader\n", stderr);
        return 6;
    }
    if (elapsed < AETHER_SEND_TIMEOUT_MS - 250 ||
        elapsed > AETHER_SEND_TIMEOUT_MS + 1500) {
        fprintf(stderr, "write timeout outside expected bound: %" PRIu64 "ms\n", elapsed);
        return 7;
    }
    puts("PASS: nonblocking writes complete when writable and time out under sustained backpressure.");
    return 0;
}
