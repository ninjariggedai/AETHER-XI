/* Verify peer writes make progress and fail within a bounded interval when
 * a nonblocking socket remains backpressured. */
#define main aether_xi_node_main
#include "../src/aether_xi_control.c"
#undef main

#include <sys/socket.h>

int main(void)
{
    if (sodium_init() < 0)
        return 10;
    static AetherNode test_node;
    memset(&test_node, 0, sizeof(test_node));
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

    /* A timeout after a header/body prefix must poison the TCP stream.
     * The peer writer must refuse all later frames on that same socket. */
    AetherPeer peer;
    memset(&peer, 0, sizeof(peer));
    peer.fd = pair[0];
    AetherFrame frame;
    aether_frame_init(&frame, AETHER_DATA);
    frame.payload_len = 1024u * 1024u;
    uint8_t *frame_payload = malloc(frame.payload_len);
    if (!frame_payload) {
        close(pair[0]); close(pair[1]);
        return 5;
    }
    memset(frame_payload, 0x5A, frame.payload_len);
    int frame_result = aether_peer_send_frame(&test_node, &peer,
                                               &frame, frame_payload);
    free(frame_payload);
    if (frame_result == 0 || !peer.send_failed) {
        close(pair[0]); close(pair[1]);
        fputs("partial frame write did not poison peer stream\\n", stderr);
        return 6;
    }
    errno = 0;
    if (aether_peer_send_frame(&(AetherNode){0}, &peer, &frame, NULL) == 0 ||
        errno != EPIPE) {
        close(pair[0]); close(pair[1]);
        fputs("poisoned peer accepted a subsequent frame\\n", stderr);
        return 7;
    }
    close(pair[0]);
    close(pair[1]);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return 8;
    if (aether_set_nonblocking(pair[0]) != 0) {
        close(pair[0]); close(pair[1]);
        return 9;
    }

    size_t large_len = 4u * 1024u * 1024u;
    uint8_t *large = malloc(large_len);
    if (!large) {
        close(pair[0]); close(pair[1]);
        return 11;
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
        return 12;
    }
    if (elapsed < AETHER_SEND_TIMEOUT_MS - 250 ||
        elapsed > AETHER_SEND_TIMEOUT_MS + 1500) {
        fprintf(stderr, "write timeout outside expected bound: %" PRIu64 "ms\n", elapsed);
        return 13;
    }
    puts("PASS: bounded writes time out under backpressure and poison partial-frame streams.");
    return 0;
}
