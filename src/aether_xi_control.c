#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */

#define AETHER_MAGIC                0x41455458u   /* AETX */
#define AETHER_VERSION              0x0200u

#define AETHER_FLAG_ENCRYPTED       (1u << 0)
#define AETHER_FLAG_SIGNED          (1u << 1)
#define AETHER_FLAG_ACK_REQUEST     (1u << 2)
#define AETHER_FLAG_BROADCAST       (1u << 4)
#define AETHER_FLAG_CAUSAL          (1u << 6)
#define AETHER_FLAG_HOLO            (1u << 7)
#define AETHER_FLAG_AGENT           (1u << 8)
#define AETHER_FLAG_HYPER_FRAME     (1u << 31)
#define AETHER_FLAG_KNOWN_MASK      (AETHER_FLAG_ENCRYPTED | AETHER_FLAG_SIGNED | \
                                      AETHER_FLAG_ACK_REQUEST | AETHER_FLAG_BROADCAST | \
                                      AETHER_FLAG_CAUSAL | AETHER_FLAG_HOLO | \
                                      AETHER_FLAG_AGENT | AETHER_FLAG_HYPER_FRAME)

#define AETHER_MAX_PEERS            512
#define AETHER_MAX_ROUTES           8192
#define AETHER_MAX_OBJECTS          16384
#define AETHER_MAX_SEEN             65536
#define AETHER_MAX_PENDING_DELIVERIES 4096
#define AETHER_JOURNAL_MAX_SCAN 8192u
#define AETHER_DELIVERY_TIMEOUT_MS  60000ULL
#define AETHER_DELIVERY_RETRY_BASE_MS 1000ULL
#define AETHER_DELIVERY_MAX_RETRIES 5
#define AETHER_DELIVERY_MAX_PAYLOAD (64u * 1024u)
#define AETHER_DELIVERY_MAX_BYTES (16u * 1024u * 1024u)
#define AETHER_MAX_AGENTS           256
#define AETHER_MAX_FRAME            (2u * 1024u * 1024u)
#define AETHER_MAX_PAYLOAD          (AETHER_MAX_FRAME - 256u)
#define AETHER_RX_INIT              16384

/* DHT (Kademlia-style) peer discovery — see "DHT" section below. Bucket
 * count is 8 bits per byte of node id (32 bytes = 256 buckets), matching
 * standard Kademlia's "one bucket per bit of the key space" layout. */
#define AETHER_DHT_K                 8     /* contacts kept per bucket */
#define AETHER_DHT_BUCKETS           256   /* = AETHER_NODE_ID_SIZE * 8 bits */
#define AETHER_DHT_ALPHA              3    /* contacts queried per bootstrap round */
#define AETHER_DHT_MAX_RESULTS        8    /* contacts returned per FIND_NODE reply */
#define AETHER_DHT_BOOTSTRAP_MS   30000ULL /* how often we run a discovery round */
#define AETHER_ENDPOINT_MAGIC       0x41455042u /* AEPB */
#define AETHER_ENDPOINT_VERSION     2u
#define AETHER_ENDPOINT_VERSION_LEGACY 1u

#define AETHER_NODE_ID_SIZE         crypto_sign_PUBLICKEYBYTES
#define AETHER_SIGN_SECRET_SIZE     crypto_sign_SECRETKEYBYTES
#define AETHER_SIGNATURE_SIZE       crypto_sign_BYTES
#define AETHER_SESSION_KEY_SIZE     crypto_aead_chacha20poly1305_ietf_KEYBYTES
#define AETHER_NONCE_SIZE           crypto_aead_chacha20poly1305_ietf_NPUBBYTES
#define AETHER_AEAD_TAG_SIZE        crypto_aead_chacha20poly1305_ietf_ABYTES
#define AETHER_HASH_SIZE            32
#define AETHER_EPHEMERAL_PUBLIC     crypto_kx_PUBLICKEYBYTES
#define AETHER_EPHEMERAL_SECRET     crypto_kx_SECRETKEYBYTES
#define AETHER_MLKEM_CT_SIZE        1088

#define AETHER_DEFAULT_TTL          64
#define AETHER_HEARTBEAT_MS         8000ULL
#define AETHER_PEER_TIMEOUT_MS      45000ULL
#define AETHER_ROUTE_TIMEOUT_MS     120000ULL
#define AETHER_MAINTENANCE_MS       500ULL
#define AETHER_CONNECT_TIMEOUT_MS   10000ULL   /* runtime async connect() gives up after this */
#define AETHER_SEND_TIMEOUT_MS      2000ULL    /* bound backpressure on nonblocking peer sockets */
#define AETHER_ROUTE_GOSSIP_MS      3000ULL
#define AETHER_RATE_LIMIT           2048
#define AETHER_LIGHTCONE_TOLERANCE  5000ULL

#define AETHER_IDENTITY_DIR         ".aether"
/* No single AETHER_IDENTITY_FILE anymore — see main(): the identity path is
 * scoped per-instance (by listen port, or AETHER_IDENTITY_FILE env override)
 * so that running two node instances from the same working directory
 * doesn't silently load the same keypair for both. */
#define AETHER_HISTORY_DEPTH        64

/* -------------------------------------------------------------------------- */
/* Frame types                                                                */
/* -------------------------------------------------------------------------- */

typedef enum {
    AETHER_HELLO = 1,
    AETHER_HELLO_REPLY,
    AETHER_AUTH,
    AETHER_AUTH_OK,
    AETHER_PING,
    AETHER_PONG,
    AETHER_DATA,
    AETHER_ACK,
    AETHER_ROUTE,
    AETHER_LIGHTCONE_ADV,
    AETHER_CAUSAL_PUT,
    AETHER_HOLO_FRAGMENT,
    AETHER_AGENT_MIGRATE,
    AETHER_BYE,
    AETHER_DHT_FIND_NODE,
    AETHER_DHT_FIND_NODE_REPLY,
    AETHER_HYPER_HANDSHAKE = 100
} AetherFrameType;

/* -------------------------------------------------------------------------- */
/* Wire structures (packed, explicit endian conversion required)              */
/* -------------------------------------------------------------------------- */

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t flags;
    uint8_t  ttl;
    uint8_t  priority;
    uint64_t sequence;
    uint64_t lightcone_deadline;
    uint8_t  source[32];
    uint8_t  dest[32];
    uint8_t  causal_root[32];
    uint32_t payload_len;
} AetherFrame;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t flags;                     /* must contain AETHER_FLAG_HYPER_FRAME */
    uint64_t lightcone_deadline;
    uint8_t  lattice_ciphertext[AETHER_MLKEM_CT_SIZE];
    uint8_t  history_poly_digest[32];
    uint8_t  classical_ephemeral[32];
    uint32_t payload_len;
} AetherHyperFrame;

_Static_assert(sizeof(AetherFrame) == 130, "AetherFrame size mismatch");
_Static_assert(sizeof(AetherHyperFrame) == 4+2+2+4+8+1088+32+32+4, "AetherHyperFrame size mismatch");

/* -------------------------------------------------------------------------- */
/* Utilities                                                                  */
/* -------------------------------------------------------------------------- */

static volatile sig_atomic_t g_stop = 0;

static uint64_t aether_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint64_t aether_wall_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint64_t aether_htonll(uint64_t v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((uint64_t)htonl((uint32_t)(v & 0xffffffffULL)) << 32) |
            htonl((uint32_t)(v >> 32));
#else
    return v;
#endif
}

static uint64_t aether_ntohll(uint64_t v)
{
    return aether_htonll(v);
}

static void aether_hex(const uint8_t *in, size_t len, char *out, size_t outsz)
{
    static const char t[] = "0123456789abcdef";
    if (outsz < len * 2 + 1) {
        if (outsz) out[0] = 0;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = t[in[i] >> 4];
        out[i * 2 + 1] = t[in[i] & 0x0f];
    }
    out[len * 2] = 0;
}

static void aether_signal_handler(int s)
{
    (void)s;
    g_stop = 1;
}

/* Causal fold – BLAKE2b chain */
static void aether_causal_fold(uint8_t root[32], const uint8_t *data, size_t len)
{
    crypto_generichash_state st;
    crypto_generichash_init(&st, NULL, 0, 32);
    crypto_generichash_update(&st, root, 32);
    crypto_generichash_update(&st, data, len);
    crypto_generichash_final(&st, root, 32);
}

/* -------------------------------------------------------------------------- */
/* Identity                                                                   */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t public_key[AETHER_NODE_ID_SIZE];
    uint8_t secret_key[AETHER_SIGN_SECRET_SIZE];
    uint8_t history_root[AETHER_HASH_SIZE];
    uint8_t history[AETHER_HISTORY_DEPTH][AETHER_HASH_SIZE];
    size_t  history_len;
} AetherIdentity;

static void aether_history_fold(AetherIdentity *id, const uint8_t *event, size_t elen)
{
    aether_causal_fold(id->history_root, event, elen);
    if (id->history_len < AETHER_HISTORY_DEPTH) {
        memcpy(id->history[id->history_len++], id->history_root, AETHER_HASH_SIZE);
    } else {
        memmove(id->history, id->history + 1,
                (AETHER_HISTORY_DEPTH - 1) * AETHER_HASH_SIZE);
        memcpy(id->history[AETHER_HISTORY_DEPTH - 1], id->history_root, AETHER_HASH_SIZE);
    }
}

static int aether_open_private_dir(const char *path);
static int aether_write_all_fd(int fd, const uint8_t *data, size_t len);

static int aether_identity_parent(const char *path, char *parent, size_t parent_len,
                                  char *base, size_t base_len)
{
    if (!path || !path[0]) { errno = EINVAL; return -1; }
    size_t len = strnlen(path, PATH_MAX);
    if (len == 0 || len >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        errno = EINVAL; return -1;
    }
    if (strlen(name) >= base_len) { errno = ENAMETOOLONG; return -1; }
    memcpy(base, name, strlen(name) + 1);
    if (!slash) {
        if (snprintf(parent, parent_len, ".") >= (int)parent_len) {
            errno = ENAMETOOLONG; return -1;
        }
    } else {
        size_t plen = slash == path ? 1u : (size_t)(slash - path);
        if (plen >= parent_len) { errno = ENAMETOOLONG; return -1; }
        memcpy(parent, path, plen);
        parent[plen] = '\0';
    }
    return 0;
}

static int aether_identity_save(const AetherIdentity *id, const char *path)
{
    char parent[PATH_MAX], base[NAME_MAX + 1], temp[NAME_MAX + 32];
    if (aether_identity_parent(path, parent, sizeof(parent), base, sizeof(base)) != 0)
        return -1;
    if (mkdir(parent, 0700) < 0 && errno != EEXIST)
        return -1;
    int dfd = aether_open_private_dir(parent);
    if (dfd < 0) return -1;
    uint8_t nonce[8];
    char hex[17];
    randombytes_buf(nonce, sizeof(nonce));
    sodium_bin2hex(hex, sizeof(hex), nonce, sizeof(nonce));
    int used = snprintf(temp, sizeof(temp), ".%s.tmp-%s", base, hex);
    if (used <= 0 || (size_t)used >= sizeof(temp)) {
        close(dfd); errno = ENAMETOOLONG; return -1;
    }
    int fd = openat(dfd, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    int rc = aether_write_all_fd(fd, (const uint8_t *)id, sizeof(*id));
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    /* linkat publishes atomically without replacing an identity created by
     * another process during first-run initialization. */
    if (rc == 0 && linkat(dfd, temp, dfd, base, 0) != 0) {
        rc = -1; saved = errno;
    }
    if (unlinkat(dfd, temp, 0) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc == 0 && fsync(dfd) != 0) { rc = -1; saved = errno; }
    if (rc != 0) (void)unlinkat(dfd, temp, 0);
    if (close(dfd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) { errno = saved ? saved : EIO; return -1; }
    return 0;
}

static int aether_identity_load(AetherIdentity *id, const char *path)
{
    char parent[PATH_MAX], base[NAME_MAX + 1];
    if (aether_identity_parent(path, parent, sizeof(parent), base, sizeof(base)) != 0)
        return -1;
    int dfd = aether_open_private_dir(parent);
    if (dfd < 0) return -1;
    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(dfd);
    if (fd < 0) { errno = saved; return -1; }
    struct stat st;
    AetherIdentity candidate;
    bool valid = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                 st.st_uid == geteuid() && (st.st_mode & 0077) == 0 &&
                 st.st_size == (off_t)sizeof(candidate);
    size_t got = 0;
    while (valid && got < sizeof(candidate)) {
        ssize_t n = read(fd, (uint8_t *)&candidate + got, sizeof(candidate) - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { valid = false; break; }
        got += (size_t)n;
    }
    if (close(fd) != 0) valid = false;
    uint8_t derived[AETHER_NODE_ID_SIZE];
    if (valid && (crypto_sign_ed25519_sk_to_pk(derived, candidate.secret_key) != 0 ||
                  sodium_memcmp(derived, candidate.public_key, sizeof(derived)) != 0))
        valid = false;
    sodium_memzero(derived, sizeof(derived));
    if (!valid) { sodium_memzero(&candidate, sizeof(candidate)); errno = EPERM; return -1; }
    memcpy(id, &candidate, sizeof(*id));
    sodium_memzero(&candidate, sizeof(candidate));
    return 0;
}

static int aether_identity_init(AetherIdentity *id, const char *path)
{
    if (aether_identity_load(id, path) == 0)
        return 0;
    if (errno != ENOENT)
        return -1; /* Never replace a corrupt, unsafe, or inaccessible identity. */
    memset(id, 0, sizeof(*id));
    crypto_sign_keypair(id->public_key, id->secret_key);
    crypto_generichash(id->history_root, 32, id->public_key, AETHER_NODE_ID_SIZE, NULL, 0);
    return aether_identity_save(id, path);
}

/* -------------------------------------------------------------------------- */
/* Message ID / Seen cache                                                    */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t bytes[16];
} AetherMessageID;

static void aether_message_id_generate(AetherMessageID *id)
{
    randombytes_buf(id->bytes, sizeof(id->bytes));
}

static bool aether_message_id_equal(const AetherMessageID *a, const AetherMessageID *b)
{
    return sodium_memcmp(a->bytes, b->bytes, 16) == 0;
}

typedef struct {
    AetherMessageID id;
    uint8_t peer_id[AETHER_NODE_ID_SIZE];
    uint64_t timestamp_ms;
} AetherSeenEntry;

typedef struct {
    AetherMessageID id;
    uint8_t peer_id[AETHER_NODE_ID_SIZE];
    uint64_t created_ms;
    uint64_t next_retry_ms;
    uint64_t created_wall_ms;
    uint64_t expires_wall_ms;
    uint64_t next_retry_wall_ms;
    uint8_t retries;
    AetherFrame frame;
    uint8_t *payload;
    size_t payload_len;
    bool used;
} AetherPendingDelivery;

/* -------------------------------------------------------------------------- */
/* Session                                                                    */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t tx_key[AETHER_SESSION_KEY_SIZE];
    uint8_t rx_key[AETHER_SESSION_KEY_SIZE];
    uint8_t ratchet[AETHER_HASH_SIZE];
    uint64_t tx_sequence;
    uint64_t rx_sequence;
    bool established;
} AetherSession;

/* -------------------------------------------------------------------------- */
/* Peer                                                                       */
/* -------------------------------------------------------------------------- */

typedef enum {
    PEER_NEW = 0,
    PEER_HELLO_SENT,
    PEER_HELLO_RECEIVED,
    PEER_AUTHENTICATED,
    PEER_ESTABLISHED
} AetherPeerState;

typedef struct {
    int fd;
    char address[160];
    char advertised_address[160]; /* remote listen endpoint, retained until AUTH succeeds */
    uint8_t node_id[AETHER_NODE_ID_SIZE];
    bool identified;
    bool has_expected_node_id; /* outbound DHT dial: bind endpoint to advertised identity */
    uint8_t expected_node_id[AETHER_NODE_ID_SIZE];
    bool send_failed; /* a partial/failed frame poisons this TCP stream */
    AetherPeerState state;
    AetherSession session;

    uint8_t ephemeral_public[AETHER_EPHEMERAL_PUBLIC];
    uint8_t ephemeral_secret[AETHER_EPHEMERAL_SECRET];
    uint8_t remote_ephemeral[AETHER_EPHEMERAL_PUBLIC];
    uint8_t remote_history_root[AETHER_HASH_SIZE];
    uint8_t local_hello_history_root[AETHER_HASH_SIZE]; /* see aether_send_hello / aether_send_auth:
        n->identity.history_root advances (via aether_history_fold) after every frame send,
        including the HELLO itself — so by the time AUTH is signed, the live value has already
        moved past what was actually advertised in HELLO. Freeze it here at HELLO-send time and
        sign/verify AUTH against this instead of the live (already-mutated) identity field. */

    uint64_t last_seen_ms;
    uint64_t last_ping_ms;
    uint64_t ping_sent_ms;
    uint32_t rtt_ms;
    uint32_t predicted_rtt_ms;

    uint64_t frames_this_second;
    uint64_t rate_window_ms;

    uint8_t *rx;
    size_t rx_len;
    size_t rx_cap;
} AetherPeer;

/* -------------------------------------------------------------------------- */
/* Route / Object / Agent                                                     */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t destination[AETHER_NODE_ID_SIZE];
    uint8_t via[AETHER_NODE_ID_SIZE];
    uint32_t cost;
    uint32_t latency;
    uint32_t predicted_latency;
    uint64_t lightcone_horizon;
    uint64_t valid_from_ms;      /* contact window start (spacetime) */
    uint64_t valid_until_ms;     /* contact window end   (spacetime) */
    uint64_t last_update_ms;
    uint8_t trust;
} AetherRoute;

typedef struct {
    uint8_t content_hash[AETHER_HASH_SIZE];
    uint8_t causal_root[AETHER_HASH_SIZE];
    uint64_t lightcone_ms;
    uint8_t reconstruction_threshold;
    uint8_t capability[32];
    uint8_t *data;
    size_t length;
    uint64_t created_ms;
    uint64_t last_access_ms;
    uint32_t references;
    uint8_t fragment_count;
    uint8_t *fragments[16];
    size_t fragment_lens[16];
} AetherCausalCapsule;

typedef struct {
    uint8_t id[AETHER_HASH_SIZE];
    uint8_t owner[AETHER_NODE_ID_SIZE];
    uint8_t code_hash[AETHER_HASH_SIZE];
    uint8_t capability[32];
    uint64_t last_active_ms;
    bool mobile;
    bool active;
} AetherAgent;

/* Tracks a non-blocking outbound connect() that hasn't resolved yet. */
typedef struct {
    int fd;
    char host[128];
    char port[16];
    uint64_t started_ms;
    bool has_expected_node_id;
    uint8_t expected_node_id[AETHER_NODE_ID_SIZE];
} AetherPendingConnect;

/* -------------------------------------------------------------------------- */
/* DHT (Kademlia-style discovery)                                             */
/* -------------------------------------------------------------------------- */
/*
 * Goal: replace the static peer list as the *only* way to find peers.
 * Static peers still matter — you need at least one reachable address to
 * bootstrap from, same as any DHT — but once connected to anyone, this
 * layer lets the node discover the rest of the network from there instead
 * of needing every peer's address hardcoded.
 *
 * Design notes (deliberately scoped down from a full production Kademlia):
 *   - Key space is the existing 32-byte Ed25519 node id — already
 *     uniformly distributed and already cryptographically bound to an
 *     identity, so no separate DHT id scheme is needed.
 *   - Standard k-buckets indexed by XOR-distance bit-length, k=8.
 *   - FIND_NODE / FIND_NODE_REPLY are the only two new wire messages.
 *   - Bootstrap runs periodically (AETHER_DHT_BOOTSTRAP_MS) rather than as
 *     a blocking recursive lookup: each round, query ALPHA known contacts
 *     closest to our own id, merge whatever comes back into our buckets,
 *     and opportunistically async-connect to newly-discovered contacts we
 *     don't already have a live peer connection to. This fits the existing
 *     single-threaded poll loop far more naturally than a classic
 *     synchronous "recurse until converged" lookup would.
 *   - Known simplification vs. textbook Kademlia: bucket eviction on a full
 *     bucket replaces the least-recently-seen entry outright, rather than
 *     first pinging it and only evicting on no response. Good enough for a
 *     first working version; worth hardening once this is under real
 *     network churn.
 *   - Not addressed here: Sybil resistance. Anyone can mint a fresh Ed25519
 *     keypair for near-zero cost and flood buckets near a target id — a
 *     real concern for a public DHT, deliberately out of scope for this
 *     pass (would need proof-of-work identities, stake, or a web-of-trust
 *     layer on top).
 */

typedef struct {
    uint8_t node_id[AETHER_NODE_ID_SIZE];
    char address[160];      /* "host:port", same format as AetherPeer.address */
    bool authenticated_endpoint; /* set only after the peer proves its identity */
    bool dial_inflight;
    uint8_t dial_failures;
    uint64_t next_dial_ms;
    uint64_t next_dial_wall_ms;
    uint64_t last_seen_ms;
} AetherDHTContact;

typedef struct {
    AetherDHTContact contacts[AETHER_DHT_K];
    size_t count;
} AetherDHTBucket;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint8_t node_id[AETHER_NODE_ID_SIZE];
    char address[160];
    uint8_t digest[AETHER_HASH_SIZE];
} AetherEndpointRecordV1;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint8_t node_id[AETHER_NODE_ID_SIZE];
    char address[160];
    uint8_t dial_failures;
    uint8_t reserved2[7];
    uint64_t next_dial_wall_ms;
    uint8_t digest[AETHER_HASH_SIZE];
} AetherEndpointRecord;



/* -------------------------------------------------------------------------- */
/* Node                                                                       */
/* -------------------------------------------------------------------------- */

typedef struct {
    AetherIdentity identity;
    int listen_fd;
    uint16_t listen_port; /* our own listening port, advertised in HELLO so peers we
                            * *accepted* (not dialed) can still be dialed back by others —
                            * the inbound connection's source port is ephemeral and useless
                            * for that. */
    atomic_bool running;
    uint64_t sequence;
    uint64_t started_ms;

    AetherPeer peers[AETHER_MAX_PEERS];
    size_t peer_count;

    /* Outbound TCP connects in progress (non-blocking connect() started but
     * not yet resolved to established/failed). Runtime "connect" commands
     * land here instead of blocking the whole node's poll loop — see
     * aether_connect_peer_async(). Startup peers still use the simple
     * blocking path since nothing else needs servicing at that point. */
    AetherPendingConnect pending_connects[AETHER_MAX_PEERS];
    size_t pending_connect_count;

    AetherRoute routes[AETHER_MAX_ROUTES];
    size_t route_count;

    AetherSeenEntry seen[AETHER_MAX_SEEN];
    size_t seen_count;
    size_t seen_cursor;

    AetherPendingDelivery pending_deliveries[AETHER_MAX_PENDING_DELIVERIES];
    size_t pending_delivery_count;
    size_t pending_delivery_bytes;
    char delivery_dir[256];
    char inbox_dir[256];
    char endpoint_dir[256];
    bool endpoint_loading;
    uint64_t deliveries_retried;
    uint64_t deliveries_acked;
    uint64_t deliveries_expired;
    uint64_t deliveries_unmatched_acks;

    AetherCausalCapsule objects[AETHER_MAX_OBJECTS];
    size_t object_count;

    AetherAgent agents[AETHER_MAX_AGENTS];
    size_t agent_count;

    AetherDHTBucket dht_buckets[AETHER_DHT_BUCKETS];
    uint64_t dht_last_bootstrap_ms;
    uint64_t dht_last_reconnect_ms;

    uint64_t frames_rx;
    uint64_t frames_tx;
    uint64_t frames_forwarded;
    uint64_t frames_dropped;
    uint64_t bytes_rx;
    uint64_t bytes_tx;
    uint64_t last_route_gossip_ms;
} AetherNode;

static int aether_write_all_fd(int fd, const uint8_t *data, size_t len);
static void aether_journal_cleanup_temps(DIR *dir);
static void aether_dht_insert(AetherNode *n,
                              const uint8_t node_id[AETHER_NODE_ID_SIZE],
                              const char *address, bool authenticated_endpoint);
/* Walk every path component with O_NOFOLLOW. Checking only the final
 * directory with lstat() leaves ancestor symlinks and replacement races. */
static int aether_open_private_dir(const char *path)
{
    if (!path || !path[0]) { errno = EINVAL; return -1; }
    size_t len = strnlen(path, PATH_MAX);
    if (len == 0 || len >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    char copy[PATH_MAX];
    memcpy(copy, path, len + 1);
    int fd = open(path[0] == '/' ? "/" : ".",
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    char *save = NULL;
    for (char *part = strtok_r(copy, "/", &save); part;
         part = strtok_r(NULL, "/", &save)) {
        if (strcmp(part, ".") == 0) continue;
        if (strcmp(part, "..") == 0) {
            close(fd); errno = EPERM; return -1;
        }
        int next = openat(fd, part,
                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) { int saved = errno; close(fd); errno = saved; return -1; }
        close(fd);
        fd = next;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd); errno = saved; return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        close(fd); errno = EPERM; return -1;
    }
    return fd;
}

static int aether_endpoint_store(AetherNode *n,
                                 const uint8_t node_id[AETHER_NODE_ID_SIZE],
                                 const char *address, uint8_t dial_failures,
                                 uint64_t next_dial_wall_ms);
static int aether_endpoint_load(AetherNode *n);
static void aether_dht_note_dial_failure(AetherNode *n,
                                          const uint8_t node_id[AETHER_NODE_ID_SIZE]);
static void aether_dht_note_authenticated(AetherNode *n,
                                           const uint8_t node_id[AETHER_NODE_ID_SIZE]);

/* Forward declaration: defined later (near aether_connect_peer), but the
 * DHT bootstrap round (defined earlier in the file, alongside other
 * peer-management logic) needs to call it to opportunistically dial newly
 * discovered contacts. */
static int aether_connect_peer_async(AetherNode *n, const char *host, const char *port);
static int aether_connect_peer_expected_async(AetherNode *n, const char *host,
                                               const char *port,
                                               const uint8_t expected_id[AETHER_NODE_ID_SIZE]);

/* -------------------------------------------------------------------------- */
/* Socket helpers                                                             */
/* -------------------------------------------------------------------------- */

static int aether_set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int aether_send_all(int fd, const uint8_t *data, size_t length)
{
    const uint64_t deadline = aether_now_ms() + AETHER_SEND_TIMEOUT_MS;
    while (length) {
        ssize_t sent = send(fd, data, length, MSG_NOSIGNAL);
        if (sent > 0) {
            data += sent;
            length -= (size_t)sent;
            continue;
        }
        if (sent == 0)
            return -1;
        if (errno == EINTR)
            continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return -1;

        uint64_t now = aether_now_ms();
        if (now >= deadline) {
            errno = ETIMEDOUT;
            return -1;
        }
        int remaining = (int)(deadline - now);
        struct pollfd waitfd = {.fd = fd, .events = POLLOUT};
        int ready;
        do {
            ready = poll(&waitfd, 1, remaining);
        } while (ready < 0 && errno == EINTR);
        if (ready == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (ready < 0)
            return -1;
        if (waitfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            errno = EPIPE;
            return -1;
        }
    }
    return 0;
}

static bool aether_peer_rate_allowed(AetherPeer *p)
{
    uint64_t now = aether_now_ms();
    if (now - p->rate_window_ms >= 1000) {
        p->rate_window_ms = now;
        p->frames_this_second = 0;
    }
    if (p->frames_this_second >= AETHER_RATE_LIMIT)
        return false;
    p->frames_this_second++;
    return true;
}

/* -------------------------------------------------------------------------- */
/* Routing                                                                    */
/* -------------------------------------------------------------------------- */

static void aether_route_update(AetherNode *n,
                                const uint8_t dest[AETHER_NODE_ID_SIZE],
                                const uint8_t via[AETHER_NODE_ID_SIZE],
                                uint32_t cost, uint32_t latency,
                                uint32_t pred, uint64_t horizon, uint8_t trust,
                                uint64_t valid_from, uint64_t valid_until)
{
    if (sodium_memcmp(dest, n->identity.public_key, AETHER_NODE_ID_SIZE) == 0)
        return;

    uint64_t now = aether_now_ms();
    uint64_t wall = aether_wall_ms();
    if (valid_from == 0)
        valid_from = wall;
    if (valid_until == 0)
        valid_until = horizon ? horizon : (wall + AETHER_ROUTE_TIMEOUT_MS);

    for (size_t i = 0; i < n->route_count; i++) {
        AetherRoute *r = &n->routes[i];
        if (sodium_memcmp(r->destination, dest, AETHER_NODE_ID_SIZE) == 0 &&
            sodium_memcmp(r->via, via, AETHER_NODE_ID_SIZE) == 0) {
            /* update same via – keep best predicted arrival window */
            if (cost < r->cost || pred < r->predicted_latency ||
                now - r->last_update_ms > AETHER_ROUTE_TIMEOUT_MS / 2) {
                r->cost = cost;
                r->latency = latency;
                r->predicted_latency = pred;
                r->lightcone_horizon = horizon;
                r->valid_from_ms = valid_from;
                r->valid_until_ms = valid_until;
                r->trust = trust;
                r->last_update_ms = now;
            }
            return;
        }
        if (sodium_memcmp(r->destination, dest, AETHER_NODE_ID_SIZE) == 0) {
            /* different via – keep if better earliest arrival */
            uint64_t old_arr = wall + r->predicted_latency;
            uint64_t new_arr = wall + pred;
            if (new_arr < old_arr || trust > r->trust) {
                memcpy(r->via, via, AETHER_NODE_ID_SIZE);
                r->cost = cost;
                r->latency = latency;
                r->predicted_latency = pred;
                r->lightcone_horizon = horizon;
                r->valid_from_ms = valid_from;
                r->valid_until_ms = valid_until;
                r->trust = trust;
                r->last_update_ms = now;
            }
            return;
        }
    }
    if (n->route_count >= AETHER_MAX_ROUTES)
        return;
    AetherRoute *r = &n->routes[n->route_count++];
    memcpy(r->destination, dest, AETHER_NODE_ID_SIZE);
    memcpy(r->via, via, AETHER_NODE_ID_SIZE);
    r->cost = cost;
    r->latency = latency;
    r->predicted_latency = pred;
    r->lightcone_horizon = horizon;
    r->valid_from_ms = valid_from;
    r->valid_until_ms = valid_until;
    r->trust = trust;
    r->last_update_ms = now;
}

/* -------------------------------------------------------------------------- */
/* DHT: bucket index, insert, closest-N query                                 */
/* -------------------------------------------------------------------------- */

/* Bucket index = position of the highest differing bit between a and b
 * (standard Kademlia XOR-metric bucketing: closer ids share more leading
 * bits and land in higher-numbered buckets). */
static size_t aether_dht_bucket_index(const uint8_t a[AETHER_NODE_ID_SIZE],
                                       const uint8_t b[AETHER_NODE_ID_SIZE])
{
    for (size_t i = 0; i < AETHER_NODE_ID_SIZE; i++) {
        uint8_t x = a[i] ^ b[i];
        if (x == 0)
            continue;
        size_t bit = 0;
        while (!(x & 0x80)) { x = (uint8_t)(x << 1); bit++; }
        return i * 8 + bit;
    }
    return AETHER_DHT_BUCKETS - 1; /* identical ids — shouldn't happen (we never insert ourselves) */
}

/* XOR-distance comparison for sorting candidates by closeness to target.
 * Returns <0 if id_a is closer to target than id_b, 0 if equal, >0 otherwise. */
static int aether_dht_distance_cmp(const uint8_t id_a[AETHER_NODE_ID_SIZE],
                                    const uint8_t id_b[AETHER_NODE_ID_SIZE],
                                    const uint8_t target[AETHER_NODE_ID_SIZE])
{
    for (size_t i = 0; i < AETHER_NODE_ID_SIZE; i++) {
        uint8_t da = id_a[i] ^ target[i];
        uint8_t db = id_b[i] ^ target[i];
        if (da != db)
            return (int)da - (int)db;
    }
    return 0;
}

static bool aether_endpoint_address_valid(const char *address)
{
    if (!address) return false;
    size_t len = strnlen(address, 160);
    if (len == 0 || len >= 160) return false;
    const char *colon = strrchr(address, ':');
    if (!colon || colon == address || !colon[1]) return false;
    unsigned long port = 0;
    for (const unsigned char *p = (const unsigned char *)colon + 1; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        port = port * 10 + (unsigned long)(*p - '0');
        if (port > 65535) return false;
    }
    if (port == 0) return false;
    for (const unsigned char *p = (const unsigned char *)address; p < (const unsigned char *)colon; p++) {
        if (*p <= 0x20 || *p >= 0x7f || *p == '/' || *p == '\\') return false;
    }
    return true;
}

static int aether_endpoint_path(AetherNode *n,
                                const uint8_t node_id[AETHER_NODE_ID_SIZE],
                                char *out, size_t out_len)
{
    char hex[AETHER_NODE_ID_SIZE * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), node_id, AETHER_NODE_ID_SIZE);
    int used = snprintf(out, out_len, "%s/%s.endpoint", n->endpoint_dir, hex);
    return used > 0 && (size_t)used < out_len ? 0 : -1;
}

static int aether_endpoint_store(AetherNode *n,
                                 const uint8_t node_id[AETHER_NODE_ID_SIZE],
                                 const char *address, uint8_t dial_failures,
                                 uint64_t next_dial_wall_ms)
{
    if (!n->endpoint_dir[0] || !aether_endpoint_address_valid(address)) {
        errno = EINVAL;
        return -1;
    }
    int dfd = aether_open_private_dir(n->endpoint_dir);
    if (dfd < 0) return -1;
    char full_path[512], name[AETHER_NODE_ID_SIZE * 2 + 10];
    char temp[AETHER_NODE_ID_SIZE * 2 + 32], suffix[17];
    if (aether_endpoint_path(n, node_id, full_path, sizeof(full_path)) != 0) {
        close(dfd); errno = ENAMETOOLONG; return -1;
    }
    const char *base = strrchr(full_path, '/');
    base = base ? base + 1 : full_path;
    int used = snprintf(name, sizeof(name), "%s", base);
    if (used <= 0 || (size_t)used >= sizeof(name)) {
        close(dfd); errno = ENAMETOOLONG; return -1;
    }
    AetherEndpointRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = AETHER_ENDPOINT_MAGIC;
    rec.version = AETHER_ENDPOINT_VERSION;
    memcpy(rec.node_id, node_id, sizeof(rec.node_id));
    snprintf(rec.address, sizeof(rec.address), "%s", address);
    rec.dial_failures = dial_failures;
    rec.next_dial_wall_ms = next_dial_wall_ms;
    crypto_generichash(rec.digest, sizeof(rec.digest),
                       (const uint8_t *)&rec, offsetof(AetherEndpointRecord, digest),
                       NULL, 0);
    uint8_t nonce[8];
    randombytes_buf(nonce, sizeof(nonce));
    sodium_bin2hex(suffix, sizeof(suffix), nonce, sizeof(nonce));
    used = snprintf(temp, sizeof(temp), "%s.tmp-%s", name, suffix);
    if (used <= 0 || (size_t)used >= sizeof(temp)) {
        close(dfd); errno = ENAMETOOLONG; return -1;
    }
    int fd = openat(dfd, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    int rc = aether_write_all_fd(fd, (const uint8_t *)&rec, sizeof(rec));
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc == 0 && renameat(dfd, temp, dfd, name) != 0) {
        rc = -1; saved = errno;
    }
    if (rc == 0 && fsync(dfd) != 0) { rc = -1; saved = errno; }
    if (rc != 0) (void)unlinkat(dfd, temp, 0);
    if (close(dfd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) { errno = saved ? saved : EIO; return -1; }
    return 0;
}

static int aether_endpoint_load(AetherNode *n)
{
    int dfd = aether_open_private_dir(n->endpoint_dir);
    if (dfd < 0) return errno == ENOENT ? 0 : -1;
    int scanfd = dup(dfd);
    if (scanfd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    DIR *dir = fdopendir(scanfd);
    if (!dir) { int saved = errno; close(scanfd); close(dfd); errno = saved; return -1; }
    struct dirent *ent;
    size_t scanned = 0;
    size_t loaded = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (++scanned > AETHER_DHT_BUCKETS * AETHER_DHT_K * 4u) {
            closedir(dir); close(dfd); errno = E2BIG; return -1;
        }
        size_t name_len = strlen(ent->d_name);
        if (name_len != AETHER_NODE_ID_SIZE * 2 + sizeof(".endpoint") - 1 ||
            strcmp(ent->d_name + AETHER_NODE_ID_SIZE * 2, ".endpoint") != 0)
            continue;
        uint8_t filename_id[AETHER_NODE_ID_SIZE];
        if (sodium_hex2bin(filename_id, sizeof(filename_id), ent->d_name,
                           AETHER_NODE_ID_SIZE * 2, NULL, NULL, NULL) != 0)
            continue;
        int fd = openat(dfd, ent->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        AetherEndpointRecord rec;
        AetherEndpointRecordV1 legacy;
        memset(&rec, 0, sizeof(rec));
        struct stat st;
        uint32_t magic = 0;
        uint16_t version = 0;
        bool legacy_format = false;
        bool valid = read(fd, &magic, sizeof(magic)) == (ssize_t)sizeof(magic) &&
                     read(fd, &version, sizeof(version)) == (ssize_t)sizeof(version) &&
                     lseek(fd, 0, SEEK_SET) >= 0 && fstat(fd, &st) == 0 &&
                     S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                     (st.st_mode & 0077) == 0 && magic == AETHER_ENDPOINT_MAGIC;
        if (valid && version == AETHER_ENDPOINT_VERSION) {
            valid = st.st_size == (off_t)sizeof(rec) &&
                    read(fd, &rec, sizeof(rec)) == (ssize_t)sizeof(rec);
        } else if (valid && version == AETHER_ENDPOINT_VERSION_LEGACY) {
            legacy_format = true;
            valid = st.st_size == (off_t)sizeof(legacy) &&
                    read(fd, &legacy, sizeof(legacy)) == (ssize_t)sizeof(legacy);
            if (valid) {
                rec.magic = legacy.magic;
                rec.version = AETHER_ENDPOINT_VERSION;
                memcpy(rec.node_id, legacy.node_id, sizeof(rec.node_id));
                memcpy(rec.address, legacy.address, sizeof(rec.address));
                memcpy(rec.digest, legacy.digest, sizeof(rec.digest));
            }
        } else valid = false;
        if (valid) {
            valid = rec.magic == AETHER_ENDPOINT_MAGIC &&
                    rec.version == AETHER_ENDPOINT_VERSION &&
                    sodium_memcmp(rec.node_id, filename_id, sizeof(filename_id)) == 0 &&
                    sodium_memcmp(rec.node_id, n->identity.public_key, AETHER_NODE_ID_SIZE) != 0 &&
                    memchr(rec.address, '\0', sizeof(rec.address)) != NULL &&
                    aether_endpoint_address_valid(rec.address);
        }
        uint8_t digest[AETHER_HASH_SIZE];
        if (valid) {
            if (legacy_format)
                crypto_generichash(digest, sizeof(digest), (const uint8_t *)&legacy,
                                   offsetof(AetherEndpointRecordV1, digest), NULL, 0);
            else
                crypto_generichash(digest, sizeof(digest), (const uint8_t *)&rec,
                                   offsetof(AetherEndpointRecord, digest), NULL, 0);
            valid = sodium_memcmp(digest, rec.digest, sizeof(digest)) == 0;
        }
        close(fd);
        if (valid) {
            if (++loaded > AETHER_DHT_BUCKETS * AETHER_DHT_K) {
                closedir(dir); close(dfd); errno = E2BIG; return -1;
            }
            bool was_loading = n->endpoint_loading;
            n->endpoint_loading = true;
            aether_dht_insert(n, rec.node_id, rec.address, true);
            n->endpoint_loading = was_loading;
            size_t bucket = aether_dht_bucket_index(n->identity.public_key, rec.node_id);
            for (size_t ci = 0; ci < n->dht_buckets[bucket].count; ci++) {
                AetherDHTContact *contact = &n->dht_buckets[bucket].contacts[ci];
                if (sodium_memcmp(contact->node_id, rec.node_id, AETHER_NODE_ID_SIZE) != 0)
                    continue;
                uint8_t persisted_failures = legacy_format ? 0 : rec.dial_failures;
                uint64_t persisted_deadline = 0;
                if (!legacy_format) {
                    uint64_t wall_now = aether_wall_ms();
                    if (rec.next_dial_wall_ms >= wall_now &&
                        rec.next_dial_wall_ms - wall_now <= 300000ULL) {
                        persisted_deadline = rec.next_dial_wall_ms;
                        contact->next_dial_ms = aether_now_ms() +
                            (rec.next_dial_wall_ms - wall_now);
                    } else if (rec.next_dial_wall_ms != 0) {
                        /* Expired or implausibly distant deadlines are cleared.
                         * The latter also bounds behavior after wall-clock rollback. */
                        persisted_failures = 0;
                    }
                }
                contact->dial_failures = persisted_failures;
                contact->next_dial_wall_ms = persisted_deadline;
                if (aether_endpoint_store(n, contact->node_id, contact->address,
                                          persisted_failures, persisted_deadline) != 0)
                    fprintf(stderr, "[dht] endpoint recovery persistence failed: %s\\n",
                            strerror(errno));
                break;
            }
        }
    }
    closedir(dir);
    close(dfd);
    return 0;
}

static void aether_dht_insert(AetherNode *n, const uint8_t node_id[AETHER_NODE_ID_SIZE],
                               const char *address, bool authenticated_endpoint)
{
    if (sodium_memcmp(node_id, n->identity.public_key, AETHER_NODE_ID_SIZE) == 0)
        return; /* never store ourselves */

    size_t idx = aether_dht_bucket_index(n->identity.public_key, node_id);
    AetherDHTBucket *b = &n->dht_buckets[idx];
    uint64_t now = aether_now_ms();

    for (size_t i = 0; i < b->count; i++) {
        if (sodium_memcmp(b->contacts[i].node_id, node_id, AETHER_NODE_ID_SIZE) == 0) {
            /* Unauthenticated DHT gossip may refresh discovery metadata,
             * but must never overwrite an endpoint learned from a peer that
             * completed the identity-signature handshake. */
            if (address && address[0] &&
                (authenticated_endpoint || !b->contacts[i].authenticated_endpoint)) {
                snprintf(b->contacts[i].address, sizeof(b->contacts[i].address), "%s", address);
                if (authenticated_endpoint) {
                    b->contacts[i].authenticated_endpoint = true;
                    b->contacts[i].dial_inflight = false;
                    b->contacts[i].dial_failures = 0;
                    b->contacts[i].next_dial_ms = 0;
                    b->contacts[i].next_dial_wall_ms = 0;
                    if (!n->endpoint_loading &&
                        aether_endpoint_store(n, node_id, address, 0, 0) != 0)
                        fprintf(stderr, "[dht] endpoint persistence failed: %s\n", strerror(errno));
                }
            }
            b->contacts[i].last_seen_ms = now;
            return;
        }
    }

    AetherDHTContact *c;
    if (b->count < AETHER_DHT_K) {
        c = &b->contacts[b->count++];
    } else {
        /* Bucket full: evict least-recently-seen. A textbook Kademlia
         * implementation pings that contact first and only evicts if it
         * fails to respond (protects long-lived good contacts from being
         * displaced by a burst of new, possibly Sybil, ones). Simplified
         * here — see design note above the DHT section. */
        size_t oldest = 0;
        for (size_t i = 1; i < b->count; i++)
            if (b->contacts[i].last_seen_ms < b->contacts[oldest].last_seen_ms)
                oldest = i;
        c = &b->contacts[oldest];
    }
    memcpy(c->node_id, node_id, AETHER_NODE_ID_SIZE);
    snprintf(c->address, sizeof(c->address), "%s", address ? address : "");
    c->authenticated_endpoint = authenticated_endpoint;
    c->last_seen_ms = now;
    if (authenticated_endpoint) {
        c->dial_inflight = false;
        c->dial_failures = 0;
        c->next_dial_ms = 0;
        c->next_dial_wall_ms = 0;
    }
    if (authenticated_endpoint && address && address[0] && !n->endpoint_loading &&
        aether_endpoint_store(n, node_id, address, 0, 0) != 0)
        fprintf(stderr, "[dht] endpoint persistence failed: %s\n", strerror(errno));
}

/* Collects up to max_out contacts closest to target across all buckets,
 * sorted nearest-first. Returns the number written to out. */
static size_t aether_dht_closest(AetherNode *n, const uint8_t target[AETHER_NODE_ID_SIZE],
                                  AetherDHTContact *out, size_t max_out)
{
    size_t count = 0;
    for (size_t bi = 0; bi < AETHER_DHT_BUCKETS; bi++) {
        AetherDHTBucket *b = &n->dht_buckets[bi];
        for (size_t ci = 0; ci < b->count; ci++) {
            AetherDHTContact *cand = &b->contacts[ci];
            if (count < max_out) {
                out[count] = *cand;
                size_t k = count++;
                while (k > 0 && aether_dht_distance_cmp(out[k].node_id, out[k - 1].node_id, target) < 0) {
                    AetherDHTContact tmp = out[k]; out[k] = out[k - 1]; out[k - 1] = tmp; k--;
                }
            } else if (aether_dht_distance_cmp(cand->node_id, out[max_out - 1].node_id, target) < 0) {
                out[max_out - 1] = *cand;
                size_t k = max_out - 1;
                while (k > 0 && aether_dht_distance_cmp(out[k].node_id, out[k - 1].node_id, target) < 0) {
                    AetherDHTContact tmp = out[k]; out[k] = out[k - 1]; out[k - 1] = tmp; k--;
                }
            }
        }
    }
    return count;
}

/* Splits "host:port" (as produced by aether_node_add_peer via getnameinfo)
 * back into separate host/port strings. Known limitation: uses the last
 * colon as the separator, which is ambiguous for bare (unbracketed) IPv6
 * addresses — a pre-existing format choice in this codebase, not
 * introduced here. Fine for the common IPv4/hostname case; would need
 * proper "[ipv6]:port" bracketing to be correct for IPv6 peers. */
static void aether_split_host_port(const char *combined, char *host, size_t hostlen,
                                    char *port, size_t portlen)
{
    const char *colon = strrchr(combined, ':');
    if (!colon) {
        snprintf(host, hostlen, "%s", combined);
        snprintf(port, portlen, "0");
        return;
    }
    size_t hlen = (size_t)(colon - combined);
    if (hlen >= hostlen)
        hlen = hostlen - 1;
    memcpy(host, combined, hlen);
    host[hlen] = '\0';
    snprintf(port, portlen, "%s", colon + 1);
}

/* Builds the address other nodes should use to dial this peer back.
 * The connection's own source address always has the right *host*, but for
 * a peer we accepted (not one we dialed), the port in that address is an
 * ephemeral outbound port on their side — not their listener. If they told
 * us their real listen_port in HELLO, use host+listen_port instead; else
 * fall back to the raw connection address (best effort — e.g. talking to
 * an older peer that hasn't sent one). */
static void aether_dht_dial_address(const char *conn_address, uint16_t listen_port,
                                     char *out, size_t out_len)
{
    if (!listen_port) {
        snprintf(out, out_len, "%s", conn_address);
        return;
    }
    char host[128], port[16];
    aether_split_host_port(conn_address, host, sizeof(host), port, sizeof(port));
    snprintf(out, out_len, "%s:%u", host, (unsigned)listen_port);
}

/*
 * Spacetime route lookup (CGR-lite):
 * Choose the via that yields the earliest projected arrival while
 * still satisfying the message light-cone deadline and the contact window.
 */
static AetherPeer *aether_route_lookup(AetherNode *n,
                                       const uint8_t dest[AETHER_NODE_ID_SIZE],
                                       uint64_t msg_deadline_ms)
{
    uint64_t now_mono = aether_now_ms();
    uint64_t now_wall = aether_wall_ms();
    AetherRoute *best = NULL;
    uint64_t best_arrival = UINT64_MAX;

    for (size_t i = 0; i < n->route_count; i++) {
        AetherRoute *r = &n->routes[i];
        if (now_mono - r->last_update_ms > AETHER_ROUTE_TIMEOUT_MS)
            continue;
        if (sodium_memcmp(r->destination, dest, AETHER_NODE_ID_SIZE) != 0)
            continue;

        /* contact window must cover projected transmission */
        if (now_wall < r->valid_from_ms)
            continue;
        if (r->valid_until_ms && now_wall > r->valid_until_ms)
            continue;

        uint64_t arrival = now_wall + (uint64_t)r->predicted_latency;
        if (r->valid_until_ms && arrival > r->valid_until_ms)
            continue;
        if (msg_deadline_ms && arrival > msg_deadline_ms + AETHER_LIGHTCONE_TOLERANCE)
            continue;
        if (r->lightcone_horizon && arrival > r->lightcone_horizon)
            continue;

        if (arrival < best_arrival ||
            (arrival == best_arrival && best && r->trust > best->trust)) {
            best_arrival = arrival;
            best = r;
        }
    }
    if (!best)
        return NULL;
    for (size_t i = 0; i < n->peer_count; i++) {
        AetherPeer *p = &n->peers[i];
        if (p->identified &&
            sodium_memcmp(p->node_id, best->via, AETHER_NODE_ID_SIZE) == 0)
            return p;
    }
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* Seen / Objects / Agents                                                    */
/* -------------------------------------------------------------------------- */

static bool aether_seen_before(AetherNode *n, const AetherMessageID *id,
                               const uint8_t peer_id[AETHER_NODE_ID_SIZE])
{
    for (size_t i = 0; i < n->seen_count; i++)
        if (aether_message_id_equal(&n->seen[i].id, id) &&
            sodium_memcmp(n->seen[i].peer_id, peer_id, AETHER_NODE_ID_SIZE) == 0)
            return true;

    uint64_t now = aether_now_ms();
    if (n->seen_count < AETHER_MAX_SEEN) {
        n->seen[n->seen_count].id = *id;
        memcpy(n->seen[n->seen_count].peer_id, peer_id, AETHER_NODE_ID_SIZE);
        n->seen[n->seen_count].timestamp_ms = now;
        n->seen_count++;
    } else {
        n->seen[n->seen_cursor].id = *id;
        memcpy(n->seen[n->seen_cursor].peer_id, peer_id, AETHER_NODE_ID_SIZE);
        n->seen[n->seen_cursor].timestamp_ms = now;
        n->seen_cursor = (n->seen_cursor + 1) % AETHER_MAX_SEEN;
    }
    return false;
}

#define AETHER_JOURNAL_MAGIC 0x4158444au
#define AETHER_JOURNAL_VERSION 2u
#define AETHER_JOURNAL_VERSION_LEGACY 1u

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint8_t peer_id[AETHER_NODE_ID_SIZE];
    AetherFrame frame;
    uint32_t payload_len;
    uint64_t created_wall_ms;
    uint64_t expires_wall_ms;
    uint64_t next_retry_wall_ms;
    uint8_t retries;
    uint8_t reserved2[7];
    uint8_t digest[AETHER_HASH_SIZE];
} AetherJournalRecord;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint8_t peer_id[AETHER_NODE_ID_SIZE];
    AetherFrame frame;
    uint32_t payload_len;
    uint8_t digest[AETHER_HASH_SIZE];
} AetherJournalRecordV1;

static int aether_write_all_fd(int fd, const uint8_t *data, size_t len);

#define AETHER_INBOX_MAGIC 0x41584942u /* AXIB */
#define AETHER_INBOX_VERSION 1u

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint8_t sender[AETHER_NODE_ID_SIZE];
    uint8_t message_id[16];
    uint32_t payload_len;
    uint8_t digest[AETHER_HASH_SIZE];
} AetherInboxRecord;

static int aether_inbox_path(const AetherNode *n,
                             const uint8_t sender[AETHER_NODE_ID_SIZE],
                             const AetherMessageID *id, char *out, size_t cap)
{
    char peer_hex[AETHER_NODE_ID_SIZE * 2 + 1], id_hex[33];
    aether_hex(sender, AETHER_NODE_ID_SIZE, peer_hex, sizeof(peer_hex));
    aether_hex(id->bytes, sizeof(id->bytes), id_hex, sizeof(id_hex));
    int used = snprintf(out, cap, "%s/%s-%s.inbox", n->inbox_dir, peer_hex, id_hex);
    if (used < 0 || (size_t)used >= cap) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

static int aether_inbox_validate_fd(int fd, const uint8_t sender[AETHER_NODE_ID_SIZE],
                                    const AetherMessageID *id,
                                    const uint8_t *expected_payload, uint32_t expected_len)
{
    AetherInboxRecord rec;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_size < (off_t)sizeof(rec)) {
        errno = EPERM;
        return -1;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) return -1;
    size_t got = 0;
    while (got < sizeof(rec)) {
        ssize_t nr = read(fd, (uint8_t *)&rec + got, sizeof(rec) - got);
        if (nr > 0) { got += (size_t)nr; continue; }
        if (nr < 0 && errno == EINTR) continue;
        errno = EIO; return -1;
    }
    if (rec.magic != AETHER_INBOX_MAGIC || rec.version != AETHER_INBOX_VERSION ||
        rec.payload_len > AETHER_DELIVERY_MAX_PAYLOAD ||
        rec.payload_len != expected_len ||
        st.st_size != (off_t)(sizeof(rec) + rec.payload_len) ||
        sodium_memcmp(rec.sender, sender, AETHER_NODE_ID_SIZE) != 0 ||
        sodium_memcmp(rec.message_id, id->bytes, sizeof(id->bytes)) != 0) {
        errno = EIO; return -1;
    }
    uint8_t *payload = malloc(rec.payload_len ? rec.payload_len : 1);
    if (!payload) return -1;
    got = 0;
    while (got < rec.payload_len) {
        ssize_t nr = read(fd, payload + got, rec.payload_len - got);
        if (nr > 0) { got += (size_t)nr; continue; }
        if (nr < 0 && errno == EINTR) continue;
        sodium_memzero(payload, rec.payload_len); free(payload); errno = EIO; return -1;
    }
    uint8_t digest[AETHER_HASH_SIZE];
    crypto_generichash(digest, sizeof(digest), payload, rec.payload_len, NULL, 0);
    int valid = sodium_memcmp(digest, rec.digest, sizeof(digest)) == 0 &&
                (expected_len == 0 ||
                 sodium_memcmp(payload, expected_payload, expected_len) == 0);
    sodium_memzero(payload, rec.payload_len); free(payload);
    sodium_memzero(digest, sizeof(digest));
    if (!valid) { errno = EIO; return -1; }
    return 0;
}

/* Returns 0 for a newly committed inbox event, 1 for a durable duplicate,
 * and -1 on storage/validation failure. The caller must ACK only after 0/1. */
static int aether_inbox_commit(AetherNode *n,
                               const uint8_t sender[AETHER_NODE_ID_SIZE],
                               const AetherMessageID *id,
                               const uint8_t *payload, uint32_t payload_len)
{
    if (payload_len > AETHER_DELIVERY_MAX_PAYLOAD) { errno = EMSGSIZE; return -1; }
    char path[640], temp[NAME_MAX + 48];
    if (aether_inbox_path(n, sender, id, path, sizeof(path)) != 0) return -1;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    int dfd = aether_open_private_dir(n->inbox_dir);
    if (dfd < 0) return -1;
    int existing = openat(dfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (existing >= 0) {
        int valid = aether_inbox_validate_fd(existing, sender, id, payload, payload_len);
        int saved = errno;
        close(existing);
        close(dfd);
        if (valid != 0) { errno = saved; return -1; }
        return 1;
    }
    if (errno != ENOENT) { int saved = errno; close(dfd); errno = saved; return -1; }

    AetherInboxRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = AETHER_INBOX_MAGIC;
    rec.version = AETHER_INBOX_VERSION;
    memcpy(rec.sender, sender, AETHER_NODE_ID_SIZE);
    memcpy(rec.message_id, id->bytes, sizeof(id->bytes));
    rec.payload_len = payload_len;
    crypto_generichash(rec.digest, sizeof(rec.digest), payload, payload_len, NULL, 0);

    uint8_t nonce[8];
    randombytes_buf(nonce, sizeof(nonce));
    char suffix[17];
    aether_hex(nonce, sizeof(nonce), suffix, sizeof(suffix));
    int used = snprintf(temp, sizeof(temp), ".%s.%s.tmp", base, suffix);
    if (used < 0 || (size_t)used >= sizeof(temp)) {
        close(dfd); errno = ENAMETOOLONG; return -1;
    }
    int fd = openat(dfd, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    int rc = aether_write_all_fd(fd, (const uint8_t *)&rec, sizeof(rec));
    if (rc == 0 && payload_len) rc = aether_write_all_fd(fd, payload, payload_len);
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    /* No-replace publication prevents concurrent duplicate deliveries from
     * replacing an already committed inbox event. */
    if (rc == 0 && linkat(dfd, temp, dfd, base, 0) != 0) {
        rc = -1; saved = errno;
    }
    if (unlinkat(dfd, temp, 0) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc == 0 && fsync(dfd) != 0) { rc = -1; saved = errno; }
    if (rc != 0) (void)unlinkat(dfd, temp, 0);
    if (close(dfd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) { errno = saved ? saved : EIO; return -1; }
    return 0;
}

static int aether_write_all_fd(int fd, const uint8_t *data, size_t len)
{
    while (len) {
        ssize_t n = write(fd, data, len);
        if (n > 0) { data += n; len -= (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int aether_journal_path(AetherNode *n, const AetherMessageID *id,
                               const uint8_t peer[AETHER_NODE_ID_SIZE],
                               char *out, size_t out_len)
{
    char mid[33], pid[17];
    sodium_bin2hex(mid, sizeof(mid), id->bytes, sizeof(id->bytes));
    sodium_bin2hex(pid, sizeof(pid), peer, 8);
    int used = snprintf(out, out_len, "%s/%s-%s.pending", n->delivery_dir, mid, pid);
    return used > 0 && (size_t)used < out_len ? 0 : -1;
}

#ifdef AETHER_JOURNAL_TESTING
enum {
    AETHER_JOURNAL_FAIL_TEMP_OPEN = 1,
    AETHER_JOURNAL_FAIL_RECORD_WRITE,
    AETHER_JOURNAL_FAIL_PAYLOAD_WRITE,
    AETHER_JOURNAL_FAIL_FILE_SYNC,
    AETHER_JOURNAL_FAIL_FILE_CLOSE,
    AETHER_JOURNAL_FAIL_RENAME,
    AETHER_JOURNAL_FAIL_DIR_OPEN,
    AETHER_JOURNAL_FAIL_DIR_SYNC,
    AETHER_JOURNAL_FAIL_DIR_CLOSE
};
static int aether_journal_test_fail_stage;
static bool aether_journal_test_should_fail(int stage)
{
    if (aether_journal_test_fail_stage != stage) return false;
    aether_journal_test_fail_stage = 0;
    errno = EIO;
    return true;
}
#endif

static int aether_journal_store(AetherNode *n, const AetherPendingDelivery *p)
{
    char mid[33], pid[17], name[64], temp[96], nonce_hex[17];
    sodium_bin2hex(mid, sizeof(mid), p->id.bytes, sizeof(p->id.bytes));
    sodium_bin2hex(pid, sizeof(pid), p->peer_id, 8);
    int name_len = snprintf(name, sizeof(name), "%s-%s.pending", mid, pid);
    if (name_len <= 0 || (size_t)name_len >= sizeof(name)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    /* Pin the private journal directory once, then perform every operation
     * relative to that descriptor. This prevents path replacement between
     * temp creation, rename, and directory sync. */
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_OPEN)) return -1;
#endif
    int dfd = aether_open_private_dir(n->delivery_dir);
    if (dfd < 0) return -1;

    AetherJournalRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = AETHER_JOURNAL_MAGIC;
    rec.version = AETHER_JOURNAL_VERSION;
    memcpy(rec.peer_id, p->peer_id, sizeof(rec.peer_id));
    rec.frame = p->frame;
    rec.payload_len = (uint32_t)p->payload_len;
    rec.created_wall_ms = p->created_wall_ms;
    rec.expires_wall_ms = p->expires_wall_ms;
    rec.next_retry_wall_ms = p->next_retry_wall_ms;
    rec.retries = p->retries;
    crypto_generichash_state st;
    crypto_generichash_init(&st, NULL, 0, AETHER_HASH_SIZE);
    crypto_generichash_update(&st, (const uint8_t *)&rec, offsetof(AetherJournalRecord, digest));
    if (p->payload_len) crypto_generichash_update(&st, p->payload, p->payload_len);
    crypto_generichash_final(&st, rec.digest, sizeof(rec.digest));

    uint8_t nonce[8];
    randombytes_buf(nonce, sizeof(nonce));
    sodium_bin2hex(nonce_hex, sizeof(nonce_hex), nonce, sizeof(nonce));
    int temp_len = snprintf(temp, sizeof(temp), "%s.tmp-%s", name, nonce_hex);
    if (temp_len <= 0 || (size_t)temp_len >= sizeof(temp)) {
        close(dfd);
        errno = ENAMETOOLONG;
        return -1;
    }
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_TEMP_OPEN)) {
        int saved = errno; close(dfd); errno = saved; return -1;
    }
#endif
    int fd = openat(dfd, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    int ok = 1;
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_RECORD_WRITE)) ok = 0;
#endif
    if (ok && aether_write_all_fd(fd, (const uint8_t *)&rec, sizeof(rec)) != 0) ok = 0;
#ifdef AETHER_JOURNAL_TESTING
    if (ok && aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_PAYLOAD_WRITE)) ok = 0;
#endif
    if (ok && aether_write_all_fd(fd, p->payload, p->payload_len) != 0) ok = 0;
#ifdef AETHER_JOURNAL_TESTING
    if (ok && aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_FILE_SYNC)) ok = 0;
#endif
    if (ok && fsync(fd) != 0) ok = 0;
    int saved = ok ? 0 : errno;
    int close_rc = close(fd);
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_FILE_CLOSE)) {
        close_rc = -1;
        errno = EIO;
    }
#endif
    if (close_rc != 0 && ok) { ok = 0; saved = errno; }
    if (!ok) {
        (void)unlinkat(dfd, temp, 0);
        (void)close(dfd);
        errno = saved ? saved : EIO;
        return -1;
    }
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_RENAME)) {
        saved = errno;
        (void)unlinkat(dfd, temp, 0);
        (void)close(dfd);
        errno = saved;
        return -1;
    }
#endif
    if (renameat(dfd, temp, dfd, name) != 0) {
        saved = errno;
        (void)unlinkat(dfd, temp, 0);
        (void)close(dfd);
        errno = saved;
        return -1;
    }

    /* A successful rename is not a durable commit until this same directory
     * descriptor has been synced. Post-rename failures remain ambiguous. */
#ifdef AETHER_JOURNAL_TESTING
    int sync_rc = aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_SYNC) ? -1 : fsync(dfd);
#else
    int sync_rc = fsync(dfd);
#endif
    saved = errno;
    int dir_close_rc = close(dfd);
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_CLOSE)) {
        dir_close_rc = -1;
        errno = EIO;
    }
#endif
    if (dir_close_rc != 0 && sync_rc == 0) { sync_rc = -1; saved = errno; }
    if (sync_rc != 0) { errno = saved ? saved : EIO; return -1; }
    return 0;
}

static int aether_journal_remove(AetherNode *n, const AetherMessageID *id,
                                 const uint8_t peer[AETHER_NODE_ID_SIZE])
{
    char mid[33], pid[17], name[64];
    sodium_bin2hex(mid, sizeof(mid), id->bytes, sizeof(id->bytes));
    sodium_bin2hex(pid, sizeof(pid), peer, 8);
    int used = snprintf(name, sizeof(name), "%s-%s.pending", mid, pid);
    if (used <= 0 || (size_t)used >= sizeof(name)) {
        errno = EINVAL;
        return -1;
    }

#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_OPEN))
        return -1;
#endif
    int dfd = aether_open_private_dir(n->delivery_dir);
    if (dfd < 0) return -1;

    /* ENOENT is an idempotent success only after the directory sync: a prior
     * unlink may have succeeded while its durability result was ambiguous. */
    int unlink_rc = unlinkat(dfd, name, 0);
    if (unlink_rc != 0 && errno != ENOENT) {
        int saved = errno;
        close(dfd);
        errno = saved;
        return -1;
    }
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_SYNC)) {
        int saved = errno;
        close(dfd);
        errno = saved ? saved : EIO;
        return -1;
    }
#endif
    if (fsync(dfd) != 0) {
        int saved = errno;
        close(dfd);
        errno = saved;
        return -1;
    }
    int close_rc = close(dfd);
#ifdef AETHER_JOURNAL_TESTING
    if (aether_journal_test_should_fail(AETHER_JOURNAL_FAIL_DIR_CLOSE)) {
        errno = EIO;
        return -1;
    }
#endif
    if (close_rc != 0) return -1;
    return 0;
}

/* Remove only abandoned journal temp files that match our exact generated
 * filename shape, are regular files owned by this process, and are at least
 * 24 hours old. Cleanup is best-effort and bounded; recovery never trusts or
 * opens these entries as journal records. */
static void aether_journal_cleanup_temps(DIR *dir)
{
    if (!dir) return;
    int dfd = dirfd(dir);
    if (dfd < 0) return;
    const time_t cutoff = time(NULL) - 24 * 60 * 60;
    unsigned scanned = 0, removed = 0;
    struct dirent *ent;
    while (scanned < 8192 && removed < 4096 && (ent = readdir(dir)) != NULL) {
        scanned++;
        const char *name = ent->d_name;
        size_t len = strlen(name);
        const char *marker = strstr(name, ".pending.tmp-");
        if (!marker || marker != name + 49 || len != 49 + 13 + 16) continue;
        /* 32 hex message-id, '-', 16 hex peer prefix, marker, 16 hex nonce. */
        bool valid = name[32] == '-' &&
                     memcmp(marker, ".pending.tmp-", 13) == 0;
        for (size_t i = 0; valid && i < 32; i++)
            if (!((name[i] >= '0' && name[i] <= '9') ||
                  (name[i] >= 'a' && name[i] <= 'f'))) valid = false;
        for (size_t i = 33; valid && i < 49; i++)
            if (!((name[i] >= '0' && name[i] <= '9') ||
                  (name[i] >= 'a' && name[i] <= 'f'))) valid = false;
        for (size_t i = 62; valid && i < 78; i++)
            if (!((name[i] >= '0' && name[i] <= '9') ||
                  (name[i] >= 'a' && name[i] <= 'f'))) valid = false;
        if (!valid) continue;
        struct stat st;
        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_mtime > cutoff)
            continue;
        if (unlinkat(dfd, name, 0) == 0) removed++;
    }
    if (removed) (void)fsync(dfd);
}

static int aether_journal_load(AetherNode *n)
{
    int dfd = aether_open_private_dir(n->delivery_dir);
    if (dfd < 0) return errno == ENOENT ? 0 : -1;
    int scanfd = dup(dfd);
    if (scanfd < 0) { int saved = errno; close(dfd); errno = saved; return -1; }
    DIR *dir = fdopendir(scanfd);
    if (!dir) { int saved = errno; close(scanfd); close(dfd); errno = saved; return -1; }
    aether_journal_cleanup_temps(dir);
    rewinddir(dir);
    struct dirent *ent;
    size_t scanned = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (++scanned > AETHER_JOURNAL_MAX_SCAN) {
            closedir(dir);
            close(dfd);
            errno = E2BIG;
            return -1;
        }
        const char *name = ent->d_name;
        size_t name_len = strlen(name);
        /* 32 hex message id, '-', 16 hex peer prefix, '.pending'. */
        if (name_len != 57 || name[32] != '-' ||
            memcmp(name + 49, ".pending", 8) != 0) continue;
        bool valid_name = true;
        for (size_t i = 0; i < 32; i++)
            if (!((name[i] >= '0' && name[i] <= '9') ||
                  (name[i] >= 'a' && name[i] <= 'f'))) valid_name = false;
        for (size_t i = 33; i < 49; i++)
            if (!((name[i] >= '0' && name[i] <= '9') ||
                  (name[i] >= 'a' && name[i] <= 'f'))) valid_name = false;
        if (!valid_name) continue;

        int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        AetherJournalRecord rec;
        AetherJournalRecordV1 legacy;
        memset(&rec, 0, sizeof(rec));
        struct stat file_stat;
        uint32_t magic = 0;
        uint16_t version = 0;
        if (read(fd, &magic, sizeof(magic)) != (ssize_t)sizeof(magic) ||
            read(fd, &version, sizeof(version)) != (ssize_t)sizeof(version) ||
            lseek(fd, 0, SEEK_SET) < 0 || fstat(fd, &file_stat) != 0 ||
            !S_ISREG(file_stat.st_mode) || file_stat.st_uid != geteuid() ||
            (file_stat.st_mode & 0077) != 0 || magic != AETHER_JOURNAL_MAGIC) {
            close(fd); continue;
        }
        bool legacy_format = false;
        size_t record_size = 0;
        if (version == AETHER_JOURNAL_VERSION) {
            ssize_t got = read(fd, &rec, sizeof(rec));
            record_size = sizeof(rec);
            if (got != (ssize_t)sizeof(rec)) { close(fd); continue; }
        } else if (version == AETHER_JOURNAL_VERSION_LEGACY) {
            ssize_t got = read(fd, &legacy, sizeof(legacy));
            record_size = sizeof(legacy);
            if (got != (ssize_t)sizeof(legacy)) { close(fd); continue; }
            legacy_format = true;
            rec.magic = legacy.magic;
            rec.version = AETHER_JOURNAL_VERSION;
            memcpy(rec.peer_id, legacy.peer_id, sizeof(rec.peer_id));
            rec.frame = legacy.frame;
            rec.payload_len = legacy.payload_len;
            memcpy(rec.digest, legacy.digest, sizeof(rec.digest));
            rec.created_wall_ms = aether_wall_ms();
            rec.expires_wall_ms = rec.created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
            rec.next_retry_wall_ms = rec.created_wall_ms + AETHER_DELIVERY_RETRY_BASE_MS;
        } else { close(fd); continue; }
        if (rec.payload_len > AETHER_DELIVERY_MAX_PAYLOAD ||
            file_stat.st_size != (off_t)record_size + (off_t)rec.payload_len) {
            close(fd); continue;
        }
        uint8_t *payload = malloc(rec.payload_len ? rec.payload_len : 1);
        if (!payload) { close(fd); closedir(dir); close(dfd); return -1; }
        size_t off = 0;
        while (off < rec.payload_len) {
            ssize_t nr = read(fd, payload + off, rec.payload_len - off);
            if (nr > 0) off += (size_t)nr;
            else if (nr < 0 && errno == EINTR) continue;
            else break;
        }
        close(fd);
        uint8_t digest[AETHER_HASH_SIZE];
        crypto_generichash_state st;
        crypto_generichash_init(&st, NULL, 0, sizeof(digest));
        if (off == rec.payload_len && rec.frame.type == AETHER_DATA &&
            rec.frame.payload_len == rec.payload_len) {
            if (legacy_format)
                crypto_generichash_update(&st, (const uint8_t *)&legacy,
                                          offsetof(AetherJournalRecordV1, digest));
            else
                crypto_generichash_update(&st, (const uint8_t *)&rec,
                                          offsetof(AetherJournalRecord, digest));
            if (rec.payload_len) crypto_generichash_update(&st, payload, rec.payload_len);
            crypto_generichash_final(&st, digest, sizeof(digest));
        } else memset(digest, 0, sizeof(digest));
        uint64_t wall_now = aether_wall_ms();
        bool time_valid = rec.created_wall_ms > 0 &&
            rec.expires_wall_ms >= rec.created_wall_ms &&
            rec.expires_wall_ms - rec.created_wall_ms <= AETHER_DELIVERY_TIMEOUT_MS &&
            rec.next_retry_wall_ms >= rec.created_wall_ms &&
            rec.next_retry_wall_ms <= rec.expires_wall_ms &&
            wall_now >= rec.created_wall_ms && wall_now < rec.expires_wall_ms;
        if (off != rec.payload_len ||
            sodium_memcmp(digest, rec.digest, sizeof(digest)) != 0 ||
            !time_valid || rec.retries > AETHER_DELIVERY_MAX_RETRIES ||
            n->pending_delivery_count >= AETHER_MAX_PENDING_DELIVERIES ||
            n->pending_delivery_bytes + rec.payload_len > AETHER_DELIVERY_MAX_BYTES) {
            sodium_memzero(payload, rec.payload_len); free(payload); continue;
        }
        AetherPendingDelivery *p = NULL;
        for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++)
            if (!n->pending_deliveries[i].used) { p = &n->pending_deliveries[i]; break; }
        if (!p) { sodium_memzero(payload, rec.payload_len); free(payload); continue; }
        memset(p, 0, sizeof(*p));
        memcpy(p->id.bytes, rec.frame.causal_root + 16, 16);
        memcpy(p->peer_id, rec.peer_id, sizeof(p->peer_id));
        p->frame = rec.frame;
        p->payload = payload;
        p->payload_len = rec.payload_len;
        uint64_t mono_now = aether_now_ms();
        uint64_t remaining = rec.expires_wall_ms - wall_now;
        p->created_wall_ms = rec.created_wall_ms;
        p->expires_wall_ms = rec.expires_wall_ms;
        p->next_retry_wall_ms = rec.next_retry_wall_ms;
        p->retries = rec.retries;
        p->created_ms = mono_now - (AETHER_DELIVERY_TIMEOUT_MS - remaining);
        p->next_retry_ms = rec.next_retry_wall_ms > wall_now
            ? mono_now + (rec.next_retry_wall_ms - wall_now) : mono_now;
        p->used = true;
        n->pending_delivery_count++;
        n->pending_delivery_bytes += p->payload_len;
    }
    closedir(dir);
    close(dfd);
    return 0;
}

static bool aether_ack_frame_valid(const AetherNode *n, const AetherPeer *peer,
                                    const AetherFrame *frame,
                                    const uint8_t *plain, size_t plain_len)
{
    /* The receive path must have authenticated the peer session before this
     * check. Also require the ACK marker to have survived AEAD decryption:
     * this binds the fixed-header source, destination and message ID. */
    return peer->session.established &&
           (frame->flags & AETHER_FLAG_ENCRYPTED) != 0 &&
           plain != NULL && plain_len == 1 && plain[0] == 1 &&
           sodium_memcmp(frame->source, peer->node_id, AETHER_NODE_ID_SIZE) == 0 &&
           sodium_memcmp(frame->dest, n->identity.public_key, AETHER_NODE_ID_SIZE) == 0;
}

static bool aether_pending_ack(AetherNode *n, const AetherMessageID *id,
                               const uint8_t peer_id[AETHER_NODE_ID_SIZE])
{
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *pending = &n->pending_deliveries[i];
        if (pending->used && aether_message_id_equal(&pending->id, id) &&
            sodium_memcmp(pending->peer_id, peer_id, AETHER_NODE_ID_SIZE) == 0) {
            /* An ACK arriving after the absolute delivery lifetime is not a
             * success for an expired obligation, even if maintenance has not
             * yet reclaimed its in-memory slot. */
            if (pending->expires_wall_ms != 0 &&
                aether_wall_ms() >= pending->expires_wall_ms) {
                n->deliveries_unmatched_acks++;
                return false;
            }
            if (aether_journal_remove(n, &pending->id, pending->peer_id) != 0)
                return false;
            pending->used = false;
            n->pending_delivery_count--;
            if (pending->payload) {
                sodium_memzero(pending->payload, pending->payload_len);
                free(pending->payload);
                n->pending_delivery_bytes -= pending->payload_len;
                pending->payload = NULL;
                pending->payload_len = 0;
            }
            n->deliveries_acked++;
            return true;
        }
    }
    n->deliveries_unmatched_acks++;
    return false;
}

static void aether_object_hash(const uint8_t *data, size_t len, uint8_t hash[AETHER_HASH_SIZE])
{
    crypto_generichash(hash, AETHER_HASH_SIZE, data, len, NULL, 0);
}

static AetherCausalCapsule *aether_capsule_find(AetherNode *n, const uint8_t hash[AETHER_HASH_SIZE])
{
    for (size_t i = 0; i < n->object_count; i++) {
        if (sodium_memcmp(n->objects[i].content_hash, hash, AETHER_HASH_SIZE) == 0) {
            n->objects[i].last_access_ms = aether_now_ms();
            return &n->objects[i];
        }
    }
    return NULL;
}

static AetherCausalCapsule *aether_capsule_store(AetherNode *n,
                                                 const uint8_t *data, size_t len,
                                                 const uint8_t *causal, uint8_t threshold,
                                                 const uint8_t *cap)
{
    uint8_t hash[AETHER_HASH_SIZE];
    aether_object_hash(data, len, hash);
    AetherCausalCapsule *ex = aether_capsule_find(n, hash);
    if (ex)
        return ex;
    if (n->object_count >= AETHER_MAX_OBJECTS)
        return NULL;

    AetherCausalCapsule *c = &n->objects[n->object_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->content_hash, hash, AETHER_HASH_SIZE);
    if (causal)
        memcpy(c->causal_root, causal, AETHER_HASH_SIZE);
    else
        memcpy(c->causal_root, n->identity.history_root, AETHER_HASH_SIZE);
    c->lightcone_ms = aether_wall_ms() + 600000ULL;
    c->reconstruction_threshold = threshold ? threshold : 1;
    if (cap)
        memcpy(c->capability, cap, 32);
    c->data = malloc(len);
    if (!c->data) {
        n->object_count--;
        return NULL;
    }
    memcpy(c->data, data, len);
    c->length = len;
    c->created_ms = aether_now_ms();
    c->last_access_ms = c->created_ms;
    c->references = 1;
    aether_history_fold(&n->identity, hash, AETHER_HASH_SIZE);
    return c;
}

static int aether_capsule_add_fragment(AetherCausalCapsule *c, const uint8_t *frag, size_t flen)
{
    if (c->fragment_count >= 16)
        return -1;
    c->fragments[c->fragment_count] = malloc(flen);
    if (!c->fragments[c->fragment_count])
        return -1;
    memcpy(c->fragments[c->fragment_count], frag, flen);
    c->fragment_lens[c->fragment_count] = flen;
    c->fragment_count++;

    if (c->fragment_count >= c->reconstruction_threshold && !c->data) {
        size_t total = 0;
        for (uint8_t i = 0; i < c->fragment_count; i++)
            total += c->fragment_lens[i];
        c->data = malloc(total);
        if (!c->data)
            return -1;
        size_t off = 0;
        for (uint8_t i = 0; i < c->fragment_count; i++) {
            memcpy(c->data + off, c->fragments[i], c->fragment_lens[i]);
            off += c->fragment_lens[i];
        }
        c->length = total;
        aether_object_hash(c->data, c->length, c->content_hash);
    }
    return 0;
}

static AetherAgent *aether_agent_spawn(AetherNode *n, const uint8_t *code, size_t clen,
                                       const uint8_t *cap)
{
    if (n->agent_count >= AETHER_MAX_AGENTS)
        return NULL;
    AetherAgent *a = &n->agents[n->agent_count++];
    memset(a, 0, sizeof(*a));
    aether_object_hash(code, clen, a->code_hash);
    memcpy(a->id, a->code_hash, AETHER_HASH_SIZE);
    memcpy(a->owner, n->identity.public_key, AETHER_NODE_ID_SIZE);
    if (cap)
        memcpy(a->capability, cap, 32);
    a->last_active_ms = aether_now_ms();
    a->mobile = true;
    a->active = true;
    return a;
}

/* -------------------------------------------------------------------------- */
/* Frame encode / decode                                                      */
/* -------------------------------------------------------------------------- */

static void aether_frame_init(AetherFrame *f, uint16_t type)
{
    memset(f, 0, sizeof(*f));
    f->magic = AETHER_MAGIC;
    f->version = AETHER_VERSION;
    f->type = type;
    f->ttl = AETHER_DEFAULT_TTL;
    f->priority = 3;
    f->lightcone_deadline = aether_wall_ms() + 300000ULL;
    aether_message_id_generate((AetherMessageID *)(f->causal_root + 16)); /* reuse space temporarily */
}

static void aether_frame_encode(const AetherFrame *f, uint8_t out[sizeof(AetherFrame)])
{
    uint32_t magic = htonl(f->magic);
    uint16_t version = htons(f->version);
    uint16_t type = htons(f->type);
    uint32_t flags = htonl(f->flags);
    uint64_t seq = aether_htonll(f->sequence);
    uint64_t lc = aether_htonll(f->lightcone_deadline);
    uint32_t plen = htonl(f->payload_len);

    memcpy(out + 0, &magic, 4);
    memcpy(out + 4, &version, 2);
    memcpy(out + 6, &type, 2);
    memcpy(out + 8, &flags, 4);
    out[12] = f->ttl;
    out[13] = f->priority;
    memcpy(out + 14, &seq, 8);
    memcpy(out + 22, &lc, 8);
    memcpy(out + 30, f->source, 32);
    memcpy(out + 62, f->dest, 32);
    memcpy(out + 94, f->causal_root, 32);
    memcpy(out + 126, &plen, 4);
}

static int aether_frame_decode(const uint8_t in[sizeof(AetherFrame)], AetherFrame *f)
{
    memset(f, 0, sizeof(*f));
    uint32_t magic, flags, plen;
    uint16_t version, type;
    uint64_t seq, lc;

    memcpy(&magic, in + 0, 4);
    memcpy(&version, in + 4, 2);
    memcpy(&type, in + 6, 2);
    memcpy(&flags, in + 8, 4);
    memcpy(&seq, in + 14, 8);
    memcpy(&lc, in + 22, 8);
    memcpy(&plen, in + 126, 4);

    f->magic = ntohl(magic);
    f->version = ntohs(version);
    f->type = ntohs(type);
    f->flags = ntohl(flags);
    f->ttl = in[12];
    f->priority = in[13];
    f->sequence = aether_ntohll(seq);
    f->lightcone_deadline = aether_ntohll(lc);
    memcpy(f->source, in + 30, 32);
    memcpy(f->dest, in + 62, 32);    memcpy(f->causal_root, in + 94, 32);
    f->payload_len = ntohl(plen);

    if (f->magic != AETHER_MAGIC)
        return -1;
    if (f->version != AETHER_VERSION)
        return -1;
    if (!((f->type >= AETHER_HELLO && f->type <= AETHER_DHT_FIND_NODE_REPLY) ||
          f->type == AETHER_HYPER_HANDSHAKE))
        return -1;
    if (f->flags & ~AETHER_FLAG_KNOWN_MASK)
        return -1;
    if (f->payload_len > AETHER_MAX_PAYLOAD)
        return -1;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Session key derivation (classical hybrid path)                             */
/* -------------------------------------------------------------------------- */

static int aether_peer_derive_session(AetherPeer *p, bool initiator)
{
    uint8_t shared[crypto_scalarmult_BYTES];
    if (crypto_scalarmult(shared, p->ephemeral_secret, p->remote_ephemeral) != 0)
        return -1;

    uint8_t buf[sizeof(shared) + 1 + AETHER_HASH_SIZE];
    memcpy(buf, shared, sizeof(shared));
    buf[sizeof(shared)] = initiator ? 0x01 : 0x02;
    memcpy(buf + sizeof(shared) + 1, p->session.ratchet, AETHER_HASH_SIZE);

    uint8_t txh[AETHER_HASH_SIZE], rxh[AETHER_HASH_SIZE];
    crypto_generichash(txh, 32, buf, sizeof(buf), NULL, 0);
    buf[sizeof(shared)] = initiator ? 0x02 : 0x01;
    crypto_generichash(rxh, 32, buf, sizeof(buf), NULL, 0);

    memcpy(p->session.tx_key, txh, AETHER_SESSION_KEY_SIZE);
    memcpy(p->session.rx_key, rxh, AETHER_SESSION_KEY_SIZE);
    crypto_generichash(p->session.ratchet, 32, txh, 32, NULL, 0);
    p->session.established = true;

    sodium_memzero(shared, sizeof(shared));
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Send path                                                                  */
/* -------------------------------------------------------------------------- */

static int aether_pending_prepare(AetherNode *n, AetherPeer *peer,
                                  const AetherFrame *frame, const uint8_t *payload,
                                  uint32_t payload_len, const AetherFrame *wire)
{
    if (wire->type != AETHER_DATA || !(wire->flags & AETHER_FLAG_ACK_REQUEST) ||
        !peer->identified ||
        sodium_memcmp(wire->source, n->identity.public_key, AETHER_NODE_ID_SIZE) != 0)
        return 0;

    AetherMessageID id;
    memcpy(id.bytes, wire->causal_root + 16, sizeof(id.bytes));
    size_t slot = AETHER_MAX_PENDING_DELIVERIES;
    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *candidate = &n->pending_deliveries[i];
        if (candidate->used && aether_message_id_equal(&candidate->id, &id) &&
            sodium_memcmp(candidate->peer_id, peer->node_id, AETHER_NODE_ID_SIZE) == 0) {
            slot = i;
            break;
        }
        if (!candidate->used && slot == AETHER_MAX_PENDING_DELIVERIES) slot = i;
    }
    if (slot == AETHER_MAX_PENDING_DELIVERIES) {
        fprintf(stderr, "[delivery] pending table full; refusing unjournaled DATA\\n");
        errno = ENOSPC;
        return -1;
    }

    AetherPendingDelivery *pending = &n->pending_deliveries[slot];
    /* Existing records are retries. Do not consume the retry budget until
     * the complete frame has actually been written to the authenticated
     * stream; a failed/partial send is not a transmission attempt. */
    if (pending->used)
        return 1;

    if (payload_len > AETHER_DELIVERY_MAX_PAYLOAD ||
        n->pending_delivery_bytes + payload_len > AETHER_DELIVERY_MAX_BYTES) {
        fprintf(stderr, "[delivery] retry queue capacity exceeded; refusing unjournaled DATA\\n");
        errno = ENOSPC;
        return -1;
    }
    uint8_t *copy = malloc(payload_len ? payload_len : 1);
    if (!copy) return -1;
    if (payload_len) memcpy(copy, payload, payload_len);
    memset(pending, 0, sizeof(*pending));
    pending->payload = copy;
    pending->payload_len = payload_len;
    pending->frame = *frame;
    pending->created_ms = aether_now_ms();
    pending->next_retry_ms = pending->created_ms + AETHER_DELIVERY_RETRY_BASE_MS;
    pending->created_wall_ms = aether_wall_ms();
    pending->expires_wall_ms = pending->created_wall_ms + AETHER_DELIVERY_TIMEOUT_MS;
    pending->next_retry_wall_ms = pending->created_wall_ms + AETHER_DELIVERY_RETRY_BASE_MS;
    pending->id = id;
    memcpy(pending->peer_id, peer->node_id, AETHER_NODE_ID_SIZE);
    pending->used = true;

    /* Write-ahead rule: no ACK-requested local DATA is sent until its durable
     * recovery record and containing directory entry have both been synced. */
    if (aether_journal_store(n, pending) != 0) {
        int saved = errno;
        sodium_memzero(copy, payload_len);
        free(copy);
        memset(pending, 0, sizeof(*pending));
        errno = saved;
        fprintf(stderr, "[delivery] journal write failed; refusing DATA transmission\\n");
        return -1;
    }
    n->pending_delivery_count++;
    n->pending_delivery_bytes += payload_len;
    return 0;
}

/* Reserve a retry in durable state before any bytes of the retransmission
 * are written. A crash after this commit may consume an attempt that never
 * reached the peer, but recovery cannot replay an uncounted attempt. */
static int aether_pending_reserve_retry(AetherNode *n, AetherPendingDelivery *pending)
{
    if (!pending || !pending->used || pending->retries >= AETHER_DELIVERY_MAX_RETRIES) {
        errno = EALREADY;
        return -1;
    }
    uint64_t wall_now = aether_wall_ms();
    uint64_t mono_now = aether_now_ms();
    pending->retries++;
    pending->next_retry_wall_ms = wall_now + AETHER_DELIVERY_RETRY_BASE_MS;
    pending->next_retry_ms = mono_now + AETHER_DELIVERY_RETRY_BASE_MS;
    /* Keep the increment in memory on failure. A post-rename sync failure
     * leaves disk state uncertain; rolling back could undercount a committed
     * reservation. In either case, do not transmit without a confirmed commit. */
    return aether_journal_store(n, pending);
}

static int aether_peer_send_frame(AetherNode *n, AetherPeer *p,
                                  const AetherFrame *f, const uint8_t *payload)
{
    /* A partial frame write makes the byte stream unusable: the receiver may
     * be waiting for the rest of that frame. Never append another frame. */
    if (p->send_failed || p->fd < 0) {
        errno = EPIPE;
        return -1;
    }
    uint8_t header[sizeof(AetherFrame)];
    AetherFrame wire = *f; /* per-peer wire mutations must not alter caller state */
    wire.sequence = ++n->sequence;
    /*
     * DATA and ACK share a 128-bit delivery identifier in the second half of
     * causal_root. Preserve it end-to-end; the first half retains a compact
     * causal-history prefix. Other frame types keep the full history root.
     */
    if (wire.type == AETHER_DATA || wire.type == AETHER_ACK) {
        uint8_t message_id[16];
        memcpy(message_id, wire.causal_root + 16, sizeof(message_id));
        memcpy(wire.causal_root, n->identity.history_root, 16);
        memcpy(wire.causal_root + 16, message_id, sizeof(message_id));
    } else {
        memcpy(wire.causal_root, n->identity.history_root, AETHER_HASH_SIZE);
    }

    uint32_t plain_len = wire.payload_len; /* original, pre-encryption length */
    bool should_encrypt = p->session.established && plain_len &&
        wire.type != AETHER_HELLO && wire.type != AETHER_HELLO_REPLY &&
        wire.type != AETHER_AUTH && wire.type != AETHER_AUTH_OK &&
        wire.type != AETHER_HYPER_HANDSHAKE;

    if (should_encrypt) {
        wire.flags |= AETHER_FLAG_ENCRYPTED;
        wire.payload_len = plain_len + AETHER_AEAD_TAG_SIZE;
    }

    /* Encode the header exactly ONCE, already reflecting its final on-wire
     * state (encrypted flag + ciphertext length, if applicable). This
     * matters: the header is used as AEAD associated data, and must be
     * byte-identical to what the receiver reconstructs from the wire.
     * A previous version of this function encoded the header twice — once
     * before encryption (used as AAD) and again after (what was actually
     * sent) — so encrypt-time AAD never matched decrypt-time AAD, and
     * every encrypted frame with a payload failed to decrypt. Confirmed by
     * running two live nodes against each other: AUTH/AUTH_OK (explicitly
     * excluded from encryption, below) worked; everything else didn't. */
    aether_frame_encode(&wire, header);

    const uint8_t *body = payload;
    size_t body_len = plain_len;
    uint8_t *encrypted = NULL;

    if (should_encrypt) {
        encrypted = malloc((size_t)plain_len + AETHER_AEAD_TAG_SIZE);
        if (!encrypted)
            return -1;

        uint8_t nonce[AETHER_NONCE_SIZE];
        memset(nonce, 0, sizeof(nonce));
        uint64_t seq = aether_htonll(wire.sequence);
        memcpy(nonce, &seq, 8);

        unsigned long long clen = 0;
        if (crypto_aead_chacha20poly1305_ietf_encrypt(
                encrypted, &clen,
                payload, plain_len,
                header, sizeof(header),
                NULL, nonce, p->session.tx_key) != 0) {
            free(encrypted);
            return -1;
        }
        body = encrypted;
        body_len = clen;
    }

    int pending_status = aether_pending_prepare(n, p, f, payload, plain_len, &wire);
    if (pending_status < 0) {
        if (encrypted) { sodium_memzero(encrypted, body_len); free(encrypted); }
        return -1;
    }

    if (pending_status > 0) {
        AetherMessageID id;
        memcpy(id.bytes, wire.causal_root + 16, sizeof(id.bytes));
        AetherPendingDelivery *pending = NULL;
        for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
            AetherPendingDelivery *candidate = &n->pending_deliveries[i];
            if (candidate->used && aether_message_id_equal(&candidate->id, &id) &&
                sodium_memcmp(candidate->peer_id, p->node_id, AETHER_NODE_ID_SIZE) == 0) {
                pending = candidate;
                break;
            }
        }
        if (!pending || aether_pending_reserve_retry(n, pending) != 0) {
            int saved = errno ? errno : EIO;
            if (encrypted) { sodium_memzero(encrypted, body_len); free(encrypted); }
            fprintf(stderr, "[delivery] retry reservation failed; refusing retransmission\\n");
            errno = saved;
            return -1;
        }
    }

    int res = aether_send_all(p->fd, header, sizeof(header));
    if (res == 0 && body_len)
        res = aether_send_all(p->fd, body, body_len);

    if (encrypted) {
        sodium_memzero(encrypted, body_len);
        free(encrypted);
    }

    if (res == 0) {
        n->frames_tx++;
        n->bytes_tx += sizeof(header) + body_len;
        aether_history_fold(&n->identity, header, sizeof(header));
        if (pending_status > 0) {
            AetherMessageID id;
            memcpy(id.bytes, wire.causal_root + 16, sizeof(id.bytes));
            for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
                AetherPendingDelivery *pending = &n->pending_deliveries[i];
                if (pending->used && aether_message_id_equal(&pending->id, &id) &&
                    sodium_memcmp(pending->peer_id, p->node_id, AETHER_NODE_ID_SIZE) == 0) {
                    n->deliveries_retried++;
                    char retry_id[33];
                    aether_hex(pending->id.bytes, sizeof(pending->id.bytes), retry_id, sizeof(retry_id));
                    fprintf(stderr, "[retry] id=%s peer=%02x%02x%02x%02x reserved-attempt=%u\\n",
                            retry_id, p->node_id[0], p->node_id[1], p->node_id[2],
                            p->node_id[3], pending->retries);
                    break;
                }
            }
        }
    } else {
        p->send_failed = true;
        if (p->fd >= 0)
            shutdown(p->fd, SHUT_RDWR);
    }
    return res;
}

/* -------------------------------------------------------------------------- */
/* Handshake helpers                                                          */
/* -------------------------------------------------------------------------- */

typedef struct __attribute__((packed)) {
    uint8_t node_id[AETHER_NODE_ID_SIZE];
    uint8_t ephemeral[AETHER_EPHEMERAL_PUBLIC];
    uint8_t history_root[AETHER_HASH_SIZE];
    uint64_t timestamp;
    uint16_t listen_port; /* network byte order; 0 if unknown/unset */
} AetherHelloPayload;

typedef struct __attribute__((packed)) {
    uint8_t signature[AETHER_SIGNATURE_SIZE];
} AetherAuthPayload;

static int aether_send_hello(AetherNode *n, AetherPeer *p, bool reply)
{
    crypto_kx_keypair(p->ephemeral_public, p->ephemeral_secret);

    AetherHelloPayload h;
    memcpy(h.node_id, n->identity.public_key, AETHER_NODE_ID_SIZE);
    memcpy(h.ephemeral, p->ephemeral_public, AETHER_EPHEMERAL_PUBLIC);
    memcpy(h.history_root, n->identity.history_root, AETHER_HASH_SIZE);
    memcpy(p->local_hello_history_root, n->identity.history_root, AETHER_HASH_SIZE);
    h.timestamp = aether_htonll(aether_wall_ms());
    h.listen_port = htons(n->listen_port);

    AetherFrame f;
    aether_frame_init(&f, reply ? AETHER_HELLO_REPLY : AETHER_HELLO);
    memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
    f.payload_len = sizeof(h);
    p->state = reply ? PEER_HELLO_RECEIVED : PEER_HELLO_SENT;

    return aether_peer_send_frame(n, p, &f, (const uint8_t *)&h);
}

static int aether_send_auth(AetherNode *n, AetherPeer *p, bool ok)
{
    uint8_t transcript[AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC + AETHER_HASH_SIZE];
    memcpy(transcript, n->identity.public_key, AETHER_NODE_ID_SIZE);
    memcpy(transcript + AETHER_NODE_ID_SIZE, p->ephemeral_public, AETHER_EPHEMERAL_PUBLIC);
    memcpy(transcript + AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC,
           p->local_hello_history_root, AETHER_HASH_SIZE);

    AetherAuthPayload a;
    unsigned long long slen = 0;
    crypto_sign_detached(a.signature, &slen, transcript, sizeof(transcript),
                         n->identity.secret_key);

    AetherFrame f;
    aether_frame_init(&f, ok ? AETHER_AUTH_OK : AETHER_AUTH);
    memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
    f.payload_len = sizeof(a);

    return aether_peer_send_frame(n, p, &f, (const uint8_t *)&a);
}

/* -------------------------------------------------------------------------- */
/* Peer lifecycle                                                             */
/* -------------------------------------------------------------------------- */

static void aether_peer_destroy(AetherPeer *p)
{
    if (p->fd >= 0)
        close(p->fd);
    free(p->rx);
    sodium_memzero(p, sizeof(*p));
    p->fd = -1;
}

static void aether_node_remove_peer(AetherNode *n, size_t idx)
{
    if (idx >= n->peer_count)
        return;
    AetherPeer *p = &n->peers[idx];
    if (p->has_expected_node_id)
        aether_dht_note_dial_failure(n, p->expected_node_id);
    char id[17];
    if (p->identified)
        aether_hex(p->node_id, 8, id, sizeof(id));
    else
        snprintf(id, sizeof(id), "unknown");
    printf("[disconnect] %s %s\n", id, p->address);
    aether_peer_destroy(p);
    if (idx != n->peer_count - 1)
        n->peers[idx] = n->peers[n->peer_count - 1];
    n->peer_count--;
}

static AetherPeer *aether_node_add_peer(AetherNode *n, int fd,
                                        const struct sockaddr *addr, socklen_t alen)
{
    if (n->peer_count >= AETHER_MAX_PEERS) {
        close(fd);
        return NULL;
    }
    AetherPeer *p = &n->peers[n->peer_count++];
    memset(p, 0, sizeof(*p));
    p->fd = fd;
    p->rx_cap = AETHER_RX_INIT;
    p->rx = malloc(p->rx_cap);
    if (!p->rx) {
        close(fd);
        n->peer_count--;
        return NULL;
    }
    p->last_seen_ms = aether_now_ms();
    p->rate_window_ms = p->last_seen_ms;

    char host[128], serv[32];
    if (getnameinfo(addr, alen, host, sizeof(host), serv, sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) == 0)
        snprintf(p->address, sizeof(p->address), "%s:%s", host, serv);
    else
        snprintf(p->address, sizeof(p->address), "fd:%d", fd);
    return p;
}

/* -------------------------------------------------------------------------- */
/* Forwarding                                                                 */
/* -------------------------------------------------------------------------- */

static void aether_forward_frame(AetherNode *n, AetherPeer *in,
                                 AetherFrame *f, const uint8_t *payload)
{
    if (f->ttl <= 1) {
        n->frames_dropped++;
        return;
    }
    f->ttl--;

    uint64_t now = aether_wall_ms();
    if (f->lightcone_deadline &&
        now > f->lightcone_deadline + AETHER_LIGHTCONE_TOLERANCE) {
        n->frames_dropped++;
        return;
    }

    if (f->dest[0] || f->dest[1]) {
        AetherPeer *r = aether_route_lookup(n, f->dest, f->lightcone_deadline);
        if (r && r != in) {
            if (aether_peer_send_frame(n, r, f, payload) == 0)
                n->frames_forwarded++;
            return;
        }
    }

    for (size_t i = 0; i < n->peer_count; i++) {
        AetherPeer *p = &n->peers[i];
        if (p == in || !p->session.established)
            continue;
        if (!aether_peer_rate_allowed(p)) {
            n->frames_dropped++;
            continue;
        }
        if (aether_peer_send_frame(n, p, f, payload) == 0)
            n->frames_forwarded++;
    }
}

/* -------------------------------------------------------------------------- */
/* DHT: FIND_NODE request/reply                                              */
/* -------------------------------------------------------------------------- */

static int aether_dht_send_find_node(AetherNode *n, AetherPeer *p,
                                      const uint8_t target[AETHER_NODE_ID_SIZE])
{
    AetherFrame f;
    aether_frame_init(&f, AETHER_DHT_FIND_NODE);
    memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
    f.payload_len = AETHER_NODE_ID_SIZE;
    return aether_peer_send_frame(n, p, &f, target);
}

/* Wire format for FIND_NODE_REPLY: repeated { node_id(32) + addr_len(1) +
 * addr bytes }. Compact rather than fixed-160-per-contact since most
 * addresses are well under that. */
static int aether_dht_send_find_node_reply(AetherNode *n, AetherPeer *p,
                                            const uint8_t target[AETHER_NODE_ID_SIZE])
{
    AetherDHTContact closest[AETHER_DHT_MAX_RESULTS];
    size_t found = aether_dht_closest(n, target, closest, AETHER_DHT_MAX_RESULTS);
    if (!found)
        return 0;

    uint8_t payload[AETHER_DHT_MAX_RESULTS * (AETHER_NODE_ID_SIZE + 1 + 160)];
    size_t off = 0;
    for (size_t i = 0; i < found; i++) {
        size_t alen = strnlen(closest[i].address, 160);
        if (off + AETHER_NODE_ID_SIZE + 1 + alen > sizeof(payload))
            break;
        memcpy(payload + off, closest[i].node_id, AETHER_NODE_ID_SIZE);
        off += AETHER_NODE_ID_SIZE;
        payload[off++] = (uint8_t)alen;
        memcpy(payload + off, closest[i].address, alen);
        off += alen;
    }
    if (!off)
        return 0;

    AetherFrame f;
    aether_frame_init(&f, AETHER_DHT_FIND_NODE_REPLY);
    memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
    f.payload_len = (uint32_t)off;
    return aether_peer_send_frame(n, p, &f, payload);
}

/* Runs one bootstrap round: ask up to ALPHA known contacts (preferring
 * live established peers, since we can query them for free) to FIND_NODE
 * our own id, which is the standard Kademlia self-lookup bootstrap
 * technique — it fills our own nearby buckets and, transitively, spreads
 * our presence into theirs. Also opportunistically dials a bounded number
 * of contacts we know about but aren't currently connected to, so the
 * mesh actually grows instead of just accumulating addresses we never use. */
static bool aether_dht_contact_is_dialable(const AetherDHTContact *contact)
{
    return contact && contact->authenticated_endpoint && contact->address[0] != '\0';
}

static AetherDHTContact *aether_dht_find_contact(AetherNode *n,
                                                   const uint8_t node_id[AETHER_NODE_ID_SIZE])
{
    size_t bucket = aether_dht_bucket_index(n->identity.public_key, node_id);
    AetherDHTBucket *b = &n->dht_buckets[bucket];
    for (size_t i = 0; i < b->count; i++)
        if (sodium_memcmp(b->contacts[i].node_id, node_id, AETHER_NODE_ID_SIZE) == 0)
            return &b->contacts[i];
    return NULL;
}

static void aether_dht_note_dial_failure(AetherNode *n,
                                          const uint8_t node_id[AETHER_NODE_ID_SIZE])
{
    AetherDHTContact *c = aether_dht_find_contact(n, node_id);
    if (!c) return;
    c->dial_inflight = false;
    if (c->dial_failures < UINT8_MAX) c->dial_failures++;
    unsigned shift = c->dial_failures > 9 ? 8 : (unsigned)c->dial_failures - 1;
    uint64_t delay = 1000ULL << shift;
    if (delay > 300000ULL) delay = 300000ULL;
    uint64_t jitter = randombytes_uniform((uint32_t)(delay / 4 + 1));
    if (delay + jitter > 300000ULL) jitter = 300000ULL - delay;
    c->next_dial_ms = aether_now_ms() + delay + jitter;
    c->next_dial_wall_ms = aether_wall_ms() + delay + jitter;
    if (c->authenticated_endpoint && c->address[0] &&
        aether_endpoint_store(n, c->node_id, c->address, c->dial_failures,
                              c->next_dial_wall_ms) != 0)
        fprintf(stderr, "[dht] reconnect cooldown persistence failed: %s\\n", strerror(errno));
}

static void aether_dht_note_dial_started(AetherNode *n,
                                          const uint8_t node_id[AETHER_NODE_ID_SIZE])
{
    AetherDHTContact *c = aether_dht_find_contact(n, node_id);
    if (c) c->dial_inflight = true;
}

static void aether_dht_note_authenticated(AetherNode *n,
                                           const uint8_t node_id[AETHER_NODE_ID_SIZE])
{
    AetherDHTContact *c = aether_dht_find_contact(n, node_id);
    if (!c) return;
    c->dial_inflight = false;
    c->dial_failures = 0;
    c->next_dial_ms = 0;
    c->next_dial_wall_ms = 0;
    if (c->authenticated_endpoint && c->address[0] &&
        aether_endpoint_store(n, c->node_id, c->address, 0, 0) != 0)
        fprintf(stderr, "[dht] reconnect cooldown reset persistence failed: %s\\n", strerror(errno));
}

static void aether_dht_reconnect_round(AetherNode *n)
{
    AetherDHTContact closest[AETHER_DHT_MAX_RESULTS];
    size_t found = aether_dht_closest(n, n->identity.public_key, closest, AETHER_DHT_MAX_RESULTS);
    size_t dialed = 0;
    uint64_t now = aether_now_ms();
    for (size_t i = 0; i < found && dialed < AETHER_DHT_ALPHA; i++) {
        AetherDHTContact *contact = aether_dht_find_contact(n, closest[i].node_id);
        if (!aether_dht_contact_is_dialable(contact) || contact->dial_inflight ||
            now < contact->next_dial_ms)
            continue;
        bool already_connected = false;
        for (size_t j = 0; j < n->peer_count; j++) {
            if (n->peers[j].identified &&
                sodium_memcmp(n->peers[j].node_id, contact->node_id, AETHER_NODE_ID_SIZE) == 0) {
                already_connected = true;
                break;
            }
        }
        if (already_connected) continue;
        char host[128], port[16];
        aether_split_host_port(contact->address, host, sizeof(host), port, sizeof(port));
        if (aether_connect_peer_expected_async(n, host, port, contact->node_id) == 0) {
            aether_dht_note_dial_started(n, contact->node_id);
            dialed++;
        } else {
            aether_dht_note_dial_failure(n, contact->node_id);
        }
    }
}

static void aether_dht_bootstrap_round(AetherNode *n)
{
    size_t queried = 0;
    for (size_t i = 0; i < n->peer_count && queried < AETHER_DHT_ALPHA; i++) {
        AetherPeer *p = &n->peers[i];
        if (p->state != PEER_ESTABLISHED)
            continue;
        aether_dht_send_find_node(n, p, n->identity.public_key);
        queried++;
    }
}

/* -------------------------------------------------------------------------- */
/* Frame handler                                                              */
/* -------------------------------------------------------------------------- */

static bool aether_peer_identity_matches_expected(const AetherPeer *p,
                                                       const uint8_t node_id[AETHER_NODE_ID_SIZE])
{
    return !p->has_expected_node_id ||
           sodium_memcmp(p->expected_node_id, node_id, AETHER_NODE_ID_SIZE) == 0;
}

/* Both AUTH and AUTH_OK must prove possession of the identity claimed in
 * HELLO. The signed transcript binds that identity to its ephemeral key and
 * advertised history root from this connection's handshake. */
static bool aether_peer_auth_signature_valid(const AetherPeer *p,
                                              const AetherAuthPayload *auth)
{
    uint8_t transcript[AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC + AETHER_HASH_SIZE];
    memcpy(transcript, p->node_id, AETHER_NODE_ID_SIZE);
    memcpy(transcript + AETHER_NODE_ID_SIZE, p->remote_ephemeral, AETHER_EPHEMERAL_PUBLIC);
    memcpy(transcript + AETHER_NODE_ID_SIZE + AETHER_EPHEMERAL_PUBLIC,
           p->remote_history_root, AETHER_HASH_SIZE);
    return crypto_sign_verify_detached(auth->signature, transcript, sizeof(transcript),
                                        p->node_id) == 0;
}

static void aether_handle_frame(AetherNode *n, AetherPeer *p,
                                AetherFrame *f, const uint8_t *payload)
{
    p->last_seen_ms = aether_now_ms();
    n->frames_rx++;
    n->bytes_rx += sizeof(AetherFrame) + f->payload_len;

    /* Light-cone gate */
    uint64_t now = aether_wall_ms();
    if (f->lightcone_deadline &&
        now > f->lightcone_deadline + AETHER_LIGHTCONE_TOLERANCE) {
        n->frames_dropped++;
        return;
    }

    if (f->type == AETHER_HELLO || f->type == AETHER_HELLO_REPLY) {
        if (f->payload_len != sizeof(AetherHelloPayload))
            return;
        const AetherHelloPayload *h = (const AetherHelloPayload *)payload;
        if (!aether_peer_identity_matches_expected(p, h->node_id)) {
            char expected[17], actual[17];
            aether_hex(p->expected_node_id, 8, expected, sizeof(expected));
            aether_hex(h->node_id, 8, actual, sizeof(actual));
            fprintf(stderr, "[identity] outbound endpoint mismatch: expected %s, received %s; closing\n",
                    expected, actual);
            p->send_failed = true;
            return;
        }
        memcpy(p->node_id, h->node_id, AETHER_NODE_ID_SIZE);
        memcpy(p->remote_ephemeral, h->ephemeral, AETHER_EPHEMERAL_PUBLIC);
        memcpy(p->remote_history_root, h->history_root, AETHER_HASH_SIZE);
        p->identified = true;

        {
            uint64_t wall = aether_wall_ms();
            aether_route_update(n, p->node_id, p->node_id, 1,
                                p->rtt_ms, p->predicted_rtt_ms,
                                wall + 600000ULL, 128,
                                wall, wall + 600000ULL);
        }
        aether_dht_dial_address(p->address, ntohs(h->listen_port),
                                p->advertised_address, sizeof(p->advertised_address));

        if (f->type == AETHER_HELLO) {
            aether_send_hello(n, p, true);
            aether_peer_derive_session(p, false);
            aether_send_auth(n, p, false);
        } else {
            aether_peer_derive_session(p, true);
            aether_send_auth(n, p, false);
        }
        return;
    }

    if (f->type == AETHER_AUTH) {
        if (f->payload_len != sizeof(AetherAuthPayload)) {
            return;
        }
        const AetherAuthPayload *a = (const AetherAuthPayload *)payload;
        if (!aether_peer_auth_signature_valid(p, a)) {
            n->frames_dropped++;
            p->send_failed = true;
            return;
        }
        p->state = PEER_AUTHENTICATED;
        if (aether_send_auth(n, p, true) != 0)
            return;
        p->state = PEER_ESTABLISHED;
        aether_dht_note_authenticated(n, p->node_id);
        if (p->advertised_address[0])
            aether_dht_insert(n, p->node_id, p->advertised_address, true);

        char id[17];
        aether_hex(p->node_id, 8, id, sizeof(id));
        printf("[secure] %s %s hist=%02x%02x\n", id, p->address,
               p->remote_history_root[0], p->remote_history_root[1]);
        return;
    }

    if (f->type == AETHER_AUTH_OK) {
        if (f->payload_len != sizeof(AetherAuthPayload) ||
            !aether_peer_auth_signature_valid(p, (const AetherAuthPayload *)payload)) {
            n->frames_dropped++;
            p->send_failed = true;
            return;
        }
        p->state = PEER_ESTABLISHED;
        aether_dht_note_authenticated(n, p->node_id);
        if (p->advertised_address[0])
            aether_dht_insert(n, p->node_id, p->advertised_address, true);
        char id[17];
        aether_hex(p->node_id, 8, id, sizeof(id));
        printf("[secure] %s %s\\n", id, p->address);
        return;
    }

    /* Decrypt if needed */
    const uint8_t *plain = payload;
    uint8_t *decrypted = NULL;
    size_t plain_len = f->payload_len;

    if (f->flags & AETHER_FLAG_ENCRYPTED) {
        if (!p->session.established || f->payload_len < AETHER_AEAD_TAG_SIZE) {
            n->frames_dropped++;
            return;
        }
        decrypted = malloc(f->payload_len);
        if (!decrypted)
            return;

        uint8_t nonce[AETHER_NONCE_SIZE];
        memset(nonce, 0, sizeof(nonce));
        uint64_t seq = aether_htonll(f->sequence);
        memcpy(nonce, &seq, 8);

        uint8_t header[sizeof(AetherFrame)];
        aether_frame_encode(f, header);

        unsigned long long dlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(
                decrypted, &dlen, NULL,
                payload, f->payload_len,
                header, sizeof(header),
                nonce, p->session.rx_key) != 0) {
            free(decrypted);
            n->frames_dropped++;
            return;
        }

        /* Anti-replay: the AEAD proves authenticity/integrity of this exact
         * frame, but not freshness — a captured ciphertext replayed later
         * would still decrypt successfully. The header (incl. sequence) is
         * bound into the AEAD as associated data, so an on-path attacker
         * cannot forge a sequence number without breaking authentication;
         * we only need to reject non-increasing sequences from a peer we've
         * already heard from. This matters even more once transport moves
         * off TCP (UDP has no built-in ordering/dedup). */
        if (f->sequence <= p->session.rx_sequence) {
            free(decrypted);
            n->frames_dropped++;
            return;
        }
        p->session.rx_sequence = f->sequence;

        plain = decrypted;
        plain_len = dlen;
    }

    if (f->type == AETHER_PING) {
        AetherFrame pong;
        aether_frame_init(&pong, AETHER_PONG);
        memcpy(pong.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
        pong.payload_len = (uint32_t)plain_len;
        aether_peer_send_frame(n, p, &pong, plain);
        free(decrypted);
        return;
    }

    if (f->type == AETHER_PONG) {
        if (p->ping_sent_ms) {
            uint64_t rtt = aether_now_ms() - p->ping_sent_ms;
            p->rtt_ms = p->rtt_ms ? (p->rtt_ms * 7 + (uint32_t)rtt) / 8 : (uint32_t)rtt;
            p->predicted_rtt_ms = p->rtt_ms + (p->rtt_ms / 8);
        }
        free(decrypted);
        return;
    }

    if (f->type == AETHER_ROUTE || f->type == AETHER_LIGHTCONE_ADV) {
        size_t off = 0;
        /* dest(32) + cost(4) + lat(4) + pred(4) + horizon(8) + from(8) + until(8) = 68 */
        while (off + AETHER_NODE_ID_SIZE + 36 <= plain_len) {
            const uint8_t *dest = plain + off;
            off += AETHER_NODE_ID_SIZE;
            uint32_t cost, lat, pred;
            uint64_t horizon, vfrom, vuntil;
            memcpy(&cost, plain + off, 4); off += 4;
            memcpy(&lat, plain + off, 4); off += 4;
            memcpy(&pred, plain + off, 4); off += 4;
            memcpy(&horizon, plain + off, 8); off += 8;
            memcpy(&vfrom, plain + off, 8); off += 8;
            memcpy(&vuntil, plain + off, 8); off += 8;
            cost = ntohl(cost);
            lat = ntohl(lat);
            pred = ntohl(pred);
            horizon = aether_ntohll(horizon);
            vfrom = aether_ntohll(vfrom);
            vuntil = aether_ntohll(vuntil);
            aether_route_update(n, dest, p->node_id, cost + 1, lat, pred, horizon, 64,
                                vfrom, vuntil);
        }
        free(decrypted);
        return;
    }

    if (f->type == AETHER_DHT_FIND_NODE) {
        if (plain_len != AETHER_NODE_ID_SIZE) {
            free(decrypted);
            return;
        }
        aether_dht_send_find_node_reply(n, p, plain);
        free(decrypted);
        return;
    }

    if (f->type == AETHER_DHT_FIND_NODE_REPLY) {
        size_t off = 0;
        while (off + AETHER_NODE_ID_SIZE + 1 <= plain_len) {
            const uint8_t *node_id = plain + off;
            off += AETHER_NODE_ID_SIZE;
            uint8_t alen = plain[off++];
            if (off + alen > plain_len)
                break;
            char address[161];
            memcpy(address, plain + off, alen);
            address[alen] = '\0';
            off += alen;
            aether_dht_insert(n, node_id, address, false);
        }
        free(decrypted);
        return;
    }

    if (f->type == AETHER_CAUSAL_PUT) {
        uint8_t thresh = 1;
        uint8_t cap[32] = {0};
        size_t hdr = 0;
        if (plain_len > 1) {
            thresh = plain[0];
            hdr = 1;
            if (plain_len > 33) {
                memcpy(cap, plain + 1, 32);
                hdr = 33;
            }
        }
        const uint8_t *body = plain + hdr;
        size_t blen = plain_len - hdr;
        AetherCausalCapsule *c = aether_capsule_store(n, body, blen, f->causal_root, thresh, cap);
        if (c)
            printf("[causal] stored %zu bytes thresh=%u\n", c->length, c->reconstruction_threshold);
        free(decrypted);
        return;
    }

    if (f->type == AETHER_HOLO_FRAGMENT) {
        if (plain_len < AETHER_HASH_SIZE + 1) {
            free(decrypted);
            return;
        }
        uint8_t hash[AETHER_HASH_SIZE];
        memcpy(hash, plain, AETHER_HASH_SIZE);
        AetherCausalCapsule *c = aether_capsule_find(n, hash);
        if (!c) {
            if (n->object_count >= AETHER_MAX_OBJECTS) {
                free(decrypted);
                return;
            }
            c = &n->objects[n->object_count++];
            memset(c, 0, sizeof(*c));
            memcpy(c->content_hash, hash, AETHER_HASH_SIZE);
            c->reconstruction_threshold = plain[AETHER_HASH_SIZE];
        }
        aether_capsule_add_fragment(c, plain + AETHER_HASH_SIZE + 1,
                                    plain_len - AETHER_HASH_SIZE - 1);
        printf("[holo] fragment %02x%02x count=%u\n", hash[0], hash[1], c->fragment_count);
        free(decrypted);
        return;
    }

    if (f->type == AETHER_AGENT_MIGRATE) {
        if (plain_len < AETHER_HASH_SIZE + 32) {
            free(decrypted);
            return;
        }
        AetherAgent *a = aether_agent_spawn(n, plain + AETHER_HASH_SIZE + 32,
                                            plain_len - AETHER_HASH_SIZE - 32,
                                            plain + AETHER_HASH_SIZE);
        if (a) {
            memcpy(a->id, plain, AETHER_HASH_SIZE);
            printf("[agent] migrated %02x%02x\n", a->id[0], a->id[1]);
        }
        free(decrypted);
        return;
    }

    if (f->type == AETHER_DATA) {
        AetherMessageID mid;
        memcpy(mid.bytes, f->causal_root + 16, 16); /* simple reuse */
        bool local = sodium_memcmp(f->dest, n->identity.public_key, AETHER_NODE_ID_SIZE) == 0;
        bool broadcast = (f->flags & AETHER_FLAG_BROADCAST) != 0;
        int duplicate = (local || broadcast)
            ? aether_inbox_commit(n, p->node_id, &mid, plain, plain_len)
            : (aether_seen_before(n, &mid, p->node_id) ? 1 : 0);
        if (duplicate < 0) {
            fprintf(stderr, "[inbox] durable commit failed; DATA not acknowledged\\n");
            n->frames_dropped++;
            free(decrypted);
            return;
        }
        if (duplicate > 0) {
            /* A retransmission may be recovering a lost ACK. Durable inbox
             * identity survives restart, so this path never repeats delivery. */
            if (f->flags & AETHER_FLAG_ACK_REQUEST) {
                AetherFrame ack;
                aether_frame_init(&ack, AETHER_ACK);
                memcpy(ack.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
                memcpy(ack.dest, f->source, AETHER_NODE_ID_SIZE);
                memcpy(ack.causal_root + 16, mid.bytes, sizeof(mid.bytes));
                const uint8_t ack_marker = 1;
                ack.payload_len = sizeof(ack_marker);
                aether_peer_send_frame(n, p, &ack, &ack_marker);
            }
            n->frames_dropped++;
            free(decrypted);
            return;
        }

        if (local || broadcast) {
            char src[17];
            aether_hex(f->source, 8, src, sizeof(src));
            printf("\n[aether:%s] ", src);
            fwrite(plain, 1, plain_len, stdout);
            printf("\n");
            fflush(stdout);

            if (f->flags & AETHER_FLAG_ACK_REQUEST) {
                AetherFrame ack;
                aether_frame_init(&ack, AETHER_ACK);
                memcpy(ack.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
                memcpy(ack.dest, f->source, AETHER_NODE_ID_SIZE);
                memcpy(ack.causal_root + 16, mid.bytes, sizeof(mid.bytes));
                const uint8_t ack_marker = 1; /* force AEAD authentication of ACK header */
                ack.payload_len = sizeof(ack_marker);
                aether_peer_send_frame(n, p, &ack, &ack_marker);
            }
        }
        if (!local || broadcast)
            aether_forward_frame(n, p, f, plain);
        free(decrypted);
        return;
    }

    if (f->type == AETHER_ACK) {
        /* ACK metadata lives in the fixed header. Require a non-empty AEAD-
         * protected marker so source, destination and delivery ID are
         * authenticated too; zero-payload ACK headers were forgeable. */
        if (!aether_ack_frame_valid(n, p, f, plain, plain_len)) {
            n->deliveries_unmatched_acks++;
            n->frames_dropped++;
            free(decrypted);
            return;
        }
        char src[17], message_id[33];
        AetherMessageID id;
        memcpy(id.bytes, f->causal_root + 16, sizeof(id.bytes));
        aether_hex(f->source, 8, src, sizeof(src));
        sodium_bin2hex(message_id, sizeof(message_id), id.bytes, sizeof(id.bytes));
        bool matched = aether_pending_ack(n, &id, p->node_id);
        printf("[ack] %s id=%s status=%s pending=%zu\n", src, message_id,
               matched ? "matched" : "unmatched", n->pending_delivery_count);
        fflush(stdout);
    }

    free(decrypted);
}

/* -------------------------------------------------------------------------- */
/* Receive path – proper streaming reassembly                                 */
/* -------------------------------------------------------------------------- */

static int aether_receive_peer(AetherNode *n, size_t idx)
{
    AetherPeer *p = &n->peers[idx];
    uint8_t tmp[32768];
    ssize_t r = recv(p->fd, tmp, sizeof(tmp), 0);
    if (r == 0)
        return -1;
    if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -1;
    }

    if (p->rx_len + (size_t)r > AETHER_MAX_FRAME) {
        return -1;
    }
    if (p->rx_len + (size_t)r > p->rx_cap) {
        size_t nc = p->rx_cap;
        while (nc < p->rx_len + (size_t)r)
            nc *= 2;
        uint8_t *g = realloc(p->rx, nc);
        if (!g)
            return -1;
        p->rx = g;
        p->rx_cap = nc;
    }
    memcpy(p->rx + p->rx_len, tmp, (size_t)r);
    p->rx_len += (size_t)r;

    while (p->rx_len >= sizeof(AetherFrame)) {
        AetherFrame f;
        if (aether_frame_decode(p->rx, &f) != 0)
            return -1;

        size_t total = sizeof(AetherFrame) + f.payload_len;
        if (p->rx_len < total)
            break;

        /* Hyper-frame path (rare) */
        if (f.flags & AETHER_FLAG_HYPER_FRAME) {
            if (p->rx_len < sizeof(AetherHyperFrame))
                break;
            /* In a full implementation the lattice ciphertext would be
               decapsulated here with ML-KEM-768 and mixed into the ratchet.
               For this libsodium-only build we treat it as an extended
               classical handshake and fall through. */
            printf("[hyper] received lattice handshake from peer\n");
        }

        aether_handle_frame(n, p, &f, p->rx + sizeof(AetherFrame));
        if (p->send_failed)
            return -1; /* includes an outbound identity-pin mismatch */

        memmove(p->rx, p->rx + total, p->rx_len - total);
        p->rx_len -= total;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Listener / Connect                                                         */
/* -------------------------------------------------------------------------- */

static int aether_make_listener(const char *port)
{
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(NULL, port, &hints, &res) != 0)
        return -1;

    int fd = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0)
            continue;
        int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (bind(fd, it->ai_addr, it->ai_addrlen) == 0 && listen(fd, 256) == 0) {
            aether_set_nonblocking(fd);
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int aether_connect_peer(AetherNode *n, const char *host, const char *port)
{
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return -1;

    int result = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        int fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            aether_set_nonblocking(fd);
            AetherPeer *p = aether_node_add_peer(n, fd, it->ai_addr, it->ai_addrlen);
            if (!p) {
                close(fd);
                continue;
            }
            if (aether_send_hello(n, p, false) == 0) {
                result = 0;
                break;
            }
            aether_node_remove_peer(n, n->peer_count - 1);
        }
        close(fd);
    }
    freeaddrinfo(res);
    return result;
}

/* -------------------------------------------------------------------------- */
/* Runtime (non-blocking) peer connect                                       */
/* -------------------------------------------------------------------------- */

/*
 * Starts a connect() without blocking the caller. DNS resolution
 * (getaddrinfo) is still synchronous — that's typically fast (local
 * resolver cache / a few ms) and doing it properly async needs either a
 * worker thread or a resolver library; flagged as a known follow-up rather
 * than silently pretending this is fully async. The TCP connect itself,
 * which is what can actually hang for tens of seconds against a dead or
 * firewalled host, is non-blocking: we return immediately with the fd
 * registered in n->pending_connects, and the main poll loop watches it for
 * writability (or error) to know when it resolves.
 */
static int aether_connect_peer_expected_async(AetherNode *n, const char *host,
                                               const char *port,
                                               const uint8_t expected_id[AETHER_NODE_ID_SIZE])
{
    if (n->pending_connect_count >= AETHER_MAX_PEERS)
        return -1;

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return -1;

    int result = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        int fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0)
            continue;
        aether_set_nonblocking(fd);

        int rc = connect(fd, it->ai_addr, it->ai_addrlen);
        if (rc == 0) {
            /* Rare but possible (e.g. connecting to localhost) — completed
             * immediately, treat like the sync path. */
            AetherPeer *p = aether_node_add_peer(n, fd, it->ai_addr, it->ai_addrlen);
            if (p && expected_id) {
                memcpy(p->expected_node_id, expected_id, AETHER_NODE_ID_SIZE);
                p->has_expected_node_id = true;
            }
            if (p && aether_send_hello(n, p, false) == 0) {
                result = 0;
                break;
            }
            close(fd);
            continue;
        }
        if (errno != EINPROGRESS) {
            close(fd);
            continue;
        }

        AetherPendingConnect *pc = &n->pending_connects[n->pending_connect_count++];
        pc->fd = fd;
        snprintf(pc->host, sizeof(pc->host), "%s", host);
        snprintf(pc->port, sizeof(pc->port), "%s", port);
        pc->started_ms = aether_now_ms();
        if (expected_id) {
            memcpy(pc->expected_node_id, expected_id, AETHER_NODE_ID_SIZE);
            pc->has_expected_node_id = true;
        }
        result = 0;
        break;
    }
    freeaddrinfo(res);
    return result;
}

/* Manual operator-initiated connects have no pre-known identity. */
static int aether_connect_peer_async(AetherNode *n, const char *host, const char *port)
{
    return aether_connect_peer_expected_async(n, host, port, NULL);
}

/* Called each loop iteration for any pending_connects fd that poll() marked
 * writable (connect resolved, success or failure) or that has timed out. */
static void aether_finish_pending_connect(AetherNode *n, size_t idx, bool timed_out)
{
    AetherPendingConnect *pc = &n->pending_connects[idx];
    bool ok = false;
    bool peer_created = false;

    if (!timed_out) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(pc->fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
            struct sockaddr_storage addr;
            socklen_t alen = sizeof(addr);
            if (getpeername(pc->fd, (struct sockaddr *)&addr, &alen) == 0) {
                AetherPeer *p = aether_node_add_peer(n, pc->fd, (struct sockaddr *)&addr, alen);
                if (p) peer_created = true;
                if (p && pc->has_expected_node_id) {
                    memcpy(p->expected_node_id, pc->expected_node_id, AETHER_NODE_ID_SIZE);
                    p->has_expected_node_id = true;
                }
                if (p) {
                    if (aether_send_hello(n, p, false) == 0) {
                        ok = true;
                    } else {
                        aether_node_remove_peer(n, n->peer_count - 1);
                    }
                }
            }
        }
    }

    if (!ok) {
        if (pc->has_expected_node_id && !peer_created)
            aether_dht_note_dial_failure(n, pc->expected_node_id);
        fprintf(stderr, "connect failed %s:%s%s\n", pc->host, pc->port,
                timed_out ? " (timeout)" : "");
        close(pc->fd);
    }

    if (idx != n->pending_connect_count - 1)
        n->pending_connects[idx] = n->pending_connects[n->pending_connect_count - 1];
    n->pending_connect_count--;
}

/* -------------------------------------------------------------------------- */
/* Maintenance                                                                */
/* -------------------------------------------------------------------------- */

static void aether_maintenance(AetherNode *n)
{
    uint64_t now = aether_now_ms();

    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *pending = &n->pending_deliveries[i];
        if (pending->used && now - pending->created_ms >= AETHER_DELIVERY_TIMEOUT_MS) {
            aether_journal_remove(n, &pending->id, pending->peer_id);
            pending->used = false;
            n->pending_delivery_count--;
            if (pending->payload) {
                sodium_memzero(pending->payload, pending->payload_len);
                free(pending->payload);
                n->pending_delivery_bytes -= pending->payload_len;
                pending->payload = NULL;
                pending->payload_len = 0;
            }
            n->deliveries_expired++;
            continue;
        }
        if (pending->used && pending->retries < AETHER_DELIVERY_MAX_RETRIES &&
            now >= pending->next_retry_ms) {
            for (size_t j = 0; j < n->peer_count; j++) {
                AetherPeer *peer = &n->peers[j];
                if (peer->state == PEER_ESTABLISHED && peer->identified &&
                    sodium_memcmp(peer->node_id, pending->peer_id, AETHER_NODE_ID_SIZE) == 0) {
                    (void)aether_peer_send_frame(n, peer, &pending->frame, pending->payload);
                    break;
                }
            }
            uint64_t delay = AETHER_DELIVERY_RETRY_BASE_MS;
            if (pending->retries > 0) {
                unsigned shift = pending->retries > 4 ? 4 : pending->retries;
                delay <<= shift;
            }
            if (delay > 16000ULL) delay = 16000ULL;
            pending->next_retry_ms = now + delay;
            pending->next_retry_wall_ms = aether_wall_ms() + delay;
            if (aether_journal_store(n, pending) != 0)
                fprintf(stderr, "[delivery] retry deadline persistence failed\\n");
        }
    }

    for (size_t i = 0; i < n->peer_count; ) {
        AetherPeer *p = &n->peers[i];
        if (now - p->last_seen_ms > AETHER_PEER_TIMEOUT_MS) {
            aether_node_remove_peer(n, i);
            continue;
        }
        if (p->state == PEER_ESTABLISHED &&
            now - p->last_ping_ms > AETHER_HEARTBEAT_MS) {
            AetherFrame ping;
            aether_frame_init(&ping, AETHER_PING);
            memcpy(ping.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
            ping.payload_len = 8;
            uint64_t ts = aether_htonll(now);
            p->ping_sent_ms = now;
            p->last_ping_ms = now;
            aether_peer_send_frame(n, p, &ping, (const uint8_t *)&ts);
        }
        i++;
    }

    if (now - n->dht_last_bootstrap_ms >= AETHER_DHT_BOOTSTRAP_MS) {
        n->dht_last_bootstrap_ms = now;
        aether_dht_bootstrap_round(n);
    }
    if (now - n->dht_last_reconnect_ms >= 1000ULL) {
        n->dht_last_reconnect_ms = now;
        aether_dht_reconnect_round(n);
    }

    if (now - n->last_route_gossip_ms >= AETHER_ROUTE_GOSSIP_MS) {
        n->last_route_gossip_ms = now;
        /* dest(32)+cost(4)+lat(4)+pred(4)+horizon(8)+from(8)+until(8) = 68 */
        uint8_t payload[68 * 48];
        size_t off = 0;
        for (size_t i = 0; i < n->route_count && i < 48; i++) {
            AetherRoute *r = &n->routes[i];
            memcpy(payload + off, r->destination, AETHER_NODE_ID_SIZE);
            off += AETHER_NODE_ID_SIZE;
            uint32_t c = htonl(r->cost);
            uint32_t l = htonl(r->latency);
            uint32_t pr = htonl(r->predicted_latency);
            uint64_t h = aether_htonll(r->lightcone_horizon);
            uint64_t vf = aether_htonll(r->valid_from_ms);
            uint64_t vu = aether_htonll(r->valid_until_ms);
            memcpy(payload + off, &c, 4); off += 4;
            memcpy(payload + off, &l, 4); off += 4;
            memcpy(payload + off, &pr, 4); off += 4;
            memcpy(payload + off, &h, 8); off += 8;
            memcpy(payload + off, &vf, 8); off += 8;
            memcpy(payload + off, &vu, 8); off += 8;
        }
        if (off) {
            for (size_t i = 0; i < n->peer_count; i++) {
                AetherPeer *p = &n->peers[i];
                if (p->state != PEER_ESTABLISHED)
                    continue;
                AetherFrame f;
                aether_frame_init(&f, AETHER_LIGHTCONE_ADV);
                memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
                f.payload_len = (uint32_t)off;
                aether_peer_send_frame(n, p, &f, payload);
            }
        }
    }

    {
        uint64_t wall = aether_wall_ms();
        for (size_t i = 0; i < n->route_count; ) {
            AetherRoute *r = &n->routes[i];
            bool stale = (now - r->last_update_ms > AETHER_ROUTE_TIMEOUT_MS);
            bool expired = (r->valid_until_ms && wall > r->valid_until_ms);
            if (stale || expired) {
                n->routes[i] = n->routes[n->route_count - 1];
                n->route_count--;
                continue;
            }
            i++;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Commands                                                                   */
/* -------------------------------------------------------------------------- */

static void aether_command_send(AetherNode *n, const char *target, const char *msg){
    if (!target || !msg)
        return;

    AetherFrame f;
    aether_frame_init(&f, AETHER_DATA);
    memcpy(f.source, n->identity.public_key, AETHER_NODE_ID_SIZE);
    f.flags = AETHER_FLAG_ACK_REQUEST | AETHER_FLAG_CAUSAL;
    f.payload_len = (uint32_t)strlen(msg);
    char message_id[33];
    sodium_bin2hex(message_id, sizeof(message_id), f.causal_root + 16, 16);
    printf("[send] id=%s\n", message_id);
    fflush(stdout);

    if (strcmp(target, "all") == 0) {
        f.flags |= AETHER_FLAG_BROADCAST;
        for (size_t i = 0; i < n->peer_count; i++) {
            AetherPeer *p = &n->peers[i];
            if (p->state != PEER_ESTABLISHED)
                continue;
            aether_peer_send_frame(n, p, &f, (const uint8_t *)msg);
        }
        return;
    }

    uint8_t dest[AETHER_NODE_ID_SIZE];
    if (strlen(target) != AETHER_NODE_ID_SIZE * 2)
        return;
    if (sodium_hex2bin(dest, sizeof(dest), target, strlen(target), NULL, NULL, NULL) != 0)
        return;
    memcpy(f.dest, dest, AETHER_NODE_ID_SIZE);

    AetherPeer *r = aether_route_lookup(n, dest, f.lightcone_deadline);
    if (r) {
        aether_peer_send_frame(n, r, &f, (const uint8_t *)msg);
        return;
    }
    f.flags |= AETHER_FLAG_BROADCAST;
    for (size_t i = 0; i < n->peer_count; i++) {
        AetherPeer *p = &n->peers[i];
        if (p->state != PEER_ESTABLISHED)
            continue;
        aether_peer_send_frame(n, p, &f, (const uint8_t *)msg);
    }
}

static void aether_command(AetherNode *n, char *line)
{
    char *cmd = strtok(line, " \t\r\n");
    if (!cmd)
        return;

    if (strcmp(cmd, "send") == 0) {
        char *t = strtok(NULL, " \t\r\n");
        char *m = strtok(NULL, "\r\n");
        if (!t || !m) {
            puts("send <all|node-hex> <msg>");
            return;
        }
        aether_command_send(n, t, m);
    } else if (strcmp(cmd, "store") == 0) {
        char *d = strtok(NULL, "\r\n");
        if (!d)
            return;
        AetherCausalCapsule *c = aether_capsule_store(n, (const uint8_t *)d, strlen(d),
                                                      NULL, 1, NULL);
        if (c) {
            char h[AETHER_HASH_SIZE * 2 + 1];
            aether_hex(c->content_hash, AETHER_HASH_SIZE, h, sizeof(h));
            printf("%s\n", h);
        }
    } else if (strcmp(cmd, "causal") == 0) {
        char *th = strtok(NULL, " \t\r\n");
        char *d = strtok(NULL, "\r\n");
        if (!th || !d) {
            puts("causal <threshold> <data>");
            return;
        }
        uint8_t t = (uint8_t)atoi(th);
        AetherCausalCapsule *c = aether_capsule_store(n, (const uint8_t *)d, strlen(d),
                                                      NULL, t, NULL);
        if (c) {
            char h[AETHER_HASH_SIZE * 2 + 1];
            aether_hex(c->content_hash, AETHER_HASH_SIZE, h, sizeof(h));
            printf("%s thresh=%u\n", h, c->reconstruction_threshold);
        }
    } else if (strcmp(cmd, "get") == 0) {
        char *ht = strtok(NULL, " \t\r\n");
        if (!ht)
            return;
        uint8_t hash[AETHER_HASH_SIZE];
        if (sodium_hex2bin(hash, sizeof(hash), ht, strlen(ht), NULL, NULL, NULL) != 0)
            return;
        AetherCausalCapsule *c = aether_capsule_find(n, hash);
        if (c && c->data) {
            fwrite(c->data, 1, c->length, stdout);
            putchar('\n');
        } else {
            puts("not found / incomplete");
        }
    } else if (strcmp(cmd, "agent") == 0) {
        char *code = strtok(NULL, "\r\n");
        if (!code)
            return;
        AetherAgent *a = aether_agent_spawn(n, (const uint8_t *)code, strlen(code), NULL);
        if (a) {
            char id[17];
            aether_hex(a->id, 8, id, sizeof(id));
            printf("agent %s\n", id);
        }
    } else if (strcmp(cmd, "connect") == 0) {
        char *host = strtok(NULL, " \t\r\n");
        char *port = strtok(NULL, " \t\r\n");
        if (!host || !port) {
            puts("usage: connect <host> <port>");
            return;
        }
        if (aether_connect_peer_async(n, host, port) != 0)
            printf("connect start failed %s:%s\n", host, port);
        else
            printf("connecting %s:%s\n", host, port);
    } else if (strcmp(cmd, "peers") == 0) {
        for (size_t i = 0; i < n->peer_count; i++) {
            AetherPeer *p = &n->peers[i];
            char id[17];
            if (p->identified)
                aether_hex(p->node_id, 8, id, sizeof(id));
            else
                snprintf(id, sizeof(id), "unknown");
            printf("%zu %s rtt=%u pred=%u state=%d %s\n",
                   i, id, p->rtt_ms, p->predicted_rtt_ms, p->state, p->address);
        }
    } else if (strcmp(cmd, "routes") == 0) {
        uint64_t wall = aether_wall_ms();
        for (size_t i = 0; i < n->route_count; i++) {
            char d[17], v[17];
            AetherRoute *r = &n->routes[i];
            aether_hex(r->destination, 8, d, sizeof(d));
            aether_hex(r->via, 8, v, sizeof(v));
            printf("%s via %s cost=%u lat=%u pred=%u trust=%u "
                   "window=[%" PRIu64 "..%" PRIu64 "] arr=%" PRIu64 "\n",
                   d, v, r->cost, r->latency, r->predicted_latency, r->trust,
                   r->valid_from_ms, r->valid_until_ms,
                   wall + (uint64_t)r->predicted_latency);
        }
    } else if (strcmp(cmd, "dht") == 0) {
        uint64_t now = aether_now_ms();
        size_t total = 0;
        for (size_t bi = 0; bi < AETHER_DHT_BUCKETS; bi++) {
            AetherDHTBucket *b = &n->dht_buckets[bi];
            for (size_t ci = 0; ci < b->count; ci++) {
                AetherDHTContact *c = &b->contacts[ci];
                char id[17];
                aether_hex(c->node_id, 8, id, sizeof(id));
                printf("bucket=%zu %s %s age=%" PRIu64 "ms\n",
                       bi, id, c->address, now - c->last_seen_ms);
                total++;
            }
        }
        printf("total=%zu\n", total);
    } else if (strcmp(cmd, "objects") == 0) {
        for (size_t i = 0; i < n->object_count; i++) {
            char h[17];
            aether_hex(n->objects[i].content_hash, 8, h, sizeof(h));
            printf("%s %zuB thresh=%u frags=%u refs=%u\n",
                   h, n->objects[i].length,
                   n->objects[i].reconstruction_threshold,
                   n->objects[i].fragment_count,
                   n->objects[i].references);
        }
    } else if (strcmp(cmd, "agents") == 0) {
        for (size_t i = 0; i < n->agent_count; i++) {
            char id[17];
            aether_hex(n->agents[i].id, 8, id, sizeof(id));
            printf("%s active=%d mobile=%d\n",
                   id, n->agents[i].active, n->agents[i].mobile);
        }
    } else if (strcmp(cmd, "id") == 0) {
        char id[AETHER_NODE_ID_SIZE * 2 + 1];
        aether_hex(n->identity.public_key, AETHER_NODE_ID_SIZE, id, sizeof(id));
        printf("%s\n", id);
        char hr[17];
        aether_hex(n->identity.history_root, 8, hr, sizeof(hr));
        printf("history %s depth=%zu\n", hr, n->identity.history_len);
    } else if (strcmp(cmd, "stats") == 0) {
        printf("uptime=%" PRIu64 "s\n", (aether_now_ms() - n->started_ms) / 1000);
        printf("peers=%zu routes=%zu objects=%zu agents=%zu\n",
               n->peer_count, n->route_count, n->object_count, n->agent_count);
        printf("rx=%" PRIu64 " tx=%" PRIu64 " fwd=%" PRIu64 " drop=%" PRIu64 "\n",
               n->frames_rx, n->frames_tx, n->frames_forwarded, n->frames_dropped);
        printf("bytes-rx=%" PRIu64 " bytes-tx=%" PRIu64 "\n", n->bytes_rx, n->bytes_tx);
        printf("delivery-pending=%zu pending-bytes=%zu retried=%" PRIu64
               " acked=%" PRIu64 " expired=%" PRIu64 " unmatched-acks=%" PRIu64 "\n",
               n->pending_delivery_count, n->pending_delivery_bytes, n->deliveries_retried,
               n->deliveries_acked, n->deliveries_expired, n->deliveries_unmatched_acks);
    } else if (strcmp(cmd, "__bridge_end") == 0) {
        /* Private stdin protocol used by the loopback bridge to delimit the
         * synchronous output for one command. */
        char *token = strtok(NULL, " \\t\\r\\n");
        if (token && strlen(token) == 32)
            printf("__AETHER_BRIDGE_END__%s\\n", token);
    } else if (strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0) {
        atomic_store(&n->running, false);
    } else if (strcmp(cmd, "help") == 0) {
        puts("send <all|hex> <msg>");
        puts("store <data>");
        puts("causal <thresh> <data>");
        puts("get <sha256>");
        puts("agent <code>");
        puts("connect <host> <port>");
        puts("peers routes dht objects agents id stats quit");
    }
}

/* -------------------------------------------------------------------------- */
/* Main                                                                       */
/* -------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    /* The browser bridge reads command results from stdout. Keep each line
     * immediately visible when stdout is a pipe rather than a terminal. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2 || ((argc - 2) % 2) != 0) {
        fprintf(stderr, "usage: %s <listen-port> [peer-host peer-port]...\n", argv[0]);
        return 1;
    }
    if (sodium_init() < 0)
        return 1;

    signal(SIGINT, aether_signal_handler);
    signal(SIGTERM, aether_signal_handler);
    signal(SIGPIPE, SIG_IGN);

    /* AetherNode is ~9.6MB (dominated by routes[8192], objects[16384], and
     * the DHT bucket table) — larger than the default 8MB Linux thread
     * stack. It must NOT be a plain stack-local; `static` places it in the
     * BSS segment instead. (This was already true before the DHT table was
     * added — the struct was already ~9.2MB — so this fixes a pre-existing
     * startup crash, not one introduced this session.) */
    static AetherNode node;
    memset(&node, 0, sizeof(node));
    node.listen_fd = -1;
    node.started_ms = aether_now_ms();
    atomic_store(&node.running, true);

    /* Identity file path scoped per-instance: default to the listen port
     * (".aether/identity-<port>.bin") so multiple node instances launched
     * from the same working directory each get their own keypair instead
     * of silently sharing one. AETHER_IDENTITY_FILE env var overrides this
     * for anyone who wants an explicit path instead. */
    char identity_path[256];
    const char *identity_override = getenv("AETHER_IDENTITY_FILE");
    if (identity_override)
        snprintf(identity_path, sizeof(identity_path), "%s", identity_override);
    else
        snprintf(identity_path, sizeof(identity_path), "%s/identity-%s.bin",
                 AETHER_IDENTITY_DIR, argv[1]);

    if (aether_identity_init(&node.identity, identity_path) != 0) {
        fprintf(stderr, "identity failed\n");
        return 1;
    }

    node.listen_fd = aether_make_listener(argv[1]);
    if (node.listen_fd < 0) {
        perror("listen");
        return 1;
    }
    snprintf(node.delivery_dir, sizeof(node.delivery_dir), "%s/deliveries-%s", AETHER_IDENTITY_DIR, argv[1]);
    if (mkdir(AETHER_IDENTITY_DIR, 0700) < 0 && errno != EEXIST) {
        perror("identity directory"); return 1;
    }
    if (mkdir(node.delivery_dir, 0700) < 0 && errno != EEXIST) {
        perror("delivery journal directory"); return 1;
    }
    snprintf(node.inbox_dir, sizeof(node.inbox_dir), "%s/inbox-%s", AETHER_IDENTITY_DIR, argv[1]);
    if (mkdir(node.inbox_dir, 0700) < 0 && errno != EEXIST) {
        perror("durable inbox directory"); return 1;
    }
    int inbox_dfd = aether_open_private_dir(node.inbox_dir);
    if (inbox_dfd < 0) { perror("unsafe durable inbox directory"); return 1; }
    close(inbox_dfd);
    snprintf(node.endpoint_dir, sizeof(node.endpoint_dir), "%s/endpoints-%s", AETHER_IDENTITY_DIR, argv[1]);
    if (mkdir(node.endpoint_dir, 0700) < 0 && errno != EEXIST) {
        perror("authenticated endpoint directory"); return 1;
    }
    if (aether_endpoint_load(&node) != 0) {
        fprintf(stderr, "authenticated endpoint recovery failed\\n"); return 1;
    }
    if (aether_journal_load(&node) != 0) {
        fprintf(stderr, "delivery journal recovery failed\\n"); return 1;
    }
    if (node.pending_delivery_count)
        fprintf(stderr, "[delivery] recovered %zu pending message(s) from journal\\n", node.pending_delivery_count);

    node.listen_port = (uint16_t)strtoul(argv[1], NULL, 10);

    char identity[17];
    aether_hex(node.identity.public_key, 8, identity, sizeof(identity));
    printf("\nAETHER Ξ  NODE %s  LISTEN %s\n\n", identity, argv[1]);

    for (int i = 2; i < argc; i += 2) {
        if (aether_connect_peer(&node, argv[i], argv[i + 1]) != 0)
            fprintf(stderr, "connect failed %s:%s\n", argv[i], argv[i + 1]);
    }

    uint64_t last_maint = aether_now_ms();

    while (atomic_load(&node.running) && !g_stop) {
        /* Remove poisoned streams before building the poll set. A send may
         * have timed out after writing only part of a frame; shutdown wakes
         * poll, and this guard prevents any later frame from reusing it. */
        for (size_t i = 0; i < node.peer_count; ) {
            if (node.peers[i].send_failed) {
                aether_node_remove_peer(&node, i);
                continue;
            }
            i++;
        }
        struct pollfd fds[AETHER_MAX_PEERS * 2 + 2];
        size_t count = 0;
        fds[count++] = (struct pollfd){ .fd = node.listen_fd, .events = POLLIN };
        fds[count++] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN };
        for (size_t i = 0; i < node.peer_count; i++)
            fds[count++] = (struct pollfd){ .fd = node.peers[i].fd, .events = POLLIN };

        /* Pending async connects share the same array, watched for
         * writability (POSIX: a connecting socket becomes writable once
         * connect() resolves, success or failure — actual result is read
         * via SO_ERROR in aether_finish_pending_connect). We stash each
         * one's fds[] slot index by matching fd back up after poll(). */
        size_t pending_base = count;
        for (size_t i = 0; i < node.pending_connect_count; i++)
            fds[count++] = (struct pollfd){ .fd = node.pending_connects[i].fd, .events = POLLOUT };

        int ready = poll(fds, (nfds_t)count, 200);
        if (ready < 0 && errno != EINTR)
            break;

        if (ready > 0 && (fds[0].revents & POLLIN)) {
            for (;;) {
                struct sockaddr_storage addr;
                socklen_t alen = sizeof(addr);
                int fd = accept(node.listen_fd, (struct sockaddr *)&addr, &alen);
                if (fd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    break;
                }
                aether_set_nonblocking(fd);
                /* Do NOT proactively send our own HELLO here. Session-key
                 * derivation (aether_peer_derive_session) requires exactly
                 * one side to derive as initiator and the other as
                 * responder for tx/rx keys to match — that asymmetry comes
                 * from "whoever dials sends the first HELLO; whoever
                 * accepts only ever replies to one." If both sides send an
                 * unprompted initial HELLO (as this used to, right here),
                 * both ends independently take the "I'm replying" branch
                 * in aether_handle_frame and both derive session keys with
                 * initiator=false — producing keys that don't match on
                 * either side, so every encrypted frame from then on
                 * (starting with AUTH) fails to decrypt and the handshake
                 * hangs forever at HELLO_RECEIVED. Confirmed by actually
                 * running two nodes against each other — session never
                 * reached ESTABLISHED before this fix. The accepting side
                 * just registers the peer and waits for their HELLO. */
                aether_node_add_peer(&node, fd, (struct sockaddr *)&addr, alen);
            }
        }

        if (ready > 0 && (fds[1].revents & POLLIN)) {
            char line[16384];
            if (fgets(line, sizeof(line), stdin))
                aether_command(&node, line);
            else
                atomic_store(&node.running, false);
        }

        /* Resolve any pending async connects: writable/error means the
         * connect() call finished (check SO_ERROR for outcome); otherwise
         * check for timeout. Iterate backwards so removals (which swap the
         * last element into idx) don't skip an entry. */
        {
            uint64_t now = aether_now_ms();
            for (size_t i = node.pending_connect_count; i > 0; i--) {
                size_t idx = i - 1;
                int pfd = node.pending_connects[idx].fd;
                bool resolved = false;
                for (size_t j = pending_base; j < count; j++) {
                    if (fds[j].fd == pfd &&
                        (fds[j].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
                        resolved = true;
                        break;
                    }
                }
                bool timed_out = !resolved &&
                    (now - node.pending_connects[idx].started_ms >= AETHER_CONNECT_TIMEOUT_MS);
                if (resolved || timed_out)
                    aether_finish_pending_connect(&node, idx, timed_out && !resolved);
            }
        }

        for (size_t i = 0; i < node.peer_count; ) {
            short ev = 0;
            for (size_t j = 2; j < count; j++) {
                if (fds[j].fd == node.peers[i].fd) {
                    ev = fds[j].revents;
                    break;
                }
            }
            if (ev & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
                if (aether_receive_peer(&node, i) != 0) {
                    aether_node_remove_peer(&node, i);
                    continue;
                }
            }
            i++;
        }

        uint64_t now = aether_now_ms();
        if (now - last_maint >= AETHER_MAINTENANCE_MS) {
            aether_maintenance(&node);
            last_maint = now;
        }
    }

    for (size_t i = 0; i < node.peer_count; i++) {
        AetherFrame bye;
        aether_frame_init(&bye, AETHER_BYE);
        memcpy(bye.source, node.identity.public_key, AETHER_NODE_ID_SIZE);
        aether_peer_send_frame(&node, &node.peers[i], &bye, NULL);
    }
    while (node.peer_count)
        aether_node_remove_peer(&node, node.peer_count - 1);

    for (size_t i = 0; i < AETHER_MAX_PENDING_DELIVERIES; i++) {
        AetherPendingDelivery *pending = &node.pending_deliveries[i];
        if (pending->payload) {
            sodium_memzero(pending->payload, pending->payload_len);
            free(pending->payload);
            pending->payload = NULL;
        }
    }

    for (size_t i = 0; i < node.object_count; i++) {
        if (node.objects[i].data) {
            sodium_memzero(node.objects[i].data, node.objects[i].length);
            free(node.objects[i].data);
        }
        for (uint8_t j = 0; j < node.objects[i].fragment_count; j++)
            free(node.objects[i].fragments[j]);
    }

    if (node.listen_fd >= 0)
        close(node.listen_fd);
    sodium_memzero(&node.identity, sizeof(node.identity));
    return 0;
}