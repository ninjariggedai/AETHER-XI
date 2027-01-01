# AETHER XI — Architecture direction

## Purpose

AETHER XI is an experimental peer-to-peer transport and distributed-systems foundation. Its existing implementation is a starting point, not a finished agent platform. The architecture should evolve from a reliable, secure node fabric toward a capability-governed substrate on which independent agent runtimes and applications can communicate.

## Existing implementation (source-level inventory)

The C node currently contains native networking, peer discovery, routing and DHT-oriented functionality, Ed25519 identity primitives, ChaCha20-Poly1305 encrypted data frames, and command-line operations for peers, routes, objects, agents, identity, statistics, and data operations.

The Python bridge starts a native node process and exposes a loopback HTTP interface for status, peers, routes, logs, and commands. It remains a development bridge: it binds to loopback, enforces bounded JSON command bodies, requires an exact loopback Origin/Host pair for browser writes, rejects non-JSON writes, and serializes CLI command windows. It has no user authentication, and command output attribution remains timing-based rather than request-correlated. Origin/Host checks are browser CSRF and DNS-rebinding defenses, not authentication against other local processes.

CI compiles the C source against libsodium, checks Python/shell/browser-JavaScript syntax, tests native frame decoder rejection boundaries, runs a socket backpressure regression that verifies nonblocking writes complete when writable, time out under sustained backpressure, and poison streams after partial frame failure, runs peer-scoped duplicate-suppression, DHT outbound identity-pin substitution, durable authenticated endpoint-book persistence/recovery and unsafe-directory rejection, bounded DHT reconnect-backoff, write-ahead journal failure, durable receiver inbox restart/corruption, journal v2 retry/expiry metadata recovery, endpoint-book v2 cooldown recovery, and journal symlink regressions, runs 200,000 deterministic randomized/mutated decoder inputs under AddressSanitizer and UndefinedBehaviorSanitizer, exercises native startup and clean shutdown, and runs a three-process test that authenticates one sender with two peers, delivers encrypted broadcast DATA to both, and checks both peer-scoped ACKs echo and match the same delivery identifier. It also exercises the local HTTP bridge's status/UI/command endpoints and rejects missing or foreign Origin, hostile Host, and non-JSON writes. These are targeted regression checks, not full protocol conformance, comprehensive fuzzing, interoperability, or a security certification.

## Architectural direction

### 1. Transport and protocol
- Define a versioned, length-bounded wire format with explicit message type, protocol version, sender identity, message identifier, sequence/epoch, and payload length.
- Direct-peer delivery now has a bounded pending table, a write-ahead journal for ACK-requested DATA, startup recovery, authenticated peer-scoped ACK removal, and scheduled retries over an already-established session to the exact recorded peer identity. DHT-discovered outbound connections now pin the expected node ID and reject a different HELLO identity before session establishment. Automatic DHT dialing is restricted to endpoints learned from a completed identity-signature handshake; unauthenticated gossip remains discovery-only and cannot nominate an automatic outbound target. Authenticated endpoint records are persisted per node identity using directory-relative atomic replacement, file and directory synchronization, component-by-component O_NOFOLLOW path traversal, owner/mode checks, strict record validation, and a bounded recovery scan. Unauthenticated gossip is never persisted as trusted endpoint state. Authenticated endpoint reconnect now runs independently of the slower DHT lookup cycle, caps concurrent attempts per round, and applies jittered exponential backoff up to five minutes after failed connects or sessions. Journal v2 persists delivery creation/expiry and retry scheduling metadata; endpoint-book v2 persists authenticated reconnect failure counters and cooldown deadlines, restoring only bounded future deadlines. End-to-end routed receipts are not implemented. See [reliable delivery design](delivery.md) for exact semantics and remaining limits.
- DATA/ACK frames preserve a 128-bit delivery identifier in bytes 16–31 of the `causal_root` field. ACKs echo that identifier; the sender maintains a bounded pending table keyed by direct peer identity and message ID. Pending payloads are journaled before transmission, restored on startup, and retried on matching authenticated live sessions. Pending records carry a persisted wall-clock creation time, absolute expiry, retry count, and next-retry deadline in journal v2; expired and future-dated records are rejected during recovery. Legacy v1 records receive one bounded recovery window because they lack durable time metadata. Authenticated endpoint reconnect is automated with bounded concurrency and jittered backoff; endpoint-book v2 persists failure counters and cooldown deadlines, while recovery clears expired or implausibly distant deadlines. There is no end-to-end routed receipt state. See [the current wire notes](protocol.md) and [delivery semantics](delivery.md). Reject stale, malformed, oversized, or unauthenticated frames before expensive processing.
- Specify delivery semantics (best effort, acknowledged, or durable) per message class. Do not imply reliable delivery where it is not implemented.
- Expand the current three-node broadcast test into protocol conformance tests; add packet loss, duplicate/replay, malformed-frame, reconnect, and multi-node topology tests; add fuzzing.

### 2. Identity and trust
- Separate cryptographic identity from authorization. A valid signature proves key possession, not that a peer is trusted or an action is permitted.
- DHT-advertised node IDs and endpoints are discovery hints from an authenticated relay, not trusted identities by themselves. Outbound DHT dials carry the advertised node ID into connection state and reject a HELLO that claims a different node ID. Both sides now verify the remote AUTH/AUTH_OK signature against the identity, ephemeral key, and history root claimed in HELLO before treating the session as established. A peer's advertised dial endpoint is promoted into the local DHT table only after that signature check succeeds; contacts learned from DHT replies remain unverified discovery hints and are identity-pinned when dialed. Once an endpoint is marked authenticated, later unauthenticated DHT gossip for the same node ID cannot overwrite it. Authenticated endpoints are persisted in a per-instance endpoint book and revalidated at startup; the record digest detects accidental corruption, not a malicious local writer able to rewrite both record and digest. Endpoint recovery rejects symlinked, non-owner, or group/world-accessible endpoint directories and files, malformed records, and oversized directory scans. Manual operator-entered bootstrap connects remain unpinned because the operator has not supplied an expected identity. Automatic reconnect uses bounded jittered exponential backoff; endpoint-book v2 persists failure counters and cooldown deadlines, with legacy v1 endpoint records migrated on recovery.
- Define key rotation, revocation, peer enrollment, trust policy, and recovery procedures.
- Use authenticated session establishment and explicit replay protection. Review nonce and key lifecycle invariants before production use.

### 3. Agent capability plane
- Treat agents as principals with signed manifests and explicit capabilities, not as privileged strings or arbitrary commands.
- Scope permissions by resource, operation, peer, duration, and budget. Require policy evaluation at the receiving boundary.
- Separate model execution from transport. Support multiple model providers and local runtimes without coupling the mesh protocol to any one vendor.
- Make delegation auditable: task identity, issuer, capability, expiry, provenance, and result integrity.

### 4. Data and event plane
- Distinguish transient messages, replicated objects, and durable journal events.
- Define consistency, retention, replication, deletion, and conflict-resolution semantics explicitly.
- Hash chains can detect accidental or partial modification but are not authenticated against an attacker who can rewrite the complete journal. Add signatures or a keyed integrity mechanism with protected keys if adversarial tamper evidence is required.

### 5. Control plane and operations
- Keep administrative control local by default. Add authentication, origin validation, CSRF protection, strict command allowlists, request limits, and structured command responses before any broader exposure.
- Replace timing-based stdout attribution with request-correlated protocol responses from the native node.
- Emit telemetry only from real node events and label its source, timestamp, freshness, and confidence.

## Roadmap status

The detailed evidence-based completion ledger is maintained in [roadmap.md](roadmap.md). The native build, baseline three-process encrypted broadcast, peer-scoped ACK matching, lost-ACK retransmission, sender restart recovery, durable inbox checks, authenticated endpoint recovery, and targeted storage/security tests are implemented and exercised by CI.

The remaining delivery work includes independent fan-out failure assertions, the full negative-ACK matrix, session/replay fault tests, deterministic crash and disk-full recovery, journal compaction, and coverage-guided fuzzing. Identity rotation/revocation, peer enrollment and authorization policy, authenticated request-correlated control, event provenance, inbox lifecycle, and the agent capability/delegation plane are not complete. These are explicit roadmap gates, not implied by the existing transport tests.

## Public website and demonstration boundary

The GitHub Pages site is static and does not run native nodes or host a live mesh. The Interactive Protocol Lab is a browser-side explanatory simulation of peer-scoped broadcast, ACK loss, retries, and disconnects. It does not perform cryptography, real network I/O, DHT routing, or performance measurement. Any future live telemetry must be backed by authenticated node data and clearly expose source and freshness.
