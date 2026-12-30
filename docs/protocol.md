# AETHER XI — Current wire-format notes

This document describes the native frame layout implemented in `src/aether_xi_control.c`. It is an implementation snapshot, not a finalized interoperability specification. Changes to this layout require an explicit protocol-version decision and compatibility tests.

## Fixed header

The current packed frame header is 130 bytes. Multi-byte integers are encoded in network byte order.

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 4 | Magic | `AETHER_MAGIC` |
| 4 | 2 | Version | Must equal `AETHER_VERSION` |
| 6 | 2 | Type | Native frame type |
| 8 | 4 | Flags | Includes encrypted, ACK-request, broadcast and causal bits |
| 12 | 1 | TTL | Forwarding hop budget |
| 13 | 1 | Priority | Frame priority |
| 14 | 8 | Sequence | Per-node sequence counter |
| 22 | 8 | Lightcone deadline | Wall-clock deadline |
| 30 | 32 | Source | Ed25519 node public identity |
| 62 | 32 | Destination | Target node identity |
| 94 | 32 | Causal root | Causal metadata / delivery identifier |
| 126 | 4 | Payload length | Wire payload length, including AEAD tag when encrypted |

The receiver checks the magic, exact protocol version, supported frame type, known flag-bit mask, and maximum payload length. Native unit tests cover valid headers plus rejection of unknown types, undefined flags, oversized payloads, invalid versions, and invalid magic. A broader validation matrix (legal per-type flag combinations, TTL bounds, deadline policy, destination rules, and per-type payload constraints) remains necessary.

## DATA delivery identifier and ACK

For `AETHER_DATA` and `AETHER_ACK`, bytes 16–31 of the 32-byte `causal_root` field carry a randomly generated 128-bit delivery identifier.

- The sender creates the identifier when initializing the DATA frame.
- The send path preserves it while writing the first 16 bytes of the field from the local history-root prefix.
- The receiver copies the identifier into its ACK. ACKs carry a one-byte marker payload so the session AEAD authenticates the entire fixed header (including source, destination, and delivery identifier); zero-payload ACKs would leave those header fields unauthenticated.
- The sender prints the identifier on send and ACK receipt, allowing the current three-process integration test to assert an exact match from both directly connected peers.
- A duplicate DATA frame with the same identifier from the same authenticated immediate peer is dropped from application delivery but causes another ACK when ACK was requested. Transit-only DATA uses an in-memory seen cache scoped by authenticated peer identity plus message ID. For DATA addressed locally or accepted as broadcast, the receiver commits a durable inbox record keyed by authenticated sender identity plus message ID before ACK. The record stores the payload and a BLAKE2b corruption-detection digest; after receiver restart, a repeated delivery validates the existing record and returns another ACK without repeating the receive-path event. Reusing the same sender/message ID with different content is a conflict and is not ACKed. Invalid or conflicting existing records fail closed.

**Current sender-side tracking:** the sender now records each locally-originated ACK-requested DATA transmission in a bounded in-memory pending table, keyed by the 128-bit message identifier and the directly connected peer identity. An ACK clears only the matching peer/message record; unrelated or unsolicited ACKs are counted as unmatched. Pending entries expire after 60 seconds and are surfaced in `stats` as pending, acknowledged, expired, and unmatched counts. The three-node test verifies both broadcast ACKs match their respective peer-scoped records.

**Current retry behavior:** the sender retains a copy of locally-originated ACK-requested DATA payloads and frame metadata in a bounded in-memory queue. Payloads are limited to 64 KiB each and 16 MiB total queued payload memory. Retries preserve the 128-bit delivery identifier while `aether_peer_send_frame` assigns a fresh transport sequence and re-encrypts for the current session. The retry schedule starts at 1 second and backs off to a 16-second ceiling, with at most five retransmissions inside the 60-second delivery window. ACK receipt releases the retained payload; expiry and shutdown securely clear retained payload bytes. Retries target the same authenticated peer identity and can resume if that identity reconnects before expiry.

**Durable pending-delivery journal:** pending DATA records are stored under `.aether/deliveries-<listen-port>/` as one file per delivery/peer pair. Each record contains the original frame metadata, peer identity, plaintext payload, format version, and a BLAKE2b corruption-detection checksum. Writes are write-ahead: an ACK-requested local DATA frame is not transmitted until its journal record is written to a mode-0600 temporary file, `fsync`ed, atomically renamed, and the containing directory is synced. Startup validates records and restores the bounded in-memory retry queue. A recovered record is retransmitted only after a matching authenticated peer identity reconnects, using fresh session encryption and transport sequence values. Matching ACK and normal expiry remove the record; shutdown intentionally leaves it for recovery. The journal is local plaintext state protected by filesystem permissions, not encrypted-at-rest storage. It is not a multi-process database and assumes one node process per listen port/journal directory.

**Important limitations:** the sender journal and receiver inbox provide durable transport-side outbox and acceptance records for direct-peer delivery, but they do not guarantee end-to-end multi-hop receipt or exactly-once external application side effects. The receiver inbox has no user-facing read, acknowledge, or retention interface. Its BLAKE2b digest detects accidental corruption, not a malicious local writer able to replace both the record and digest. Transit-only DATA still uses bounded in-memory duplicate suppression. Journal storage failure is reported, and disk-full recovery and full crash-point validation remain incomplete. The write-ahead ordering closes the prior crash window between successful socket transmission and journal creation. A crash after journal commit but before transmission can cause a harmless retransmission after restart; receiver-side durable deduplication is still required to make that safe across receiver restarts. The first half of `causal_root` is a 16-byte history-root prefix for these frames, not the full 32-byte root.

## Encryption

When an established peer session is present and a frame has a non-empty payload, eligible frames are encrypted using ChaCha20-Poly1305-IETF. The encoded header is supplied as associated data. The 64-bit frame sequence contributes to the nonce construction. This description is not a substitute for a cryptographic review of nonce uniqueness, key separation, session rekeying, or concurrency.

## Delivery semantics today

- DATA is encrypted on established peer sessions.
- ACKs are sent to the peer from which the DATA frame was received, carry an AEAD-protected marker, and are checked against the authenticated peer identity and local destination; multi-hop end-to-end acknowledgement routing is not established by the current smoke test.
- Broadcast DATA can produce multiple peer ACKs, each echoing the same message identifier.
- The current three-process multi-peer integration test verifies one sender broadcasting to two directly connected peers. It does not establish multi-hop end-to-end acknowledgement routing.

## Required protocol work

1. Specify version negotiation and backward compatibility before changing the header.
2. Validate every field and frame-type-specific constraint before dispatch.
3. Add explicit cancellation semantics, packet-loss tests, reconnect recovery tests, and a durable journal for pending deliveries.
4. Define ACK semantics for routed delivery and distinguish hop acknowledgements from end-to-end receipts.
5. Add packet-loss, reconnect, session-restart, replay, malformed-frame, and multi-hop tests.
6. Publish language-neutral wire fixtures and add coverage-guided fuzzing; the deterministic 200,000-case sanitizer smoke test is not a substitute.
