# AETHER XI — Reliable delivery design

## Status

The current implementation includes bounded direct-peer pending-delivery records, a sender write-ahead journal, a durable receiver inbox, and bounded retries over an already-established authenticated session. Sender DATA is journaled before first transmission and removed after a matching authenticated ACK. Receiver DATA addressed locally or accepted as broadcast is committed to an inbox record before ACK; retransmissions validate the durable record and do not repeat the receive-path event. Retry scheduling uses monotonic deadlines while running and persists its wall-clock deadline, retry count, creation time, and absolute expiry in journal v2. Retransmission still requires a live session matching the recorded destination identity. Authenticated endpoints are persisted in a per-instance endpoint book and restored only after strict record validation. The reconnect scheduler automatically retries those authenticated endpoints with bounded concurrency and jittered exponential backoff. Pending-delivery creation time, absolute expiry, retry count, and next retry deadline are now persisted in journal format v2 and restored across process recovery. Recovery rejects expired or future-dated records rather than granting a fresh 60-second lifetime. Legacy v1 journal records are accepted with a single bounded recovery window because they contain no wall-clock metadata. Reconnect failure counters and cooldown deadlines are persisted with authenticated endpoint records and restored with a bounded wall-clock validity window. The inbox has no user-facing read, acknowledgement, or retention interface. The local browser bridge rejects command strings containing control characters, preventing a permitted first CLI verb from smuggling additional newline-delimited commands through the node stdin stream; an HTTP integration regression covers this path.

## 1. Delivery scope and terminology

A delivery is one logical DATA message addressed to one authenticated destination identity. A broadcast command is a fan-out operation that creates one delivery obligation per selected peer; all fan-out copies may share the current 128-bit message identifier on the wire, but each obligation is scoped to a distinct peer identity.

The implemented retry increment makes bounded at-least-once transmission attempts to a configured direct peer while the node remains running, the destination identity is connected, and the retry/lifetime budgets remain. Sender journal recovery preserves pending payloads and retry metadata across process restart, and authenticated endpoint recovery can restore a dial target for the exact peer identity. This improves recovery but does not guarantee eventual delivery: explicit disk-full recovery and broader crash-point validation remain incomplete.

An ACK means only that the directly connected authenticated peer accepted the DATA into its receive path and emitted the corresponding ACK. It does not prove that a remote application committed a side effect, that a multi-hop destination received the message, or that a downstream agent completed a task. Those require separate receipt types and semantics.

## 2. Delivery record

Each pending obligation must retain:

- 128-bit logical message identifier;
- destination node identity (32-byte authenticated public key);
- immutable plaintext payload and exact payload length;
- original DATA flags and destination identity;
- creation time, last-attempt time, next-attempt deadline, and absolute expiry;
- attempt count and terminal state;
- a stable per-delivery record generation to reject stale timer work after slot reuse.

The payload must be copied before the caller's command buffer goes out of scope. Records must be bounded by both count and aggregate retained bytes. Admission must fail explicitly before the first send if either limit is exceeded; silently sending without a trackable record would create an unobservable reliability gap.

## 3. State machine

```text
QUEUED -> IN_FLIGHT -> ACKED
  |           |
  |           +-> RETRY_WAIT -> IN_FLIGHT
  |                         |
  +-> EXPIRED <-------------+
  +-> REJECTED (local admission / invalid destination)
  +-> FAILED (retry or lifetime budget exhausted)
```

- QUEUED: record admitted, not yet transmitted.
- IN_FLIGHT: one attempt was fully written to the selected authenticated peer socket; waiting for its peer-scoped ACK.
- RETRY_WAIT: the attempt timed out or its peer disconnected; retry is eligible after backoff and only after an authenticated session to the same destination identity is available.
- ACKED: a valid ACK from the exact destination identity matched both message ID and record generation. Terminal.
- EXPIRED: absolute delivery lifetime elapsed. Terminal; this is not evidence that the remote node failed.
- REJECTED: local validation or resource admission failed before transmission.
- FAILED: bounded attempt policy was exhausted. Terminal and distinct from ACKED.

A partial frame write is not a successful attempt. The current blocking send helper may have written a header or body prefix before a timeout; therefore the stream must be closed on an incomplete frame and the logical DATA must be retried on a fresh authenticated connection. Never append a second frame to a stream whose frame boundary may have been truncated.

## 4. Retry policy

Use bounded exponential backoff with jitter, for example a 500 ms base, a 30 s cap, and a maximum attempt count plus an absolute lifetime. Exact constants should be configurable and tested under a fake/controllable clock before being treated as protocol policy.

Retry scheduling must be driven by monotonic time. Retry the same logical message ID and immutable payload. Do not generate a new ID per attempt: receiver deduplication and repeated ACK behavior depend on stable identity.

Retry only over a peer whose authenticated public identity exactly matches the record destination. A newly connected peer at the same IP address is not sufficient. Do not broadcast a unicast retry to arbitrary peers as a fallback.

For fan-out, maintain independent peer-scoped records. An ACK from one peer must not clear another peer's obligation. A failed or expired recipient must not be reported as success because another recipient acknowledged.

## 5. Reconnect and session rules

The node now maintains a per-instance authenticated endpoint book mapping a previously authenticated node identity to a bounded, validated dial endpoint. Endpoint records are stored atomically and revalidated at startup; unverified DHT gossip is not persisted as trusted state. Reconnect attempts are bounded and back off with jitter. Every outbound reconnect carries the expected node identity and must complete the cryptographic handshake with that exact identity before queued data can be sent.

Do not reuse an old session key, sequence counter, or ciphertext after reconnect. Re-encode and re-encrypt the retained plaintext using the new session. The logical delivery ID remains stable across sessions.

Connection attempts need per-identity deduplication, rate limits, backoff, and bounded endpoint storage. Simultaneous inbound/outbound connections for the same identity need a deterministic winner rule before a retry scheduler can safely select a transport.

## 6. Receiver deduplication

The receiver must bind deduplication to the authenticated sender identity and message ID, not message ID alone. A duplicate DATA with ACK requested must trigger another ACK but must not repeat the application delivery.

The in-memory seen cache remains for transit-only DATA. For DATA addressed locally or broadcast to this node, the receiver now commits a versioned inbox record before emitting an ACK. The record is keyed by the authenticated sender identity plus the 128-bit message ID, stores the payload, and is protected by a BLAKE2b corruption-detection digest. The record is written to a mode-0600 temporary file using directory-relative operations, fsynced, published with `linkat` no-replace semantics, and followed by a containing-directory fsync. No-replace publication prevents a concurrent duplicate from overwriting an already committed inbox event. A retransmission after receiver restart validates the existing record and is ACKed without creating a second inbox event. Reuse of the same sender/message ID with a different payload or length is treated as a conflict, not a duplicate. A malformed, truncated, checksum-invalid, or conflicting existing record fails closed and is not ACKed. This makes the durable inbox record the transport's acceptance boundary; it does not make external application side effects exactly-once.

## 7. ACK validation

An ACK is accepted only when:

1. the frame arrived on an established authenticated session;
2. its authenticated peer identity matches the pending destination identity;
3. the message ID matches a live pending record for that peer;
4. the frame carries the required encrypted marker payload, so its fixed-header metadata is covered by session AEAD;
5. the frame is valid under the ACK-specific wire rules.

Unmatched, duplicate, late, and wrong-peer ACKs must be counted separately. ACK handling must be idempotent. The current implementation already scopes matching to peer identity and message ID; future record generations must also prevent stale slot reuse.

## 8. Memory, persistence, and abuse limits

Set explicit limits for pending record count, total payload bytes, maximum payload size, retry attempts, per-peer queued bytes, and total queued bytes. Apply admission control before allocation. Wipe retained payloads before freeing them. Avoid unbounded retry queues when a peer remains offline.

A local write-ahead journal is implemented for pending direct-peer DATA. Each record contains a versioned frame, authenticated destination identity, payload, and an unkeyed BLAKE2b digest. The record is written to a unique temporary file, fsynced, atomically renamed, and followed by a containing-directory fsync attempt before the first send. Recovery rejects malformed lengths, unsupported versions, non-regular files, trailing data, and digest mismatches; journal opens reject symlinks. A matching authenticated ACK removes the record and syncs the directory. Temporary files use exclusive creation and a random suffix.

This sender journal provides crash recovery of pending payloads. The new receiver inbox journal persists accepted local/broadcast DATA before ACK. Together they establish durable sender outbox and receiver acceptance records, but they are not yet a complete durable-delivery product: inbox records do not yet have a user-facing read/acknowledge/retention interface. The digest detects accidental corruption, not a malicious writer able to replace both record and digest. Journal v2 persists creation time, absolute expiry, retry count, and next retry deadline; recovery validates the time interval and rejects records whose creation time is in the future (including detectable wall-clock rollback) or whose expiry has passed. Version-1 records remain readable but, because they have no durable clock metadata, receive one bounded recovery window from startup. Before a retransmission is written to the socket, the sender increments the retry counter and commits that reservation to journal v2. A crash after reservation but before any bytes are sent can therefore consume an attempt; this conservative tradeoff prevents a crash after transmission from replaying an uncounted attempt. If the reservation cannot be durably committed, the retransmission is refused. A directory-sync failure after rename remains an uncertain commit outcome: the sender does not transmit, retains the increment in memory, and reports the failure. The authenticated endpoint book and reconnect scheduler can re-establish a session to the exact destination identity. Reconnect failure counters and cooldown deadlines are persisted in endpoint-book format v2; legacy v1 endpoint records remain readable with zero cooldown metadata. On recovery, a cooldown more than five minutes in the future is cleared to bound behavior after wall-clock rollback. Endpoint-book storage and recovery now walk every path component with O_NOFOLLOW and use directory-relative openat/renameat operations, closing the earlier ancestor-symlink and path-replacement gap. Journal recovery now fails closed with E2BIG after 8,192 directory entries rather than scanning an unbounded directory or silently recovering a partial set; `tests/journal_scan_bound_test.c` has been added and awaits CI verification. Journal compaction, expired-record pruning and explicit disk-full recovery remain open work. Stale journal temp cleanup is bounded and removes only exact-name, owned regular files older than 24 hours. A future hardened outbox must address these limits before advertising durable eventual delivery.

## 9. Verification status and remaining gates

The current CI integration suite now exercises:
- Three-node encrypted broadcast with independent peer-scoped ACK matching.
- First-ACK loss: the sender retransmits the same logical message ID; the receiver ACKs the duplicate without delivering the application payload twice.
- Sender process termination with an outstanding journaled delivery, restart, recovery, reauthentication to the same receiver, and ACK matching without duplicate application delivery.
- Truncated and malformed journal records being ignored safely.
- Journal symlink rejection, write-ahead admission failure, journal v2 retry/expiry metadata restoration (including expired and future-dated record rejection), durable receiver inbox restart/deduplication and corruption rejection, peer-scoped duplicate suppression, frame decoder rejection boundaries, randomized decoder inputs under ASan/UBSan, and partial-write stream poisoning.

Still required before stronger delivery claims:
- `tests/dht_identity_pin_test.c` exercises rejection of a HELLO identity that differs from the expected node key; a full network-level reconnect substitution test remains.
- `tests/endpoint_book_test.c` now adds a controlled authenticated endpoint update and verifies the changed address survives recovery; the latest Native CI run verifies this test.
- `tests/fanout_ack_scope_test.c` asserts independent pending state for two recipients sharing a logical message ID, including wrong-peer, duplicate and unknown ACK rejection. The network-level fan-out scenario in `tests/multi_peer_smoke.py` now disconnects one recipient's TCP path after DATA acceptance and ACK interception while the other recipient ACKs; the test asserts that the remaining peer-scoped obligation stays pending. The disconnect-after-DATA variant passed Native CI run 53119436649.
- Wrong-peer, duplicate and unknown ACK rejection are covered by `tests/fanout_ack_scope_test.c`. The receive-path validator is now separately tested for missing encryption, empty/wrong marker, wrong source/destination and an unestablished session; these new cases await CI. Late ACKs are now rejected when their pending record's absolute expiry has elapsed, even before maintenance reclaims the slot; the focused regression is added and awaits CI.
- Queue count and byte-budget admission, retry-budget exhaustion, disk-full behavior, and process-crash fault points need deterministic tests. The metadata regression validates persisted values and expiry rejection but does not yet inject crashes at each journal replacement boundary.
- Session rotation and reconnect races need fault injection. The local bridge still uses serialized time-window output attribution rather than request-correlated native response IDs; its loopback Origin/Host checks are not a substitute for user authentication against hostile local processes.

## 10. Implementation order and current boundaries

1. **Implemented:** bounded pending-delivery records with owned payload copies and admission limits.
2. **Implemented:** receiver deduplication keyed by authenticated sender identity plus message ID.
3. **Implemented:** partial-frame failure poisons and closes the affected stream.
4. **Implemented with remaining limits:** local write-ahead journal and startup recovery, authenticated endpoint book, and bounded identity-pinned automatic reconnect. Journal v2 persists delivery creation/expiry and retry scheduling metadata; endpoint-book v2 persists reconnect failure counters and cooldown deadlines. Retry reservations are committed before retransmission, with conservative attempt consumption on crashes after reservation.
5. **Implemented, bounded:** monotonic retry scheduling over an already-established session for the exact authenticated destination identity. Retries reuse the logical message ID and re-encrypt on the current session. Retry budget is reserved and journaled before socket transmission; a crash after reservation may consume an attempt that was never sent, but cannot replay an uncounted attempt after a crash.
6. **Implemented:** multi-process tests for lost ACK and sender restart recovery; receiver inbox persistence has a focused restart/corruption test. Full receiver-process crash injection around every fsync/rename boundary remains.
7. **Not implemented:** routed receipts and guaranteed eventual delivery. Retry/expiry metadata is persisted in journal v2; reserved attempts survive restart, while legacy v1 records still receive a bounded recovery window because they lack persisted clock metadata.

No UI should display "delivered" for a queued, transmitted, or merely ACK-pending record. Expose distinct states and their evidence.
