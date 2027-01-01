# AETHER XI — Engineering roadmap and completion ledger

This document is the authoritative status ledger for the public roadmap. A milestone is marked complete only when the corresponding implementation exists in the repository and its relevant automated checks pass. A design note, browser simulation, or planned interface is not implementation evidence.

**Current verified evidence:** [Native CI](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125090538) passed for commit `99154213bc`, including journal-removal durability and bridge injection regressions. [GitHub Pages](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125428667) passed for commit `a77801d91ae4`. The native workflow for the current bridge-sentinel implementation (`a77801d91ae4`) is pending: [Native CI run](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125428734).

**Roadmap progress estimate:** 44 tracked work items. 15 are fully complete, 8 are partial or in progress, and 21 remain open, unimplemented, or not approved. Using 1 point for complete and 0.5 for partial/in-progress gives 19/44 = **43% complete, 57% remaining**. This is a weighted engineering-roadmap estimate, not a schedule or a claim that the system is production-ready.

## 1. Build and engineering foundation

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Native C build against libsodium | Complete | GitHub Actions Linux build. |
| Python bridge and launcher syntax | Complete | `py_compile` and `bash -n`. |
| Browser JavaScript syntax | Complete for interactive lab baseline | Inline scripts passed `node --check` in native CI; the current bridge-only changes do not modify the site JavaScript. |
| Native process startup, CLI and clean shutdown | Complete | Native process smoke test. |
| Multi-process encrypted delivery | Complete at baseline | Three real local processes; one sender, two authenticated recipients, peer-scoped ACK matching. |
| Reproducible, pinned toolchains and dependency versions | Open | Runner packages and toolchain are not fully pinned; add reproducible build metadata and artifact provenance. |
| Cross-platform builds | Open | Linux CI only; validate supported operating systems and architectures. |

## 2. Transport, delivery and persistence

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Bounded frame decoding and length checks | Complete | Native boundary tests and 200,000 deterministic mutated decoder inputs under ASan/UBSan. |
| Authenticated encrypted sessions | Implemented; further review open | Ed25519 identity signatures and ChaCha20-Poly1305 sessions; independent protocol/threat-model review still required. |
| 128-bit delivery IDs and peer-scoped ACK correlation | Implemented | Multi-peer smoke test and delivery journal tests. |
| Sender write-ahead journal and restart recovery | Implemented; fault coverage partial | Sender restart integration test, metadata and failure-injection tests. |
| Durable receiver inbox and restart deduplication | Implemented; application lifecycle incomplete | Inbox tests cover restart, corruption, permissions, symlink rejection and conflicting ID/payload reuse. No user-facing inbox read/ack/retention API. |
| Retry and expiry metadata | Implemented | Journal v2 persists retry reservations, creation, expiry and next retry; rejects expired and future-dated records. |
| Authenticated endpoint book and reconnect backoff | Implemented | Persistent endpoint book and cooldown metadata; authenticated-only reconnect policy tests. |
| Independent broadcast-recipient ACK state | Implemented; latest CI passed | `tests/multi_peer_smoke.py` exercises disconnect of one recipient after DATA acceptance/ACK interception while the other recipient ACKs. The scenario passed in [Native CI run](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125090538). |
| Negative ACK matrix | Partial | Wrong-peer, duplicate and unknown-ID ACKs are covered by `tests/fanout_ack_scope_test.c`; late, malformed and unauthenticated ACK cases remain. |
| Crash-point and disk-full recovery | In progress | Journal replacement boundaries have injected I/O failures; add process-kill/power-loss approximations and ENOSPC tests. |
| Journal recovery scan bound | Implemented and tested | Recovery rejects directories exceeding 8,192 entries with E2BIG; `tests/journal_scan_bound_test.c` passed in [Native CI](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125090538). | 
| Journal compaction and bounded retention | Open | Add expired-record pruning, disk-pressure behavior and recovery invariants; this is a per-record directory store, so avoid append-log compaction unless the storage format changes. |
| Replay and session-rotation fault testing | Open | DHT expected-identity mismatch is covered by `tests/dht_identity_pin_test.c`; add network-level reconnect substitution and replay-window/session-rotation race tests. |
| Coverage-guided protocol fuzzing | Open | Current deterministic sanitizer smoke test is not a coverage-guided fuzzer. Add a maintained fuzz target and corpus. |
| End-to-end routed receipts | Not implemented | Current ACK proves direct authenticated peer acceptance only, not remote application completion or multi-hop receipt. |

## 3. Identity, trust and authorization

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Local Ed25519 identity persistence hardening | Implemented | Private file/directory validation, atomic no-replace creation, fail-closed recovery and regression tests. |
| Authenticated peer handshake and identity pinning | Implemented | Signed AUTH/AUTH_OK checks and DHT expected-identity pinning tests. |
| Authenticated endpoint persistence and reconnect | Implemented and tested | `tests/endpoint_book_test.c` updates a previously authenticated peer's address and verifies the new address survives reload; covered by [Native CI](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125090538). |
| Key rotation and revocation | Open | No complete lifecycle, revocation distribution, or recovery protocol. |
| Peer enrollment and operator trust policy | Open | A valid key proves possession, not authorization. Define enrollment, trust roots, allow/deny policy and recovery. |
| Capability authorization | Not implemented | Define signed, scoped, expiring capabilities and enforce them at the receiving boundary. |

## 4. Control plane and operations

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Loopback-only bridge and bounded JSON input | Implemented | Bridge binds to loopback and applies request-size/content-type validation. |
| Browser Origin/Host protections | Implemented | Regression tests reject missing/foreign Origin, hostile Host and non-JSON writes. |
| Local process/user authentication | Open | Origin checks are not authentication against local processes. |
| Request-correlated structured command responses | Partial | Loopback bridge appends a unique native sentinel after each serialized CLI command, replacing timing-window attribution. Typed JSON responses, explicit native request IDs, and caller authentication remain open. |
| Auditable event model and provenance | Open | Define event schema, source identity, timestamps, correlation and retention. |
| Operational metrics and health semantics | Open | Expose only real node measurements with provenance, freshness and uncertainty. |
| External exposure and production operations | Not approved | Bridge is development-only; no public bind, account model, deployment hardening or security certification. |

## 5. Data and event plane

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Sender journal and receiver inbox records | Implemented | Durable local records with validation and corruption-detection digests. |
| File and directory safety | Implemented in hardened paths | O_NOFOLLOW traversal, owner/mode checks, directory-relative operations and regression tests. |
| Authenticated tamper evidence | Open | Current BLAKE2b digests are unkeyed; a local attacker able to rewrite data and digest can forge a record. |
| Inbox consumption, acknowledgement and retention | Open | Add explicit application-facing lifecycle and safe deletion/retention semantics. |
| Replication and conflict resolution | Open | Define object ownership, consistency, versioning, deletion and concurrent update behavior. |

## 6. Agent capability and application plane

| Work item | Status | Evidence / remaining work |
|---|---|---|
| Agent runtime integration | Not implemented | No production agent runtime is integrated with the native mesh. |
| Signed agent manifests | Not implemented | Define identity, issuer, version, permissions and integrity format. |
| Task delegation and result receipts | Not implemented | Define task IDs, provenance, expiry, cancellation, result integrity and delivery semantics. |
| Resource isolation and budgets | Not implemented | Enforce CPU, memory, network, tool and time budgets at execution boundaries. |
| Interoperable agent services | Not implemented | Specify versioned service schemas and conformance tests independent of model vendor. |

## Execution order

1. Close reliable-delivery correctness gaps: independent fan-out state, negative ACK matrix, deterministic disconnect/reconnect and replay tests.
2. Finish storage resilience: crash-point coverage, ENOSPC behavior, compaction, retention and receiver inbox lifecycle.
3. Complete identity lifecycle and explicit peer trust/authorization policy.
4. Replace timing-based bridge command windows with authenticated, request-correlated structured control messages.
5. Define and implement auditable data/event semantics and operational observability.
6. Build the capability-governed agent runtime and interoperable delegation protocol.
7. Complete cross-platform, sustained-load, adversarial and independent security review before any production-readiness claim.

## Website demonstration boundary

The homepage's Interactive Protocol Lab is a browser-side explanatory model. It helps visitors understand peer-scoped delivery, ACK loss, retries and disconnect behavior. It is not connected to native nodes and is not evidence of throughput, latency, cryptographic correctness or live network availability. Native CI and source-level tests remain the evidence for implemented behavior.

The roadmap is not complete while any item above is open or not implemented. Update this ledger, README and homepage together whenever implementation status changes.
