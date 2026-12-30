# AETHER XI — Architecture direction

## Purpose

AETHER XI is an experimental peer-to-peer transport and distributed-systems foundation. Its existing implementation is a starting point, not a finished agent platform. The architecture should evolve from a reliable, secure node fabric toward a capability-governed substrate on which independent agent runtimes and applications can communicate.

## Existing implementation (source-level inventory)

The C node currently contains native networking, peer discovery, routing and DHT-oriented functionality, Ed25519 identity primitives, ChaCha20-Poly1305 encrypted data frames, and command-line operations for peers, routes, objects, agents, identity, statistics, and data operations.

The Python bridge starts a native node process and exposes a loopback HTTP interface for status, peers, routes, logs, and commands. It is a development bridge. It must not be exposed to untrusted networks in its current form: it has no browser authentication or CSRF defense, and command output attribution is timing-based.

A successful CI run has compiled the C source against libsodium and passed Python and shell syntax checks. This does not establish runtime correctness, interoperability, or security.

## Architectural direction

### 1. Transport and protocol
- Define a versioned, length-bounded wire format with explicit message type, protocol version, sender identity, message identifier, sequence/epoch, and payload length.
- Correlate acknowledgements with message identifiers. Reject duplicate, stale, malformed, oversized, or unauthenticated frames before expensive processing.
- Specify delivery semantics (best effort, acknowledged, or durable) per message class. Do not imply reliable delivery where it is not implemented.
- Add protocol conformance tests, fuzzing, packet-loss tests, and multi-node integration tests.

### 2. Identity and trust
- Separate cryptographic identity from authorization. A valid signature proves key possession, not that a peer is trusted or an action is permitted.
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

## Delivery sequence

1. Reproducible builds and baseline tests.
2. Protocol specification and message/ACK correctness.
3. Multi-node integration, fault injection, and fuzzing.
4. Identity lifecycle, trust policy, and capability authorization.
5. Authenticated control API and structured event model.
6. Agent runtime integration and interoperable task delegation.

## Non-goals for the current public preview

The GitHub Pages site is a static documentation and project interface. It does not run native nodes, host a live mesh, provide user accounts, or simulate peer activity. Any future live telemetry must be backed by authenticated node data.
