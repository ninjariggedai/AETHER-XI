# AETHER XI

A decentralized mesh-node prototype built around a native C transport, a local Python control bridge, and a static project site.

**Project site:** https://ninjariggedai.github.io/AETHER-XI/  
**Source:** https://github.com/ninjariggedai/AETHER-XI

## Project status

The repository preserves the recovered AETHER XI source and separates verified implementation from planned architecture. The [engineering roadmap](docs/roadmap.md) is the completion ledger; it records evidence and remaining work by subsystem.

The latest fully verified native baseline (commit `99154213bc`) passed the GitHub Actions workflows, which:
- Compiled the C node against libsodium on a GitHub Linux runner.
- Checked Python bridge syntax, launcher syntax, and inline browser JavaScript syntax.
- Started a native node, initialized its identity, exercised its CLI, and verified clean shutdown.
- Started three native processes, authenticated one sender with two peers, broadcast encrypted DATA to both, and verified both peers returned ACKs echoing the same message identifier.
- Exercised lost-ACK retransmission with the same delivery ID, receiver duplicate suppression, sender journal recovery after restart, and malformed journal rejection.
- Ran targeted regression tests for private identity storage, authenticated endpoint persistence/reconnect, journal and inbox filesystem security, retry metadata, partial-write backpressure, and decoder boundaries.

These are targeted regression tests, not a security audit or production-readiness claim. Sender journal recovery is tested across process restart and reauthentication. The durable receiver inbox is tested for restart deduplication, conflicting message-ID payload rejection, corruption rejection, unsafe permissions, and symlink rejection. Authenticated reconnect, persisted retry/expiry metadata, and persisted reconnect cooldowns are implemented and covered by targeted tests. Remaining work includes a complete negative-ACK matrix, replay/session-rotation fault tests, process-crash and disk-full recovery, journal retention, coverage-guided fuzzing, sustained-load and cross-platform testing, independent review, identity lifecycle, capability authorization, authenticated structured control, and agent delegation. The newer bridge-sentinel change is in commit `a77801d91ae4`; its Pages deployment passed, while its native CI run is pending. See the [roadmap ledger](docs/roadmap.md) for the full status.

The recovered legacy HTML preview contains hard-coded demonstration peers, counters, identity text, and event entries. It is retained as source material but is not published as an operational dashboard. The homepage's Interactive Protocol Lab is a clearly labelled browser simulation; it is not live network telemetry and does not connect to native nodes.

## Structure

- `src/aether_xi_control.c` — native C node source.
- `src/aether_control.py` — Python loopback control bridge.
- `src/aether_xi_web_preview.html` — recovered legacy preview; contains hard-coded demo data and is not an operational dashboard.
- `docs/index.html` — static GitHub Pages project site.
- `docs/architecture.md` — current implementation inventory and architecture direction.
- `docs/roadmap.md` — evidence-based completion ledger and remaining engineering work.
- `docs/protocol.md` — current frame layout and delivery-identifier behavior.
- `docs/identity.md` — visual identity and asset usage.
- `docs/assets/aether-mark.svg` — scalable AETHER XI signature mark.
- `tests/multi_peer_smoke.py` — three-process encrypted broadcast, dropped-ACK retransmission, sender-restart journal recovery, corrupt-journal rejection, and two-recipient ACK isolation when one recipient disconnects after DATA acceptance.
- `tests/fanout_ack_scope_test.c` — verifies independent peer-scoped ACK state, including wrong-peer, duplicate, and unknown ACK rejection.
- `tests/journal_scan_bound_test.c` — verifies journal recovery fails closed when the directory exceeds its scan budget.
- `tests/*_test.c` — native regression tests for identity, inbox, journal, endpoint book, reconnect, decoder and socket backpressure.
- `tests/protocol_decode_test.c` — native frame decoder boundary tests.
- `tests/bridge_http_smoke.py` — real-node HTTP bridge smoke test.
- `.github/workflows/native-ci.yml` — native build, startup, syntax, storage/security regressions, sanitizer smoke test, three-process delivery, and bridge checks.
- `.github/workflows/pages.yml` — Pages deployment workflow.
- `SECURITY.md` — vulnerability reporting and current security boundaries.

## GitHub Pages

Site URL: https://ninjariggedai.github.io/AETHER-XI/

GitHub Pages serves static files only; it cannot run the native C node or Python bridge. The homepage includes an interactive protocol lab: visitors can switch between direct and broadcast delivery, vary simulated packet loss, drop Node B's first ACK, and disconnect/reconnect Node B to observe peer-scoped ACK and retry behavior. It is a browser-side explanatory model, not a live mesh, cryptographic implementation, or performance benchmark.

## Run locally

On Debian/Ubuntu, install `build-essential`, `pkg-config`, `libsodium-dev`, and Python 3. Then run:

```sh
bash run.sh [peer-host peer-port]...
```

The launcher rebuilds `aether_xi` by default (`AETHER_SKIP_BUILD=1` reuses an existing binary), starts the native node on `AETHER_NODE_PORT` (default `8765`), and serves the local control UI at `http://127.0.0.1:8787/`. Additional peer host/port pairs are passed to the native node. Keep the bridge on loopback; it is a development interface, not an internet-facing service.

## Native requirements

- Python 3.10+
- C11 compiler and pthreads
- libsodium development headers and library
- pkg-config

Example Debian/Ubuntu build command:

```sh
cc -O2 -std=c11 -Wall -Wextra -pthread src/aether_xi_control.c -o aether_xi $(pkg-config --cflags --libs libsodium) -pthread
```

## Security boundary

The Python bridge binds to loopback, requires an exact loopback Origin/Host pair for browser writes, rejects non-JSON writes, and bounds command bodies. These checks mitigate browser CSRF and DNS-rebinding risks; they do not authenticate other local processes. The bridge now uses a unique native sentinel to delimit each serialized CLI response, rather than timing-based output windows. It still has no user authentication or typed, explicit request-ID protocol. Do not expose it publicly or forward port 8787.

See [the architecture direction](docs/architecture.md) for protocol, identity, capability, data, and control-plane hardening priorities.

## Validation evidence

- [Native CI workflow](https://github.com/ninjariggedai/AETHER-XI/actions/workflows/native-ci.yml)
- [GitHub Pages deployment workflow](https://github.com/ninjariggedai/AETHER-XI/actions/workflows/pages.yml)

A green CI result is evidence for the listed automated checks, not a production-readiness claim. [Native CI](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125090538) passed for commit `99154213bc`, including journal durability, disconnect isolation, endpoint update and bounded journal scan regressions. [Pages deployment](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125428667) passed for commit `a77801d91ae4`. The native CI for `a77801d91ae4` is still pending: [run details](https://github.com/ninjariggedai/AETHER-XI/actions/runs/53125428734).
