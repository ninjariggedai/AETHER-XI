# AETHER XI

A decentralized mesh-node prototype built around a native C transport, a local Python control bridge, and a static project site.

**Project site:** https://ninjariggedai.github.io/AETHER-XI/  
**Source:** https://github.com/ninjariggedai/AETHER-XI

## Project status

The repository preserves the recovered AETHER XI source and documents the distinction between existing implementation and proposed architecture.

The current GitHub Actions workflows have successfully:
- Compiled the C node against libsodium on a GitHub Linux runner.
- Checked Python bridge syntax, launcher syntax, and inline browser JavaScript syntax.
- Started a native node, initialized its identity, exercised its CLI, and verified clean shutdown.
- Started three native processes, authenticated one sender with two peers, broadcast encrypted DATA to both, and verified both peers returned ACKs echoing the same message identifier.

These are meaningful baseline and multi-peer regression tests, not a security audit or production-readiness claim. Deterministic dropped-ACK tests exercise retransmission and receiver duplicate suppression. Sender journal recovery is tested across sender restart and reauthentication; the receiver inbox is tested for restart deduplication, conflicting message-ID payload rejection, corruption rejection, unsafe permissions, and symlink rejection. Automatic authenticated reconnect, persisted retry/expiry metadata, and persisted reconnect cooldowns are implemented and covered by targeted tests. Broader replay and malformed-frame fuzzing, sustained-load testing, broader platform coverage, independent review, journal compaction, and explicit disk-full recovery remain open.

The recovered legacy HTML preview contains hard-coded demonstration peers, counters, identity text, and event entries. It is retained as source material but is not published as an operational dashboard. No synthetic network state should be presented as real.

## Structure

- `src/aether_xi_control.c` — native C node source.
- `src/aether_control.py` — Python loopback control bridge.
- `src/aether_xi_web_preview.html` — recovered legacy preview; contains hard-coded demo data and is not an operational dashboard.
- `docs/index.html` — static GitHub Pages project site.
- `docs/architecture.md` — current implementation inventory and architecture direction.
- `docs/protocol.md` — current frame layout and delivery-identifier behavior.
- `docs/identity.md` — visual identity and asset usage.
- `docs/assets/aether-mark.svg` — scalable AETHER XI signature mark.
- `tests/multi_peer_smoke.py` — multi-peer encrypted delivery, dropped-ACK retransmission, sender-restart journal recovery, and corrupt-journal rejection tests.
- `tests/protocol_decode_test.c` — native frame decoder boundary tests.
- `tests/bridge_http_smoke.py` — real-node HTTP bridge smoke test.
- `.github/workflows/native-ci.yml` — native build, startup, syntax, and two-node checks.
- `.github/workflows/pages.yml` — Pages deployment workflow.
- `SECURITY.md` — vulnerability reporting and current security boundaries.

## GitHub Pages

Site URL: https://ninjariggedai.github.io/AETHER-XI/

GitHub Pages serves static files only; it cannot run the native C node or Python bridge.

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

The Python bridge binds to loopback, requires an exact loopback Origin/Host pair for browser writes, rejects non-JSON writes, and bounds command bodies. These checks mitigate browser CSRF and DNS-rebinding risks; they do not authenticate other local processes. The bridge still has no user authentication or request-correlated CLI responses, so output attribution remains timing-based. Do not expose it publicly or forward port 8787.

See [the architecture direction](docs/architecture.md) for protocol, identity, capability, data, and control-plane hardening priorities.

## Validation evidence

- [Native CI workflow](https://github.com/ninjariggedai/AETHER-XI/actions/workflows/native-ci.yml)
- [GitHub Pages deployment workflow](https://github.com/ninjariggedai/AETHER-XI/actions/workflows/pages.yml)

A green CI result is a build/syntax signal, not a production-readiness claim.
