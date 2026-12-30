# AETHER XI

A decentralized mesh-node prototype built around a native C transport, a local Python control bridge, and a static project site.

## Project status

This repository is being populated from the recovered original AETHER XI source. The native C node has not yet been compiled or validated in a live two-node network in this environment.

The recovered HTML preview contains hard-coded demonstration peers, counters, identity text, and event entries. It is intentionally not published as an operational dashboard. No synthetic network state should be presented as real.

## Structure

- `src/aether_xi_control.c` — native C node source.
- `src/aether_control.py` — Python control bridge and local event journal.
- `src/aether_xi_web_preview.html` — recovered legacy preview; contains hard-coded demo data and is not an operational dashboard.
- `docs/` — GitHub Pages documentation site.
- `.github/workflows/pages.yml` — Pages deployment workflow.

## GitHub Pages

Intended site URL: https://ninjariggedai.github.io/AETHER-XI/

In repository settings, choose **Settings → Pages → Build and deployment → GitHub Actions**. GitHub Pages serves static files only; it cannot run the native C node or Python bridge.

## Native requirements

- Python 3.10+
- C11 compiler and pthreads
- libsodium development headers and library
- pkg-config

Example Debian/Ubuntu build command:

```sh
cc -O2 -std=c11 -Wall -Wextra -pthread src/aether_xi_control.c -o aether_xi $(pkg-config --cflags --libs libsodium) -pthread
```

## Security

The Python bridge is intended to bind to loopback only. Do not expose it publicly without authentication and CSRF protections. The local journal is hash-chained, not signed; an attacker able to rewrite it can recompute the chain.

## Validation status

Journal append/verification, incomplete-tail detection and repair, compaction, tamper detection, Python syntax, shell syntax, and ZIP integrity were tested in the prior recovery pass. Native compilation and live two-node tests remain unverified.
