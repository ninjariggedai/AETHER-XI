# Security Policy

## Scope

AETHER XI is an experimental peer-to-peer transport prototype. It is not currently represented as production-ready software, and its native protocol and local control bridge have not received an independent security audit.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details in a public issue. Use GitHub's **Report a vulnerability** action on this repository (Security tab) to submit a private report. Include the affected commit, reproduction steps, impact, and any relevant logs or packet captures. Do not include private keys, live credentials, or other secrets.

If private vulnerability reporting is unavailable, contact the repository owner through a private GitHub communication channel before disclosing details publicly.

## Current security boundaries

- Keep the Python control bridge bound to loopback. Do not expose port 8787 to a network or place it behind a public reverse proxy.
- Treat peer identity and encrypted transport as necessary but not sufficient for authorization.
- Do not store production secrets or valuable data on nodes running this prototype.
- Hash-chained local records, where used, are not authenticated against an attacker able to rewrite the entire journal.
- A passing CI run or two-node smoke test is not a security audit.

## Response

Reports will be reviewed as project capacity allows. No fixed response or remediation SLA is currently offered.
