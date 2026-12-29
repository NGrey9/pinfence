# Security Policy — PinFence

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |

## Security Architecture Invariants

- **Zero External Runtime Dependencies:** `"dependencies": {}` and `"devDependencies": {}` — runs purely on Node.js `>= 24` standard library (`node:crypto`, `node:fs`, `node:path`).
- **Zero Telemetry & Zero Cloud Gateway:** PinFence never phones home, never uploads `.mcp.json` or `tools/list` manifests, and executes 100% offline.
- **No Raw Secret Persistence in `mcp.lock.json`:** Lockfiles hash and store only sorted `envKeys` / `headerKeys` — never raw `env` secret values.
- **Linear-Time Zero-ReDoS Detection Engine:** Stealth Unicode code-point inspection (Tag-Block `U+E0000..U+E007F`, BiDi Trojan-Source overrides, Zero-Width steganography) and prompt-injection/exfil analysis run in deterministic `O(n)` time without backtracking regexes.
- **Strict-CSP Static Workbench (`docs/`):** Enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero `innerHTML`, zero `eval`, zero inline styles/handlers, and zero external CDNs.
- **CWE-1236 Safe CSV & SARIF 2.1.0 Outputs:** Neutralizes spreadsheet formula prefixes (`= + - @ \t \r \n`) in CSV reports and generates fingerprinted SARIF 2.1.0 for GitHub Code Scanning.

## Reporting a Vulnerability

Email **Nguyen Thanh Nhan (`NGrey9` · VeriStack Studio)** at `nguyennhanqng123@gmail.com` with reproduction steps. We acknowledge private reports within 48 hours and publish coordinated fixes with credit.
