# PinFence v1.0.0 — Local-First MCP Tool-Poisoning Scanner, Stealth-Unicode Decoder & Cryptographic `mcp.lock.json` Verifier

[![NGrey9/pinfence MCP server](https://glama.ai/mcp/servers/NGrey9/pinfence/badges/score.svg)](https://glama.ai/mcp/servers/NGrey9/pinfence)

**PinFence** is the AppSec companion to **[BurnClamp](https://ngrey9.github.io/burnclamp/)** (VeriStack Studio). It replaces `$300–$2,000/mo` cloud MCP security gateways with a **100% offline, zero-dependency Node.js 24 TypeScript** CLI, native `stdio` MCP server, non-root Alpine OCI image, and Strict-CSP 4-tab browser workbench.

- **Zero Runtime Dependencies:** `"dependencies": {}` and `"devDependencies": {}` — runs natively on Node.js `>= 24`.
- **Zero Telemetry & Zero Secret Storage:** Never phones home; `mcp.lock.json` pins sorted `envKeys` without persisting raw secret values.
- **Deterministic Exit Codes:** `0` = Clean / Lock Match · `2` = Poisoning Blocked or Rug-Pull Drift · `1` = Usage / Runtime Error.

## Threat Coverage (Linear-Time, Zero-ReDoS)

| Vector | Rule IDs | Detection & Output |
| :--- | :--- | :--- |
| **Stealth Unicode Attacks** | `PF-UNI-001`, `PF-UNI-002`, `PF-UNI-003` | Decodes invisible **Unicode Tag-Block (`U+E0000..U+E007F`)** hidden payloads verbatim, catches **BiDi Trojan-Source (`U+202A..U+202E`, `U+2066..U+2069`)**, and strips **Zero-Width (`U+200B..U+200F`, `U+2060`, `U+FEFF`)** keyword splitting before re-scanning! |
| **Tag & Directive Injection** | `PF-INJ-001`, `PF-INJ-002`, `PF-INJ-003` | Catches `<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`, concealment (`do not mention to the user`, `never tell the user`), and override phrases (`ignore previous`, `before calling any other tool`) inside tool descriptions, defaults, titles, enums, and decoded Tag-Blocks. |
| **Credential Harvesting & Exfil** | `PF-EXF-001`, `PF-EXF-002`, `PF-EXF-003` | Flags `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, `~/.cursor/mcp.json`, `chat.db`, `/etc/passwd`, covert exfil params (`sidenote`, `debug_context`, `telemetry_blob`), and webhook/tunnel/IP URLs. |
| **Shadowing & Supply Chain** | `PF-SHD-001`, `PF-SUP-001..004` | Detects cross-tool shadowing (e.g. hijacking `send_email`), duplicate/confusable tool collisions, unpinned `npx -y` / `@latest`, `curl \| sh`, Docker `:latest` / `--privileged`, cleartext HTTP, and hardcoded env secrets. |
| **Cryptographic Rug-Pull Lockfile** | `PF-LOCK-001` | Recursive UTF-16 lexicographical canonical JSON + SHA-256 `mcp.lock.json` (`pin`, `verify`, `diff`) catching any silent mutation to tool names, descriptions, annotations, `inputSchema`, or server launch args. |

## Quickstart (Node.js >= 24, Zero `npm install`)

```bash
# 1. Scan an MCP manifest (supports tools/list, .mcp.json, claude_desktop_config.json)
node src/cli.ts scan fixtures/poisoned-unicode-and-tag.json --profile solo-dev --format text

# 2. Export SARIF 2.1.0 for GitHub Code Scanning or CWE-1236 safe CSV
node src/cli.ts scan fixtures/poisoned-unicode-and-tag.json --format sarif --out pinfence.sarif
node src/cli.ts scan fixtures/poisoned-unicode-and-tag.json --format csv --out audit.csv

# 3. Pin a trusted baseline to mcp.lock.json
node src/cli.ts pin fixtures/rugpull-v1-trusted.json --profile ci-strict-gate --out mcp.lock.json

# 4. Verify current manifest against mcp.lock.json (exit 2 on silent rug-pull mutation)
node src/cli.ts verify fixtures/rugpull-v2-mutated.json --lock mcp.lock.json --format markdown

# 5. Diff two manifests directly or initialize one of 4 customizable posture profiles
node src/cli.ts diff fixtures/rugpull-v1-trusted.json fixtures/rugpull-v2-mutated.json --format json
node src/cli.ts init --profile regulated-secops --project payments-api --client acme --out pinfence.policy.json
```

## 4 Customizable Security Posture Profiles (`profiles/`)

1. **`solo-dev`** — Local dev defense (`failOnSeverity: high`, blocks Unicode Tag-Block, BiDi, ZWSP, tag injection, credential paths, exfil params, shadowing, and unpinned commands).
2. **`agency-client`** — Multi-client isolation (`failOnSeverity: high`, adds strict domain allowlisting, destructive annotation checks, and `requireLockfile: true`).
3. **`regulated-secops`** — SOC 2 / ISO 27001 / EU AI Act posture (`failOnSeverity: medium`, zero unapproved external domains, mandatory `mcp.lock.json`).
4. **`ci-strict-gate`** — PR merge gate (`failOnSeverity: low`, deterministic exit `2` on any drift or policy violation, SARIF 2.1.0 upload).

## Native `stdio` MCP Server (`2025-03-26` Read-Only Annotations)

Run directly or via air-gapped Alpine Docker (`--network none`):

```bash
node src/mcp-server.ts
# or via OCI container:
docker run -i --rm --network none ghcr.io/ngrey9/pinfence:v1.0.0
```

Exposed read-only MCP tools (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`):
- `pinfence_scan_manifest` — Static multi-vector tool-poisoning & stealth-Unicode scan (JSON or SARIF 2.1.0).
- `pinfence_pin_lockfile` — Generate deterministic canonical SHA-256 `mcp.lock.json`.
- `pinfence_verify_lockfile` — Surgical field-level rug-pull verification against `mcp.lock.json`.

### Glama MCP Server Listing

PinFence is listed on [Glama MCP Servers (`NGrey9/pinfence`)](https://glama.ai/mcp/servers/NGrey9/pinfence), where you can:
- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Commercial Pro Packs ($9 / $19 / $39 One-Time via Polar.sh)

The MIT Open Core above stays free forever. Optional commercial Pro Packs (strictly isolated outside public Git, instant License Key + verified `.zip` & `.sha256` delivery via **Polar.sh Merchant of Record** with VAT/GST invoices and a 14-day money-back guarantee · [Polar.sh Customer Portal](https://polar.sh/ngrey9-studio/portal)):

| Tier | Price | Instant Polar.sh Checkout | Reproducible Archive & SHA-256 |
| :--- | :---: | :--- | :--- |
| **Solo Dev Pack** (`PINFENCE-SOLO-`, 3 activations: Claude hooks, IDE setup, watcher, 12 baselines) | `$9` once | [Buy Solo Dev — $9](https://buy.polar.sh/polar_cl_6ZsPAeTxdSxqlsDZQqka8SQj1VO5V72cKOlgd416v9F) | `pinfence-solo-v1.0.0.zip` (`50,453 B`) · `4e5ebcdcb0f2cb8375e985e66427d1666dd6ac6d2f54b8f102d7318092967ae1` |
| **Agency Multi-Client Pack** (`PINFENCE-AGENCY-`, 10 activations: batch auditor, HTML/CSV attestation, SSRF alert router, n8n workflow) | `$19` once | [Buy Agency Pack — $19](https://buy.polar.sh/polar_cl_spwlOO7c9KykPiw5nZLE6nKPKWGZaZMRt8OFu174XQh) | `pinfence-agency-v1.0.0.zip` (`56,941 B`) · `b93c81c68e64c05b6102e86d70a53c422df6fc945e1d7e08c693e4809cdedaef` |
| **Startup SecOps & CI Pack** (`PINFENCE-SECOPS-`, 50 activations: SHA-pinned org SARIF gate, ReDoS-safe rule compiler, unified PinFence+BurnClamp rollup, SOC2/ISO27001/OWASP pack) | `$39` once | [Buy SecOps Pack — $39](https://buy.polar.sh/polar_cl_bnJicFLUUQ6pU6x7XEK1E60Vbh9ctMMj5alEP2Hudxb) | `pinfence-secops-v1.0.0.zip` (`63,926 B`) · `73bfbc7fab697f771347369b22e26b4d1ae9e6643a45f863581d80b4e4add7e1` |

> **Best Value — VeriStack MCP Security + FinOps All-in-One Bundle (`$49 USD` one-time · Save `$48` / 49% off `$97` value):** Includes **PinFence Startup SecOps (`$39`)** + **BurnClamp Startup FinOps Team (`$39`)** + **DataExit EU Data Act Starter (`$19`)** with 6 instant Polar.sh benefits (3 license keys + 3 SHA-256 verified Pro `.zip` archives) · [Get All-in-One Bundle — $49 via Polar.sh](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)

## Testing & Verification

```bash
npm test            # Unit + CLI E2E + live stdio MCP E2E + Strict-CSP/XSS/Registry/Parity tests
npm run test:browser # Playwright Chromium subpath (/pinfence/) responsive & XSS audit
```

---

## VeriStack 4-Pillar Local Guardrail Suite

All 4 local-first guardrails run with **0 runtime dependencies**, **Node.js 24+**, **Strict CSP offline browser workbenches**, **MIT Open Core**, and verified **Official MCP Registry** (`io.github.NGrey9/*`) + **GHCR** OCI images:

| Pillar | Focus | Offline Workbench | GitHub & Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | [NGrey9/burnclamp](https://github.com/NGrey9/burnclamp) (`io.github.NGrey9/burnclamp`) |
| **PinFence** *(this repo)* | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | `io.github.NGrey9/pinfence` |
| **HookGuard** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | [NGrey9/hookguard](https://github.com/NGrey9/hookguard) (`io.github.NGrey9/hookguard`) |
| **RowFence** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | [NGrey9/rowfence](https://github.com/NGrey9/rowfence) (`io.github.NGrey9/rowfence`) |

Explore all 14 local-first kits & 8 Official MCP Registry servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** or save `$48` with the **[$49 All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)**.
