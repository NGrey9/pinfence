# Changelog

## [1.0.0] - 2026-12-29

### Added
- **Deterministic Canonical SHA-256 Lockfile (`src/canonical-lock.ts`):** `pin`, `verify`, and `diff` engine generating `mcp.lock.json` with recursive UTF-16 lexicographical key sorting, per-field SHA-256 hashes, surgical rug-pull mutation diffs, and zero raw secret storage.
- **Multi-Vector Linear-Time Tool-Poisoning Scanner (`src/poison-scanner.ts`):** Detects Unicode Tag-Block stealth prompt smuggling (`U+E0000..U+E007F`) with decoded hidden-text preview, BiDi Trojan-Source overrides (`U+202A..U+202E`, `U+2066..U+2069`), Zero-Width steganography (`U+200B..U+200F`, `U+2060`, `U+FEFF`), privileged tag/concealment/override injection, sensitive credential path harvesting, covert exfiltration parameters, cross-tool shadowing, and unpinned supply-chain commands (`npx -y`, `@latest`, `curl | sh`, Docker `:latest`).
- **Standards-Compliant Audit Exporters (`src/sarif-exporter.ts`):** SARIF 2.1.0, Markdown, JSON, and CWE-1236 formula-safe CSV reports.
- **4 Customizable Security Posture Profiles (`src/profiles.ts`, `profiles/*.policy.json`):** `solo-dev`, `agency-client`, `regulated-secops`, and `ci-strict-gate`.
- **CLI & Native stdio MCP Server (`src/cli.ts`, `src/mcp-server.ts`):** Deterministic exit codes (`0` / `2` / `1`) and MCP `2025-03-26` read-only annotated tools (`pinfence_scan_manifest`, `pinfence_pin_lockfile`, `pinfence_verify_lockfile`).
- **Official MCP Registry, Glama & Alpine OCI Packaging:** `server.json` (`2025-12-11`), `glama.json`, non-root `Dockerfile`, `.dockerignore`, and 40-hex SHA-pinned `.github/workflows/ci.yml` & `ghcr.yml`.
- **4-Tab Strict-CSP Offline Security Workbench (`docs/`):** Tool-Poisoning & Stealth-Unicode X-Ray, `mcp.lock.json` Rug-Pull Diff Simulator, 4-Profile Posture Customizer, and Transparent Pro Pack Previewer.
