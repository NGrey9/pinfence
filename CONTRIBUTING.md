# Contributing to PinFence

Thank you for contributing to **PinFence** (MIT Open Core).

## Core Engineering Rules

1. **Zero Dependencies:** Keep `"dependencies": {}` and `"devDependencies": {}` in `package.json`. Use Node.js `>= 24` built-ins only.
2. **Linear-Time Scanning Only:** Never introduce backtracking regular expressions (`(a+)+`, nested quantifiers) into `src/poison-scanner.ts` or `docs/app.js`.
3. **Strict CSP & Zero XSS in `docs/`:** Keep `connect-src 'none'`, zero external CDNs, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`, zero inline scripts/styles, and relative `./` links for `/pinfence/` GitHub Pages subpath compatibility.
4. **40-Hex SHA-Pinned Workflows:** Pin every GitHub Actions `uses:` reference to a full 40-character commit SHA.
5. **Run Verification Before Submitting:**
   - `npm test` (unit, CLI E2E, live stdio MCP E2E, and docs CSP/XSS/hygiene tests)
   - `npm run test:browser` (Playwright Chromium subpath audit across `1440x900` and `390x844`)
