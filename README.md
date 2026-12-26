# ReqMCP Studio

**The local-first, Git-native API Client, OpenAPI 3.x Contract Diff & Native MCP Server Inspector for VS Code, Cursor, VSCodium, Windsurf, WSL, and CI/CD.**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-38bdf8.svg)](https://nodejs.org/)
[![Open VSX](https://img.shields.io/badge/Open%20VSX-ngrey9--studio.reqmcp--studio-a855f7.svg)](https://open-vsx.org/extension/ngrey9-studio/reqmcp-studio)
[![VS Code Marketplace](https://img.shields.io/badge/VS%20Code%20Marketplace-ngrey9--studio.reqmcp--studio-007acc.svg)](https://marketplace.visualstudio.com/items?itemName=ngrey9-studio.reqmcp-studio)

**[Website & Pricing](https://ngrey9.github.io/reqmcp-studio/)** · **[Install on Open VSX](https://open-vsx.org/extension/ngrey9-studio/reqmcp-studio)** · **[Install on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=ngrey9-studio.reqmcp-studio)** · **[Buy Indie Pro ($29 Once)](https://buy.polar.sh/polar_cl_h5maDK7K2JyWm8ktN55I0OWttdWpZ0AmDSzwc0XtGQt)** · **[Get Team CI Pack ($49/yr)](https://buy.polar.sh/polar_cl_TtNUjskS84qjLJT0QkDkOc2zecuk8UCSAyBel0FlSPy)**

---

## Why ReqMCP Studio?

Modern API and AI tool engineers should not face per-IDE paywalls, forced cloud sync, or monthly per-seat subscriptions just to keep API tests in Git or inspect Model Context Protocol (MCP) servers.

- **Git-Native Collections (`.reqmcp/*.reqmcp.json` & `.http`):** Store diffable REST, GraphQL, and MCP request collections right next to your code. Secrets resolve from local `.env` or VS Code OS SecretStorage and are actively blocked from leaking into Git via `SecretLeakError`.
- **Native MCP Server Inspector (`stdio` & Streamable HTTP):** Spawn local `stdio` MCP servers (with clean `stdin` → `SIGTERM` → `SIGKILL` zero-zombie teardown) or connect to Streamable HTTP endpoints (JSON & SSE with `Mcp-Session-Id`). Run `initialize`, browse `tools`, `resources`, and `prompts`, invoke `tools/call`, and inspect raw JSON-RPC 2.0 wire traces.
- **OpenAPI 3.x Breaking-Change Contract Diff:** Classify removed paths/methods, newly required fields, type changes, and narrowed enums as `BREAKING` vs `NON-BREAKING`, validate live HTTP responses against OpenAPI schemas, diff MCP tool schemas, and export **JUnit XML** and **SARIF 2.1.0** for GitHub Actions and GitLab CI.
- **1-Click Thunder Client & Postman v2.1 Import:** Migrate collections, folders, headers, auth, bodies, assertions, environments, and `{{variables}}` in seconds while automatically stripping raw credentials into safe `{{SECRET}}` references.
- **Works Everywhere You Code — Zero IDE Paywalls:** Runs on Visual Studio Code, Cursor, VSCodium, Windsurf, Antigravity, code-server, and Remote WSL with zero forced accounts and zero telemetry.

---

## Install Free Core (`$0` Forever)

### IDE Extension (VS Code, Cursor, VSCodium, Windsurf, WSL)

- **Open VSX Registry** *(Cursor, VSCodium, Windsurf, Antigravity, code-server)*: [Install `ngrey9-studio.reqmcp-studio` on Open VSX](https://open-vsx.org/extension/ngrey9-studio/reqmcp-studio)
- **Visual Studio Code Marketplace**: [Install `ngrey9-studio.reqmcp-studio` on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=ngrey9-studio.reqmcp-studio)
- **Install from a built `.vsix` package**:
  ```bash
  # Build locally (outputs dist/reqmcp-studio-1.0.0.vsix)
  npm ci
  npm run package:vsix

  # Install into VS Code, Cursor, or VSCodium
  code --install-extension dist/reqmcp-studio-1.0.0.vsix
  # cursor --install-extension dist/reqmcp-studio-1.0.0.vsix
  # codium --install-extension dist/reqmcp-studio-1.0.0.vsix
  ```

### Migrating from Thunder Client or Postman in 1 Click

1. Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
2. Run **`ReqMCP: Import Thunder Client / Postman v2.1`**.
3. Select your `thunder-collection_*.json`, `thunder-environment_*.json`, or Postman v2.1 export.
4. ReqMCP Studio writes clean Git-diffable files under `.reqmcp/` and strips secrets into safe `{{...}}` placeholders automatically.

---

## Pricing — Simple, Honest, Zero Per-Seat Tax

Published and operated by **VeriStack Studio (`ngrey9-studio`)**. Commercial checkout, instant license key delivery, and global VAT/GST/Sales Tax compliance are handled by **Polar.sh** (Merchant of Record), backed by a [14-day money-back guarantee](https://ngrey9.github.io/reqmcp-studio/refund.html).

| Feature | **Free Core** (`$0` Forever) | **Indie Pro** (`$29` One-Time) | **Team CI Pack** (`$49/yr`) |
| --- | :---: | :---: | :---: |
| **License Model** | MIT · Free Forever · Offline | Perpetual v1.x Lifetime (`REQMCP-`) | Unlimited Seats & Repos (`REQMCP-TEAM-`) |
| Unlimited local Git collections (`.reqmcp` & `.http`) | Yes | Yes | Yes |
| VS Code, Cursor, VSCodium, Windsurf, code-server & WSL | Yes | Yes | Yes |
| REST & GraphQL runner + TTFB/latency metrics + assertions | Yes | Yes | Yes |
| Native MCP Server Inspector (`stdio` & Streamable HTTP) | Yes | Yes | Yes |
| 1-Click Thunder Client & Postman v2.1 importer | Yes | Yes | Yes |
| Automatic `.env` / SecretStorage masking & `SecretLeakError` guard | Yes | Yes | Yes |
| OpenAPI 3.0 / 3.1 Breaking-Change Contract Diff | — | Yes | Yes |
| MCP Tool Schema Breaking-Change Diff | — | Yes | Yes |
| Live HTTP Response vs OpenAPI Schema Validation | — | Yes | Yes |
| Multi-language Codegen (`curl`, `fetch`, `Python`, `Rust`) | — | Yes | Yes |
| Unlimited headless CI/CD runners (GitHub Actions / GitLab CI) | — | — | Yes |
| JUnit XML & SARIF 2.1.0 Code Scanning exports + CI `--ssrf-guard` | — | — | Yes |
| **Action** | **[Get Free Core](https://open-vsx.org/extension/ngrey9-studio/reqmcp-studio)** | **[Buy Indie Pro — $29 Once](https://buy.polar.sh/polar_cl_h5maDK7K2JyWm8ktN55I0OWttdWpZ0AmDSzwc0XtGQt)** | **[Get Team CI Pack — $49/yr](https://buy.polar.sh/polar_cl_TtNUjskS84qjLJT0QkDkOc2zecuk8UCSAyBel0FlSPy)** |

> **Offline-First Guarantee:** Free Core never requires a license key, account, or outbound network call. Optional Indie Pro / Team CI license keys validate only against Polar.sh using Organization ID `dec0b75b-9869-4367-b52f-c90953d40fde`.

---

## ReqMCP Studio vs Thunder Client (Free)

| Capability | ReqMCP Studio | Thunder Client (Free) |
| --- | --- | --- |
| Cursor, VSCodium, Windsurf & Remote WSL | **Free Forever (`$0`)** | Blocked — Paid Subscription Required |
| Git-Native Collections in Repository | **Free Forever (`$0`)** | Paid Tier (`$3–$16/user/mo`) |
| Native MCP Server Inspector (`stdio` + Streamable HTTP) | **Built-In & Free Core** | Not Available |
| OpenAPI 3.x Breaking-Change Diff + SARIF/JUnit | **`$29` One-Time / `$49/yr` Team CI** | Not Available |
| Automatic Secret-Leak Guard before Git Save | **Built-In** | Manual |

---

## CLI Quick Start (`reqmcp`)

Requires **Node.js `>= 20`** (verified on Node.js 24). Build the workspace once and run any command via `npm run reqmcp -- ...` or `node packages/cli/dist/bin.js`:

```bash
# Install devDependencies and build all packages
npm ci
npm run build

# 1-click migration from Thunder Client or Postman v2.1 (auto-strips secrets)
node packages/cli/dist/bin.js import --from thunder samples/thunder-collection_sample.json
node packages/cli/dist/bin.js import --from thunder samples/thunder-environment_sample.json
node packages/cli/dist/bin.js import --from postman samples/postman-v2.1-sample.json

# Inspect a live local stdio MCP server (initialize -> tools -> resources -> prompts)
node packages/cli/dist/bin.js mcp-inspect --cmd "node test/fixtures/mock-mcp-server.mjs"

# Invoke an MCP tool directly from the CLI
node packages/cli/dist/bin.js mcp-inspect --cmd "node test/fixtures/mock-mcp-server.mjs" --call add_numbers --args '{"a":19,"b":23}'

# Gate pull requests against breaking OpenAPI 3.x changes (exits 1 on BREAKING diff)
node packages/cli/dist/bin.js diff samples/openapi-v1.json samples/openapi-v2.json --junit reports/diff.xml --sarif reports/diff.sarif.json

# Run a Git-native API collection in CI with SSRF protection + JUnit XML output
node packages/cli/dist/bin.js run samples/.reqmcp/demo-api.reqmcp.json --ssrf-guard --junit reports/junit.xml
```

---

## Development, Testing & Architecture

```text
reqmcp-studio/
├── packages/
│   ├── core/          # @reqmcp/core — zero external runtime dependencies (shared by Extension & CLI)
│   │   └── src/
│   │       ├── collection.ts      # .reqmcp/*.reqmcp.json & .http parser + SecretLeakError guard
│   │       ├── env-resolver.ts    # {{VAR}} interpolation, dotenv loading & secret masking
│   │       ├── http-runner.ts     # REST & GraphQL runner, TTFB/latency metrics, assertions, SSRF guard, codegen
│   │       ├── mcp-inspector.ts   # Native MCP Inspector: stdio (zero-zombie) & Streamable HTTP (JSON + SSE)
│   │       ├── openapi-diff.ts    # OpenAPI 3.x BREAKING vs NON-BREAKING diff, schema validation & MCP tool diff
│   │       ├── importers.ts       # Thunder Client (collection + env), Postman v2.1 & OpenAPI 3.x importers
│   │       ├── reporters.ts       # JUnit XML, JSON, SARIF 2.1.0 & console reporters
│   │       ├── license.ts         # Optional Polar.sh license key validation (Free Core always unlocked offline)
│   │       └── runner.ts          # Collection execution orchestrator
│   ├── cli/           # @reqmcp/cli — headless `reqmcp` binary (run, import, mcp-inspect, diff)
│   └── extension/     # VS Code / Open VSX extension, strict-CSP Webview, icon generator & VSIX packager
├── docs/              # GitHub Pages site (https://ngrey9.github.io/reqmcp-studio/)
├── landing/           # Source landing & legal pages (index, privacy, terms, refund)
├── samples/           # Sample .reqmcp collections, OpenAPI v1/v2 specs, Thunder Client & Postman fixtures
└── test/              # Unit & live integration test suite (HTTP/GraphQL, stdio/HTTP MCP, CLI, VSIX)
```

### Build & Run the Full Test Suite

```bash
npm ci
npm run typecheck
npm run build
npm test
```

`npm test` regenerates the deterministic 128×128 icon, builds all packages, packages `dist/reqmcp-studio-1.0.0.vsix`, compiles tests, and runs the full `node --test` suite (HTTP/GraphQL runner, collection/env secret guards, real spawned `stdio` and Streamable HTTP MCP servers, OpenAPI contract diff, importers, CLI, strict-CSP Webview, Polar.sh validation, and VSIX ZIP/standalone activation integrity).

---

## Security & Privacy Guarantees

- **Zero Telemetry & Zero Forced Cloud Sync:** All API traffic goes directly from your machine to the endpoints or local MCP servers you configure.
- **Active Secret-Leak Guard:** `writeCollection()` and `writeEnvironment()` throw `SecretLeakError` if credential-like values or runtime secrets would be written into `.reqmcp/`.
- **Strict Webview CSP (`default-src 'none'`):** Nonce-locked `<script>` and `<style>`, zero `unsafe-inline`, zero `unsafe-eval`, zero `innerHTML` / `outerHTML` / `insertAdjacentHTML`.
- **Zero-Zombie MCP `stdio` Shutdown:** Managed child processes close `stdin` → `SIGTERM` → `SIGKILL` with liveness verification even after RPC timeouts.
- **CI SSRF Guard (`--ssrf-guard`):** Blocks loopback, private, link-local, metadata, IPv6-mapped private ranges, and non-HTTP(S) schemes during headless CI execution.

---

## Links, Legal & Support

- **Website & Documentation:** [https://ngrey9.github.io/reqmcp-studio/](https://ngrey9.github.io/reqmcp-studio/)
- **Privacy Policy:** [https://ngrey9.github.io/reqmcp-studio/privacy.html](https://ngrey9.github.io/reqmcp-studio/privacy.html)
- **Terms of Service:** [https://ngrey9.github.io/reqmcp-studio/terms.html](https://ngrey9.github.io/reqmcp-studio/terms.html)
- **Refund Policy (14-Day Guarantee):** [https://ngrey9.github.io/reqmcp-studio/refund.html](https://ngrey9.github.io/reqmcp-studio/refund.html)
- **Issue Tracker:** [https://github.com/NGrey9/reqmcp-studio/issues](https://github.com/NGrey9/reqmcp-studio/issues)
- **Support Email:** [nguyennhanqng123@gmail.com](mailto:nguyennhanqng123@gmail.com)
- **License:** [MIT](./LICENSE) — Copyright © 2026 VeriStack Studio (`ngrey9-studio`)
