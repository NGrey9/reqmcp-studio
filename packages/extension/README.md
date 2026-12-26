# ReqMCP Studio

**The local-first, Git-native API, OpenAPI & Native MCP Server Studio for VS Code, Cursor, VSCodium, Windsurf & WSL.**

- **Zero Paywall on Core:** Git-native `.reqmcp/*.reqmcp.json` collections, Cursor, VSCodium, Windsurf, Remote/WSL, REST/GraphQL testing, and 1-click Thunder Client & Postman v2.1 import are **free forever (`$0`)** — no forced login, no hidden telemetry.
- **Native MCP Server Inspector:** Connect directly to any **stdio** or **Streamable HTTP** Model Context Protocol server inside your IDE. Run `initialize`, browse `tools`, `resources`, and `prompts`, execute `tools/call` with JSON arguments, and inspect the raw JSON-RPC 2.0 wire trace.
- **OpenAPI 3.x Contract Diff:** Catch `BREAKING` changes (removed endpoints/methods, added required fields, type changes, narrowed enums) before they reach production.
- **Zero Secret Leaks into Git:** Variables use `{{VAR}}` syntax; secrets resolve from local `.env` or VS Code OS SecretStorage and are blocked from ever being serialized to `.reqmcp/` files.

## Migrating from Thunder Client in 1 Click

1. Open Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
2. Run **`ReqMCP: Import Thunder Client / Postman v2.1`**.
3. Pick `thunder-collection_*.json` (or `thunder-environment_*.json`).
4. ReqMCP Studio writes clean Git-diffable files to `.reqmcp/` and strips secrets into safe `{{...}}` placeholders automatically.

## CLI for CI/CD

```bash
reqmcp run .reqmcp/demo-api.reqmcp.json --ssrf-guard --junit reports/junit.xml
reqmcp diff samples/openapi-v1.json samples/openapi-v2.json --junit reports/diff.xml
reqmcp mcp-inspect --cmd "node ./my-mcp-server.mjs"
```

## Pricing (Anti-Subscription Fatigue via Polar.sh)

Published by **VeriStack Studio (`ngrey9-studio`)**. Checkout, license key delivery, and global VAT/Sales Tax are handled by **Polar.sh** (Merchant of Record), backed by a 14-day money-back guarantee.

| Tier | Price | Includes |
| --- | --- | --- |
| **Free Core** | **$0 Forever** | Unlimited local Git collections, VS Code / Cursor / VSCodium / WSL, REST / GraphQL / MCP Inspector, 1-click Thunder Client & Postman import |
| **Indie Pro** | **[Buy — $29 One-Time](https://buy.polar.sh/polar_cl_h5maDK7K2JyWm8ktN55I0OWttdWpZ0AmDSzwc0XtGQt)** | OpenAPI 3.1 + MCP Tool Schema Breaking-Change Diff, Codegen (`curl`/`fetch`/`Python`/`Rust`), lifetime v1 license (`REQMCP-` key) |
| **Team CI Pack** | **[Buy — $49 / year](https://buy.polar.sh/polar_cl_TtNUjskS84qjLJT0QkDkOc2zecuk8UCSAyBel0FlSPy)** *(unlimited seats)* | Unlimited CI runners, JUnit XML & SARIF 2.1.0 security/contract reports for GitHub Actions & GitLab CI (`REQMCP-TEAM-` key) |

## Links & Support

- **Website & Pricing:** https://ngrey9.github.io/reqmcp-studio/
- **Source & Issue Tracker:** https://github.com/NGrey9/reqmcp-studio
- **Support Email:** nguyennhanqng123@gmail.com
