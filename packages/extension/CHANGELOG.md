# Changelog

## 1.0.0 — 2026-12-26

- Initial production release of **ReqMCP Studio** for VS Code Marketplace & Open VSX Registry.
- Git-native `.reqmcp/*.reqmcp.json` collection & environment engine with automatic secret-leak guard and `.env` / VS Code SecretStorage integration.
- HTTP/REST & GraphQL runner with detailed TTFB/total latency metrics, rich assertions (`status`, `jsonPath`, `header`, `maxLatencyMs`, `bodyContains`), and optional SSRF protection.
- Native MCP Server Inspector supporting both `stdio` (clean zero-zombie process management) and `Streamable HTTP` (JSON & SSE + `Mcp-Session-Id`).
- OpenAPI 3.x Contract Diff (`BREAKING` vs `NON-BREAKING`) + response schema validation + MCP tool schema diff.
- 1-click importers for Thunder Client (collections & environments), Postman Collection v2.1, and OpenAPI 3.x.
- Strict CSP (`default-src 'none'`, nonce-locked, zero `innerHTML`) Webview Studio.
