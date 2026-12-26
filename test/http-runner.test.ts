import * as assert from "node:assert/strict";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import {
  EnvironmentResolver,
  formatJUnitXml,
  generateCodeSnippet,
  runHttpRequest,
  validateUrlForSsrf
} from "@reqmcp/core";

let server: http.Server;
let baseUrl: string;

before(async () => {
  server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (url.pathname === "/v1/health" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json", "X-Service": "reqmcp-test-api" });
      res.end(JSON.stringify({ status: "ok", items: [{ id: 1, tag: "alpha" }, { id: 2, tag: "beta" }] }));
      return;
    }

    if (url.pathname === "/v1/echo" && (req.method === "POST" || req.method === "PUT" || req.method === "PATCH")) {
      const auth = req.headers["authorization"] ?? "";
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          method: req.method,
          authProvided: auth === "Bearer live_secret_abc123",
          echoedToken: auth,
          queryKey: url.searchParams.get("api_key"),
          body: rawBody ? JSON.parse(rawBody) : null
        })
      );
      return;
    }

    if (url.pathname === "/v1/item/42" && req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (url.pathname === "/graphql" && req.method === "POST") {
      const parsed = JSON.parse(rawBody) as { query?: string; variables?: { id?: string } };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            viewer: {
              id: parsed.variables?.id ?? "u_1",
              role: "admin",
              queryLength: (parsed.query ?? "").length
            }
          }
        })
      );
      return;
    }

    if (url.pathname === "/v1/slow") {
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ slow: true }));
      }, 80);
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe("HTTP / GraphQL Runner, Assertions, Latency, Secret Masking & SSRF Guard", () => {
  it("executes GET with status, jsonPath, header, maxLatencyMs, and bodyContains assertions", async () => {
    const res = await runHttpRequest(
      {
        id: "get-health",
        name: "GET Health",
        kind: "http",
        method: "GET",
        url: "/v1/health",
        assertions: [
          { type: "status", equals: 200 },
          { type: "jsonPath", path: "$.status", equals: "ok" },
          { type: "jsonPath", path: "$.items[1].tag", equals: "beta" },
          { type: "jsonPath", path: "$.items[*].id", equals: [1, 2] },
          { type: "jsonPath", path: "$.items", valueType: "array" },
          { type: "header", name: "x-service", contains: "reqmcp" },
          { type: "maxLatencyMs", max: 2000 },
          { type: "bodyContains", value: "alpha" }
        ]
      },
      { baseUrl }
    );

    assert.equal(res.passed, true);
    assert.equal(res.status, 200);
    assert.equal(res.assertions.length, 8);
    assert.ok(res.assertions.every((a) => a.passed));
    assert.ok(res.timings.durationMs >= 0);
    assert.ok(res.timings.ttfbMs >= 0);
  });

  it("supports POST/PATCH/DELETE, Bearer auth, and redacts leaked secrets from response text & URL", async () => {
    const resolver = new EnvironmentResolver({
      runtimeSecrets: { API_TOKEN: "live_secret_abc123" }
    });

    const postRes = await runHttpRequest(
      {
        id: "post-echo",
        name: "POST Echo",
        kind: "http",
        method: "POST",
        url: "/v1/echo",
        queryParams: { api_key: "{{API_TOKEN}}" },
        auth: { type: "bearer", token: "{{API_TOKEN}}" },
        body: { mode: "json", content: { title: "ReqMCP" } },
        assertions: [
          { type: "status", equals: 201 },
          { type: "jsonPath", path: "$.authProvided", equals: true },
          { type: "jsonPath", path: "$.body.title", equals: "ReqMCP" }
        ]
      },
      { baseUrl, resolver }
    );

    assert.equal(postRes.passed, true);
    assert.equal(postRes.url.includes("live_secret_abc123"), false, "Secret in URL must be masked");
    assert.equal(postRes.bodyText.includes("live_secret_abc123"), false, "Secret in response bodyText must be masked");
    assert.ok(postRes.redactedSecretsCount >= 2);

    const delRes = await runHttpRequest(
      {
        id: "del-item",
        name: "DELETE Item",
        kind: "http",
        method: "DELETE",
        url: "/v1/item/42",
        assertions: [{ type: "status", equals: 204 }]
      },
      { baseUrl }
    );
    assert.equal(delRes.passed, true);
    assert.equal(delRes.status, 204);
  });

  it("executes GraphQL requests with variables and evaluates assertions", async () => {
    const gqlRes = await runHttpRequest(
      {
        id: "gql-viewer",
        name: "GraphQL Viewer",
        kind: "graphql",
        method: "POST",
        url: "/graphql",
        body: {
          mode: "graphql",
          query: "query ($id: ID!) { viewer(id: $id) { id role } }",
          variables: { id: "u_99" }
        },
        assertions: [
          { type: "status", equals: 200 },
          { type: "jsonPath", path: "$.data.viewer.id", equals: "u_99" },
          { type: "jsonPath", path: "$.data.viewer.role", equals: "admin" }
        ]
      },
      { baseUrl }
    );

    assert.equal(gqlRes.passed, true);
    assert.equal(gqlRes.kind, "graphql");
  });

  it("fails maxLatencyMs assertion when server exceeds latency budget", async () => {
    const res = await runHttpRequest(
      {
        id: "slow-req",
        name: "Slow endpoint",
        kind: "http",
        method: "GET",
        url: "/v1/slow",
        assertions: [{ type: "maxLatencyMs", max: 15 }]
      },
      { baseUrl }
    );
    assert.equal(res.passed, false);
    assert.equal(res.assertions[0].passed, false);
  });

  it("enforces SSRF protection in CI mode for private, loopback, IPv4-mapped IPv6, and metadata targets", async () => {
    const blockedUrls = [
      "http://127.0.0.1:8080/admin",
      "http://localhost:3000/",
      "http://localhost./",
      "http://169.254.169.254/latest/meta-data/",
      "http://10.0.0.5/internal",
      "http://[::1]:8080/",
      "http://[::ffff:127.0.0.1]/admin",
      "http://[::ffff:7f00:1]/admin",
      "http://[0:0:0:0:0:ffff:7f00:0001]/admin",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://[::ffff:10.0.0.1]/internal",
      "http://[::ffff:192.168.1.1]/router",
      "http://[::127.0.0.1]/compat",
      "http://[64:ff9b::127.0.0.1]/nat64",
      "http://[2002:7f00:0001::]/6to4",
      "file:///etc/passwd"
    ];

    for (const target of blockedUrls) {
      await assert.rejects(
        () => validateUrlForSsrf(target),
        /SSRF protection/,
        `Expected SSRF guard to block ${target}`
      );
    }

    // Public IPs (including public IPv4-mapped IPv6) remain allowed
    await validateUrlForSsrf("https://93.184.216.34/");
    await validateUrlForSsrf("https://[::ffff:93.184.216.34]/");
    await validateUrlForSsrf("https://[2606:2800:220:1:248:1893:25c8:1946]/");

    const blockedRes = await runHttpRequest(
      {
        id: "ssrf-attempt",
        name: "SSRF Attempt",
        kind: "http",
        method: "GET",
        url: `${baseUrl}/v1/health`
      },
      { ssrfProtection: true }
    );
    assert.equal(blockedRes.passed, false);
    assert.match(blockedRes.error ?? "", /SSRF protection/);
  });

  it("blocks HTTP 3xx redirect SSRF to loopback and strips sensitive headers on cross-origin redirect", async () => {
    let internalHits = 0;
    const internalServer = http.createServer((_req, res) => {
      internalHits += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ secret: "INTERNAL_METADATA_TOKEN_999" }));
    });
    await new Promise<void>((r) => internalServer.listen(0, "127.0.0.1", () => r()));

    try {
      const addr = internalServer.address() as AddressInfo;
      const internalTarget = `http://127.0.0.1:${addr.port}/secret`;

      const redirectFetch: typeof fetch = async (input, init) => {
        const urlStr = String(input);
        if (urlStr === "https://93.184.216.34/bounce") {
          assert.equal(init?.redirect, "manual");
          return new Response(null, {
            status: 302,
            headers: { Location: internalTarget }
          });
        }
        return globalThis.fetch(input, init);
      };

      const res = await runHttpRequest(
        {
          id: "ssrf-redir",
          name: "SSRF Redirect",
          kind: "http",
          method: "GET",
          url: "https://93.184.216.34/bounce"
        },
        { ssrfProtection: true, fetchImpl: redirectFetch }
      );
      assert.equal(res.passed, false);
      assert.match(res.error ?? "", /SSRF protection/);
      assert.equal(internalHits, 0, "Internal loopback target must NEVER be contacted via redirect");

      // Cross-origin redirect to another public IP must strip Authorization & Cookie
      let hop2Headers: Record<string, string> = {};
      const crossOriginFetch: typeof fetch = async (input, init) => {
        const urlStr = String(input);
        if (urlStr === "https://93.184.216.34/start") {
          return new Response(null, {
            status: 302,
            headers: { Location: "https://1.1.1.1/final" }
          });
        }
        if (urlStr === "https://1.1.1.1/final") {
          hop2Headers = (init?.headers ?? {}) as Record<string, string>;
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" }
          });
        }
        throw new Error(`Unexpected URL ${urlStr}`);
      };

      const okRedirect = await runHttpRequest(
        {
          id: "cross-origin-redir",
          name: "Cross Origin Redirect",
          kind: "http",
          method: "GET",
          url: "https://93.184.216.34/start",
          headers: { Cookie: "session=secret", "X-Trace": "keep-me" },
          auth: { type: "bearer", token: "top-secret-token" }
        },
        { ssrfProtection: true, fetchImpl: crossOriginFetch }
      );
      assert.equal(okRedirect.passed, true);
      const lowerKeys = Object.keys(hop2Headers).map((k) => k.toLowerCase());
      assert.equal(lowerKeys.includes("authorization"), false, "Authorization must be stripped on cross-origin redirect");
      assert.equal(lowerKeys.includes("cookie"), false, "Cookie must be stripped on cross-origin redirect");
      assert.equal(hop2Headers["X-Trace"], "keep-me");
    } finally {
      await new Promise<void>((r) => internalServer.close(() => r()));
    }
  });

  it("redacts secrets deeply from bodyJson, assertion.actual, assertion.message, and JUnit XML", async () => {
    const secretVal = "sk_live_SUPER_SECRET_TOKEN_999";
    const resolver = new EnvironmentResolver({
      runtimeSecrets: { API_TOKEN: secretVal }
    });

    const res = await runHttpRequest(
      {
        id: "secret-leak-check",
        name: "Secret Leak Check",
        kind: "http",
        method: "POST",
        url: "/v1/echo",
        auth: { type: "bearer", token: "{{API_TOKEN}}" },
        body: { mode: "json", content: { note: "test" } },
        assertions: [
          { type: "jsonPath", path: "$.echoedToken", equals: "expected-other-value" }
        ]
      },
      { baseUrl, resolver }
    );

    assert.equal(res.passed, false);
    assert.equal(res.bodyText.includes(secretVal), false, "bodyText must redact secret");
    assert.equal(
      JSON.stringify(res.bodyJson).includes(secretVal),
      false,
      "bodyJson must redact secret deeply"
    );
    assert.equal(
      (res.bodyJson as { echoedToken: string }).echoedToken,
      "Bearer [REDACTED]"
    );
    assert.equal(
      res.assertions[0].message.includes(secretVal),
      false,
      "assertion.message must redact secret"
    );
    assert.equal(
      JSON.stringify(res.assertions[0].actual).includes(secretVal),
      false,
      "assertion.actual must redact secret"
    );

    const junit = formatJUnitXml({
      collectionId: "sec",
      collectionName: "Security",
      startedAt: res.timings.startedAt,
      finishedAt: res.timings.finishedAt,
      durationMs: res.timings.durationMs,
      total: 1,
      passed: 0,
      failed: 1,
      results: [res]
    });
    assert.equal(junit.includes(secretVal), false, "JUnit XML must never leak secret");
  });

  it("generates shell-safe curl, fetch, python, and rust snippets preventing single-quote breakout", () => {
    const req = {
      id: "cg",
      name: "Codegen",
      kind: "http" as const,
      method: "POST" as const,
      url: "https://api.example.com/v1/items?q=';id;'",
      headers: { "X-Custom": "hello'world\ninjected" },
      auth: { type: "bearer" as const, token: "{{API_TOKEN}}" },
      body: { mode: "json" as const, content: { name: "O'Reilly" } }
    };
    const curl = generateCodeSnippet(req, "curl");
    assert.match(curl, /Bearer \{\{API_TOKEN\}\}/);
    assert.ok(
      curl.includes("'https://api.example.com/v1/items?q='\\''\;id;'\\'''"),
      `URL single quotes must be escaped cleanly: ${curl}`
    );
    assert.ok(
      curl.includes("-H 'X-Custom: hello'\\''world injected'"),
      `Header single quotes & newlines must be sanitized cleanly: ${curl}`
    );
    assert.ok(curl.includes("O'\\''Reilly"), "Body single quotes must be escaped cleanly");
    assert.match(generateCodeSnippet(req, "fetch"), /await fetch\(/);
    assert.match(generateCodeSnippet(req, "python"), /requests\.request/);
    assert.match(generateCodeSnippet(req, "rust"), /reqwest::Client/);
  });
});
