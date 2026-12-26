import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { describe, it } from "node:test";
import {
  diffMcpTools,
  diffOpenApiSpecs,
  runCollection,
  validateResponseAgainstOpenApi
} from "@reqmcp/core";
import type { ReqMcpCollection } from "@reqmcp/core";

const SAMPLES_DIR = path.resolve(__dirname, "../../samples");

describe("OpenAPI 3.x Contract Diff, Live Schema Validation & MCP Tool Schema Diff", () => {
  it("detects BREAKING vs NON-BREAKING changes accurately between openapi-v1 and openapi-v2", () => {
    const v1: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "openapi-v1.json"), "utf8")
    );
    const v2: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "openapi-v2.json"), "utf8")
    );

    const report = diffOpenApiSpecs(v1, v2, "openapi-v1.json", "openapi-v2.json");
    assert.equal(report.passed, false);
    assert.ok(report.breakingCount >= 4, `Expected >= 4 breaking changes, got ${report.breakingCount}`);
    assert.ok(report.nonBreakingCount >= 4, `Expected >= 4 non-breaking changes, got ${report.nonBreakingCount}`);

    const codes = new Map(report.changes.map((c) => [`${c.severity}:${c.code}`, c]));
    assert.ok(codes.has("BREAKING:ENDPOINT_REMOVED"), "Must catch removed endpoint /v1/legacy-export");
    assert.ok(codes.has("BREAKING:REQUEST_REQUIRED_FIELD_ADDED"), "Must catch new required request field idempotencyKey");
    assert.ok(codes.has("BREAKING:RESPONSE_FIELD_TYPE_CHANGED"), "Must catch response type change integer->string");
    assert.ok(codes.has("BREAKING:ENUM_NARROWED"), "Must catch narrowed enum status");

    assert.ok(codes.has("NON-BREAKING:ENDPOINT_ADDED"), "Must classify new endpoint as NON-BREAKING");
    assert.ok(codes.has("NON-BREAKING:OPTIONAL_PARAM_ADDED"), "Must classify new optional param as NON-BREAKING");
    assert.ok(codes.has("NON-BREAKING:ENUM_WIDENED"), "Must classify widened enum as NON-BREAKING");
    assert.ok(codes.has("NON-BREAKING:RESPONSE_FIELD_ADDED"), "Must classify added response field as NON-BREAKING");
  });

  it("passes when only non-breaking additions are introduced", () => {
    const base = {
      openapi: "3.1.0",
      paths: {
        "/ping": {
          get: {
            responses: {
              "200": {
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["ok"],
                      properties: { ok: { type: "boolean" } }
                    }
                  }
                }
              }
            }
          }
        }
      }
    };
    const next = {
      openapi: "3.1.0",
      paths: {
        ...base.paths,
        "/metrics": {
          get: { responses: { "200": { description: "OK" } } }
        }
      }
    };

    const report = diffOpenApiSpecs(base, next);
    assert.equal(report.passed, true);
    assert.equal(report.breakingCount, 0);
    assert.equal(report.nonBreakingCount, 1);
  });

  it("validates live HTTP response payloads against OpenAPI 3.x schemas", async () => {
    const spec: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "openapi-v1.json"), "utf8")
    );

    const good = validateResponseAgainstOpenApi(spec, {
      path: "/v1/orders",
      method: "GET",
      statusCode: 200,
      body: { items: [{ id: "ord_1", amount: 99.5 }], total: 1 }
    });
    assert.equal(good.valid, true);
    assert.equal(good.issues.length, 0);

    const bad = validateResponseAgainstOpenApi(spec, {
      path: "/v1/orders",
      method: "GET",
      statusCode: 200,
      body: { items: [{ id: "ord_1", amount: "not-a-number" }] }
    });
    assert.equal(bad.valid, false);
    assert.ok(bad.issues.some((i) => i.path === "$.total"));
    assert.ok(bad.issues.some((i) => i.path === "$.items[0].amount"));

    // Live runCollection with openApiRef mismatch detection
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [{ id: "ord_1", amount: "wrong-type" }], total: 1 }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      const addr = server.address() as AddressInfo;
      const col: ReqMcpCollection = {
        schemaVersion: "1.0",
        id: "contract-check",
        name: "Contract Check",
        baseUrl: `http://127.0.0.1:${addr.port}`,
        requests: [
          {
            id: "check-orders",
            name: "Orders Contract",
            kind: "http",
            method: "GET",
            url: "/v1/orders",
            openApiRef: {
              specPath: path.join(SAMPLES_DIR, "openapi-v1.json"),
              path: "/v1/orders",
              method: "GET"
            }
          }
        ]
      };
      const summary = await runCollection(col);
      assert.equal(summary.failed, 1);
      assert.match(summary.results[0].assertions[0]?.message ?? "", /OpenAPI contract mismatch/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("diffs MCP tool schemas for breaking vs non-breaking changes", () => {
    const oldTools = [
      {
        name: "search",
        inputSchema: {
          type: "object",
          required: ["q"],
          properties: { q: { type: "string" } }
        }
      },
      { name: "legacy_tool", inputSchema: { type: "object", properties: {} } }
    ];
    const newTools = [
      {
        name: "search",
        inputSchema: {
          type: "object",
          required: ["q", "tenantId"],
          properties: { q: { type: "string" }, tenantId: { type: "string" }, limit: { type: "integer" } }
        }
      },
      { name: "new_tool", inputSchema: { type: "object", properties: {} } }
    ];

    const diff = diffMcpTools(oldTools, newTools);
    assert.equal(diff.passed, false);
    assert.equal(diff.breakingCount, 2); // legacy_tool removed + tenantId required added
    assert.equal(diff.nonBreakingCount, 2); // new_tool added + optional limit added
  });
});
