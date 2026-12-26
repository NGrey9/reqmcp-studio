import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import {
  importOpenApiSpecToCollection,
  importPostmanCollectionV21,
  importThunderClientCollection,
  importThunderClientEnvironment,
  readCollection,
  resolveSafeChildPath,
  runCollection,
  writeCollection,
  writeEnvironment
} from "@reqmcp/core";

const SAMPLES_DIR = path.resolve(__dirname, "../../samples");

describe("1-Click Importers (Thunder Client, Postman v2.1 & OpenAPI) Round-Trip", () => {
  it("imports Thunder Client collection + environment, strips secrets cleanly, and executes round-trip", async () => {
    const rawCol: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "thunder-collection_sample.json"), "utf8")
    );
    const rawEnv: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "thunder-environment_sample.json"), "utf8")
    );

    const col = importThunderClientCollection(rawCol);
    assert.equal(col.name, "Sample Billing API");
    assert.equal(col.folders?.length, 1);
    assert.equal(col.requests.length, 2);
    assert.equal(col.requests[0].folder, "Invoices");
    assert.equal(col.requests[0].queryParams?.limit, "10");
    assert.deepEqual(col.requests[0].auth, { type: "bearer", token: "{{API_TOKEN}}" });
    assert.equal(col.requests[0].assertions?.length, 2);
    assert.deepEqual(col.requests[1].body, {
      mode: "json",
      content: { customer: "acme", amount: 2900 }
    });

    const { environment, strippedSecrets } = importThunderClientEnvironment(rawEnv);
    assert.equal(environment.variables.BASE_URL, "https://staging.example.com");
    assert.equal(environment.variables.REGION, "ap-southeast-1");
    assert.equal(environment.variables.API_TOKEN, undefined, "Secret must never remain in Git env JSON");
    assert.ok(environment.secretKeys.includes("API_TOKEN"));
    assert.equal(strippedSecrets.API_TOKEN, "sk-live-thunder-secret-token-999999");

    // Round-trip save & load + live HTTP execution
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-imp-thunder-"));
    const server = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/v1/invoices" && req.method === "GET") {
        const okAuth = req.headers.authorization === "Bearer sk-live-thunder-secret-token-999999";
        res.writeHead(okAuth && url.searchParams.get("limit") === "10" ? 200 : 401, {
          "Content-Type": "application/json"
        });
        res.end(JSON.stringify({ invoices: [] }));
        return;
      }
      if (url.pathname === "/v1/invoices" && req.method === "POST") {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ created: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      const addr = server.address() as AddressInfo;
      const colPath = path.join(tmp, ".reqmcp", "billing.reqmcp.json");
      const envPath = path.join(tmp, ".reqmcp", "environments", "staging.env.json");

      writeCollection(colPath, col, Object.values(strippedSecrets));
      writeEnvironment(envPath, { ...environment, variables: { ...environment.variables, BASE_URL: `http://127.0.0.1:${addr.port}` } }, Object.values(strippedSecrets));

      const rawEnvFile = fs.readFileSync(envPath, "utf8");
      assert.equal(rawEnvFile.includes("sk-live-thunder-secret-token-999999"), false);

      const reloaded = readCollection(colPath);
      const summary = await runCollection(reloaded, {
        workspaceDir: tmp,
        envName: "staging",
        runtimeSecrets: strippedSecrets
      });
      assert.equal(summary.total, 2);
      assert.equal(summary.passed, 2);
      assert.equal(summary.failed, 0);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("imports Postman Collection v2.1 preserving folders, inherited auth, GraphQL & zero secret leaks", async () => {
    const rawPm: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "postman-v2.1-sample.json"), "utf8")
    );
    const col = importPostmanCollectionV21(rawPm);

    assert.equal(col.name, "Users & GraphQL v2.1");
    assert.equal(col.variables?.API_SECRET, undefined, "Secret variable must be stripped from Git collection");
    assert.ok(col.secretRefs?.includes("API_SECRET"));
    assert.equal(col.requests.length, 2);
    assert.equal(col.requests[0].folder, "Users");
    assert.equal(col.requests[0].queryParams?.expand, "teams");
    assert.deepEqual(col.requests[0].auth, { type: "bearer", token: "{{API_SECRET}}" });
    assert.equal(col.requests[1].kind, "graphql");
    assert.equal(col.requests[1].body?.mode, "graphql");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-imp-pm-"));
    const server = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/v1/profile") {
        const ok =
          req.headers.authorization === "Bearer runtime_pm_secret" &&
          req.headers["x-client"] === "reqmcp-test" &&
          url.searchParams.get("expand") === "teams";
        res.writeHead(ok ? 200 : 400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok }));
        return;
      }
      if (url.pathname === "/graphql") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: { user: { id: "u_42", name: "Alice" } } }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      const addr = server.address() as AddressInfo;
      const colPath = path.join(tmp, ".reqmcp", "pm.reqmcp.json");
      col.variables = { ...(col.variables ?? {}), BASE_URL: `http://127.0.0.1:${addr.port}` };
      writeCollection(colPath, col, ["sk-live-postman-do-not-commit-123456"]);

      const reloaded = readCollection(colPath);
      const summary = await runCollection(reloaded, {
        runtimeSecrets: { API_SECRET: "runtime_pm_secret" }
      });
      assert.equal(summary.passed, 2);
      assert.equal(summary.failed, 0);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("imports OpenAPI 3.x spec into executable collection", () => {
    const spec: unknown = JSON.parse(
      fs.readFileSync(path.join(SAMPLES_DIR, "openapi-v1.json"), "utf8")
    );
    const col = importOpenApiSpecToCollection(spec);
    assert.equal(col.name, "Orders API");
    assert.equal(col.requests.length, 3);
  });

  it("blocks path traversal in Thunder Client _id and Postman _postman_id", () => {
    const thunderMalicious = importThunderClientCollection({
      _id: "../../escaped-outside-workspace",
      collectionName: "Evil Thunder",
      requests: []
    });
    assert.equal(thunderMalicious.id.includes(".."), false);
    assert.equal(thunderMalicious.id.includes("/"), false);
    assert.equal(thunderMalicious.id.includes("\\"), false);
    assert.equal(thunderMalicious.id, "escaped-outside-workspace");

    const postmanMalicious = importPostmanCollectionV21({
      info: {
        _postman_id: "..\\..\\escaped-postman",
        name: "Evil Postman"
      },
      item: []
    });
    assert.equal(postmanMalicious.id.includes(".."), false);
    assert.equal(postmanMalicious.id.includes("\\"), false);
    assert.equal(postmanMalicious.id, "escaped-postman");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-safe-path-"));
    try {
      const base = path.join(tmp, ".reqmcp");
      assert.throws(() => resolveSafeChildPath(base, "../../outside.reqmcp.json"), /Refusing to write path outside/);
      const safe = resolveSafeChildPath(base, `${thunderMalicious.id}.reqmcp.json`);
      assert.ok(safe.startsWith(base));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
