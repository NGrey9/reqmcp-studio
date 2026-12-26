import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import {
  EnvironmentResolver,
  SecretLeakError,
  buildResolverForCollection,
  discoverCollections,
  parseDotEnv,
  parseHttpFile,
  readCollection,
  sanitizeEnvironmentForGit,
  writeCollection,
  writeEnvironment
} from "@reqmcp/core";
import type { ReqMcpCollection } from "@reqmcp/core";

describe("Git-Native Collection & Env Resolver + Secret Leak Guard", () => {
  it("writes and reads .reqmcp/*.reqmcp.json cleanly and discovers collections", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-col-"));
    try {
      const colPath = path.join(tmp, ".reqmcp", "orders.reqmcp.json");
      const collection: ReqMcpCollection = {
        schemaVersion: "1.0",
        id: "orders",
        name: "Orders Service",
        baseUrl: "{{BASE_URL}}",
        variables: { REGION: "us-east-1" },
        secretRefs: ["API_TOKEN"],
        requests: [
          {
            id: "get-orders",
            name: "List Orders",
            kind: "http",
            method: "GET",
            url: "/orders",
            auth: { type: "bearer", token: "{{API_TOKEN}}" }
          }
        ]
      };

      writeCollection(colPath, collection);
      const discovered = discoverCollections(tmp);
      assert.deepEqual(discovered, [colPath]);

      const loaded = readCollection(colPath);
      assert.equal(loaded.name, "Orders Service");
      assert.equal(loaded.requests.length, 1);
      assert.equal(loaded.requests[0].auth?.type, "bearer");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("blocks writing raw secrets or known runtime secrets to Git-tracked .reqmcp files", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-leak-"));
    try {
      const colPath = path.join(tmp, ".reqmcp", "unsafe.reqmcp.json");
      const leakyByPattern: ReqMcpCollection = {
        schemaVersion: "1.0",
        id: "unsafe",
        name: "Unsafe",
        requests: [
          {
            id: "r1",
            name: "Leaks OpenAI-like key",
            kind: "http",
            method: "GET",
            url: "https://api.example.com",
            headers: { "X-Custom": "sk-live-superSecretValue1234567890" }
          }
        ]
      };

      assert.throws(() => writeCollection(colPath, leakyByPattern), SecretLeakError);
      assert.equal(fs.existsSync(colPath), false, "Leaky file must never be written to disk");

      const leakyByRuntimeSecret: ReqMcpCollection = {
        schemaVersion: "1.0",
        id: "unsafe2",
        name: "Unsafe2",
        variables: { NOTE: "oops-my-custom-runtime-secret-xyz" },
        requests: []
      };

      assert.throws(
        () => writeCollection(colPath, leakyByRuntimeSecret, ["my-custom-runtime-secret-xyz"]),
        SecretLeakError
      );
      assert.equal(fs.existsSync(colPath), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("parses .env files, resolves {{VAR}} across layers, and masks secrets automatically", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-env-"));
    try {
      fs.writeFileSync(
        path.join(tmp, ".env"),
        [
          "# local secrets",
          "export BASE_URL=http://127.0.0.1:9999",
          'API_TOKEN="super_secret_token_987654"',
          "FEATURE_FLAG='enabled' # inline comment"
        ].join("\r\n"),
        "utf8"
      );

      const dotEnv = parseDotEnv(fs.readFileSync(path.join(tmp, ".env"), "utf8"));
      assert.equal(dotEnv.BASE_URL, "http://127.0.0.1:9999");
      assert.equal(dotEnv.API_TOKEN, "super_secret_token_987654");

      const { environment, strippedSecrets } = sanitizeEnvironmentForGit("local", {
        BASE_URL: "http://127.0.0.1:8080",
        API_TOKEN: "should-not-enter-git-9999",
        REGION: "ap-southeast-1"
      });
      assert.equal(environment.variables.API_TOKEN, undefined);
      assert.ok(environment.secretKeys.includes("API_TOKEN"));
      assert.equal(strippedSecrets.API_TOKEN, "should-not-enter-git-9999");

      const envPath = path.join(tmp, ".reqmcp", "environments", "local.env.json");
      writeEnvironment(envPath, environment, Object.values(strippedSecrets));
      const rawWritten = fs.readFileSync(envPath, "utf8");
      assert.equal(rawWritten.includes("should-not-enter-git-9999"), false);

      const resolver = buildResolverForCollection(
        { schemaVersion: "1.0", id: "c", name: "C", secretRefs: ["API_TOKEN"], requests: [] },
        { workspaceDir: tmp, envName: "local" }
      );

      const resolved = resolver.resolveString("{{BASE_URL}}/v1?region={{REGION}}&tok={{API_TOKEN}}");
      assert.equal(
        resolved.value,
        "http://127.0.0.1:9999/v1?region=ap-southeast-1&tok=super_secret_token_987654"
      );
      assert.deepEqual(resolved.usedSecrets, ["API_TOKEN"]);

      const redacted = resolver.redactText(`Header leaked: super_secret_token_987654`);
      assert.equal(redacted.redacted, "Header leaked: [REDACTED]");
      assert.equal(redacted.count, 1);

      const masked = resolver.getMaskedSummary();
      assert.equal(masked.API_TOKEN, "[REDACTED]");
      assert.equal(masked.REGION, "ap-southeast-1");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("parses standard .http files into Git-native collections", () => {
    const httpContent = `
@host = http://127.0.0.1:4000

### List Items
GET {{host}}/items
Accept: application/json

### Create Item
POST {{host}}/items
Content-Type: application/json

{"name": "Widget", "qty": 3}
`;
    const col = parseHttpFile(httpContent, "Sample HTTP");
    assert.equal(col.variables?.host, "http://127.0.0.1:4000");
    assert.equal(col.requests.length, 2);
    assert.equal(col.requests[0].method, "GET");
    assert.equal(col.requests[1].method, "POST");
    assert.deepEqual(col.requests[1].body, { mode: "json", content: { name: "Widget", qty: 3 } });

    const resolver = new EnvironmentResolver({ collectionVars: col.variables });
    assert.equal(resolver.resolveString(col.requests[0].url ?? "").value, "http://127.0.0.1:4000/items");
  });
});
