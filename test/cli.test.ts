import * as assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(__dirname, "../..");
const CLI_BIN = path.join(REPO_ROOT, "packages/cli/dist/bin.js");
const SAMPLES_DIR = path.join(REPO_ROOT, "samples");
const MOCK_MCP_SERVER = path.join(REPO_ROOT, "test/fixtures/mock-mcp-server.mjs");

async function execCli(
  args: string[],
  cwd: string
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_BIN, ...args], { cwd });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? ""
    };
  }
}

describe("CLI Runner (`reqmcp`): run, import, mcp-inspect, diff + CI exit codes & JUnit XML", () => {
  it("runs collections with exit code 0/1 and exports valid JUnit XML & JSON reports", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-cli-run-"));
    const server = http.createServer((req, res) => {
      if (req.url === "/ok") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

    try {
      const addr = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      const passPath = path.join(tmp, "pass.reqmcp.json");
      fs.writeFileSync(
        passPath,
        JSON.stringify({
          schemaVersion: "1.0",
          id: "pass-suite",
          name: "Pass Suite",
          baseUrl,
          requests: [
            {
              id: "r1",
              name: "Health OK",
              kind: "http",
              method: "GET",
              url: "/ok",
              assertions: [
                { type: "status", equals: 200 },
                { type: "jsonPath", path: "$.ok", equals: true }
              ]
            }
          ]
        }),
        "utf8"
      );

      const junitOut = path.join(tmp, "reports/junit.xml");
      const jsonOut = path.join(tmp, "reports/report.json");
      const passRun = await execCli(
        ["run", passPath, "--junit", junitOut, "--json", jsonOut],
        tmp
      );
      assert.equal(passRun.code, 0, passRun.stderr);
      assert.match(passRun.stdout, /1\/1 passed/);

      const junitXml = fs.readFileSync(junitOut, "utf8");
      assert.match(junitXml, /<\?xml version="1\.0" encoding="UTF-8"\?>/);
      assert.match(junitXml, /<testsuites name="ReqMCP Studio" tests="1" failures="0"/);
      assert.match(junitXml, /<testcase classname="pass-suite\.http" name="Health OK"/);

      const jsonReport = JSON.parse(fs.readFileSync(jsonOut, "utf8")) as { passed: number; failed: number };
      assert.equal(jsonReport.passed, 1);
      assert.equal(jsonReport.failed, 0);

      // Failing collection must return exit code 1 and write <failure>
      const failPath = path.join(tmp, "fail.reqmcp.json");
      fs.writeFileSync(
        failPath,
        JSON.stringify({
          schemaVersion: "1.0",
          id: "fail-suite",
          name: "Fail Suite",
          baseUrl,
          requests: [
            {
              id: "r-fail",
              name: "Broken Route",
              kind: "http",
              method: "GET",
              url: "/boom",
              assertions: [{ type: "status", equals: 200 }]
            }
          ]
        }),
        "utf8"
      );

      const failJunit = path.join(tmp, "reports/fail-junit.xml");
      const failRun = await execCli(["run", failPath, "--junit", failJunit], tmp);
      assert.equal(failRun.code, 1);
      assert.match(fs.readFileSync(failJunit, "utf8"), /<failure message=/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("imports Thunder Client & Postman v2.1 via CLI without leaking secrets", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-cli-imp-"));
    try {
      const r1 = await execCli(
        ["import", "--from", "thunder", path.join(SAMPLES_DIR, "thunder-collection_sample.json")],
        tmp
      );
      assert.equal(r1.code, 0, r1.stderr);
      assert.match(r1.stdout, /Imported thunder collection/);

      const r2 = await execCli(
        ["import", "--from", "thunder", path.join(SAMPLES_DIR, "thunder-environment_sample.json")],
        tmp
      );
      assert.equal(r2.code, 0, r2.stderr);
      assert.match(r2.stdout, /Secret keys stripped from Git/);
      assert.equal(r2.stdout.includes("sk-live-thunder-secret-token-999999"), false);

      const r3 = await execCli(
        ["import", "--from", "postman", path.join(SAMPLES_DIR, "postman-v2.1-sample.json")],
        tmp
      );
      assert.equal(r3.code, 0, r3.stderr);
      assert.match(r3.stdout, /Imported postman collection/);

      // Regression: malicious traversal _id must never escape <workspace>/.reqmcp/
      const workspaceDir = path.join(tmp, "ws");
      fs.mkdirSync(workspaceDir, { recursive: true });
      const evilFile = path.join(tmp, "evil-thunder.json");
      fs.writeFileSync(
        evilFile,
        JSON.stringify({
          _id: "../../escaped-outside-workspace",
          collectionName: "Traversal Attempt",
          requests: []
        }),
        "utf8"
      );
      const r4 = await execCli(["import", "--from", "thunder", evilFile], workspaceDir);
      assert.equal(r4.code, 0, r4.stderr);
      assert.equal(
        fs.existsSync(path.join(tmp, "escaped-outside-workspace.reqmcp.json")),
        false,
        "Import must NEVER write outside workspace .reqmcp directory"
      );
      assert.equal(
        fs.existsSync(path.join(workspaceDir, ".reqmcp", "escaped-outside-workspace.reqmcp.json")),
        true,
        "Sanitized collection must be written inside workspace .reqmcp/"
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("runs `reqmcp mcp-inspect --cmd` against real stdio MCP server and calls tools", async () => {
    const cmdStr = `"${process.execPath}" "${MOCK_MCP_SERVER}"`;
    const inspectRes = await execCli(["mcp-inspect", "--cmd", cmdStr, "--json"], REPO_ROOT);
    assert.equal(inspectRes.code, 0, inspectRes.stderr);
    const parsed = JSON.parse(inspectRes.stdout) as {
      serverInfo: { name: string };
      tools: Array<{ name: string }>;
    };
    assert.equal(parsed.serverInfo.name, "reqmcp-mock-stdio");
    assert.ok(parsed.tools.some((t) => t.name === "add_numbers"));

    const callRes = await execCli(
      ["mcp-inspect", "--cmd", cmdStr, "--call", "add_numbers", "--args", '{"a":12,"b":30}', "--json"],
      REPO_ROOT
    );
    assert.equal(callRes.code, 0, callRes.stderr);
    const callJson = JSON.parse(callRes.stdout) as { structuredContent: { sum: number } };
    assert.equal(callJson.structuredContent.sum, 42);
  });

  it("runs `reqmcp diff` returning exit code 1 on breaking changes and 0 on identical specs, with JUnit & SARIF", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-cli-diff-"));
    try {
      const v1 = path.join(SAMPLES_DIR, "openapi-v1.json");
      const v2 = path.join(SAMPLES_DIR, "openapi-v2.json");
      const junitPath = path.join(tmp, "diff-junit.xml");
      const sarifPath = path.join(tmp, "diff.sarif.json");

      const breaking = await execCli(
        ["diff", v1, v2, "--junit", junitPath, "--sarif", sarifPath],
        tmp
      );
      assert.equal(breaking.code, 1);
      assert.match(breaking.stdout, /BREAKING/);
      assert.match(fs.readFileSync(junitPath, "utf8"), /<failure message=/);
      const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8")) as {
        version: string;
        runs: Array<{ results: Array<{ level: string }> }>;
      };
      assert.equal(sarif.version, "2.1.0");
      assert.ok(sarif.runs[0].results.some((r) => r.level === "error"));

      const clean = await execCli(["diff", v1, v1], tmp);
      assert.equal(clean.code, 0);
      assert.match(clean.stdout, /PASS/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
