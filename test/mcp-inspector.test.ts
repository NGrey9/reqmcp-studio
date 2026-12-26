import * as assert from "node:assert/strict";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  callMcpTool,
  inspectMcpServer,
  parseCommandString,
  runCollection
} from "@reqmcp/core";
import type { ReqMcpCollection } from "@reqmcp/core";

const MOCK_STDIO_SERVER = path.resolve(
  __dirname,
  "../../test/fixtures/mock-mcp-server.mjs"
);

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

let mcpHttpServer: http.Server;
let mcpHttpUrl: string;
let sessionDeleted = false;

before(async () => {
  mcpHttpServer = http.createServer(async (req, res) => {
    if (req.method === "DELETE") {
      if (req.headers["mcp-session-id"] === "sess-reqmcp-001") {
        sessionDeleted = true;
      }
      res.writeHead(204);
      res.end();
      return;
    }

    const chunks: Buffer[] = [];
    for await (const c of req) {
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    }
    const raw = Buffer.concat(chunks).toString("utf8");
    const rpc = JSON.parse(raw) as { id?: number; method: string; params?: Record<string, unknown> };

    if (rpc.id === undefined) {
      res.writeHead(202);
      res.end();
      return;
    }

    if (rpc.method === "initialize") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Mcp-Session-Id": "sess-reqmcp-001"
      });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: "2024-11-05",
            serverInfo: { name: "reqmcp-mock-http", version: "2.0.0" },
            capabilities: { tools: {} }
          }
        })
      );
      return;
    }

    // Respond via SSE (text/event-stream) for tools/list to verify Streamable HTTP SSE parsing!
    if (rpc.method === "tools/list") {
      const sseBody = `event: message\ndata: ${JSON.stringify({
        jsonrpc: "2.0",
        id: rpc.id,
        result: {
          tools: [
            {
              name: "ping_http",
              description: "Ping over Streamable HTTP",
              inputSchema: { type: "object", properties: { label: { type: "string" } } }
            }
          ]
        }
      })}\n\n`;
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.end(sseBody);
      return;
    }

    if (rpc.method === "resources/list") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { resources: [] } }));
      return;
    }

    if (rpc.method === "prompts/list") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { prompts: [] } }));
      return;
    }

    if (rpc.method === "tools/call") {
      const args = (rpc.params?.arguments ?? {}) as Record<string, unknown>;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [
              {
                type: "text",
                text: `pong:${String(args.label ?? "default")}:session=${String(req.headers["mcp-session-id"] ?? "none")}`
              }
            ],
            isError: false
          }
        })
      );
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32601, message: "Not found" } }));
  });

  await new Promise<void>((resolve) => mcpHttpServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = mcpHttpServer.address() as AddressInfo;
  mcpHttpUrl = `http://127.0.0.1:${addr.port}/mcp`;
});

after(async () => {
  await new Promise<void>((resolve) => mcpHttpServer.close(() => resolve()));
});

describe("Native MCP Server Inspector (Real stdio & Streamable HTTP)", () => {
  it("spawns real stdio MCP server, executes initialize/tools/resources/prompts, and exits with 0 zombies", async () => {
    let spawnedPid: number | undefined;
    const caps = await inspectMcpServer(
      {
        type: "stdio",
        command: process.execPath,
        args: [MOCK_STDIO_SERVER]
      },
      {
        timeoutMs: 5000,
        onSpawn: (pid) => {
          spawnedPid = pid;
        }
      }
    );

    assert.equal(caps.protocolVersion, "2024-11-05");
    assert.equal(caps.serverInfo?.name, "reqmcp-mock-stdio");
    assert.ok(caps.tools.some((t) => t.name === "add_numbers"));
    assert.ok(caps.tools.some((t) => t.name === "echo"));
    assert.equal(caps.resources.length, 1);
    assert.equal(caps.resources[0].uri, "reqmcp://docs/readme");
    assert.equal(caps.prompts.length, 1);
    assert.equal(caps.prompts[0].name, "review_api_diff");
    assert.ok(caps.wireTrace.length >= 6);

    // Confirm zero zombie process after inspectMcpServer finishes
    assert.ok(typeof spawnedPid === "number" && spawnedPid > 0);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(isProcessAlive(spawnedPid), false, `Child process PID ${spawnedPid} must be cleanly reaped`);
  });

  it("calls MCP tools over real stdio and cleans up even on RPC timeout (0 zombie)", async () => {
    const addRes = await callMcpTool(
      { type: "stdio", command: process.execPath, args: [MOCK_STDIO_SERVER] },
      "add_numbers",
      { a: 19, b: 23 }
    );
    assert.equal(addRes.isError, false);
    assert.deepEqual(addRes.structuredContent, { sum: 42 });

    const errRes = await callMcpTool(
      { type: "stdio", command: process.execPath, args: [MOCK_STDIO_SERVER] },
      "fail_tool",
      {}
    );
    assert.equal(errRes.isError, true);

    // Timeout test + zero zombie verification
    let timedOutPid: number | undefined;
    await assert.rejects(
      () =>
        callMcpTool(
          { type: "stdio", command: process.execPath, args: [MOCK_STDIO_SERVER] },
          "slow_op",
          { delayMs: 4000 },
          {
            timeoutMs: 250,
            onSpawn: (pid) => {
              timedOutPid = pid;
            }
          }
        ),
      /timed out/
    );

    assert.ok(typeof timedOutPid === "number" && timedOutPid > 0);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(isProcessAlive(timedOutPid), false, `Timed-out PID ${timedOutPid} must be terminated (0 zombie)`);
  });

  it("inspects and calls tools on Streamable HTTP MCP server (JSON + SSE + Mcp-Session-Id)", async () => {
    sessionDeleted = false;
    const caps = await inspectMcpServer({ type: "http", url: mcpHttpUrl });
    assert.equal(caps.serverInfo?.name, "reqmcp-mock-http");
    assert.equal(caps.sessionId, "sess-reqmcp-001");
    assert.equal(caps.tools.length, 1);
    assert.equal(caps.tools[0].name, "ping_http");
    assert.equal(sessionDeleted, true, "DELETE session cleanup should be invoked on close");

    const callRes = await callMcpTool(
      { type: "http", url: mcpHttpUrl },
      "ping_http",
      { label: "wave5" }
    );
    assert.equal(callRes.isError, false);
    assert.equal(callRes.content[0].text, "pong:wave5:session=sess-reqmcp-001");
  });

  it("blocks Streamable HTTP MCP 307 redirect SSRF to loopback when ssrfProtection is enabled", async () => {
    let internalMcpHits = 0;
    const redirectFetch: typeof fetch = async (input, init) => {
      const urlStr = String(input);
      if (urlStr === "https://93.184.216.34/mcp") {
        assert.equal(init?.redirect, "manual");
        return new Response(null, {
          status: 307,
          headers: { Location: mcpHttpUrl }
        });
      }
      internalMcpHits += 1;
      return globalThis.fetch(input, init);
    };

    await assert.rejects(
      () =>
        inspectMcpServer(
          { type: "http", url: "https://93.184.216.34/mcp" },
          { ssrfProtection: true, fetchImpl: redirectFetch }
        ),
      /SSRF protection/
    );
    assert.equal(internalMcpHits, 0, "Internal MCP HTTP endpoint must not be hit via 307 redirect");
  });

  it("executes MCP test cases saved inside a Git-native .reqmcp collection", async () => {
    const col: ReqMcpCollection = {
      schemaVersion: "1.0",
      id: "mcp-suite",
      name: "MCP Test Suite",
      mcpServers: [
        {
          id: "local-mock",
          name: "Local Mock Stdio",
          transport: { type: "stdio", command: process.execPath, args: [MOCK_STDIO_SERVER] }
        }
      ],
      requests: [
        {
          id: "inspect-tools",
          name: "Inspect Tools",
          kind: "mcp",
          mcp: { serverId: "local-mock", operation: "inspect" },
          assertions: [
            { type: "mcpToolExists", name: "add_numbers" },
            { type: "mcpToolExists", name: "echo" }
          ]
        },
        {
          id: "call-add",
          name: "Call add_numbers",
          kind: "mcp",
          mcp: {
            serverId: "local-mock",
            operation: "tools/call",
            toolName: "add_numbers",
            arguments: { a: 100, b: 234 }
          },
          assertions: [
            { type: "mcpIsError", equals: false },
            { type: "jsonPath", path: "$.parsed.sum", equals: 334 }
          ]
        }
      ]
    };

    const summary = await runCollection(col);
    assert.equal(summary.total, 2);
    assert.equal(summary.passed, 2);
    assert.equal(summary.failed, 0);
  });

  it("parses quoted command strings safely on Windows and POSIX", () => {
    const parsed = parseCommandString(`"${process.execPath}" "${MOCK_STDIO_SERVER}" --flag 'hello world'`);
    assert.equal(parsed.command, process.execPath);
    assert.deepEqual(parsed.args, [MOCK_STDIO_SERVER, "--flag", "hello world"]);
  });
});
