import * as readline from "node:readline";

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity
});

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

rl.on("line", (rawLine) => {
  const line = rawLine.trim();
  if (!line) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }

  // Notifications have no id
  if (req.id === undefined || req.id === null) {
    return;
  }

  const { id, method, params = {} } = req;

  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false },
          prompts: { listChanged: false }
        },
        serverInfo: {
          name: "reqmcp-mock-stdio",
          version: "1.0.0"
        }
      }
    });
    return;
  }

  if (method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "echo",
            description: "Echoes input text back to the caller",
            inputSchema: {
              type: "object",
              required: ["message"],
              properties: {
                message: { type: "string" }
              }
            }
          },
          {
            name: "add_numbers",
            description: "Adds two numbers a and b",
            inputSchema: {
              type: "object",
              required: ["a", "b"],
              properties: {
                a: { type: "number" },
                b: { type: "number" }
              }
            }
          },
          {
            name: "slow_op",
            description: "Sleeps for delayMs milliseconds",
            inputSchema: {
              type: "object",
              properties: {
                delayMs: { type: "number" }
              }
            }
          },
          {
            name: "fail_tool",
            description: "Intentionally returns isError=true",
            inputSchema: { type: "object", properties: {} }
          }
        ]
      }
    });
    return;
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "echo") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: `echo:${String(args.message ?? "")}` }],
          isError: false
        }
      });
      return;
    }

    if (toolName === "add_numbers") {
      const sum = Number(args.a ?? 0) + Number(args.b ?? 0);
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ sum }) }],
          structuredContent: { sum },
          isError: false
        }
      });
      return;
    }

    if (toolName === "slow_op") {
      const delayMs = Number(args.delayMs ?? 3000);
      setTimeout(() => {
        send({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: `slept:${delayMs}` }],
            isError: false
          }
        });
      }, delayMs);
      return;
    }

    if (toolName === "fail_tool") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: "Simulated tool execution error" }],
          isError: true
        }
      });
      return;
    }

    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32602, message: `Unknown tool: ${String(toolName)}` }
    });
    return;
  }

  if (method === "resources/list") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        resources: [
          {
            uri: "reqmcp://docs/readme",
            name: "ReqMCP Guide",
            description: "Sample resource",
            mimeType: "text/plain"
          }
        ]
      }
    });
    return;
  }

  if (method === "resources/read") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        contents: [
          {
            uri: params.uri,
            mimeType: "text/plain",
            text: "Hello from ReqMCP Mock Resource!"
          }
        ]
      }
    });
    return;
  }

  if (method === "prompts/list") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        prompts: [
          {
            name: "review_api_diff",
            description: "Review breaking OpenAPI changes",
            arguments: [{ name: "spec", required: true }]
          }
        ]
      }
    });
    return;
  }

  if (method === "prompts/get") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        description: "Review prompt",
        messages: [
          {
            role: "user",
            content: { type: "text", text: `Review spec: ${String(params.arguments?.spec ?? "none")}` }
          }
        ]
      }
    });
    return;
  }

  send({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${String(method)}` }
  });
});

rl.on("close", () => {
  process.exit(0);
});

process.on("SIGTERM", () => {
  process.exit(0);
});
