import * as fs from "node:fs";
import * as path from "node:path";
import {
  callMcpTool,
  diffOpenApiSpecs,
  formatConsoleSummary,
  formatDiffConsole,
  formatDiffJUnitXml,
  formatJsonReport,
  formatJUnitXml,
  formatSarifReport,
  importOpenApiSpecToCollection,
  importPostmanCollectionV21,
  importThunderClientCollection,
  importThunderClientEnvironment,
  inspectMcpServer,
  parseCommandString,
  readCollection,
  resolveSafeChildPath,
  runCollection,
  writeCollection,
  writeEnvironment
} from "@reqmcp/core";
import type { McpTransportConfig } from "@reqmcp/core";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text)
};

function printHelp(io: CliIo): void {
  io.stdout(`ReqMCP Studio CLI v1.0.0 — Git-Native API, OpenAPI & MCP Server Runner

Usage:
  reqmcp run <collection> [options]
  reqmcp import --from <thunder|thunder-env|postman|openapi> <file> [--out <path>]
  reqmcp mcp-inspect (--cmd "<command>" | --url "<http-url>") [options]
  reqmcp diff <old-openapi.json> <new-openapi.json> [options]

Options for 'run':
  --env <name|file>         Environment name under .reqmcp/environments/ or path to .env.json
  --dotenv <file>           Path to local .env file for secret/env resolution
  --process-env             Include process.env variables during resolution
  --ssrf-guard              Enable SSRF protection (block private/loopback IPs in CI)
  --timeout <ms>            Request timeout in milliseconds (default: 30000)
  --request <id>            Run only a single request ID from the collection
  --format <console|json|junit>  Primary stdout format (default: console)
  --junit <file>            Write JUnit XML report to file
  --json <file>             Write JSON report to file
  --out <file>              Write primary formatted report to file

Options for 'import':
  --from <format>           thunder | thunder-env | postman | openapi
  --out <file>              Destination file path (defaults to .reqmcp/<id>.reqmcp.json)

Options for 'mcp-inspect':
  --cmd "<server cmd>"      Spawn stdio MCP server (e.g. "node server.mjs")
  --url "<http url>"        Connect to Streamable HTTP MCP server
  --header "Key: Value"     Optional HTTP header (repeatable)
  --call <toolName>         Invoke a specific MCP tool after initialize
  --args '<json>'           JSON arguments object for --call
  --timeout <ms>            RPC timeout in milliseconds (default: 15000)
  --ssrf-guard              Enable SSRF protection for HTTP transport
  --json                    Output machine-readable JSON

Options for 'diff':
  --format <console|json|junit|sarif>  Primary stdout format (default: console)
  --junit <file>            Write JUnit XML diff report to file
  --json <file>             Write JSON diff report to file
  --sarif <file>            Write SARIF 2.1.0 report to file
  --out <file>              Write primary formatted report to file
`);
}

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};
  const valueFlags = new Set([
    "env",
    "dotenv",
    "timeout",
    "request",
    "format",
    "junit",
    "json-out",
    "sarif",
    "out",
    "from",
    "cmd",
    "url",
    "call",
    "args",
    "header"
  ]);

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("-")) {
      positionals.push(token);
      continue;
    }
    if (token === "-h" || token === "--help") {
      flags["help"] = true;
      continue;
    }
    if (token === "-v" || token === "--version") {
      flags["version"] = true;
      continue;
    }

    const eqIdx = token.indexOf("=");
    if (eqIdx !== -1) {
      const k = token.slice(2, eqIdx);
      const v = token.slice(eqIdx + 1);
      if (k === "header") {
        const existing = Array.isArray(flags[k]) ? (flags[k] as string[]) : [];
        existing.push(v);
        flags[k] = existing;
      } else {
        flags[k] = v;
      }
      continue;
    }

    const key = token.replace(/^--?/, "");
    // Special case: --json can be boolean (for mcp-inspect) OR file path (for run/diff)
    if (key === "json") {
      const next = argv[i + 1];
      if (next && !next.startsWith("-")) {
        flags["json"] = next;
        i += 1;
      } else {
        flags["json"] = true;
      }
      continue;
    }

    if (valueFlags.has(key)) {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new Error(`Flag --${key} requires a value`);
      }
      i += 1;
      if (key === "header") {
        const existing = Array.isArray(flags[key]) ? (flags[key] as string[]) : [];
        existing.push(next);
        flags[key] = existing;
      } else {
        flags[key] = next;
      }
    } else {
      flags[key] = true;
    }
  }

  return { positionals, flags };
}

function writeTextFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

async function handleRun(args: ParsedArgs, cwd: string, io: CliIo): Promise<number> {
  const collectionArg = args.positionals[1];
  if (!collectionArg) {
    io.stderr("Error: missing <collection> path. Example: reqmcp run .reqmcp/api.reqmcp.json\n");
    return 1;
  }

  const collectionPath = path.resolve(cwd, collectionArg);
  const collection = readCollection(collectionPath);

  const envFlag = typeof args.flags.env === "string" ? args.flags.env : undefined;
  const envFile =
    envFlag && fs.existsSync(path.resolve(cwd, envFlag)) ? path.resolve(cwd, envFlag) : undefined;
  const envName = envFlag && !envFile ? envFlag : undefined;
  const dotEnvFile =
    typeof args.flags.dotenv === "string" ? path.resolve(cwd, args.flags.dotenv) : undefined;
  const timeoutMs =
    typeof args.flags.timeout === "string" ? Number.parseInt(args.flags.timeout, 10) : undefined;

  const summary = await runCollection(collection, {
    workspaceDir: cwd,
    envName,
    envFile,
    dotEnvFile,
    includeProcessEnv: Boolean(args.flags["process-env"]),
    ssrfProtection: Boolean(args.flags["ssrf-guard"]),
    timeoutMs: timeoutMs && !Number.isNaN(timeoutMs) ? timeoutMs : undefined,
    filterRequestId: typeof args.flags.request === "string" ? args.flags.request : undefined
  });

  const format = typeof args.flags.format === "string" ? args.flags.format : "console";
  const primaryOutput =
    format === "json"
      ? formatJsonReport(summary)
      : format === "junit"
        ? formatJUnitXml(summary)
        : formatConsoleSummary(summary);

  io.stdout(primaryOutput);

  if (typeof args.flags.out === "string") {
    writeTextFile(path.resolve(cwd, args.flags.out), primaryOutput);
  }
  if (typeof args.flags.junit === "string") {
    writeTextFile(path.resolve(cwd, args.flags.junit), formatJUnitXml(summary));
  }
  if (typeof args.flags.json === "string") {
    writeTextFile(path.resolve(cwd, args.flags.json), formatJsonReport(summary));
  }

  return summary.failed === 0 ? 0 : 1;
}

async function handleImport(args: ParsedArgs, cwd: string, io: CliIo): Promise<number> {
  const from = typeof args.flags.from === "string" ? args.flags.from.toLowerCase() : "";
  const inputArg = args.positionals[1];

  if (!from || !inputArg) {
    io.stderr(
      "Error: usage: reqmcp import --from <thunder|thunder-env|postman|openapi> <file> [--out <path>]\n"
    );
    return 1;
  }

  const inputPath = path.resolve(cwd, inputArg);
  const parsedJson: unknown = JSON.parse(fs.readFileSync(inputPath, "utf8"));

  const isThunderEnv =
    from === "thunder-env" ||
    (from === "thunder" &&
      parsedJson !== null &&
      typeof parsedJson === "object" &&
      "environmentName" in (parsedJson as Record<string, unknown>));

  if (isThunderEnv) {
    const { environment, strippedSecrets } = importThunderClientEnvironment(parsedJson);
    const outPath =
      typeof args.flags.out === "string"
        ? path.resolve(cwd, args.flags.out)
        : resolveSafeChildPath(path.join(cwd, ".reqmcp", "environments"), `${environment.name}.env.json`);

    writeEnvironment(outPath, environment, Object.values(strippedSecrets));
    const secretNames = Object.keys(strippedSecrets);
    io.stdout(
      `Imported Thunder Client environment "${environment.name}" -> ${outPath}\n` +
        `  Git-safe variables: ${Object.keys(environment.variables).length}\n` +
        `  Secret keys stripped from Git (add values to local .env): ${
          secretNames.length > 0 ? secretNames.join(", ") : "none"
        }\n`
    );
    return 0;
  }

  const collection =
    from === "thunder"
      ? importThunderClientCollection(parsedJson)
      : from === "postman"
        ? importPostmanCollectionV21(parsedJson)
        : from === "openapi"
          ? importOpenApiSpecToCollection(parsedJson)
          : null;

  if (!collection) {
    io.stderr(`Error: unsupported --from format "${from}". Use thunder, thunder-env, postman, or openapi.\n`);
    return 1;
  }

  const outPath =
    typeof args.flags.out === "string"
      ? path.resolve(cwd, args.flags.out)
      : resolveSafeChildPath(path.join(cwd, ".reqmcp"), `${collection.id}.reqmcp.json`);

  writeCollection(outPath, collection);
  io.stdout(
    `Imported ${from} collection "${collection.name}" (${collection.requests.length} requests) -> ${outPath}\n`
  );
  if (collection.secretRefs && collection.secretRefs.length > 0) {
    io.stdout(
      `  Secret placeholders created (store values in .env, never commit): ${collection.secretRefs.join(", ")}\n`
    );
  }
  return 0;
}

async function handleMcpInspect(args: ParsedArgs, cwd: string, io: CliIo): Promise<number> {
  const cmdFlag = typeof args.flags.cmd === "string" ? args.flags.cmd : undefined;
  const urlFlag = typeof args.flags.url === "string" ? args.flags.url : undefined;

  if (!cmdFlag && !urlFlag) {
    io.stderr('Error: provide either --cmd "<server>" or --url "<http-url>"\n');
    return 1;
  }

  let transport: McpTransportConfig;
  if (cmdFlag) {
    const parsed = parseCommandString(cmdFlag);
    transport = { type: "stdio", command: parsed.command, args: parsed.args, cwd };
  } else {
    const headers: Record<string, string> = {};
    const rawHeaders = Array.isArray(args.flags.header) ? (args.flags.header as string[]) : [];
    for (const h of rawHeaders) {
      const colon = h.indexOf(":");
      if (colon > 0) {
        headers[h.slice(0, colon).trim()] = h.slice(colon + 1).trim();
      }
    }
    transport = {
      type: "http",
      url: urlFlag as string,
      ...(Object.keys(headers).length > 0 ? { headers } : {})
    };
  }

  const timeoutMs =
    typeof args.flags.timeout === "string" ? Number.parseInt(args.flags.timeout, 10) : 15_000;
  const asJson = args.flags.json === true || args.flags.format === "json";

  const callToolName = typeof args.flags.call === "string" ? args.flags.call : undefined;
  if (callToolName) {
    let toolArgs: Record<string, unknown> = {};
    if (typeof args.flags.args === "string") {
      toolArgs = JSON.parse(args.flags.args) as Record<string, unknown>;
    }
    const result = await callMcpTool(transport, callToolName, toolArgs, {
      timeoutMs,
      ssrfProtection: Boolean(args.flags["ssrf-guard"])
    });
    if (asJson) {
      io.stdout(formatJsonReport(result));
    } else {
      io.stdout(
        `MCP Tool Call: ${callToolName} (${result.isError ? "ERROR" : "OK"}, ${result.durationMs}ms)\n`
      );
      for (const item of result.content) {
        io.stdout(`  [${item.type}] ${item.text ?? JSON.stringify(item)}\n`);
      }
    }
    return result.isError ? 1 : 0;
  }

  const caps = await inspectMcpServer(transport, {
    timeoutMs,
    ssrfProtection: Boolean(args.flags["ssrf-guard"])
  });

  if (asJson) {
    io.stdout(formatJsonReport(caps));
  } else {
    const serverLabel = caps.serverInfo
      ? `${caps.serverInfo.name}${caps.serverInfo.version ? ` v${caps.serverInfo.version}` : ""}`
      : "Unknown MCP Server";
    io.stdout(
      `ReqMCP Native MCP Inspector — ${serverLabel} (protocol ${caps.protocolVersion}, ${caps.durationMs}ms)\n`
    );
    io.stdout(`Tools (${caps.tools.length}):\n`);
    for (const t of caps.tools) {
      io.stdout(`  - ${t.name}${t.description ? `: ${t.description}` : ""}\n`);
    }
    io.stdout(`Resources (${caps.resources.length}):\n`);
    for (const r of caps.resources) {
      io.stdout(`  - ${r.uri} (${r.name})\n`);
    }
    io.stdout(`Prompts (${caps.prompts.length}):\n`);
    for (const p of caps.prompts) {
      io.stdout(`  - ${p.name}${p.description ? `: ${p.description}` : ""}\n`);
    }
  }
  return 0;
}

async function handleDiff(args: ParsedArgs, cwd: string, io: CliIo): Promise<number> {
  const oldArg = args.positionals[1];
  const newArg = args.positionals[2];

  if (!oldArg || !newArg) {
    io.stderr("Error: usage: reqmcp diff <old-openapi.json> <new-openapi.json>\n");
    return 1;
  }

  const oldPath = path.resolve(cwd, oldArg);
  const newPath = path.resolve(cwd, newArg);
  const oldSpec: unknown = JSON.parse(fs.readFileSync(oldPath, "utf8"));
  const newSpec: unknown = JSON.parse(fs.readFileSync(newPath, "utf8"));

  const report = diffOpenApiSpecs(oldSpec, newSpec, oldArg, newArg);
  const format = typeof args.flags.format === "string" ? args.flags.format : "console";

  const primaryOutput =
    format === "json"
      ? formatJsonReport(report)
      : format === "junit"
        ? formatDiffJUnitXml(report)
        : format === "sarif"
          ? formatSarifReport(report)
          : formatDiffConsole(report);

  io.stdout(primaryOutput);

  if (typeof args.flags.out === "string") {
    writeTextFile(path.resolve(cwd, args.flags.out), primaryOutput);
  }
  if (typeof args.flags.junit === "string") {
    writeTextFile(path.resolve(cwd, args.flags.junit), formatDiffJUnitXml(report));
  }
  if (typeof args.flags.json === "string") {
    writeTextFile(path.resolve(cwd, args.flags.json), formatJsonReport(report));
  }
  if (typeof args.flags.sarif === "string") {
    writeTextFile(path.resolve(cwd, args.flags.sarif), formatSarifReport(report));
  }

  return report.passed ? 0 : 1;
}

export async function runCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  try {
    const parsed = parseArgs(argv);
    if (parsed.flags.version) {
      io.stdout("reqmcp 1.0.0\n");
      return 0;
    }
    const cmd = parsed.positionals[0];
    if (!cmd || parsed.flags.help) {
      printHelp(io);
      return 0;
    }

    const cwd = io.cwd ?? process.cwd();
    switch (cmd) {
      case "run":
        return await handleRun(parsed, cwd, io);
      case "import":
        return await handleImport(parsed, cwd, io);
      case "mcp-inspect":
        return await handleMcpInspect(parsed, cwd, io);
      case "diff":
        return await handleDiff(parsed, cwd, io);
      default:
        io.stderr(`Unknown command "${cmd}". Run "reqmcp --help" for usage.\n`);
        return 1;
    }
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}
