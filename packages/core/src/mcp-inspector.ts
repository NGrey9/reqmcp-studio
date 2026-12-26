import { spawn, type ChildProcess } from "node:child_process";
import { performance } from "node:perf_hooks";
import { EnvironmentResolver } from "./env-resolver";
import { evaluateAssertion, fetchWithSsrfGuard } from "./http-runner";
import type {
  McpHttpTransport,
  McpPromptInfo,
  McpRequestSpec,
  McpResourceInfo,
  McpRunResult,
  McpServerCapabilities,
  McpStdioTransport,
  McpToolCallResult,
  McpToolInfo,
  McpTransportConfig,
  McpWireMessage,
  ReqMcpRequest,
  ReqMcpServerProfile
} from "./types";

const MCP_PROTOCOL_VERSION = "2024-11-05";
const CLIENT_INFO = { name: "reqmcp-studio", version: "1.0.0" };

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: number;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id?: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export class McpRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(`MCP JSON-RPC error (${code}): ${message}`);
    this.name = "McpRpcError";
    this.code = code;
    this.data = data;
  }
}

export function parseCommandString(commandLine: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaped = false;

  for (let i = 0; i < commandLine.length; i += 1) {
    const ch = commandLine[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      // Preserve Windows path backslashes unless escaping quote or space
      const next = commandLine[i + 1];
      if (next === '"' || next === "'" || next === "\\") {
        escaped = true;
        continue;
      }
      current += ch;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    throw new Error("MCP command string cannot be empty");
  }
  return { command: tokens[0], args: tokens.slice(1) };
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

export class StdioMcpClient {
  private readonly transport: McpStdioTransport;
  private readonly timeoutMs: number;
  private child: ChildProcess | null = null;
  private nextId = 1;
  private buffer = Buffer.alloc(0);
  private readonly pending = new Map<number, PendingRpc>();
  public readonly wireTrace: McpWireMessage[] = [];
  private closed = false;

  constructor(transport: McpStdioTransport, timeoutMs = 15_000) {
    this.transport = transport;
    this.timeoutMs = timeoutMs;
  }

  public get pid(): number | undefined {
    return this.child?.pid;
  }

  public start(): void {
    if (this.child) {
      return;
    }
    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      ...(this.transport.env ?? {})
    };
    const child = spawn(this.transport.command, this.transport.args ?? [], {
      cwd: this.transport.cwd,
      env: childEnv,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });

    this.child = child;

    child.stdout?.on("data", (chunk: Buffer) => {
      this.handleStdout(chunk);
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8").trim();
      if (text) {
        this.wireTrace.push({
          direction: "stderr",
          timestamp: new Date().toISOString(),
          payload: text
        });
      }
    });

    child.on("error", (err) => {
      this.rejectAllPending(new Error(`MCP stdio process error: ${err.message}`));
    });

    child.on("close", (code, signal) => {
      if (!this.closed) {
        this.rejectAllPending(
          new Error(`MCP stdio process exited unexpectedly (code=${String(code)}, signal=${String(signal)})`)
        );
      }
    });
  }

  private handleStdout(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length > 0) {
      // Support optional Content-Length header framing (LSP-style) as well as standard NDJSON
      const headerProbe = this.buffer.subarray(0, Math.min(64, this.buffer.length)).toString("utf8");
      if (/^Content-Length:\s*\d+/i.test(headerProbe)) {
        const sepIdx = this.buffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) {
          return;
        }
        const headerStr = this.buffer.subarray(0, sepIdx).toString("utf8");
        const lenMatch = headerStr.match(/Content-Length:\s*(\d+)/i);
        if (!lenMatch) {
          return;
        }
        const contentLen = Number.parseInt(lenMatch[1], 10);
        const bodyStart = sepIdx + 4;
        if (this.buffer.length < bodyStart + contentLen) {
          return;
        }
        const messageText = this.buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        this.buffer = this.buffer.subarray(bodyStart + contentLen);
        this.processJsonLine(messageText);
        continue;
      }

      const newlineIdx = this.buffer.indexOf(0x0a); // '\n'
      if (newlineIdx === -1) {
        return;
      }
      const line = this.buffer.subarray(0, newlineIdx).toString("utf8").replace(/\r$/, "").trim();
      this.buffer = this.buffer.subarray(newlineIdx + 1);
      if (line) {
        this.processJsonLine(line);
      }
    }
  }

  private processJsonLine(line: string): void {
    let parsed: JsonRpcResponse;
    try {
      parsed = JSON.parse(line) as JsonRpcResponse;
    } catch {
      this.wireTrace.push({
        direction: "server->client",
        timestamp: new Date().toISOString(),
        payload: { nonJsonLine: line }
      });
      return;
    }

    this.wireTrace.push({
      direction: "server->client",
      timestamp: new Date().toISOString(),
      payload: parsed
    });

    if (typeof parsed.id === "number") {
      const pending = this.pending.get(parsed.id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(parsed.id);
        if (parsed.error) {
          pending.reject(
            new McpRpcError(parsed.error.code, parsed.error.message, parsed.error.data)
          );
        } else {
          pending.resolve(parsed.result);
        }
      }
    }
  }

  private rejectAllPending(err: Error): void {
    for (const [id, pending] of this.pending.entries()) {
      clearTimeout(pending.timer);
      pending.reject(err);
      this.pending.delete(id);
    }
  }

  public async request(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number
  ): Promise<unknown> {
    if (!this.child) {
      this.start();
    }
    const child = this.child;
    if (!child || !child.stdin || child.killed) {
      throw new Error("MCP stdio child process is not running");
    }

    const id = this.nextId++;
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {})
    };

    const effectiveTimeout = timeoutMs ?? this.timeoutMs;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP stdio request "${method}" timed out after ${effectiveTimeout}ms`));
      }, effectiveTimeout);

      this.pending.set(id, { resolve, reject, timer });

      this.wireTrace.push({
        direction: "client->server",
        timestamp: new Date().toISOString(),
        payload
      });

      child.stdin?.write(`${JSON.stringify(payload)}\n`, (err) => {
        if (err) {
          clearTimeout(timer);
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  public notify(method: string, params?: Record<string, unknown>): void {
    if (!this.child?.stdin || this.child.killed) {
      return;
    }
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {})
    };
    this.wireTrace.push({
      direction: "client->server",
      timestamp: new Date().toISOString(),
      payload
    });
    this.child.stdin.write(`${JSON.stringify(payload)}\n`);
  }

  public async initialize(): Promise<{
    protocolVersion: string;
    serverInfo?: { name: string; version?: string };
    capabilities?: Record<string, unknown>;
  }> {
    const res = (await this.request("initialize", {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO
    })) as {
      protocolVersion?: string;
      serverInfo?: { name: string; version?: string };
      capabilities?: Record<string, unknown>;
    };

    this.notify("notifications/initialized", {});
    return {
      protocolVersion: res?.protocolVersion ?? MCP_PROTOCOL_VERSION,
      serverInfo: res?.serverInfo,
      capabilities: res?.capabilities
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    this.rejectAllPending(new Error("MCP stdio client closed"));

    const child = this.child;
    if (!child) {
      return;
    }
    this.child = null;

    if (child.exitCode !== null || child.signalCode !== null) {
      return;
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = (): void => {
        if (!settled) {
          settled = true;
          clearTimeout(forceKillTimer);
          clearTimeout(finalGiveUpTimer);
          resolve();
        }
      };

      child.once("close", done);
      child.once("exit", done);

      try {
        child.stdin?.end();
      } catch {
        // ignore broken pipe
      }

      try {
        child.kill("SIGTERM");
      } catch {
        // ignore if already dead
      }

      const forceKillTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
      }, 400);

      const finalGiveUpTimer = setTimeout(done, 1500);
    });
  }
}

export class HttpMcpClient {
  private readonly transport: McpHttpTransport;
  private readonly timeoutMs: number;
  private readonly ssrfProtection: boolean;
  private readonly fetchFn: typeof fetch;
  private nextId = 1;
  public sessionId: string | undefined;
  public readonly wireTrace: McpWireMessage[] = [];

  constructor(
    transport: McpHttpTransport,
    options: { timeoutMs?: number; ssrfProtection?: boolean; fetchImpl?: typeof fetch } = {}
  ) {
    this.transport = transport;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.ssrfProtection = options.ssrfProtection ?? false;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch;
  }

  private parseSsePayload(sseText: string, expectedId?: number): JsonRpcResponse | undefined {
    const events = sseText.replace(/\r\n/g, "\n").split("\n\n");
    let lastParsed: JsonRpcResponse | undefined;
    for (const evt of events) {
      const dataLines = evt
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim());
      if (dataLines.length === 0) continue;
      const joined = dataLines.join("\n");
      if (!joined || joined === "[DONE]") continue;
      try {
        const parsed = JSON.parse(joined) as JsonRpcResponse;
        lastParsed = parsed;
        if (expectedId !== undefined && parsed.id === expectedId) {
          return parsed;
        }
      } catch {
        // skip non-JSON event
      }
    }
    return lastParsed;
  }

  public async request(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number
  ): Promise<unknown> {
    const id = this.nextId++;
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {})
    };

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(this.transport.headers ?? {})
    };
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }

    this.wireTrace.push({
      direction: "client->server",
      timestamp: new Date().toISOString(),
      payload
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? this.timeoutMs);

    try {
      const response = await fetchWithSsrfGuard(
        this.transport.url,
        {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: controller.signal
        },
        {
          fetchImpl: this.fetchFn,
          ssrfProtection: this.ssrfProtection
        }
      );

      const returnedSessionId = response.headers.get("mcp-session-id");
      if (returnedSessionId) {
        this.sessionId = returnedSessionId;
      }

      const rawText = await response.text();
      if (!response.ok) {
        throw new Error(`MCP HTTP transport error ${response.status}: ${rawText.slice(0, 300)}`);
      }

      const contentType = response.headers.get("content-type") ?? "";
      let parsed: JsonRpcResponse | undefined;
      if (contentType.includes("text/event-stream")) {
        parsed = this.parseSsePayload(rawText, id);
      } else if (rawText.trim()) {
        parsed = JSON.parse(rawText) as JsonRpcResponse;
      }

      this.wireTrace.push({
        direction: "server->client",
        timestamp: new Date().toISOString(),
        payload: parsed ?? rawText
      });

      if (!parsed) {
        return undefined;
      }
      if (parsed.error) {
        throw new McpRpcError(parsed.error.code, parsed.error.message, parsed.error.data);
      }
      return parsed.result;
    } finally {
      clearTimeout(timer);
    }
  }

  public async notify(method: string, params?: Record<string, unknown>): Promise<void> {
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {})
    };
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(this.transport.headers ?? {})
    };
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }
    this.wireTrace.push({
      direction: "client->server",
      timestamp: new Date().toISOString(),
      payload
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      await fetchWithSsrfGuard(
        this.transport.url,
        {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: controller.signal
        },
        {
          fetchImpl: this.fetchFn,
          ssrfProtection: this.ssrfProtection
        }
      );
    } catch {
      // Notifications are best-effort if server returns 202/204 or ignores
    } finally {
      clearTimeout(timer);
    }
  }

  public async initialize(): Promise<{
    protocolVersion: string;
    serverInfo?: { name: string; version?: string };
    capabilities?: Record<string, unknown>;
  }> {
    const res = (await this.request("initialize", {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO
    })) as {
      protocolVersion?: string;
      serverInfo?: { name: string; version?: string };
      capabilities?: Record<string, unknown>;
    };

    await this.notify("notifications/initialized", {});
    return {
      protocolVersion: res?.protocolVersion ?? MCP_PROTOCOL_VERSION,
      serverInfo: res?.serverInfo,
      capabilities: res?.capabilities
    };
  }

  public async close(): Promise<void> {
    if (!this.sessionId) {
      return;
    }
    try {
      await fetchWithSsrfGuard(
        this.transport.url,
        {
          method: "DELETE",
          headers: {
            ...(this.transport.headers ?? {}),
            "Mcp-Session-Id": this.sessionId
          }
        },
        {
          fetchImpl: this.fetchFn,
          ssrfProtection: this.ssrfProtection
        }
      );
    } catch {
      // Ignore optional session termination failures
    }
  }
}

export interface McpInspectorOptions {
  resolver?: EnvironmentResolver;
  timeoutMs?: number;
  ssrfProtection?: boolean;
  fetchImpl?: typeof fetch;
  onSpawn?: (pid: number | undefined) => void;
}

function resolveTransport(
  transport: McpTransportConfig,
  resolver?: EnvironmentResolver
): McpTransportConfig {
  if (!resolver) {
    return transport;
  }
  if (transport.type === "stdio") {
    return {
      type: "stdio",
      command: resolver.resolveString(transport.command).value,
      args: transport.args?.map((a) => resolver.resolveString(a).value),
      cwd: transport.cwd ? resolver.resolveString(transport.cwd).value : undefined,
      env: transport.env ? resolver.resolveDeep(transport.env).value : undefined
    };
  }
  return {
    type: "http",
    url: resolver.resolveString(transport.url).value,
    headers: transport.headers ? resolver.resolveDeep(transport.headers).value : undefined
  };
}

async function safeListCall<T>(
  fn: () => Promise<unknown>,
  field: string
): Promise<T[]> {
  try {
    const res = (await fn()) as Record<string, unknown> | undefined;
    if (res && Array.isArray(res[field])) {
      return res[field] as T[];
    }
    return [];
  } catch (err) {
    if (err instanceof McpRpcError && (err.code === -32601 || err.code === -32602)) {
      return [];
    }
    throw err;
  }
}

export async function inspectMcpServer(
  transport: McpTransportConfig,
  options: McpInspectorOptions = {}
): Promise<McpServerCapabilities> {
  const resolved = resolveTransport(transport, options.resolver);
  const t0 = performance.now();

  if (resolved.type === "stdio") {
    const client = new StdioMcpClient(resolved, options.timeoutMs ?? 15_000);
    try {
      client.start();
      options.onSpawn?.(client.pid);
      const init = await client.initialize();
      const tools = await safeListCall<McpToolInfo>(() => client.request("tools/list", {}), "tools");
      const resources = await safeListCall<McpResourceInfo>(
        () => client.request("resources/list", {}),
        "resources"
      );
      const prompts = await safeListCall<McpPromptInfo>(
        () => client.request("prompts/list", {}),
        "prompts"
      );

      return {
        protocolVersion: init.protocolVersion,
        serverInfo: init.serverInfo,
        capabilities: init.capabilities,
        tools,
        resources,
        prompts,
        durationMs: Number((performance.now() - t0).toFixed(2)),
        wireTrace: client.wireTrace
      };
    } finally {
      await client.close();
    }
  }

  const client = new HttpMcpClient(resolved, {
    timeoutMs: options.timeoutMs ?? 15_000,
    ssrfProtection: options.ssrfProtection,
    fetchImpl: options.fetchImpl
  });

  try {
    const init = await client.initialize();
    const tools = await safeListCall<McpToolInfo>(() => client.request("tools/list", {}), "tools");
    const resources = await safeListCall<McpResourceInfo>(
      () => client.request("resources/list", {}),
      "resources"
    );
    const prompts = await safeListCall<McpPromptInfo>(
      () => client.request("prompts/list", {}),
      "prompts"
    );

    return {
      protocolVersion: init.protocolVersion,
      serverInfo: init.serverInfo,
      capabilities: init.capabilities,
      tools,
      resources,
      prompts,
      sessionId: client.sessionId,
      durationMs: Number((performance.now() - t0).toFixed(2)),
      wireTrace: client.wireTrace
    };
  } finally {
    await client.close();
  }
}

export async function callMcpTool(
  transport: McpTransportConfig,
  toolName: string,
  args: Record<string, unknown> = {},
  options: McpInspectorOptions = {}
): Promise<McpToolCallResult> {
  const resolved = resolveTransport(transport, options.resolver);
  const resolvedArgs = options.resolver ? options.resolver.resolveDeep(args).value : args;
  const t0 = performance.now();

  if (resolved.type === "stdio") {
    const client = new StdioMcpClient(resolved, options.timeoutMs ?? 15_000);
    try {
      client.start();
      options.onSpawn?.(client.pid);
      await client.initialize();
      const raw = (await client.request("tools/call", {
        name: toolName,
        arguments: resolvedArgs
      })) as {
        content?: McpToolCallResult["content"];
        structuredContent?: unknown;
        isError?: boolean;
      };

      return {
        content: raw?.content ?? [],
        ...(raw?.structuredContent !== undefined ? { structuredContent: raw.structuredContent } : {}),
        isError: Boolean(raw?.isError),
        durationMs: Number((performance.now() - t0).toFixed(2)),
        wireTrace: client.wireTrace
      };
    } finally {
      await client.close();
    }
  }

  const client = new HttpMcpClient(resolved, {
    timeoutMs: options.timeoutMs ?? 15_000,
    ssrfProtection: options.ssrfProtection,
    fetchImpl: options.fetchImpl
  });

  try {
    await client.initialize();
    const raw = (await client.request("tools/call", {
      name: toolName,
      arguments: resolvedArgs
    })) as {
      content?: McpToolCallResult["content"];
      structuredContent?: unknown;
      isError?: boolean;
    };

    return {
      content: raw?.content ?? [],
      ...(raw?.structuredContent !== undefined ? { structuredContent: raw.structuredContent } : {}),
      isError: Boolean(raw?.isError),
      durationMs: Number((performance.now() - t0).toFixed(2)),
      wireTrace: client.wireTrace
    };
  } finally {
    await client.close();
  }
}

export async function runMcpRequest(
  request: ReqMcpRequest,
  servers: ReqMcpServerProfile[] = [],
  options: McpInspectorOptions = {}
): Promise<McpRunResult> {
  if (request.kind !== "mcp" || !request.mcp) {
    throw new Error(`Request "${request.id}" is missing 'mcp' specification`);
  }

  const spec: McpRequestSpec = request.mcp;
  const profile = spec.serverId ? servers.find((s) => s.id === spec.serverId) : undefined;
  const transport = spec.transport ?? profile?.transport;

  if (!transport) {
    return {
      requestId: request.id,
      requestName: request.name,
      kind: "mcp",
      operation: spec.operation,
      durationMs: 0,
      assertions: [],
      passed: false,
      error: `No MCP transport found for serverId "${String(spec.serverId)}"`
    };
  }

  const effectiveTimeout = request.timeoutMs ?? profile?.timeoutMs ?? options.timeoutMs ?? 15_000;
  const t0 = performance.now();

  try {
    if (spec.operation === "inspect" || spec.operation === "tools/list") {
      const inspection = await inspectMcpServer(transport, {
        ...options,
        timeoutMs: effectiveTimeout
      });
      const bodyJson = spec.operation === "tools/list" ? { tools: inspection.tools } : inspection;
      const assertions = (request.assertions ?? []).map((a) =>
        evaluateAssertion(a, {
          bodyJson,
          bodyText: JSON.stringify(bodyJson),
          durationMs: inspection.durationMs,
          mcpTools: inspection.tools
        })
      );
      return {
        requestId: request.id,
        requestName: request.name,
        kind: "mcp",
        operation: spec.operation,
        durationMs: inspection.durationMs,
        inspection,
        rawResult: bodyJson,
        assertions,
        passed: assertions.every((a) => a.passed)
      };
    }

    if (spec.operation === "tools/call") {
      if (!spec.toolName) {
        throw new Error("MCP tools/call requires 'toolName'");
      }
      const toolResult = await callMcpTool(
        transport,
        spec.toolName,
        spec.arguments ?? {},
        { ...options, timeoutMs: effectiveTimeout }
      );
      const textBody = toolResult.content
        .map((c) => c.text ?? "")
        .filter(Boolean)
        .join("\n");
      let parsedBody: unknown = toolResult;
      if (toolResult.structuredContent !== undefined) {
        parsedBody = { ...toolResult, parsed: toolResult.structuredContent };
      } else if (textBody.trim().startsWith("{") || textBody.trim().startsWith("[")) {
        try {
          parsedBody = { ...toolResult, parsed: JSON.parse(textBody) };
        } catch {
          parsedBody = toolResult;
        }
      }

      const assertions = (request.assertions ?? []).map((a) =>
        evaluateAssertion(a, {
          bodyJson: parsedBody,
          bodyText: textBody || JSON.stringify(toolResult),
          durationMs: toolResult.durationMs,
          mcpIsError: toolResult.isError
        })
      );

      const passed =
        assertions.length > 0 ? assertions.every((a) => a.passed) : !toolResult.isError;

      const safeAssertions = options.resolver
        ? assertions.map((a) => ({
            ...a,
            message: options.resolver!.redactText(a.message).redacted,
            ...(a.actual !== undefined
              ? { actual: options.resolver!.redactDeep(a.actual).redacted }
              : {}),
            ...(a.expected !== undefined
              ? { expected: options.resolver!.redactDeep(a.expected).redacted }
              : {})
          }))
        : assertions;

      return {
        requestId: request.id,
        requestName: request.name,
        kind: "mcp",
        operation: spec.operation,
        durationMs: toolResult.durationMs,
        toolResult: options.resolver ? options.resolver.redactDeep(toolResult).redacted : toolResult,
        rawResult: options.resolver ? options.resolver.redactDeep(parsedBody).redacted : parsedBody,
        assertions: safeAssertions,
        passed
      };
    }

    // Other MCP operations: resources/list, resources/read, prompts/list, prompts/get
    const resolved = resolveTransport(transport, options.resolver);
    const client =
      resolved.type === "stdio"
        ? new StdioMcpClient(resolved, effectiveTimeout)
        : new HttpMcpClient(resolved, {
            timeoutMs: effectiveTimeout,
            ssrfProtection: options.ssrfProtection,
            fetchImpl: options.fetchImpl
          });

    try {
      if (client instanceof StdioMcpClient) {
        client.start();
        options.onSpawn?.(client.pid);
      }
      await client.initialize();
      const params: Record<string, unknown> =
        spec.operation === "resources/read"
          ? { uri: spec.resourceUri }
          : spec.operation === "prompts/get"
            ? { name: spec.promptName, arguments: spec.promptArgs ?? {} }
            : {};

      const rawResult = await client.request(spec.operation, params);
      const durationMs = Number((performance.now() - t0).toFixed(2));
      const assertions = (request.assertions ?? []).map((a) =>
        evaluateAssertion(a, {
          bodyJson: rawResult,
          bodyText: JSON.stringify(rawResult),
          durationMs
        })
      );
      return {
        requestId: request.id,
        requestName: request.name,
        kind: "mcp",
        operation: spec.operation,
        durationMs,
        rawResult,
        assertions,
        passed: assertions.every((a) => a.passed)
      };
    } finally {
      await client.close();
    }
  } catch (err) {
    const durationMs = Number((performance.now() - t0).toFixed(2));
    return {
      requestId: request.id,
      requestName: request.name,
      kind: "mcp",
      operation: spec.operation,
      durationMs,
      assertions: [],
      passed: false,
      error: err instanceof Error ? err.message : String(err)
    };
  }
}
