export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS";

export type RequestKind = "http" | "graphql" | "mcp";

export type ReqMcpAuth =
  | { type: "none" }
  | { type: "bearer"; token: string }
  | { type: "basic"; username: string; password: string }
  | { type: "apikey"; key: string; value: string; in: "header" | "query" };

export type ReqMcpBody =
  | { mode: "none" }
  | { mode: "json"; content: unknown }
  | { mode: "text"; content: string; contentType?: string }
  | { mode: "raw"; content: string; contentType?: string }
  | { mode: "form-urlencoded"; fields: Record<string, string> }
  | { mode: "graphql"; query: string; variables?: Record<string, unknown>; operationName?: string };

export type ReqMcpAssertion =
  | {
      type: "status";
      equals?: number;
      in?: number[];
      min?: number;
      max?: number;
    }
  | {
      type: "jsonPath";
      path: string;
      exists?: boolean;
      equals?: unknown;
      contains?: string;
      matches?: string;
      valueType?: "string" | "number" | "boolean" | "object" | "array" | "null";
    }
  | {
      type: "header";
      name: string;
      exists?: boolean;
      equals?: string;
      contains?: string;
    }
  | {
      type: "maxLatencyMs";
      max: number;
    }
  | {
      type: "bodyContains";
      value: string;
      caseSensitive?: boolean;
    }
  | {
      type: "mcpToolExists";
      name: string;
    }
  | {
      type: "mcpIsError";
      equals: boolean;
    };

export interface McpStdioTransport {
  type: "stdio";
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
}

export interface McpHttpTransport {
  type: "http";
  url: string;
  headers?: Record<string, string>;
}

export type McpTransportConfig = McpStdioTransport | McpHttpTransport;

export interface ReqMcpServerProfile {
  id: string;
  name: string;
  description?: string;
  transport: McpTransportConfig;
  timeoutMs?: number;
}

export interface McpRequestSpec {
  serverId?: string;
  transport?: McpTransportConfig;
  operation:
    | "inspect"
    | "tools/list"
    | "tools/call"
    | "resources/list"
    | "resources/read"
    | "prompts/list"
    | "prompts/get";
  toolName?: string;
  arguments?: Record<string, unknown>;
  resourceUri?: string;
  promptName?: string;
  promptArgs?: Record<string, string>;
}

export interface ReqMcpOpenApiRef {
  specPath: string;
  path: string;
  method: HttpMethod;
  statusCode?: string;
}

export interface ReqMcpRequest {
  id: string;
  name: string;
  description?: string;
  folder?: string;
  kind: RequestKind;
  method?: HttpMethod;
  url?: string;
  headers?: Record<string, string>;
  queryParams?: Record<string, string>;
  auth?: ReqMcpAuth;
  body?: ReqMcpBody;
  mcp?: McpRequestSpec;
  assertions?: ReqMcpAssertion[];
  timeoutMs?: number;
  openApiRef?: ReqMcpOpenApiRef;
}

export interface ReqMcpFolder {
  id: string;
  name: string;
  parentId?: string;
  description?: string;
}

export interface ReqMcpCollection {
  schemaVersion: "1.0";
  id: string;
  name: string;
  description?: string;
  baseUrl?: string;
  variables?: Record<string, string>;
  secretRefs?: string[];
  folders?: ReqMcpFolder[];
  mcpServers?: ReqMcpServerProfile[];
  requests: ReqMcpRequest[];
}

export interface ReqMcpEnvironment {
  schemaVersion: "1.0";
  name: string;
  description?: string;
  variables: Record<string, string>;
  secretKeys: string[];
}

export interface AssertionResult {
  assertion: ReqMcpAssertion;
  passed: boolean;
  message: string;
  expected?: unknown;
  actual?: unknown;
}

export interface HttpRunTimings {
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  ttfbMs: number;
  bodyReadMs: number;
}

export interface HttpRunResult {
  requestId: string;
  requestName: string;
  kind: "http" | "graphql";
  method: HttpMethod;
  url: string;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  bodyText: string;
  bodyJson?: unknown;
  sizeBytes: number;
  timings: HttpRunTimings;
  assertions: AssertionResult[];
  passed: boolean;
  error?: string;
  redactedSecretsCount: number;
}

export interface McpToolInfo {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpResourceInfo {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface McpPromptInfo {
  name: string;
  description?: string;
  arguments?: Array<{ name: string; description?: string; required?: boolean }>;
}

export interface McpWireMessage {
  direction: "client->server" | "server->client" | "stderr";
  timestamp: string;
  payload: unknown;
}

export interface McpServerCapabilities {
  protocolVersion: string;
  serverInfo?: { name: string; version?: string };
  capabilities?: Record<string, unknown>;
  tools: McpToolInfo[];
  resources: McpResourceInfo[];
  prompts: McpPromptInfo[];
  sessionId?: string;
  durationMs: number;
  wireTrace: McpWireMessage[];
}

export interface McpToolCallResult {
  content: Array<{ type: string; text?: string; data?: string; mimeType?: string; [k: string]: unknown }>;
  structuredContent?: unknown;
  isError?: boolean;
  durationMs: number;
  wireTrace: McpWireMessage[];
}

export interface McpRunResult {
  requestId: string;
  requestName: string;
  kind: "mcp";
  operation: McpRequestSpec["operation"];
  durationMs: number;
  inspection?: McpServerCapabilities;
  toolResult?: McpToolCallResult;
  rawResult?: unknown;
  assertions: AssertionResult[];
  passed: boolean;
  error?: string;
}

export type SingleRunResult = HttpRunResult | McpRunResult;

export interface CollectionRunSummary {
  collectionId: string;
  collectionName: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  total: number;
  passed: number;
  failed: number;
  results: SingleRunResult[];
}

export type ContractDiffSeverity = "BREAKING" | "NON-BREAKING";

export interface ContractDiffChange {
  severity: ContractDiffSeverity;
  code: string;
  path: string;
  method?: string;
  message: string;
  before?: unknown;
  after?: unknown;
}

export interface ContractDiffReport {
  sourceOld: string;
  sourceNew: string;
  breakingCount: number;
  nonBreakingCount: number;
  passed: boolean;
  changes: ContractDiffChange[];
}

export interface SchemaValidationIssue {
  path: string;
  message: string;
  expected?: unknown;
  actual?: unknown;
}

export interface SchemaValidationResult {
  valid: boolean;
  issues: SchemaValidationIssue[];
}

export interface LicenseStatus {
  tier: "free-core" | "indie-pro" | "team-ci";
  valid: boolean;
  keyPreview?: string;
  expiresAt?: string;
  validatedAt?: string;
  message: string;
  coreAlwaysUnlocked: true;
}
