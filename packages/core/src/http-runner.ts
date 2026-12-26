import * as dns from "node:dns/promises";
import * as net from "node:net";
import { performance } from "node:perf_hooks";
import { EnvironmentResolver } from "./env-resolver";
import type {
  AssertionResult,
  HttpMethod,
  HttpRunResult,
  McpToolInfo,
  ReqMcpAssertion,
  ReqMcpRequest
} from "./types";

export class SsrfBlockedError extends Error {
  public readonly url: string;
  public readonly reason: string;

  constructor(url: string, reason: string) {
    super(`SSRF protection blocked request to "${url}": ${reason}`);
    this.name = "SsrfBlockedError";
    this.url = url;
    this.reason = reason;
  }
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (
    [a, b, c, d].some((n) => !Number.isInteger(n) || n < 0 || n > 255)
  ) {
    return true;
  }
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
  return false;
}

function parseIpv6Groups(rawIp: string): number[] | null {
  const ip = rawIp.split("%")[0].trim().toLowerCase();
  if (!ip) return null;

  let working = ip;
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const ipv4Part = working.slice(lastColon + 1);
    if (net.isIP(ipv4Part) !== 4) {
      return null;
    }
    const octets = ipv4Part.split(".").map((n) => Number.parseInt(n, 10));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const nums: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      nums.push(Number.parseInt(tok, 16));
    }
    return nums;
  };

  if (doubleColonParts.length === 1) {
    const groups = parsePart(doubleColonParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parsePart(doubleColonParts[0]);
  const right = parsePart(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function extractIpv4FromTwoGroups(hi: number, lo: number): [number, number, number, number] {
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const withoutZone = cleaned.split("%")[0];

  const version = net.isIP(withoutZone);
  if (version === 4) {
    const octets = withoutZone.split(".").map((n) => Number.parseInt(n, 10));
    if (octets.length !== 4) return true;
    return isPrivateOrReservedIpv4Octets(octets[0], octets[1], octets[2], octets[3]);
  }

  if (version === 6) {
    const g = parseIpv6Groups(withoutZone);
    if (!g) return true;

    const firstFiveZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    const firstSixZero = firstFiveZero && g[5] === 0;

    // Unspecified (::) and Loopback (::1)
    if (firstSixZero && g[6] === 0 && (g[7] === 0 || g[7] === 1)) {
      return true;
    }

    // IPv4-mapped IPv6 ::ffff:0:0/96 (both dotted and hex normalized e.g. ::ffff:7f00:1)
    if (firstFiveZero && g[5] === 0xffff) {
      const [a, b, c, d] = extractIpv4FromTwoGroups(g[6], g[7]);
      return isPrivateOrReservedIpv4Octets(a, b, c, d);
    }

    // IPv4-translated ::ffff:0:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      const [a, b, c, d] = extractIpv4FromTwoGroups(g[6], g[7]);
      return isPrivateOrReservedIpv4Octets(a, b, c, d);
    }

    // Deprecated IPv4-compatible ::/96
    if (firstSixZero) {
      const [a, b, c, d] = extractIpv4FromTwoGroups(g[6], g[7]);
      return isPrivateOrReservedIpv4Octets(a, b, c, d);
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
      if (g[2] === 0x0001) return true;
      if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
        const [a, b, c, d] = extractIpv4FromTwoGroups(g[6], g[7]);
        return isPrivateOrReservedIpv4Octets(a, b, c, d);
      }
    }

    // 6to4 2002::/16 (embeds IPv4 in groups 1 & 2)
    if (g[0] === 0x2002) {
      const [a, b, c, d] = extractIpv4FromTwoGroups(g[1], g[2]);
      return isPrivateOrReservedIpv4Octets(a, b, c, d);
    }

    // Unique local fc00::/7
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    // Deprecated site-local fec0::/10
    if ((g[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((g[0] & 0xff00) === 0xff00) return true;
    // Discard 100::/64
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
    // Teredo 2001::/32 and Documentation 2001:db8::/32
    if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true;

    return false;
  }

  return false;
}

export async function validateUrlForSsrf(urlString: string): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new SsrfBlockedError(urlString, "malformed URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(urlString, `disallowed protocol "${parsed.protocol}"`);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname === "metadata.google.internal" ||
    hostname === "metadata"
  ) {
    throw new SsrfBlockedError(urlString, `blocked local/internal hostname "${hostname}"`);
  }

  if (net.isIP(hostname.split("%")[0])) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new SsrfBlockedError(urlString, `blocked private or loopback IP "${hostname}"`);
    }
    return;
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new SsrfBlockedError(
          urlString,
          `hostname "${hostname}" resolved to private IP "${rec.address}"`
        );
      }
    }
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw err;
    }
    // DNS lookup failure will be surfaced by fetch itself if unreachable
  }
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const CROSS_ORIGIN_STRIP_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
  "api-key",
  "mcp-session-id"
]);

export interface SafeFetchOptions {
  fetchImpl?: typeof fetch;
  ssrfProtection?: boolean;
  maxRedirects?: number;
}

function normalizeHeadersRecord(headers?: RequestInit["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((v, k) => {
      out[k] = v;
    });
    return out;
  }
  if (Array.isArray(headers)) {
    for (const [k, v] of headers) {
      out[k] = v;
    }
    return out;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined) out[k] = String(v);
  }
  return out;
}

export async function fetchWithSsrfGuard(
  url: string,
  init: RequestInit,
  options: SafeFetchOptions = {}
): Promise<Response> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (!options.ssrfProtection) {
    return fetchFn(url, init);
  }

  const maxRedirects = options.maxRedirects ?? 10;
  let currentUrl = url;
  let currentMethod = (init.method ?? "GET").toUpperCase();
  let currentHeaders = normalizeHeadersRecord(init.headers);
  let currentBody = init.body;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await validateUrlForSsrf(currentUrl);
    const response = await fetchFn(currentUrl, {
      ...init,
      method: currentMethod,
      headers: currentHeaders,
      body: currentBody,
      redirect: "manual"
    });

    const location = response.headers.get("location");
    if (!REDIRECT_STATUSES.has(response.status) || !location) {
      return response;
    }

    // Drain unused redirect body to prevent socket leak
    if (response.body) {
      response.body.cancel().catch(() => {});
    }

    if (hop >= maxRedirects) {
      throw new SsrfBlockedError(currentUrl, `exceeded maximum redirect hops (${maxRedirects})`);
    }

    let nextUrl: string;
    try {
      nextUrl = new URL(location, currentUrl).toString();
    } catch {
      throw new SsrfBlockedError(location, "malformed redirect Location URL");
    }

    // Validate redirect target BEFORE following it
    await validateUrlForSsrf(nextUrl);

    const prevOrigin = new URL(currentUrl).origin;
    const nextOrigin = new URL(nextUrl).origin;
    if (prevOrigin !== nextOrigin) {
      const sanitized: Record<string, string> = {};
      for (const [k, v] of Object.entries(currentHeaders)) {
        if (!CROSS_ORIGIN_STRIP_HEADERS.has(k.toLowerCase())) {
          sanitized[k] = v;
        }
      }
      currentHeaders = sanitized;
    }

    if (
      response.status === 303 ||
      ((response.status === 301 || response.status === 302) && currentMethod === "POST")
    ) {
      currentMethod = "GET";
      currentBody = undefined;
      for (const key of Object.keys(currentHeaders)) {
        if (key.toLowerCase() === "content-type" || key.toLowerCase() === "content-length") {
          delete currentHeaders[key];
        }
      }
    }

    currentUrl = nextUrl;
  }

  throw new SsrfBlockedError(currentUrl, `exceeded maximum redirect hops (${maxRedirects})`);
}

export interface JsonPathResult {
  found: boolean;
  value: unknown;
}

export function evaluateJsonPath(data: unknown, pathExpr: string): JsonPathResult {
  if (data === undefined) {
    return { found: false, value: undefined };
  }

  const normalized = pathExpr.trim();
  if (normalized === "$" || normalized === "") {
    return { found: true, value: data };
  }

  const stripped = normalized.startsWith("$.")
    ? normalized.slice(2)
    : normalized.startsWith("$")
      ? normalized.slice(1)
      : normalized;

  const tokens: Array<string | number | "*"> = [];
  const tokenRegex = /\[(\*|\d+|'[^']*'|"[^"]*")\]|([^.[\]]+)/g;
  let match: RegExpExecArray | null;

  while ((match = tokenRegex.exec(stripped)) !== null) {
    if (match[1] !== undefined) {
      const raw = match[1];
      if (raw === "*") {
        tokens.push("*");
      } else if (/^\d+$/.test(raw)) {
        tokens.push(Number.parseInt(raw, 10));
      } else {
        tokens.push(raw.slice(1, -1));
      }
    } else if (match[2] !== undefined) {
      tokens.push(match[2]);
    }
  }

  const step = (current: unknown, idx: number): JsonPathResult => {
    if (idx >= tokens.length) {
      return { found: true, value: current };
    }
    const token = tokens[idx];
    if (token === "*") {
      if (!Array.isArray(current)) {
        return { found: false, value: undefined };
      }
      const projected: unknown[] = [];
      let anyFound = false;
      for (const item of current) {
        const sub = step(item, idx + 1);
        if (sub.found) {
          anyFound = true;
          projected.push(sub.value);
        }
      }
      return { found: anyFound, value: anyFound ? projected : undefined };
    }

    if (typeof token === "number") {
      if (!Array.isArray(current) || token < 0 || token >= current.length) {
        return { found: false, value: undefined };
      }
      return step(current[token], idx + 1);
    }

    if (token === "length" && (Array.isArray(current) || typeof current === "string")) {
      return step(current.length, idx + 1);
    }

    if (current !== null && typeof current === "object" && Object.prototype.hasOwnProperty.call(current, token)) {
      return step((current as Record<string, unknown>)[token], idx + 1);
    }

    return { found: false, value: undefined };
  };

  return step(data, 0);
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((v, i) => deepEqual(v, b[i]));
  }
  if (typeof a === "object" && typeof b === "object") {
    const aKeys = Object.keys(a as Record<string, unknown>);
    const bKeys = Object.keys(b as Record<string, unknown>);
    if (aKeys.length !== bKeys.length) return false;
    return aKeys.every((k) =>
      Object.prototype.hasOwnProperty.call(b, k) &&
      deepEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])
    );
  }
  return false;
}

export interface AssertionContext {
  status?: number;
  headers?: Record<string, string>;
  bodyText?: string;
  bodyJson?: unknown;
  durationMs: number;
  mcpTools?: McpToolInfo[];
  mcpIsError?: boolean;
}

export function evaluateAssertion(
  assertion: ReqMcpAssertion,
  ctx: AssertionContext
): AssertionResult {
  switch (assertion.type) {
    case "status": {
      const actual = ctx.status;
      if (actual === undefined) {
        return { assertion, passed: false, message: "No HTTP status available", actual };
      }
      if (assertion.equals !== undefined) {
        const passed = actual === assertion.equals;
        return {
          assertion,
          passed,
          expected: assertion.equals,
          actual,
          message: passed
            ? `Status ${actual} equals ${assertion.equals}`
            : `Expected status ${assertion.equals}, received ${actual}`
        };
      }
      if (assertion.in !== undefined) {
        const passed = assertion.in.includes(actual);
        return {
          assertion,
          passed,
          expected: assertion.in,
          actual,
          message: passed
            ? `Status ${actual} in [${assertion.in.join(", ")}]`
            : `Expected status in [${assertion.in.join(", ")}], received ${actual}`
        };
      }
      const min = assertion.min ?? 200;
      const max = assertion.max ?? 299;
      const passed = actual >= min && actual <= max;
      return {
        assertion,
        passed,
        expected: `${min}..${max}`,
        actual,
        message: passed
          ? `Status ${actual} within ${min}..${max}`
          : `Expected status within ${min}..${max}, received ${actual}`
      };
    }

    case "jsonPath": {
      const res = evaluateJsonPath(ctx.bodyJson, assertion.path);
      if (assertion.exists !== undefined) {
        const passed = res.found === assertion.exists;
        if (!passed) {
          return {
            assertion,
            passed: false,
            expected: assertion.exists ? "path exists" : "path absent",
            actual: res.found ? "exists" : "absent",
            message: `JSONPath ${assertion.path} existence check failed`
          };
        }
      }
      if (assertion.equals !== undefined) {
        const passed = res.found && deepEqual(res.value, assertion.equals);
        return {
          assertion,
          passed,
          expected: assertion.equals,
          actual: res.value,
          message: passed
            ? `JSONPath ${assertion.path} equals expected value`
            : `JSONPath ${assertion.path} expected ${JSON.stringify(assertion.equals)}, got ${JSON.stringify(res.value)}`
        };
      }
      if (assertion.contains !== undefined) {
        const str = typeof res.value === "string" ? res.value : JSON.stringify(res.value ?? "");
        const passed = res.found && str.includes(assertion.contains);
        return {
          assertion,
          passed,
          expected: assertion.contains,
          actual: res.value,
          message: passed
            ? `JSONPath ${assertion.path} contains "${assertion.contains}"`
            : `JSONPath ${assertion.path} did not contain "${assertion.contains}"`
        };
      }
      if (assertion.matches !== undefined) {
        const regex = new RegExp(assertion.matches);
        const passed = res.found && typeof res.value === "string" && regex.test(res.value);
        return {
          assertion,
          passed,
          expected: assertion.matches,
          actual: res.value,
          message: passed
            ? `JSONPath ${assertion.path} matches /${assertion.matches}/`
            : `JSONPath ${assertion.path} did not match /${assertion.matches}/`
        };
      }
      if (assertion.valueType !== undefined) {
        const actualType =
          res.value === null
            ? "null"
            : Array.isArray(res.value)
              ? "array"
              : typeof res.value;
        const passed = res.found && actualType === assertion.valueType;
        return {
          assertion,
          passed,
          expected: assertion.valueType,
          actual: actualType,
          message: passed
            ? `JSONPath ${assertion.path} has type ${assertion.valueType}`
            : `JSONPath ${assertion.path} expected type ${assertion.valueType}, got ${actualType}`
        };
      }
      return {
        assertion,
        passed: res.found,
        expected: "exists",
        actual: res.value,
        message: res.found
          ? `JSONPath ${assertion.path} exists`
          : `JSONPath ${assertion.path} not found`
      };
    }

    case "header": {
      const headers = ctx.headers ?? {};
      const targetKey = assertion.name.toLowerCase();
      const matchedEntry = Object.entries(headers).find(([k]) => k.toLowerCase() === targetKey);
      const exists = matchedEntry !== undefined;
      const actual = matchedEntry?.[1];

      if (assertion.exists !== undefined && exists !== assertion.exists) {
        return {
          assertion,
          passed: false,
          expected: assertion.exists ? "present" : "absent",
          actual: exists ? "present" : "absent",
          message: `Header "${assertion.name}" existence check failed`
        };
      }
      if (assertion.equals !== undefined) {
        const passed = exists && actual === assertion.equals;
        return {
          assertion,
          passed,
          expected: assertion.equals,
          actual,
          message: passed
            ? `Header "${assertion.name}" equals "${assertion.equals}"`
            : `Header "${assertion.name}" expected "${assertion.equals}", got "${String(actual)}"`
        };
      }
      if (assertion.contains !== undefined) {
        const passed = exists && (actual ?? "").toLowerCase().includes(assertion.contains.toLowerCase());
        return {
          assertion,
          passed,
          expected: assertion.contains,
          actual,
          message: passed
            ? `Header "${assertion.name}" contains "${assertion.contains}"`
            : `Header "${assertion.name}" expected to contain "${assertion.contains}", got "${String(actual)}"`
        };
      }
      return {
        assertion,
        passed: exists,
        expected: "present",
        actual,
        message: exists ? `Header "${assertion.name}" present` : `Header "${assertion.name}" missing`
      };
    }

    case "maxLatencyMs": {
      const passed = ctx.durationMs <= assertion.max;
      return {
        assertion,
        passed,
        expected: `<= ${assertion.max}ms`,
        actual: `${ctx.durationMs.toFixed(1)}ms`,
        message: passed
          ? `Latency ${ctx.durationMs.toFixed(1)}ms <= ${assertion.max}ms`
          : `Latency ${ctx.durationMs.toFixed(1)}ms exceeded max ${assertion.max}ms`
      };
    }

    case "bodyContains": {
      const body = ctx.bodyText ?? "";
      const caseSensitive = assertion.caseSensitive ?? true;
      const passed = caseSensitive
        ? body.includes(assertion.value)
        : body.toLowerCase().includes(assertion.value.toLowerCase());
      return {
        assertion,
        passed,
        expected: assertion.value,
        message: passed
          ? `Response body contains "${assertion.value}"`
          : `Response body does not contain "${assertion.value}"`
      };
    }

    case "mcpToolExists": {
      const tools = ctx.mcpTools ?? [];
      const found = tools.some((t) => t.name === assertion.name);
      return {
        assertion,
        passed: found,
        expected: assertion.name,
        actual: tools.map((t) => t.name),
        message: found
          ? `MCP tool "${assertion.name}" advertised by server`
          : `MCP tool "${assertion.name}" not found in [${tools.map((t) => t.name).join(", ")}]`
      };
    }

    case "mcpIsError": {
      const actual = Boolean(ctx.mcpIsError);
      const passed = actual === assertion.equals;
      return {
        assertion,
        passed,
        expected: assertion.equals,
        actual,
        message: passed
          ? `MCP isError === ${String(assertion.equals)}`
          : `Expected MCP isError === ${String(assertion.equals)}, got ${String(actual)}`
      };
    }
  }
}

export interface RunHttpOptions {
  resolver?: EnvironmentResolver;
  baseUrl?: string;
  timeoutMs?: number;
  ssrfProtection?: boolean;
  fetchImpl?: typeof fetch;
}

function joinUrl(baseUrl: string | undefined, reqUrl: string): string {
  if (/^https?:\/\//i.test(reqUrl)) {
    return reqUrl;
  }
  if (!baseUrl) {
    return reqUrl;
  }
  return `${baseUrl.replace(/\/+$/, "")}/${reqUrl.replace(/^\/+/, "")}`;
}

export async function runHttpRequest(
  request: ReqMcpRequest,
  options: RunHttpOptions = {}
): Promise<HttpRunResult> {
  if (request.kind === "mcp") {
    throw new Error(`Request "${request.id}" is an MCP request; use runMcpRequest instead`);
  }

  const resolver = options.resolver ?? new EnvironmentResolver();
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = request.timeoutMs ?? options.timeoutMs ?? 30_000;
  const method: HttpMethod = request.method ?? (request.kind === "graphql" ? "POST" : "GET");

  const resolvedBase = options.baseUrl ? resolver.resolveString(options.baseUrl).value : undefined;
  const rawUrl = resolver.resolveString(request.url ?? "").value;
  const combinedUrl = joinUrl(resolvedBase, rawUrl);

  const startedAt = new Date().toISOString();
  const t0 = performance.now();

  let redactedSecretsCount = 0;
  const redact = (s: string): string => {
    const r = resolver.redactText(s);
    redactedSecretsCount += r.count;
    return r.redacted;
  };

  try {
    const urlObj = new URL(combinedUrl);

    if (request.queryParams) {
      for (const [k, v] of Object.entries(request.queryParams)) {
        urlObj.searchParams.set(resolver.resolveString(k).value, resolver.resolveString(v).value);
      }
    }

    const headers: Record<string, string> = {};
    if (request.headers) {
      for (const [k, v] of Object.entries(request.headers)) {
        headers[k] = resolver.resolveString(v).value;
      }
    }

    if (request.auth) {
      switch (request.auth.type) {
        case "bearer": {
          const token = resolver.resolveString(request.auth.token).value;
          headers["Authorization"] = `Bearer ${token}`;
          break;
        }
        case "basic": {
          const user = resolver.resolveString(request.auth.username).value;
          const pass = resolver.resolveString(request.auth.password).value;
          headers["Authorization"] = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
          break;
        }
        case "apikey": {
          const k = resolver.resolveString(request.auth.key).value;
          const v = resolver.resolveString(request.auth.value).value;
          if (request.auth.in === "query") {
            urlObj.searchParams.set(k, v);
          } else {
            headers[k] = v;
          }
          break;
        }
        case "none":
          break;
      }
    }

    let bodyPayload: string | undefined;
    const body = request.body;
    const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === "content-type");

    if (body && body.mode !== "none" && method !== "GET" && method !== "HEAD") {
      switch (body.mode) {
        case "json": {
          const resolved = resolver.resolveDeep(body.content).value;
          bodyPayload = JSON.stringify(resolved);
          if (!hasContentType) {
            headers["Content-Type"] = "application/json";
          }
          break;
        }
        case "graphql": {
          const query = resolver.resolveString(body.query).value;
          const variables = body.variables ? resolver.resolveDeep(body.variables).value : undefined;
          const operationName = body.operationName
            ? resolver.resolveString(body.operationName).value
            : undefined;
          bodyPayload = JSON.stringify({
            query,
            ...(variables !== undefined ? { variables } : {}),
            ...(operationName !== undefined ? { operationName } : {})
          });
          if (!hasContentType) {
            headers["Content-Type"] = "application/json";
          }
          break;
        }
        case "form-urlencoded": {
          const params = new URLSearchParams();
          for (const [k, v] of Object.entries(body.fields)) {
            params.set(resolver.resolveString(k).value, resolver.resolveString(v).value);
          }
          bodyPayload = params.toString();
          if (!hasContentType) {
            headers["Content-Type"] = "application/x-www-form-urlencoded";
          }
          break;
        }
        case "text":
        case "raw": {
          bodyPayload = resolver.resolveString(body.content).value;
          if (!hasContentType && body.contentType) {
            headers["Content-Type"] = body.contentType;
          }
          break;
        }
      }
    }

    const finalUrl = urlObj.toString();

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    let ttfbMs = 0;
    let bodyReadMs = 0;
    let rawBodyText = "";

    try {
      response = await fetchWithSsrfGuard(
        finalUrl,
        {
          method,
          headers,
          body: bodyPayload,
          signal: controller.signal
        },
        {
          fetchImpl: fetchFn,
          ssrfProtection: options.ssrfProtection
        }
      );
      const tHeaders = performance.now();
      ttfbMs = Number((tHeaders - t0).toFixed(2));
      rawBodyText = await response.text();
      bodyReadMs = Number((performance.now() - tHeaders).toFixed(2));
    } finally {
      clearTimeout(timer);
    }

    const durationMs = Number((performance.now() - t0).toFixed(2));
    const finishedAt = new Date().toISOString();

    const respHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      respHeaders[key] = value;
    });

    let bodyJson: unknown;
    try {
      if (rawBodyText.trim()) {
        bodyJson = JSON.parse(rawBodyText);
      }
    } catch {
      bodyJson = undefined;
    }

    const rawAssertions = (request.assertions ?? []).map((a) =>
      evaluateAssertion(a, {
        status: response.status,
        headers: respHeaders,
        bodyText: rawBodyText,
        bodyJson,
        durationMs
      })
    );

    const assertions: AssertionResult[] = rawAssertions.map((a) => {
      const redactedMsg = redact(a.message);
      const redactedActual =
        a.actual !== undefined ? resolver.redactDeep(a.actual) : { redacted: undefined, count: 0 };
      const redactedExpected =
        a.expected !== undefined
          ? resolver.redactDeep(a.expected)
          : { redacted: undefined, count: 0 };
      redactedSecretsCount += redactedActual.count + redactedExpected.count;
      return {
        assertion: a.assertion,
        passed: a.passed,
        message: redactedMsg,
        ...(a.expected !== undefined ? { expected: redactedExpected.redacted } : {}),
        ...(a.actual !== undefined ? { actual: redactedActual.redacted } : {})
      };
    });

    const passed = assertions.length > 0 ? assertions.every((a) => a.passed) : response.ok;
    const redactedBody = redact(rawBodyText);
    const redactedBodyJson =
      bodyJson !== undefined ? resolver.redactDeep(bodyJson) : undefined;
    if (redactedBodyJson) {
      redactedSecretsCount += redactedBodyJson.count;
    }

    return {
      requestId: request.id,
      requestName: request.name,
      kind: request.kind,
      method,
      url: redact(finalUrl),
      status: response.status,
      statusText: response.statusText,
      headers: resolver.redactHeaders(respHeaders),
      bodyText: redactedBody,
      ...(redactedBodyJson !== undefined ? { bodyJson: redactedBodyJson.redacted } : {}),
      sizeBytes: Buffer.byteLength(rawBodyText, "utf8"),
      timings: {
        startedAt,
        finishedAt,
        durationMs,
        ttfbMs,
        bodyReadMs
      },
      assertions,
      passed,
      redactedSecretsCount
    };
  } catch (err) {
    const durationMs = Number((performance.now() - t0).toFixed(2));
    const finishedAt = new Date().toISOString();
    const errMsg = err instanceof Error ? err.message : String(err);

    return {
      requestId: request.id,
      requestName: request.name,
      kind: request.kind,
      method,
      url: redact(combinedUrl),
      status: 0,
      statusText: "ERROR",
      headers: {},
      bodyText: "",
      sizeBytes: 0,
      timings: {
        startedAt,
        finishedAt,
        durationMs,
        ttfbMs: 0,
        bodyReadMs: 0
      },
      assertions: [],
      passed: false,
      error: redact(errMsg),
      redactedSecretsCount
    };
  }
}

function shellSingleQuote(value: string, stripNewlines = false): string {
  const sanitized = stripNewlines ? value.replace(/[\r\n]+/g, " ") : value;
  return `'${sanitized.replace(/'/g, "'\\''")}'`;
}

export function generateCodeSnippet(
  request: ReqMcpRequest,
  target: "curl" | "fetch" | "python" | "rust",
  baseUrl?: string
): string {
  const rawMethod = request.method ?? (request.kind === "graphql" ? "POST" : "GET");
  const method = /^[A-Z]+$/.test(rawMethod) ? rawMethod : "GET";
  const url = joinUrl(baseUrl, request.url ?? "");
  const headers: Record<string, string> = { ...(request.headers ?? {}) };

  if (request.auth?.type === "bearer") {
    headers["Authorization"] = `Bearer ${request.auth.token}`;
  } else if (request.auth?.type === "apikey" && request.auth.in === "header") {
    headers[request.auth.key] = request.auth.value;
  }

  let bodyStr: string | undefined;
  if (request.body?.mode === "json") {
    headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
    bodyStr = JSON.stringify(request.body.content, null, 2);
  } else if (request.body?.mode === "graphql") {
    headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
    bodyStr = JSON.stringify({
      query: request.body.query,
      variables: request.body.variables
    });
  } else if (request.body?.mode === "raw" || request.body?.mode === "text") {
    bodyStr = request.body.content;
  }

  if (target === "curl") {
    const parts = [`curl -X ${method} ${shellSingleQuote(url, true)}`];
    for (const [k, v] of Object.entries(headers)) {
      parts.push(`  -H ${shellSingleQuote(`${k}: ${v}`, true)}`);
    }
    if (bodyStr) {
      parts.push(`  -d ${shellSingleQuote(bodyStr, false)}`);
    }
    return parts.join(" \\\n");
  }

  if (target === "fetch") {
    return [
      `const response = await fetch(${JSON.stringify(url)}, {`,
      `  method: ${JSON.stringify(method)},`,
      `  headers: ${JSON.stringify(headers, null, 2).replace(/\n/g, "\n  ")},`,
      ...(bodyStr ? [`  body: ${JSON.stringify(bodyStr)},`] : []),
      `});`,
      `console.log(response.status, await response.text());`
    ].join("\n");
  }

  if (target === "python") {
    return [
      `import requests`,
      `response = requests.request(`,
      `    ${JSON.stringify(method)},`,
      `    ${JSON.stringify(url)},`,
      `    headers=${JSON.stringify(headers, null, 4)},`,
      ...(bodyStr ? [`    data=${JSON.stringify(bodyStr)},`] : []),
      `    timeout=30,`,
      `)`,
      `print(response.status_code, response.text)`
    ].join("\n");
  }

  // rust (reqwest)
  const headerLines = Object.entries(headers)
    .map(([k, v]) => `    .header(${JSON.stringify(k)}, ${JSON.stringify(v)})`)
    .join("\n");
  return [
    `let client = reqwest::Client::new();`,
    `let res = client.request(reqwest::Method::from_bytes(b"${method}")?, ${JSON.stringify(url)})`,
    ...(headerLines ? [headerLines] : []),
    ...(bodyStr ? [`    .body(${JSON.stringify(bodyStr)})`] : []),
    `    .send()`,
    `    .await?;`,
    `println!("{} {}", res.status(), res.text().await?);`
  ].join("\n");
}
