import * as fs from "node:fs";
import * as path from "node:path";
import {
  EnvironmentResolver,
  assertNoSecretLeak,
  loadDotEnvFile,
  loadDotEnvFromDir
} from "./env-resolver";
import type {
  HttpMethod,
  ReqMcpCollection,
  ReqMcpEnvironment,
  ReqMcpRequest
} from "./types";

const HTTP_METHODS = new Set<HttpMethod>([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS"
]);

export function validateCollection(raw: unknown): ReqMcpCollection {
  if (!raw || typeof raw !== "object") {
    throw new Error("Invalid collection: expected a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== "1.0") {
    throw new Error(`Unsupported collection schemaVersion: ${String(obj.schemaVersion)}`);
  }
  if (typeof obj.name !== "string" || !obj.name.trim()) {
    throw new Error("Invalid collection: missing non-empty 'name'");
  }
  if (!Array.isArray(obj.requests)) {
    throw new Error("Invalid collection: missing 'requests' array");
  }
  for (let i = 0; i < obj.requests.length; i += 1) {
    const req = obj.requests[i] as Record<string, unknown> | undefined;
    if (!req || typeof req !== "object") {
      throw new Error(`Invalid request at index ${i}: expected object`);
    }
    if (typeof req.id !== "string" || !req.id.trim()) {
      throw new Error(`Invalid request at index ${i}: missing 'id'`);
    }
    if (typeof req.name !== "string" || !req.name.trim()) {
      throw new Error(`Invalid request at index ${i}: missing 'name'`);
    }
    if (req.kind !== "http" && req.kind !== "graphql" && req.kind !== "mcp") {
      throw new Error(`Invalid request '${req.id}': kind must be 'http', 'graphql', or 'mcp'`);
    }
  }
  return raw as ReqMcpCollection;
}

export function validateEnvironment(raw: unknown): ReqMcpEnvironment {
  if (!raw || typeof raw !== "object") {
    throw new Error("Invalid environment: expected a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== "1.0") {
    throw new Error(`Unsupported environment schemaVersion: ${String(obj.schemaVersion)}`);
  }
  if (typeof obj.name !== "string" || !obj.name.trim()) {
    throw new Error("Invalid environment: missing 'name'");
  }
  if (!obj.variables || typeof obj.variables !== "object" || Array.isArray(obj.variables)) {
    throw new Error("Invalid environment: missing 'variables' object");
  }
  const secretKeys = Array.isArray(obj.secretKeys)
    ? obj.secretKeys.filter((k): k is string => typeof k === "string")
    : [];
  return {
    schemaVersion: "1.0",
    name: obj.name,
    ...(typeof obj.description === "string" ? { description: obj.description } : {}),
    variables: obj.variables as Record<string, string>,
    secretKeys
  };
}

export function serializeCollection(
  collection: ReqMcpCollection,
  knownSecrets?: Iterable<string>
): string {
  const validated = validateCollection(collection);
  assertNoSecretLeak(validated, knownSecrets);
  return `${JSON.stringify(validated, null, 2)}\n`;
}

export function serializeEnvironment(
  env: ReqMcpEnvironment,
  knownSecrets?: Iterable<string>
): string {
  const validated = validateEnvironment(env);
  assertNoSecretLeak(validated, knownSecrets);
  return `${JSON.stringify(validated, null, 2)}\n`;
}

export function readCollection(filePath: string): ReqMcpCollection {
  const rawText = fs.readFileSync(filePath, "utf8");
  if (filePath.toLowerCase().endsWith(".http") || filePath.toLowerCase().endsWith(".rest")) {
    return parseHttpFile(rawText, path.basename(filePath, path.extname(filePath)));
  }
  const parsed: unknown = JSON.parse(rawText);
  return validateCollection(parsed);
}

export function writeCollection(
  filePath: string,
  collection: ReqMcpCollection,
  knownSecrets?: Iterable<string>
): void {
  const content = serializeCollection(collection, knownSecrets);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

export function readEnvironment(filePath: string): ReqMcpEnvironment {
  const rawText = fs.readFileSync(filePath, "utf8");
  const parsed: unknown = JSON.parse(rawText);
  return validateEnvironment(parsed);
}

export function writeEnvironment(
  filePath: string,
  env: ReqMcpEnvironment,
  knownSecrets?: Iterable<string>
): void {
  const content = serializeEnvironment(env, knownSecrets);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

export function resolveSafeChildPath(baseDir: string, fileName: string): string {
  const resolvedBase = path.resolve(baseDir);
  const target = path.resolve(resolvedBase, fileName);
  const rel = path.relative(resolvedBase, target);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Refusing to write path outside base directory "${resolvedBase}": "${fileName}"`);
  }
  return target;
}

export function discoverCollections(workspaceDir: string): string[] {
  const results: string[] = [];
  const reqmcpDir = path.join(workspaceDir, ".reqmcp");

  if (fs.existsSync(reqmcpDir) && fs.statSync(reqmcpDir).isDirectory()) {
    const entries = fs.readdirSync(reqmcpDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && entry.name.endsWith(".reqmcp.json")) {
        results.push(path.join(reqmcpDir, entry.name));
      }
    }
  }

  return results.sort();
}

export function discoverEnvironments(workspaceDir: string): string[] {
  const envDir = path.join(workspaceDir, ".reqmcp", "environments");
  if (!fs.existsSync(envDir) || !fs.statSync(envDir).isDirectory()) {
    return [];
  }
  return fs
    .readdirSync(envDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".env.json"))
    .map((entry) => path.join(envDir, entry.name))
    .sort();
}

export interface BuildResolverOptions {
  workspaceDir?: string;
  envName?: string;
  envFile?: string;
  dotEnvFile?: string;
  includeProcessEnv?: boolean;
  runtimeSecrets?: Record<string, string>;
}

export function buildResolverForCollection(
  collection: ReqMcpCollection,
  options: BuildResolverOptions = {}
): EnvironmentResolver {
  let environment: ReqMcpEnvironment | undefined;

  if (options.envFile && fs.existsSync(options.envFile)) {
    environment = readEnvironment(options.envFile);
  } else if (options.workspaceDir && options.envName) {
    const candidate = path.join(
      options.workspaceDir,
      ".reqmcp",
      "environments",
      `${options.envName}.env.json`
    );
    if (fs.existsSync(candidate)) {
      environment = readEnvironment(candidate);
    }
  }

  let dotEnvVars: Record<string, string> = {};
  if (options.dotEnvFile) {
    dotEnvVars = loadDotEnvFile(options.dotEnvFile);
  } else if (options.workspaceDir) {
    dotEnvVars = loadDotEnvFromDir(options.workspaceDir);
  }

  return new EnvironmentResolver({
    collectionVars: collection.variables,
    environment,
    dotEnvVars,
    includeProcessEnv: options.includeProcessEnv ?? false,
    runtimeSecrets: options.runtimeSecrets,
    extraSecretKeys: collection.secretRefs ?? []
  });
}

export function parseHttpFile(content: string, collectionName = "Imported HTTP"): ReqMcpCollection {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const variables: Record<string, string> = {};
  const requests: ReqMcpRequest[] = [];

  const blocks: Array<{ name: string; lines: string[] }> = [];
  let currentName = "";
  let currentLines: string[] = [];

  for (const line of lines) {
    const varMatch = line.match(/^@([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.+)$/);
    if (varMatch && currentLines.every((l) => !l.trim() || l.trim().startsWith("#"))) {
      variables[varMatch[1]] = varMatch[2].trim();
      continue;
    }

    if (line.trim().startsWith("###")) {
      if (currentLines.some((l) => l.trim() && !l.trim().startsWith("#"))) {
        blocks.push({ name: currentName || `Request ${blocks.length + 1}`, lines: currentLines });
      }
      currentName = line.trim().replace(/^###\s*/, "").trim();
      currentLines = [];
      continue;
    }

    currentLines.push(line);
  }

  if (currentLines.some((l) => l.trim() && !l.trim().startsWith("#"))) {
    blocks.push({ name: currentName || `Request ${blocks.length + 1}`, lines: currentLines });
  }

  for (let i = 0; i < blocks.length; i += 1) {
    const block = blocks[i];
    const nonCommentStart = block.lines.findIndex((l) => {
      const t = l.trim();
      return t !== "" && !t.startsWith("#") && !t.startsWith("//");
    });
    if (nonCommentStart === -1) {
      continue;
    }

    const requestLine = block.lines[nonCommentStart].trim();
    const parts = requestLine.split(/\s+/);
    let method: HttpMethod = "GET";
    let url = requestLine;

    if (parts.length >= 2 && HTTP_METHODS.has(parts[0].toUpperCase() as HttpMethod)) {
      method = parts[0].toUpperCase() as HttpMethod;
      url = parts[1];
    }

    const headers: Record<string, string> = {};
    let idx = nonCommentStart + 1;
    for (; idx < block.lines.length; idx += 1) {
      const line = block.lines[idx];
      if (!line.trim()) {
        idx += 1;
        break;
      }
      const colon = line.indexOf(":");
      if (colon > 0) {
        headers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
      }
    }

    const bodyText = block.lines.slice(idx).join("\n").trim();
    let body: ReqMcpRequest["body"] = { mode: "none" };
    if (bodyText) {
      const ct = Object.entries(headers).find(([k]) => k.toLowerCase() === "content-type")?.[1] ?? "";
      if (ct.includes("json") || bodyText.startsWith("{") || bodyText.startsWith("[")) {
        try {
          body = { mode: "json", content: JSON.parse(bodyText) };
        } catch {
          body = { mode: "raw", content: bodyText, contentType: ct || "text/plain" };
        }
      } else {
        body = { mode: "raw", content: bodyText, contentType: ct || "text/plain" };
      }
    }

    requests.push({
      id: `http-${i + 1}`,
      name: block.name,
      kind: "http",
      method,
      url,
      headers,
      body
    });
  }

  return {
    schemaVersion: "1.0",
    id: collectionName.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "http-collection",
    name: collectionName,
    variables,
    requests
  };
}
