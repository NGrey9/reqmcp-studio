import * as fs from "node:fs";
import * as path from "node:path";
import type { ReqMcpEnvironment } from "./types";

const VAR_REGEX = /\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g;

const SECRET_KEY_PATTERNS: RegExp[] = [
  /secret/i,
  /token/i,
  /pass(word|wd|phrase)?/i,
  /api[_-]?key/i,
  /private[_-]?key/i,
  /access[_-]?key/i,
  /client[_-]?secret/i,
  /auth(orization)?/i,
  /bearer/i,
  /credential/i,
  /signing[_-]?key/i,
  /webhook[_-]?secret/i
];

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /^sk[_-](proj-|live-|test-)?[A-Za-z0-9_-]{16,}$/,
  /^gh[pousr]_[A-Za-z0-9]{20,}$/,
  /^polar_(oat_|pat_|sec_)?[A-Za-z0-9_-]{16,}$/,
  /^AKIA[0-9A-Z]{16}$/,
  /^xox[baprs]-[A-Za-z0-9-]{16,}$/,
  /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/
];

export class SecretLeakError extends Error {
  public readonly findings: string[];

  constructor(findings: string[]) {
    super(`Blocked writing sensitive secret material to Git-tracked file:\n- ${findings.join("\n- ")}`);
    this.name = "SecretLeakError";
    this.findings = findings;
  }
}

export function isLikelySecretKey(key: string): boolean {
  return SECRET_KEY_PATTERNS.some((pattern) => pattern.test(key));
}

export function isLikelySecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("{{")) {
    return false;
  }
  return SECRET_VALUE_PATTERNS.some((pattern) => pattern.test(trimmed));
}

export function parseDotEnv(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = content.replace(/\r\n/g, "\n").split("\n");

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const withoutExport = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = withoutExport.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) {
      continue;
    }
    let val = withoutExport.slice(eqIndex + 1).trim();

    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      const quote = val[0];
      val = val.slice(1, -1);
      if (quote === '"') {
        val = val
          .replace(/\\n/g, "\n")
          .replace(/\\r/g, "\r")
          .replace(/\\t/g, "\t")
          .replace(/\\"/g, '"')
          .replace(/\\\\/g, "\\");
      }
    } else {
      const inlineComment = val.indexOf(" #");
      if (inlineComment !== -1) {
        val = val.slice(0, inlineComment).trim();
      }
    }

    result[key] = val;
  }

  return result;
}

export function loadDotEnvFile(filePath: string): Record<string, string> {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const content = fs.readFileSync(filePath, "utf8");
  return parseDotEnv(content);
}

export function loadDotEnvFromDir(dirPath: string): Record<string, string> {
  const baseEnv = loadDotEnvFile(path.join(dirPath, ".env"));
  const localEnv = loadDotEnvFile(path.join(dirPath, ".env.local"));
  return { ...baseEnv, ...localEnv };
}

export interface EnvResolverOptions {
  collectionVars?: Record<string, string>;
  environment?: ReqMcpEnvironment;
  dotEnvVars?: Record<string, string>;
  processEnv?: NodeJS.ProcessEnv;
  includeProcessEnv?: boolean;
  runtimeSecrets?: Record<string, string>;
  extraSecretKeys?: string[];
}

export interface ResolvedStringResult {
  value: string;
  unresolved: string[];
  usedSecrets: string[];
}

export class EnvironmentResolver {
  private readonly vars: Map<string, string> = new Map();
  private readonly secretKeys: Set<string> = new Set();
  private readonly secretValues: Set<string> = new Set();

  constructor(options: EnvResolverOptions = {}) {
    if (options.collectionVars) {
      for (const [k, v] of Object.entries(options.collectionVars)) {
        this.setVariable(k, v, false);
      }
    }

    if (options.environment) {
      for (const sk of options.environment.secretKeys ?? []) {
        this.secretKeys.add(sk);
      }
      for (const [k, v] of Object.entries(options.environment.variables ?? {})) {
        this.setVariable(k, v, this.secretKeys.has(k));
      }
    }

    if (options.dotEnvVars) {
      for (const [k, v] of Object.entries(options.dotEnvVars)) {
        const treatAsSecret = this.secretKeys.has(k) || isLikelySecretKey(k) || isLikelySecretValue(v);
        this.setVariable(k, v, treatAsSecret);
      }
    }

    if (options.includeProcessEnv) {
      const env = options.processEnv ?? process.env;
      for (const [k, v] of Object.entries(env)) {
        if (typeof v === "string") {
          const treatAsSecret = this.secretKeys.has(k) || isLikelySecretKey(k) || isLikelySecretValue(v);
          this.setVariable(k, v, treatAsSecret);
        }
      }
    }

    if (options.runtimeSecrets) {
      for (const [k, v] of Object.entries(options.runtimeSecrets)) {
        this.setVariable(k, v, true);
      }
    }

    for (const sk of options.extraSecretKeys ?? []) {
      this.secretKeys.add(sk);
      const val = this.vars.get(sk);
      if (val && val.length >= 4) {
        this.secretValues.add(val);
      }
    }
  }

  public setVariable(key: string, value: string, isSecret: boolean): void {
    this.vars.set(key, value);
    if (isSecret || isLikelySecretKey(key) || isLikelySecretValue(value)) {
      this.secretKeys.add(key);
      if (value.length >= 4) {
        this.secretValues.add(value);
      }
    }
  }

  public get(key: string): string | undefined {
    return this.vars.get(key);
  }

  public isSecretKey(key: string): boolean {
    return this.secretKeys.has(key);
  }

  public getKnownSecretValues(): string[] {
    return Array.from(this.secretValues).sort((a, b) => b.length - a.length);
  }

  public getPublicVariables(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of this.vars.entries()) {
      if (!this.secretKeys.has(k) && !isLikelySecretValue(v)) {
        out[k] = v;
      }
    }
    return out;
  }

  public getMaskedSummary(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of this.vars.entries()) {
      out[k] = this.secretKeys.has(k) || isLikelySecretValue(v) ? "[REDACTED]" : v;
    }
    return out;
  }

  public resolveString(template: string): ResolvedStringResult {
    const unresolved: string[] = [];
    const usedSecrets: string[] = [];

    const value = template.replace(VAR_REGEX, (fullMatch, varName: string) => {
      if (!this.vars.has(varName)) {
        unresolved.push(varName);
        return fullMatch;
      }
      const resolved = this.vars.get(varName) ?? "";
      if (this.secretKeys.has(varName) || isLikelySecretValue(resolved)) {
        usedSecrets.push(varName);
      }
      return resolved;
    });

    return {
      value,
      unresolved: Array.from(new Set(unresolved)),
      usedSecrets: Array.from(new Set(usedSecrets))
    };
  }

  public resolveDeep<T>(input: T): { value: T; unresolved: string[]; usedSecrets: string[] } {
    const unresolved = new Set<string>();
    const usedSecrets = new Set<string>();

    const walk = (node: unknown): unknown => {
      if (typeof node === "string") {
        const res = this.resolveString(node);
        res.unresolved.forEach((u) => unresolved.add(u));
        res.usedSecrets.forEach((s) => usedSecrets.add(s));
        return res.value;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item));
      }
      if (node !== null && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          out[k] = walk(v);
        }
        return out;
      }
      return node;
    };

    return {
      value: walk(input) as T,
      unresolved: Array.from(unresolved),
      usedSecrets: Array.from(usedSecrets)
    };
  }

  public redactText(text: string): { redacted: string; count: number } {
    let redacted = text;
    let count = 0;

    for (const secret of this.getKnownSecretValues()) {
      if (secret.length < 4) {
        continue;
      }
      const escaped = secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const regex = new RegExp(escaped, "g");
      redacted = redacted.replace(regex, () => {
        count += 1;
        return "[REDACTED]";
      });
    }

    return { redacted, count };
  }

  public redactDeep<T>(input: T): { redacted: T; count: number } {
    let totalCount = 0;

    const walk = (node: unknown): unknown => {
      if (typeof node === "string") {
        const res = this.redactText(node);
        totalCount += res.count;
        return res.redacted;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item));
      }
      if (node !== null && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          out[k] = walk(v);
        }
        return out;
      }
      return node;
    };

    return { redacted: walk(input) as T, count: totalCount };
  }

  public redactHeaders(headers: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (/^(authorization|proxy-authorization|x-api-key|api-key|cookie|set-cookie)$/i.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = this.redactText(v).redacted;
      }
    }
    return out;
  }
}

export function sanitizeEnvironmentForGit(
  name: string,
  rawVariables: Record<string, string>,
  explicitSecretKeys: string[] = [],
  description?: string
): { environment: ReqMcpEnvironment; strippedSecrets: Record<string, string> } {
  const secretKeySet = new Set<string>(explicitSecretKeys);
  const safeVars: Record<string, string> = {};
  const strippedSecrets: Record<string, string> = {};

  for (const [k, v] of Object.entries(rawVariables)) {
    if (secretKeySet.has(k) || isLikelySecretKey(k) || isLikelySecretValue(v)) {
      secretKeySet.add(k);
      strippedSecrets[k] = v;
    } else {
      safeVars[k] = v;
    }
  }

  return {
    environment: {
      schemaVersion: "1.0",
      name,
      ...(description ? { description } : {}),
      variables: safeVars,
      secretKeys: Array.from(secretKeySet).sort()
    },
    strippedSecrets
  };
}

export function assertNoSecretLeak(data: unknown, knownSecrets: Iterable<string> = []): void {
  const findings: string[] = [];
  const known = Array.from(knownSecrets).filter((s) => s.length >= 4);

  const inspect = (node: unknown, currentPath: string): void => {
    if (typeof node === "string") {
      if (isLikelySecretValue(node)) {
        findings.push(`${currentPath}: contains secret-like token literal`);
      }
      for (const secret of known) {
        if (node.includes(secret)) {
          findings.push(`${currentPath}: contains known runtime secret value`);
          break;
        }
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, idx) => inspect(item, `${currentPath}[${idx}]`));
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const nextPath = currentPath ? `${currentPath}.${k}` : k;
        if (typeof v === "string" && isLikelySecretKey(k) && v.trim() !== "" && !v.includes("{{")) {
          // Allow schema metadata like secretRefs/secretKeys arrays, not literal values in secret fields
          if (k !== "auth" && k !== "type" && k !== "key" && k !== "name") {
            findings.push(`${nextPath}: raw literal value in secret field "${k}" (use {{${k.toUpperCase()}}} instead)`);
          }
        }
        inspect(v, nextPath);
      }
    }
  };

  inspect(data, "$");

  if (findings.length > 0) {
    throw new SecretLeakError(findings);
  }
}
