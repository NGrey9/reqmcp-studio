import * as fs from "node:fs";
import * as path from "node:path";
import { performance } from "node:perf_hooks";
import { buildResolverForCollection } from "./collection";
import { EnvironmentResolver } from "./env-resolver";
import { runHttpRequest } from "./http-runner";
import { runMcpRequest } from "./mcp-inspector";
import { validateResponseAgainstOpenApi } from "./openapi-diff";
import type {
  CollectionRunSummary,
  ReqMcpCollection,
  SingleRunResult
} from "./types";

export interface RunCollectionOptions {
  resolver?: EnvironmentResolver;
  workspaceDir?: string;
  envName?: string;
  envFile?: string;
  dotEnvFile?: string;
  includeProcessEnv?: boolean;
  runtimeSecrets?: Record<string, string>;
  timeoutMs?: number;
  ssrfProtection?: boolean;
  filterRequestId?: string;
  fetchImpl?: typeof fetch;
}

export async function runCollection(
  collection: ReqMcpCollection,
  options: RunCollectionOptions = {}
): Promise<CollectionRunSummary> {
  const resolver =
    options.resolver ??
    buildResolverForCollection(collection, {
      workspaceDir: options.workspaceDir,
      envName: options.envName,
      envFile: options.envFile,
      dotEnvFile: options.dotEnvFile,
      includeProcessEnv: options.includeProcessEnv,
      runtimeSecrets: options.runtimeSecrets
    });

  const startedAt = new Date().toISOString();
  const t0 = performance.now();
  const results: SingleRunResult[] = [];
  const specCache = new Map<string, unknown>();

  const targets = options.filterRequestId
    ? collection.requests.filter((r) => r.id === options.filterRequestId)
    : collection.requests;

  for (const req of targets) {
    if (req.kind === "mcp") {
      const mcpRes = await runMcpRequest(req, collection.mcpServers ?? [], {
        resolver,
        timeoutMs: options.timeoutMs,
        ssrfProtection: options.ssrfProtection,
        fetchImpl: options.fetchImpl
      });
      results.push(mcpRes);
      continue;
    }

    const httpRes = await runHttpRequest(req, {
      resolver,
      baseUrl: collection.baseUrl,
      timeoutMs: options.timeoutMs,
      ssrfProtection: options.ssrfProtection,
      fetchImpl: options.fetchImpl
    });

    // Optional OpenAPI response contract check
    if (req.openApiRef && httpRes.status > 0 && httpRes.bodyJson !== undefined) {
      const resolvedSpecPath = options.workspaceDir
        ? path.resolve(options.workspaceDir, req.openApiRef.specPath)
        : path.resolve(req.openApiRef.specPath);

      let spec = specCache.get(resolvedSpecPath);
      if (!spec && fs.existsSync(resolvedSpecPath)) {
        spec = JSON.parse(fs.readFileSync(resolvedSpecPath, "utf8"));
        specCache.set(resolvedSpecPath, spec);
      }

      if (spec) {
        const validation = validateResponseAgainstOpenApi(spec, {
          path: req.openApiRef.path,
          method: req.openApiRef.method,
          statusCode: httpRes.status,
          body: httpRes.bodyJson
        });
        if (!validation.valid) {
          httpRes.assertions.push({
            assertion: { type: "bodyContains", value: `OpenAPI(${req.openApiRef.path})` },
            passed: false,
            message: `OpenAPI contract mismatch: ${validation.issues.map((i) => `${i.path}: ${i.message}`).join("; ")}`
          });
          httpRes.passed = false;
        }
      }
    }

    results.push(httpRes);
  }

  const durationMs = Number((performance.now() - t0).toFixed(2));
  const finishedAt = new Date().toISOString();
  const passed = results.filter((r) => r.passed).length;

  return {
    collectionId: collection.id,
    collectionName: collection.name,
    startedAt,
    finishedAt,
    durationMs,
    total: results.length,
    passed,
    failed: results.length - passed,
    results
  };
}
