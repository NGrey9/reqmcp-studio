import { isLikelySecretKey, isLikelySecretValue, sanitizeEnvironmentForGit } from "./env-resolver";
import type {
  HttpMethod,
  ReqMcpAssertion,
  ReqMcpAuth,
  ReqMcpBody,
  ReqMcpCollection,
  ReqMcpEnvironment,
  ReqMcpFolder,
  ReqMcpRequest
} from "./types";

const VALID_METHODS = new Set<HttpMethod>([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS"
]);

function normalizeMethod(raw: unknown): HttpMethod {
  const upper = typeof raw === "string" ? raw.toUpperCase() : "GET";
  return VALID_METHODS.has(upper as HttpMethod) ? (upper as HttpMethod) : "GET";
}

function slugify(input: string, fallback: string): string {
  const s = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return s || fallback;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function sanitizeSecretLiteral(
  val: string,
  suggestedVar: string,
  secretRefs: Set<string>
): string {
  if (!val || val.includes("{{")) {
    return val;
  }
  if (isLikelySecretValue(val)) {
    secretRefs.add(suggestedVar);
    return `{{${suggestedVar}}}`;
  }
  return val;
}

function sanitizeAuth(auth: ReqMcpAuth, secretRefs: Set<string>, prefix: string): ReqMcpAuth {
  if (auth.type === "bearer") {
    if (auth.token && !auth.token.includes("{{")) {
      const refName = `${prefix}_BEARER_TOKEN`;
      secretRefs.add(refName);
      return { type: "bearer", token: `{{${refName}}}` };
    }
    return auth;
  }
  if (auth.type === "basic") {
    if (auth.password && !auth.password.includes("{{")) {
      const refName = `${prefix}_BASIC_PASSWORD`;
      secretRefs.add(refName);
      return { type: "basic", username: auth.username, password: `{{${refName}}}` };
    }
    return auth;
  }
  if (auth.type === "apikey") {
    if (auth.value && !auth.value.includes("{{")) {
      const refName = `${prefix}_API_KEY`;
      secretRefs.add(refName);
      return { ...auth, value: `{{${refName}}}` };
    }
    return auth;
  }
  return auth;
}

export function importThunderClientCollection(rawJson: unknown): ReqMcpCollection {
  if (!isRecord(rawJson)) {
    throw new Error("Invalid Thunder Client collection JSON");
  }
  const collectionName =
    typeof rawJson.collectionName === "string" && rawJson.collectionName.trim()
      ? rawJson.collectionName.trim()
      : "Thunder Imported Collection";

  const secretRefs = new Set<string>();
  const folders: ReqMcpFolder[] = [];
  const folderIdToName = new Map<string, string>();

  if (Array.isArray(rawJson.folders)) {
    for (const f of rawJson.folders) {
      if (!isRecord(f)) continue;
      const id = typeof f._id === "string" ? f._id : slugify(String(f.name ?? "folder"), "folder");
      const name = typeof f.name === "string" ? f.name : id;
      const parentId = typeof f.containerId === "string" && f.containerId ? f.containerId : undefined;
      folders.push({ id, name, ...(parentId ? { parentId } : {}) });
      folderIdToName.set(id, name);
    }
  }

  const rawRequests = Array.isArray(rawJson.requests) ? rawJson.requests : [];
  const requests: ReqMcpRequest[] = [];

  for (let i = 0; i < rawRequests.length; i += 1) {
    const item = rawRequests[i];
    if (!isRecord(item)) continue;

    const reqName = typeof item.name === "string" && item.name.trim() ? item.name.trim() : `Request ${i + 1}`;
    const reqId =
      typeof item._id === "string" && item._id.trim()
        ? item._id.trim()
        : `${slugify(reqName, "req")}-${i + 1}`;
    const envPrefix = slugify(reqName, `REQ_${i + 1}`).toUpperCase().replace(/-/g, "_");

    const headers: Record<string, string> = {};
    if (Array.isArray(item.headers)) {
      for (const h of item.headers) {
        if (!isRecord(h) || h.isDisabled === true) continue;
        const name = typeof h.name === "string" ? h.name : "";
        const value = typeof h.value === "string" ? h.value : "";
        if (!name) continue;
        headers[name] =
          isLikelySecretKey(name) && value && !value.includes("{{")
            ? (() => {
                const ref = `${envPrefix}_${name.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;
                secretRefs.add(ref);
                return `{{${ref}}}`;
              })()
            : sanitizeSecretLiteral(value, `${envPrefix}_HEADER_SECRET`, secretRefs);
      }
    }

    const queryParams: Record<string, string> = {};
    if (Array.isArray(item.params)) {
      for (const p of item.params) {
        if (!isRecord(p) || p.isDisabled === true || p.isPath === true) continue;
        const name = typeof p.name === "string" ? p.name : "";
        const value = typeof p.value === "string" ? p.value : "";
        if (name) {
          queryParams[name] = value;
        }
      }
    }

    // Auth
    let auth: ReqMcpAuth = { type: "none" };
    if (isRecord(item.auth)) {
      const authType = typeof item.auth.type === "string" ? item.auth.type.toLowerCase() : "none";
      if (authType === "bearer" && typeof item.auth.bearer === "string") {
        auth = sanitizeAuth({ type: "bearer", token: item.auth.bearer }, secretRefs, envPrefix);
      } else if (authType === "basic" && isRecord(item.auth.basic)) {
        auth = sanitizeAuth(
          {
            type: "basic",
            username: String(item.auth.basic.username ?? ""),
            password: String(item.auth.basic.password ?? "")
          },
          secretRefs,
          envPrefix
        );
      } else if (authType === "apikey" || authType === "api-key") {
        const key = String(item.auth.key ?? item.auth.name ?? "X-API-Key");
        const val = String(item.auth.value ?? "");
        const loc = item.auth.in === "query" ? "query" : "header";
        auth = sanitizeAuth({ type: "apikey", key, value: val, in: loc }, secretRefs, envPrefix);
      }
    }

    // Body
    let kind: "http" | "graphql" = "http";
    let body: ReqMcpBody = { mode: "none" };
    if (isRecord(item.body)) {
      const bType = typeof item.body.type === "string" ? item.body.type.toLowerCase() : "";
      if (bType === "graphql" && isRecord(item.body.graphql)) {
        kind = "graphql";
        const query = typeof item.body.graphql.query === "string" ? item.body.graphql.query : "";
        let variables: Record<string, unknown> | undefined;
        if (typeof item.body.graphql.variables === "string" && item.body.graphql.variables.trim()) {
          try {
            variables = JSON.parse(item.body.graphql.variables) as Record<string, unknown>;
          } catch {
            variables = undefined;
          }
        } else if (isRecord(item.body.graphql.variables)) {
          variables = item.body.graphql.variables;
        }
        body = { mode: "graphql", query, ...(variables ? { variables } : {}) };
      } else if (bType === "json" && typeof item.body.raw === "string") {
        try {
          body = { mode: "json", content: JSON.parse(item.body.raw) };
        } catch {
          body = { mode: "raw", content: item.body.raw, contentType: "application/json" };
        }
      } else if (bType === "formencoded" && Array.isArray(item.body.form)) {
        const fields: Record<string, string> = {};
        for (const f of item.body.form) {
          if (isRecord(f) && f.isDisabled !== true && typeof f.name === "string") {
            fields[f.name] = typeof f.value === "string" ? f.value : "";
          }
        }
        body = { mode: "form-urlencoded", fields };
      } else if (typeof item.body.raw === "string" && item.body.raw.length > 0) {
        body = {
          mode: "raw",
          content: item.body.raw,
          contentType: bType === "xml" ? "application/xml" : "text/plain"
        };
      }
    }

    // Assertions converted from Thunder Client tests
    const assertions: ReqMcpAssertion[] = [];
    if (Array.isArray(item.tests)) {
      for (const t of item.tests) {
        if (!isRecord(t)) continue;
        const type = typeof t.type === "string" ? t.type : "";
        const action = typeof t.action === "string" ? t.action : "";
        const value = typeof t.value === "string" ? t.value : "";
        if (type === "res-code" && action === "equal" && /^\d+$/.test(value)) {
          assertions.push({ type: "status", equals: Number.parseInt(value, 10) });
        } else if (type === "res-body" && action === "contains" && value) {
          assertions.push({ type: "bodyContains", value });
        } else if (type === "res-time" && /^\d+$/.test(value)) {
          assertions.push({ type: "maxLatencyMs", max: Number.parseInt(value, 10) });
        } else if (type === "json-query" && typeof t.custom === "string" && t.custom) {
          let parsedVal: unknown = value;
          try {
            parsedVal = JSON.parse(value);
          } catch {
            parsedVal = value;
          }
          assertions.push({
            type: "jsonPath",
            path: t.custom.startsWith("$") ? t.custom : `$.${t.custom.replace(/^json\./, "")}`,
            ...(action === "contains" ? { contains: value } : { equals: parsedVal })
          });
        }
      }
    }

    const containerId = typeof item.containerId === "string" ? item.containerId : "";
    const folder = containerId ? folderIdToName.get(containerId) ?? containerId : undefined;

    requests.push({
      id: reqId,
      name: reqName,
      ...(folder ? { folder } : {}),
      kind,
      method: normalizeMethod(item.method),
      url: typeof item.url === "string" ? item.url : "",
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(Object.keys(queryParams).length > 0 ? { queryParams } : {}),
      ...(auth.type !== "none" ? { auth } : {}),
      ...(body.mode !== "none" ? { body } : {}),
      ...(assertions.length > 0 ? { assertions } : {})
    });
  }

  return {
    schemaVersion: "1.0",
    id:
      typeof rawJson._id === "string" && rawJson._id.trim()
        ? slugify(rawJson._id.trim(), slugify(collectionName, "thunder-collection"))
        : slugify(collectionName, "thunder-collection"),
    name: collectionName,
    description: `Imported from Thunder Client (${requests.length} requests)`,
    ...(secretRefs.size > 0 ? { secretRefs: Array.from(secretRefs).sort() } : {}),
    ...(folders.length > 0 ? { folders } : {}),
    requests
  };
}

export function importThunderClientEnvironment(rawJson: unknown): {
  environment: ReqMcpEnvironment;
  strippedSecrets: Record<string, string>;
} {
  if (!isRecord(rawJson)) {
    throw new Error("Invalid Thunder Client environment JSON");
  }
  const name =
    typeof rawJson.environmentName === "string" && rawJson.environmentName.trim()
      ? rawJson.environmentName.trim()
      : typeof rawJson.name === "string" && rawJson.name.trim()
        ? rawJson.name.trim()
        : "thunder-env";

  const rawVars: Record<string, string> = {};
  const dataList = Array.isArray(rawJson.data)
    ? rawJson.data
    : Array.isArray(rawJson.values)
      ? rawJson.values
      : [];

  for (const entry of dataList) {
    if (!isRecord(entry)) continue;
    const key = typeof entry.name === "string" ? entry.name : typeof entry.key === "string" ? entry.key : "";
    const val = typeof entry.value === "string" ? entry.value : String(entry.value ?? "");
    if (key) {
      rawVars[key] = val;
    }
  }

  return sanitizeEnvironmentForGit(
    slugify(name, "imported-env"),
    rawVars,
    [],
    `Imported from Thunder Client environment "${name}"`
  );
}

function parsePostmanAuth(rawAuth: unknown, secretRefs: Set<string>, prefix: string): ReqMcpAuth {
  if (!isRecord(rawAuth) || typeof rawAuth.type !== "string") {
    return { type: "none" };
  }
  const type = rawAuth.type.toLowerCase();
  const getKv = (list: unknown, targetKey: string): string => {
    if (!Array.isArray(list)) return "";
    for (const item of list) {
      if (isRecord(item) && item.key === targetKey && typeof item.value === "string") {
        return item.value;
      }
    }
    return "";
  };

  if (type === "bearer") {
    const token = getKv(rawAuth.bearer, "token");
    return sanitizeAuth({ type: "bearer", token }, secretRefs, prefix);
  }
  if (type === "basic") {
    return sanitizeAuth(
      {
        type: "basic",
        username: getKv(rawAuth.basic, "username"),
        password: getKv(rawAuth.basic, "password")
      },
      secretRefs,
      prefix
    );
  }
  if (type === "apikey") {
    const key = getKv(rawAuth.apikey, "key") || "X-API-Key";
    const value = getKv(rawAuth.apikey, "value");
    const loc = getKv(rawAuth.apikey, "in") === "query" ? "query" : "header";
    return sanitizeAuth({ type: "apikey", key, value, in: loc }, secretRefs, prefix);
  }
  return { type: "none" };
}

function parsePostmanUrl(rawUrl: unknown): { url: string; queryParams: Record<string, string> } {
  const queryParams: Record<string, string> = {};
  if (typeof rawUrl === "string") {
    return { url: rawUrl, queryParams };
  }
  if (!isRecord(rawUrl)) {
    return { url: "", queryParams };
  }

  if (Array.isArray(rawUrl.query)) {
    for (const q of rawUrl.query) {
      if (isRecord(q) && q.disabled !== true && typeof q.key === "string" && q.key) {
        queryParams[q.key] = typeof q.value === "string" ? q.value : "";
      }
    }
  }

  if (typeof rawUrl.raw === "string" && rawUrl.raw.trim()) {
    // Strip query string from raw URL if we already extracted structured queryParams so we don't duplicate
    const basePart =
      Object.keys(queryParams).length > 0 ? rawUrl.raw.split("?")[0] : rawUrl.raw;
    return { url: basePart, queryParams };
  }

  const protocol = typeof rawUrl.protocol === "string" ? `${rawUrl.protocol}://` : "";
  const host = Array.isArray(rawUrl.host)
    ? rawUrl.host.join(".")
    : typeof rawUrl.host === "string"
      ? rawUrl.host
      : "";
  const pathStr = Array.isArray(rawUrl.path)
    ? `/${rawUrl.path.join("/")}`
    : typeof rawUrl.path === "string"
      ? rawUrl.path
      : "";
  return { url: `${protocol}${host}${pathStr}`, queryParams };
}

export function importPostmanCollectionV21(rawJson: unknown): ReqMcpCollection {
  if (!isRecord(rawJson) || !isRecord(rawJson.info)) {
    throw new Error("Invalid Postman Collection v2.1 JSON: missing 'info'");
  }
  const name =
    typeof rawJson.info.name === "string" && rawJson.info.name.trim()
      ? rawJson.info.name.trim()
      : "Postman Imported Collection";
  const description =
    typeof rawJson.info.description === "string"
      ? rawJson.info.description
      : `Imported from Postman Collection v2.1`;

  const variables: Record<string, string> = {};
  const secretRefs = new Set<string>();

  if (Array.isArray(rawJson.variable)) {
    for (const v of rawJson.variable) {
      if (!isRecord(v) || typeof v.key !== "string" || !v.key) continue;
      const val = typeof v.value === "string" ? v.value : String(v.value ?? "");
      if (isLikelySecretKey(v.key) || isLikelySecretValue(val)) {
        secretRefs.add(v.key);
      } else {
        variables[v.key] = val;
      }
    }
  }

  const rootAuth = parsePostmanAuth(rawJson.auth, secretRefs, "COLLECTION");
  const folders: ReqMcpFolder[] = [];
  const requests: ReqMcpRequest[] = [];
  let seq = 0;

  const walkItems = (
    items: unknown[],
    folderPath: string | undefined,
    parentFolderId: string | undefined,
    inheritedAuth: ReqMcpAuth
  ): void => {
    for (const item of items) {
      if (!isRecord(item)) continue;
      const itemName = typeof item.name === "string" && item.name.trim() ? item.name.trim() : `Item ${++seq}`;

      // Folder node
      if (Array.isArray(item.item)) {
        const folderId = slugify(`${folderPath ? `${folderPath}-` : ""}${itemName}`, `folder-${++seq}`);
        const fullFolder = folderPath ? `${folderPath}/${itemName}` : itemName;
        folders.push({
          id: folderId,
          name: itemName,
          ...(parentFolderId ? { parentId: parentFolderId } : {})
        });
        const folderAuth = item.auth
          ? parsePostmanAuth(item.auth, secretRefs, slugify(itemName, "FOLDER").toUpperCase())
          : inheritedAuth;
        walkItems(item.item, fullFolder, folderId, folderAuth);
        continue;
      }

      if (!isRecord(item.request)) continue;
      seq += 1;
      const reqObj = item.request;
      const envPrefix = slugify(itemName, `REQ_${seq}`).toUpperCase().replace(/-/g, "_");
      const { url, queryParams } = parsePostmanUrl(reqObj.url);

      const headers: Record<string, string> = {};
      if (Array.isArray(reqObj.header)) {
        for (const h of reqObj.header) {
          if (!isRecord(h) || h.disabled === true || typeof h.key !== "string" || !h.key) continue;
          const val = typeof h.value === "string" ? h.value : "";
          headers[h.key] =
            isLikelySecretKey(h.key) && val && !val.includes("{{")
              ? (() => {
                  const ref = `${envPrefix}_${h.key.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;
                  secretRefs.add(ref);
                  return `{{${ref}}}`;
                })()
              : sanitizeSecretLiteral(val, `${envPrefix}_HEADER_SECRET`, secretRefs);
        }
      }

      const auth = reqObj.auth
        ? parsePostmanAuth(reqObj.auth, secretRefs, envPrefix)
        : inheritedAuth;

      let kind: "http" | "graphql" = "http";
      let body: ReqMcpBody = { mode: "none" };
      if (isRecord(reqObj.body)) {
        const mode = typeof reqObj.body.mode === "string" ? reqObj.body.mode : "";
        if (mode === "graphql" && isRecord(reqObj.body.graphql)) {
          kind = "graphql";
          const query = typeof reqObj.body.graphql.query === "string" ? reqObj.body.graphql.query : "";
          let parsedVars: Record<string, unknown> | undefined;
          if (
            typeof reqObj.body.graphql.variables === "string" &&
            reqObj.body.graphql.variables.trim()
          ) {
            try {
              parsedVars = JSON.parse(reqObj.body.graphql.variables) as Record<string, unknown>;
            } catch {
              parsedVars = undefined;
            }
          }
          body = { mode: "graphql", query, ...(parsedVars ? { variables: parsedVars } : {}) };
        } else if (mode === "raw" && typeof reqObj.body.raw === "string") {
          const lang =
            isRecord(reqObj.body.options) &&
            isRecord(reqObj.body.options.raw) &&
            typeof reqObj.body.options.raw.language === "string"
              ? reqObj.body.options.raw.language
              : "";
          if (lang === "json" || reqObj.body.raw.trim().startsWith("{") || reqObj.body.raw.trim().startsWith("[")) {
            try {
              body = { mode: "json", content: JSON.parse(reqObj.body.raw) };
            } catch {
              body = { mode: "raw", content: reqObj.body.raw, contentType: "application/json" };
            }
          } else {
            body = { mode: "raw", content: reqObj.body.raw, contentType: "text/plain" };
          }
        } else if (mode === "urlencoded" && Array.isArray(reqObj.body.urlencoded)) {
          const fields: Record<string, string> = {};
          for (const field of reqObj.body.urlencoded) {
            if (isRecord(field) && field.disabled !== true && typeof field.key === "string") {
              fields[field.key] = typeof field.value === "string" ? field.value : "";
            }
          }
          body = { mode: "form-urlencoded", fields };
        }
      }

      requests.push({
        id: `${slugify(itemName, "req")}-${seq}`,
        name: itemName,
        ...(folderPath ? { folder: folderPath } : {}),
        kind,
        method: normalizeMethod(reqObj.method),
        url,
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
        ...(Object.keys(queryParams).length > 0 ? { queryParams } : {}),
        ...(auth.type !== "none" ? { auth } : {}),
        ...(body.mode !== "none" ? { body } : {})
      });
    }
  };

  if (Array.isArray(rawJson.item)) {
    walkItems(rawJson.item, undefined, undefined, rootAuth);
  }

  return {
    schemaVersion: "1.0",
    id:
      typeof rawJson.info._postman_id === "string" && rawJson.info._postman_id.trim()
        ? slugify(rawJson.info._postman_id.trim(), slugify(name, "postman-collection"))
        : slugify(name, "postman-collection"),
    name,
    description,
    ...(Object.keys(variables).length > 0 ? { variables } : {}),
    ...(secretRefs.size > 0 ? { secretRefs: Array.from(secretRefs).sort() } : {}),
    ...(folders.length > 0 ? { folders } : {}),
    requests
  };
}

export function importOpenApiSpecToCollection(rawSpec: unknown): ReqMcpCollection {
  if (!isRecord(rawSpec) || !isRecord(rawSpec.paths)) {
    throw new Error("Invalid OpenAPI 3.x spec: missing 'paths'");
  }
  const info = isRecord(rawSpec.info) ? rawSpec.info : {};
  const title = typeof info.title === "string" && info.title.trim() ? info.title.trim() : "OpenAPI Collection";
  const servers = Array.isArray(rawSpec.servers) ? rawSpec.servers : [];
  const firstServer = isRecord(servers[0]) && typeof servers[0].url === "string" ? servers[0].url : "{{BASE_URL}}";

  const requests: ReqMcpRequest[] = [];
  let idx = 0;

  for (const [apiPath, pathItem] of Object.entries(rawSpec.paths)) {
    if (!isRecord(pathItem)) continue;
    for (const method of ["get", "post", "put", "patch", "delete"] as const) {
      const op = pathItem[method];
      if (!isRecord(op)) continue;
      idx += 1;
      const summary =
        typeof op.summary === "string" && op.summary.trim()
          ? op.summary.trim()
          : `${method.toUpperCase()} ${apiPath}`;
      const tags = Array.isArray(op.tags) && typeof op.tags[0] === "string" ? op.tags[0] : undefined;

      requests.push({
        id:
          typeof op.operationId === "string" && op.operationId.trim()
            ? op.operationId.trim()
            : `op-${idx}`,
        name: summary,
        ...(tags ? { folder: tags } : {}),
        kind: "http",
        method: method.toUpperCase() as HttpMethod,
        url: apiPath,
        assertions: [{ type: "status", min: 200, max: 299 }]
      });
    }
  }

  return {
    schemaVersion: "1.0",
    id: slugify(title, "openapi-collection"),
    name: title,
    baseUrl: firstServer,
    description: `Generated from OpenAPI ${String(rawSpec.openapi ?? "3.x")}`,
    requests
  };
}
