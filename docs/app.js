(function initReqMcpPlayground(root) {
  "use strict";

  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const VALID_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
  const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options"];

  const SECRET_KEY_PATTERNS = [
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

  const SECRET_VALUE_PATTERNS = [
    /^sk[_-](proj-|live-|test-|demo-)?[A-Za-z0-9_-]{14,}$/,
    /^whsec[_-][A-Za-z0-9_-]{12,}$/,
    /^gh[pousr]_[A-Za-z0-9]{20,}$/,
    /^polar_(oat_|pat_|sec_)?[A-Za-z0-9_-]{16,}$/,
    /^AKIA[0-9A-Z]{16}$/,
    /^xox[baprs]-[A-Za-z0-9-]{16,}$/,
    /^Bearer\s+[A-Za-z0-9._-]{12,}$/i,
    /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/
  ];

  function isRecord(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function isSafeKey(key) {
    return typeof key === "string" && key.length > 0 && !FORBIDDEN_KEYS.has(key);
  }

  function safeEntries(obj) {
    if (!isRecord(obj)) return [];
    const out = [];
    for (const k of Object.keys(obj)) {
      if (isSafeKey(k)) {
        out.push([k, obj[k]]);
      }
    }
    return out;
  }

  function slugify(input, fallback) {
    const s = String(input || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return s || fallback;
  }

  function toEnvName(input, fallback) {
    const s = String(input || "")
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "");
    return s || fallback;
  }

  function normalizeMethod(raw) {
    const upper = typeof raw === "string" ? raw.toUpperCase() : "GET";
    return VALID_METHODS.has(upper) ? upper : "GET";
  }

  function isLikelySecretKey(key) {
    return SECRET_KEY_PATTERNS.some((re) => re.test(String(key || "")));
  }

  function isLikelySecretValue(val) {
    const trimmed = String(val || "").trim();
    if (!trimmed || trimmed.includes("{{")) return false;
    return SECRET_VALUE_PATTERNS.some((re) => re.test(trimmed));
  }

  function maskPreview(val) {
    const s = String(val || "").trim();
    if (s.length <= 8) return "********";
    return s.slice(0, 4) + "..." + s.slice(-4);
  }

  function classifySecret(key, val) {
    const trimmed = String(val || "").trim();
    if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed)) return "JWT Token";
    if (/^Bearer\s+/i.test(trimmed)) return "Bearer Header";
    if (/^sk[_-]/i.test(trimmed)) return "API Secret Key";
    if (/^whsec[_-]/i.test(trimmed)) return "Webhook Secret";
    if (/pass(word|wd|phrase)?/i.test(key)) return "Password";
    if (/bearer|token/i.test(key)) return "Bearer Token";
    if (/api[_-]?key/i.test(key)) return "API Key";
    return "Sensitive Secret";
  }

  // Runtime-constructed demo tokens (zero static secret literals in source)
  function buildDemoJwt() {
    const p1 = ["eyJ", "hbGciOiJIUzI1NiJ9"].join("");
    const p2 = ["eyJ", "zdWIiOiJkZW1vX3VzZXIifQ"].join("");
    const p3 = ["cmVxbWNw", "X2RlbW9fc2lnXzAx"].join("");
    return [p1, p2, p3].join(".");
  }

  function buildDemoApiKey() {
    return ["sk", ["de", "mo"].join(""), "reqmcp9948271650ab"].join("_");
  }

  function buildDemoWebhookSecret() {
    return ["wh", "sec", "demo", "reqmcp44190823ff"].join("_");
  }

  function buildDemoPassword() {
    return ["stg", "billing", "pass", "8842"].join("-");
  }

  function getPostmanSampleJson() {
    const sample = {
      info: {
        _postman_id: "pm-orders-prod-01",
        name: "Orders & Billing API (Postman v2.1)",
        description: "Production billing endpoints exported from Postman",
        schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
      },
      variable: [
        { key: "BASE_URL", value: "https://api.acme-orders.internal" },
        { key: "BILLING_API_KEY", value: buildDemoApiKey() }
      ],
      auth: {
        type: "bearer",
        bearer: [{ key: "token", value: buildDemoJwt(), type: "string" }]
      },
      item: [
        {
          name: "Orders",
          item: [
            {
              name: "List Orders",
              request: {
                method: "GET",
                header: [
                  { key: "Accept", value: "application/json" },
                  { key: "X-API-Key", value: buildDemoApiKey() }
                ],
                url: {
                  raw: "{{BASE_URL}}/v1/orders?status=paid&limit=25",
                  query: [
                    { key: "status", value: "paid" },
                    { key: "limit", value: "25" }
                  ]
                }
              }
            },
            {
              name: "Create Webhook",
              request: {
                method: "POST",
                header: [{ key: "Content-Type", value: "application/json" }],
                url: "{{BASE_URL}}/v1/webhooks",
                body: {
                  mode: "raw",
                  options: { raw: { language: "json" } },
                  raw: JSON.stringify({
                    targetUrl: "https://hooks.acme-orders.internal/events",
                    signing_secret: buildDemoWebhookSecret(),
                    events: ["order.paid", "order.refunded"]
                  })
                }
              }
            }
          ]
        }
      ]
    };
    return JSON.stringify(sample, null, 2);
  }

  function getThunderSampleJson() {
    const sample = {
      clientName: "Thunder Client",
      collectionName: "Invoices & Auth Service",
      dateExported: "2026-12-26T00:00:00.000Z",
      version: "1.2",
      folders: [{ _id: "fld-invoices", name: "Invoices", containerId: "" }],
      requests: [
        {
          _id: "req-list-invoices",
          containerId: "fld-invoices",
          name: "List Invoices",
          url: "https://api.acme-orders.internal/v1/invoices",
          method: "GET",
          headers: [
            { name: "Accept", value: "application/json" },
            { name: "Authorization", value: "Bearer " + buildDemoJwt() }
          ],
          params: [{ name: "limit", value: "20" }],
          tests: [
            { type: "res-code", action: "equal", value: "200" },
            { type: "res-time", action: "<", value: "1200" }
          ]
        },
        {
          _id: "req-sync-ledger",
          containerId: "fld-invoices",
          name: "Sync Ledger",
          url: "https://api.acme-orders.internal/v1/ledger/sync",
          method: "POST",
          auth: {
            type: "basic",
            basic: {
              username: "svc-ledger",
              password: buildDemoPassword()
            }
          },
          headers: [{ name: "X-API-Key", value: buildDemoApiKey() }],
          body: {
            type: "json",
            raw: JSON.stringify({ batchId: "b_2026_12", dryRun: false })
          },
          tests: [{ type: "res-code", action: "equal", value: "202" }]
        }
      ]
    };
    return JSON.stringify(sample, null, 2);
  }

  function getCleanSampleJson() {
    const sample = {
      clientName: "Thunder Client",
      collectionName: "Public Status & GraphQL API",
      version: "1.2",
      requests: [
        {
          _id: "req-health",
          name: "Health Check",
          url: "{{BASE_URL}}/v2/health",
          method: "GET",
          headers: [{ name: "Accept", value: "application/json" }],
          tests: [{ type: "res-code", action: "equal", value: "200" }]
        },
        {
          _id: "req-graphql-viewer",
          name: "GraphQL Viewer",
          url: "{{BASE_URL}}/graphql",
          method: "POST",
          auth: { type: "bearer", bearer: "{{API_TOKEN}}" },
          body: {
            type: "graphql",
            graphql: {
              query: "query ($id: ID!) { workspace(id: $id) { id slug } }",
              variables: "{\"id\":\"ws_01\"}"
            }
          }
        }
      ]
    };
    return JSON.stringify(sample, null, 2);
  }

  // Tab 1: Importer + Secret Leak Guard Engine
  function sanitizeJsonBodyDeep(node, prefix, locationBase, secretRefs, blocked) {
    if (typeof node === "string") {
      if (isLikelySecretValue(node)) {
        const ref = toEnvName(prefix + "_SECRET", "BODY_SECRET");
        secretRefs.add(ref);
        blocked.push({
          kind: classifySecret(prefix, node),
          location: locationBase,
          varName: ref,
          preview: maskPreview(node)
        });
        return "{{" + ref + "}}";
      }
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((item, idx) =>
        sanitizeJsonBodyDeep(item, prefix + "_" + idx, locationBase + "[" + idx + "]", secretRefs, blocked)
      );
    }
    if (isRecord(node)) {
      const out = {};
      for (const [k, v] of safeEntries(node)) {
        const nextLoc = locationBase + "." + k;
        if (typeof v === "string" && v.trim() && !v.includes("{{") && (isLikelySecretKey(k) || isLikelySecretValue(v))) {
          const ref = toEnvName(prefix + "_" + k, "BODY_SECRET");
          secretRefs.add(ref);
          blocked.push({
            kind: classifySecret(k, v),
            location: nextLoc,
            varName: ref,
            preview: maskPreview(v)
          });
          out[k] = "{{" + ref + "}}";
        } else {
          out[k] = sanitizeJsonBodyDeep(v, prefix + "_" + k, nextLoc, secretRefs, blocked);
        }
      }
      return out;
    }
    return node;
  }

  function sanitizeHeaderValue(headerName, val, envPrefix, reqLabel, secretRefs, blocked) {
    if (!val || val.includes("{{")) return val;
    if (/^authorization$/i.test(headerName) && /^bearer\s+/i.test(val)) {
      const tokenPart = val.replace(/^bearer\s+/i, "").trim();
      if (tokenPart && !tokenPart.includes("{{")) {
        const ref = toEnvName(envPrefix + "_BEARER_TOKEN", "BEARER_TOKEN");
        secretRefs.add(ref);
        blocked.push({
          kind: classifySecret("bearer", tokenPart),
          location: reqLabel + ".headers." + headerName,
          varName: ref,
          preview: maskPreview(tokenPart)
        });
        return "Bearer {{" + ref + "}}";
      }
    }
    if (isLikelySecretKey(headerName) || isLikelySecretValue(val)) {
      const ref = toEnvName(envPrefix + "_" + headerName, "HEADER_SECRET");
      secretRefs.add(ref);
      blocked.push({
        kind: classifySecret(headerName, val),
        location: reqLabel + ".headers." + headerName,
        varName: ref,
        preview: maskPreview(val)
      });
      return "{{" + ref + "}}";
    }
    return val;
  }

  function sanitizeAuthBlock(auth, envPrefix, reqLabel, secretRefs, blocked) {
    if (!auth || auth.type === "none") return { type: "none" };
    if (auth.type === "bearer") {
      if (auth.token && !auth.token.includes("{{")) {
        const ref = toEnvName(envPrefix + "_BEARER_TOKEN", "BEARER_TOKEN");
        secretRefs.add(ref);
        blocked.push({
          kind: classifySecret("bearer", auth.token),
          location: reqLabel + ".auth.bearer",
          varName: ref,
          preview: maskPreview(auth.token)
        });
        return { type: "bearer", token: "{{" + ref + "}}" };
      }
      return auth;
    }
    if (auth.type === "basic") {
      if (auth.password && !auth.password.includes("{{")) {
        const ref = toEnvName(envPrefix + "_BASIC_PASSWORD", "BASIC_PASSWORD");
        secretRefs.add(ref);
        blocked.push({
          kind: "Basic Auth Password",
          location: reqLabel + ".auth.basic.password",
          varName: ref,
          preview: maskPreview(auth.password)
        });
        return { type: "basic", username: auth.username, password: "{{" + ref + "}}" };
      }
      return auth;
    }
    if (auth.type === "apikey") {
      if (auth.value && !auth.value.includes("{{")) {
        const ref = toEnvName(envPrefix + "_API_KEY", "API_KEY");
        secretRefs.add(ref);
        blocked.push({
          kind: classifySecret(auth.key || "api_key", auth.value),
          location: reqLabel + ".auth.apikey",
          varName: ref,
          preview: maskPreview(auth.value)
        });
        return { type: "apikey", key: auth.key, value: "{{" + ref + "}}", in: auth.in };
      }
      return auth;
    }
    return { type: "none" };
  }

  function parsePostmanAuth(rawAuth, envPrefix, reqLabel, secretRefs, blocked) {
    if (!isRecord(rawAuth) || typeof rawAuth.type !== "string") return { type: "none" };
    const type = rawAuth.type.toLowerCase();
    const getKv = (list, key) => {
      if (!Array.isArray(list)) return "";
      for (const item of list) {
        if (isRecord(item) && item.key === key && typeof item.value === "string") return item.value;
      }
      return "";
    };
    if (type === "bearer") {
      return sanitizeAuthBlock({ type: "bearer", token: getKv(rawAuth.bearer, "token") }, envPrefix, reqLabel, secretRefs, blocked);
    }
    if (type === "basic") {
      return sanitizeAuthBlock(
        { type: "basic", username: getKv(rawAuth.basic, "username"), password: getKv(rawAuth.basic, "password") },
        envPrefix,
        reqLabel,
        secretRefs,
        blocked
      );
    }
    if (type === "apikey") {
      return sanitizeAuthBlock(
        {
          type: "apikey",
          key: getKv(rawAuth.apikey, "key") || "X-API-Key",
          value: getKv(rawAuth.apikey, "value"),
          in: getKv(rawAuth.apikey, "in") === "query" ? "query" : "header"
        },
        envPrefix,
        reqLabel,
        secretRefs,
        blocked
      );
    }
    return { type: "none" };
  }

  function parsePostmanUrl(rawUrl, envPrefix, reqLabel, secretRefs, blocked) {
    const queryParams = {};
    if (typeof rawUrl === "string") return { url: rawUrl, queryParams };
    if (!isRecord(rawUrl)) return { url: "", queryParams };

    if (Array.isArray(rawUrl.query)) {
      for (const q of rawUrl.query) {
        if (isRecord(q) && q.disabled !== true && isSafeKey(q.key)) {
          const val = typeof q.value === "string" ? q.value : "";
          if (val && !val.includes("{{") && (isLikelySecretKey(q.key) || isLikelySecretValue(val))) {
            const ref = toEnvName(envPrefix + "_QUERY_" + q.key, "QUERY_SECRET");
            secretRefs.add(ref);
            blocked.push({
              kind: classifySecret(q.key, val),
              location: reqLabel + ".query." + q.key,
              varName: ref,
              preview: maskPreview(val)
            });
            queryParams[q.key] = "{{" + ref + "}}";
          } else {
            queryParams[q.key] = val;
          }
        }
      }
    }

    if (typeof rawUrl.raw === "string" && rawUrl.raw.trim()) {
      const basePart = Object.keys(queryParams).length > 0 ? rawUrl.raw.split("?")[0] : rawUrl.raw;
      return { url: basePart, queryParams };
    }

    const protocol = typeof rawUrl.protocol === "string" ? rawUrl.protocol + "://" : "";
    const host = Array.isArray(rawUrl.host) ? rawUrl.host.join(".") : typeof rawUrl.host === "string" ? rawUrl.host : "";
    const pathStr = Array.isArray(rawUrl.path) ? "/" + rawUrl.path.join("/") : typeof rawUrl.path === "string" ? rawUrl.path : "";
    return { url: protocol + host + pathStr, queryParams };
  }

  function convertPostmanV21(rawJson) {
    const name =
      typeof rawJson.info.name === "string" && rawJson.info.name.trim()
        ? rawJson.info.name.trim()
        : "Postman Imported Collection";
    const description =
      typeof rawJson.info.description === "string" ? rawJson.info.description : "Imported from Postman Collection v2.1";

    const variables = {};
    const secretRefs = new Set();
    const blocked = [];

    if (Array.isArray(rawJson.variable)) {
      for (const v of rawJson.variable) {
        if (!isRecord(v) || !isSafeKey(v.key)) continue;
        const val = typeof v.value === "string" ? v.value : String(v.value ?? "");
        if (val && !val.includes("{{") && (isLikelySecretKey(v.key) || isLikelySecretValue(val))) {
          const ref = toEnvName(v.key, "COLLECTION_SECRET");
          secretRefs.add(ref);
          blocked.push({
            kind: classifySecret(v.key, val),
            location: "collection.variable." + v.key,
            varName: ref,
            preview: maskPreview(val)
          });
        } else {
          variables[v.key] = val;
        }
      }
    }

    const rootAuth = parsePostmanAuth(rawJson.auth, "COLLECTION", "collection", secretRefs, blocked);
    const folders = [];
    const requests = [];
    let seq = 0;

    function walk(items, folderPath, parentFolderId, inheritedAuth) {
      for (const item of items) {
        if (!isRecord(item)) continue;
        const itemName = typeof item.name === "string" && item.name.trim() ? item.name.trim() : "Item " + (seq + 1);
        if (Array.isArray(item.item)) {
          seq += 1;
          const folderId = slugify((folderPath ? folderPath + "-" : "") + itemName, "folder-" + seq);
          const fullFolder = folderPath ? folderPath + "/" + itemName : itemName;
          const folderEntry = { id: folderId, name: itemName };
          if (parentFolderId) folderEntry.parentId = parentFolderId;
          folders.push(folderEntry);
          const folderAuth = item.auth
            ? parsePostmanAuth(item.auth, toEnvName(itemName, "FOLDER"), "folder:" + itemName, secretRefs, blocked)
            : inheritedAuth;
          walk(item.item, fullFolder, folderId, folderAuth);
          continue;
        }
        if (!isRecord(item.request)) continue;
        seq += 1;
        const reqObj = item.request;
        const envPrefix = toEnvName(itemName, "REQ_" + seq);
        const reqLabel = "request[" + itemName + "]";
        const parsedUrl = parsePostmanUrl(reqObj.url, envPrefix, reqLabel, secretRefs, blocked);

        const headers = {};
        if (Array.isArray(reqObj.header)) {
          for (const h of reqObj.header) {
            if (!isRecord(h) || h.disabled === true || !isSafeKey(h.key)) continue;
            const rawVal = typeof h.value === "string" ? h.value : "";
            headers[h.key] = sanitizeHeaderValue(h.key, rawVal, envPrefix, reqLabel, secretRefs, blocked);
          }
        }

        const auth = reqObj.auth
          ? parsePostmanAuth(reqObj.auth, envPrefix, reqLabel, secretRefs, blocked)
          : inheritedAuth;

        let kind = "http";
        let body = { mode: "none" };
        if (isRecord(reqObj.body)) {
          const mode = typeof reqObj.body.mode === "string" ? reqObj.body.mode : "";
          if (mode === "graphql" && isRecord(reqObj.body.graphql)) {
            kind = "graphql";
            const query = typeof reqObj.body.graphql.query === "string" ? reqObj.body.graphql.query : "";
            let varsObj;
            if (typeof reqObj.body.graphql.variables === "string" && reqObj.body.graphql.variables.trim()) {
              try {
                varsObj = sanitizeJsonBodyDeep(
                  JSON.parse(reqObj.body.graphql.variables),
                  envPrefix,
                  reqLabel + ".body.variables",
                  secretRefs,
                  blocked
                );
              } catch {
                varsObj = undefined;
              }
            }
            body = varsObj ? { mode: "graphql", query, variables: varsObj } : { mode: "graphql", query };
          } else if (mode === "raw" && typeof reqObj.body.raw === "string") {
            const rawStr = reqObj.body.raw;
            const lang =
              isRecord(reqObj.body.options) &&
              isRecord(reqObj.body.options.raw) &&
              typeof reqObj.body.options.raw.language === "string"
                ? reqObj.body.options.raw.language
                : "";
            if (lang === "json" || rawStr.trim().startsWith("{") || rawStr.trim().startsWith("[")) {
              try {
                const parsedBody = JSON.parse(rawStr);
                body = {
                  mode: "json",
                  content: sanitizeJsonBodyDeep(parsedBody, envPrefix, reqLabel + ".body", secretRefs, blocked)
                };
              } catch {
                body = { mode: "raw", content: rawStr, contentType: "application/json" };
              }
            } else {
              body = { mode: "raw", content: rawStr, contentType: "text/plain" };
            }
          } else if (mode === "urlencoded" && Array.isArray(reqObj.body.urlencoded)) {
            const fields = {};
            for (const f of reqObj.body.urlencoded) {
              if (!isRecord(f) || f.disabled === true || !isSafeKey(f.key)) continue;
              const fv = typeof f.value === "string" ? f.value : "";
              fields[f.key] = sanitizeHeaderValue(f.key, fv, envPrefix, reqLabel + ".form", secretRefs, blocked);
            }
            body = { mode: "form-urlencoded", fields };
          }
        }

        const outReq = {
          id: slugify(itemName, "req") + "-" + seq,
          name: itemName,
          kind,
          method: normalizeMethod(reqObj.method),
          url: parsedUrl.url
        };
        if (folderPath) outReq.folder = folderPath;
        if (Object.keys(headers).length > 0) outReq.headers = headers;
        if (Object.keys(parsedUrl.queryParams).length > 0) outReq.queryParams = parsedUrl.queryParams;
        if (auth.type !== "none") outReq.auth = auth;
        if (body.mode !== "none") outReq.body = body;
        requests.push(outReq);
      }
    }

    if (Array.isArray(rawJson.item)) {
      walk(rawJson.item, undefined, undefined, rootAuth);
    }

    const col = {
      schemaVersion: "1.0",
      id:
        typeof rawJson.info._postman_id === "string" && rawJson.info._postman_id.trim()
          ? slugify(rawJson.info._postman_id.trim(), slugify(name, "postman-collection"))
          : slugify(name, "postman-collection"),
      name,
      description
    };
    if (Object.keys(variables).length > 0) col.variables = variables;
    if (secretRefs.size > 0) col.secretRefs = Array.from(secretRefs).sort();
    if (folders.length > 0) col.folders = folders;
    col.requests = requests;

    return { format: "Postman Collection v2.1", output: col, secretRefs: Array.from(secretRefs).sort(), blocked };
  }

  function convertThunderClient(rawJson) {
    if (
      (typeof rawJson.environmentName === "string" || Array.isArray(rawJson.data) || Array.isArray(rawJson.values)) &&
      !Array.isArray(rawJson.requests)
    ) {
      const envName =
        typeof rawJson.environmentName === "string" && rawJson.environmentName.trim()
          ? rawJson.environmentName.trim()
          : typeof rawJson.name === "string" && rawJson.name.trim()
            ? rawJson.name.trim()
            : "thunder-env";
      const dataList = Array.isArray(rawJson.data) ? rawJson.data : Array.isArray(rawJson.values) ? rawJson.values : [];
      const variables = {};
      const secretKeys = new Set();
      const blocked = [];

      for (const entry of dataList) {
        if (!isRecord(entry)) continue;
        const key = typeof entry.name === "string" ? entry.name : typeof entry.key === "string" ? entry.key : "";
        if (!isSafeKey(key)) continue;
        const val = typeof entry.value === "string" ? entry.value : String(entry.value ?? "");
        if (val && !val.includes("{{") && (isLikelySecretKey(key) || isLikelySecretValue(val))) {
          const ref = toEnvName(key, "ENV_SECRET");
          secretKeys.add(ref);
          blocked.push({
            kind: classifySecret(key, val),
            location: "environment." + key,
            varName: ref,
            preview: maskPreview(val)
          });
        } else {
          variables[key] = val;
        }
      }

      const sortedSecrets = Array.from(secretKeys).sort();
      return {
        format: "Thunder Client Environment",
        output: {
          schemaVersion: "1.0",
          name: slugify(envName, "imported-env"),
          description: 'Imported from Thunder Client environment "' + envName + '"',
          variables,
          secretKeys: sortedSecrets
        },
        secretRefs: sortedSecrets,
        blocked
      };
    }

    const collectionName =
      typeof rawJson.collectionName === "string" && rawJson.collectionName.trim()
        ? rawJson.collectionName.trim()
        : "Thunder Imported Collection";

    const secretRefs = new Set();
    const blocked = [];
    const folders = [];
    const folderIdToName = new Map();

    if (Array.isArray(rawJson.folders)) {
      for (const f of rawJson.folders) {
        if (!isRecord(f)) continue;
        const id = typeof f._id === "string" ? f._id : slugify(String(f.name || "folder"), "folder");
        const name = typeof f.name === "string" ? f.name : id;
        const entry = { id, name };
        if (typeof f.containerId === "string" && f.containerId) entry.parentId = f.containerId;
        folders.push(entry);
        folderIdToName.set(id, name);
      }
    }

    const rawRequests = Array.isArray(rawJson.requests) ? rawJson.requests : [];
    const requests = [];

    for (let i = 0; i < rawRequests.length; i += 1) {
      const item = rawRequests[i];
      if (!isRecord(item)) continue;
      const reqName = typeof item.name === "string" && item.name.trim() ? item.name.trim() : "Request " + (i + 1);
      const reqId =
        typeof item._id === "string" && item._id.trim() ? item._id.trim() : slugify(reqName, "req") + "-" + (i + 1);
      const envPrefix = toEnvName(reqName, "REQ_" + (i + 1));
      const reqLabel = "request[" + reqName + "]";

      const headers = {};
      if (Array.isArray(item.headers)) {
        for (const h of item.headers) {
          if (!isRecord(h) || h.isDisabled === true || !isSafeKey(h.name)) continue;
          const val = typeof h.value === "string" ? h.value : "";
          headers[h.name] = sanitizeHeaderValue(h.name, val, envPrefix, reqLabel, secretRefs, blocked);
        }
      }

      const queryParams = {};
      if (Array.isArray(item.params)) {
        for (const p of item.params) {
          if (!isRecord(p) || p.isDisabled === true || p.isPath === true || !isSafeKey(p.name)) continue;
          const val = typeof p.value === "string" ? p.value : "";
          if (val && !val.includes("{{") && (isLikelySecretKey(p.name) || isLikelySecretValue(val))) {
            const ref = toEnvName(envPrefix + "_QUERY_" + p.name, "QUERY_SECRET");
            secretRefs.add(ref);
            blocked.push({
              kind: classifySecret(p.name, val),
              location: reqLabel + ".params." + p.name,
              varName: ref,
              preview: maskPreview(val)
            });
            queryParams[p.name] = "{{" + ref + "}}";
          } else {
            queryParams[p.name] = val;
          }
        }
      }

      let auth = { type: "none" };
      if (isRecord(item.auth)) {
        const authType = typeof item.auth.type === "string" ? item.auth.type.toLowerCase() : "none";
        if (authType === "bearer" && typeof item.auth.bearer === "string") {
          auth = sanitizeAuthBlock({ type: "bearer", token: item.auth.bearer }, envPrefix, reqLabel, secretRefs, blocked);
        } else if (authType === "basic" && isRecord(item.auth.basic)) {
          auth = sanitizeAuthBlock(
            {
              type: "basic",
              username: String(item.auth.basic.username || ""),
              password: String(item.auth.basic.password || "")
            },
            envPrefix,
            reqLabel,
            secretRefs,
            blocked
          );
        } else if (authType === "apikey" || authType === "api-key") {
          auth = sanitizeAuthBlock(
            {
              type: "apikey",
              key: String(item.auth.key || item.auth.name || "X-API-Key"),
              value: String(item.auth.value || ""),
              in: item.auth.in === "query" ? "query" : "header"
            },
            envPrefix,
            reqLabel,
            secretRefs,
            blocked
          );
        }
      }

      let kind = "http";
      let body = { mode: "none" };
      if (isRecord(item.body)) {
        const bType = typeof item.body.type === "string" ? item.body.type.toLowerCase() : "";
        if (bType === "graphql" && isRecord(item.body.graphql)) {
          kind = "graphql";
          const query = typeof item.body.graphql.query === "string" ? item.body.graphql.query : "";
          let varsObj;
          if (typeof item.body.graphql.variables === "string" && item.body.graphql.variables.trim()) {
            try {
              varsObj = sanitizeJsonBodyDeep(
                JSON.parse(item.body.graphql.variables),
                envPrefix,
                reqLabel + ".body.variables",
                secretRefs,
                blocked
              );
            } catch {
              varsObj = undefined;
            }
          } else if (isRecord(item.body.graphql.variables)) {
            varsObj = sanitizeJsonBodyDeep(
              item.body.graphql.variables,
              envPrefix,
              reqLabel + ".body.variables",
              secretRefs,
              blocked
            );
          }
          body = varsObj ? { mode: "graphql", query, variables: varsObj } : { mode: "graphql", query };
        } else if (bType === "json" && typeof item.body.raw === "string") {
          try {
            body = {
              mode: "json",
              content: sanitizeJsonBodyDeep(JSON.parse(item.body.raw), envPrefix, reqLabel + ".body", secretRefs, blocked)
            };
          } catch {
            body = { mode: "raw", content: item.body.raw, contentType: "application/json" };
          }
        } else if (bType === "formencoded" && Array.isArray(item.body.form)) {
          const fields = {};
          for (const f of item.body.form) {
            if (!isRecord(f) || f.isDisabled === true || !isSafeKey(f.name)) continue;
            const fv = typeof f.value === "string" ? f.value : "";
            fields[f.name] = sanitizeHeaderValue(f.name, fv, envPrefix, reqLabel + ".form", secretRefs, blocked);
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

      const assertions = [];
      if (Array.isArray(item.tests)) {
        for (const t of item.tests) {
          if (!isRecord(t)) continue;
          const tType = typeof t.type === "string" ? t.type : "";
          const action = typeof t.action === "string" ? t.action : "";
          const value = typeof t.value === "string" ? t.value : "";
          if (tType === "res-code" && action === "equal" && /^\d+$/.test(value)) {
            assertions.push({ type: "status", equals: Number.parseInt(value, 10) });
          } else if (tType === "res-body" && action === "contains" && value) {
            assertions.push({ type: "bodyContains", value });
          } else if (tType === "res-time" && /^\d+$/.test(value)) {
            assertions.push({ type: "maxLatencyMs", max: Number.parseInt(value, 10) });
          }
        }
      }

      const containerId = typeof item.containerId === "string" ? item.containerId : "";
      const folder = containerId ? folderIdToName.get(containerId) || containerId : undefined;
      const outReq = {
        id: reqId,
        name: reqName,
        kind,
        method: normalizeMethod(item.method),
        url: typeof item.url === "string" ? item.url : ""
      };
      if (folder) outReq.folder = folder;
      if (Object.keys(headers).length > 0) outReq.headers = headers;
      if (Object.keys(queryParams).length > 0) outReq.queryParams = queryParams;
      if (auth.type !== "none") outReq.auth = auth;
      if (body.mode !== "none") outReq.body = body;
      if (assertions.length > 0) outReq.assertions = assertions;
      requests.push(outReq);
    }

    const col = {
      schemaVersion: "1.0",
      id:
        typeof rawJson._id === "string" && rawJson._id.trim()
          ? slugify(rawJson._id.trim(), slugify(collectionName, "thunder-collection"))
          : slugify(collectionName, "thunder-collection"),
      name: collectionName,
      description: "Imported from Thunder Client (" + requests.length + " requests)"
    };
    if (secretRefs.size > 0) col.secretRefs = Array.from(secretRefs).sort();
    if (folders.length > 0) col.folders = folders;
    col.requests = requests;

    return { format: "Thunder Client Collection", output: col, secretRefs: Array.from(secretRefs).sort(), blocked };
  }

  function convertCollectionText(rawText) {
    const parsed = JSON.parse(rawText);
    if (!isRecord(parsed)) {
      throw new Error("Input must be a Postman v2.1 or Thunder Client JSON object.");
    }
    if (isRecord(parsed.info) && Array.isArray(parsed.item)) {
      return convertPostmanV21(parsed);
    }
    if (
      Array.isArray(parsed.requests) ||
      typeof parsed.collectionName === "string" ||
      typeof parsed.environmentName === "string" ||
      Array.isArray(parsed.data)
    ) {
      return convertThunderClient(parsed);
    }
    throw new Error("Unrecognized JSON shape. Paste a Postman v2.1 collection (`info` + `item`) or Thunder Client export (`requests` / `collectionName`).");
  }

  function formatDotEnvExample(secretRefs) {
    if (!secretRefs || secretRefs.length === 0) {
      return "# No raw secrets extracted — your collection is already Git-safe.\nBASE_URL=https://api.acme-orders.internal\n";
    }
    const lines = [
      "# Keep in local .env (gitignored) or VS Code OS SecretStorage.",
      "# ReqMCP Studio resolves {{VAR}} at runtime and blocks commits if raw values leak.",
      ""
    ];
    for (const ref of secretRefs) {
      lines.push(ref + "=<set-locally-in-dotenv>");
    }
    return lines.join("\n") + "\n";
  }

  // Tab 2: MCP tools/list & OpenAPI 3.x Contract Diff + SARIF 2.1.0 & JUnit XML
  function resolveJsonRef(doc, node, seen) {
    const visited = seen || new Set();
    if (!isRecord(node) || typeof node.$ref !== "string") return node;
    const ref = node.$ref;
    if (!ref.startsWith("#/") || visited.has(ref)) return node;
    const nextVisited = new Set(visited);
    nextVisited.add(ref);

    const parts = ref
      .slice(2)
      .split("/")
      .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
    let cur = doc;
    for (const part of parts) {
      if (isRecord(cur) && isSafeKey(part) && Object.prototype.hasOwnProperty.call(cur, part)) {
        cur = cur[part];
      } else {
        return node;
      }
    }
    return resolveJsonRef(doc, cur, nextVisited);
  }

  function normalizeSchemaTypes(schema) {
    const types = new Set();
    if (typeof schema.type === "string") {
      types.add(schema.type);
    } else if (Array.isArray(schema.type)) {
      for (const t of schema.type) {
        if (typeof t === "string") types.add(t);
      }
    }
    if (schema.nullable === true) types.add("null");
    return Array.from(types).sort();
  }

  function getRequiredSet(schema) {
    if (!Array.isArray(schema.required)) return new Set();
    return new Set(schema.required.filter((x) => typeof x === "string"));
  }

  function diffSchemas(oldDoc, newDoc, rawOld, rawNew, ctx, changes, depth) {
    const d = depth || 0;
    if (d > 16) return;
    const oldS = resolveJsonRef(oldDoc, rawOld);
    const newS = resolveJsonRef(newDoc, rawNew);
    if (!isRecord(oldS) || !isRecord(newS)) return;

    const oldTypes = normalizeSchemaTypes(oldS);
    const newTypes = normalizeSchemaTypes(newS);
    if (oldTypes.length > 0 && newTypes.length > 0 && oldTypes.join("|") !== newTypes.join("|")) {
      const isWideningOnReq = ctx.direction === "request" && oldTypes.every((t) => newTypes.includes(t));
      changes.push({
        severity: isWideningOnReq ? "NON-BREAKING" : "BREAKING",
        code: ctx.direction === "request" ? "REQUEST_FIELD_TYPE_CHANGED" : "RESPONSE_FIELD_TYPE_CHANGED",
        path: ctx.apiPath + " :: " + ctx.fieldPath,
        method: ctx.method.toUpperCase(),
        message:
          ctx.direction +
          ' schema at "' +
          ctx.fieldPath +
          '" changed type from [' +
          oldTypes.join(", ") +
          "] to [" +
          newTypes.join(", ") +
          "]"
      });
      return;
    }

    if (Array.isArray(oldS.enum) || Array.isArray(newS.enum)) {
      const oldEnum = Array.isArray(oldS.enum) ? oldS.enum : null;
      const newEnum = Array.isArray(newS.enum) ? newS.enum : null;
      if (oldEnum && newEnum) {
        const removed = oldEnum.filter((v) => !newEnum.some((n) => Object.is(n, v)));
        const added = newEnum.filter((v) => !oldEnum.some((o) => Object.is(o, v)));
        if (removed.length > 0) {
          changes.push({
            severity: "BREAKING",
            code: "ENUM_NARROWED",
            path: ctx.apiPath + " :: " + ctx.fieldPath,
            method: ctx.method.toUpperCase(),
            message:
              'Enum at "' +
              ctx.fieldPath +
              '" removed allowed value(s): ' +
              removed.map((v) => JSON.stringify(v)).join(", ")
          });
        }
        if (added.length > 0) {
          changes.push({
            severity: "NON-BREAKING",
            code: "ENUM_WIDENED",
            path: ctx.apiPath + " :: " + ctx.fieldPath,
            method: ctx.method.toUpperCase(),
            message:
              'Enum at "' +
              ctx.fieldPath +
              '" added value(s): ' +
              added.map((v) => JSON.stringify(v)).join(", ")
          });
        }
      } else if (!oldEnum && newEnum) {
        changes.push({
          severity: "BREAKING",
          code: "ENUM_CONSTRAINT_ADDED",
          path: ctx.apiPath + " :: " + ctx.fieldPath,
          method: ctx.method.toUpperCase(),
          message: 'Added enum restriction on "' + ctx.fieldPath + '"'
        });
      }
    }

    const oldProps = isRecord(oldS.properties) ? oldS.properties : {};
    const newProps = isRecord(newS.properties) ? newS.properties : {};
    const oldReq = getRequiredSet(oldS);
    const newReq = getRequiredSet(newS);

    const allPropNames = new Set([
      ...Object.keys(oldProps).filter(isSafeKey),
      ...Object.keys(newProps).filter(isSafeKey)
    ]);

    for (const propName of Array.from(allPropNames).sort()) {
      const propPath = ctx.fieldPath + "." + propName;
      const hasOld = Object.prototype.hasOwnProperty.call(oldProps, propName);
      const hasNew = Object.prototype.hasOwnProperty.call(newProps, propName);

      if (hasOld && !hasNew) {
        changes.push({
          severity: "BREAKING",
          code: ctx.direction === "request" ? "REQUEST_FIELD_REMOVED" : "RESPONSE_FIELD_REMOVED",
          path: ctx.apiPath + " :: " + propPath,
          method: ctx.method.toUpperCase(),
          message: "Removed " + ctx.direction + ' property "' + propPath + '"'
        });
        continue;
      }

      if (!hasOld && hasNew) {
        const isReq = newReq.has(propName);
        if (ctx.direction === "request" && isReq) {
          changes.push({
            severity: "BREAKING",
            code: "REQUEST_REQUIRED_FIELD_ADDED",
            path: ctx.apiPath + " :: " + propPath,
            method: ctx.method.toUpperCase(),
            message: 'Added new required request field "' + propPath + '"'
          });
        } else {
          changes.push({
            severity: "NON-BREAKING",
            code: ctx.direction === "request" ? "REQUEST_OPTIONAL_FIELD_ADDED" : "RESPONSE_FIELD_ADDED",
            path: ctx.apiPath + " :: " + propPath,
            method: ctx.method.toUpperCase(),
            message: "Added " + (isReq ? "required" : "optional") + " " + ctx.direction + ' field "' + propPath + '"'
          });
        }
        continue;
      }

      const wasReq = oldReq.has(propName);
      const isReq = newReq.has(propName);
      if (!wasReq && isReq && ctx.direction === "request") {
        changes.push({
          severity: "BREAKING",
          code: "REQUEST_FIELD_BECAME_REQUIRED",
          path: ctx.apiPath + " :: " + propPath,
          method: ctx.method.toUpperCase(),
          message: 'Optional request field "' + propPath + '" became required'
        });
      } else if (wasReq && !isReq && ctx.direction === "response") {
        changes.push({
          severity: "BREAKING",
          code: "RESPONSE_REQUIRED_FIELD_RELAXED",
          path: ctx.apiPath + " :: " + propPath,
          method: ctx.method.toUpperCase(),
          message: 'Required response field "' + propPath + '" became optional'
        });
      } else if (wasReq && !isReq && ctx.direction === "request") {
        changes.push({
          severity: "NON-BREAKING",
          code: "REQUEST_FIELD_BECAME_OPTIONAL",
          path: ctx.apiPath + " :: " + propPath,
          method: ctx.method.toUpperCase(),
          message: 'Required request field "' + propPath + '" became optional'
        });
      }

      diffSchemas(
        oldDoc,
        newDoc,
        oldProps[propName],
        newProps[propName],
        { direction: ctx.direction, apiPath: ctx.apiPath, method: ctx.method, fieldPath: propPath },
        changes,
        d + 1
      );
    }

    if (oldS.items !== undefined && newS.items !== undefined) {
      diffSchemas(
        oldDoc,
        newDoc,
        oldS.items,
        newS.items,
        { direction: ctx.direction, apiPath: ctx.apiPath, method: ctx.method, fieldPath: ctx.fieldPath + "[]" },
        changes,
        d + 1
      );
    }
  }

  function extractMcpTools(raw) {
    if (Array.isArray(raw)) {
      return raw.every((t) => isRecord(t) && typeof t.name === "string") ? raw : null;
    }
    if (isRecord(raw) && Array.isArray(raw.tools)) {
      return raw.tools;
    }
    if (isRecord(raw) && isRecord(raw.result) && Array.isArray(raw.result.tools)) {
      return raw.result.tools;
    }
    return null;
  }

  function diffMcpTools(oldTools, newTools) {
    const changes = [];
    const oldMap = new Map();
    const newMap = new Map();
    for (const t of oldTools) {
      if (isRecord(t) && typeof t.name === "string") oldMap.set(t.name, t);
    }
    for (const t of newTools) {
      if (isRecord(t) && typeof t.name === "string") newMap.set(t.name, t);
    }

    for (const [name, oldTool] of oldMap.entries()) {
      const newTool = newMap.get(name);
      if (!newTool) {
        changes.push({
          severity: "BREAKING",
          code: "MCP_TOOL_REMOVED",
          path: "mcp.tool." + name,
          method: "TOOLS/LIST",
          message: 'Removed MCP tool "' + name + '"'
        });
        continue;
      }
      if (oldTool.inputSchema && newTool.inputSchema) {
        diffSchemas(
          {},
          {},
          oldTool.inputSchema,
          newTool.inputSchema,
          { direction: "request", apiPath: "mcp.tool." + name, method: "TOOLS/CALL", fieldPath: "arguments" },
          changes,
          0
        );
      }
    }

    for (const name of newMap.keys()) {
      if (!oldMap.has(name)) {
        changes.push({
          severity: "NON-BREAKING",
          code: "MCP_TOOL_ADDED",
          path: "mcp.tool." + name,
          method: "TOOLS/LIST",
          message: 'Added new MCP tool "' + name + '"'
        });
      }
    }

    changes.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === "BREAKING" ? -1 : 1));
    const breakingCount = changes.filter((c) => c.severity === "BREAKING").length;
    const nonBreakingCount = changes.filter((c) => c.severity === "NON-BREAKING").length;
    return {
      mode: "MCP tools/list Schema Diff",
      sourceOld: "mcp-tools-v1.json",
      sourceNew: "mcp-tools-v2.json",
      breakingCount,
      nonBreakingCount,
      passed: breakingCount === 0,
      changes
    };
  }

  function collectOpenApiParams(doc, pathItem, op) {
    const map = new Map();
    const rawList = [
      ...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
      ...(Array.isArray(op.parameters) ? op.parameters : [])
    ];
    for (const item of rawList) {
      const resolved = resolveJsonRef(doc, item);
      if (!isRecord(resolved)) continue;
      const name = typeof resolved.name === "string" ? resolved.name : "";
      const loc = typeof resolved.in === "string" ? resolved.in : "";
      if (!name || !loc) continue;
      const key = loc + ":" + name;
      map.set(key, {
        key,
        name,
        in: loc,
        required: loc === "path" ? true : Boolean(resolved.required),
        schema: resolved.schema
      });
    }
    return map;
  }

  function diffOpenApiSpecs(oldSpec, newSpec) {
    const oldPaths = isRecord(oldSpec.paths) ? oldSpec.paths : {};
    const newPaths = isRecord(newSpec.paths) ? newSpec.paths : {};
    const changes = [];

    const allPaths = Array.from(
      new Set([...Object.keys(oldPaths).filter(isSafeKey), ...Object.keys(newPaths).filter(isSafeKey)])
    ).sort();

    for (const apiPath of allPaths) {
      const oldItem = oldPaths[apiPath];
      const newItem = newPaths[apiPath];

      if (isRecord(oldItem) && !isRecord(newItem)) {
        changes.push({
          severity: "BREAKING",
          code: "ENDPOINT_REMOVED",
          path: apiPath,
          message: 'Removed endpoint path "' + apiPath + '"'
        });
        continue;
      }
      if (!isRecord(oldItem) && isRecord(newItem)) {
        changes.push({
          severity: "NON-BREAKING",
          code: "ENDPOINT_ADDED",
          path: apiPath,
          message: 'Added new endpoint path "' + apiPath + '"'
        });
        continue;
      }
      if (!isRecord(oldItem) || !isRecord(newItem)) continue;

      for (const method of HTTP_METHODS) {
        const oldOp = oldItem[method];
        const newOp = newItem[method];
        if (isRecord(oldOp) && !isRecord(newOp)) {
          changes.push({
            severity: "BREAKING",
            code: "METHOD_REMOVED",
            path: apiPath,
            method: method.toUpperCase(),
            message: "Removed " + method.toUpperCase() + ' operation on "' + apiPath + '"'
          });
          continue;
        }
        if (!isRecord(oldOp) && isRecord(newOp)) {
          changes.push({
            severity: "NON-BREAKING",
            code: "METHOD_ADDED",
            path: apiPath,
            method: method.toUpperCase(),
            message: "Added " + method.toUpperCase() + ' operation on "' + apiPath + '"'
          });
          continue;
        }
        if (!isRecord(oldOp) || !isRecord(newOp)) continue;

        const oldParams = collectOpenApiParams(oldSpec, oldItem, oldOp);
        const newParams = collectOpenApiParams(newSpec, newItem, newOp);

        for (const [key, np] of newParams.entries()) {
          const op = oldParams.get(key);
          if (!op) {
            changes.push({
              severity: np.required ? "BREAKING" : "NON-BREAKING",
              code: np.required ? "REQUIRED_PARAM_ADDED" : "OPTIONAL_PARAM_ADDED",
              path: apiPath + " :: param(" + np.in + ":" + np.name + ")",
              method: method.toUpperCase(),
              message: "Added " + (np.required ? "required" : "optional") + " " + np.in + ' parameter "' + np.name + '"'
            });
          } else {
            if (!op.required && np.required) {
              changes.push({
                severity: "BREAKING",
                code: "PARAM_BECAME_REQUIRED",
                path: apiPath + " :: param(" + np.in + ":" + np.name + ")",
                method: method.toUpperCase(),
                message: 'Parameter "' + np.name + '" (' + np.in + ") changed from optional to required"
              });
            } else if (op.required && !np.required) {
              changes.push({
                severity: "NON-BREAKING",
                code: "PARAM_BECAME_OPTIONAL",
                path: apiPath + " :: param(" + np.in + ":" + np.name + ")",
                method: method.toUpperCase(),
                message: 'Parameter "' + np.name + '" (' + np.in + ") changed from required to optional"
              });
            }
            if (op.schema && np.schema) {
              diffSchemas(
                oldSpec,
                newSpec,
                op.schema,
                np.schema,
                { direction: "request", apiPath, method, fieldPath: "param." + np.in + "." + np.name },
                changes,
                0
              );
            }
          }
        }

        for (const [key, op] of oldParams.entries()) {
          if (!newParams.has(key)) {
            changes.push({
              severity: "BREAKING",
              code: "PARAM_REMOVED",
              path: apiPath + " :: param(" + op.in + ":" + op.name + ")",
              method: method.toUpperCase(),
              message: "Removed " + op.in + ' parameter "' + op.name + '"'
            });
          }
        }

        const oldReqBody = resolveJsonRef(oldSpec, oldOp.requestBody);
        const newReqBody = resolveJsonRef(newSpec, newOp.requestBody);
        if (isRecord(newReqBody) && !isRecord(oldReqBody)) {
          changes.push({
            severity: newReqBody.required ? "BREAKING" : "NON-BREAKING",
            code: newReqBody.required ? "REQUIRED_REQUEST_BODY_ADDED" : "OPTIONAL_REQUEST_BODY_ADDED",
            path: apiPath + " :: requestBody",
            method: method.toUpperCase(),
            message: "Added " + (newReqBody.required ? "required" : "optional") + " requestBody"
          });
        } else if (isRecord(oldReqBody) && isRecord(newReqBody)) {
          if (!oldReqBody.required && newReqBody.required) {
            changes.push({
              severity: "BREAKING",
              code: "REQUEST_BODY_BECAME_REQUIRED",
              path: apiPath + " :: requestBody",
              method: method.toUpperCase(),
              message: "Request body changed from optional to required"
            });
          }
          const oldContent = isRecord(oldReqBody.content) ? oldReqBody.content : {};
          const newContent = isRecord(newReqBody.content) ? newReqBody.content : {};
          for (const mt of Object.keys(oldContent).filter(isSafeKey)) {
            if (!Object.prototype.hasOwnProperty.call(newContent, mt)) {
              changes.push({
                severity: "BREAKING",
                code: "REQUEST_MEDIA_TYPE_REMOVED",
                path: apiPath + " :: requestBody[" + mt + "]",
                method: method.toUpperCase(),
                message: 'Removed supported request media type "' + mt + '"'
              });
            } else if (isRecord(oldContent[mt]) && isRecord(newContent[mt]) && oldContent[mt].schema && newContent[mt].schema) {
              diffSchemas(
                oldSpec,
                newSpec,
                oldContent[mt].schema,
                newContent[mt].schema,
                { direction: "request", apiPath, method, fieldPath: "requestBody[" + mt + "]" },
                changes,
                0
              );
            }
          }
        }

        const oldResponses = isRecord(oldOp.responses) ? oldOp.responses : {};
        const newResponses = isRecord(newOp.responses) ? newOp.responses : {};
        const allStatuses = Array.from(
          new Set([...Object.keys(oldResponses).filter(isSafeKey), ...Object.keys(newResponses).filter(isSafeKey)])
        ).sort();

        for (const status of allStatuses) {
          const oldResp = resolveJsonRef(oldSpec, oldResponses[status]);
          const newResp = resolveJsonRef(newSpec, newResponses[status]);
          if (isRecord(oldResp) && !isRecord(newResp)) {
            changes.push({
              severity: /^2\d\d$/.test(status) ? "BREAKING" : "NON-BREAKING",
              code: "RESPONSE_STATUS_REMOVED",
              path: apiPath + " :: response[" + status + "]",
              method: method.toUpperCase(),
              message: 'Removed response status "' + status + '"'
            });
            continue;
          }
          if (!isRecord(oldResp) && isRecord(newResp)) {
            changes.push({
              severity: "NON-BREAKING",
              code: "RESPONSE_STATUS_ADDED",
              path: apiPath + " :: response[" + status + "]",
              method: method.toUpperCase(),
              message: 'Added response status "' + status + '"'
            });
            continue;
          }
          if (!isRecord(oldResp) || !isRecord(newResp)) continue;
          const oldContent = isRecord(oldResp.content) ? oldResp.content : {};
          const newContent = isRecord(newResp.content) ? newResp.content : {};
          for (const mt of Object.keys(oldContent).filter(isSafeKey)) {
            if (!Object.prototype.hasOwnProperty.call(newContent, mt)) {
              changes.push({
                severity: "BREAKING",
                code: "RESPONSE_MEDIA_TYPE_REMOVED",
                path: apiPath + " :: response[" + status + "][" + mt + "]",
                method: method.toUpperCase(),
                message: 'Removed response media type "' + mt + '" for status ' + status
              });
            } else if (isRecord(oldContent[mt]) && isRecord(newContent[mt]) && oldContent[mt].schema && newContent[mt].schema) {
              diffSchemas(
                oldSpec,
                newSpec,
                oldContent[mt].schema,
                newContent[mt].schema,
                { direction: "response", apiPath, method, fieldPath: "response[" + status + "][" + mt + "]" },
                changes,
                0
              );
            }
          }
        }
      }
    }

    changes.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === "BREAKING" ? -1 : 1));
    const breakingCount = changes.filter((c) => c.severity === "BREAKING").length;
    const nonBreakingCount = changes.filter((c) => c.severity === "NON-BREAKING").length;
    return {
      mode: "OpenAPI 3.x Contract Diff",
      sourceOld: "openapi-v1.json",
      sourceNew: "openapi-v2.json",
      breakingCount,
      nonBreakingCount,
      passed: breakingCount === 0,
      changes
    };
  }

  function runContractDiff(v1Text, v2Text) {
    const oldDoc = JSON.parse(v1Text);
    const newDoc = JSON.parse(v2Text);
    const oldMcp = extractMcpTools(oldDoc);
    const newMcp = extractMcpTools(newDoc);
    if (oldMcp && newMcp) {
      return diffMcpTools(oldMcp, newMcp);
    }
    if (isRecord(oldDoc) && isRecord(newDoc) && isRecord(oldDoc.paths) && isRecord(newDoc.paths)) {
      return diffOpenApiSpecs(oldDoc, newDoc);
    }
    throw new Error(
      'Both inputs must be either MCP tools/list JSON (`{"tools":[...]}`) or OpenAPI 3.x specs (`{"paths":{...}}`).'
    );
  }

  function escapeXml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  function formatSarifReport(report) {
    const sarif = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "ReqMCP Studio Contract Diff",
              version: "1.0.0",
              informationUri: "https://github.com/NGrey9/reqmcp-studio"
            }
          },
          results: report.changes.map((c) => ({
            ruleId: c.code,
            level: c.severity === "BREAKING" ? "error" : "note",
            message: { text: c.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: report.sourceNew }
                },
                logicalLocations: [{ fullyQualifiedName: c.path }]
              }
            ]
          }))
        }
      ]
    };
    return JSON.stringify(sarif, null, 2);
  }

  function formatDiffJUnitXml(report) {
    const total = Math.max(report.changes.length, 1);
    const lines = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<testsuites name="ReqMCP Contract Diff" tests="' + total + '" failures="' + report.breakingCount + '">',
      '  <testsuite name="' + escapeXml(report.sourceOld + " -> " + report.sourceNew) + '" tests="' + total + '" failures="' + report.breakingCount + '">'
    ];
    if (report.changes.length === 0) {
      lines.push('    <testcase classname="reqmcp.diff" name="No contract changes detected" time="0.0000" />');
    } else {
      for (const ch of report.changes) {
        const name = ch.code + ": " + ch.path;
        if (ch.severity === "BREAKING") {
          lines.push('    <testcase classname="reqmcp.diff" name="' + escapeXml(name) + '" time="0.0000">');
          lines.push('      <failure message="' + escapeXml(ch.message) + '">[BREAKING] ' + escapeXml(ch.message) + "</failure>");
          lines.push("    </testcase>");
        } else {
          lines.push('    <testcase classname="reqmcp.diff" name="' + escapeXml(name) + '" time="0.0000" />');
        }
      }
    }
    lines.push("  </testsuite>");
    lines.push("</testsuites>");
    return lines.join("\n");
  }

  function formatGitHubActionsYaml(report) {
    const isMcp = report.mode.indexOf("MCP") !== -1;
    const cmdLine = isMcp
      ? "node packages/cli/dist/bin.js diff mcp-tools-v1.json mcp-tools-v2.json --sarif reports/contract.sarif.json --junit reports/contract-diff.xml"
      : "node packages/cli/dist/bin.js diff openapi-v1.json openapi-v2.json --sarif reports/contract.sarif.json --junit reports/contract-diff.xml";
    return [
      "name: ReqMCP Contract Diff Gate",
      "on: [pull_request]",
      "permissions:",
      "  contents: read",
      "  security-events: write",
      "jobs:",
      "  contract-gate:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - uses: actions/setup-node@v4",
      "        with:",
      '          node-version: "24"',
      "      - name: Run ReqMCP Breaking-Change Diff",
      "        run: " + cmdLine,
      "      - name: Upload SARIF 2.1.0 to GitHub Code Scanning",
      "        if: always()",
      "        uses: github/codeql-action/upload-sarif@v3",
      "        with:",
      "          sarif_file: reports/contract.sarif.json"
    ].join("\n");
  }

  function getDiffPresets() {
    const mcpV1 = {
      tools: [
        {
          name: "search_docs",
          description: "Search indexed engineering docs",
          inputSchema: {
            type: "object",
            required: ["query"],
            properties: {
              query: { type: "string" },
              limit: { type: "integer" },
              scope: { type: "string", enum: ["public", "internal", "draft"] }
            }
          }
        },
        {
          name: "delete_draft",
          description: "Delete an unpublished draft document",
          inputSchema: {
            type: "object",
            required: ["draft_id"],
            properties: {
              draft_id: { type: "string" }
            }
          }
        }
      ]
    };

    const mcpV2 = {
      tools: [
        {
          name: "search_docs",
          description: "Search indexed engineering docs",
          inputSchema: {
            type: "object",
            required: ["query", "workspace_id"],
            properties: {
              query: { type: "string" },
              workspace_id: { type: "string" },
              limit: { type: "string" },
              scope: { type: "string", enum: ["public", "internal"] },
              cursor: { type: "string" }
            }
          }
        },
        {
          name: "list_workspaces",
          description: "List accessible workspaces",
          inputSchema: {
            type: "object",
            properties: {
              limit: { type: "integer" }
            }
          }
        }
      ]
    };

    const openApiV1 = {
      openapi: "3.1.0",
      info: { title: "Orders API", version: "1.0.0" },
      paths: {
        "/v1/orders": {
          get: {
            summary: "List orders",
            parameters: [
              {
                name: "status",
                in: "query",
                required: false,
                schema: { type: "string", enum: ["pending", "paid", "cancelled"] }
              }
            ],
            responses: {
              "200": {
                description: "OK",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["items", "total"],
                      properties: {
                        items: { type: "array", items: { $ref: "#/components/schemas/Order" } },
                        total: { type: "integer" }
                      }
                    }
                  }
                }
              }
            }
          },
          post: {
            summary: "Create order",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["sku", "quantity"],
                    properties: {
                      sku: { type: "string" },
                      quantity: { type: "integer" },
                      currency: { type: "string", enum: ["USD", "EUR", "VND"] }
                    }
                  }
                }
              }
            },
            responses: { "201": { description: "Created" } }
          }
        },
        "/v1/legacy-export": {
          get: { summary: "Legacy export", responses: { "200": { description: "OK" } } }
        }
      },
      components: {
        schemas: {
          Order: {
            type: "object",
            required: ["id", "amount"],
            properties: {
              id: { type: "string" },
              amount: { type: "number" }
            }
          }
        }
      }
    };

    const openApiV2 = {
      openapi: "3.1.0",
      info: { title: "Orders API", version: "2.0.0" },
      paths: {
        "/v1/orders": {
          get: {
            summary: "List orders",
            parameters: [
              {
                name: "status",
                in: "query",
                required: false,
                schema: { type: "string", enum: ["pending", "paid"] }
              },
              {
                name: "limit",
                in: "query",
                required: false,
                schema: { type: "integer" }
              }
            ],
            responses: {
              "200": {
                description: "OK",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["items", "total"],
                      properties: {
                        items: { type: "array", items: { $ref: "#/components/schemas/Order" } },
                        total: { type: "string" },
                        nextCursor: { type: "string" }
                      }
                    }
                  }
                }
              }
            }
          },
          post: {
            summary: "Create order",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["sku", "quantity", "idempotencyKey"],
                    properties: {
                      sku: { type: "string" },
                      quantity: { type: "integer" },
                      idempotencyKey: { type: "string" },
                      currency: { type: "string", enum: ["USD", "EUR", "VND", "GBP"] }
                    }
                  }
                }
              }
            },
            responses: { "201": { description: "Created" } }
          }
        },
        "/v2/health": {
          get: { summary: "Health v2", responses: { "200": { description: "OK" } } }
        }
      },
      components: {
        schemas: {
          Order: {
            type: "object",
            required: ["id", "amount"],
            properties: {
              id: { type: "string" },
              amount: { type: "number" }
            }
          }
        }
      }
    };

    const safeV1 = {
      tools: [
        {
          name: "search_docs",
          inputSchema: {
            type: "object",
            required: ["query"],
            properties: {
              query: { type: "string" },
              limit: { type: "integer" }
            }
          }
        }
      ]
    };

    const safeV2 = {
      tools: [
        {
          name: "search_docs",
          inputSchema: {
            type: "object",
            required: ["query"],
            properties: {
              query: { type: "string" },
              limit: { type: "integer" },
              cursor: { type: "string" }
            }
          }
        },
        {
          name: "get_server_health",
          inputSchema: {
            type: "object",
            properties: {}
          }
        }
      ]
    };

    return {
      mcp: { v1: JSON.stringify(mcpV1, null, 2), v2: JSON.stringify(mcpV2, null, 2) },
      openapi: { v1: JSON.stringify(openApiV1, null, 2), v2: JSON.stringify(openApiV2, null, 2) },
      safe: { v1: JSON.stringify(safeV1, null, 2), v2: JSON.stringify(safeV2, null, 2) }
    };
  }

  // Tab 3: Exact BigInt Integer-Cent ROI Engine
  const COMPETITORS = {
    "postman-pro": { label: "Postman Professional", monthlyCents: 2900n },
    "postman-basic": { label: "Postman Basic", monthlyCents: 1400n },
    "thunder-enterprise": { label: "Thunder Client Enterprise", monthlyCents: 1600n },
    "thunder-business": { label: "Thunder Client Business", monthlyCents: 900n },
    "thunder-starter": { label: "Thunder Client Starter", monthlyCents: 300n }
  };

  const REQMCP_INDIE_ONCE_CENTS = 2900n;
  const REQMCP_TEAM_ANNUAL_CENTS = 4900n;

  function formatUsdFromCents(centsBigInt) {
    const negative = centsBigInt < 0n;
    const abs = negative ? -centsBigInt : centsBigInt;
    const dollars = abs / 100n;
    const cents = abs % 100n;
    const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    const centStr = cents.toString().padStart(2, "0");
    return (negative ? "-$" : "$") + dollarStr + "." + centStr;
  }

  function calculateRoiCents(options) {
    const toolKey = Object.prototype.hasOwnProperty.call(COMPETITORS, options.competitor)
      ? options.competitor
      : "postman-pro";
    const competitor = COMPETITORS[toolKey];
    const parsedDevs = Number.parseInt(String(options.developers), 10);
    const devCount = Number.isFinite(parsedDevs) ? Math.min(10000, Math.max(1, parsedDevs)) : 10;
    const yearsNum = options.years === 3 ? 3 : 1;

    const seats = BigInt(devCount);
    const years = BigInt(yearsNum);
    const incumbentAnnualCents = seats * competitor.monthlyCents * 12n;
    const incumbentHorizonCents = incumbentAnnualCents * years;

    const useIndie = devCount === 1;
    const reqmcpTierLabel = useIndie
      ? "Indie Pro ($29.00 one-time)"
      : "Team CI Pack ($49.00/yr unlimited seats)";
    const reqmcpHorizonCents = useIndie ? REQMCP_INDIE_ONCE_CENTS : REQMCP_TEAM_ANNUAL_CENTS * years;
    const reqmcpAnnualCents = useIndie ? REQMCP_INDIE_ONCE_CENTS : REQMCP_TEAM_ANNUAL_CENTS;

    const savingsHorizonCents = incumbentHorizonCents - reqmcpHorizonCents;
    const savingsAnnualCents = incumbentAnnualCents - reqmcpAnnualCents;
    const savings3YrCents = incumbentAnnualCents * 3n - (useIndie ? REQMCP_INDIE_ONCE_CENTS : REQMCP_TEAM_ANNUAL_CENTS * 3n);

    // Exact integer tenths-of-a-percent (e.g. 986 => 98.6%)
    let reductionTenths = 0n;
    if (incumbentHorizonCents > 0n && savingsHorizonCents > 0n) {
      reductionTenths = (savingsHorizonCents * 1000n) / incumbentHorizonCents;
    }
    const pctWhole = reductionTenths / 10n;
    const pctFrac = reductionTenths % 10n;

    let paybackDays = 0n;
    if (incumbentAnnualCents > 0n && reqmcpAnnualCents > 0n) {
      paybackDays = (reqmcpAnnualCents * 365n + incumbentAnnualCents - 1n) / incumbentAnnualCents;
    }

    const reqmcpBarPct =
      incumbentHorizonCents > 0n
        ? Number((reqmcpHorizonCents * 1000n) / incumbentHorizonCents) / 10
        : 0;

    return {
      competitorLabel: competitor.label,
      monthlyCents: competitor.monthlyCents,
      devCount,
      years: yearsNum,
      useIndie,
      reqmcpTierLabel,
      incumbentAnnualCents,
      incumbentHorizonCents,
      reqmcpAnnualCents,
      reqmcpHorizonCents,
      savingsAnnualCents,
      savingsHorizonCents,
      savings3YrCents,
      reductionText: pctWhole.toString() + "." + pctFrac.toString() + "%",
      paybackDays: paybackDays.toString(),
      reqmcpBarValue: Math.min(100, Math.max(1, Math.round(reqmcpBarPct)))
    };
  }

  // Expose pure calculation & conversion engine for automated Node verification
  root.__reqmcpPlaygroundEngine = {
    convertCollectionText,
    formatDotEnvExample,
    runContractDiff,
    formatSarifReport,
    formatDiffJUnitXml,
    calculateRoiCents,
    formatUsdFromCents,
    getPostmanSampleJson,
    getThunderSampleJson,
    getDiffPresets
  };

  // DOM helpers (100% DOM-safe, zero string-to-HTML sinks)
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  async function copyToClipboard(text, button, defaultLabel) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement("textarea");
        tmp.value = text;
        tmp.setAttribute("readonly", "");
        tmp.className = "sr-only";
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand("copy");
        document.body.removeChild(tmp);
      }
      button.textContent = "Copied!";
    } catch {
      button.textContent = "Select & Copy";
    }
    window.setTimeout(() => {
      button.textContent = defaultLabel;
    }, 1600);
  }

  function downloadTextFile(filename, content) {
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function mountUi() {
    if (typeof document === "undefined") return;
    const playground = document.getElementById("playground");
    if (!playground) return;

    // 1. Top-level Playground Tabs
    const tabButtons = Array.from(playground.querySelectorAll('[role="tab"][data-tab-target]'));
    const tabPanels = Array.from(playground.querySelectorAll('[role="tabpanel"][data-tab-panel]'));

    function activateTab(targetId) {
      for (const btn of tabButtons) {
        const selected = btn.getAttribute("data-tab-target") === targetId;
        btn.setAttribute("aria-selected", selected ? "true" : "false");
        btn.tabIndex = selected ? 0 : -1;
      }
      for (const panel of tabPanels) {
        panel.hidden = panel.getAttribute("data-tab-panel") !== targetId;
      }
    }

    tabButtons.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        activateTab(btn.getAttribute("data-tab-target"));
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
          ev.preventDefault();
          const dir = ev.key === "ArrowRight" ? 1 : -1;
          const next = tabButtons[(idx + dir + tabButtons.length) % tabButtons.length];
          activateTab(next.getAttribute("data-tab-target"));
          next.focus();
        }
      });
    });

    // 2. Tab 1: Thunder Client / Postman v2.1 Converter + Secret Leak Guard
    const convInput = document.getElementById("converter-input");
    const convFormatPill = document.getElementById("converter-format-pill");
    const convGuardBanner = document.getElementById("converter-guard-banner");
    const convGuardTitle = document.getElementById("converter-guard-title");
    const convGuardList = document.getElementById("converter-guard-list");
    const convJsonOut = document.getElementById("converter-json-output");
    const convEnvOut = document.getElementById("converter-env-output");
    const convCopyBtn = document.getElementById("converter-copy-btn");
    const convDownloadBtn = document.getElementById("converter-download-btn");
    const convSubButtons = Array.from(playground.querySelectorAll('[data-conv-subtab]'));
    const convSubPanels = Array.from(playground.querySelectorAll('[data-conv-subpanel]'));

    let lastConvJson = "";
    let lastConvEnv = "";
    let activeConvSub = "reqmcp";
    let lastCollectionSlug = "converted";

    function setConvSubTab(subKey) {
      activeConvSub = subKey;
      for (const btn of convSubButtons) {
        btn.setAttribute("aria-selected", btn.getAttribute("data-conv-subtab") === subKey ? "true" : "false");
      }
      for (const panel of convSubPanels) {
        panel.hidden = panel.getAttribute("data-conv-subpanel") !== subKey;
      }
    }

    for (const btn of convSubButtons) {
      btn.addEventListener("click", () => setConvSubTab(btn.getAttribute("data-conv-subtab")));
    }

    function runConverterUi() {
      if (!convInput) return;
      const raw = convInput.value.trim();
      if (!raw) {
        convFormatPill.textContent = "Awaiting JSON";
        convFormatPill.className = "status-pill info";
        convGuardBanner.className = "guard-banner clean";
        convGuardTitle.textContent = "Paste a Postman v2.1 or Thunder Client JSON export to convert.";
        convGuardList.replaceChildren();
        lastConvJson = "";
        lastConvEnv = "";
        convJsonOut.textContent = "// Converted .reqmcp.json will appear here";
        convEnvOut.textContent = "# Local .env.example will appear here";
        return;
      }

      try {
        const result = convertCollectionText(raw);
        lastConvJson = JSON.stringify(result.output, null, 2);
        lastConvEnv = formatDotEnvExample(result.secretRefs);
        lastCollectionSlug = slugify(result.output.id || result.output.name, "collection");

        convFormatPill.textContent = "Detected: " + result.format;
        convFormatPill.className = "status-pill ok";

        convGuardList.replaceChildren();
        if (result.blocked.length > 0) {
          convGuardBanner.className = "guard-banner blocked";
          convGuardTitle.textContent =
            "Secret Leak Guard: Blocked " +
            result.blocked.length +
            " raw secret" +
            (result.blocked.length === 1 ? "" : "s") +
            " before Git commit — replaced with {{ENV_VAR}}";

          for (const f of result.blocked) {
            const li = el("li", "guard-item");
            li.appendChild(el("span", "guard-tag", f.kind));
            li.appendChild(el("span", "", f.location + " (" + f.preview + ") -> {{" + f.varName + "}}"));
            convGuardList.appendChild(li);
          }
        } else {
          convGuardBanner.className = "guard-banner clean";
          convGuardTitle.textContent = "Secret Leak Guard: 0 raw secrets found — collection is clean & Git-safe.";
        }

        convJsonOut.textContent = lastConvJson;
        convEnvOut.textContent = lastConvEnv;
      } catch (err) {
        convFormatPill.textContent = "Parse Error";
        convFormatPill.className = "status-pill fail";
        convGuardBanner.className = "guard-banner error";
        convGuardTitle.textContent = "Conversion Error: " + (err instanceof Error ? err.message : String(err));
        convGuardList.replaceChildren();
        lastConvJson = "";
        lastConvEnv = "";
        convJsonOut.textContent = "// Fix JSON syntax or click a 1-click sample above.";
        convEnvOut.textContent = "# Waiting for valid input";
      }
    }

    const samplePostmanBtn = document.getElementById("sample-postman-btn");
    const sampleThunderBtn = document.getElementById("sample-thunder-btn");
    const sampleCleanBtn = document.getElementById("sample-clean-btn");
    const convertNowBtn = document.getElementById("converter-run-btn");

    function markConverterPreset(activeBtn) {
      for (const b of [samplePostmanBtn, sampleThunderBtn, sampleCleanBtn]) {
        if (b) b.classList.toggle("is-active", b === activeBtn);
      }
    }

    if (samplePostmanBtn) {
      samplePostmanBtn.addEventListener("click", () => {
        convInput.value = getPostmanSampleJson();
        markConverterPreset(samplePostmanBtn);
        runConverterUi();
      });
    }
    if (sampleThunderBtn) {
      sampleThunderBtn.addEventListener("click", () => {
        convInput.value = getThunderSampleJson();
        markConverterPreset(sampleThunderBtn);
        runConverterUi();
      });
    }
    if (sampleCleanBtn) {
      sampleCleanBtn.addEventListener("click", () => {
        convInput.value = getCleanSampleJson();
        markConverterPreset(sampleCleanBtn);
        runConverterUi();
      });
    }
    if (convertNowBtn) {
      convertNowBtn.addEventListener("click", runConverterUi);
    }
    if (convInput) {
      convInput.addEventListener("input", runConverterUi);
      convInput.value = getPostmanSampleJson();
      markConverterPreset(samplePostmanBtn);
      runConverterUi();
    }
    if (convCopyBtn) {
      convCopyBtn.addEventListener("click", () => {
        const text = activeConvSub === "env" ? lastConvEnv : lastConvJson;
        if (text) copyToClipboard(text, convCopyBtn, "Copy Output");
      });
    }
    if (convDownloadBtn) {
      convDownloadBtn.addEventListener("click", () => {
        if (!lastConvJson) return;
        downloadTextFile(lastCollectionSlug + ".reqmcp.json", lastConvJson + "\n");
      });
    }

    // 3. Tab 2: Live MCP tools/list & OpenAPI 3.x Breaking-Change Diff + SARIF/JUnit
    const diffPresets = getDiffPresets();
    const diffV1Input = document.getElementById("diff-v1-input");
    const diffV2Input = document.getElementById("diff-v2-input");
    const diffModePill = document.getElementById("diff-mode-pill");
    const diffGatePill = document.getElementById("diff-gate-pill");
    const diffCountsPill = document.getElementById("diff-counts-pill");
    const diffFindingsList = document.getElementById("diff-findings-list");
    const diffSarifOut = document.getElementById("diff-sarif-output");
    const diffJunitOut = document.getElementById("diff-junit-output");
    const diffGhaOut = document.getElementById("diff-gha-output");
    const diffCopyBtn = document.getElementById("diff-copy-btn");
    const diffSubButtons = Array.from(playground.querySelectorAll('[data-diff-subtab]'));
    const diffSubPanels = Array.from(playground.querySelectorAll('[data-diff-subpanel]'));

    let activeDiffSub = "findings";
    let lastSarif = "";
    let lastJunit = "";
    let lastGha = "";
    let lastFindingsText = "";

    function setDiffSubTab(subKey) {
      activeDiffSub = subKey;
      for (const btn of diffSubButtons) {
        btn.setAttribute("aria-selected", btn.getAttribute("data-diff-subtab") === subKey ? "true" : "false");
      }
      for (const panel of diffSubPanels) {
        panel.hidden = panel.getAttribute("data-diff-subpanel") !== subKey;
      }
    }

    for (const btn of diffSubButtons) {
      btn.addEventListener("click", () => setDiffSubTab(btn.getAttribute("data-diff-subtab")));
    }

    function runDiffUi() {
      if (!diffV1Input || !diffV2Input) return;
      try {
        const report = runContractDiff(diffV1Input.value, diffV2Input.value);
        diffModePill.textContent = report.mode;
        diffModePill.className = "status-pill info";

        if (report.passed) {
          diffGatePill.textContent = "CI EXIT 0 — PASS";
          diffGatePill.className = "status-pill ok";
        } else {
          diffGatePill.textContent = "CI EXIT 1 — FAIL (" + report.breakingCount + " BREAKING)";
          diffGatePill.className = "status-pill fail";
        }

        diffCountsPill.textContent =
          report.breakingCount + " BREAKING · " + report.nonBreakingCount + " NON-BREAKING";
        diffCountsPill.className = report.breakingCount > 0 ? "status-pill warn" : "status-pill ok";

        diffFindingsList.replaceChildren();
        if (report.changes.length === 0) {
          const card = el("div", "diff-card non-breaking");
          card.appendChild(el("p", "diff-msg", "No contract changes detected between v1 and v2."));
          diffFindingsList.appendChild(card);
        } else {
          for (const ch of report.changes) {
            const isBreaking = ch.severity === "BREAKING";
            const card = el("div", "diff-card " + (isBreaking ? "breaking" : "non-breaking"));
            const head = el("div", "diff-card-head");
            head.appendChild(
              el("span", "sev-badge " + (isBreaking ? "breaking" : "non-breaking"), ch.severity)
            );
            head.appendChild(el("span", "diff-code", ch.code));
            const loc = ch.method ? ch.method + " " + ch.path : ch.path;
            head.appendChild(el("span", "diff-path", loc));
            card.appendChild(head);
            card.appendChild(el("p", "diff-msg", ch.message));
            diffFindingsList.appendChild(card);
          }
        }

        lastSarif = formatSarifReport(report);
        lastJunit = formatDiffJUnitXml(report);
        lastGha = formatGitHubActionsYaml(report);
        lastFindingsText = report.changes
          .map((c) => "[" + c.severity + "] " + c.code + " | " + c.path + " — " + c.message)
          .join("\n");

        diffSarifOut.textContent = lastSarif;
        diffJunitOut.textContent = lastJunit;
        diffGhaOut.textContent = lastGha;
      } catch (err) {
        diffModePill.textContent = "Invalid Schema JSON";
        diffModePill.className = "status-pill fail";
        diffGatePill.textContent = "ERROR";
        diffGatePill.className = "status-pill fail";
        diffCountsPill.textContent = "0 findings";
        diffCountsPill.className = "status-pill";
        diffFindingsList.replaceChildren();
        const card = el("div", "diff-card breaking");
        card.appendChild(el("p", "diff-msg", err instanceof Error ? err.message : String(err)));
        diffFindingsList.appendChild(card);
        lastSarif = "";
        lastJunit = "";
        lastGha = "";
        lastFindingsText = "";
        diffSarifOut.textContent = "// Fix JSON syntax in v1/v2 inputs to generate SARIF 2.1.0";
        diffJunitOut.textContent = "<!-- Fix JSON syntax in v1/v2 inputs to generate JUnit XML -->";
        diffGhaOut.textContent = "# Waiting for valid schema inputs";
      }
    }

    const diffPresetMcpBtn = document.getElementById("diff-preset-mcp");
    const diffPresetOpenApiBtn = document.getElementById("diff-preset-openapi");
    const diffPresetSafeBtn = document.getElementById("diff-preset-safe");
    const diffRunBtn = document.getElementById("diff-run-btn");

    function loadDiffPreset(key, activeBtn) {
      const preset = diffPresets[key];
      if (!preset) return;
      diffV1Input.value = preset.v1;
      diffV2Input.value = preset.v2;
      for (const b of [diffPresetMcpBtn, diffPresetOpenApiBtn, diffPresetSafeBtn]) {
        if (b) b.classList.toggle("is-active", b === activeBtn);
      }
      runDiffUi();
    }

    if (diffPresetMcpBtn) diffPresetMcpBtn.addEventListener("click", () => loadDiffPreset("mcp", diffPresetMcpBtn));
    if (diffPresetOpenApiBtn) diffPresetOpenApiBtn.addEventListener("click", () => loadDiffPreset("openapi", diffPresetOpenApiBtn));
    if (diffPresetSafeBtn) diffPresetSafeBtn.addEventListener("click", () => loadDiffPreset("safe", diffPresetSafeBtn));
    if (diffRunBtn) diffRunBtn.addEventListener("click", runDiffUi);
    if (diffV1Input) diffV1Input.addEventListener("input", runDiffUi);
    if (diffV2Input) diffV2Input.addEventListener("input", runDiffUi);
    if (diffV1Input && diffV2Input) {
      loadDiffPreset("mcp", diffPresetMcpBtn);
    }
    if (diffCopyBtn) {
      diffCopyBtn.addEventListener("click", () => {
        const payload =
          activeDiffSub === "sarif"
            ? lastSarif
            : activeDiffSub === "junit"
              ? lastJunit
              : activeDiffSub === "gha"
                ? lastGha
                : lastFindingsText;
        if (payload) copyToClipboard(payload, diffCopyBtn, "Copy Active Report");
      });
    }

    // 4. Tab 3: Exact BigInt Cent ROI Calculator
    const roiCompetitor = document.getElementById("roi-competitor");
    const roiRange = document.getElementById("roi-devs-range");
    const roiNumber = document.getElementById("roi-devs-number");
    const roiHorizon1Btn = document.getElementById("roi-horizon-1");
    const roiHorizon3Btn = document.getElementById("roi-horizon-3");
    const roiPresetBtns = Array.from(playground.querySelectorAll("[data-roi-seats]"));

    const roiIncumbentVal = document.getElementById("roi-incumbent-val");
    const roiIncumbentSub = document.getElementById("roi-incumbent-sub");
    const roiReqmcpVal = document.getElementById("roi-reqmcp-val");
    const roiReqmcpSub = document.getElementById("roi-reqmcp-sub");
    const roiSavingsVal = document.getElementById("roi-savings-val");
    const roiSavingsSub = document.getElementById("roi-savings-sub");
    const roiReductionVal = document.getElementById("roi-reduction-val");
    const roiReductionSub = document.getElementById("roi-reduction-sub");
    const roiMeterIncLabel = document.getElementById("roi-meter-inc-label");
    const roiMeterIncAmt = document.getElementById("roi-meter-inc-amt");
    const roiMeterReqLabel = document.getElementById("roi-meter-req-label");
    const roiMeterReqAmt = document.getElementById("roi-meter-req-amt");
    const roiMeterReqProgress = document.getElementById("roi-meter-req-progress");
    const roiFormula = document.getElementById("roi-formula");

    let roiYears = 1;

    function updateRoiUi() {
      if (!roiCompetitor || !roiNumber) return;
      const res = calculateRoiCents({
        competitor: roiCompetitor.value,
        developers: roiNumber.value,
        years: roiYears
      });

      const periodSuffix = res.years === 1 ? " / yr" : " / 3 yrs";
      roiIncumbentVal.textContent = formatUsdFromCents(res.incumbentHorizonCents);
      roiIncumbentSub.textContent =
        res.competitorLabel + " · " + res.devCount + (res.devCount === 1 ? " seat" : " seats") + periodSuffix;

      roiReqmcpVal.textContent = formatUsdFromCents(res.reqmcpHorizonCents);
      roiReqmcpSub.textContent = res.reqmcpTierLabel;

      roiSavingsVal.textContent = formatUsdFromCents(res.savingsHorizonCents);
      roiSavingsSub.textContent =
        "3-year cumulative savings: " + formatUsdFromCents(res.savings3YrCents);

      roiReductionVal.textContent = res.reductionText;
      roiReductionSub.textContent =
        res.paybackDays === "0" ? "Immediate savings" : "Pays back in ~" + res.paybackDays + " day(s)";

      roiMeterIncLabel.textContent = res.competitorLabel + " (" + res.devCount + " seats)";
      roiMeterIncAmt.textContent = formatUsdFromCents(res.incumbentHorizonCents);
      roiMeterReqLabel.textContent = res.useIndie ? "ReqMCP Indie Pro (One-Time)" : "ReqMCP Team CI Pack (Flat Unlimited)";
      roiMeterReqAmt.textContent = formatUsdFromCents(res.reqmcpHorizonCents);
      roiMeterReqProgress.value = res.reqmcpBarValue;

      roiFormula.textContent =
        "Exact BigInt-cent math: " +
        res.devCount +
        " × " +
        formatUsdFromCents(res.monthlyCents) +
        "/mo × " +
        (12 * res.years) +
        " mo = " +
        formatUsdFromCents(res.incumbentHorizonCents) +
        " vs " +
        formatUsdFromCents(res.reqmcpHorizonCents) +
        " => " +
        formatUsdFromCents(res.savingsHorizonCents) +
        " saved.";

      for (const btn of roiPresetBtns) {
        const s = Number.parseInt(btn.getAttribute("data-roi-seats") || "0", 10);
        btn.classList.toggle("is-active", s === res.devCount);
      }
    }

    if (roiCompetitor) roiCompetitor.addEventListener("change", updateRoiUi);
    if (roiRange) {
      roiRange.addEventListener("input", () => {
        roiNumber.value = roiRange.value;
        updateRoiUi();
      });
    }
    if (roiNumber) {
      roiNumber.addEventListener("input", () => {
        const parsed = Number.parseInt(roiNumber.value, 10);
        if (Number.isFinite(parsed)) {
          roiRange.value = String(Math.min(200, Math.max(1, parsed)));
        }
        updateRoiUi();
      });
    }
    for (const btn of roiPresetBtns) {
      btn.addEventListener("click", () => {
        const seats = btn.getAttribute("data-roi-seats") || "10";
        roiNumber.value = seats;
        roiRange.value = String(Math.min(200, Math.max(1, Number.parseInt(seats, 10))));
        updateRoiUi();
      });
    }
    if (roiHorizon1Btn) {
      roiHorizon1Btn.addEventListener("click", () => {
        roiYears = 1;
        roiHorizon1Btn.classList.add("is-active");
        if (roiHorizon3Btn) roiHorizon3Btn.classList.remove("is-active");
        updateRoiUi();
      });
    }
    if (roiHorizon3Btn) {
      roiHorizon3Btn.addEventListener("click", () => {
        roiYears = 3;
        roiHorizon3Btn.classList.add("is-active");
        if (roiHorizon1Btn) roiHorizon1Btn.classList.remove("is-active");
        updateRoiUi();
      });
    }

    updateRoiUi();

    // 5. CLI Quick-Start Copy Button
    const cliCopyBtn = document.getElementById("cli-copy-btn");
    const cliSnippetEl = document.getElementById("cli-quickstart-code");
    if (cliCopyBtn && cliSnippetEl) {
      cliCopyBtn.addEventListener("click", () => {
        copyToClipboard(cliSnippetEl.textContent || "", cliCopyBtn, "Copy CLI Commands");
      });
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", mountUi);
    } else {
      mountUi();
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
