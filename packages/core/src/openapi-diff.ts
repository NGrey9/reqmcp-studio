import type {
  ContractDiffChange,
  ContractDiffReport,
  McpToolInfo,
  SchemaValidationIssue,
  SchemaValidationResult
} from "./types";

const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options"] as const;

type OpenApiDoc = Record<string, unknown>;
type SchemaObj = Record<string, unknown>;

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function resolveJsonRef(
  doc: OpenApiDoc,
  node: unknown,
  seen: Set<string> = new Set()
): unknown {
  if (!isRecord(node) || typeof node.$ref !== "string") {
    return node;
  }
  const ref = node.$ref;
  if (!ref.startsWith("#/") || seen.has(ref)) {
    return node;
  }
  const nextSeen = new Set(seen);
  nextSeen.add(ref);

  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let current: unknown = doc;
  for (const part of parts) {
    if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, part)) {
      current = current[part];
    } else {
      return node;
    }
  }
  return resolveJsonRef(doc, current, nextSeen);
}

function normalizeSchemaTypes(schema: SchemaObj): string[] {
  const types = new Set<string>();
  if (typeof schema.type === "string") {
    types.add(schema.type);
  } else if (Array.isArray(schema.type)) {
    for (const t of schema.type) {
      if (typeof t === "string") {
        types.add(t);
      }
    }
  }
  if (schema.nullable === true) {
    types.add("null");
  }
  return Array.from(types).sort();
}

function getRequiredSet(schema: SchemaObj): Set<string> {
  if (!Array.isArray(schema.required)) {
    return new Set();
  }
  return new Set(schema.required.filter((x): x is string => typeof x === "string"));
}

function diffSchemas(
  oldDoc: OpenApiDoc,
  newDoc: OpenApiDoc,
  rawOld: unknown,
  rawNew: unknown,
  context: {
    direction: "request" | "response";
    apiPath: string;
    method: string;
    fieldPath: string;
  },
  changes: ContractDiffChange[],
  depth = 0
): void {
  if (depth > 16) return;
  const oldS = resolveJsonRef(oldDoc, rawOld);
  const newS = resolveJsonRef(newDoc, rawNew);
  if (!isRecord(oldS) || !isRecord(newS)) return;

  const oldTypes = normalizeSchemaTypes(oldS);
  const newTypes = normalizeSchemaTypes(newS);
  if (oldTypes.length > 0 && newTypes.length > 0 && oldTypes.join("|") !== newTypes.join("|")) {
    const isWideningNullableOnReq =
      context.direction === "request" &&
      oldTypes.every((t) => newTypes.includes(t));
    changes.push({
      severity: isWideningNullableOnReq ? "NON-BREAKING" : "BREAKING",
      code:
        context.direction === "request"
          ? "REQUEST_FIELD_TYPE_CHANGED"
          : "RESPONSE_FIELD_TYPE_CHANGED",
      path: `${context.apiPath} :: ${context.fieldPath}`,
      method: context.method.toUpperCase(),
      message: `${context.direction} schema at "${context.fieldPath}" changed type from [${oldTypes.join(", ")}] to [${newTypes.join(", ")}]`,
      before: oldTypes,
      after: newTypes
    });
    return;
  }

  // Enum diff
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
          path: `${context.apiPath} :: ${context.fieldPath}`,
          method: context.method.toUpperCase(),
          message: `Enum at "${context.fieldPath}" removed allowed value(s): ${removed.map((v) => JSON.stringify(v)).join(", ")}`,
          before: oldEnum,
          after: newEnum
        });
      }
      if (added.length > 0) {
        changes.push({
          severity: "NON-BREAKING",
          code: "ENUM_WIDENED",
          path: `${context.apiPath} :: ${context.fieldPath}`,
          method: context.method.toUpperCase(),
          message: `Enum at "${context.fieldPath}" added value(s): ${added.map((v) => JSON.stringify(v)).join(", ")}`,
          before: oldEnum,
          after: newEnum
        });
      }
    } else if (!oldEnum && newEnum) {
      changes.push({
        severity: "BREAKING",
        code: "ENUM_CONSTRAINT_ADDED",
        path: `${context.apiPath} :: ${context.fieldPath}`,
        method: context.method.toUpperCase(),
        message: `Added enum restriction on "${context.fieldPath}"`,
        after: newEnum
      });
    }
  }

  // Object properties diff
  const oldProps = isRecord(oldS.properties) ? oldS.properties : {};
  const newProps = isRecord(newS.properties) ? newS.properties : {};
  const oldReq = getRequiredSet(oldS);
  const newReq = getRequiredSet(newS);

  const allPropNames = new Set([...Object.keys(oldProps), ...Object.keys(newProps)]);
  for (const propName of allPropNames) {
    const propPath = `${context.fieldPath}.${propName}`;
    const hasOld = Object.prototype.hasOwnProperty.call(oldProps, propName);
    const hasNew = Object.prototype.hasOwnProperty.call(newProps, propName);

    if (hasOld && !hasNew) {
      changes.push({
        severity: "BREAKING",
        code:
          context.direction === "request" ? "REQUEST_FIELD_REMOVED" : "RESPONSE_FIELD_REMOVED",
        path: `${context.apiPath} :: ${propPath}`,
        method: context.method.toUpperCase(),
        message: `Removed ${context.direction} property "${propPath}"`
      });
      continue;
    }

    if (!hasOld && hasNew) {
      const isRequired = newReq.has(propName);
      if (context.direction === "request" && isRequired) {
        changes.push({
          severity: "BREAKING",
          code: "REQUEST_REQUIRED_FIELD_ADDED",
          path: `${context.apiPath} :: ${propPath}`,
          method: context.method.toUpperCase(),
          message: `Added new required request field "${propPath}"`
        });
      } else {
        changes.push({
          severity: "NON-BREAKING",
          code:
            context.direction === "request"
              ? "REQUEST_OPTIONAL_FIELD_ADDED"
              : "RESPONSE_FIELD_ADDED",
          path: `${context.apiPath} :: ${propPath}`,
          method: context.method.toUpperCase(),
          message: `Added ${isRequired ? "required" : "optional"} ${context.direction} field "${propPath}"`
        });
      }
      continue;
    }

    // Exists in both: check required transitions
    const wasReq = oldReq.has(propName);
    const isReq = newReq.has(propName);
    if (!wasReq && isReq && context.direction === "request") {
      changes.push({
        severity: "BREAKING",
        code: "REQUEST_FIELD_BECAME_REQUIRED",
        path: `${context.apiPath} :: ${propPath}`,
        method: context.method.toUpperCase(),
        message: `Optional request field "${propPath}" became required`
      });
    } else if (wasReq && !isReq && context.direction === "response") {
      changes.push({
        severity: "BREAKING",
        code: "RESPONSE_REQUIRED_FIELD_RELAXED",
        path: `${context.apiPath} :: ${propPath}`,
        method: context.method.toUpperCase(),
        message: `Required response field "${propPath}" became optional`
      });
    } else if (wasReq && !isReq && context.direction === "request") {
      changes.push({
        severity: "NON-BREAKING",
        code: "REQUEST_FIELD_BECAME_OPTIONAL",
        path: `${context.apiPath} :: ${propPath}`,
        method: context.method.toUpperCase(),
        message: `Required request field "${propPath}" became optional`
      });
    }

    diffSchemas(
      oldDoc,
      newDoc,
      oldProps[propName],
      newProps[propName],
      { ...context, fieldPath: propPath },
      changes,
      depth + 1
    );
  }

  // Array items diff
  if (oldS.items !== undefined && newS.items !== undefined) {
    diffSchemas(
      oldDoc,
      newDoc,
      oldS.items,
      newS.items,
      { ...context, fieldPath: `${context.fieldPath}[]` },
      changes,
      depth + 1
    );
  }
}

interface NormalizedParam {
  key: string;
  name: string;
  in: string;
  required: boolean;
  schema?: unknown;
}

function collectParameters(
  doc: OpenApiDoc,
  pathItem: Record<string, unknown>,
  operation: Record<string, unknown>
): Map<string, NormalizedParam> {
  const map = new Map<string, NormalizedParam>();
  const rawList: unknown[] = [
    ...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
    ...(Array.isArray(operation.parameters) ? operation.parameters : [])
  ];

  for (const item of rawList) {
    const resolved = resolveJsonRef(doc, item);
    if (!isRecord(resolved)) continue;
    const name = typeof resolved.name === "string" ? resolved.name : "";
    const location = typeof resolved.in === "string" ? resolved.in : "";
    if (!name || !location) continue;
    const key = `${location}:${name}`;
    map.set(key, {
      key,
      name,
      in: location,
      required: location === "path" ? true : Boolean(resolved.required),
      schema: resolved.schema
    });
  }
  return map;
}

export function diffOpenApiSpecs(
  oldSpecRaw: unknown,
  newSpecRaw: unknown,
  sourceOld = "old-openapi.json",
  sourceNew = "new-openapi.json"
): ContractDiffReport {
  if (!isRecord(oldSpecRaw) || !isRecord(newSpecRaw)) {
    throw new Error("Both OpenAPI specifications must be JSON objects");
  }
  const oldPaths = isRecord(oldSpecRaw.paths) ? oldSpecRaw.paths : {};
  const newPaths = isRecord(newSpecRaw.paths) ? newSpecRaw.paths : {};
  const changes: ContractDiffChange[] = [];

  const allPaths = new Set([...Object.keys(oldPaths), ...Object.keys(newPaths)]);

  for (const apiPath of Array.from(allPaths).sort()) {
    const oldPathItem = oldPaths[apiPath];
    const newPathItem = newPaths[apiPath];

    if (isRecord(oldPathItem) && !isRecord(newPathItem)) {
      changes.push({
        severity: "BREAKING",
        code: "ENDPOINT_REMOVED",
        path: apiPath,
        message: `Removed endpoint path "${apiPath}"`
      });
      continue;
    }

    if (!isRecord(oldPathItem) && isRecord(newPathItem)) {
      changes.push({
        severity: "NON-BREAKING",
        code: "ENDPOINT_ADDED",
        path: apiPath,
        message: `Added new endpoint path "${apiPath}"`
      });
      continue;
    }

    if (!isRecord(oldPathItem) || !isRecord(newPathItem)) {
      continue;
    }

    for (const method of HTTP_METHODS) {
      const oldOp = oldPathItem[method];
      const newOp = newPathItem[method];

      if (isRecord(oldOp) && !isRecord(newOp)) {
        changes.push({
          severity: "BREAKING",
          code: "METHOD_REMOVED",
          path: apiPath,
          method: method.toUpperCase(),
          message: `Removed ${method.toUpperCase()} operation on "${apiPath}"`
        });
        continue;
      }

      if (!isRecord(oldOp) && isRecord(newOp)) {
        changes.push({
          severity: "NON-BREAKING",
          code: "METHOD_ADDED",
          path: apiPath,
          method: method.toUpperCase(),
          message: `Added ${method.toUpperCase()} operation on "${apiPath}"`
        });
        continue;
      }

      if (!isRecord(oldOp) || !isRecord(newOp)) {
        continue;
      }

      // 1. Parameters diff
      const oldParams = collectParameters(oldSpecRaw, oldPathItem, oldOp);
      const newParams = collectParameters(newSpecRaw, newPathItem, newOp);

      for (const [key, np] of newParams.entries()) {
        const op = oldParams.get(key);
        if (!op) {
          changes.push({
            severity: np.required ? "BREAKING" : "NON-BREAKING",
            code: np.required ? "REQUIRED_PARAM_ADDED" : "OPTIONAL_PARAM_ADDED",
            path: `${apiPath} :: param(${np.in}:${np.name})`,
            method: method.toUpperCase(),
            message: `Added ${np.required ? "required" : "optional"} ${np.in} parameter "${np.name}"`
          });
        } else {
          if (!op.required && np.required) {
            changes.push({
              severity: "BREAKING",
              code: "PARAM_BECAME_REQUIRED",
              path: `${apiPath} :: param(${np.in}:${np.name})`,
              method: method.toUpperCase(),
              message: `Parameter "${np.name}" (${np.in}) changed from optional to required`
            });
          } else if (op.required && !np.required) {
            changes.push({
              severity: "NON-BREAKING",
              code: "PARAM_BECAME_OPTIONAL",
              path: `${apiPath} :: param(${np.in}:${np.name})`,
              method: method.toUpperCase(),
              message: `Parameter "${np.name}" (${np.in}) changed from required to optional`
            });
          }
          if (op.schema && np.schema) {
            diffSchemas(
              oldSpecRaw,
              newSpecRaw,
              op.schema,
              np.schema,
              { direction: "request", apiPath, method, fieldPath: `param.${np.in}.${np.name}` },
              changes
            );
          }
        }
      }

      for (const [key, op] of oldParams.entries()) {
        if (!newParams.has(key)) {
          changes.push({
            severity: "BREAKING",
            code: "PARAM_REMOVED",
            path: `${apiPath} :: param(${op.in}:${op.name})`,
            method: method.toUpperCase(),
            message: `Removed ${op.in} parameter "${op.name}"`
          });
        }
      }

      // 2. Request Body diff
      const oldReqBody = resolveJsonRef(oldSpecRaw, oldOp.requestBody);
      const newReqBody = resolveJsonRef(newSpecRaw, newOp.requestBody);
      if (isRecord(newReqBody) && !isRecord(oldReqBody)) {
        changes.push({
          severity: newReqBody.required ? "BREAKING" : "NON-BREAKING",
          code: newReqBody.required ? "REQUIRED_REQUEST_BODY_ADDED" : "OPTIONAL_REQUEST_BODY_ADDED",
          path: `${apiPath} :: requestBody`,
          method: method.toUpperCase(),
          message: `Added ${newReqBody.required ? "required" : "optional"} requestBody`
        });
      } else if (isRecord(oldReqBody) && isRecord(newReqBody)) {
        if (!oldReqBody.required && newReqBody.required) {
          changes.push({
            severity: "BREAKING",
            code: "REQUEST_BODY_BECAME_REQUIRED",
            path: `${apiPath} :: requestBody`,
            method: method.toUpperCase(),
            message: "Request body changed from optional to required"
          });
        }
        const oldContent = isRecord(oldReqBody.content) ? oldReqBody.content : {};
        const newContent = isRecord(newReqBody.content) ? newReqBody.content : {};
        for (const mt of Object.keys(oldContent)) {
          if (!Object.prototype.hasOwnProperty.call(newContent, mt)) {
            changes.push({
              severity: "BREAKING",
              code: "REQUEST_MEDIA_TYPE_REMOVED",
              path: `${apiPath} :: requestBody[${mt}]`,
              method: method.toUpperCase(),
              message: `Removed supported request media type "${mt}"`
            });
          } else {
            const oldMt = oldContent[mt];
            const newMt = newContent[mt];
            if (isRecord(oldMt) && isRecord(newMt) && oldMt.schema && newMt.schema) {
              diffSchemas(
                oldSpecRaw,
                newSpecRaw,
                oldMt.schema,
                newMt.schema,
                { direction: "request", apiPath, method, fieldPath: `requestBody[${mt}]` },
                changes
              );
            }
          }
        }
      }

      // 3. Responses diff
      const oldResponses = isRecord(oldOp.responses) ? oldOp.responses : {};
      const newResponses = isRecord(newOp.responses) ? newOp.responses : {};
      const allStatusCodes = new Set([...Object.keys(oldResponses), ...Object.keys(newResponses)]);

      for (const statusCode of Array.from(allStatusCodes).sort()) {
        const oldResp = resolveJsonRef(oldSpecRaw, oldResponses[statusCode]);
        const newResp = resolveJsonRef(newSpecRaw, newResponses[statusCode]);

        if (isRecord(oldResp) && !isRecord(newResp)) {
          const is2xx = /^2\d\d$/.test(statusCode);
          changes.push({
            severity: is2xx ? "BREAKING" : "NON-BREAKING",
            code: "RESPONSE_STATUS_REMOVED",
            path: `${apiPath} :: response[${statusCode}]`,
            method: method.toUpperCase(),
            message: `Removed response status "${statusCode}"`
          });
          continue;
        }
        if (!isRecord(oldResp) && isRecord(newResp)) {
          changes.push({
            severity: "NON-BREAKING",
            code: "RESPONSE_STATUS_ADDED",
            path: `${apiPath} :: response[${statusCode}]`,
            method: method.toUpperCase(),
            message: `Added response status "${statusCode}"`
          });
          continue;
        }
        if (!isRecord(oldResp) || !isRecord(newResp)) continue;

        const oldContent = isRecord(oldResp.content) ? oldResp.content : {};
        const newContent = isRecord(newResp.content) ? newResp.content : {};
        for (const mt of Object.keys(oldContent)) {
          if (!Object.prototype.hasOwnProperty.call(newContent, mt)) {
            changes.push({
              severity: "BREAKING",
              code: "RESPONSE_MEDIA_TYPE_REMOVED",
              path: `${apiPath} :: response[${statusCode}][${mt}]`,
              method: method.toUpperCase(),
              message: `Removed response media type "${mt}" for status ${statusCode}`
            });
          } else {
            const oldMt = oldContent[mt];
            const newMt = newContent[mt];
            if (isRecord(oldMt) && isRecord(newMt) && oldMt.schema && newMt.schema) {
              diffSchemas(
                oldSpecRaw,
                newSpecRaw,
                oldMt.schema,
                newMt.schema,
                {
                  direction: "response",
                  apiPath,
                  method,
                  fieldPath: `response[${statusCode}][${mt}]`
                },
                changes
              );
            }
          }
        }
      }
    }
  }

  const breakingCount = changes.filter((c) => c.severity === "BREAKING").length;
  const nonBreakingCount = changes.filter((c) => c.severity === "NON-BREAKING").length;

  return {
    sourceOld,
    sourceNew,
    breakingCount,
    nonBreakingCount,
    passed: breakingCount === 0,
    changes
  };
}

export function diffMcpTools(
  oldTools: McpToolInfo[],
  newTools: McpToolInfo[],
  sourceOld = "old-mcp-tools",
  sourceNew = "new-mcp-tools"
): ContractDiffReport {
  const changes: ContractDiffChange[] = [];
  const oldMap = new Map(oldTools.map((t) => [t.name, t]));
  const newMap = new Map(newTools.map((t) => [t.name, t]));

  for (const [name, oldTool] of oldMap.entries()) {
    const newTool = newMap.get(name);
    if (!newTool) {
      changes.push({
        severity: "BREAKING",
        code: "MCP_TOOL_REMOVED",
        path: `mcp.tool.${name}`,
        message: `Removed MCP tool "${name}"`
      });
      continue;
    }
    if (oldTool.inputSchema && newTool.inputSchema) {
      diffSchemas(
        {},
        {},
        oldTool.inputSchema,
        newTool.inputSchema,
        { direction: "request", apiPath: `mcp.tool.${name}`, method: "TOOLS/CALL", fieldPath: "arguments" },
        changes
      );
    }
  }

  for (const name of newMap.keys()) {
    if (!oldMap.has(name)) {
      changes.push({
        severity: "NON-BREAKING",
        code: "MCP_TOOL_ADDED",
        path: `mcp.tool.${name}`,
        message: `Added new MCP tool "${name}"`
      });
    }
  }

  const breakingCount = changes.filter((c) => c.severity === "BREAKING").length;
  const nonBreakingCount = changes.filter((c) => c.severity === "NON-BREAKING").length;

  return {
    sourceOld,
    sourceNew,
    breakingCount,
    nonBreakingCount,
    passed: breakingCount === 0,
    changes
  };
}

export function validateValueAgainstSchema(
  doc: OpenApiDoc,
  rawSchema: unknown,
  value: unknown,
  currentPath = "$"
): SchemaValidationResult {
  const issues: SchemaValidationIssue[] = [];

  const check = (schemaNode: unknown, val: unknown, pathStr: string, depth: number): void => {
    if (depth > 20) return;
    const schema = resolveJsonRef(doc, schemaNode);
    if (!isRecord(schema)) return;

    const allowedTypes = normalizeSchemaTypes(schema);
    if (val === null) {
      if (allowedTypes.length > 0 && !allowedTypes.includes("null")) {
        issues.push({
          path: pathStr,
          message: `Expected type ${allowedTypes.join("|")}, received null`,
          expected: allowedTypes,
          actual: "null"
        });
      }
      return;
    }

    if (allowedTypes.length > 0) {
      const actualType = Array.isArray(val)
        ? "array"
        : typeof val === "number" && Number.isInteger(val)
          ? "integer"
          : typeof val;

      const matchesType = allowedTypes.some((t) => {
        if (t === actualType) return true;
        if (t === "number" && actualType === "integer") return true;
        return false;
      });

      if (!matchesType) {
        issues.push({
          path: pathStr,
          message: `Expected type ${allowedTypes.join("|")}, received ${actualType}`,
          expected: allowedTypes,
          actual: actualType
        });
        return;
      }
    }

    if (Array.isArray(schema.enum)) {
      if (!schema.enum.some((e) => Object.is(e, val))) {
        issues.push({
          path: pathStr,
          message: `Value ${JSON.stringify(val)} is not in enum [${schema.enum.map((e) => JSON.stringify(e)).join(", ")}]`,
          expected: schema.enum,
          actual: val
        });
      }
    }

    if (typeof val === "string") {
      if (typeof schema.minLength === "number" && val.length < schema.minLength) {
        issues.push({ path: pathStr, message: `String length ${val.length} < minLength ${schema.minLength}` });
      }
      if (typeof schema.maxLength === "number" && val.length > schema.maxLength) {
        issues.push({ path: pathStr, message: `String length ${val.length} > maxLength ${schema.maxLength}` });
      }
      if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(val)) {
        issues.push({ path: pathStr, message: `String does not match pattern /${schema.pattern}/` });
      }
    }

    if (typeof val === "number") {
      if (typeof schema.minimum === "number" && val < schema.minimum) {
        issues.push({ path: pathStr, message: `Number ${val} < minimum ${schema.minimum}` });
      }
      if (typeof schema.maximum === "number" && val > schema.maximum) {
        issues.push({ path: pathStr, message: `Number ${val} > maximum ${schema.maximum}` });
      }
    }

    if (Array.isArray(val) && schema.items !== undefined) {
      val.forEach((item, idx) => check(schema.items, item, `${pathStr}[${idx}]`, depth + 1));
    }

    if (isRecord(val)) {
      const reqFields = getRequiredSet(schema);
      for (const reqKey of reqFields) {
        if (!Object.prototype.hasOwnProperty.call(val, reqKey)) {
          issues.push({
            path: `${pathStr}.${reqKey}`,
            message: `Missing required property "${reqKey}"`
          });
        }
      }
      if (isRecord(schema.properties)) {
        for (const [propKey, propSchema] of Object.entries(schema.properties)) {
          if (Object.prototype.hasOwnProperty.call(val, propKey)) {
            check(propSchema, val[propKey], `${pathStr}.${propKey}`, depth + 1);
          }
        }
      }
    }
  };

  check(rawSchema, value, currentPath, 0);
  return { valid: issues.length === 0, issues };
}

export function validateResponseAgainstOpenApi(
  specRaw: unknown,
  options: {
    path: string;
    method: string;
    statusCode: number;
    body: unknown;
    mediaType?: string;
  }
): SchemaValidationResult {
  if (!isRecord(specRaw) || !isRecord(specRaw.paths)) {
    return { valid: false, issues: [{ path: "$", message: "Invalid OpenAPI document: missing paths" }] };
  }
  const pathItem = specRaw.paths[options.path];
  if (!isRecord(pathItem)) {
    return {
      valid: false,
      issues: [{ path: "$", message: `Path "${options.path}" not found in OpenAPI spec` }]
    };
  }
  const op = pathItem[options.method.toLowerCase()];
  if (!isRecord(op) || !isRecord(op.responses)) {
    return {
      valid: false,
      issues: [
        {
          path: "$",
          message: `Operation ${options.method.toUpperCase()} "${options.path}" not found in OpenAPI spec`
        }
      ]
    };
  }

  const respNode = resolveJsonRef(
    specRaw,
    op.responses[String(options.statusCode)] ?? op.responses["default"]
  );
  if (!isRecord(respNode)) {
    return {
      valid: false,
      issues: [
        {
          path: "$",
          message: `Status ${options.statusCode} not defined for ${options.method.toUpperCase()} "${options.path}"`
        }
      ]
    };
  }

  const content = isRecord(respNode.content) ? respNode.content : undefined;
  const mediaType = options.mediaType ?? "application/json";
  const mtObj = content ? content[mediaType] ?? Object.values(content)[0] : undefined;
  if (!isRecord(mtObj) || !mtObj.schema) {
    return { valid: true, issues: [] };
  }

  return validateValueAgainstSchema(specRaw, mtObj.schema, options.body, "$");
}
