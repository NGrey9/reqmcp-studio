import * as fs from "node:fs";
import * as path from "node:path";
import * as vscode from "vscode";
import {
  buildResolverForCollection,
  callMcpTool,
  DEFAULT_POLAR_ORGANIZATION_ID,
  diffOpenApiSpecs,
  discoverCollections,
  formatConsoleSummary,
  formatDiffConsole,
  generateCodeSnippet,
  getFreeCoreLicenseStatus,
  importOpenApiSpecToCollection,
  importPostmanCollectionV21,
  importThunderClientCollection,
  importThunderClientEnvironment,
  inspectMcpServer,
  parseCommandString,
  readCollection,
  resolveSafeChildPath,
  runCollection,
  runHttpRequest,
  runMcpRequest,
  validatePolarLicenseKey,
  writeCollection,
  writeEnvironment
} from "@reqmcp/core";
import type {
  HttpMethod,
  McpTransportConfig,
  ReqMcpCollection,
  ReqMcpRequest,
  ReqMcpServerProfile
} from "@reqmcp/core";
import { getWebviewHtml } from "./webview";

const SECRET_INDEX_KEY = "reqmcp.secretKeyNames";
const LICENSE_SECRET_KEY = "reqmcp.polarLicenseKey";

interface CollectionNode {
  kind: "collection";
  filePath: string;
  collection: ReqMcpCollection;
}

interface RequestNode {
  kind: "request";
  filePath: string;
  collection: ReqMcpCollection;
  request: ReqMcpRequest;
}

type ExplorerNode = CollectionNode | RequestNode;

class CollectionsTreeProvider implements vscode.TreeDataProvider<ExplorerNode> {
  private readonly emitter = new vscode.EventEmitter<ExplorerNode | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;

  public refresh(): void {
    this.emitter.fire(undefined);
  }

  public getTreeItem(element: ExplorerNode): vscode.TreeItem {
    if (element.kind === "collection") {
      const item = new vscode.TreeItem(
        element.collection.name,
        vscode.TreeItemCollapsibleState.Expanded
      );
      item.description = `${element.collection.requests.length} reqs`;
      item.tooltip = element.filePath;
      item.contextValue = "reqmcpCollection";
      item.iconPath = new vscode.ThemeIcon("folder-library");
      return item;
    }

    const label =
      element.request.kind === "mcp"
        ? `[MCP] ${element.request.name}`
        : `[${element.request.method ?? "GET"}] ${element.request.name}`;
    const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
    item.description = element.request.folder ?? element.request.url ?? "";
    item.contextValue = "reqmcpRequest";
    item.iconPath = new vscode.ThemeIcon(
      element.request.kind === "mcp" ? "plug" : element.request.kind === "graphql" ? "symbol-interface" : "globe"
    );
    item.command = {
      command: "reqmcp.runRequest",
      title: "Run Request",
      arguments: [element]
    };
    return item;
  }

  public getChildren(element?: ExplorerNode): ExplorerNode[] {
    if (!element) {
      const workspaceDir = getPrimaryWorkspaceDir();
      if (!workspaceDir) return [];
      const files = discoverCollections(workspaceDir);
      const nodes: CollectionNode[] = [];
      for (const filePath of files) {
        try {
          nodes.push({ kind: "collection", filePath, collection: readCollection(filePath) });
        } catch {
          // Skip malformed files silently in tree view
        }
      }
      return nodes;
    }

    if (element.kind === "collection") {
      return element.collection.requests.map((request) => ({
        kind: "request",
        filePath: element.filePath,
        collection: element.collection,
        request
      }));
    }

    return [];
  }
}

interface McpServerNode {
  profile: ReqMcpServerProfile;
  sourceFile: string;
}

class McpServersTreeProvider implements vscode.TreeDataProvider<McpServerNode> {
  private readonly emitter = new vscode.EventEmitter<McpServerNode | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;

  public refresh(): void {
    this.emitter.fire(undefined);
  }

  public getTreeItem(element: McpServerNode): vscode.TreeItem {
    const item = new vscode.TreeItem(element.profile.name, vscode.TreeItemCollapsibleState.None);
    item.description =
      element.profile.transport.type === "stdio"
        ? `stdio: ${element.profile.transport.command}`
        : `http: ${element.profile.transport.url}`;
    item.contextValue = "reqmcpMcpServer";
    item.iconPath = new vscode.ThemeIcon("server-process");
    item.command = {
      command: "reqmcp.inspectMcp",
      title: "Inspect MCP Server",
      arguments: [element]
    };
    return item;
  }

  public getChildren(): McpServerNode[] {
    const workspaceDir = getPrimaryWorkspaceDir();
    if (!workspaceDir) return [];
    const nodes: McpServerNode[] = [];
    for (const filePath of discoverCollections(workspaceDir)) {
      try {
        const col = readCollection(filePath);
        for (const profile of col.mcpServers ?? []) {
          nodes.push({ profile, sourceFile: filePath });
        }
      } catch {
        // skip
      }
    }
    return nodes;
  }
}

function getPrimaryWorkspaceDir(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

async function loadRuntimeSecrets(context: vscode.ExtensionContext): Promise<Record<string, string>> {
  const names = context.globalState.get<string[]>(SECRET_INDEX_KEY, []);
  const secrets: Record<string, string> = {};
  for (const name of names) {
    const val = await context.secrets.get(`reqmcp.var.${name}`);
    if (typeof val === "string") {
      secrets[name] = val;
    }
  }
  return secrets;
}

async function storeRuntimeSecret(
  context: vscode.ExtensionContext,
  key: string,
  value: string
): Promise<void> {
  const existing = new Set(context.globalState.get<string[]>(SECRET_INDEX_KEY, []));
  existing.add(key);
  await context.globalState.update(SECRET_INDEX_KEY, Array.from(existing).sort());
  await context.secrets.store(`reqmcp.var.${key}`, value);
}

function getSettings() {
  const cfg = vscode.workspace.getConfiguration("reqmcp");
  const configuredOrgId = cfg
    .get<string>("polarOrganizationId", DEFAULT_POLAR_ORGANIZATION_ID)
    .trim();
  return {
    defaultEnvironment: cfg.get<string>("defaultEnvironment", "local"),
    requestTimeoutMs: cfg.get<number>("requestTimeoutMs", 30_000),
    ssrfProtection: cfg.get<boolean>("ssrfProtection", false),
    polarOrganizationId: configuredOrgId || DEFAULT_POLAR_ORGANIZATION_ID
  };
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("ReqMCP Studio");
  const collectionsProvider = new CollectionsTreeProvider();
  const mcpServersProvider = new McpServersTreeProvider();
  let activePanel: vscode.WebviewPanel | undefined;

  context.subscriptions.push(
    output,
    vscode.window.registerTreeDataProvider("reqmcp.collections", collectionsProvider),
    vscode.window.registerTreeDataProvider("reqmcp.mcpServers", mcpServersProvider)
  );

  const watcher = vscode.workspace.createFileSystemWatcher("**/.reqmcp/*.reqmcp.json");
  const refreshAll = (): void => {
    collectionsProvider.refresh();
    mcpServersProvider.refresh();
  };
  watcher.onDidChange(refreshAll);
  watcher.onDidCreate(refreshAll);
  watcher.onDidDelete(refreshAll);
  context.subscriptions.push(watcher);

  const ensureStudioPanel = (): vscode.WebviewPanel => {
    if (activePanel) {
      activePanel.reveal(vscode.ViewColumn.One);
      return activePanel;
    }

    const panel = vscode.window.createWebviewPanel(
      "reqmcpStudio",
      "ReqMCP Studio",
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, "media")]
      }
    );

    panel.webview.html = getWebviewHtml({ cspSource: panel.webview.cspSource });
    panel.onDidDispose(() => {
      activePanel = undefined;
    });

    panel.webview.onDidReceiveMessage(async (message: { type?: string; payload?: Record<string, unknown> }) => {
      const settings = getSettings();
      const workspaceDir = getPrimaryWorkspaceDir();
      try {
        switch (message.type) {
          case "runHttp": {
            const p = message.payload ?? {};
            const methodRaw = String(p.method ?? "GET").toUpperCase();
            const isGraphql = methodRaw === "GRAPHQL";
            const rawBody = String(p.rawBody ?? "");
            const headers = (p.headers ?? {}) as Record<string, string>;
            const runtimeSecrets = await loadRuntimeSecrets(context);
            const resolver = buildResolverForCollection(
              { schemaVersion: "1.0", id: "scratch", name: "Scratch", requests: [] },
              {
                workspaceDir,
                envName: settings.defaultEnvironment,
                runtimeSecrets
              }
            );

            let body: ReqMcpRequest["body"] = { mode: "none" };
            if (isGraphql) {
              body = { mode: "graphql", query: rawBody };
            } else if (rawBody.trim()) {
              try {
                body = { mode: "json", content: JSON.parse(rawBody) };
              } catch {
                body = { mode: "raw", content: rawBody, contentType: "text/plain" };
              }
            }

            const result = await runHttpRequest(
              {
                id: "studio-ad-hoc",
                name: "Studio Request",
                kind: isGraphql ? "graphql" : "http",
                method: (isGraphql ? "POST" : methodRaw) as HttpMethod,
                url: String(p.url ?? ""),
                headers,
                body
              },
              {
                resolver,
                timeoutMs: settings.requestTimeoutMs,
                ssrfProtection: settings.ssrfProtection
              }
            );
            await panel.webview.postMessage({ type: "httpResult", payload: result });
            break;
          }

          case "generateCode": {
            const p = message.payload ?? {};
            const methodRaw = String(p.method ?? "GET").toUpperCase();
            const isGraphql = methodRaw === "GRAPHQL";
            const rawBody = String(p.rawBody ?? "");
            const headers = (p.headers ?? {}) as Record<string, string>;
            let body: ReqMcpRequest["body"] = { mode: "none" };
            if (isGraphql) {
              body = { mode: "graphql", query: rawBody };
            } else if (rawBody.trim()) {
              try {
                body = { mode: "json", content: JSON.parse(rawBody) };
              } catch {
                body = { mode: "raw", content: rawBody };
              }
            }
            const code = generateCodeSnippet(
              {
                id: "codegen",
                name: "Codegen",
                kind: isGraphql ? "graphql" : "http",
                method: (isGraphql ? "POST" : methodRaw) as HttpMethod,
                url: String(p.url ?? ""),
                headers,
                body
              },
              (p.target as "curl" | "fetch" | "python" | "rust") ?? "curl"
            );
            await panel.webview.postMessage({ type: "codeSnippet", payload: { code } });
            break;
          }

          case "inspectMcp": {
            const p = message.payload ?? {};
            const transport = buildTransportFromUi(
              String(p.transportType ?? "stdio"),
              String(p.target ?? ""),
              workspaceDir
            );
            const caps = await inspectMcpServer(transport, {
              timeoutMs: settings.requestTimeoutMs,
              ssrfProtection: settings.ssrfProtection
            });
            await panel.webview.postMessage({ type: "mcpInspectResult", payload: caps });
            break;
          }

          case "callMcpTool": {
            const p = message.payload ?? {};
            const transport = buildTransportFromUi(
              String(p.transportType ?? "stdio"),
              String(p.target ?? ""),
              workspaceDir
            );
            const res = await callMcpTool(
              transport,
              String(p.toolName ?? ""),
              (p.args ?? {}) as Record<string, unknown>,
              {
                timeoutMs: settings.requestTimeoutMs,
                ssrfProtection: settings.ssrfProtection
              }
            );
            await panel.webview.postMessage({ type: "mcpToolResult", payload: res });
            break;
          }

          case "diffOpenApi": {
            const p = message.payload ?? {};
            const oldSpec: unknown = JSON.parse(String(p.oldJson ?? "{}"));
            const newSpec: unknown = JSON.parse(String(p.newJson ?? "{}"));
            const report = diffOpenApiSpecs(oldSpec, newSpec, "old-spec", "new-spec");
            await panel.webview.postMessage({ type: "diffResult", payload: report });
            break;
          }

          case "pickDiffFiles": {
            await vscode.commands.executeCommand("reqmcp.diffOpenApi");
            break;
          }

          case "triggerImport": {
            const format = String(message.payload?.format ?? "thunder");
            await importCollectionFlow(format, panel, refreshAll);
            break;
          }

          case "saveSecret": {
            const key = String(message.payload?.key ?? "").trim();
            const value = String(message.payload?.value ?? "");
            if (key) {
              await storeRuntimeSecret(context, key, value);
              await panel.webview.postMessage({
                type: "secretSaved",
                payload: {
                  message: `Stored secret "${key}" in OS-backed VS Code SecretStorage (never written to Git).`
                }
              });
            }
            break;
          }

          case "validateLicense": {
            const licenseKey = String(message.payload?.licenseKey ?? "").trim();
            if (licenseKey) {
              await context.secrets.store(LICENSE_SECRET_KEY, licenseKey);
            }
            const status = licenseKey
              ? await validatePolarLicenseKey({
                  licenseKey,
                  organizationId: settings.polarOrganizationId
                })
              : getFreeCoreLicenseStatus();
            await panel.webview.postMessage({ type: "licenseStatus", payload: status });
            break;
          }
        }
      } catch (err) {
        await panel.webview.postMessage({
          type: "error",
          message: err instanceof Error ? err.message : String(err)
        });
      }
    });

    activePanel = panel;
    return panel;
  };

  context.subscriptions.push(
    vscode.commands.registerCommand("reqmcp.openStudio", () => {
      ensureStudioPanel();
    }),

    vscode.commands.registerCommand("reqmcp.refreshTree", refreshAll),

    vscode.commands.registerCommand("reqmcp.runRequest", async (node?: RequestNode) => {
      if (!node || node.kind !== "request") {
        vscode.window.showInformationMessage("Select a request in the ReqMCP Collections tree to run.");
        return;
      }
      const settings = getSettings();
      const workspaceDir = getPrimaryWorkspaceDir();
      const runtimeSecrets = await loadRuntimeSecrets(context);
      const resolver = buildResolverForCollection(node.collection, {
        workspaceDir,
        envName: settings.defaultEnvironment,
        runtimeSecrets
      });

      if (node.request.kind === "mcp") {
        const res = await runMcpRequest(node.request, node.collection.mcpServers ?? [], {
          resolver,
          timeoutMs: settings.requestTimeoutMs,
          ssrfProtection: settings.ssrfProtection
        });
        output.appendLine(JSON.stringify(res, null, 2));
        output.show(true);
        return;
      }

      const res = await runHttpRequest(node.request, {
        resolver,
        baseUrl: node.collection.baseUrl,
        timeoutMs: settings.requestTimeoutMs,
        ssrfProtection: settings.ssrfProtection
      });
      const panel = ensureStudioPanel();
      await panel.webview.postMessage({ type: "switchTab", tab: "http" });
      await panel.webview.postMessage({ type: "httpResult", payload: res });
    }),

    vscode.commands.registerCommand("reqmcp.runCollection", async (node?: CollectionNode) => {
      if (!node || node.kind !== "collection") {
        vscode.window.showInformationMessage("Select a collection in the ReqMCP tree to run.");
        return;
      }
      const settings = getSettings();
      const workspaceDir = getPrimaryWorkspaceDir();
      const runtimeSecrets = await loadRuntimeSecrets(context);
      const summary = await runCollection(node.collection, {
        workspaceDir,
        envName: settings.defaultEnvironment,
        runtimeSecrets,
        timeoutMs: settings.requestTimeoutMs,
        ssrfProtection: settings.ssrfProtection
      });
      output.appendLine(formatConsoleSummary(summary));
      output.show(true);
      if (summary.failed === 0) {
        vscode.window.showInformationMessage(
          `ReqMCP: ${summary.collectionName} passed (${summary.passed}/${summary.total})`
        );
      } else {
        vscode.window.showWarningMessage(
          `ReqMCP: ${summary.collectionName} had ${summary.failed} failure(s)`
        );
      }
    }),

    vscode.commands.registerCommand("reqmcp.inspectMcp", async (node?: McpServerNode) => {
      const panel = ensureStudioPanel();
      if (node?.profile) {
        const settings = getSettings();
        const t = node.profile.transport;
        const target =
          t.type === "stdio" ? [t.command, ...(t.args ?? [])].join(" ") : t.url;
        await panel.webview.postMessage({
          type: "switchTab",
          tab: "mcp",
          mcpTransportType: t.type,
          mcpTarget: target
        });
        const caps = await inspectMcpServer(t, {
          timeoutMs: settings.requestTimeoutMs,
          ssrfProtection: settings.ssrfProtection
        });
        await panel.webview.postMessage({ type: "mcpInspectResult", payload: caps });
      } else {
        await panel.webview.postMessage({ type: "switchTab", tab: "mcp" });
      }
    }),

    vscode.commands.registerCommand("reqmcp.importCollection", async () => {
      const pickedFormat = await vscode.window.showQuickPick(
        [
          { label: "Thunder Client Collection (.json)", format: "thunder" },
          { label: "Thunder Client Environment (.json)", format: "thunder-env" },
          { label: "Postman Collection v2.1 (.json)", format: "postman" },
          { label: "OpenAPI 3.x Spec (.json)", format: "openapi" }
        ],
        { placeHolder: "Select source format to import into Git-native .reqmcp/" }
      );
      if (!pickedFormat) return;
      await importCollectionFlow(pickedFormat.format, activePanel, refreshAll);
    }),

    vscode.commands.registerCommand("reqmcp.diffOpenApi", async () => {
      const oldPick = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { "OpenAPI JSON": ["json"] },
        openLabel: "Select OLD OpenAPI 3.x spec"
      });
      if (!oldPick?.[0]) return;
      const newPick = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { "OpenAPI JSON": ["json"] },
        openLabel: "Select NEW OpenAPI 3.x spec"
      });
      if (!newPick?.[0]) return;

      const oldSpec: unknown = JSON.parse(fs.readFileSync(oldPick[0].fsPath, "utf8"));
      const newSpec: unknown = JSON.parse(fs.readFileSync(newPick[0].fsPath, "utf8"));
      const report = diffOpenApiSpecs(
        oldSpec,
        newSpec,
        path.basename(oldPick[0].fsPath),
        path.basename(newPick[0].fsPath)
      );
      output.appendLine(formatDiffConsole(report));
      output.show(true);

      const panel = ensureStudioPanel();
      await panel.webview.postMessage({ type: "switchTab", tab: "diff" });
      await panel.webview.postMessage({ type: "diffResult", payload: report });
    }),

    vscode.commands.registerCommand("reqmcp.manageLicense", async () => {
      const key = await vscode.window.showInputBox({
        prompt: "Optional Polar.sh Indie Pro / Team CI license key (leave blank for Free Core Forever)",
        password: true
      });
      if (key === undefined) return;
      const trimmed = key.trim();
      if (!trimmed) {
        await context.secrets.delete(LICENSE_SECRET_KEY);
        vscode.window.showInformationMessage(getFreeCoreLicenseStatus().message);
        return;
      }
      await context.secrets.store(LICENSE_SECRET_KEY, trimmed);
      const status = await validatePolarLicenseKey({
        licenseKey: trimmed,
        organizationId: getSettings().polarOrganizationId
      });
      vscode.window.showInformationMessage(status.message);
      if (activePanel) {
        await activePanel.webview.postMessage({ type: "licenseStatus", payload: status });
      }
    })
  );
}

function buildTransportFromUi(
  transportType: string,
  target: string,
  cwd?: string
): McpTransportConfig {
  if (!target.trim()) {
    throw new Error("Please specify an MCP server command or HTTP URL");
  }
  if (transportType === "http") {
    return { type: "http", url: target.trim() };
  }
  const parsed = parseCommandString(target.trim());
  return {
    type: "stdio",
    command: parsed.command,
    args: parsed.args,
    ...(cwd ? { cwd } : {})
  };
}

async function importCollectionFlow(
  format: string,
  panel: vscode.WebviewPanel | undefined,
  onImported: () => void
): Promise<void> {
  const workspaceDir = getPrimaryWorkspaceDir();
  if (!workspaceDir) {
    vscode.window.showErrorMessage("Open a workspace folder before importing into .reqmcp/.");
    return;
  }

  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { JSON: ["json"] },
    openLabel: `Import ${format}`
  });
  if (!picked?.[0]) return;

  const raw: unknown = JSON.parse(fs.readFileSync(picked[0].fsPath, "utf8"));
  if (format === "thunder-env") {
    const { environment, strippedSecrets } = importThunderClientEnvironment(raw);
    const outPath = resolveSafeChildPath(
      path.join(workspaceDir, ".reqmcp", "environments"),
      `${environment.name}.env.json`
    );
    writeEnvironment(outPath, environment, Object.values(strippedSecrets));
    const secretNames = Object.keys(strippedSecrets);
    const summary = `Imported environment "${environment.name}" -> ${outPath}`;
    const details = `Git-safe variables: ${Object.keys(environment.variables).length}\nStripped secrets (store in .env or VS Code SecretStorage): ${secretNames.join(", ") || "none"}`;
    onImported();
    vscode.window.showInformationMessage(summary);
    if (panel) {
      await panel.webview.postMessage({ type: "importResult", payload: { summary, details } });
    }
    return;
  }

  const col =
    format === "postman"
      ? importPostmanCollectionV21(raw)
      : format === "openapi"
        ? importOpenApiSpecToCollection(raw)
        : importThunderClientCollection(raw);
  const outPath = resolveSafeChildPath(
    path.join(workspaceDir, ".reqmcp"),
    `${col.id}.reqmcp.json`
  );
  writeCollection(outPath, col);
  const summary = `Imported "${col.name}" (${col.requests.length} requests) -> ${outPath}`;
  const details = JSON.stringify(col, null, 2);
  onImported();
  vscode.window.showInformationMessage(summary);
  if (panel) {
    await panel.webview.postMessage({ type: "importResult", payload: { summary, details } });
  }
}

export function deactivate(): void {
  // All disposables are automatically cleaned up by VS Code via context.subscriptions
}
