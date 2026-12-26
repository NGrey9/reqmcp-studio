import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import Module from "node:module";
import type { AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import * as zlib from "node:zlib";
import {
  DEFAULT_POLAR_ORGANIZATION_ID,
  POLAR_INDIE_PRO_CHECKOUT_URL,
  POLAR_TEAM_CI_CHECKOUT_URL,
  validatePolarLicenseKey
} from "@reqmcp/core";

const REPO_ROOT = path.resolve(__dirname, "../..");
const EXT_DIR = path.join(REPO_ROOT, "packages/extension");
const VSIX_PATH = path.join(REPO_ROOT, "dist/reqmcp-studio-1.0.0.vsix");
const LANDING_DIR = path.join(REPO_ROOT, "landing");

const { getWebviewHtml } = require(path.join(EXT_DIR, "dist/webview.js")) as {
  getWebviewHtml: (options: { cspSource: string; nonce?: string }) => string;
};

// IEEE 802.3 CRC-32 for independent ZIP verification
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}
function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function readAndVerifyZip(zipBuf: Buffer): Map<string, Buffer> {
  // Locate End of Central Directory (0x06054b50)
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i -= 1) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  assert.ok(eocdOffset >= 0, "Valid ZIP End of Central Directory record must exist");

  const entryCount = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  const files = new Map<string, Buffer>();

  let pos = cdOffset;
  for (let i = 0; i < entryCount; i += 1) {
    assert.equal(zipBuf.readUInt32LE(pos), 0x02014b50, "Central directory entry signature must match");
    const method = zipBuf.readUInt16LE(pos + 10);
    const expectedCrc = zipBuf.readUInt32LE(pos + 16);
    const compSize = zipBuf.readUInt32LE(pos + 20);
    const uncompSize = zipBuf.readUInt32LE(pos + 24);
    const nameLen = zipBuf.readUInt16LE(pos + 28);
    const extraLen = zipBuf.readUInt16LE(pos + 30);
    const commentLen = zipBuf.readUInt16LE(pos + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(pos + 42);
    const name = zipBuf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");

    // Verify local file header
    assert.equal(zipBuf.readUInt32LE(localHeaderOffset), 0x04034b50, `LFH signature for ${name}`);
    const lfhNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const rawSlice = zipBuf.subarray(dataStart, dataStart + compSize);

    const data = method === 0 ? rawSlice : zlib.inflateRawSync(rawSlice);
    assert.equal(data.length, uncompSize, `Uncompressed size mismatch for ${name}`);
    assert.equal(crc32(data), expectedCrc, `CRC-32 mismatch for ${name}`);
    files.set(name, data);

    pos += 46 + nameLen + extraLen + commentLen;
  }

  return files;
}

describe("VS Code / Open VSX Extension, Webview CSP, VSIX Integrity, Polar.sh & Landing", () => {
  it("validates VS Code manifest and 128x128 RGBA PNG icon", () => {
    const manifest = JSON.parse(
      fs.readFileSync(path.join(EXT_DIR, "package.json"), "utf8")
    ) as {
      name: string;
      publisher: string;
      homepage: string;
      repository: { url: string };
      bugs: { url: string };
      icon: string;
      engines: { vscode: string };
      contributes: {
        views: Record<string, unknown[]>;
        commands: Array<{ command: string }>;
        configuration: {
          properties: Record<string, { default?: unknown }>;
        };
      };
      activationEvents: string[];
    };

    assert.equal(manifest.name, "reqmcp-studio");
    assert.equal(manifest.publisher, "ngrey9-studio");
    assert.equal(manifest.homepage, "https://github.com/NGrey9/reqmcp-studio");
    assert.equal(manifest.repository.url, "https://github.com/NGrey9/reqmcp-studio.git");
    assert.equal(manifest.bugs.url, "https://github.com/NGrey9/reqmcp-studio/issues");
    assert.equal(
      manifest.contributes.configuration.properties["reqmcp.polarOrganizationId"]?.default,
      "dec0b75b-9869-4367-b52f-c90953d40fde"
    );
    assert.ok(manifest.engines.vscode.startsWith("^1."));
    assert.equal(manifest.icon, "media/icon.png");
    assert.ok(manifest.contributes.commands.length >= 8);
    assert.ok(manifest.contributes.views["reqmcp-explorer"].length >= 2);
    assert.ok(manifest.activationEvents.includes("onCommand:reqmcp.openStudio"));

    const iconBuf = fs.readFileSync(path.join(EXT_DIR, manifest.icon));
    assert.deepEqual(
      Array.from(iconBuf.subarray(0, 8)),
      [137, 80, 78, 71, 13, 10, 26, 10],
      "Icon must have valid PNG signature"
    );
    assert.equal(iconBuf.subarray(12, 16).toString("ascii"), "IHDR");
    assert.equal(iconBuf.readUInt32BE(16), 128, "Icon width must be 128px");
    assert.equal(iconBuf.readUInt32BE(20), 128, "Icon height must be 128px");
  });

  it("enforces strict Webview CSP (`default-src 'none'`) and zero innerHTML XSS vectors", () => {
    const html = getWebviewHtml({ cspSource: "vscode-webview://reqmcp-test", nonce: "TestNonce123==" });
    const webviewSrc = fs.readFileSync(path.join(EXT_DIR, "src/webview.ts"), "utf8");

    assert.match(html, /Content-Security-Policy" content="default-src 'none';/);
    assert.match(html, /style-src vscode-webview:\/\/reqmcp-test 'nonce-TestNonce123=='/);
    assert.match(html, /script-src 'nonce-TestNonce123=='/);
    assert.match(html, /<style nonce="TestNonce123==">/);
    assert.match(html, /<script nonce="TestNonce123==">/);
    assert.ok(html.includes(POLAR_INDIE_PRO_CHECKOUT_URL), "Webview must include live Indie Pro checkout URL");
    assert.ok(html.includes(POLAR_TEAM_CI_CHECKOUT_URL), "Webview must include live Team CI checkout URL");

    assert.equal(html.includes("unsafe-inline"), false, "Must never allow unsafe-inline");
    assert.equal(html.includes("unsafe-eval"), false, "Must never allow unsafe-eval");
    assert.equal(/\sstyle=/.test(html), false, "Must have zero inline style attributes under strict CSP");
    assert.equal(/\son[a-z]+=/.test(html), false, "Must have zero inline event handler attributes under strict CSP");

    for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
      assert.equal(
        html.includes(forbidden),
        false,
        `Generated Webview HTML must never use ${forbidden}`
      );
      // Verify webview.ts has no actual property/method invocation of forbidden DOM sinks
      const sinkRegex = new RegExp(`\\.${forbidden}\\b`);
      assert.equal(
        sinkRegex.test(webviewSrc),
        false,
        `webview.ts must never invoke .${forbidden}`
      );
    }
  });

  it("verifies dist/reqmcp-studio-1.0.0.vsix ZIP integrity, OPC files, and standalone activation", async () => {
    assert.ok(fs.existsSync(VSIX_PATH), `VSIX must exist at ${VSIX_PATH}`);
    const zipBuf = fs.readFileSync(VSIX_PATH);
    const entries = readAndVerifyZip(zipBuf);

    const requiredEntries = [
      "[Content_Types].xml",
      "extension.vsixmanifest",
      "extension/package.json",
      "extension/README.md",
      "extension/CHANGELOG.md",
      "extension/LICENSE.txt",
      "extension/media/icon.png",
      "extension/media/activitybar.svg",
      "extension/dist/extension.js",
      "extension/dist/webview.js",
      "extension/node_modules/@reqmcp/core/package.json",
      "extension/node_modules/@reqmcp/core/dist/index.js"
    ];

    for (const reqEntry of requiredEntries) {
      assert.ok(entries.has(reqEntry), `VSIX missing required entry: ${reqEntry}`);
    }

    const contentTypes = entries.get("[Content_Types].xml")!.toString("utf8");
    assert.match(contentTypes, /Extension="\.vsixmanifest"/);
    const vsixManifest = entries.get("extension.vsixmanifest")!.toString("utf8");
    assert.match(vsixManifest, /Id="reqmcp-studio"/);
    assert.match(vsixManifest, /Publisher="ngrey9-studio"/);
    assert.match(vsixManifest, /https:\/\/github\.com\/NGrey9\/reqmcp-studio/);
    assert.match(vsixManifest, /Microsoft\.VisualStudio\.Code\.Manifest/);

    // Extract VSIX extension/ into isolated temp folder and verify standalone activation with mock vscode host
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "reqmcp-vsix-smoke-"));
    const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
    const registeredViews: string[] = [];
    let createdWebviewHtml = "";
    let webviewMessageListener: ((msg: unknown) => Promise<void> | void) | undefined;
    const postedMessages: Array<Record<string, unknown>> = [];
    let mockSsrfProtection = false;

    const mockVscode = {
      EventEmitter: class {
        public event = () => ({ dispose() {} });
        public fire() {}
      },
      TreeItem: class {
        constructor(public label: string, public collapsibleState: number) {}
      },
      TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
      ThemeIcon: class {
        constructor(public id: string) {}
      },
      ViewColumn: { One: 1 },
      Uri: {
        joinPath: (...parts: unknown[]) => ({ fsPath: String(parts.join("/")) })
      },
      workspace: {
        workspaceFolders: [{ uri: { fsPath: tmp } }],
        createFileSystemWatcher: () => ({
          onDidChange() {},
          onDidCreate() {},
          onDidDelete() {},
          dispose() {}
        }),
        getConfiguration: () => ({
          get: (k: string, def: unknown) => (k === "ssrfProtection" ? mockSsrfProtection : def)
        })
      },
      window: {
        createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
        registerTreeDataProvider: (id: string) => {
          registeredViews.push(id);
          return { dispose() {} };
        },
        createWebviewPanel: () => ({
          reveal() {},
          onDidDispose() {},
          webview: {
            cspSource: "vscode-webview://smoke",
            set html(val: string) {
              createdWebviewHtml = val;
            },
            get html() {
              return createdWebviewHtml;
            },
            onDidReceiveMessage(cb: (msg: unknown) => Promise<void> | void) {
              webviewMessageListener = cb;
            },
            postMessage: async (msg: Record<string, unknown>) => {
              postedMessages.push(msg);
              return true;
            }
          }
        }),
        showInformationMessage() {},
        showWarningMessage() {},
        showErrorMessage() {}
      },
      commands: {
        registerCommand: (id: string, cb: (...args: unknown[]) => unknown) => {
          registeredCommands.set(id, cb);
          return { dispose() {} };
        },
        executeCommand: async () => undefined
      }
    };

    const modAny = Module as unknown as {
      _load: (request: string, parent: unknown, isMain: boolean) => unknown;
    };
    const origLoad = modAny._load;

    try {
      for (const [entryName, data] of entries.entries()) {
        if (!entryName.startsWith("extension/")) continue;
        const targetPath = path.join(tmp, entryName);
        fs.mkdirSync(path.dirname(targetPath), { recursive: true });
        fs.writeFileSync(targetPath, data);
      }

      modAny._load = function (request: string, parent: unknown, isMain: boolean) {
        if (request === "vscode") return mockVscode;
        return origLoad.call(this, request, parent, isMain);
      };

      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const extMod = require(path.join(tmp, "extension/dist/extension.js")) as {
        activate: (ctx: unknown) => void;
        deactivate: () => void;
      };

      const mockContext = {
        subscriptions: [] as unknown[],
        extensionUri: { fsPath: path.join(tmp, "extension") },
        globalState: { get: (_k: string, d: unknown) => d, update: async () => {} },
        secrets: { get: async () => undefined, store: async () => {}, delete: async () => {} }
      };

      extMod.activate(mockContext);
      assert.deepEqual(registeredViews.sort(), ["reqmcp.collections", "reqmcp.mcpServers"]);
      assert.ok(registeredCommands.has("reqmcp.openStudio"));
      assert.ok(registeredCommands.has("reqmcp.inspectMcp"));
      assert.ok(registeredCommands.has("reqmcp.importCollection"));
      assert.ok(registeredCommands.has("reqmcp.diffOpenApi"));
      assert.equal(registeredCommands.size, 8);

      // Trigger Open Studio command and verify strict CSP webview HTML rendered
      registeredCommands.get("reqmcp.openStudio")!();
      assert.match(createdWebviewHtml, /default-src 'none'/);
      assert.equal(createdWebviewHtml.includes("innerHTML"), false);

      // Verify Webview generateCode preserves headers & escapes quotes
      assert.ok(webviewMessageListener, "Webview message handler must be registered");
      await webviewMessageListener!({
        type: "generateCode",
        payload: {
          target: "curl",
          method: "POST",
          url: "https://api.example.com/v1?q=';id;'",
          headers: { "X-Api-Version": "2026-12" },
          rawBody: '{"ok":true}'
        }
      });
      const snippetMsg = postedMessages.find((m) => m.type === "codeSnippet") as
        | { payload: { code: string } }
        | undefined;
      assert.ok(snippetMsg, "generateCode must post codeSnippet");
      assert.match(snippetMsg.payload.code, /X-Api-Version: 2026-12/);
      assert.ok(snippetMsg.payload.code.includes("'\\''"));

      // Verify reqmcp.inspectMcp forwards ssrfProtection setting when enabled
      mockSsrfProtection = true;
      await assert.rejects(
        () =>
          registeredCommands.get("reqmcp.inspectMcp")!({
            profile: {
              id: "internal-mcp",
              name: "Internal MCP",
              transport: { type: "http", url: "http://127.0.0.1:9999/mcp" }
            },
            sourceFile: "test.reqmcp.json"
          }) as Promise<unknown>,
        /SSRF protection/
      );

      extMod.deactivate();
    } finally {
      modAny._load = origLoad;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("validates Polar.sh license keys and guarantees Free Core stays unlocked offline", async () => {
    const receivedOrgIds: string[] = [];
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        key: string;
        organization_id?: string;
      };
      if (body.organization_id) receivedOrgIds.push(body.organization_id);

      if (body.key === "POLAR-INDIE-VALID" || body.key === "REQMCP-LIVE-INDIE-001") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "granted", benefit: { description: "Indie Pro Lifetime" } }));
        return;
      }
      if (body.key === "POLAR-TEAM-VALID" || body.key === "REQMCP-TEAM-LIVE-001") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "granted", benefit: { description: "License Key" } }));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ detail: "Not found" }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

    try {
      const addr = server.address() as AddressInfo;
      const apiBaseUrl = `http://127.0.0.1:${addr.port}`;

      // Default organizationId uses live VeriStack Studio Polar Org ID
      assert.equal(DEFAULT_POLAR_ORGANIZATION_ID, "dec0b75b-9869-4367-b52f-c90953d40fde");

      const indie = await validatePolarLicenseKey({
        licenseKey: "REQMCP-LIVE-INDIE-001",
        apiBaseUrl
      });
      assert.equal(indie.valid, true);
      assert.equal(indie.tier, "indie-pro");
      assert.equal(indie.coreAlwaysUnlocked, true);
      assert.equal(receivedOrgIds[0], DEFAULT_POLAR_ORGANIZATION_ID);

      const team = await validatePolarLicenseKey({
        licenseKey: "REQMCP-TEAM-LIVE-001",
        apiBaseUrl
      });
      assert.equal(team.valid, true);
      assert.equal(team.tier, "team-ci");

      const invalid = await validatePolarLicenseKey({
        licenseKey: "INVALID-KEY",
        organizationId: DEFAULT_POLAR_ORGANIZATION_ID,
        apiBaseUrl
      });
      assert.equal(invalid.valid, false);
      assert.equal(invalid.tier, "free-core");
      assert.equal(invalid.coreAlwaysUnlocked, true);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("includes Polar.sh-compliant landing & legal pages with live checkout links and zero placeholders", () => {
    for (const file of ["index.html", "styles.css", "privacy.html", "terms.html", "refund.html"]) {
      assert.ok(fs.existsSync(path.join(LANDING_DIR, file)), `Missing landing/${file}`);
    }
    const indexHtml = fs.readFileSync(path.join(LANDING_DIR, "index.html"), "utf8");
    assert.match(indexHtml, /\$0/);
    assert.match(indexHtml, /\$29/);
    assert.match(indexHtml, /\$49/);
    assert.match(indexHtml, /Polar\.sh/);
    assert.ok(indexHtml.includes(POLAR_INDIE_PRO_CHECKOUT_URL), "Must include live Indie Pro checkout link");
    assert.ok(indexHtml.includes(POLAR_TEAM_CI_CHECKOUT_URL), "Must include live Team CI checkout link");

    const refundHtml = fs.readFileSync(path.join(LANDING_DIR, "refund.html"), "utf8");
    assert.match(refundHtml, /14/);
    const privacyHtml = fs.readFileSync(path.join(LANDING_DIR, "privacy.html"), "utf8");
    assert.match(privacyHtml, /Polar/);

    const placeholderRegex = /example\.com|REPLACE_|YOUR_|reqmcp\.dev|polar\.sh\/your-org|support@reqmcp/i;
    for (const htmlFile of ["index.html", "privacy.html", "terms.html", "refund.html"]) {
      const content = fs.readFileSync(path.join(LANDING_DIR, htmlFile), "utf8");
      assert.equal(
        placeholderRegex.test(content),
        false,
        `landing/${htmlFile} must not contain any placeholders`
      );
      assert.ok(
        content.includes("nguyennhanqng123@gmail.com"),
        `landing/${htmlFile} must include real support email`
      );
      assert.ok(
        content.includes("VeriStack Studio (ngrey9-studio)"),
        `landing/${htmlFile} must include real legal display name`
      );
    }
  });
});
