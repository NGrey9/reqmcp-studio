import * as crypto from "node:crypto";
import { POLAR_INDIE_PRO_CHECKOUT_URL, POLAR_TEAM_CI_CHECKOUT_URL } from "@reqmcp/core";

export interface WebviewHtmlOptions {
  cspSource: string;
  nonce?: string;
}

export function createNonce(): string {
  return crypto.randomBytes(16).toString("base64");
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/**
 * Generates the ReqMCP Studio Webview HTML with:
 * - Strict CSP (`default-src 'none'`, explicit nonce for script & style, zero unsafe-inline/eval)
 * - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write` usage
 * - Full compatibility across VS Code, Cursor, VSCodium, Windsurf, Antigravity & WSL
 */
export function getWebviewHtml(options: WebviewHtmlOptions): string {
  const nonce = options.nonce ?? createNonce();
  const cspSource = options.cspSource;
  const csp = [
    "default-src 'none'",
    `img-src ${cspSource} data:`,
    `font-src ${cspSource}`,
    `style-src ${cspSource} 'nonce-${nonce}'`,
    `script-src 'nonce-${nonce}'`
  ].join("; ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(csp)}" />
  <title>ReqMCP Studio</title>
  <style nonce="${escapeHtmlAttr(nonce)}">
    :root {
      --bg: var(--vscode-editor-background, #0f172a);
      --fg: var(--vscode-editor-foreground, #e2e8f0);
      --panel: var(--vscode-sideBar-background, #162033);
      --border: var(--vscode-panel-border, #283548);
      --input-bg: var(--vscode-input-background, #0b1220);
      --input-fg: var(--vscode-input-foreground, #f8fafc);
      --accent: var(--vscode-button-background, #10b981);
      --accent-fg: var(--vscode-button-foreground, #ffffff);
      --muted: var(--vscode-descriptionForeground, #94a3b8);
      --ok: #22c55e;
      --err: #ef4444;
      --warn: #f59e0b;
      --mono: var(--vscode-editor-font-family, Consolas, 'Courier New', monospace);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif);
      font-size: 13px;
      line-height: 1.45;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 16px;
      border-bottom: 1px solid var(--border);
      background: var(--panel);
      gap: 12px;
      flex-wrap: wrap;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 14px;
    }
    .badge {
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      color: var(--ok);
      font-weight: 600;
    }
    nav.tabs {
      display: flex;
      gap: 4px;
      padding: 8px 16px 0;
      border-bottom: 1px solid var(--border);
      background: var(--panel);
      flex-wrap: wrap;
    }
    nav.tabs button {
      background: transparent;
      border: 1px solid transparent;
      border-bottom: none;
      color: var(--muted);
      padding: 8px 14px;
      cursor: pointer;
      border-radius: 6px 6px 0 0;
      font-weight: 600;
      font-size: 12px;
    }
    nav.tabs button.active {
      background: var(--bg);
      color: var(--fg);
      border-color: var(--border);
    }
    main { padding: 16px; max-width: 1180px; }
    .panel { display: none; }
    .panel.active { display: block; }
    .row { display: flex; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; align-items: center; }
    .col { flex: 1 1 260px; display: flex; flex-direction: column; gap: 6px; }
    label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
    input, select, textarea {
      background: var(--input-bg);
      color: var(--input-fg);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 7px 10px;
      font-family: var(--mono);
      font-size: 12px;
      width: 100%;
    }
    textarea { min-height: 110px; resize: vertical; }
    button.primary {
      background: var(--accent);
      color: var(--accent-fg);
      border: none;
      padding: 8px 14px;
      border-radius: 5px;
      cursor: pointer;
      font-weight: 600;
      font-size: 12px;
    }
    button.secondary {
      background: var(--panel);
      color: var(--fg);
      border: 1px solid var(--border);
      padding: 7px 12px;
      border-radius: 5px;
      cursor: pointer;
      font-size: 12px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px;
      margin-top: 12px;
    }
    pre.output {
      background: var(--input-bg);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 10px;
      overflow-x: auto;
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 360px;
    }
    .pill-pass { color: var(--ok); font-weight: 700; }
    .pill-fail { color: var(--err); font-weight: 700; }
    .pill-warn { color: var(--warn); font-weight: 700; }
    .list-item {
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 8px 10px;
      margin-bottom: 6px;
      background: var(--input-bg);
    }
    .meta-bar { display: flex; gap: 16px; font-size: 12px; color: var(--muted); margin-bottom: 8px; flex-wrap: wrap; }
    .m-0 { margin: 0; }
    .mt-0 { margin-top: 0; }
    .flex-1 { flex: 1; }
    .w-120 { width: 120px; }
    .w-180 { width: 180px; }
    .w-240 { width: 240px; }
    .align-end { align-self: flex-end; }
    .muted-sm { color: var(--muted); font-size: 12px; }
    a.link-btn {
      display: inline-block;
      background: var(--panel);
      color: var(--fg);
      border: 1px solid var(--border);
      padding: 6px 12px;
      border-radius: 5px;
      font-size: 12px;
      font-weight: 600;
      text-decoration: none;
    }
    a.link-btn.primary {
      background: var(--accent);
      color: var(--accent-fg);
      border-color: transparent;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span>ReqMCP Studio</span>
      <span class="badge" id="licenseBadge">Free Core Forever</span>
    </div>
    <div class="row m-0">
      <span class="muted-sm">Git-Native (.reqmcp) · Zero Paywall on Cursor / VSCodium / WSL</span>
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button type="button" class="active" data-tab="http">REST / GraphQL</button>
    <button type="button" data-tab="mcp">Native MCP Inspector</button>
    <button type="button" data-tab="diff">OpenAPI 3.x Diff</button>
    <button type="button" data-tab="import">1-Click Import</button>
    <button type="button" data-tab="env">Env, Secrets &amp; License</button>
  </nav>

  <main>
    <!-- TAB 1: REST / GRAPHQL -->
    <section id="tab-http" class="panel active">
      <div class="row">
        <select id="httpMethod" class="w-120">
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
          <option value="DELETE">DELETE</option>
          <option value="GRAPHQL">GRAPHQL</option>
        </select>
        <input id="httpUrl" type="text" class="flex-1" placeholder="http://localhost:3000/v1/health or {{BASE_URL}}/users" />
        <button type="button" class="primary" id="btnSendHttp">Send Request</button>
        <button type="button" class="secondary" id="btnCopyCurl">Codegen (curl)</button>
      </div>
      <div class="row">
        <div class="col">
          <label for="httpHeaders">Headers (JSON)</label>
          <textarea id="httpHeaders">{"Accept": "application/json"}</textarea>
        </div>
        <div class="col">
          <label for="httpBody">Body (JSON or GraphQL query)</label>
          <textarea id="httpBody" placeholder='{"hello": "world"}'></textarea>
        </div>
      </div>
      <div class="card">
        <div class="meta-bar" id="httpMeta">Ready — secrets in .env or VS Code SecretStorage are resolved at runtime and masked in logs.</div>
        <div id="httpAssertions"></div>
        <pre class="output" id="httpOutput">No response yet.</pre>
      </div>
    </section>

    <!-- TAB 2: NATIVE MCP INSPECTOR -->
    <section id="tab-mcp" class="panel">
      <div class="row">
        <select id="mcpTransportType" class="w-180">
          <option value="stdio">stdio (Local Process)</option>
          <option value="http">Streamable HTTP</option>
        </select>
        <input id="mcpTarget" type="text" class="flex-1" placeholder="node ./server.mjs  OR  http://127.0.0.1:3000/mcp" />
        <button type="button" class="primary" id="btnInspectMcp">Inspect Server</button>
      </div>
      <div class="row">
        <div class="col">
          <label for="mcpToolName">Call MCP Tool (name)</label>
          <input id="mcpToolName" type="text" placeholder="e.g. echo" />
        </div>
        <div class="col">
          <label for="mcpToolArgs">Tool Arguments (JSON)</label>
          <input id="mcpToolArgs" type="text" value="{}" />
        </div>
        <div class="align-end">
          <button type="button" class="secondary" id="btnCallMcpTool">Call Tool</button>
        </div>
      </div>
      <div class="card">
        <div class="meta-bar" id="mcpMeta">Connect to any stdio or Streamable HTTP MCP server to inspect tools, resources, prompts &amp; wire trace.</div>
        <div id="mcpCapabilities"></div>
        <pre class="output" id="mcpOutput">No MCP inspection run yet.</pre>
      </div>
    </section>

    <!-- TAB 3: OPENAPI 3.X DIFF -->
    <section id="tab-diff" class="panel">
      <div class="row">
        <div class="col">
          <label for="diffOldJson">Old OpenAPI 3.x Spec (JSON)</label>
          <textarea id="diffOldJson" placeholder='{"openapi":"3.1.0","paths":{...}}'></textarea>
        </div>
        <div class="col">
          <label for="diffNewJson">New OpenAPI 3.x Spec (JSON)</label>
          <textarea id="diffNewJson" placeholder='{"openapi":"3.1.0","paths":{...}}'></textarea>
        </div>
      </div>
      <div class="row">
        <button type="button" class="primary" id="btnRunDiff">Compare Contracts</button>
        <button type="button" class="secondary" id="btnPickDiffFiles">Pick Spec Files from Workspace</button>
      </div>
      <div class="card">
        <div class="meta-bar" id="diffMeta">Classifies BREAKING vs NON-BREAKING schema, endpoint, parameter, and enum changes.</div>
        <div id="diffChangesList"></div>
      </div>
    </section>

    <!-- TAB 4: 1-CLICK IMPORT -->
    <section id="tab-import" class="panel">
      <div class="row">
        <select id="importFormat" class="w-240">
          <option value="thunder">Thunder Client Collection JSON</option>
          <option value="thunder-env">Thunder Client Environment JSON</option>
          <option value="postman">Postman Collection v2.1 JSON</option>
          <option value="openapi">OpenAPI 3.x Spec JSON</option>
        </select>
        <button type="button" class="primary" id="btnTriggerImport">Select File &amp; Import to .reqmcp/</button>
      </div>
      <div class="card">
        <div class="meta-bar" id="importMeta">Secrets are automatically stripped into placeholders so you never commit API tokens to Git.</div>
        <pre class="output" id="importOutput">Ready to migrate from Thunder Client or Postman in 1 click.</pre>
      </div>
    </section>

    <!-- TAB 5: ENV, SECRETS & LICENSE -->
    <section id="tab-env" class="panel">
      <div class="card mt-0">
        <h3 class="mt-0">Local Secret Vault (VS Code SecretStorage — Never Committed to Git)</h3>
        <div class="row">
          <input id="secretKeyName" type="text" class="flex-1" placeholder="Secret variable name (e.g. API_TOKEN)" />
          <input id="secretKeyValue" type="password" class="flex-1" placeholder="Secret value" />
          <button type="button" class="primary" id="btnSaveSecret">Store Secret Locally</button>
        </div>
        <div class="meta-bar" id="secretStatus">Reference secrets in .reqmcp/*.reqmcp.json using {{API_TOKEN}}.</div>
      </div>
      <div class="card">
        <h3 class="mt-0">Optional Indie Pro ($29 one-time) / Team CI ($49/yr) License via Polar.sh</h3>
        <div class="row">
          <input id="polarLicenseKey" type="password" class="flex-1" placeholder="Enter Polar.sh License Key (REQMCP-... or REQMCP-TEAM-...; Core is $0 forever)" />
          <button type="button" class="secondary" id="btnValidateLicense">Validate Key</button>
        </div>
        <div class="row">
          <a class="link-btn primary" href="${escapeHtmlAttr(POLAR_INDIE_PRO_CHECKOUT_URL)}" rel="noopener noreferrer">Buy Indie Pro ($29 one-time)</a>
          <a class="link-btn" href="${escapeHtmlAttr(POLAR_TEAM_CI_CHECKOUT_URL)}" rel="noopener noreferrer">Get Team CI Pack ($49/yr)</a>
        </div>
        <div class="meta-bar" id="licenseStatus">Free Core unlocked forever on VS Code, Cursor, VSCodium, Windsurf &amp; WSL. Operated by VeriStack Studio (ngrey9-studio).</div>
      </div>
    </section>
  </main>

  <script nonce="${escapeHtmlAttr(nonce)}">
    (function () {
      const vscode = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : { postMessage: function () {} };

      function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }

      // Tab navigation
      const tabButtons = document.querySelectorAll('nav.tabs button[data-tab]');
      const panels = document.querySelectorAll('main section.panel');
      function switchTab(tabId) {
        tabButtons.forEach((btn) => {
          btn.classList.toggle('active', btn.getAttribute('data-tab') === tabId);
        });
        panels.forEach((p) => {
          p.classList.toggle('active', p.id === 'tab-' + tabId);
        });
      }
      tabButtons.forEach((btn) => {
        btn.addEventListener('click', () => {
          const t = btn.getAttribute('data-tab');
          if (t) switchTab(t);
        });
      });

      // HTTP / GraphQL send
      document.getElementById('btnSendHttp').addEventListener('click', () => {
        const methodVal = document.getElementById('httpMethod').value;
        const url = document.getElementById('httpUrl').value.trim();
        let headers = {};
        try {
          headers = JSON.parse(document.getElementById('httpHeaders').value || '{}');
        } catch (err) {
          document.getElementById('httpMeta').textContent = 'Invalid headers JSON: ' + err.message;
          return;
        }
        const rawBody = document.getElementById('httpBody').value;
        document.getElementById('httpMeta').textContent = 'Sending request...';
        vscode.postMessage({
          type: 'runHttp',
          payload: { method: methodVal, url, headers, rawBody }
        });
      });

      document.getElementById('btnCopyCurl').addEventListener('click', () => {
        let headers = {};
        try {
          headers = JSON.parse(document.getElementById('httpHeaders').value || '{}');
        } catch (err) {
          document.getElementById('httpMeta').textContent = 'Invalid headers JSON: ' + err.message;
          return;
        }
        vscode.postMessage({
          type: 'generateCode',
          payload: {
            target: 'curl',
            method: document.getElementById('httpMethod').value,
            url: document.getElementById('httpUrl').value.trim(),
            headers,
            rawBody: document.getElementById('httpBody').value
          }
        });
      });

      // MCP Inspector
      document.getElementById('btnInspectMcp').addEventListener('click', () => {
        const transportType = document.getElementById('mcpTransportType').value;
        const target = document.getElementById('mcpTarget').value.trim();
        document.getElementById('mcpMeta').textContent = 'Connecting to MCP server...';
        vscode.postMessage({
          type: 'inspectMcp',
          payload: { transportType, target }
        });
      });

      document.getElementById('btnCallMcpTool').addEventListener('click', () => {
        const transportType = document.getElementById('mcpTransportType').value;
        const target = document.getElementById('mcpTarget').value.trim();
        const toolName = document.getElementById('mcpToolName').value.trim();
        let args = {};
        try {
          args = JSON.parse(document.getElementById('mcpToolArgs').value || '{}');
        } catch (err) {
          document.getElementById('mcpMeta').textContent = 'Invalid tool args JSON: ' + err.message;
          return;
        }
        document.getElementById('mcpMeta').textContent = 'Calling MCP tool "' + toolName + '"...';
        vscode.postMessage({
          type: 'callMcpTool',
          payload: { transportType, target, toolName, args }
        });
      });

      // OpenAPI Diff
      document.getElementById('btnRunDiff').addEventListener('click', () => {
        vscode.postMessage({
          type: 'diffOpenApi',
          payload: {
            oldJson: document.getElementById('diffOldJson').value,
            newJson: document.getElementById('diffNewJson').value
          }
        });
      });

      document.getElementById('btnPickDiffFiles').addEventListener('click', () => {
        vscode.postMessage({ type: 'pickDiffFiles' });
      });

      // Import
      document.getElementById('btnTriggerImport').addEventListener('click', () => {
        vscode.postMessage({
          type: 'triggerImport',
          payload: { format: document.getElementById('importFormat').value }
        });
      });

      // Secrets & License
      document.getElementById('btnSaveSecret').addEventListener('click', () => {
        const key = document.getElementById('secretKeyName').value.trim();
        const value = document.getElementById('secretKeyValue').value;
        if (!key) return;
        vscode.postMessage({ type: 'saveSecret', payload: { key, value } });
        document.getElementById('secretKeyValue').value = '';
      });

      document.getElementById('btnValidateLicense').addEventListener('click', () => {
        const licenseKey = document.getElementById('polarLicenseKey').value.trim();
        vscode.postMessage({ type: 'validateLicense', payload: { licenseKey } });
      });

      // Receive messages from extension host (safe DOM creation only)
      window.addEventListener('message', (event) => {
        const msg = event.data;
        if (!msg || typeof msg.type !== 'string') return;

        if (msg.type === 'switchTab' && msg.tab) {
          switchTab(msg.tab);
          if (msg.mcpTarget) {
            document.getElementById('mcpTarget').value = msg.mcpTarget;
          }
          if (msg.mcpTransportType) {
            document.getElementById('mcpTransportType').value = msg.mcpTransportType;
          }
          return;
        }

        if (msg.type === 'httpResult') {
          const r = msg.payload;
          const meta = document.getElementById('httpMeta');
          meta.replaceChildren(
            el('span', r.passed ? 'pill-pass' : 'pill-fail', r.passed ? 'PASS' : 'FAIL'),
            el('span', '', 'Status: ' + r.status + ' ' + (r.statusText || '')),
            el('span', '', 'Total: ' + r.timings.durationMs + 'ms (TTFB ' + r.timings.ttfbMs + 'ms)'),
            el('span', '', 'Size: ' + r.sizeBytes + 'B')
          );
          const assertBox = document.getElementById('httpAssertions');
          assertBox.replaceChildren();
          (r.assertions || []).forEach((a) => {
            const row = el('div', 'list-item');
            row.appendChild(el('span', a.passed ? 'pill-pass' : 'pill-fail', a.passed ? '[PASS] ' : '[FAIL] '));
            row.appendChild(el('span', '', a.message));
            assertBox.appendChild(row);
          });
          document.getElementById('httpOutput').textContent =
            r.error ? 'Error: ' + r.error : (r.bodyJson ? JSON.stringify(r.bodyJson, null, 2) : r.bodyText);
          return;
        }

        if (msg.type === 'codeSnippet') {
          document.getElementById('httpOutput').textContent = msg.payload.code;
          return;
        }

        if (msg.type === 'mcpInspectResult') {
          const caps = msg.payload;
          const meta = document.getElementById('mcpMeta');
          const name = caps.serverInfo ? caps.serverInfo.name : 'MCP Server';
          meta.textContent = name + ' · Protocol ' + caps.protocolVersion + ' · ' + caps.durationMs + 'ms · ' + caps.tools.length + ' tools, ' + caps.resources.length + ' resources, ' + caps.prompts.length + ' prompts';
          const box = document.getElementById('mcpCapabilities');
          box.replaceChildren();
          caps.tools.forEach((t) => {
            const item = el('div', 'list-item');
            item.appendChild(el('strong', '', t.name + ' '));
            item.appendChild(el('span', '', t.description || ''));
            item.addEventListener('click', () => {
              document.getElementById('mcpToolName').value = t.name;
            });
            box.appendChild(item);
          });
          document.getElementById('mcpOutput').textContent = JSON.stringify(caps, null, 2);
          return;
        }

        if (msg.type === 'mcpToolResult') {
          const r = msg.payload;
          document.getElementById('mcpMeta').textContent = 'Tool Call completed in ' + r.durationMs + 'ms (isError=' + Boolean(r.isError) + ')';
          document.getElementById('mcpOutput').textContent = JSON.stringify(r, null, 2);
          return;
        }

        if (msg.type === 'diffResult') {
          const report = msg.payload;
          const meta = document.getElementById('diffMeta');
          meta.replaceChildren(
            el('span', report.passed ? 'pill-pass' : 'pill-fail', report.passed ? 'NO BREAKING CHANGES' : report.breakingCount + ' BREAKING CHANGE(S)'),
            el('span', '', 'Non-breaking: ' + report.nonBreakingCount)
          );
          const list = document.getElementById('diffChangesList');
          list.replaceChildren();
          if (report.changes.length === 0) {
            list.appendChild(el('div', 'list-item', 'Specs are contract-identical.'));
          } else {
            report.changes.forEach((c) => {
              const row = el('div', 'list-item');
              row.appendChild(el('span', c.severity === 'BREAKING' ? 'pill-fail' : 'pill-warn', '[' + c.severity + '] '));
              row.appendChild(el('strong', '', c.code + ' '));
              row.appendChild(el('span', '', c.path + ' — ' + c.message));
              list.appendChild(row);
            });
          }
          return;
        }

        if (msg.type === 'importResult') {
          document.getElementById('importMeta').textContent = msg.payload.summary;
          document.getElementById('importOutput').textContent = msg.payload.details;
          return;
        }

        if (msg.type === 'secretSaved') {
          document.getElementById('secretStatus').textContent = msg.payload.message;
          return;
        }

        if (msg.type === 'licenseStatus') {
          document.getElementById('licenseBadge').textContent =
            msg.payload.tier === 'team-ci' ? 'Team CI Pro' : msg.payload.tier === 'indie-pro' ? 'Indie Pro' : 'Free Core Forever';
          document.getElementById('licenseStatus').textContent = msg.payload.message;
          return;
        }

        if (msg.type === 'error') {
          const activeMeta = document.querySelector('section.panel.active .meta-bar');
          if (activeMeta) {
            activeMeta.replaceChildren(el('span', 'pill-fail', 'Error: ' + msg.message));
          }
        }
      });
    })();
  </script>
</body>
</html>`;
}
