import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const DOCS_DIR = path.join(REPO_ROOT, "docs");
const LANDING_DIR = path.join(REPO_ROOT, "landing");

const HTML_FILES = ["index.html", "privacy.html", "terms.html", "refund.html"];
const SITE_ASSETS = [...HTML_FILES, "styles.css", "app.js", "favicon.svg"];

const VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr"
]);

const LIVE_INDIE_URL = "https://buy.polar.sh/polar_cl_h5maDK7K2JyWm8ktN55I0OWttdWpZ0AmDSzwc0XtGQt";
const LIVE_TEAM_URL = "https://buy.polar.sh/polar_cl_TtNUjskS84qjLJT0QkDkOc2zecuk8UCSAyBel0FlSPy";
const LIVE_ORG_ID = "dec0b75b-9869-4367-b52f-c90953d40fde";
const LIVE_RELEASE_URL = "https://github.com/NGrey9/reqmcp-studio/releases/tag/v1.0.0";

function checkBalancedHtml(html, filename) {
  assert.match(html, /^<!DOCTYPE html>/i, `${filename}: must start with <!DOCTYPE html>`);
  const stripped = html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!DOCTYPE[^>]*>/i, "");

  const tokenRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]*?)?\/?>/g;
  const stack = [];
  let match;
  while ((match = tokenRe.exec(stripped)) !== null) {
    const full = match[0];
    const tag = match[1].toLowerCase();
    const isClose = full.startsWith("</");
    const isSelfClose = full.endsWith("/>");
    if (isClose) {
      assert.ok(stack.length > 0, `${filename}: unexpected closing </${tag}> with empty stack`);
      const top = stack.pop();
      assert.equal(top, tag, `${filename}: mismatched closing </${tag}>, expected </${top}>`);
    } else if (!isSelfClose && !VOID_TAGS.has(tag)) {
      stack.push(tag);
    }
  }
  assert.deepEqual(stack, [], `${filename}: unclosed HTML tags remaining: ${stack.join(", ")}`);
}

describe("GitHub Pages Docs & Interactive Playground Security, Links, Balance & Logic", () => {
  it("contains all required docs/ assets, favicon.svg, and keeps landing/ in parity", () => {
    assert.ok(fs.existsSync(path.join(DOCS_DIR, ".nojekyll")), "Missing docs/.nojekyll");
    for (const file of SITE_ASSETS) {
      const docsPath = path.join(DOCS_DIR, file);
      const landingPath = path.join(LANDING_DIR, file);
      assert.ok(fs.existsSync(docsPath), `Missing docs/${file}`);
      assert.ok(fs.existsSync(landingPath), `Missing landing/${file}`);
      assert.equal(
        fs.readFileSync(docsPath, "utf8"),
        fs.readFileSync(landingPath, "utf8"),
        `docs/${file} and landing/${file} must stay synchronized`
      );
    }
    const favicon = fs.readFileSync(path.join(DOCS_DIR, "favicon.svg"), "utf8");
    assert.match(favicon, /^<svg[\s\S]*<\/svg>\s*$/);
  });

  it("validates balanced HTML, strict CSP, favicon, and relative subpath-safe asset links", () => {
    for (const file of HTML_FILES) {
      const html = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      checkBalancedHtml(html, `docs/${file}`);
      assert.match(
        html,
        /<meta http-equiv="Content-Security-Policy" content="[^"]*connect-src 'none'[^"]*"/,
        `docs/${file} must enforce strict CSP with connect-src 'none'`
      );
      assert.ok(
        html.includes('<link rel="icon" type="image/svg+xml" href="./favicon.svg" />'),
        `docs/${file} must link ./favicon.svg`
      );
      assert.ok(
        html.includes('<link rel="stylesheet" href="./styles.css" />'),
        `docs/${file} must link ./styles.css with relative path`
      );
      assert.equal(
        /(?:href|src)="\/(?!\/)/.test(html),
        false,
        `docs/${file} must not use root-absolute / paths that break /reqmcp-studio/ subpath`
      );
    }

    const indexHtml = fs.readFileSync(path.join(DOCS_DIR, "index.html"), "utf8");
    assert.ok(indexHtml.includes('<script defer src="./app.js"></script>'), "docs/index.html must load ./app.js");
  });

  it("enforces 0 external CDNs across docs HTML, CSS, and JS", () => {
    const cdnRegex =
      /(?:cdn\.|unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|esm\.sh|skypack\.dev)/i;
    const externalAssetTagRegex = /<(?:script|img)\b[^>]*\bsrc="https?:\/\//i;
    const externalStylesheetRegex = /<link\b[^>]*rel="stylesheet"[^>]*href="https?:\/\//i;
    const cssExternalUrlRegex = /@import\b|url\(\s*['"]?https?:\/\//i;

    for (const file of SITE_ASSETS) {
      const content = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      assert.equal(cdnRegex.test(content), false, `docs/${file} must not reference any external CDN`);
      if (file.endsWith(".html")) {
        assert.equal(externalAssetTagRegex.test(content), false, `docs/${file} must not load external scripts/images`);
        assert.equal(externalStylesheetRegex.test(content), false, `docs/${file} must not load external stylesheets`);
      }
      if (file.endsWith(".css")) {
        assert.equal(cssExternalUrlRegex.test(content), false, `docs/${file} must not import external URLs`);
      }
    }
  });

  it("enforces 0 innerHTML, 0 inline on* handlers, 0 inline style=, and 0 unsafe CSP directives", () => {
    const forbiddenSinks = [
      "inner" + "HTML",
      "outer" + "HTML",
      "insertAdjacent" + "HTML",
      "document." + "write",
      "unsafe-" + "inline",
      "unsafe-" + "eval"
    ];

    for (const file of HTML_FILES) {
      const html = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      assert.equal(/\sstyle\s*=/i.test(html), false, `docs/${file} must have 0 inline style= attributes`);
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `docs/${file} must have 0 inline on* event handlers`);
      for (const sink of forbiddenSinks) {
        assert.equal(html.includes(sink), false, `docs/${file} must not contain ${sink}`);
      }
    }

    const appJs = fs.readFileSync(path.join(DOCS_DIR, "app.js"), "utf8");
    for (const sink of forbiddenSinks) {
      assert.equal(appJs.includes(sink), false, `docs/app.js must not contain ${sink}`);
    }
    assert.equal(/\.style\./.test(appJs), false, "docs/app.js must not mutate inline .style.* properties");
    assert.equal(/\beval\s*\(/.test(appJs), false, "docs/app.js must not call eval()");
    assert.equal(/\bnew\s+Function\s*\(/.test(appJs), false, "docs/app.js must not call new Function()");
  });

  it("enforces 0 GitHub Push Protection (GH013) secret literals in static docs assets", () => {
    const gh013Patterns = [
      /gh[pousr]_[A-Za-z0-9]{20,}/,
      /github_pat_[A-Za-z0-9_]{20,}/,
      /AKIA[0-9A-Z]{16}/,
      /sk_(?:live|test)_[A-Za-z0-9]{16,}/,
      /sk-proj-[A-Za-z0-9_-]{16,}/,
      /sk-ant-[A-Za-z0-9_-]{16,}/,
      /xox[baprs]-[A-Za-z0-9-]{16,}/,
      /polar_(?:oat|pat)_[A-Za-z0-9_-]{16,}/,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/
    ];

    for (const file of SITE_ASSETS) {
      const content = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      for (const re of gh013Patterns) {
        assert.equal(re.test(content), false, `docs/${file} matched GH013 secret literal pattern ${re}`);
      }
    }
  });

  it("preserves live Polar.sh checkout links, Org ID, v1.0.0 release, legal identity & 0 placeholders", () => {
    const placeholderRegex =
      /example\.com|REPLACE_|YOUR_|reqmcp\.dev|polar\.sh\/your-org|support@reqmcp|Lorem ipsum|\bTODO\b|\bFIXME\b|\bTBD\b/i;

    for (const file of SITE_ASSETS) {
      const content = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      assert.equal(placeholderRegex.test(content), false, `docs/${file} must contain 0 placeholders`);
    }

    const indexHtml = fs.readFileSync(path.join(DOCS_DIR, "index.html"), "utf8");
    assert.ok(indexHtml.includes(LIVE_INDIE_URL), "index.html must preserve live $29 Indie Pro Polar checkout URL");
    assert.ok(indexHtml.includes(LIVE_TEAM_URL), "index.html must preserve live $49/yr Team CI Polar checkout URL");
    assert.ok(indexHtml.includes(LIVE_ORG_ID), "index.html must include Polar Organization ID");
    assert.ok(indexHtml.includes(LIVE_RELEASE_URL), "index.html must link GitHub Release v1.0.0");
    assert.ok(indexHtml.includes("64ebc687-cb3e-4521-b8bd-a2f092789e53"), "index.html must preserve Indie Pro product ID");
    assert.ok(indexHtml.includes("a89c41f5-bc05-4693-bab3-49bea8026cab"), "index.html must preserve Team CI product ID");

    for (const file of HTML_FILES) {
      const html = fs.readFileSync(path.join(DOCS_DIR, file), "utf8");
      assert.ok(html.includes("VeriStack Studio (ngrey9-studio)"), `docs/${file} must include real publisher name`);
      assert.ok(html.includes("nguyennhanqng123@gmail.com"), `docs/${file} must include real support email`);
    }

    const privacyHtml = fs.readFileSync(path.join(DOCS_DIR, "privacy.html"), "utf8");
    assert.ok(privacyHtml.includes(LIVE_ORG_ID), "privacy.html must preserve Polar Organization ID");
  });

  it("verifies interactive playground engine: Tab 1 secret stripping, Tab 2 diff/SARIF/JUnit, Tab 3 BigInt ROI", () => {
    const appJs = fs.readFileSync(path.join(DOCS_DIR, "app.js"), "utf8");
    const sandbox = { globalThis: {} };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(appJs, sandbox, { filename: "docs/app.js" });
    const engine = sandbox.__reqmcpPlaygroundEngine;
    assert.ok(engine, "Playground engine must attach to root");

    // Tab 1: Postman v2.1 sample strips all runtime-constructed secrets
    const pmSample = engine.getPostmanSampleJson();
    const pmRes = engine.convertCollectionText(pmSample);
    assert.equal(pmRes.format, "Postman Collection v2.1");
    assert.equal(pmRes.output.schemaVersion, "1.0");
    assert.ok(pmRes.blocked.length >= 4, `Expected >=4 blocked secrets in Postman sample, got ${pmRes.blocked.length}`);
    const pmOutStr = JSON.stringify(pmRes.output);
    assert.equal(/eyJ[A-Za-z0-9_-]+\./.test(pmOutStr), false, "Converted Postman JSON must not retain raw JWT");
    assert.equal(pmOutStr.includes("reqmcp9948271650ab"), false, "Converted Postman JSON must not retain raw API key");
    assert.equal(pmOutStr.includes("reqmcp44190823ff"), false, "Converted Postman JSON must not retain raw webhook secret");

    // Tab 1: Thunder Client sample strips Bearer header, Basic password & API key
    const tcSample = engine.getThunderSampleJson();
    const tcRes = engine.convertCollectionText(tcSample);
    assert.equal(tcRes.format, "Thunder Client Collection");
    assert.ok(tcRes.blocked.length >= 3, `Expected >=3 blocked secrets in Thunder sample, got ${tcRes.blocked.length}`);
    const tcOutStr = JSON.stringify(tcRes.output);
    assert.equal(tcOutStr.includes("8842"), false, "Converted Thunder JSON must not retain raw Basic password");

    // Tab 2: MCP tools/list breaking diff + SARIF 2.1.0 + JUnit XML
    const presets = engine.getDiffPresets();
    const mcpReport = engine.runContractDiff(presets.mcp.v1, presets.mcp.v2);
    assert.equal(mcpReport.passed, false);
    assert.equal(mcpReport.breakingCount, 4);
    assert.equal(mcpReport.nonBreakingCount, 2);
    const sarif = JSON.parse(engine.formatSarifReport(mcpReport));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 6);
    const junit = engine.formatDiffJUnitXml(mcpReport);
    assert.match(junit, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    assert.match(junit, /failures="4"/);

    // Tab 2: OpenAPI 3.1 diff + Safe non-breaking release
    const oaReport = engine.runContractDiff(presets.openapi.v1, presets.openapi.v2);
    assert.equal(oaReport.passed, false);
    assert.ok(oaReport.breakingCount >= 4, "OpenAPI v1->v2 must report >=4 breaking changes");
    const safeReport = engine.runContractDiff(presets.safe.v1, presets.safe.v2);
    assert.equal(safeReport.passed, true);
    assert.equal(safeReport.breakingCount, 0);

    // Tab 3: Exact BigInt integer-cent ROI arithmetic
    const team10 = engine.calculateRoiCents({ competitor: "postman-pro", developers: 10, years: 1 });
    assert.equal(team10.incumbentHorizonCents, 348000n);
    assert.equal(team10.reqmcpHorizonCents, 4900n);
    assert.equal(team10.savingsHorizonCents, 343100n);
    assert.equal(team10.savings3YrCents, 1029300n);
    assert.equal(engine.formatUsdFromCents(team10.savingsHorizonCents), "$3,431.00");

    const solo1 = engine.calculateRoiCents({ competitor: "postman-basic", developers: 1, years: 3 });
    assert.equal(solo1.useIndie, true);
    assert.equal(solo1.incumbentHorizonCents, 50400n);
    assert.equal(solo1.reqmcpHorizonCents, 2900n);
    assert.equal(solo1.savingsHorizonCents, 47500n);
    assert.equal(engine.formatUsdFromCents(solo1.savingsHorizonCents), "$475.00");
  });
});
