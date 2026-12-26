import type { CollectionRunSummary, ContractDiffReport, SingleRunResult } from "./types";

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function getDurationSeconds(res: SingleRunResult): string {
  const ms = res.kind === "mcp" ? res.durationMs : res.timings.durationMs;
  return (ms / 1000).toFixed(4);
}

export function formatJUnitXml(summary: CollectionRunSummary): string {
  const lines: string[] = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuites name="ReqMCP Studio" tests="${summary.total}" failures="${summary.failed}" time="${(summary.durationMs / 1000).toFixed(4)}">`,
    `  <testsuite name="${escapeXml(summary.collectionName)}" tests="${summary.total}" failures="${summary.failed}" time="${(summary.durationMs / 1000).toFixed(4)}" timestamp="${escapeXml(summary.startedAt)}">`
  ];

  for (const res of summary.results) {
    const classname = `${summary.collectionId}.${res.kind}`;
    const timeSec = getDurationSeconds(res);

    if (res.passed) {
      lines.push(
        `    <testcase classname="${escapeXml(classname)}" name="${escapeXml(res.requestName)}" time="${timeSec}" />`
      );
    } else {
      const failedAssertions = res.assertions
        .filter((a) => !a.passed)
        .map((a) => a.message);
      const failureSummary =
        res.error ??
        (failedAssertions.length > 0 ? failedAssertions.join("; ") : "Request failed");

      lines.push(
        `    <testcase classname="${escapeXml(classname)}" name="${escapeXml(res.requestName)}" time="${timeSec}">`
      );
      lines.push(
        `      <failure message="${escapeXml(failureSummary)}">${escapeXml(failureSummary)}</failure>`
      );
      lines.push(`    </testcase>`);
    }
  }

  lines.push(`  </testsuite>`);
  lines.push(`</testsuites>`);
  return `${lines.join("\n")}\n`;
}

export function formatDiffJUnitXml(report: ContractDiffReport): string {
  const total = Math.max(report.changes.length, 1);
  const lines: string[] = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuites name="ReqMCP OpenAPI Contract Diff" tests="${total}" failures="${report.breakingCount}">`,
    `  <testsuite name="${escapeXml(`${report.sourceOld} -> ${report.sourceNew}`)}" tests="${total}" failures="${report.breakingCount}">`
  ];

  if (report.changes.length === 0) {
    lines.push(
      `    <testcase classname="openapi.diff" name="No contract changes detected" time="0.0000" />`
    );
  } else {
    for (const ch of report.changes) {
      const name = `${ch.code}: ${ch.path}`;
      if (ch.severity === "BREAKING") {
        lines.push(`    <testcase classname="openapi.diff" name="${escapeXml(name)}" time="0.0000">`);
        lines.push(
          `      <failure message="${escapeXml(ch.message)}">[BREAKING] ${escapeXml(ch.message)}</failure>`
        );
        lines.push(`    </testcase>`);
      } else {
        lines.push(
          `    <testcase classname="openapi.diff" name="${escapeXml(name)}" time="0.0000" />`
        );
      }
    }
  }

  lines.push(`  </testsuite>`);
  lines.push(`</testsuites>`);
  return `${lines.join("\n")}\n`;
}

export function formatSarifReport(report: ContractDiffReport): string {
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
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatJsonReport(data: unknown): string {
  return `${JSON.stringify(data, null, 2)}\n`;
}

export function formatConsoleSummary(summary: CollectionRunSummary): string {
  const lines: string[] = [
    `ReqMCP Studio — Collection: ${summary.collectionName}`,
    `Results: ${summary.passed}/${summary.total} passed (${summary.failed} failed) in ${summary.durationMs.toFixed(1)}ms`,
    ""
  ];

  for (const res of summary.results) {
    const badge = res.passed ? "[PASS]" : "[FAIL]";
    if (res.kind === "mcp") {
      lines.push(`${badge} [MCP ${res.operation}] ${res.requestName} (${res.durationMs.toFixed(1)}ms)`);
    } else {
      lines.push(
        `${badge} [${res.method} ${res.status}] ${res.requestName} — ${res.url} (${res.timings.durationMs.toFixed(1)}ms)`
      );
    }
    if (res.error) {
      lines.push(`       error: ${res.error}`);
    }
    for (const a of res.assertions) {
      const aBadge = a.passed ? "  ok" : "  FAIL";
      lines.push(`       ${aBadge}: ${a.message}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatDiffConsole(report: ContractDiffReport): string {
  const lines: string[] = [
    `ReqMCP Studio — OpenAPI Contract Diff`,
    `Comparing: ${report.sourceOld} -> ${report.sourceNew}`,
    `Summary: ${report.breakingCount} BREAKING, ${report.nonBreakingCount} NON-BREAKING (${report.passed ? "PASS" : "FAIL"})`,
    ""
  ];

  if (report.changes.length === 0) {
    lines.push("No contract changes detected.");
  } else {
    for (const c of report.changes) {
      const methodTag = c.method ? `${c.method} ` : "";
      lines.push(`[${c.severity}] ${c.code} | ${methodTag}${c.path}`);
      lines.push(`  -> ${c.message}`);
    }
  }

  return `${lines.join("\n")}\n`;
}
