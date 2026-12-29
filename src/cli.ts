#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { diffLockfiles, pinLockfile, verifyLockfile } from "./canonical-lock.ts";
import { scanManifest } from "./poison-scanner.ts";
import { getPresetPolicy, isPolicyProfileName, mergePolicy } from "./profiles.ts";
import {
  exportCsvReport,
  exportJsonReport,
  exportMarkdownReport,
  exportSarif210,
} from "./sarif-exporter.ts";
import type { LockDiffReport, LockfileV1, PinFencePolicy, ScanReport } from "./types.ts";

const VERSION = "1.0.0";

const HELP_TEXT = `PinFence v${VERSION} — Local-First MCP Tool-Poisoning Scanner & Cryptographic mcp.lock.json Verifier
Zero external dependencies · 100% offline · Deterministic exit codes (0=clean, 2=blocked/drift, 1=error)

Usage:
  pinfence scan <manifest.json> [--profile solo-dev|agency-client|regulated-secops|ci-strict-gate]
                                [--policy <policy.json>] [--lock <mcp.lock.json>]
                                [--format text|json|sarif|markdown|csv] [--out <file>]
  pinfence pin <manifest.json>  [--profile <profile>] [--out <mcp.lock.json>]
  pinfence verify <manifest.json> --lock <mcp.lock.json> [--format text|json|sarif|markdown|csv] [--out <file>]
  pinfence diff <baseline-or-lock.json> <current.json>   [--format text|json|sarif|markdown|csv] [--out <file>]
  pinfence init [--profile solo-dev|agency-client|regulated-secops|ci-strict-gate]
                [--project <tag>] [--client <tag>] [--out <pinfence.policy.json>]
  pinfence --help | --version
`;

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let i = 0;

  while (i < argv.length) {
    const tok = argv[i]!;
    if (tok === "--help" || tok === "-h") {
      flags["help"] = true;
      i += 1;
    } else if (tok === "--version" || tok === "-v") {
      flags["version"] = true;
      i += 1;
    } else if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i += 2;
      } else {
        flags[key] = true;
        i += 1;
      }
    } else {
      positionals.push(tok);
      i += 1;
    }
  }

  return {
    command: positionals[0] ?? "",
    positionals: positionals.slice(1),
    flags,
  };
}

function readJsonFile(filePath: string): unknown {
  const abs = resolve(filePath);
  const raw = readFileSync(abs, "utf8");
  return JSON.parse(raw) as unknown;
}

function loadPolicy(flags: Record<string, string | boolean>): PinFencePolicy {
  const profileFlag = typeof flags["profile"] === "string" ? flags["profile"] : "solo-dev";
  if (typeof flags["profile"] === "string" && !isPolicyProfileName(profileFlag)) {
    throw new Error(
      `Unknown profile "${profileFlag}". Expected one of: solo-dev, agency-client, regulated-secops, ci-strict-gate`,
    );
  }
  const base = getPresetPolicy(profileFlag);
  if (typeof flags["policy"] === "string") {
    const custom = readJsonFile(flags["policy"]) as Partial<PinFencePolicy>;
    return mergePolicy(base, custom);
  }
  return base;
}

function formatTextSummary(scanReport: ScanReport | null, diffReport: LockDiffReport | null): string {
  const lines: string[] = [];
  if (scanReport) {
    lines.push(
      `[PinFence SCAN] verdict=${scanReport.verdict} exit=${scanReport.exitCode} profile=${scanReport.profile} risk=${scanReport.summary.riskScore}/100 findings=${scanReport.summary.totalFindings} (C:${scanReport.summary.critical} H:${scanReport.summary.high} M:${scanReport.summary.medium} L:${scanReport.summary.low}) stealthUnicode=${scanReport.summary.stealthUnicodeCount}`,
    );
    for (const f of scanReport.findings) {
      lines.push(`  - [${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) @ ${f.jsonPath}: ${f.title}`);
      if (f.decodedHiddenText) {
        lines.push(`      decoded-hidden: "${f.decodedHiddenText}"`);
      }
    }
  }
  if (diffReport) {
    lines.push(
      `[PinFence LOCK] verdict=${diffReport.verdict} exit=${diffReport.exitCode} expected=${diffReport.rootHashExpected.slice(0, 16)}... actual=${diffReport.rootHashActual.slice(0, 16)}... tools(mod=${diffReport.summary.toolsModified},add=${diffReport.summary.toolsAdded},rem=${diffReport.summary.toolsRemoved}) servers(mod=${diffReport.summary.serversModified},add=${diffReport.summary.serversAdded},rem=${diffReport.summary.serversRemoved})`,
    );
    for (const tc of diffReport.toolChanges) {
      lines.push(`  - [${tc.rugPullRisk.toUpperCase()}] TOOL ${tc.status.toUpperCase()} ${tc.key}: ${tc.changedFields.join(", ")}`);
    }
    for (const sc of diffReport.serverChanges) {
      lines.push(`  - [${sc.rugPullRisk.toUpperCase()}] SERVER ${sc.status.toUpperCase()} ${sc.name}: ${sc.changedFields.join(", ")}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function renderOutput(
  format: string,
  scanReport: ScanReport | null,
  diffReport: LockDiffReport | null,
  sourceUri: string,
): string {
  switch (format) {
    case "json":
      return exportJsonReport(scanReport, diffReport);
    case "sarif":
      return `${JSON.stringify(exportSarif210(scanReport, diffReport, sourceUri), null, 2)}\n`;
    case "markdown":
    case "md":
      return exportMarkdownReport(scanReport, diffReport);
    case "csv":
      return exportCsvReport(scanReport, diffReport);
    case "text":
      return formatTextSummary(scanReport, diffReport);
    default:
      throw new Error(`Unsupported --format "${format}". Expected text, json, sarif, markdown, or csv.`);
  }
}

export function runCli(argv: string[]): { exitCode: number; stdout: string; stderr: string } {
  try {
    const parsed = parseArgs(argv);

    if (parsed.flags["version"]) {
      return { exitCode: 0, stdout: `pinfence ${VERSION}\n`, stderr: "" };
    }
    if (parsed.flags["help"] || !parsed.command) {
      return { exitCode: 0, stdout: HELP_TEXT, stderr: "" };
    }

    const outFlag = typeof parsed.flags["out"] === "string" ? parsed.flags["out"] : null;
    const formatFlag = typeof parsed.flags["format"] === "string" ? parsed.flags["format"].toLowerCase() : "json";

    if (parsed.command === "init") {
      const policy = loadPolicy(parsed.flags);
      if (typeof parsed.flags["project"] === "string") {
        policy.projectTag = parsed.flags["project"];
      }
      if (typeof parsed.flags["client"] === "string") {
        policy.clientTag = parsed.flags["client"];
      }
      const body = `${JSON.stringify(policy, null, 2)}\n`;
      if (outFlag) {
        writeFileSync(resolve(outFlag), body, "utf8");
        return { exitCode: 0, stdout: `Wrote PinFence policy (${policy.profile}) to ${outFlag}\n`, stderr: "" };
      }
      return { exitCode: 0, stdout: body, stderr: "" };
    }

    if (parsed.command === "pin") {
      const target = parsed.positionals[0];
      if (!target) {
        throw new Error("pin requires <manifest.json> path");
      }
      const policy = loadPolicy(parsed.flags);
      const manifest = readJsonFile(target);
      const lockfile = pinLockfile(manifest, { profile: policy.profile, source: target });
      const body = `${JSON.stringify(lockfile, null, 2)}\n`;
      if (outFlag) {
        writeFileSync(resolve(outFlag), body, "utf8");
        return {
          exitCode: 0,
          stdout: `Pinned ${lockfile.toolsCount} tool(s) and ${lockfile.serversCount} server(s) to ${outFlag} (rootHash=${lockfile.rootHash})\n`,
          stderr: "",
        };
      }
      return { exitCode: 0, stdout: body, stderr: "" };
    }

    if (parsed.command === "scan") {
      const target = parsed.positionals[0];
      if (!target) {
        throw new Error("scan requires <manifest.json> path");
      }
      const policy = loadPolicy(parsed.flags);
      const manifest = readJsonFile(target);
      const scanReport = scanManifest(manifest, { policy, source: target });
      let diffReport: LockDiffReport | null = null;
      if (typeof parsed.flags["lock"] === "string") {
        const lockObj = readJsonFile(parsed.flags["lock"]) as LockfileV1;
        diffReport = verifyLockfile(lockObj, manifest);
      }

      const rendered = renderOutput(formatFlag, scanReport, diffReport, target);
      if (outFlag) {
        writeFileSync(resolve(outFlag), rendered, "utf8");
      }
      const exitCode = scanReport.exitCode === 2 || diffReport?.exitCode === 2 ? 2 : 0;
      return { exitCode, stdout: outFlag ? `Wrote ${formatFlag} report to ${outFlag}\n` : rendered, stderr: "" };
    }

    if (parsed.command === "verify") {
      const target = parsed.positionals[0];
      const lockPath = typeof parsed.flags["lock"] === "string" ? parsed.flags["lock"] : parsed.positionals[1];
      if (!target || !lockPath) {
        throw new Error("verify requires <manifest.json> --lock <mcp.lock.json>");
      }
      const manifest = readJsonFile(target);
      const lockObj = readJsonFile(lockPath) as LockfileV1;
      const diffReport = verifyLockfile(lockObj, manifest);
      const rendered = renderOutput(formatFlag, null, diffReport, target);
      if (outFlag) {
        writeFileSync(resolve(outFlag), rendered, "utf8");
      }
      return {
        exitCode: diffReport.exitCode,
        stdout: outFlag ? `Wrote ${formatFlag} verification report to ${outFlag}\n` : rendered,
        stderr: "",
      };
    }

    if (parsed.command === "diff") {
      const baselinePath = parsed.positionals[0];
      const currentPath = parsed.positionals[1];
      if (!baselinePath || !currentPath) {
        throw new Error("diff requires <baseline-or-lock.json> <current.json>");
      }
      const baseline = readJsonFile(baselinePath);
      const current = readJsonFile(currentPath);
      const diffReport = diffLockfiles(baseline, current);
      const rendered = renderOutput(formatFlag, null, diffReport, currentPath);
      if (outFlag) {
        writeFileSync(resolve(outFlag), rendered, "utf8");
      }
      return {
        exitCode: diffReport.exitCode,
        stdout: outFlag ? `Wrote ${formatFlag} diff report to ${outFlag}\n` : rendered,
        stderr: "",
      };
    }

    throw new Error(`Unknown command "${parsed.command}". Run pinfence --help for usage.`);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `PinFence error: ${(err as Error).message}\n`,
    };
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const res = runCli(process.argv.slice(2));
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exitCode);
}
