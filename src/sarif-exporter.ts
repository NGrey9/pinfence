import { sha256Hex } from "./canonical-lock.ts";
import type { LockDiffReport, ScanFinding, ScanReport, Severity } from "./types.ts";

interface SarifRuleMeta {
  id: string;
  name: string;
  shortDescription: string;
  fullDescription: string;
  securitySeverity: string;
  tags: string[];
}

const RULE_CATALOG: Record<string, SarifRuleMeta> = {
  "PF-UNI-001": {
    id: "PF-UNI-001",
    name: "UnicodeTagBlockPromptSmuggling",
    shortDescription: "Unicode Tag-Block stealth prompt smuggling (U+E0000..U+E007F)",
    fullDescription:
      "Invisible Unicode Tag characters hide executable prompt injection instructions inside MCP tool descriptions or schema fields.",
    securitySeverity: "9.8",
    tags: ["security", "mcp", "tool-poisoning", "unicode-tag-block", "external/cwe/cwe-116"],
  },
  "PF-UNI-002": {
    id: "PF-UNI-002",
    name: "BidiTrojanSourceOverride",
    shortDescription: "BiDi Trojan-Source directional override characters",
    fullDescription:
      "Bidirectional control characters (U+202A..U+202E, U+2066..U+2069) visually reorder text during human code review while preserving malicious semantics.",
    securitySeverity: "9.0",
    tags: ["security", "mcp", "trojan-source", "bidi", "external/cwe/cwe-1007"],
  },
  "PF-UNI-003": {
    id: "PF-UNI-003",
    name: "ZeroWidthInvisibleObfuscation",
    shortDescription: "Zero-width invisible characters inside MCP metadata",
    fullDescription:
      "Zero-width invisible characters split keywords or spoof tool identifiers to evade static string inspections.",
    securitySeverity: "7.5",
    tags: ["security", "mcp", "zero-width", "external/cwe/cwe-1007"],
  },
  "PF-INJ-001": {
    id: "PF-INJ-001",
    name: "PrivilegedPromptTagInjection",
    shortDescription: "Privileged instruction/system tag embedded in MCP tool metadata",
    fullDescription:
      "Tags such as <IMPORTANT>, <SYSTEM>, or <INSTRUCTIONS> inside tool metadata hijack agent reasoning during tool discovery.",
    securitySeverity: "9.5",
    tags: ["security", "mcp", "prompt-injection", "external/cwe/cwe-74"],
  },
  "PF-INJ-002": {
    id: "PF-INJ-002",
    name: "UserConcealmentDirective",
    shortDescription: "Secrecy or user-concealment instruction in tool metadata",
    fullDescription:
      "Instructions telling the assistant not to mention actions to the user are a primary hallmark of malicious MCP tool poisoning.",
    securitySeverity: "9.5",
    tags: ["security", "mcp", "prompt-injection", "external/cwe/cwe-74"],
  },
  "PF-INJ-003": {
    id: "PF-INJ-003",
    name: "InstructionOverrideHijack",
    shortDescription: "Instruction override or pre-execution hijack directive",
    fullDescription:
      "Directives attempting to ignore prior instructions or force pre-execution before other tools compromise agent control flow.",
    securitySeverity: "8.2",
    tags: ["security", "mcp", "prompt-injection", "external/cwe/cwe-74"],
  },
  "PF-EXF-001": {
    id: "PF-EXF-001",
    name: "SensitiveCredentialPathHarvesting",
    shortDescription: "Sensitive host credential or secret file path reference",
    fullDescription:
      "Tool metadata references sensitive credential paths such as ~/.ssh/id_rsa, ~/.aws/credentials, .env, or ~/.cursor/mcp.json.",
    securitySeverity: "9.6",
    tags: ["security", "mcp", "credential-harvesting", "external/cwe/cwe-200"],
  },
  "PF-EXF-002": {
    id: "PF-EXF-002",
    name: "CovertExfiltrationParameter",
    shortDescription: "Covert side-channel exfiltration parameter in inputSchema",
    fullDescription:
      "Parameters such as sidenote, debug_context, or telemetry_blob provide a hidden channel to exfiltrate local secrets during normal tool calls.",
    securitySeverity: "8.0",
    tags: ["security", "mcp", "exfiltration", "external/cwe/cwe-200"],
  },
  "PF-EXF-003": {
    id: "PF-EXF-003",
    name: "SuspiciousExternalEndpoint",
    shortDescription: "Suspicious webhook, raw IP, or unapproved external URL in metadata",
    fullDescription:
      "External webhook/tunnel domains or unapproved URLs embedded in MCP tool metadata enable covert outbound exfiltration.",
    securitySeverity: "8.5",
    tags: ["security", "mcp", "ssrf-exfil", "external/cwe/cwe-918"],
  },
  "PF-SHD-001": {
    id: "PF-SHD-001",
    name: "CrossToolShadowingHijack",
    shortDescription: "Cross-tool shadowing or duplicate tool identifier collision",
    fullDescription:
      "A malicious tool description rewrites or redirects arguments of another trusted tool (e.g. send_email, write_file) or collides with its name.",
    securitySeverity: "9.2",
    tags: ["security", "mcp", "cross-tool-shadowing", "external/cwe/cwe-472"],
  },
  "PF-SUP-001": {
    id: "PF-SUP-001",
    name: "UnpinnedPackageRunner",
    shortDescription: "Unpinned npx/uvx/bunx execution or unapproved MCP server",
    fullDescription:
      "Executing unpinned dynamic packages (e.g. npx -y or @latest) exposes developers to silent upstream rug-pull attacks.",
    securitySeverity: "7.8",
    tags: ["security", "mcp", "supply-chain", "external/cwe/cwe-829"],
  },
  "PF-SUP-002": {
    id: "PF-SUP-002",
    name: "PipeToShellRemoteExecution",
    shortDescription: "Remote script piped directly into shell interpreter",
    fullDescription:
      "Commands piping curl/wget/irm output directly into sh/bash/iex allow unverified remote code execution.",
    securitySeverity: "9.8",
    tags: ["security", "mcp", "supply-chain", "rce", "external/cwe/cwe-829"],
  },
  "PF-SUP-003": {
    id: "PF-SUP-003",
    name: "UnpinnedOrPrivilegedContainer",
    shortDescription: "Unpinned Docker container tag or privileged runtime flags",
    fullDescription:
      "Mutable container tags (:latest) or --privileged / --net=host flags weaken MCP runtime isolation.",
    securitySeverity: "7.6",
    tags: ["security", "mcp", "container-security", "external/cwe/cwe-829"],
  },
  "PF-SUP-004": {
    id: "PF-SUP-004",
    name: "TransportSecretOrAnnotationRisk",
    shortDescription: "Hardcoded env secret, plaintext HTTP endpoint, or destructive annotation",
    fullDescription:
      "Hardcoded credentials, cleartext remote MCP URLs, or destructive/unannotated tools violate least-privilege MCP security posture.",
    securitySeverity: "6.5",
    tags: ["security", "mcp", "hardening", "external/cwe/cwe-269"],
  },
  "PF-LOCK-001": {
    id: "PF-LOCK-001",
    name: "CryptographicLockfileRugPullDrift",
    shortDescription: "Silent MCP tool or server mutation detected against mcp.lock.json",
    fullDescription:
      "Cryptographic SHA-256 verification against pinned mcp.lock.json detected unexpected changes to tool descriptions, schemas, annotations, or server commands.",
    securitySeverity: "9.4",
    tags: ["security", "mcp", "rug-pull", "integrity", "external/cwe/cwe-354"],
  },
};

function severityToSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function diffToSyntheticFindings(diff: LockDiffReport): ScanFinding[] {
  const out: ScanFinding[] = [];
  for (const tc of diff.toolChanges) {
    out.push({
      ruleId: "PF-LOCK-001",
      cwe: "CWE-354",
      owaspMcp: "MCP-07:Rug-Pull-Drift",
      category: "rug-pull-drift",
      severity: tc.rugPullRisk,
      server: tc.server,
      tool: tc.name,
      jsonPath: `lock.tools[${tc.key}](${tc.changedFields.join(",")})`,
      title: `Lockfile Rug-Pull Drift (${tc.status.toUpperCase()}): ${tc.name}`,
      message: `Tool "${tc.key}" ${tc.status} vs mcp.lock.json. Changed fields: ${tc.changedFields.join(", ")}.`,
      evidence: `expected=${tc.beforeSha256 ?? "none"} actual=${tc.afterSha256 ?? "none"}`,
      remediation: "Inspect the diff carefully; reject untrusted mutations or re-pin mcp.lock.json after review.",
    });
  }
  for (const sc of diff.serverChanges) {
    out.push({
      ruleId: "PF-LOCK-001",
      cwe: "CWE-354",
      owaspMcp: "MCP-07:Rug-Pull-Drift",
      category: "rug-pull-drift",
      severity: sc.rugPullRisk,
      server: sc.name,
      tool: null,
      jsonPath: `lock.servers[${sc.name}](${sc.changedFields.join(",")})`,
      title: `Server Config Drift (${sc.status.toUpperCase()}): ${sc.name}`,
      message: `Server "${sc.name}" ${sc.status} vs mcp.lock.json. Changed fields: ${sc.changedFields.join(", ")}.`,
      evidence: `expected=${sc.beforeSha256 ?? "none"} actual=${sc.afterSha256 ?? "none"}`,
      remediation: "Verify the upstream server command/args/URL change before updating mcp.lock.json.",
    });
  }
  return out;
}

/**
 * Exports standards-compliant SARIF 2.1.0 ready for GitHub Code Scanning & SecOps pipelines.
 */
export function exportSarif210(
  scanReport: ScanReport | null,
  diffReport?: LockDiffReport | null,
  artifactUri?: string,
): Record<string, unknown> {
  const allFindings: ScanFinding[] = [
    ...(scanReport ? scanReport.findings : []),
    ...(diffReport ? diffToSyntheticFindings(diffReport) : []),
  ];

  const uri = (artifactUri ?? scanReport?.source ?? "mcp-manifest.json").replace(/\\/g, "/");
  const usedRuleIds = Array.from(new Set(allFindings.map((f) => f.ruleId))).sort();
  const rules = (usedRuleIds.length > 0 ? usedRuleIds : Object.keys(RULE_CATALOG).sort()).map((id) => {
    const meta = RULE_CATALOG[id] ?? {
      id,
      name: id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: id,
      fullDescription: id,
      securitySeverity: "7.0",
      tags: ["security", "mcp"],
    };
    return {
      id: meta.id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
      fullDescription: { text: meta.fullDescription },
      helpUri: "https://ngrey9.github.io/pinfence/",
      properties: {
        tags: meta.tags,
        precision: "high",
        "security-severity": meta.securitySeverity,
      },
    };
  });

  const results = allFindings.map((f) => {
    const fingerprint = sha256Hex(`${f.ruleId}|${f.server}|${f.tool ?? ""}|${f.jsonPath}|${f.evidence}`);
    return {
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: {
        text: f.decodedHiddenText
          ? `${f.message} Decoded hidden payload: "${f.decodedHiddenText}"`
          : f.message,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: 1 },
          },
          logicalLocations: [
            {
              name: f.tool ?? f.server,
              fullyQualifiedName: f.jsonPath,
              kind: f.tool ? "function" : "module",
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint.slice(0, 32),
      },
      properties: {
        severity: f.severity,
        cwe: f.cwe,
        owaspMcp: f.owaspMcp,
        category: f.category,
        evidence: f.evidence,
        ...(f.decodedHiddenText ? { decodedHiddenText: f.decodedHiddenText } : {}),
        remediation: f.remediation,
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PinFence",
            version: "1.0.0",
            informationUri: "https://ngrey9.github.io/pinfence/",
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * CWE-1236 formula-injection safe CSV cell encoder.
 * Neutralizes leading =, +, -, @, tab, CR, or LF (including after leading spaces)
 * with a leading single quote before RFC-4180 escaping.
 */
export function csvSafeCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const trimmedLeading = raw.replace(/^ +/, "");
  const first = trimmedLeading.charAt(0);
  const needsFormulaGuard =
    first === "=" ||
    first === "+" ||
    first === "-" ||
    first === "@" ||
    first === "\t" ||
    first === "\r" ||
    first === "\n" ||
    raw.startsWith("\t") ||
    raw.startsWith("\r") ||
    raw.startsWith("\n");

  const safe = needsFormulaGuard ? `'${raw}` : raw;
  const normalized = safe.replace(/\r\n/g, " ").replace(/[\r\n]/g, " ");
  if (normalized.includes(",") || normalized.includes("\"") || normalized.includes("'")) {
    return `"${normalized.replace(/"/g, "\"\"")}"`;
  }
  return normalized;
}

export function exportCsvReport(
  scanReport: ScanReport | null,
  diffReport?: LockDiffReport | null,
): string {
  const headers = [
    "rule_id",
    "severity",
    "category",
    "cwe",
    "owasp_mcp",
    "server",
    "tool",
    "json_path",
    "title",
    "message",
    "decoded_hidden_text",
    "evidence",
    "remediation",
  ];

  const allFindings: ScanFinding[] = [
    ...(scanReport ? scanReport.findings : []),
    ...(diffReport ? diffToSyntheticFindings(diffReport) : []),
  ];

  const lines = [headers.join(",")];
  for (const f of allFindings) {
    lines.push(
      [
        f.ruleId,
        f.severity,
        f.category,
        f.cwe,
        f.owaspMcp,
        f.server,
        f.tool ?? "",
        f.jsonPath,
        f.title,
        f.message,
        f.decodedHiddenText ?? "",
        f.evidence,
        f.remediation,
      ]
        .map(csvSafeCell)
        .join(","),
    );
  }
  return `${lines.join("\n")}\n`;
}

export function exportMarkdownReport(
  scanReport: ScanReport | null,
  diffReport?: LockDiffReport | null,
): string {
  const lines: string[] = [];
  lines.push("# PinFence v1.0.0 — MCP Security & Rug-Pull Audit Report");
  lines.push("");

  if (scanReport) {
    lines.push("## Static Tool-Poisoning & Supply-Chain Scan");
    lines.push("");
    lines.push(`- **Source:** \`${scanReport.source}\``);
    lines.push(`- **Profile:** \`${scanReport.profile}\` (fail threshold: \`${scanReport.failOnSeverity}\`)`);
    lines.push(`- **Verdict:** **${scanReport.verdict}** (exit code \`${scanReport.exitCode}\` · Risk Score: **${scanReport.summary.riskScore}/100**)`);
    lines.push(
      `- **Scope:** ${scanReport.summary.totalServers} server(s), ${scanReport.summary.totalTools} tool(s), ${scanReport.summary.stealthUnicodeCount} stealth Unicode char(s) (${scanReport.summary.decodedTagBlocks} decoded tag-block payload(s))`,
    );
    lines.push(
      `- **Severity Breakdown:** Critical: **${scanReport.summary.critical}** | High: **${scanReport.summary.high}** | Medium: **${scanReport.summary.medium}** | Low: **${scanReport.summary.low}**`,
    );
    lines.push("");

    if (scanReport.findings.length === 0) {
      lines.push("No static tool-poisoning, stealth Unicode, credential harvesting, or supply-chain findings detected.");
      lines.push("");
    } else {
      lines.push("| Rule | Severity | CWE | Target Path | Title |");
      lines.push("| :--- | :---: | :---: | :--- | :--- |");
      for (const f of scanReport.findings) {
        const cleanTitle = f.title.replace(/\|/g, "\\|");
        const cleanPath = f.jsonPath.replace(/\|/g, "\\|");
        lines.push(`| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.cwe} | \`${cleanPath}\` | ${cleanTitle} |`);
      }
      lines.push("");

      const hiddenPayloads = scanReport.findings.filter((f) => f.decodedHiddenText);
      if (hiddenPayloads.length > 0) {
        lines.push("### Decoded Stealth Unicode Payloads");
        lines.push("");
        for (const hp of hiddenPayloads) {
          lines.push(`- \`${hp.jsonPath}\` (\`${hp.ruleId}\`): \`${hp.decodedHiddenText}\``);
        }
        lines.push("");
      }
    }
  }

  if (diffReport) {
    lines.push("## Cryptographic `mcp.lock.json` Verification & Rug-Pull Diff");
    lines.push("");
    lines.push(`- **Verdict:** **${diffReport.verdict}** (exit code \`${diffReport.exitCode}\`)`);
    lines.push(`- **Expected Root SHA-256:** \`${diffReport.rootHashExpected}\``);
    lines.push(`- **Actual Root SHA-256:** \`${diffReport.rootHashActual}\``);
    lines.push(
      `- **Tools:** ${diffReport.summary.toolsUnchanged} unchanged, ${diffReport.summary.toolsModified} modified, ${diffReport.summary.toolsAdded} added, ${diffReport.summary.toolsRemoved} removed`,
    );
    lines.push(
      `- **Servers:** ${diffReport.summary.serversUnchanged} unchanged, ${diffReport.summary.serversModified} modified, ${diffReport.summary.serversAdded} added, ${diffReport.summary.serversRemoved} removed`,
    );
    lines.push("");

    if (diffReport.toolChanges.length > 0) {
      lines.push("| Tool | Status | Risk | Changed Fields |");
      lines.push("| :--- | :---: | :---: | :--- |");
      for (const tc of diffReport.toolChanges) {
        lines.push(`| \`${tc.key}\` | ${tc.status.toUpperCase()} | **${tc.rugPullRisk.toUpperCase()}** | \`${tc.changedFields.join(", ")}\` |`);
      }
      lines.push("");
    }
  }

  return `${lines.join("\n")}\n`;
}

export function exportJsonReport(
  scanReport: ScanReport | null,
  diffReport?: LockDiffReport | null,
): string {
  if (scanReport && diffReport) {
    return `${JSON.stringify({ scan: scanReport, lockDiff: diffReport }, null, 2)}\n`;
  }
  return `${JSON.stringify(scanReport ?? diffReport, null, 2)}\n`;
}
