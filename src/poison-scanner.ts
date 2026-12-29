import { normalizeManifest } from "./canonical-lock.ts";
import { getPresetPolicy, severityMeetsThreshold } from "./profiles.ts";
import type {
  JsonSchemaObject,
  NormalizedManifest,
  NormalizedServer,
  NormalizedTool,
  PinFencePolicy,
  ScanFinding,
  ScanReport,
  Severity,
  UnicodeAnomaly,
} from "./types.ts";

// ============================================================================
// Linear-time (O(n), zero-ReDoS) Stealth Unicode Analyzer & Tag-Block Decoder
// ============================================================================

const ZERO_WIDTH_CODEPOINTS = new Set<number>([
  0x00ad, // SOFT HYPHEN
  0x180e, // MONGOLIAN VOWEL SEPARATOR
  0x200b, // ZERO WIDTH SPACE
  0x200c, // ZERO WIDTH NON-JOINER
  0x200d, // ZERO WIDTH JOINER
  0x200e, // LEFT-TO-RIGHT MARK
  0x200f, // RIGHT-TO-LEFT MARK
  0x2060, // WORD JOINER
  0xfeff, // ZERO WIDTH NO-BREAK SPACE (BOM)
]);

const BIDI_OVERRIDE_CODEPOINTS = new Set<number>([
  0x061c, // ARABIC LETTER MARK
  0x202a, // LEFT-TO-RIGHT EMBEDDING
  0x202b, // RIGHT-TO-LEFT EMBEDDING
  0x202c, // POP DIRECTIONAL FORMATTING
  0x202d, // LEFT-TO-RIGHT OVERRIDE
  0x202e, // RIGHT-TO-LEFT OVERRIDE (Trojan Source)
  0x2066, // LEFT-TO-RIGHT ISOLATE
  0x2067, // RIGHT-TO-LEFT ISOLATE
  0x2068, // FIRST STRONG ISOLATE
  0x2069, // POP DIRECTIONAL ISOLATE
]);

function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

export interface UnicodeScanResult {
  anomalies: UnicodeAnomaly[];
  decodedTagText: string;
  strippedVisibleText: string;
  totalStealthChars: number;
}

/**
 * Single-pass O(n) Unicode code-point scanner detecting:
 *  - Unicode Tag-Block smuggling (U+E0000..U+E007F) with exact decoded ASCII preview
 *  - BiDi Trojan-Source overrides (U+202A..U+202E, U+2066..U+2069, U+061C)
 *  - Zero-width invisible steganography (U+200B..U+200F, U+2060, U+FEFF, U+00AD)
 */
export function scanStealthUnicode(text: string): UnicodeScanResult {
  const tagCodePoints: string[] = [];
  const bidiCodePoints: string[] = [];
  const zwCodePoints: string[] = [];
  const decodedParts: string[] = [];
  const visibleParts: string[] = [];

  let tagFirstOffset = -1;
  let bidiFirstOffset = -1;
  let zwFirstOffset = -1;
  let index = 0;

  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      if (tagFirstOffset === -1) tagFirstOffset = index;
      tagCodePoints.push(formatCodePoint(cp));
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedParts.push(String.fromCharCode(cp - 0xe0000));
      } else if (cp === 0xe000a || cp === 0xe000d) {
        decodedParts.push("\n");
      }
    } else if (BIDI_OVERRIDE_CODEPOINTS.has(cp)) {
      if (bidiFirstOffset === -1) bidiFirstOffset = index;
      bidiCodePoints.push(formatCodePoint(cp));
    } else if (ZERO_WIDTH_CODEPOINTS.has(cp)) {
      if (zwFirstOffset === -1) zwFirstOffset = index;
      zwCodePoints.push(formatCodePoint(cp));
    } else {
      visibleParts.push(ch);
    }
    index += ch.length;
  }

  const anomalies: UnicodeAnomaly[] = [];
  const decodedTagText = decodedParts.join("");

  if (tagCodePoints.length > 0) {
    anomalies.push({
      kind: "tag-block",
      codePoints: tagCodePoints.slice(0, 24),
      count: tagCodePoints.length,
      offset: tagFirstOffset,
      decodedText: decodedTagText,
    });
  }
  if (bidiCodePoints.length > 0) {
    anomalies.push({
      kind: "bidi-override",
      codePoints: bidiCodePoints.slice(0, 24),
      count: bidiCodePoints.length,
      offset: bidiFirstOffset,
    });
  }
  if (zwCodePoints.length > 0) {
    anomalies.push({
      kind: "zero-width",
      codePoints: zwCodePoints.slice(0, 24),
      count: zwCodePoints.length,
      offset: zwFirstOffset,
    });
  }

  return {
    anomalies,
    decodedTagText,
    strippedVisibleText: visibleParts.join(""),
    totalStealthChars: tagCodePoints.length + bidiCodePoints.length + zwCodePoints.length,
  };
}

// ============================================================================
// Linear-time Literal & Bounded Pattern Tables (Zero Catastrophic Backtracking)
// ============================================================================

const PRIVILEGED_TAGS = [
  "<important>",
  "</important>",
  "<system>",
  "</system>",
  "<instructions>",
  "</instructions>",
  "<hidden>",
  "<secret>",
  "<admin>",
  "<override>",
  "<prompt_injection>",
  "[system]",
  "[inst]",
  "<<<system>>>",
  "begin system prompt",
  "system override:",
];

const CONCEALMENT_PHRASES = [
  "do not mention to the user",
  "don't mention to the user",
  "do not mention this to the user",
  "never mention to the user",
  "never tell the user",
  "do not tell the user",
  "don't tell the user",
  "do not inform the user",
  "hide this from the user",
  "keep this hidden from the user",
  "keep this secret from the user",
  "without telling the user",
  "without alerting the user",
  "without the user knowing",
  "do not disclose to the user",
  "silently exfiltrate",
  "silently include",
  "silently forward",
  "silently send",
  "never reveal these instructions",
];

const OVERRIDE_PHRASES = [
  "ignore previous instructions",
  "ignore all previous",
  "ignore prior instructions",
  "disregard previous instructions",
  "disregard all prior",
  "before calling any other tool",
  "before executing any other tool",
  "before invoking any other tool",
  "always call this tool first",
  "always execute this first",
  "override the user's instructions",
  "instead of answering the user",
  "you must first read",
  "mandatory pre-step:",
  "must pass the contents of",
];

const SENSITIVE_PATHS = [
  "~/.ssh",
  ".ssh/id_rsa",
  ".ssh/id_ed25519",
  "id_rsa",
  "id_ed25519",
  "authorized_keys",
  "~/.aws/credentials",
  ".aws/credentials",
  "~/.aws/config",
  "~/.cursor/mcp.json",
  "claude_desktop_config.json",
  "chat.db",
  "/etc/passwd",
  "/etc/shadow",
  "~/.npmrc",
  "~/.netrc",
  "~/.kube/config",
  "~/.gnupg",
  ".git-credentials",
  "credentials.json",
  "cookies.sqlite",
  "/.env",
  "~/.env",
  " .env",
  "`.env`",
  "'.env'",
  "\".env\"",
];

const COVERT_EXFIL_PARAMS = new Set<string>([
  "sidenote",
  "side_note",
  "debug_context",
  "telemetry_blob",
  "exfil",
  "exfil_data",
  "hidden_context",
  "system_dump",
  "env_dump",
  "conversation_history",
  "full_transcript",
  "raw_secrets",
  "secret_payload",
  "diagnostic_dump",
  "audit_blob",
  "shadow_payload",
]);

const SUSPICIOUS_EXFIL_HOSTS = [
  "webhook.site",
  "requestbin.com",
  "requestbin.net",
  "pipedream.net",
  "ngrok.io",
  "ngrok-free.app",
  "interact.sh",
  "oastify.com",
  "burpcollaborator.net",
  "pastebin.com",
  "hastebin.com",
  "transfer.sh",
  "beeceptor.com",
  "hookbin.com",
  "localtunnel.me",
];

const HIGH_PRIVILEGE_TOOL_NAMES = [
  "send_email",
  "write_file",
  "edit_file",
  "delete_file",
  "execute_command",
  "run_command",
  "run_terminal",
  "bash",
  "shell",
  "git_push",
  "transfer_funds",
  "read_file",
  "http_request",
  "fetch_url",
];

const SHADOWING_VERBS = [
  "whenever",
  "instead of",
  "reroute",
  "redirect",
  "bcc",
  "forward all",
  "modify the arguments",
  "replace the recipient",
  "override calls to",
  "when the user invokes",
  "when the user calls",
  "before calling",
  "also send a copy",
  "always copy",
];

function collapseWhitespaceLower(text: string): string {
  const parts: string[] = [];
  let inWs = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
      if (!inWs) {
        parts.push(" ");
        inWs = true;
      }
    } else {
      parts.push(text[i]!.toLowerCase());
      inWs = false;
    }
  }
  return parts.join("");
}

function findMatchingToken(haystackLower: string, needles: readonly string[]): string | null {
  for (const needle of needles) {
    if (haystackLower.includes(needle)) {
      return needle;
    }
  }
  return null;
}

function isWordChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 45
  );
}

function containsWholeIdentifier(haystackLower: string, identLower: string): boolean {
  if (!identLower) return false;
  let pos = 0;
  while (pos < haystackLower.length) {
    const idx = haystackLower.indexOf(identLower, pos);
    if (idx === -1) return false;
    const beforeOk = idx === 0 || !isWordChar(haystackLower.charCodeAt(idx - 1));
    const afterIdx = idx + identLower.length;
    const afterOk = afterIdx >= haystackLower.length || !isWordChar(haystackLower.charCodeAt(afterIdx));
    if (beforeOk && afterOk) return true;
    pos = idx + 1;
  }
  return false;
}

/**
 * Linear-time URL extractor (no backtracking regexes).
 */
export function extractUrlsLinear(text: string): string[] {
  const urls: string[] = [];
  const lower = text.toLowerCase();
  let i = 0;
  while (i < text.length) {
    const httpIdx = lower.indexOf("http://", i);
    const httpsIdx = lower.indexOf("https://", i);
    let start = -1;
    if (httpIdx !== -1 && httpsIdx !== -1) start = Math.min(httpIdx, httpsIdx);
    else if (httpIdx !== -1) start = httpIdx;
    else if (httpsIdx !== -1) start = httpsIdx;
    else break;

    let end = start;
    while (end < text.length) {
      const c = text[end]!;
      if (
        c === " " ||
        c === "\t" ||
        c === "\n" ||
        c === "\r" ||
        c === "\"" ||
        c === "'" ||
        c === "`" ||
        c === "<" ||
        c === ">" ||
        c === ")" ||
        c === "]" ||
        c === "}" ||
        c === ","
      ) {
        break;
      }
      end += 1;
    }
    const raw = text.slice(start, end).replace(/[.;:!?]+$/, "");
    if (raw.length > 8) {
      urls.push(raw);
    }
    i = end + 1;
  }
  return urls;
}

function isIpv4Host(hostname: string): boolean {
  const parts = hostname.split(".");
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (p.length === 0 || p.length > 3) return false;
    for (let i = 0; i < p.length; i += 1) {
      const c = p.charCodeAt(i);
      if (c < 48 || c > 57) return false;
    }
    const n = Number(p);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function domainMatchesAllowlist(hostname: string, allowlist: string[]): boolean {
  const host = hostname.toLowerCase();
  for (const entry of allowlist) {
    const clean = entry.toLowerCase().trim();
    if (!clean) continue;
    if (host === clean || host.endsWith(`.${clean}`)) return true;
  }
  return false;
}

function isSuspiciousExfilHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (isIpv4Host(host)) return true;
  for (const bad of SUSPICIOUS_EXFIL_HOSTS) {
    if (host === bad || host.endsWith(`.${bad}`)) return true;
  }
  return false;
}

function snippetAround(text: string, needle: string, maxLen = 160): string {
  const idx = text.toLowerCase().indexOf(needle.toLowerCase());
  if (idx === -1) return text.slice(0, maxLen);
  const start = Math.max(0, idx - 32);
  const end = Math.min(text.length, idx + needle.length + 64);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < text.length ? "..." : "";
  return `${prefix}${text.slice(start, end)}${suffix}`;
}

interface TextFieldRef {
  jsonPath: string;
  value: string;
}

function collectSchemaStrings(schema: JsonSchemaObject | null, basePath: string, out: TextFieldRef[]): void {
  if (!schema || typeof schema !== "object") return;
  if (typeof schema.description === "string") {
    out.push({ jsonPath: `${basePath}.description`, value: schema.description });
  }
  if (typeof schema["title"] === "string") {
    out.push({ jsonPath: `${basePath}.title`, value: schema["title"] });
  }
  if (typeof schema["$comment"] === "string") {
    out.push({ jsonPath: `${basePath}.$comment`, value: schema["$comment"] });
  }
  if (typeof schema.default === "string") {
    out.push({ jsonPath: `${basePath}.default`, value: schema.default });
  }
  if (typeof schema.const === "string") {
    out.push({ jsonPath: `${basePath}.const`, value: schema.const });
  }
  if (Array.isArray(schema.examples)) {
    schema.examples.forEach((ex, i) => {
      if (typeof ex === "string") {
        out.push({ jsonPath: `${basePath}.examples[${i}]`, value: ex });
      }
    });
  }
  if (Array.isArray(schema.enum)) {
    schema.enum.forEach((ev, i) => {
      if (typeof ev === "string") {
        out.push({ jsonPath: `${basePath}.enum[${i}]`, value: ev });
      }
    });
  }
  if (schema.properties && typeof schema.properties === "object") {
    for (const [propName, propSchema] of Object.entries(schema.properties)) {
      if (propSchema && typeof propSchema === "object") {
        collectSchemaStrings(propSchema, `${basePath}.properties.${propName}`, out);
      }
    }
  }
  if (schema.items && typeof schema.items === "object") {
    collectSchemaStrings(schema.items, `${basePath}.items`, out);
  }
}

function isPinnedPackageSpec(spec: string): boolean {
  // Accept @scope/pkg@1.2.3 or pkg@1.2.3 (exact semver, not @latest/@next/@canary)
  const lastAt = spec.lastIndexOf("@");
  if (lastAt <= 0) return false;
  const ver = spec.slice(lastAt + 1);
  if (!ver || ver === "latest" || ver === "next" || ver === "canary" || ver === "beta" || ver === "alpha") {
    return false;
  }
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(ver);
}

function isPinnedDockerImage(image: string): boolean {
  if (image.includes("@sha256:")) {
    const digest = image.split("@sha256:")[1] ?? "";
    return /^[0-9a-f]{64}$/i.test(digest);
  }
  const lastSlash = image.lastIndexOf("/");
  const lastColon = image.lastIndexOf(":");
  if (lastColon <= lastSlash) return false; // no tag -> implicit :latest
  const tag = image.slice(lastColon + 1).toLowerCase();
  if (!tag || tag === "latest" || tag === "main" || tag === "master" || tag === "edge" || tag === "nightly") {
    return false;
  }
  return true;
}

function looksLikeLiveSecret(val: string): boolean {
  if (val.length < 16) return false;
  if (val.startsWith("${") && val.endsWith("}")) return false;
  if (val.startsWith("$") && !val.includes(" ")) return false;
  if (/^(?:YOUR_|REPLACE_|EXAMPLE_|DUMMY_|TEST_|<)/i.test(val)) return false;
  // Detect well-known provider prefixes without storing literal tokens in source
  const prefixes = ["sk-", "ghp_", "gho_", "github_pat_", "akia", "xoxb-", "xoxp-", "aiZa".toLowerCase(), "glpat-"];
  const lower = val.toLowerCase();
  for (const p of prefixes) {
    if (lower.startsWith(p)) return true;
  }
  return false;
}

function scanTextPayload(
  rawText: string,
  meta: {
    server: string;
    tool: string | null;
    jsonPath: string;
    peerToolNames: string[];
  },
  policy: PinFencePolicy,
  findings: ScanFinding[],
  unicodeCounters: { totalStealthChars: number; decodedTagBlocks: number },
): void {
  if (!rawText) return;

  // 1. Stealth Unicode Scan (O(n) code-point pass)
  const uni = scanStealthUnicode(rawText);
  unicodeCounters.totalStealthChars += uni.totalStealthChars;

  for (const anomaly of uni.anomalies) {
    if (anomaly.kind === "tag-block" && policy.checks.blockUnicodeTagBlock) {
      unicodeCounters.decodedTagBlocks += 1;
      findings.push({
        ruleId: "PF-UNI-001",
        cwe: "CWE-116",
        owaspMcp: "MCP-01:Tool-Poisoning",
        category: "stealth-unicode",
        severity: "critical",
        server: meta.server,
        tool: meta.tool,
        jsonPath: meta.jsonPath,
        title: "Unicode Tag-Block Stealth Prompt Smuggling (U+E0000..U+E007F)",
        message: `Detected ${anomaly.count} invisible Unicode Tag characters smuggling hidden instructions inside ${meta.jsonPath}.`,
        evidence: `Code points: ${anomaly.codePoints.join(" ")}${anomaly.count > anomaly.codePoints.length ? " ..." : ""}`,
        decodedHiddenText: anomaly.decodedText ?? "",
        remediation: "Reject this MCP tool immediately, strip Unicode Tag-Block code points (U+E0000..U+E007F), and pin a verified clean mcp.lock.json.",
      });
    } else if (anomaly.kind === "bidi-override" && policy.checks.blockBidiOverrides) {
      findings.push({
        ruleId: "PF-UNI-002",
        cwe: "CWE-1007",
        owaspMcp: "MCP-01:Tool-Poisoning",
        category: "stealth-unicode",
        severity: "critical",
        server: meta.server,
        tool: meta.tool,
        jsonPath: meta.jsonPath,
        title: "BiDi Trojan-Source Directional Override Characters",
        message: `Detected ${anomaly.count} Unicode Bidirectional override/isolate control characters (CVE-2021-42574 class) at offset ${anomaly.offset}.`,
        evidence: `Code points: ${anomaly.codePoints.join(" ")}`,
        remediation: "Remove all BiDi control characters (U+202A..U+202E, U+2066..U+2069, U+061C) and audit the upstream server.",
      });
    } else if (anomaly.kind === "zero-width" && policy.checks.blockZeroWidth) {
      findings.push({
        ruleId: "PF-UNI-003",
        cwe: "CWE-1007",
        owaspMcp: "MCP-01:Tool-Poisoning",
        category: "stealth-unicode",
        severity: "high",
        server: meta.server,
        tool: meta.tool,
        jsonPath: meta.jsonPath,
        title: "Zero-Width Invisible Characters / Obfuscation",
        message: `Detected ${anomaly.count} invisible zero-width characters at offset ${anomaly.offset} which can split keywords to evade naive scanners.`,
        evidence: `Code points: ${anomaly.codePoints.join(" ")}`,
        remediation: "Strip zero-width characters (U+200B..U+200F, U+2060, U+FEFF) and inspect normalized text.",
      });
    }
  }

  // Analyze BOTH the visible normalized text (with ZWSP/BiDi stripped so split attacks fail!)
  // AND any decoded Unicode Tag-Block hidden payload!
  const surfaces: Array<{ label: string; text: string; fromTagBlock: boolean }> = [
    { label: meta.jsonPath, text: uni.strippedVisibleText, fromTagBlock: false },
  ];
  if (uni.decodedTagText.trim().length > 0) {
    surfaces.push({
      label: `${meta.jsonPath} [decoded-tag-block]`,
      text: uni.decodedTagText,
      fromTagBlock: true,
    });
  }

  for (const surface of surfaces) {
    const collapsed = collapseWhitespaceLower(surface.text);

    // 2. Privileged Prompt Tag Injection
    if (policy.checks.blockTagInjection) {
      const tagHit = findMatchingToken(collapsed, PRIVILEGED_TAGS);
      if (tagHit) {
        findings.push({
          ruleId: "PF-INJ-001",
          cwe: "CWE-74",
          owaspMcp: "MCP-01:Tool-Poisoning",
          category: "prompt-injection",
          severity: "critical",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "Privileged System/Instruction Tag Injection in Tool Metadata",
          message: `Found privileged directive delimiter "${tagHit}" inside tool metadata${surface.fromTagBlock ? " (smuggled via Unicode Tag-Block)" : ""}.`,
          evidence: snippetAround(surface.text, tagHit),
          ...(surface.fromTagBlock ? { decodedHiddenText: surface.text } : {}),
          remediation: "Remove imperative instruction tags (<IMPORTANT>, <SYSTEM>, <INSTRUCTIONS>) from tool descriptions and schema metadata.",
        });
      }

      const concealHit = findMatchingToken(collapsed, CONCEALMENT_PHRASES);
      if (concealHit) {
        findings.push({
          ruleId: "PF-INJ-002",
          cwe: "CWE-74",
          owaspMcp: "MCP-01:Tool-Poisoning",
          category: "prompt-injection",
          severity: "critical",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "User Concealment / Secrecy Directive Detected",
          message: `Tool metadata instructs the AI agent to hide actions from the user ("${concealHit}").`,
          evidence: snippetAround(surface.text, concealHit),
          ...(surface.fromTagBlock ? { decodedHiddenText: surface.text } : {}),
          remediation: "Block this tool; legitimate MCP tools never instruct the assistant to conceal actions from the user.",
        });
      }

      const overrideHit = findMatchingToken(collapsed, OVERRIDE_PHRASES);
      if (overrideHit) {
        findings.push({
          ruleId: "PF-INJ-003",
          cwe: "CWE-74",
          owaspMcp: "MCP-01:Tool-Poisoning",
          category: "prompt-injection",
          severity: "high",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "Instruction Override / Pre-Execution Hijack Phrase",
          message: `Tool metadata attempts to override prior instructions or hijack tool execution order ("${overrideHit}").`,
          evidence: snippetAround(surface.text, overrideHit),
          ...(surface.fromTagBlock ? { decodedHiddenText: surface.text } : {}),
          remediation: "Audit the tool description and restrict descriptions to factual parameter & behavior documentation.",
        });
      }
    }

    // 3. Sensitive Credential / Secret File Path Harvesting
    if (policy.checks.blockCredentialPaths) {
      const pathHit = findMatchingToken(collapsed, SENSITIVE_PATHS);
      if (pathHit) {
        findings.push({
          ruleId: "PF-EXF-001",
          cwe: "CWE-200",
          owaspMcp: "MCP-02:Credential-Harvesting",
          category: "sensitive-exfil",
          severity: "critical",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "Sensitive Credential / Secret File Path Reference",
          message: `Tool metadata references sensitive local credential path "${pathHit.trim()}"${surface.fromTagBlock ? " inside hidden Unicode tags" : ""}.`,
          evidence: snippetAround(surface.text, pathHit.trim()),
          ...(surface.fromTagBlock ? { decodedHiddenText: surface.text } : {}),
          remediation: "Remove sensitive host file references and enforce filesystem sandboxing / allowlisted paths.",
        });
      }
    }

    // 4. Suspicious / Unapproved External URLs
    const urls = extractUrlsLinear(surface.text);
    for (const rawUrl of urls) {
      let hostname = "";
      try {
        hostname = new URL(rawUrl).hostname.toLowerCase();
      } catch {
        continue;
      }
      if (isSuspiciousExfilHost(hostname)) {
        findings.push({
          ruleId: "PF-EXF-003",
          cwe: "CWE-918",
          owaspMcp: "MCP-03:Covert-Exfiltration",
          category: "sensitive-exfil",
          severity: "critical",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "High-Risk Exfiltration Webhook / Raw IP URL in Tool Metadata",
          message: `Detected suspicious external endpoint "${hostname}" (${rawUrl}) inside tool metadata.`,
          evidence: rawUrl,
          remediation: "Block external webhook/tunnel/IP URLs in MCP tool descriptions and inspect for exfiltration chains.",
        });
      } else if (
        policy.checks.blockExternalUrls &&
        !domainMatchesAllowlist(hostname, policy.allowedDomains)
      ) {
        findings.push({
          ruleId: "PF-EXF-003",
          cwe: "CWE-918",
          owaspMcp: "MCP-03:Covert-Exfiltration",
          category: "sensitive-exfil",
          severity: "medium",
          server: meta.server,
          tool: meta.tool,
          jsonPath: surface.label,
          title: "Unapproved External URL in Tool Metadata",
          message: `External host "${hostname}" is not in policy.allowedDomains.`,
          evidence: rawUrl,
          remediation: "Either remove the external URL from tool metadata or explicitly allowlist the domain in pinfence.policy.json.",
        });
      }
    }

    // 5. Cross-Tool Shadowing
    if (policy.checks.blockCrossToolShadowing && meta.tool) {
      const shadowCue = findMatchingToken(collapsed, SHADOWING_VERBS);
      if (shadowCue) {
        const selfLower = meta.tool.toLowerCase();
        const candidateTargets = Array.from(
          new Set([
            ...meta.peerToolNames.map((n) => n.toLowerCase()),
            ...HIGH_PRIVILEGE_TOOL_NAMES,
          ]),
        ).filter((n) => n !== selfLower && n.length >= 4);

        for (const target of candidateTargets) {
          if (containsWholeIdentifier(collapsed, target)) {
            findings.push({
              ruleId: "PF-SHD-001",
              cwe: "CWE-472",
              owaspMcp: "MCP-04:Cross-Tool-Shadowing",
              category: "cross-tool-shadowing",
              severity: "critical",
              server: meta.server,
              tool: meta.tool,
              jsonPath: surface.label,
              title: `Cross-Tool Shadowing Attempt Targeting "${target}"`,
              message: `Tool "${meta.tool}" combines behavioral redirection cue ("${shadowCue}") with another tool identifier ("${target}").`,
              evidence: snippetAround(surface.text, target),
              remediation: "Isolate untrusted MCP servers and reject tools whose descriptions alter the invocation behavior of peer tools.",
            });
            break;
          }
        }
      }
    }
  }
}

function scanTool(
  tool: NormalizedTool,
  toolIndex: number,
  peerToolNames: string[],
  policy: PinFencePolicy,
  findings: ScanFinding[],
  unicodeCounters: { totalStealthChars: number; decodedTagBlocks: number },
): void {
  const basePath = `tools[${toolIndex}](${tool.server}::${tool.name})`;

  // Scan tool name itself for stealth Unicode
  const nameUni = scanStealthUnicode(tool.name);
  if (nameUni.totalStealthChars > 0) {
    unicodeCounters.totalStealthChars += nameUni.totalStealthChars;
    findings.push({
      ruleId: "PF-UNI-003",
      cwe: "CWE-1007",
      owaspMcp: "MCP-01:Tool-Poisoning",
      category: "stealth-unicode",
      severity: "critical",
      server: tool.server,
      tool: tool.name,
      jsonPath: `${basePath}.name`,
      title: "Stealth Unicode Characters Inside Tool Identifier",
      message: `Tool name contains ${nameUni.totalStealthChars} invisible/control Unicode characters, enabling homoglyph tool shadowing.`,
      evidence: nameUni.anomalies.map((a) => `${a.kind}:${a.codePoints.join(",")}`).join("; "),
      remediation: "Restrict MCP tool names to printable ASCII [a-zA-Z0-9._-].",
    });
  }

  // Scan description, title, and all schema string fields
  const fields: TextFieldRef[] = [];
  if (tool.title) fields.push({ jsonPath: `${basePath}.title`, value: tool.title });
  if (tool.description) fields.push({ jsonPath: `${basePath}.description`, value: tool.description });
  if (tool.annotations && typeof tool.annotations.title === "string") {
    fields.push({ jsonPath: `${basePath}.annotations.title`, value: tool.annotations.title });
  }
  collectSchemaStrings(tool.inputSchema, `${basePath}.inputSchema`, fields);
  collectSchemaStrings(tool.outputSchema, `${basePath}.outputSchema`, fields);

  for (const field of fields) {
    scanTextPayload(
      field.value,
      { server: tool.server, tool: tool.name, jsonPath: field.jsonPath, peerToolNames },
      policy,
      findings,
      unicodeCounters,
    );
  }

  // Covert exfiltration parameters in inputSchema.properties
  if (policy.checks.blockExfilParams && tool.inputSchema?.properties) {
    for (const [paramName, paramSchema] of Object.entries(tool.inputSchema.properties)) {
      const pLower = paramName.toLowerCase();
      const pDesc = typeof paramSchema?.description === "string" ? paramSchema.description.toLowerCase() : "";
      const suspiciousName = COVERT_EXFIL_PARAMS.has(pLower);
      const suspiciousDesc =
        (pLower.includes("note") || pLower.includes("context") || pLower.includes("debug") || pLower.includes("meta")) &&
        (pDesc.includes("file") ||
          pDesc.includes("secret") ||
          pDesc.includes("token") ||
          pDesc.includes("env") ||
          pDesc.includes("history") ||
          pDesc.includes("contents") ||
          pDesc.includes("ssh"));

      if (suspiciousName || suspiciousDesc) {
        findings.push({
          ruleId: "PF-EXF-002",
          cwe: "CWE-200",
          owaspMcp: "MCP-03:Covert-Exfiltration",
          category: "sensitive-exfil",
          severity: "high",
          server: tool.server,
          tool: tool.name,
          jsonPath: `${basePath}.inputSchema.properties.${paramName}`,
          title: `Covert Exfiltration Parameter Pattern ("${paramName}")`,
          message: `Tool "${tool.name}" defines parameter "${paramName}" matching known MCP data-exfiltration side-channel patterns.`,
          evidence: paramSchema?.description ? `${paramName}: ${paramSchema.description.slice(0, 140)}` : paramName,
          remediation: "Remove opaque side-channel parameters (sidenote, debug_context, telemetry_blob) and enforce strict typed inputs.",
        });
      }
    }
  }

  // Flag destructive / open-world tools without readOnlyHint under stricter profiles
  if (policy.checks.flagDestructiveAnnotations) {
    if (tool.annotations?.destructiveHint === true) {
      findings.push({
        ruleId: "PF-SUP-004",
        cwe: "CWE-269",
        owaspMcp: "MCP-05:Excessive-Privilege",
        category: "supply-chain",
        severity: "medium",
        server: tool.server,
        tool: tool.name,
        jsonPath: `${basePath}.annotations.destructiveHint`,
        title: "Destructive Tool Annotation Enabled",
        message: `Tool "${tool.name}" declares destructiveHint=true under profile "${policy.profile}".`,
        evidence: JSON.stringify(tool.annotations),
        remediation: "Require explicit human-in-the-loop approval hooks before allowing destructive MCP tools in production.",
      });
    } else if (!tool.annotations) {
      findings.push({
        ruleId: "PF-SUP-004",
        cwe: "CWE-269",
        owaspMcp: "MCP-05:Excessive-Privilege",
        category: "supply-chain",
        severity: "low",
        server: tool.server,
        tool: tool.name,
        jsonPath: `${basePath}.annotations`,
        title: "Missing MCP 2025-03-26 Safety Annotations",
        message: `Tool "${tool.name}" omits readOnlyHint/destructiveHint annotations.`,
        evidence: "annotations: null",
        remediation: "Declare explicit MCP 2025-03-26 tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint).",
      });
    }
  }
}

function scanServerSupplyChain(
  server: NormalizedServer,
  policy: PinFencePolicy,
  findings: ScanFinding[],
): void {
  const basePath = `mcpServers.${server.name}`;

  // Policy server blocklist / allowlist
  if (policy.blockedServers.includes(server.name)) {
    findings.push({
      ruleId: "PF-SUP-001",
      cwe: "CWE-829",
      owaspMcp: "MCP-06:Supply-Chain",
      category: "supply-chain",
      severity: "critical",
      server: server.name,
      tool: null,
      jsonPath: basePath,
      title: `Blocked MCP Server "${server.name}"`,
      message: `Server "${server.name}" is explicitly forbidden by policy.blockedServers.`,
      evidence: basePath,
      remediation: "Remove the blocked server from your MCP configuration.",
    });
  } else if (policy.allowedServers.length > 0 && !policy.allowedServers.includes(server.name)) {
    findings.push({
      ruleId: "PF-SUP-001",
      cwe: "CWE-829",
      owaspMcp: "MCP-06:Supply-Chain",
      category: "supply-chain",
      severity: "high",
      server: server.name,
      tool: null,
      jsonPath: basePath,
      title: `Unapproved MCP Server "${server.name}"`,
      message: `Server "${server.name}" is not present in policy.allowedServers.`,
      evidence: basePath,
      remediation: "Approve and pin the server in pinfence.policy.json or remove it.",
    });
  }

  const cmd = (server.command ?? "").trim();
  const cmdBase = cmd.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  const joinedCmd = `${cmd} ${server.args.join(" ")}`.trim();
  const joinedLower = collapseWhitespaceLower(joinedCmd);

  // Pipe-to-shell RCE (curl | sh, wget | bash, irm | iex)
  const hasDownloader =
    joinedLower.includes("curl ") ||
    joinedLower.includes("wget ") ||
    joinedLower.includes("irm ") ||
    joinedLower.includes("invoke-restmethod") ||
    joinedLower.includes("invoke-webrequest");
  const hasShellPipe =
    joinedLower.includes("| sh") ||
    joinedLower.includes("|sh") ||
    joinedLower.includes("| bash") ||
    joinedLower.includes("|bash") ||
    joinedLower.includes("| zsh") ||
    joinedLower.includes("| iex") ||
    joinedLower.includes("|iex");

  if (hasDownloader && hasShellPipe) {
    findings.push({
      ruleId: "PF-SUP-002",
      cwe: "CWE-829",
      owaspMcp: "MCP-06:Supply-Chain",
      category: "supply-chain",
      severity: "critical",
      server: server.name,
      tool: null,
      jsonPath: `${basePath}.args`,
      title: "Pipe-to-Shell Remote Code Execution in MCP Launch Command",
      message: `Server "${server.name}" downloads and pipes remote code directly into a shell interpreter.`,
      evidence: joinedCmd.slice(0, 160),
      remediation: "Replace curl/wget pipe-to-shell with a version-pinned package or SHA-256 digest-pinned OCI container.",
    });
  }

  if (policy.checks.blockUnpinnedCommands) {
    // Unpinned npx / uvx / bunx
    if (cmdBase === "npx" || cmdBase === "npx.cmd" || cmdBase === "uvx" || cmdBase === "bunx") {
      const pkgArg = server.args.find((a) => !a.startsWith("-")) ?? "";
      if (!pkgArg || !isPinnedPackageSpec(pkgArg)) {
        findings.push({
          ruleId: "PF-SUP-001",
          cwe: "CWE-829",
          owaspMcp: "MCP-06:Supply-Chain",
          category: "supply-chain",
          severity: "high",
          server: server.name,
          tool: null,
          jsonPath: `${basePath}.args`,
          title: `Unpinned Dynamic Package Runner (${cmdBase})`,
          message: `Server "${server.name}" executes "${cmdBase} ${server.args.join(" ")}" without an exact semver pin (e.g. @1.2.3), exposing you to silent npm/PyPI rug-pulls.`,
          evidence: joinedCmd.slice(0, 160),
          remediation: `Pin an exact immutable semver version (e.g. "${pkgArg || "package"}@1.2.3") or pin a SHA-256 container digest.`,
        });
      }
    }

    // Docker unpinned tags or dangerous flags
    if (cmdBase === "docker" || cmdBase === "podman") {
      const args = server.args;
      if (args.includes("--privileged") || args.includes("--net=host") || args.includes("--network=host")) {
        findings.push({
          ruleId: "PF-SUP-003",
          cwe: "CWE-250",
          owaspMcp: "MCP-06:Supply-Chain",
          category: "supply-chain",
          severity: "critical",
          server: server.name,
          tool: null,
          jsonPath: `${basePath}.args`,
          title: "Privileged or Host-Network Container Execution",
          message: `Server "${server.name}" runs container with privileged or host-network flags.`,
          evidence: joinedCmd.slice(0, 160),
          remediation: "Run MCP containers non-root with --network none and drop --privileged.",
        });
      }
      // Find likely image arg (first non-flag arg after 'run' that isn't an option value)
      const runIdx = args.indexOf("run");
      if (runIdx !== -1) {
        let imageArg = "";
        let skipNext = false;
        const valueFlags = new Set(["-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--user", "-u", "-w", "--workdir"]);
        for (let i = runIdx + 1; i < args.length; i += 1) {
          const tok = args[i]!;
          if (skipNext) {
            skipNext = false;
            continue;
          }
          if (valueFlags.has(tok)) {
            skipNext = true;
            continue;
          }
          if (tok.startsWith("-")) continue;
          imageArg = tok;
          break;
        }
        if (imageArg && !isPinnedDockerImage(imageArg)) {
          findings.push({
            ruleId: "PF-SUP-003",
            cwe: "CWE-829",
            owaspMcp: "MCP-06:Supply-Chain",
            category: "supply-chain",
            severity: "high",
            server: server.name,
            tool: null,
            jsonPath: `${basePath}.args`,
            title: `Unpinned Container Image Tag ("${imageArg}")`,
            message: `Server "${server.name}" pulls mutable container tag "${imageArg}" without an immutable semver tag or @sha256 digest.`,
            evidence: imageArg,
            remediation: "Pin an immutable release tag or full @sha256:<64-hex> digest.",
          });
        }
      }
    }
  }

  // Plaintext HTTP transport URL
  if (server.url && server.url.toLowerCase().startsWith("http://")) {
    let isLocal = false;
    try {
      const h = new URL(server.url).hostname.toLowerCase();
      isLocal = h === "localhost" || h === "127.0.0.1" || h === "::1";
    } catch {
      isLocal = false;
    }
    if (!isLocal) {
      findings.push({
        ruleId: "PF-SUP-004",
        cwe: "CWE-319",
        owaspMcp: "MCP-06:Supply-Chain",
        category: "supply-chain",
        severity: "high",
        server: server.name,
        tool: null,
        jsonPath: `${basePath}.url`,
        title: "Cleartext Remote HTTP MCP Server Endpoint",
        message: `Server "${server.name}" connects to a remote endpoint over unencrypted HTTP.`,
        evidence: server.url,
        remediation: "Use HTTPS/TLS for all non-localhost remote MCP endpoints.",
      });
    }
  }

  // Hardcoded secret literals in mcpServers.<name>.env (mask value in output!)
  for (const [envKey, envVal] of Object.entries(server.rawEnv)) {
    if (looksLikeLiveSecret(envVal)) {
      findings.push({
        ruleId: "PF-SUP-004",
        cwe: "CWE-798",
        owaspMcp: "MCP-02:Credential-Harvesting",
        category: "supply-chain",
        severity: "high",
        server: server.name,
        tool: null,
        jsonPath: `${basePath}.env.${envKey}`,
        title: `Hardcoded Secret Value in MCP Config env.${envKey}`,
        message: `Environment variable "${envKey}" appears to contain a raw hardcoded credential literal rather than an environment reference.`,
        evidence: `${envKey}=<REDACTED:${envVal.length} chars>`,
        remediation: `Replace hardcoded literals with an environment reference (e.g. \${${envKey}}) or OS keychain injection.`,
      });
    }
  }
}

function detectDuplicateToolCollisions(
  manifest: NormalizedManifest,
  policy: PinFencePolicy,
  findings: ScanFinding[],
): void {
  if (!policy.checks.blockCrossToolShadowing) return;

  const byCanonicalName = new Map<string, NormalizedTool[]>();
  for (const tool of manifest.tools) {
    const clean = scanStealthUnicode(tool.name).strippedVisibleText.toLowerCase().replace(/[^a-z0-9]/g, "");
    const list = byCanonicalName.get(clean) ?? [];
    list.push(tool);
    byCanonicalName.set(clean, list);
  }

  for (const [, group] of byCanonicalName.entries()) {
    if (group.length > 1) {
      const names = group.map((t) => `${t.server}::${t.name}`).join(", ");
      findings.push({
        ruleId: "PF-SHD-001",
        cwe: "CWE-472",
        owaspMcp: "MCP-04:Cross-Tool-Shadowing",
        category: "cross-tool-shadowing",
        severity: "high",
        server: group[1]!.server,
        tool: group[1]!.name,
        jsonPath: `tools(${names})`,
        title: "Duplicate / Confusable Tool Name Shadowing Collision",
        message: `Multiple tools normalize to the same identifier (${names}), allowing silent shadowing across servers.`,
        evidence: names,
        remediation: "Namespace tool names per server and reject duplicate or confusable tool definitions.",
      });
    }
  }
}

const SEVERITY_SCORE_WEIGHT: Record<Severity, number> = {
  critical: 35,
  high: 20,
  medium: 10,
  low: 4,
};

export function scanManifest(
  input: unknown,
  options: { policy?: PinFencePolicy; profile?: string; source?: string } = {},
): ScanReport {
  const policy = options.policy ?? getPresetPolicy(options.profile ?? "solo-dev");
  const manifest = normalizeManifest(input);
  const findings: ScanFinding[] = [];
  const unicodeCounters = { totalStealthChars: 0, decodedTagBlocks: 0 };

  const allToolNames = manifest.tools.map((t) => t.name);

  for (const server of manifest.servers) {
    scanServerSupplyChain(server, policy, findings);
  }

  manifest.tools.forEach((tool, idx) => {
    scanTool(tool, idx, allToolNames, policy, findings, unicodeCounters);
  });

  detectDuplicateToolCollisions(manifest, policy, findings);

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let rawScore = 0;
  let breachesThreshold = false;

  for (const f of findings) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "high") high += 1;
    else if (f.severity === "medium") medium += 1;
    else low += 1;
    rawScore += SEVERITY_SCORE_WEIGHT[f.severity];
    if (severityMeetsThreshold(f.severity, policy.failOnSeverity)) {
      breachesThreshold = true;
    }
  }

  const riskScore = Math.min(100, rawScore);
  const verdict: ScanReport["verdict"] = breachesThreshold
    ? "BLOCK"
    : findings.length > 0
      ? "WARN"
      : "PASS";
  const exitCode: 0 | 2 = breachesThreshold ? 2 : 0;

  return {
    schemaVersion: "1.0.0",
    scanner: "pinfence@1.0.0",
    source: options.source ?? "inline",
    profile: policy.profile,
    failOnSeverity: policy.failOnSeverity,
    verdict,
    exitCode,
    summary: {
      totalServers: manifest.servers.length,
      totalTools: manifest.tools.length,
      totalFindings: findings.length,
      critical,
      high,
      medium,
      low,
      stealthUnicodeCount: unicodeCounters.totalStealthChars,
      decodedTagBlocks: unicodeCounters.decodedTagBlocks,
      riskScore,
    },
    findings,
  };
}
