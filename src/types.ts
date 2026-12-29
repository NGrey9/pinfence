export type Severity = "critical" | "high" | "medium" | "low";

export type VectorCategory =
  | "stealth-unicode"
  | "prompt-injection"
  | "sensitive-exfil"
  | "cross-tool-shadowing"
  | "supply-chain"
  | "rug-pull-drift";

export type PolicyProfileName =
  | "solo-dev"
  | "agency-client"
  | "regulated-secops"
  | "ci-strict-gate";

export interface ToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface JsonSchemaObject {
  type?: string;
  description?: string;
  properties?: Record<string, JsonSchemaObject>;
  required?: string[];
  items?: JsonSchemaObject;
  enum?: unknown[];
  default?: unknown;
  examples?: unknown[];
  const?: unknown;
  [key: string]: unknown;
}

export interface ToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: JsonSchemaObject;
  outputSchema?: JsonSchemaObject;
  annotations?: ToolAnnotations;
  [key: string]: unknown;
}

export interface ServerConfigEntry {
  command?: string;
  args?: string[];
  url?: string;
  type?: string;
  transport?: string;
  env?: Record<string, string>;
  headers?: Record<string, string>;
  tools?: ToolDefinition[];
  [key: string]: unknown;
}

export interface NormalizedServer {
  name: string;
  command: string | null;
  args: string[];
  url: string | null;
  transport: string | null;
  envKeys: string[];
  rawEnv: Record<string, string>;
  headerKeys: string[];
  tools: ToolDefinition[];
}

export interface NormalizedTool {
  server: string;
  name: string;
  title: string | null;
  description: string;
  inputSchema: JsonSchemaObject | null;
  outputSchema: JsonSchemaObject | null;
  annotations: ToolAnnotations | null;
}

export interface NormalizedManifest {
  format: "tools-list" | "mcp-config" | "hybrid";
  servers: NormalizedServer[];
  tools: NormalizedTool[];
}

export interface PinFencePolicy {
  schemaVersion: "1.0.0";
  profile: PolicyProfileName;
  projectTag: string;
  clientTag: string;
  failOnSeverity: Severity;
  allowedServers: string[];
  blockedServers: string[];
  allowedDomains: string[];
  checks: {
    blockUnicodeTagBlock: boolean;
    blockBidiOverrides: boolean;
    blockZeroWidth: boolean;
    blockTagInjection: boolean;
    blockCredentialPaths: boolean;
    blockExfilParams: boolean;
    blockExternalUrls: boolean;
    blockCrossToolShadowing: boolean;
    blockUnpinnedCommands: boolean;
    flagDestructiveAnnotations: boolean;
  };
  requireLockfile: boolean;
}

export interface UnicodeAnomaly {
  kind: "tag-block" | "bidi-override" | "zero-width";
  codePoints: string[];
  count: number;
  offset: number;
  decodedText?: string;
}

export interface ScanFinding {
  ruleId: string;
  cwe: string;
  owaspMcp: string;
  category: VectorCategory;
  severity: Severity;
  server: string;
  tool: string | null;
  jsonPath: string;
  title: string;
  message: string;
  evidence: string;
  decodedHiddenText?: string;
  remediation: string;
}

export interface ScanSummary {
  totalServers: number;
  totalTools: number;
  totalFindings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  stealthUnicodeCount: number;
  decodedTagBlocks: number;
  riskScore: number;
}

export interface ScanReport {
  schemaVersion: "1.0.0";
  scanner: "pinfence@1.0.0";
  source: string;
  profile: PolicyProfileName;
  failOnSeverity: Severity;
  verdict: "PASS" | "WARN" | "BLOCK";
  exitCode: 0 | 2;
  summary: ScanSummary;
  findings: ScanFinding[];
}

export interface LockToolFieldHashes {
  title: string;
  description: string;
  inputSchema: string;
  outputSchema: string;
  annotations: string;
}

export interface LockToolEntry {
  key: string;
  server: string;
  name: string;
  sha256: string;
  fieldHashes: LockToolFieldHashes;
  snapshot: {
    title: string | null;
    description: string;
    inputSchema: JsonSchemaObject | null;
    outputSchema: JsonSchemaObject | null;
    annotations: ToolAnnotations | null;
  };
}

export interface LockServerEntry {
  name: string;
  command: string | null;
  args: string[];
  url: string | null;
  transport: string | null;
  envKeys: string[];
  headerKeys: string[];
  sha256: string;
}

export interface LockfileV1 {
  schemaVersion: "1.0.0";
  generator: "pinfence@1.0.0";
  algorithm: "sha256-canonical-json-v1";
  profile: PolicyProfileName;
  source: string;
  rootHash: string;
  serversCount: number;
  toolsCount: number;
  servers: LockServerEntry[];
  tools: LockToolEntry[];
}

export interface LockFieldDelta {
  field: string;
  before: string;
  after: string;
}

export interface LockToolDiffEntry {
  key: string;
  server: string;
  name: string;
  status: "added" | "removed" | "modified";
  rugPullRisk: Severity;
  beforeSha256: string | null;
  afterSha256: string | null;
  changedFields: string[];
  deltas: LockFieldDelta[];
}

export interface LockServerDiffEntry {
  name: string;
  status: "added" | "removed" | "modified";
  rugPullRisk: Severity;
  beforeSha256: string | null;
  afterSha256: string | null;
  changedFields: string[];
  deltas: LockFieldDelta[];
}

export interface LockDiffReport {
  schemaVersion: "1.0.0";
  valid: boolean;
  verdict: "MATCH" | "DRIFT";
  exitCode: 0 | 2;
  rootHashExpected: string;
  rootHashActual: string;
  summary: {
    toolsUnchanged: number;
    toolsAdded: number;
    toolsRemoved: number;
    toolsModified: number;
    serversUnchanged: number;
    serversAdded: number;
    serversRemoved: number;
    serversModified: number;
  };
  toolChanges: LockToolDiffEntry[];
  serverChanges: LockServerDiffEntry[];
}
