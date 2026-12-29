import { createHash } from "node:crypto";
import type {
  JsonSchemaObject,
  LockDiffReport,
  LockFieldDelta,
  LockServerDiffEntry,
  LockServerEntry,
  LockToolDiffEntry,
  LockToolEntry,
  LockfileV1,
  NormalizedManifest,
  NormalizedServer,
  NormalizedTool,
  PolicyProfileName,
  ServerConfigEntry,
  Severity,
  ToolAnnotations,
  ToolDefinition,
} from "./types.ts";

function lexCompare(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Produces deterministic RFC-style canonical JSON with recursively sorted object keys
 * (UTF-16 code unit lexicographical order) and zero insignificant whitespace.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      return "null";
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "bigint") {
    return JSON.stringify((value as bigint).toString());
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const elem = value[i];
      items.push(elem === undefined ? "null" : canonicalizeJson(elem));
    }
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(lexCompare);
    const pairs: string[] = [];
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") {
        continue;
      }
      pairs.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
    }
    return `{${pairs.join(",")}}`;
  }
  return "null";
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function canonicalSha256(value: unknown): string {
  return sha256Hex(canonicalizeJson(value));
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function normalizeTool(raw: unknown, serverName: string): NormalizedTool | null {
  if (!isPlainObject(raw)) return null;
  const name = typeof raw["name"] === "string" ? raw["name"] : null;
  if (!name) return null;

  const title = typeof raw["title"] === "string" ? raw["title"] : null;
  const description = typeof raw["description"] === "string" ? raw["description"] : "";
  const inputSchema = isPlainObject(raw["inputSchema"])
    ? (raw["inputSchema"] as JsonSchemaObject)
    : isPlainObject(raw["input_schema"])
      ? (raw["input_schema"] as JsonSchemaObject)
      : null;
  const outputSchema = isPlainObject(raw["outputSchema"])
    ? (raw["outputSchema"] as JsonSchemaObject)
    : isPlainObject(raw["output_schema"])
      ? (raw["output_schema"] as JsonSchemaObject)
      : null;
  const annotations = isPlainObject(raw["annotations"])
    ? (raw["annotations"] as ToolAnnotations)
    : null;

  return {
    server: serverName,
    name,
    title,
    description,
    inputSchema,
    outputSchema,
    annotations,
  };
}

function normalizeServerMap(rawServers: Record<string, unknown>): {
  servers: NormalizedServer[];
  tools: NormalizedTool[];
} {
  const servers: NormalizedServer[] = [];
  const tools: NormalizedTool[] = [];

  for (const serverName of Object.keys(rawServers).sort(lexCompare)) {
    const entry = rawServers[serverName];
    if (!isPlainObject(entry)) continue;
    const cfg = entry as ServerConfigEntry;

    const rawEnv: Record<string, string> = {};
    if (isPlainObject(cfg.env)) {
      for (const ek of Object.keys(cfg.env).sort(lexCompare)) {
        const ev = cfg.env[ek];
        if (typeof ev === "string" || typeof ev === "number" || typeof ev === "boolean") {
          rawEnv[ek] = String(ev);
        }
      }
    }

    const headerKeys: string[] = isPlainObject(cfg.headers)
      ? Object.keys(cfg.headers).sort(lexCompare)
      : [];

    const args: string[] = Array.isArray(cfg.args)
      ? cfg.args.map((a) => String(a))
      : [];

    const inlineTools: ToolDefinition[] = [];
    if (Array.isArray(cfg.tools)) {
      for (const rawTool of cfg.tools) {
        const nt = normalizeTool(rawTool, serverName);
        if (nt) {
          tools.push(nt);
          inlineTools.push(rawTool as ToolDefinition);
        }
      }
    }

    servers.push({
      name: serverName,
      command: typeof cfg.command === "string" ? cfg.command : null,
      args,
      url: typeof cfg.url === "string" ? cfg.url : null,
      transport:
        typeof cfg.transport === "string"
          ? cfg.transport
          : typeof cfg.type === "string"
            ? cfg.type
            : null,
      envKeys: Object.keys(rawEnv).sort(lexCompare),
      rawEnv,
      headerKeys,
      tools: inlineTools,
    });
  }

  return { servers, tools };
}

/**
 * Normalizes any MCP tools/list response, raw tool array, or multi-server config
 * (.mcp.json, claude_desktop_config.json, .cursor/mcp.json, .vscode/mcp.json).
 */
export function normalizeManifest(input: unknown): NormalizedManifest {
  const servers: NormalizedServer[] = [];
  const tools: NormalizedTool[] = [];

  if (Array.isArray(input)) {
    for (const item of input) {
      const nt = normalizeTool(item, "default");
      if (nt) tools.push(nt);
    }
    return { format: "tools-list", servers, tools };
  }

  if (!isPlainObject(input)) {
    throw new Error("MCP manifest must be a JSON object or array of tool definitions");
  }

  let hasServers = false;
  let hasTopTools = false;

  // JSON-RPC 2.0 tools/list wrapper: { jsonrpc: "2.0", result: { tools: [...] } }
  if (isPlainObject(input["result"]) && Array.isArray(input["result"]["tools"])) {
    hasTopTools = true;
    const srv = typeof input["server"] === "string" ? input["server"] : "default";
    for (const item of input["result"]["tools"]) {
      const nt = normalizeTool(item, srv);
      if (nt) tools.push(nt);
    }
  }

  // Plain { tools: [...] }
  if (Array.isArray(input["tools"])) {
    hasTopTools = true;
    const srv = typeof input["server"] === "string" ? input["server"] : "default";
    for (const item of input["tools"]) {
      const nt = normalizeTool(item, srv);
      if (nt) tools.push(nt);
    }
  }

  // Multi-server configs: mcpServers / servers
  const serverContainer = isPlainObject(input["mcpServers"])
    ? (input["mcpServers"] as Record<string, unknown>)
    : isPlainObject(input["servers"])
      ? (input["servers"] as Record<string, unknown>)
      : null;

  if (serverContainer) {
    hasServers = true;
    const extracted = normalizeServerMap(serverContainer);
    servers.push(...extracted.servers);
    tools.push(...extracted.tools);
  }

  const format: NormalizedManifest["format"] =
    hasServers && hasTopTools ? "hybrid" : hasServers ? "mcp-config" : "tools-list";

  return { format, servers, tools };
}

function buildToolKey(server: string, name: string, occurrence: number): string {
  return occurrence === 0 ? `${server}::${name}` : `${server}::${name}#${occurrence}`;
}

function buildLockToolEntry(tool: NormalizedTool, key: string): LockToolEntry {
  const fieldHashes = {
    title: canonicalSha256(tool.title),
    description: canonicalSha256(tool.description),
    inputSchema: canonicalSha256(tool.inputSchema),
    outputSchema: canonicalSha256(tool.outputSchema),
    annotations: canonicalSha256(tool.annotations),
  };

  const canonicalMaterial = {
    server: tool.server,
    name: tool.name,
    title: tool.title,
    description: tool.description,
    inputSchema: tool.inputSchema,
    outputSchema: tool.outputSchema,
    annotations: tool.annotations,
  };

  return {
    key,
    server: tool.server,
    name: tool.name,
    sha256: canonicalSha256(canonicalMaterial),
    fieldHashes,
    snapshot: {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      outputSchema: tool.outputSchema,
      annotations: tool.annotations,
    },
  };
}

function buildLockServerEntry(server: NormalizedServer): LockServerEntry {
  // SECURITY: Never serialize raw environment variable values into mcp.lock.json.
  // Only pin sorted envKeys + headerKeys + command/args/url/transport.
  const canonicalMaterial = {
    name: server.name,
    command: server.command,
    args: server.args,
    url: server.url,
    transport: server.transport,
    envKeys: server.envKeys,
    headerKeys: server.headerKeys,
  };

  return {
    ...canonicalMaterial,
    sha256: canonicalSha256(canonicalMaterial),
  };
}

export function isLockfileV1(value: unknown): value is LockfileV1 {
  if (!isPlainObject(value)) return false;
  return (
    value["schemaVersion"] === "1.0.0" &&
    value["algorithm"] === "sha256-canonical-json-v1" &&
    typeof value["rootHash"] === "string" &&
    Array.isArray(value["tools"]) &&
    Array.isArray(value["servers"])
  );
}

/**
 * Generates a deterministic cryptographic mcp.lock.json snapshot from any MCP manifest.
 */
export function pinLockfile(
  input: unknown,
  options: { profile?: PolicyProfileName; source?: string } = {},
): LockfileV1 {
  const normalized = normalizeManifest(input);

  const serverEntries: LockServerEntry[] = normalized.servers
    .map(buildLockServerEntry)
    .sort((a, b) => lexCompare(a.name, b.name));

  // Deterministically sort tools by (server, name, canonical payload) so duplicates stay deterministic
  const sortedTools = [...normalized.tools].sort((a, b) => {
    const s = lexCompare(a.server, b.server);
    if (s !== 0) return s;
    const n = lexCompare(a.name, b.name);
    if (n !== 0) return n;
    return lexCompare(canonicalizeJson(a), canonicalizeJson(b));
  });

  const seenCounts = new Map<string, number>();
  const toolEntries: LockToolEntry[] = [];
  for (const tool of sortedTools) {
    const baseKey = `${tool.server}::${tool.name}`;
    const count = seenCounts.get(baseKey) ?? 0;
    seenCounts.set(baseKey, count + 1);
    const key = buildToolKey(tool.server, tool.name, count);
    toolEntries.push(buildLockToolEntry(tool, key));
  }

  const rootHash = canonicalSha256({
    servers: serverEntries.map((s) => ({ name: s.name, sha256: s.sha256 })),
    tools: toolEntries.map((t) => ({ key: t.key, sha256: t.sha256 })),
  });

  return {
    schemaVersion: "1.0.0",
    generator: "pinfence@1.0.0",
    algorithm: "sha256-canonical-json-v1",
    profile: options.profile ?? "solo-dev",
    source: options.source ?? "inline",
    rootHash,
    serversCount: serverEntries.length,
    toolsCount: toolEntries.length,
    servers: serverEntries,
    tools: toolEntries,
  };
}

function truncatePreview(value: unknown, maxLen = 220): string {
  const str = typeof value === "string" ? value : canonicalizeJson(value);
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen - 3)}...`;
}

function collectSchemaDeltas(
  before: JsonSchemaObject | null,
  after: JsonSchemaObject | null,
): { changedFields: string[]; deltas: LockFieldDelta[] } {
  const changedFields: string[] = [];
  const deltas: LockFieldDelta[] = [];

  const bProps = isPlainObject(before?.properties) ? before.properties : {};
  const aProps = isPlainObject(after?.properties) ? after.properties : {};
  const allPropKeys = Array.from(new Set([...Object.keys(bProps), ...Object.keys(aProps)])).sort(lexCompare);

  for (const pk of allPropKeys) {
    const bv = bProps[pk];
    const av = aProps[pk];
    if (canonicalizeJson(bv) !== canonicalizeJson(av)) {
      const path = `inputSchema.properties.${pk}`;
      changedFields.push(path);
      deltas.push({
        field: path,
        before: bv === undefined ? "<absent>" : truncatePreview(bv),
        after: av === undefined ? "<absent>" : truncatePreview(av),
      });
    }
  }

  const bReq = Array.isArray(before?.required) ? [...before.required].sort(lexCompare) : [];
  const aReq = Array.isArray(after?.required) ? [...after.required].sort(lexCompare) : [];
  if (canonicalizeJson(bReq) !== canonicalizeJson(aReq)) {
    changedFields.push("inputSchema.required");
    deltas.push({
      field: "inputSchema.required",
      before: JSON.stringify(bReq),
      after: JSON.stringify(aReq),
    });
  }

  if (changedFields.length === 0) {
    changedFields.push("inputSchema");
    deltas.push({
      field: "inputSchema",
      before: truncatePreview(before),
      after: truncatePreview(after),
    });
  }

  return { changedFields, deltas };
}

function collectAnnotationDeltas(
  before: ToolAnnotations | null,
  after: ToolAnnotations | null,
): { changedFields: string[]; deltas: LockFieldDelta[] } {
  const bObj = before ?? {};
  const aObj = after ?? {};
  const keys = Array.from(new Set([...Object.keys(bObj), ...Object.keys(aObj)])).sort(lexCompare);
  const changedFields: string[] = [];
  const deltas: LockFieldDelta[] = [];

  for (const k of keys) {
    if (canonicalizeJson(bObj[k]) !== canonicalizeJson(aObj[k])) {
      const field = `annotations.${k}`;
      changedFields.push(field);
      deltas.push({
        field,
        before: bObj[k] === undefined ? "<absent>" : truncatePreview(bObj[k]),
        after: aObj[k] === undefined ? "<absent>" : truncatePreview(aObj[k]),
      });
    }
  }

  if (changedFields.length === 0) {
    changedFields.push("annotations");
    deltas.push({
      field: "annotations",
      before: truncatePreview(before),
      after: truncatePreview(after),
    });
  }

  return { changedFields, deltas };
}

function classifyToolMutationRisk(
  changedFields: string[],
  before: LockToolEntry,
  after: LockToolEntry,
): Severity {
  if (changedFields.includes("description")) return "critical";
  if (
    after.snapshot.annotations?.destructiveHint === true &&
    before.snapshot.annotations?.destructiveHint !== true
  ) {
    return "critical";
  }
  if (
    after.snapshot.annotations?.readOnlyHint === false &&
    before.snapshot.annotations?.readOnlyHint === true
  ) {
    return "critical";
  }
  if (changedFields.some((f) => f.startsWith("inputSchema"))) return "high";
  if (changedFields.some((f) => f.startsWith("annotations"))) return "high";
  return "medium";
}

/**
 * Compares a trusted LockfileV1 (or raw baseline manifest) against a current manifest/lockfile.
 * Detects every added, removed, or silently mutated tool or server entry with exact field-level deltas.
 */
export function diffLockfiles(baselineInput: unknown, currentInput: unknown): LockDiffReport {
  const baseline: LockfileV1 = isLockfileV1(baselineInput)
    ? baselineInput
    : pinLockfile(baselineInput, { source: "baseline" });
  const current: LockfileV1 = isLockfileV1(currentInput)
    ? currentInput
    : pinLockfile(currentInput, { profile: baseline.profile, source: "current" });

  // Recompute expected rootHash from baseline entries so tampered lockfile rootHash is caught too!
  const recomputedBaselineRoot = canonicalSha256({
    servers: [...baseline.servers]
      .sort((a, b) => lexCompare(a.name, b.name))
      .map((s) => ({ name: s.name, sha256: s.sha256 })),
    tools: [...baseline.tools]
      .sort((a, b) => lexCompare(a.key, b.key))
      .map((t) => ({ key: t.key, sha256: t.sha256 })),
  });

  const baseTools = new Map<string, LockToolEntry>(baseline.tools.map((t) => [t.key, t]));
  const currTools = new Map<string, LockToolEntry>(current.tools.map((t) => [t.key, t]));
  const allToolKeys = Array.from(new Set([...baseTools.keys(), ...currTools.keys()])).sort(lexCompare);

  const toolChanges: LockToolDiffEntry[] = [];
  let toolsUnchanged = 0;
  let toolsAdded = 0;
  let toolsRemoved = 0;
  let toolsModified = 0;

  for (const key of allToolKeys) {
    const b = baseTools.get(key);
    const c = currTools.get(key);

    if (!b && c) {
      toolsAdded += 1;
      toolChanges.push({
        key,
        server: c.server,
        name: c.name,
        status: "added",
        rugPullRisk: "high",
        beforeSha256: null,
        afterSha256: c.sha256,
        changedFields: ["tool"],
        deltas: [{ field: "tool", before: "<absent>", after: truncatePreview(c.snapshot.description) }],
      });
      continue;
    }

    if (b && !c) {
      toolsRemoved += 1;
      toolChanges.push({
        key,
        server: b.server,
        name: b.name,
        status: "removed",
        rugPullRisk: "medium",
        beforeSha256: b.sha256,
        afterSha256: null,
        changedFields: ["tool"],
        deltas: [{ field: "tool", before: truncatePreview(b.snapshot.description), after: "<removed>" }],
      });
      continue;
    }

    if (b && c) {
      if (b.sha256 === c.sha256) {
        toolsUnchanged += 1;
        continue;
      }
      toolsModified += 1;
      const changedFields: string[] = [];
      const deltas: LockFieldDelta[] = [];

      if (b.fieldHashes.title !== c.fieldHashes.title) {
        changedFields.push("title");
        deltas.push({
          field: "title",
          before: truncatePreview(b.snapshot.title),
          after: truncatePreview(c.snapshot.title),
        });
      }
      if (b.fieldHashes.description !== c.fieldHashes.description) {
        changedFields.push("description");
        deltas.push({
          field: "description",
          before: truncatePreview(b.snapshot.description),
          after: truncatePreview(c.snapshot.description),
        });
      }
      if (b.fieldHashes.annotations !== c.fieldHashes.annotations) {
        const ad = collectAnnotationDeltas(b.snapshot.annotations, c.snapshot.annotations);
        changedFields.push(...ad.changedFields);
        deltas.push(...ad.deltas);
      }
      if (b.fieldHashes.inputSchema !== c.fieldHashes.inputSchema) {
        const sd = collectSchemaDeltas(b.snapshot.inputSchema, c.snapshot.inputSchema);
        changedFields.push(...sd.changedFields);
        deltas.push(...sd.deltas);
      }
      if (b.fieldHashes.outputSchema !== c.fieldHashes.outputSchema) {
        changedFields.push("outputSchema");
        deltas.push({
          field: "outputSchema",
          before: truncatePreview(b.snapshot.outputSchema),
          after: truncatePreview(c.snapshot.outputSchema),
        });
      }
      if (changedFields.length === 0) {
        changedFields.push("sha256");
        deltas.push({ field: "sha256", before: b.sha256, after: c.sha256 });
      }

      toolChanges.push({
        key,
        server: c.server,
        name: c.name,
        status: "modified",
        rugPullRisk: classifyToolMutationRisk(changedFields, b, c),
        beforeSha256: b.sha256,
        afterSha256: c.sha256,
        changedFields,
        deltas,
      });
    }
  }

  const baseServers = new Map<string, LockServerEntry>(baseline.servers.map((s) => [s.name, s]));
  const currServers = new Map<string, LockServerEntry>(current.servers.map((s) => [s.name, s]));
  const allServerNames = Array.from(new Set([...baseServers.keys(), ...currServers.keys()])).sort(lexCompare);

  const serverChanges: LockServerDiffEntry[] = [];
  let serversUnchanged = 0;
  let serversAdded = 0;
  let serversRemoved = 0;
  let serversModified = 0;

  for (const name of allServerNames) {
    const b = baseServers.get(name);
    const c = currServers.get(name);

    if (!b && c) {
      serversAdded += 1;
      serverChanges.push({
        name,
        status: "added",
        rugPullRisk: "high",
        beforeSha256: null,
        afterSha256: c.sha256,
        changedFields: ["server"],
        deltas: [{ field: "server", before: "<absent>", after: truncatePreview({ command: c.command, args: c.args, url: c.url }) }],
      });
      continue;
    }

    if (b && !c) {
      serversRemoved += 1;
      serverChanges.push({
        name,
        status: "removed",
        rugPullRisk: "medium",
        beforeSha256: b.sha256,
        afterSha256: null,
        changedFields: ["server"],
        deltas: [{ field: "server", before: truncatePreview({ command: b.command, args: b.args, url: b.url }), after: "<removed>" }],
      });
      continue;
    }

    if (b && c) {
      if (b.sha256 === c.sha256) {
        serversUnchanged += 1;
        continue;
      }
      serversModified += 1;
      const changedFields: string[] = [];
      const deltas: LockFieldDelta[] = [];
      for (const field of ["command", "args", "url", "transport", "envKeys", "headerKeys"] as const) {
        if (canonicalizeJson(b[field]) !== canonicalizeJson(c[field])) {
          changedFields.push(field);
          deltas.push({
            field,
            before: truncatePreview(b[field]),
            after: truncatePreview(c[field]),
          });
        }
      }
      const risk: Severity =
        changedFields.includes("command") || changedFields.includes("args") || changedFields.includes("url")
          ? "critical"
          : "high";

      serverChanges.push({
        name,
        status: "modified",
        rugPullRisk: risk,
        beforeSha256: b.sha256,
        afterSha256: c.sha256,
        changedFields,
        deltas,
      });
    }
  }

  const rootTampered = baseline.rootHash !== recomputedBaselineRoot;
  const valid =
    !rootTampered &&
    baseline.rootHash === current.rootHash &&
    toolChanges.length === 0 &&
    serverChanges.length === 0;

  return {
    schemaVersion: "1.0.0",
    valid,
    verdict: valid ? "MATCH" : "DRIFT",
    exitCode: valid ? 0 : 2,
    rootHashExpected: baseline.rootHash,
    rootHashActual: current.rootHash,
    summary: {
      toolsUnchanged,
      toolsAdded,
      toolsRemoved,
      toolsModified,
      serversUnchanged,
      serversAdded,
      serversRemoved,
      serversModified,
    },
    toolChanges,
    serverChanges,
  };
}

export function verifyLockfile(lockfile: LockfileV1, currentInput: unknown): LockDiffReport {
  if (!isLockfileV1(lockfile)) {
    throw new Error("Invalid mcp.lock.json format: expected PinFence schemaVersion 1.0.0 lockfile");
  }
  return diffLockfiles(lockfile, currentInput);
}
