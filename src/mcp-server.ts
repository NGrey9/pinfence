#!/usr/bin/env node
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { diffLockfiles, pinLockfile } from "./canonical-lock.ts";
import { scanManifest } from "./poison-scanner.ts";
import { getPresetPolicy, isPolicyProfileName } from "./profiles.ts";
import { exportSarif210 } from "./sarif-exporter.ts";
import type { PolicyProfileName } from "./types.ts";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const SERVER_INFO = {
  name: "pinfence-mcp",
  version: "1.0.0",
};

const TOOLS = [
  {
    name: "pinfence_scan_manifest",
    description:
      "Scan an MCP tools/list JSON or .mcp.json configuration for tool poisoning, stealth Unicode Tag-Block smuggling (with decoded preview), BiDi overrides, credential harvesting, cross-tool shadowing, and unpinned supply-chain commands.",
    annotations: {
      title: "Scan MCP Manifest for Tool Poisoning & Stealth Unicode",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      required: ["manifest"],
      properties: {
        manifest: {
          type: "object",
          description: "Parsed MCP tools/list JSON or .mcp.json / claude_desktop_config.json object",
        },
        profile: {
          type: "string",
          enum: ["solo-dev", "agency-client", "regulated-secops", "ci-strict-gate"],
          description: "Security posture profile (default: solo-dev)",
        },
        format: {
          type: "string",
          enum: ["json", "sarif"],
          description: "Output format: structured JSON report or SARIF 2.1.0 (default: json)",
        },
      },
    },
  },
  {
    name: "pinfence_pin_lockfile",
    description:
      "Generate a deterministic canonical-JSON SHA-256 mcp.lock.json snapshot pinning all MCP tool descriptions, inputSchemas, annotations, and server launch specs without storing raw env secrets.",
    annotations: {
      title: "Pin Cryptographic mcp.lock.json Snapshot",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      required: ["manifest"],
      properties: {
        manifest: {
          type: "object",
          description: "Parsed MCP tools/list or .mcp.json object to pin",
        },
        profile: {
          type: "string",
          enum: ["solo-dev", "agency-client", "regulated-secops", "ci-strict-gate"],
          description: "Optional profile tag to record in the lockfile",
        },
        source: {
          type: "string",
          description: "Optional source filename label",
        },
      },
    },
  },
  {
    name: "pinfence_verify_lockfile",
    description:
      "Verify a current MCP manifest against a trusted mcp.lock.json (or v1 baseline manifest) to detect silent rug-pull mutations with exact SHA-256 mismatch and field-level deltas.",
    annotations: {
      title: "Verify MCP Manifest Against mcp.lock.json",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      required: ["baseline", "current"],
      properties: {
        baseline: {
          type: "object",
          description: "Trusted PinFence mcp.lock.json object or v1 baseline manifest",
        },
        current: {
          type: "object",
          description: "Current MCP manifest to verify for rug-pull drift",
        },
      },
    },
  },
];

export function handleJsonRpcMessage(req: JsonRpcRequest): Record<string, unknown> | null {
  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: req.id ?? null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  if (req.method === "notifications/initialized" || req.id === undefined) {
    return null;
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id: req.id, result: {} };
  }

  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = typeof params["name"] === "string" ? params["name"] : "";
    const args =
      typeof params["arguments"] === "object" && params["arguments"] !== null
        ? (params["arguments"] as Record<string, unknown>)
        : {};

    try {
      if (name === "pinfence_scan_manifest") {
        const rawProfile = typeof args["profile"] === "string" ? args["profile"] : "solo-dev";
        const policy = getPresetPolicy(rawProfile);
        const report = scanManifest(args["manifest"], { policy, source: "mcp-input.json" });
        const fmt = typeof args["format"] === "string" ? args["format"] : "json";
        const payload = fmt === "sarif" ? exportSarif210(report, null, "mcp-input.json") : report;
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
            isError: false,
          },
        };
      }

      if (name === "pinfence_pin_lockfile") {
        const rawProfile = typeof args["profile"] === "string" ? args["profile"] : "solo-dev";
        const profile: PolicyProfileName = isPolicyProfileName(rawProfile) ? rawProfile : "solo-dev";
        const source = typeof args["source"] === "string" ? args["source"] : "mcp-input.json";
        const lock = pinLockfile(args["manifest"], { profile, source });
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(lock, null, 2) }],
            isError: false,
          },
        };
      }

      if (name === "pinfence_verify_lockfile") {
        const diff = diffLockfiles(args["baseline"], args["current"]);
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(diff, null, 2) }],
            isError: false,
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: `PinFence tool error: ${(err as Error).message}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id: req.id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioServer(): void {
  let buffer = Buffer.alloc(0);
  let useContentLength = false;

  const writeFrame = (payload: Record<string, unknown>): void => {
    const body = JSON.stringify(payload);
    if (useContentLength) {
      const len = Buffer.byteLength(body, "utf8");
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${body}`);
    } else {
      process.stdout.write(`${body}\n`);
    }
  };

  const dispatch = (rawJson: string): void => {
    try {
      const parsed = JSON.parse(rawJson) as JsonRpcRequest;
      const response = handleJsonRpcMessage(parsed);
      if (response) writeFrame(response);
    } catch (err) {
      writeFrame({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${(err as Error).message}` },
      });
    }
  };

  process.stdin.on("data", (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length > 0) {
      const asStr = buffer.toString("utf8");
      if (/^Content-Length:/i.test(asStr)) {
        useContentLength = true;
        const sepIdx = buffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) return;
        const header = buffer.subarray(0, sepIdx).toString("utf8");
        const m = /Content-Length:\s*(\d+)/i.exec(header);
        if (!m) {
          buffer = buffer.subarray(sepIdx + 4);
          continue;
        }
        const contentLen = Number(m[1]);
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + contentLen) return;
        const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLen);
        dispatch(body);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) return;
        const line = buffer.subarray(0, nlIdx).toString("utf8").trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (line) dispatch(line);
      }
    }
  });
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  startStdioServer();
}
