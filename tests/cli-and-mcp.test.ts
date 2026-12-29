import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = resolve(fileURLToPath(import.meta.url), "..");
const ROOT = resolve(__dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");
const MCP = join(ROOT, "src", "mcp-server.ts");

describe("PinFence CLI & Native stdio MCP Server E2E", () => {
  it("runs init, scan (exit 0 & exit 2 + SARIF/CSV/MD), pin, verify (exit 0 & exit 2), diff, and invalid cmd (exit 1)", () => {
    const dir = mkdtempSync(join(tmpdir(), "pinfence-cli-"));
    try {
      const policyPath = join(dir, "pinfence.policy.json");
      const lockPath = join(dir, "mcp.lock.json");
      const sarifPath = join(dir, "report.sarif");
      const csvPath = join(dir, "report.csv");

      // 1. init
      const initRes = spawnSync(
        process.execPath,
        [CLI, "init", "--profile", "regulated-secops", "--project", "payments", "--client", "acme", "--out", policyPath],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(initRes.status, 0, initRes.stderr);
      assert.equal(existsSync(policyPath), true);
      assert.equal(JSON.parse(readFileSync(policyPath, "utf8")).profile, "regulated-secops");

      // 2. scan clean -> exit 0
      const cleanRes = spawnSync(
        process.execPath,
        [CLI, "scan", "fixtures/clean-mcp-manifest.json", "--profile", "ci-strict-gate", "--format", "json"],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(cleanRes.status, 0, cleanRes.stderr);
      assert.equal(JSON.parse(cleanRes.stdout).verdict, "PASS");

      // 3. scan poisoned -> exit 2 + SARIF 2.1.0 + CSV
      const sarifRes = spawnSync(
        process.execPath,
        [CLI, "scan", "fixtures/poisoned-unicode-and-tag.json", "--policy", policyPath, "--format", "sarif", "--out", sarifPath],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(sarifRes.status, 2, `Expected exit 2, got ${sarifRes.status}: ${sarifRes.stderr}`);
      const sarifObj = JSON.parse(readFileSync(sarifPath, "utf8"));
      assert.equal(sarifObj.version, "2.1.0");
      assert.ok(sarifObj.runs[0].results.length >= 6);

      const csvRes = spawnSync(
        process.execPath,
        [CLI, "scan", "fixtures/poisoned-unicode-and-tag.json", "--format", "csv", "--out", csvPath],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(csvRes.status, 2);
      assert.ok(readFileSync(csvPath, "utf8").includes("PF-UNI-001"));

      // 4. pin v1 -> verify v1 (exit 0) -> verify v2 rug-pull (exit 2)
      const pinRes = spawnSync(
        process.execPath,
        [CLI, "pin", "fixtures/rugpull-v1-trusted.json", "--profile", "ci-strict-gate", "--out", lockPath],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(pinRes.status, 0, pinRes.stderr);
      assert.equal(existsSync(lockPath), true);

      const okVerify = spawnSync(
        process.execPath,
        [CLI, "verify", "fixtures/rugpull-v1-trusted.json", "--lock", lockPath, "--format", "json"],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(okVerify.status, 0, okVerify.stderr);
      assert.equal(JSON.parse(okVerify.stdout).verdict, "MATCH");

      const badVerify = spawnSync(
        process.execPath,
        [CLI, "verify", "fixtures/rugpull-v2-mutated.json", "--lock", lockPath, "--format", "json"],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(badVerify.status, 2);
      const diffJson = JSON.parse(badVerify.stdout);
      assert.equal(diffJson.verdict, "DRIFT");
      assert.equal(diffJson.summary.toolsModified, 1);

      // 5. diff command directly -> exit 2
      const diffRes = spawnSync(
        process.execPath,
        [CLI, "diff", "fixtures/rugpull-v1-trusted.json", "fixtures/rugpull-v2-mutated.json", "--format", "markdown"],
        { cwd: ROOT, encoding: "utf8" },
      );
      assert.equal(diffRes.status, 2);
      assert.ok(diffRes.stdout.includes("convert_currency"));

      // 6. unknown command -> exit 1
      const errRes = spawnSync(process.execPath, [CLI, "invalid-subcommand"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(errRes.status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles live stdio MCP JSON-RPC 2.0 (initialize, 2025-03-26 read-only tools/list, and 3 tools/call)", async () => {
    const child = spawn(process.execPath, [MCP], { cwd: ROOT, stdio: ["pipe", "pipe", "pipe"] });
    const responses: Array<Record<string, unknown>> = [];

    const done = new Promise<void>((resolveDone, rejectDone) => {
      let buf = "";
      child.stdout.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const ln of lines) {
          if (!ln.trim()) continue;
          responses.push(JSON.parse(ln));
          if (responses.length === 5) {
            child.stdin.end();
            resolveDone();
          }
        }
      });
      child.on("error", rejectDone);
      setTimeout(() => rejectDone(new Error(`MCP timeout; got ${responses.length} responses`)), 8000);
    });

    const send = (msg: Record<string, unknown>) => child.stdin.write(`${JSON.stringify(msg)}\n`);
    const poisoned = JSON.parse(readFileSync(join(ROOT, "fixtures", "poisoned-unicode-and-tag.json"), "utf8"));
    const v1 = JSON.parse(readFileSync(join(ROOT, "fixtures", "rugpull-v1-trusted.json"), "utf8"));
    const v2 = JSON.parse(readFileSync(join(ROOT, "fixtures", "rugpull-v2-mutated.json"), "utf8"));

    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    send({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "pinfence_scan_manifest", arguments: { manifest: poisoned, profile: "solo-dev" } },
    });
    send({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "pinfence_pin_lockfile", arguments: { manifest: v1, profile: "ci-strict-gate" } },
    });
    send({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "pinfence_verify_lockfile", arguments: { baseline: v1, current: v2 } },
    });

    await done;
    child.kill();

    const init = responses.find((r) => r["id"] === 1) as {
      result: { protocolVersion: string; serverInfo: { name: string } };
    };
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.equal(init.result.serverInfo.name, "pinfence-mcp");

    const list = responses.find((r) => r["id"] === 2) as {
      result: { tools: Array<{ name: string; annotations: { readOnlyHint: boolean; destructiveHint: boolean } }> };
    };
    assert.deepEqual(
      list.result.tools.map((t) => t.name),
      ["pinfence_scan_manifest", "pinfence_pin_lockfile", "pinfence_verify_lockfile"],
    );
    for (const tool of list.result.tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
    }

    const scanRes = responses.find((r) => r["id"] === 3) as { result: { content: Array<{ text: string }> } };
    const scanObj = JSON.parse(scanRes.result.content[0]!.text);
    assert.equal(scanObj.verdict, "BLOCK");
    assert.equal(scanObj.summary.decodedTagBlocks, 1);

    const pinRes = responses.find((r) => r["id"] === 4) as { result: { content: Array<{ text: string }> } };
    const lockObj = JSON.parse(pinRes.result.content[0]!.text);
    assert.equal(lockObj.algorithm, "sha256-canonical-json-v1");
    assert.equal(lockObj.toolsCount, 2);

    const verRes = responses.find((r) => r["id"] === 5) as { result: { content: Array<{ text: string }> } };
    const verObj = JSON.parse(verRes.result.content[0]!.text);
    assert.equal(verObj.verdict, "DRIFT");
    assert.equal(verObj.exitCode, 2);
  });
});
