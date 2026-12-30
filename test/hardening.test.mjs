// Security hardening tests for our fork of flow-mcp.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

const scratch = mkdtempSync(join(tmpdir(), "flow-mcp-hardening-"));
const home = join(scratch, "home");
const out = join(scratch, "out");
const port = "8798";
process.env.FLOW_MCP_HOME = home;
process.env.FLOW_MCP_OUTPUT = out;
process.env.FLOW_MCP_PORT = port;
after(() => rmSync(scratch, { recursive: true, force: true }));

describe("hardened IPC server defaults", () => {
  test("never leaks token on GET /, disables Studio/media/upload by default, and enforces x-flow-token", async () => {
    const code = `const { startServer } = await import(${JSON.stringify(new URL("../dist/server.js", import.meta.url).href)}); console.log(await startServer({ status: async () => ({ ok: true }) }));`;
    const server = spawn(process.execPath, ["--input-type=module", "-e", code], {
      stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, FLOW_MCP_HOME: home, FLOW_MCP_OUTPUT: out, FLOW_MCP_PORT: port, FLOW_MCP_STUDIO: "" },
    });
    after(() => server.kill());
    const [role] = await once(server.stdout, "data");
    assert.equal(String(role).trim(), "owner");

    const token = readFileSync(join(home, "token"), "utf8").trim();
    assert.ok(token.length >= 32);

    if (process.platform !== "win32") {
      assert.equal(statSync(home).mode & 0o777, 0o700);
      assert.equal(statSync(join(home, "token")).mode & 0o777, 0o600);
    }

    // Unauthenticated GET / must be rejected and never contain the token.
    const rootNoAuth = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(rootNoAuth.status, 401);
    assert.ok(!(await rootNoAuth.text()).includes(token));

    // Query-string token is rejected when Studio is disabled.
    const queryAuth = await fetch(`http://127.0.0.1:${port}/api/status?token=${token}`, { method: "POST", body: "{}" });
    assert.equal(queryAuth.status, 401);

    // Header token works for IPC methods, while Studio/media/upload remain 404.
    const headers = { "x-flow-token": token, "content-type": "application/json" };
    assert.equal((await fetch(`http://127.0.0.1:${port}/`, { headers })).status, 404);
    assert.equal((await fetch(`http://127.0.0.1:${port}/media?path=/etc/passwd`, { headers })).status, 404);
    assert.equal((await fetch(`http://127.0.0.1:${port}/api/upload?name=a.txt`, { method: "POST", headers, body: "x" })).status, 404);

    const ok = await fetch(`http://127.0.0.1:${port}/api/status`, { method: "POST", headers, body: "{}" });
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { ok: true });

    // /api/health stays available for single-owner discovery.
    const health = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { name: "flow-mcp" });
  });
});

describe("kokoro runtime install guard", () => {
  test("refuses runtime npm install unless explicitly opted in", async () => {
    const { speakWithKokoro } = await import("../dist/kokoro.js");
    await assert.rejects(
      speakWithKokoro("hello", "am_michael", join(scratch, "voice.wav")),
      /Runtime npm install of Kokoro engine is disabled/,
    );
  });
});
