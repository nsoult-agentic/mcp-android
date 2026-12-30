/**
 * /mcp takes JSON requests from MCP clients and refuses everything else before a tool runs.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function freePort(): number {
  const probe = Bun.serve({ port: 0, fetch: () => new Response() });
  const { port } = probe;
  probe.stop(true);
  if (port === undefined) throw new Error("no free port");
  return port;
}

const url = `http://localhost:${freePort()}/mcp`;
const dir = mkdtempSync(join(tmpdir(), "request-check-"));
/** Written by the stand-in adb, so it shows whether the tool ran. */
const adbRan = join(dir, "adb-ran");
const savedEnv = { ...process.env };

beforeAll(async () => {
  const adb = join(dir, "adb");
  writeFileSync(adb, `#!/bin/sh\ntouch '${adbRan}'\necho 'List of devices attached'\n`);
  chmodSync(adb, 0o755);
  Object.assign(process.env, { PORT: new URL(url).port, ADB_PATH: adb });
  await import("../src/http.js");
});

afterAll(() => {
  for (const key of Object.keys(process.env)) if (!(key in savedEnv)) delete process.env[key];
  Object.assign(process.env, savedEnv);
  rmSync(dir, { recursive: true });
});

beforeEach(() => rmSync(adbRan, { force: true }));

const LIST_DEVICES = {
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: { name: "android-list-devices", arguments: {} },
};
const ACCEPT = "application/json, text/event-stream";

/** Sends to /mcp and reads the whole answer, so a tool that was started has run. */
async function post(headers: Record<string, string>, body: unknown = LIST_DEVICES) {
  // Bytes, because fetch adds a text type to a string.
  const resp = await fetch(url, {
    method: "POST",
    headers: { Accept: ACCEPT, ...headers },
    body: new TextEncoder().encode(JSON.stringify(body)),
  });
  return { status: resp.status, text: await resp.text() };
}

const JSON_TYPE = { "Content-Type": "application/json" };

describe("refused before a tool runs", () => {
  test.each(["https://outside.example", "null", "", url])("Origin %p", async (origin) => {
    const { status, text } = await post({ ...JSON_TYPE, Origin: origin });
    expect(status).toBe(403);
    expect(JSON.parse(text).error.message).toEndWith("nothing was done");
    expect(existsSync(adbRan)).toBe(false);
  });

  test.each(["text/plain", "application/jsonx"])("content type %s", async (type) => {
    const { status, text } = await post({ "Content-Type": type });
    expect(status).toBe(415);
    expect(JSON.parse(text).error.message).toEndWith("nothing was done");
    expect(existsSync(adbRan)).toBe(false);
  });

  test("no content type", async () => {
    expect((await post({})).status).toBe(415);
    expect(existsSync(adbRan)).toBe(false);
  });
});

describe("MCP clients get through", () => {
  test.each([
    "application/json",
    "application/json; charset=utf-8",
  ])("content type %s", async (type) => {
    expect((await post({ "Content-Type": type })).status).toBe(200);
    expect(existsSync(adbRan)).toBe(true);
  });

  test("the initialize request of a health probe", async () => {
    const { status, text } = await post(JSON_TYPE, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "keepalive", version: "1" },
      },
    });
    expect(status).toBe(200);
    expect(text).toContain('"protocolVersion"');
  });

  test("a GET without a content type is still answered with 405", async () => {
    const resp = await fetch(url, { headers: { Accept: "text/event-stream" } });
    expect(resp.status).toBe(405);
  });
});

test("refused requests do not use up the rate limit", async () => {
  for (let i = 0; i < 40; i++) await post({ ...JSON_TYPE, Origin: "null" });
  expect((await post(JSON_TYPE)).status).toBe(200);
});
