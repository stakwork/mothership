/**
 * stream-idle-e2e.ts — a box's streams may go 600 s without a byte, on
 * every provider, and getting them there keeps every key.
 *
 * Run (Docker up, `npm install` done in auth/ts):
 *
 *   make docker-build
 *   cd auth/ts && node --import tsx ../../scripts/stream-idle-e2e.ts
 *
 * IMAGE is the image under test (default stakgraph-gateway:dev), BEFORE
 * the one a box runs before it (default ghcr.io/stakwork/mothership:stable),
 * SILENCE how long the stand-in Gemini says nothing (default 130 s), and
 * KEEP=1 leaves the containers up. Exits non-zero when any check fails.
 * It makes no provider call and takes about six minutes.
 *
 * One box, one data volume, in order:
 *
 *  1. The box on BEFORE. Gemini's key goes into its env.* slot, and a
 *     custom provider (maple) is added with both stream flags, the way
 *     stadeum's Models page does both (docs/models.md in stadeum).
 *  2. The box moves to IMAGE. The wrapper raises every provider to 600 s,
 *     built-in and custom. Gemini keeps its key and its config hash, so
 *     the next start keeps what is stored; maple keeps its key and flags.
 *  3. A restart writes nothing: the value and the key are still there.
 *  4. The timeout is what decides. Gemini's address goes to a stand-in on
 *     the box's network that sends its headers, nothing for SILENCE
 *     seconds, then one function call with a 60 KB file (gemini-4-neon
 *     writing a page). A `gemini/gemini-4-neon` stream through
 *     /openai/v1/chat/completions returns the tool call at 600 s, and fails
 *     with "stream idle timeout" after 120 s once gemini is put back to 120.
 *     The next start raises it again.
 *  5. Why the wrapper does it and the seed config.json does not: the box
 *     started on a seed whose gemini entry carries the same 600 s loses
 *     Gemini's key (its slot is env.* again).
 */

import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const IMAGE = process.env.IMAGE ?? "stakgraph-gateway:dev";
const BEFORE = process.env.BEFORE ?? "ghcr.io/stakwork/mothership:stable";
const SILENCE = Number(process.env.SILENCE ?? 130);
const KEEP = process.env.KEEP === "1";
const NAME = `stream-idle-e2e-${process.pid}`;
const GW_NAME = `${NAME}-gw`;
const VOLUME = `${NAME}-data`;
const ADMIN_USER = "admin";
const ADMIN_PASS = "e2e-admin-password";
const TOKEN = "e2e-provisioning-token";
const FLOOR = 600;
const FAKE_KEY = "gemini-e2e-fake-key";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const SEED = join(SCRIPT_DIR, "../data/config.json");

const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures.push(name);
}
function section(title: string) {
  console.log(`\n=== ${title} ===`);
}

function docker(...args: string[]): string {
  return execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}
function logs(): string {
  const r = spawnSync("docker", ["logs", GW_NAME], { encoding: "utf8" });
  return `${r.stdout}${r.stderr}`;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let GW = "";
const basic = `Basic ${Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString("base64")}`;

async function http(method: string, path: string, headers: Record<string, string>, body?: unknown) {
  const res = await fetch(`${GW}${path}`, {
    method,
    headers: { ...headers, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, text, json };
}
const admin = (m: string, p: string, b?: unknown) => http(m, p, { Authorization: basic }, b);

// The gateway on the box's volume, from image, with seed (a file) over the
// image's config.json seed when given.
async function startGateway(image: string, seed?: string) {
  spawnSync("docker", ["rm", "-f", GW_NAME], { stdio: "ignore" });
  docker(
    "run", "-d", "--name", GW_NAME, "--network", NAME,
    "-p", "127.0.0.1::8181",
    "-v", `${VOLUME}:/app/data`,
    ...(seed ? ["-v", `${seed}:/app/config.json.seed:ro`] : []),
    "-e", `BIFROST_ADMIN_USER=${ADMIN_USER}`, "-e", `BIFROST_ADMIN_PASS=${ADMIN_PASS}`,
    "-e", `BIFROST_PROVISIONING_TOKEN=${TOKEN}`,
    "-e", "BIFROST_PLUGIN_REDIS_URL=redis://redis:6379/0",
    "-e", "BIFROST_PLUGIN_PRICING_URL=off",
    image,
  );
  await waitHealthy();
}

async function waitHealthy() {
  const deadline = Date.now() + 120_000;
  while (Date.now() < deadline) {
    try {
      GW = `http://${docker("port", GW_NAME, "8181").split("\n")[0]}`;
      const [a, b] = await Promise.all([fetch(`${GW}/health`), fetch(`${GW}/_plugin/health`)]);
      if (a.ok && b.ok) return;
    } catch {
      // not up yet
    }
    await sleep(500);
  }
  throw new Error(`gateway not healthy in 120s:\n${logs().split("\n").slice(-40).join("\n")}`);
}

const RAISED_LINE = /stream idle timeout of (\S+) raised from/g;
function raisedInLogs(): string[] {
  return [...logs().matchAll(RAISED_LINE)].map((m) => m[1]);
}

// Waits for the wrapper's background pass: a line for each provider it
// raised, or (with none expected) a quiet moment.
async function waitForRaise(count: number) {
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline && raisedInLogs().length < count) await sleep(500);
  await sleep(count === 0 ? 5_000 : 500);
}

async function idleOf(provider: string): Promise<number | undefined> {
  return (await admin("GET", `/api/providers/${provider}`)).json?.network_config?.stream_idle_timeout_in_seconds;
}
async function geminiSlot(): Promise<any> {
  return ((await admin("GET", "/api/providers/gemini/keys")).json?.keys ?? [])[0];
}

// Gemini's network_config as read, with patch applied, written back.
async function patchGemini(patch: Record<string, unknown>) {
  const p = (await admin("GET", "/api/providers/gemini")).json;
  const nc = { ...(p?.network_config ?? {}), ...patch };
  delete nc.extra_headers_secret_vars;
  const r = await admin("PUT", "/api/providers/gemini", {
    network_config: nc,
    concurrency_and_buffer_size: p?.concurrency_and_buffer_size,
  });
  if (r.status !== 200) throw new Error(`PUT /api/providers/gemini: ${r.status} ${r.text.slice(0, 300)}`);
}

// The stand-in Gemini: lists gemini-4-neon, and answers each
// streamGenerateContent with headers, SILENCE seconds of nothing, then one
// function call writing a 60 KB page.
const FAKE_GEMINI = `
const http = require("http");
const silence = Number(process.env.SILENCE) * 1000;
http.createServer((req, res) => {
  if (req.method === "GET" && req.url.startsWith("/models")) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ models: [{ name: "models/gemini-4-neon", displayName: "Gemini 4 Neon",
      supportedGenerationMethods: ["generateContent", "streamGenerateContent"],
      inputTokenLimit: 1048576, outputTokenLimit: 65536 }] }));
    return;
  }
  if (req.method === "POST" && req.url.includes(":streamGenerateContent")) {
    req.resume();
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.flushHeaders();
    console.log("stream opened, silent for " + silence / 1000 + " s");
    const t = setTimeout(() => {
      const page = "<!doctype html><title>neon</title>" + "<p>a line of the page</p>\\n".repeat(2400);
      const chunk = { candidates: [{ index: 0, finishReason: "STOP", content: { role: "model", parts: [
        { functionCall: { name: "str_replace_based_edit_tool",
          args: { command: "create", path: "/index.html", file_text: page } } }] } }],
        usageMetadata: { promptTokenCount: 50, candidatesTokenCount: 15000, totalTokenCount: 15050 },
        modelVersion: "gemini-4-neon" };
      res.end("data: " + JSON.stringify(chunk) + "\\r\\n\\r\\n");
      console.log("answer sent");
    }, silence);
    res.on("close", () => clearTimeout(t));
    return;
  }
  res.writeHead(404);
  res.end();
}).listen(8080);
`;

// A streamed tool call, as strut makes one: /openai/v1, gemini/<id>.
async function neonWritesAPage(vk: string) {
  const started = Date.now();
  const r = await http("POST", "/openai/v1/chat/completions", { Authorization: `Bearer ${vk}` }, {
    model: "gemini/gemini-4-neon",
    stream: true,
    messages: [{ role: "user", content: "Write the landing page to /index.html in one call." }],
    tools: [{
      type: "function",
      function: {
        name: "str_replace_based_edit_tool",
        parameters: {
          type: "object",
          properties: { command: { type: "string" }, path: { type: "string" }, file_text: { type: "string" } },
          required: ["command", "path"],
        },
      },
    }],
  });
  return { ...r, seconds: Math.round((Date.now() - started) / 1000) };
}

async function main() {
  try {
    section(`1. a box on ${BEFORE}, Gemini's key set from the Models page`);
    docker("network", "create", NAME);
    docker("volume", "create", VOLUME);
    docker("run", "-d", "--name", `${NAME}-redis`, "--network", NAME, "--network-alias", "redis", "redis:7-alpine");
    docker("run", "-d", "--name", `${NAME}-gemini`, "--network", NAME, "--network-alias", "fake-gemini",
      "-e", `SILENCE=${SILENCE}`, "node:24-alpine", "node", "-e", FAKE_GEMINI);
    await startGateway(BEFORE);
    console.log(`  gateway at ${GW}`);
    // Unset, the API reports Bifrost's default.
    check(`${BEFORE}: gemini has the default idle timeout, 120 s`, (await idleOf("gemini")) === 120, String(await idleOf("gemini")));
    const slot = await geminiSlot();
    check("gemini has its env.* key slot", slot?.value?.type === "env", JSON.stringify(slot?.value));
    const set = await admin("PUT", `/api/providers/gemini/keys/${slot?.id}`, {
      name: slot?.name, value: FAKE_KEY, models: ["*"], weight: 1,
    });
    check("PUT fills the slot, as stadeum-ui does", set.status === 200, `${set.status} ${set.text.slice(0, 200)}`);
    const hashBefore = (await admin("GET", "/api/providers/gemini")).json?.config_hash;
    // A custom provider added the way stadeum adds Maple: two calls.
    const added = await admin("POST", "/api/providers", {
      provider: "maple",
      network_config: { base_url: "http://fake-gemini:8080", allow_private_network: true },
      custom_provider_config: { base_provider_type: "openai", does_not_send_done_marker: true, wait_for_usage: true },
    });
    const mapleKey = await admin("POST", "/api/providers/maple/keys", { name: "maple-key", value: "maple-e2e-fake-key", models: ["*"], weight: 1 });
    check("a custom provider, maple, added with its key",
      [200, 201].includes(added.status) && [200, 201].includes(mapleKey.status), `${added.status} ${mapleKey.status} ${added.text.slice(0, 160)}`);

    section(`2. the box moves to ${IMAGE}`);
    await startGateway(IMAGE);
    const all: string[] = ((await admin("GET", "/api/providers")).json?.providers ?? []).map((p: any) => p.name).sort();
    await waitForRaise(all.length);
    for (const p of all) {
      check(`${p}: stream idle timeout ${FLOOR}`, (await idleOf(p)) === FLOOR, String(await idleOf(p)));
    }
    check("the wrapper logged each provider it raised, once",
      all.length > 0 && raisedInLogs().sort().join(",") === all.join(","), raisedInLogs().join(","));
    check("built-in and custom providers alike", ["anthropic", "gemini", "openrouter-images", "maple"].every((p) => all.includes(p)), all.join(","));
    const maple = await admin("GET", "/api/providers/maple");
    check("maple kept its stream flags and its address",
      maple.json?.custom_provider_config?.does_not_send_done_marker === true && maple.json?.custom_provider_config?.wait_for_usage === true &&
        maple.json?.network_config?.base_url === "http://fake-gemini:8080",
      JSON.stringify({ cpc: maple.json?.custom_provider_config, url: maple.json?.network_config?.base_url }));
    check("maple kept its key", ((await admin("GET", "/api/providers/maple/keys")).json?.keys ?? []).length === 1);
    let now = await geminiSlot();
    check("gemini kept its key (same slot, no longer env)", now?.id === slot?.id && now?.value?.type !== "env",
      JSON.stringify(now?.value));
    const hashAfter = (await admin("GET", "/api/providers/gemini")).json?.config_hash;
    check("gemini kept its config hash, so the next start keeps the stored provider",
      !!hashBefore && hashAfter === hashBefore, `${hashBefore} → ${hashAfter}`);

    section("3. a restart writes nothing");
    docker("restart", GW_NAME);
    await waitHealthy();
    await waitForRaise(0);
    check("no provider raised again", raisedInLogs().length === all.length, raisedInLogs().join(","));
    for (const p of ["gemini", "maple"]) {
      check(`${p} still ${FLOOR}`, (await idleOf(p)) === FLOOR, String(await idleOf(p)));
    }
    now = await geminiSlot();
    check("gemini still has its key", now?.id === slot?.id && now?.value?.type !== "env", JSON.stringify(now?.value));
    check("maple still has its key", ((await admin("GET", "/api/providers/maple/keys")).json?.keys ?? []).length === 1);

    section(`4. a stream with ${SILENCE} s of silence`);
    await patchGemini({ base_url: "http://fake-gemini:8080", allow_private_network: true });
    const providers: string[] = ((await admin("GET", "/api/providers")).json?.providers ?? []).map((p: any) => p.name);
    const customer = await admin("POST", "/api/governance/customers", { name: `${NAME}-org`, budget: { max_limit: 100, reset_duration: "1d" } });
    const vkRes = await admin("POST", "/api/governance/virtual-keys", {
      name: `${NAME}-person`,
      customer_id: customer.json?.customer?.id,
      provider_configs: providers.map((provider) => ({ provider, allowed_models: ["*"], key_ids: ["*"] })),
    });
    const vk: string = vkRes.json?.virtual_key?.value ?? "";
    check("virtual key made", vk.startsWith("sk-bf-"), vkRes.text.slice(0, 200));

    let r = await neonWritesAPage(vk);
    const tool = /"tool_calls"/.test(r.text) && /str_replace_based_edit_tool/.test(r.text) && /\[DONE\]/.test(r.text);
    check(`at ${FLOOR} s: the tool call arrives after ${SILENCE} s`, r.status === 200 && tool && r.seconds >= SILENCE,
      `HTTP ${r.status} after ${r.seconds} s, ${r.text.length} bytes${tool ? "" : `: ${r.text.slice(0, 300)}`}`);

    await patchGemini({ stream_idle_timeout_in_seconds: 120 });
    r = await neonWritesAPage(vk);
    check("at 120 s: the stream fails with Bifrost's idle timeout after ~120 s",
      /stream idle timeout/.test(r.text) && r.seconds >= 115 && r.seconds < SILENCE,
      `HTTP ${r.status} after ${r.seconds} s: ${r.text.slice(0, 300)}`);

    docker("restart", GW_NAME);
    await waitHealthy();
    await waitForRaise(all.length + 1);
    check(`the next start puts gemini back to ${FLOOR}`, (await idleOf("gemini")) === FLOOR, String(await idleOf("gemini")));

    section("5. the same 600 s in the seed config.json instead");
    const seed = JSON.parse(readFileSync(SEED, "utf8"));
    seed.providers.gemini.network_config = { stream_idle_timeout_in_seconds: FLOOR };
    const seedFile = join(mkdtempSync(join(tmpdir(), "stream-idle-e2e-")), "config.json");
    writeFileSync(seedFile, JSON.stringify(seed, null, 2));
    await startGateway(IMAGE, seedFile);
    now = await geminiSlot();
    check("gemini's key is gone: its slot is env.* (empty on a box) again",
      now?.value?.type === "env", JSON.stringify(now?.value));
  } finally {
    if (!KEEP) {
      spawnSync("docker", ["rm", "-f", GW_NAME, `${NAME}-redis`, `${NAME}-gemini`], { stdio: "ignore" });
      spawnSync("docker", ["volume", "rm", VOLUME], { stdio: "ignore" });
      spawnSync("docker", ["network", "rm", NAME], { stdio: "ignore" });
    } else {
      console.log(`\nKEEP=1: ${GW_NAME} (volume ${VOLUME}), ${NAME}-redis and ${NAME}-gemini left up at ${GW}`);
    }
  }
  console.log(failures.length ? `\n${failures.length} check(s) failed:\n  ${failures.join("\n  ")}` : "\nall checks passed");
  process.exit(failures.length ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
