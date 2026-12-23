/**
 * baklava-e2e.ts: Baklava tokens beside macaroon v2 through the real gateway
 * image, in the order plans/phases/phase-14-baklava.md switches them.
 *
 * Run (Docker up, `npm install` done in auth/ts and in auth/baklava):
 *
 *   make docker-build
 *   cd auth/ts && node --import tsx ../../scripts/baklava-e2e.ts
 *
 * IMAGE picks another image (default stakgraph-gateway:dev). Exits non-zero
 * when any check fails. All keys are made for the run.
 *
 * It starts redis, a fake OpenAI-compatible upstream in this process, and the
 * gateway four times on the same data: as it ships (v2), `both`, `baklava`,
 * and back to `both`. One person's delegation is written in both formats with
 * the same ids, as Stadeum moves one, so what is spent, revoked or killed with
 * one format must hold for the other.
 */

import { execFileSync, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { randomBytes, randomUUID } from "node:crypto";

import { Grant, newNonce, SecretKey, Signer, Token } from "../auth/baklava/node_modules/@stakwork/baklava/dist/index.js";
import { attenuate, encodeToken, hexToBytes, signRoot } from "../auth/ts/src/index.js";

const IMAGE = process.env.IMAGE ?? "stakgraph-gateway:dev";
const NAME = `bk-e2e-${process.pid}`;
const TOKEN = `provisioning-${randomUUID()}`;
const ADMIN_PASS = `admin-${randomUUID()}`;
const ORG = "stadeum_e2e";
const COST = 1; // dollars a call costs, by the price table below

const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${ok || !detail ? "" : `  (${detail})`}`);
  if (!ok) failures.push(name);
}
const section = (title: string) => console.log(`\n=== ${title} ===`);

// ─── tokens ──────────────────────────────────────────────────────────

const orgKey = SecretKey.generate("secp256k1");
const personKey = SecretKey.generate("ed25519");
const stranger = SecretKey.generate("secp256k1");

/** What both formats of one delegation say. */
interface Delegation {
  user: string;
  grantRun: string;
  run: string;
  nonces: [string, string];
  from: number;
  until: number;
  usd: number;
}
const nowS = () => Math.floor(Date.now() / 1000);
const hex16 = () => randomBytes(16).toString("hex");
const delegation = (usd: number, user = `person-${randomUUID()}@e2e.test`): Delegation => ({
  user, usd, grantRun: `ua_${randomUUID()}`, run: randomUUID(), nonces: [hex16(), hex16()],
  from: nowS() - 60, until: nowS() + 60 * 86_400,
});

function baklava(d: Delegation, by = orgKey, org = ORG): Token {
  const strut = SecretKey.generate("ed25519");
  const first = Grant.first(org, "mothership", {
    nonce: d.nonces[0], from: d.from, until: d.until, holder: Signer.single(personKey.publicKey), proof: "sign", pass: 15,
    terms: { run_id: d.grantRun, user_id: d.user, agents: ["strut-agent"] },
  });
  const second = first.add(by.sign(first.message)).passOn({
    nonce: d.nonces[1], from: d.from, until: d.until, holder: Signer.single(strut.publicKey), proof: "carry", pass: 14,
    terms: { run_id: d.run, agent: "strut-agent", max_usd_micros: Math.floor(d.usd * 1e6) },
  });
  return Token.make(second.add(personKey.sign(second.message)), strut);
}

function passOn(t: Token, terms: Record<string, unknown>, seconds = 8 * 3600): Token {
  const key = SecretKey.generate("ed25519");
  const from = nowS() - 60;
  return t.passOn(
    { nonce: newNonce(), from, until: from + 60 + seconds, holder: Signer.single(key.publicKey), proof: "carry", pass: t.grant.last.pass - 1, terms: terms as never },
    key,
  );
}

const iso = (s: number) => new Date(s * 1000).toISOString();
function v2(d: Delegation) {
  const times = { iat: iso(d.from), exp: iso(d.until) };
  const grant = signRoot(
    ORG,
    { run_id: d.grantRun, user_id: d.user, agents: ["strut-agent"], nonce: d.nonces[0], ...times },
    { alg: "ed25519", key: personKey.publicKey.hex },
    { alg: "ecdsa-secp256k1-sha256", priv: hexToBytes(orgKey.exposeHex()) },
  );
  return attenuate(
    { v: 2, org_id: ORG, blocks: [grant], proof: personKey.exposeHex() },
    { run_id: d.run, agent: "strut-agent", max_cost_usd: d.usd, nonce: d.nonces[1], ...times },
  );
}
/** One run under it, as strut makes one, in each format. */
const runV2 = (d: Delegation, run: string) =>
  encodeToken(attenuate(v2(d), { run_id: run, agent: "step", nonce: hex16(), iat: iso(nowS()), exp: iso(nowS() + 8 * 3600) }));
const runBk = (d: Delegation, run: string) => passOn(baklava(d), { run_id: run, agent: "step" }).toText();

// ─── docker and http ─────────────────────────────────────────────────

const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
function gatewayLogs(): string {
  const r = spawnSync("docker", ["logs", `${NAME}-gw`], { encoding: "utf8", maxBuffer: 1 << 28 });
  return `${r.stdout}${r.stderr}`;
}

let GW = "";
let VK = "";
let allLogs = "";
const basic = `Basic ${Buffer.from(`admin:${ADMIN_PASS}`).toString("base64")}`;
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
const plugin = async (m: string, p: string, b?: unknown) => {
  const r = await http(m, p, { Authorization: `Bearer ${TOKEN}` }, b);
  if (r.status >= 300) throw new Error(`${m} ${p}: ${r.status} ${r.text.slice(0, 200)}`);
  return r.json;
};

/** Starts the gateway on the same data, with this setting or none. */
async function gateway(tokens?: string) {
  if (GW) {
    allLogs += gatewayLogs();
    docker("rm", "-f", `${NAME}-gw`);
  }
  docker(
    "run", "-d", "--name", `${NAME}-gw`, "--network", NAME, "--add-host", "host.docker.internal:host-gateway",
    "-p", "127.0.0.1::8181", "-v", `${NAME}-data:/app/data`,
    "-e", "BIFROST_ADMIN_USER=admin", "-e", `BIFROST_ADMIN_PASS=${ADMIN_PASS}`, "-e", `BIFROST_PROVISIONING_TOKEN=${TOKEN}`,
    "-e", "BIFROST_PLUGIN_REDIS_URL=redis://redis:6379/0", "-e", "BIFROST_PLUGIN_ENFORCE_MACAROONS=true",
    "-e", "BIFROST_PLUGIN_ENFORCE_BUDGETS=true", "-e", "BIFROST_PLUGIN_PRICING_URL=off",
    ...(tokens === undefined ? [] : ["-e", `BIFROST_PLUGIN_TOKENS=${tokens}`]),
    IMAGE,
  );
  GW = `http://${docker("port", `${NAME}-gw`, "8181").split("\n")[0]}`;
  for (const deadline = Date.now() + 90_000; ; ) {
    const up = await Promise.all([fetch(`${GW}/health`), fetch(`${GW}/_plugin/health`)]).catch(() => []);
    if (up.length && up.every((r) => r.ok)) return;
    if (Date.now() > deadline) throw new Error(`gateway not healthy in 90 s:\n${gatewayLogs().split("\n").slice(-40).join("\n")}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

const seenUpstream: string[] = [];
const upstream = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    seenUpstream.push(JSON.stringify(req.headers) + body);
    const { model, stream } = JSON.parse(body || "{}");
    const usage = { prompt_tokens: 1000, completion_tokens: 0, total_tokens: 1000 };
    const base = { id: "e2e", created: nowS(), model };
    if (!stream) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ...base, object: "chat.completion", usage, choices: [{ index: 0, message: { role: "assistant", content: "hi" }, finish_reason: "stop" }] }));
      return;
    }
    res.writeHead(200, { "content-type": "text/event-stream" });
    const send = (o: object) => res.write(`data: ${JSON.stringify({ ...base, object: "chat.completion.chunk", ...o })}\n\n`);
    send({ choices: [{ index: 0, delta: { role: "assistant", content: "hi" }, finish_reason: "stop" }] });
    send({ choices: [], usage });
    res.end("data: [DONE]\n\n");
  });
});

type Send = (token: string) => Record<string, string>;
const inHeader: Send = (token) => ({ "x-bf-vk": VK, "x-macaroon": token });
const spent = async (key: string) => ((await plugin("GET", `/_plugin/runs/${encodeURIComponent(key)}/state`)) as { steps: number }).steps;

/** Makes a call, and says "200", or the status and the gateway's code. Waits until a paid one is counted. */
async function call(token: string, { counts, send = inHeader, stream = false }: { counts?: Delegation; send?: Send; stream?: boolean } = {}): Promise<string> {
  const before = counts && (await spent(counts.grantRun));
  const r = await http("POST", "/openai/v1/chat/completions", send(token), { model: "fake/m", stream, messages: [{ role: "user", content: "hi" }] });
  if (r.status !== 200) return `${r.status} ${r.json?.error?.code ?? r.text.slice(0, 200)}`;
  for (const deadline = Date.now() + 5000; counts && (await spent(counts.grantRun)) === before; ) {
    if (Date.now() > deadline) return "200, never counted";
    await new Promise((res) => setTimeout(res, 50));
  }
  return "200";
}
async function expect(what: string, got: Promise<string>, want: string) {
  const g = await got;
  check(`${what}: ${want}`, g === want, `got ${g}`);
}
const both = async (what: string, d: Delegation, want: string) => {
  await expect(`${what}, v2`, call(runV2(d, "run-x")), want);
  await expect(`${what}, Baklava`, call(runBk(d, "run-x")), want);
};

// ─── the run ─────────────────────────────────────────────────────────

const formats = async () => ((await plugin("GET", "/_plugin/trust/status")) as { tokens: string[] }).tokens.join(" ");
const REFUSED = "401 token_format_not_accepted";

async function main() {
  await new Promise<void>((r) => upstream.listen(0, "0.0.0.0", r));
  try {
    docker("network", "create", NAME);
    docker("volume", "create", `${NAME}-data`);
    docker("run", "-d", "--name", `${NAME}-redis`, "--network", NAME, "--network-alias", "redis", "redis:7-alpine");

    section("as it ships: v2 only");
    await gateway();
    await plugin("POST", "/_plugin/trust", { org_id: ORG, pubkey: orgKey.publicKey.hex, issuer_url: "", revocation_poll_seconds: 60 });
    await admin("POST", "/api/providers", {
      provider: "fake",
      network_config: { base_url: `http://host.docker.internal:${(upstream.address() as AddressInfo).port}`, allow_private_network: true },
      custom_provider_config: { base_provider_type: "openai" },
    });
    await admin("POST", "/api/providers/fake/keys", { name: "fake", value: "fake-key", models: ["*"], weight: 1 });
    await plugin("PUT", "/_plugin/pricing", { "fake/m": { input_per_mtok: COST * 1000, output_per_mtok: 1 } });
    const customer = await admin("POST", "/api/governance/customers", { name: NAME, budget: { max_limit: 1000, reset_duration: "1d" } });
    const vk = await admin("POST", "/api/governance/virtual-keys", {
      name: NAME, customer_id: customer.json?.customer?.id, provider_configs: [{ provider: "fake", allowed_models: ["*"], key_ids: ["*"] }],
    });
    VK = vk.json?.virtual_key?.value ?? "";
    if (!VK) throw new Error(`no virtual key: ${vk.status} ${vk.text}`);

    // $6 in all, spent across every phase below.
    const d = delegation(6);
    check("it says it takes v2", (await formats()) === "v2", await formats());
    await expect("v2 ($1)", call(runV2(d, "run-1"), { counts: d }), "200");
    await expect("Baklava", call(runBk(d, "run-1")), REFUSED);
    await expect("no token", http("POST", "/openai/v1/chat/completions", { "x-bf-vk": VK }, { model: "fake/m", messages: [{ role: "user", content: "hi" }] }).then((r) => String(r.status)), "401");

    section("both");
    await gateway("both");
    check("it says it takes both", (await formats()) === "v2 baklava", await formats());
    await expect("v2 still ($2)", call(runV2(d, "run-1"), { counts: d }), "200");
    await expect("Baklava ($3)", call(runBk(d, "run-1"), { counts: d }), "200");
    await expect("Baklava, streamed ($4)", call(runBk(d, "run-1"), { counts: d, stream: true }), "200");
    await expect("Baklava joined to the key ($5)", call(runBk(d, "run-1"), { counts: d, send: (t) => ({ Authorization: `Bearer ${VK}.${t}` }) }), "200");
    const run = await spent(`${d.grantRun}:run-1`);
    check("both count on the same run", run === 5, `${run} calls`);

    section("limits a layer adds");
    const strut = baklava(delegation(100));
    const job = passOn(strut, { run_id: "job.e2e", max_usd_micros: 1_000_000 });
    const jobs = [1, 2].map((n) => passOn(job, { run_id: `job-run-${n}`, agent: "step" }).toText()) as [string, string];
    const grantRun = strut.grant.layers[0]!.terms["run_id"] as string;
    await expect("a run of a $1 job", call(jobs[0], { counts: { grantRun } as Delegation }), "200");
    await expect("another run of that job", call(jobs[1]), "402 run_cost_exceeded");
    const twice = passOn(strut, { run_id: "two", max_steps: 1 }).toText();
    await expect("one call of one", call(twice, { counts: { grantRun } as Delegation }), "200");
    await expect("a second", call(twice), "402 run_step_exceeded");

    section("tokens changed, stolen from or made up");
    const good = passOn(strut, { run_id: "small", max_usd_micros: 1 });
    const wire = JSON.parse(Buffer.from(good.toText().slice(6), "base64url").toString());
    const tampered = (change: (t: any) => void) => {
      const t = structuredClone(wire);
      change(t);
      return `bklv1_${Buffer.from(JSON.stringify(t)).toString("base64url")}`;
    };
    await expect("the same token, encoded again", call(tampered(() => {})), "200");
    await expect("last layer dropped", call(tampered((t) => t.grant.layers.pop())), "401 baklava_bad_signature");
    await expect("cap taken out", call(tampered((t) => delete t.grant.layers[2].terms.max_usd_micros)), "401 baklava_bad_signature");
    await expect("cap raised", call(tampered((t) => (t.grant.layers[1].terms.max_usd_micros = 9e12))), "401 baklava_bad_signature");
    await expect("another person", call(tampered((t) => (t.grant.layers[0].terms.user_id = "admin@e2e.test"))), "401 baklava_bad_signature");
    await expect("signed by a stranger", call(baklava(delegation(1), stranger).toText()), "401 baklava_bad_signature");
    await expect("an unknown organization", call(baklava(delegation(1), orgKey, "stadeum_other").toText()), "401 untrusted_org");
    await expect("ended", call(passOn(strut, { run_id: "old" }, -1).toText()), "401 baklava_expired");
    await expect("a term the gateway does not know", call(passOn(strut, { run_id: "x", max_cost_usd: 1 }).toText()), "401 baklava_unknown_term");
    await expect("the other format without its prefix", call(good.toText().slice(6)), "401 macaroon_malformed");

    section("revoked or killed in one, refused in both");
    const revoked = delegation(100);
    await both("before", revoked, "200");
    await plugin("POST", `/_plugin/revoke/nonce/${revoked.nonces[1]}`, { exp: iso(revoked.until) });
    await both("the delegation is revoked", revoked, "401 macaroon_revoked");
    const signedOut = delegation(100);
    await plugin("PUT", `/_plugin/revoke/user/${encodeURIComponent(signedOut.user)}`, {});
    await both("the person is cut off", signedOut, "401 user_authorization_revoked");
    const killed = delegation(100);
    await plugin("POST", `/_plugin/runs/${encodeURIComponent(killed.grantRun)}/kill`);
    await both("the run is killed", killed, "402 run_killed");

    section("Baklava only");
    await gateway("baklava");
    check("it says it takes Baklava", (await formats()) === "baklava", await formats());
    await expect("v2", call(runV2(d, "run-2")), REFUSED);
    await expect("Baklava ($6)", call(runBk(d, "run-2"), { counts: d }), "200");
    await expect("a seventh dollar of six", call(runBk(d, "run-3")), "402 run_cost_exceeded");
    await expect("still revoked", call(runBk(revoked, "run-x")), "401 macaroon_revoked");

    section("going back");
    await gateway("both");
    await both("the $6 are still spent", d, "402 run_cost_exceeded");
    await both("still revoked", revoked, "401 macaroon_revoked");
    await both("still cut off", signedOut, "401 user_authorization_revoked");
    await both("still killed", killed, "402 run_killed");

    section("a setting nobody can read");
    await gateway("bklava");
    check("leaves it on v2", (await formats()) === "v2", await formats());
    allLogs += gatewayLogs();
    check("and says so in the log", /tokens from env: "bklava"/.test(allLogs));

    section("what leaks");
    const secrets = [strut, good].map((t) => JSON.parse(Buffer.from(t.toText().slice(6), "base64url").toString()).secret as string);
    const tokens = [good.toText(), encodeToken(v2(d))].map((t) => t.slice(-40, -8));
    check("no upstream saw a permission", !seenUpstream.some((s) => /macaroon|bklv1_/.test(s)));
    check("no log holds a token or its secret", ![...secrets, ...tokens].some((s) => allLogs.includes(s)));
  } finally {
    upstream.close();
    upstream.closeAllConnections();
    for (const args of [["rm", "-f", `${NAME}-gw`, `${NAME}-redis`], ["network", "rm", NAME], ["volume", "rm", `${NAME}-data`]]) {
      spawnSync("docker", args);
    }
  }
  console.log(failures.length ? `\nFAILED: ${failures.length}\n${failures.join("\n")}` : "\nall checks passed");
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
