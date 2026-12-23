/**
 * Writes samples.json: `npm run samples`.
 *
 * It makes every token from bytes up, not with the package, so that what the
 * package makes and what the gateway takes are each checked against something
 * else. The keys are made from the names below and guard nothing.
 */
import { writeFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

export const NOW = 1_798_000_000;
const HOUR = 3600;
const DAY = 24 * HOUR;

// ── From bytes up (Baklava's SPEC.md, sections 2, 3, 5, 6 and 8) ────────────

type Obj = Record<string, unknown>;

/** RFC 8785, for text, numbers, lists, and objects whose keys are ASCII. */
const jcs = (v: unknown): string =>
  Array.isArray(v)
    ? `[${v.map(jcs)}]`
    : typeof v === "object" && v !== null
      ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs((v as Obj)[k])}`)}}`
      : JSON.stringify(v);

const CURVES = { ed25519, secp256k1, p256 };
export interface Key {
  alg: keyof typeof CURVES;
  secret: string;
  key: string;
}
export function key(name: string, alg: Key["alg"] = "ed25519"): Key {
  const secret = sha256(utf8ToBytes(`mothership sample: ${name}`));
  return { alg, secret: bytesToHex(secret), key: bytesToHex(CURVES[alg].getPublicKey(secret)) };
}

function sign({ alg, secret }: Key, message: Uint8Array): string {
  const raw = Uint8Array.from(Buffer.from(secret, "hex"));
  return bytesToHex(alg === "ed25519" ? ed25519.sign(message, raw) : CURVES[alg].sign(message, raw, { lowS: true }));
}

export interface LayerIn {
  holder: Key;
  terms: Obj;
  from?: number;
  until?: number;
  proof?: string;
  pass?: number;
  /** Who signs it, if not the holder of the layer before. */
  by?: Key;
}
export interface TokenIn {
  org: string;
  orgKey: Key;
  layers: LayerIn[];
  app?: string;
}

/** What section 6 calls a grant, signed. */
function grant({ org, orgKey, layers, app = "mothership" }: TokenIn) {
  let prev = "";
  let signer = orgKey;
  const out = layers.map(({ holder, terms, by, ...rest }, i) => {
    const layer = {
      nonce: nonce(i),
      from: NOW - HOUR,
      until: NOW + 8 * HOUR,
      holder: { alg: holder.alg, key: holder.key },
      proof: "carry",
      pass: 15 - i,
      terms,
      ...rest,
    };
    const message = utf8ToBytes(`baklava/v1/layer\n${jcs({ v: 1, org, app, prev, layer })}`);
    const sigs = [{ by: (by ?? signer).key, sig: sign(by ?? signer, message) }];
    prev = bytesToHex(sha256(message));
    signer = holder;
    return { ...layer, sigs };
  });
  return { v: 1, org, app, layers: out };
}
export const nonce = (i: number) => (i + 1).toString(16).padStart(2, "0").repeat(16);

const text = (value: unknown) => `bklv1_${Buffer.from(jcs(value)).toString("base64url")}`;
const token = (t: TokenIn) => text({ grant: grant(t), secret: t.layers.at(-1)!.holder.secret });

type Signed = ReturnType<typeof grant>;

/** The token, changed after it was signed. */
function changed(t: TokenIn, change: (g: Signed) => void, secret = t.layers.at(-1)!.holder.secret) {
  const g = grant(t);
  change(g);
  return text({ grant: g, secret });
}

// ── Who is in them ──────────────────────────────────────────────────────────

const acmeKey = key("acme", "secp256k1");
const otherKey = key("other", "ed25519");
export const ORGS = { stadeum_acme: acmeKey, stadeum_other: otherKey };
const [person, strut, job, run, step, stranger] = ["person", "strut", "job", "run", "step", "stranger"].map((n) => key(n)) as [
  Key, Key, Key, Key, Key, Key,
];

// As Stadeum mints it, and strut passes it on.
const toPerson: LayerIn = {
  holder: person,
  proof: "sign",
  until: NOW + 60 * DAY,
  terms: { run_id: "ua_alice", user_id: "alice@acme.test", agents: ["strut-agent"] },
};
const toStrut: LayerIn = {
  holder: strut,
  until: NOW + 60 * DAY,
  terms: { run_id: "delegation-1", agent: "strut-agent", max_usd_micros: 50_000_000 },
};
const toJob: LayerIn = { holder: job, until: NOW + 60 * DAY, terms: { run_id: "job.app%2Fnews", max_usd_micros: 5_000_000 } };
const toRun: LayerIn = { holder: run, terms: { run_id: "run-1", max_usd_micros: 2_000_000 } };
const toStep: LayerIn = { holder: step, pass: 0, terms: { run_id: "run-1", agent: "news.summarize", max_usd_micros: 2_000_000 } };

const acme = (...layers: LayerIn[]): TokenIn => ({ org: "stadeum_acme", orgKey: acmeKey, layers });
/** The usual token, with terms of its last layer changed; `undefined` takes one out. */
const lastWith = (terms: Obj): TokenIn => {
  const all = Object.entries({ ...toRun.terms, ...terms }).filter(([, v]) => v !== undefined);
  return acme(toPerson, toStrut, { ...toRun, terms: Object.fromEntries(all) });
};
const usual = acme(toPerson, toStrut, toRun, toStep);

export const GOOD: { name: string; token: TokenIn }[] = [
  { name: "a delegation", token: acme(toPerson, toStrut) },
  { name: "a step of a run", token: usual },
  { name: "a step of a run of a job", token: acme(toPerson, toStrut, toJob, toRun, toStep) },
  {
    name: "a pod's grant",
    token: acme(toPerson, toStrut, {
      holder: key("pod"), pass: 0, until: NOW + DAY,
      terms: { run_id: "grant-1", agent: "pod.build", max_usd_micros: 10, max_steps: 3 },
    }),
  },
  {
    name: "realms",
    token: acme(
      { ...toPerson, terms: { ...toPerson.terms, realms: { acme: { max_usd_micros: 1_500_000 }, west: {} } } },
      { ...toStrut, terms: { ...toStrut.terms, realms: { acme: {} } } },
    ),
  },
  {
    name: "an org with an ed25519 key",
    token: { org: "stadeum_other", orgKey: otherKey, layers: [toPerson, toStrut] },
  },
  {
    name: "16 layers",
    token: acme(toPerson, toStrut, ...Array.from({ length: 14 }, (_, i) => ({ holder: key(`agent ${i}`), terms: { run_id: `r${i}` } }))),
  },
  { name: "as long as a name gets", token: lastWith({ run_id: "r".repeat(256), agent: "~!".repeat(128) }) },
  { name: "more steps than 32 bits, and no end in sight", token: acme(toPerson, toStrut, { ...toRun, until: 2 ** 53 - 1, terms: { ...toRun.terms, max_steps: 3e9 } }) },
  { name: "begins in 60 s", token: acme(toPerson, toStrut, { ...toRun, from: NOW + 60 }) },
];

export const REFUSED: { name: string; code: string; token: string }[] = [
  // Layers taken off, or changed.
  { name: "last layer dropped", code: "baklava_bad_signature", token: changed(usual, (g) => g.layers.pop()) },
  { name: "cut back to the person", code: "baklava_wrong_proof", token: changed(usual, (g) => g.layers.splice(1)) },
  { name: "cap removed", code: "baklava_bad_signature", token: changed(usual, (g) => delete g.layers[1]!.terms["max_usd_micros"]) },
  { name: "cap raised", code: "baklava_bad_signature", token: changed(usual, (g) => (g.layers[2]!.terms["max_usd_micros"] = 9e9)) },
  { name: "parent made to last longer", code: "baklava_bad_signature", token: changed(usual, (g) => (g.layers[0]!.until += DAY)) },
  { name: "a layer taken out of the middle", code: "baklava_bad_signature", token: changed(usual, (g) => g.layers.splice(2, 1)) },
  // Signed by the wrong one, or for something else.
  { name: "signed by a stranger", code: "baklava_bad_signature", token: token({ ...usual, orgKey: stranger }) },
  { name: "layer signed by the wrong key", code: "baklava_bad_signature", token: token(acme(toPerson, { ...toStrut, by: stranger }, toRun)) },
  { name: "unknown org", code: "untrusted_org", token: token({ ...usual, org: "stadeum_nobody" }) },
  { name: "another org's name", code: "baklava_bad_signature", token: token({ ...usual, org: "stadeum_other" }) },
  { name: "moved to another org", code: "baklava_bad_signature", token: changed(usual, (g) => (g.org = "stadeum_other")) },
  { name: "for another app", code: "baklava_wrong_app", token: token({ ...usual, app: "strut-run" }) },
  // Times.
  { name: "last layer ended", code: "baklava_expired", token: token(acme(toPerson, toStrut, { ...toRun, until: NOW })) },
  { name: "parent ended", code: "baklava_expired", token: token(acme(toPerson, { ...toStrut, until: NOW - 1 }, toRun)) },
  { name: "org's layer ended", code: "baklava_expired", token: token(acme({ ...toPerson, until: NOW - 1 }, toStrut, toRun)) },
  { name: "begins in 61 s", code: "baklava_not_yet", token: token(acme(toPerson, toStrut, { ...toRun, from: NOW + 61 })) },
  // How layers follow.
  { name: "passed on past its pass", code: "baklava_not_allowed_to_pass", token: token(acme(toPerson, toStrut, { ...toStep, holder: run }, { ...toRun, holder: step, pass: 0 })) },
  { name: "17 layers", code: "baklava_malformed", token: token(acme(...Array.from({ length: 17 }, (_, i) => ({ holder: key(`agent ${i}`), pass: Math.max(15 - i, 0), terms: { run_id: `r${i}` } })))) },
  { name: "signs after a carried layer", code: "baklava_wrong_proof", token: token(acme(toPerson, toStrut, { ...toRun, proof: "sign" }, toStep)) },
  { name: "a key carried twice", code: "baklava_wrong_proof", token: token(acme(toPerson, toStrut, { ...toRun, holder: strut })) },
  { name: "the org's key carried", code: "baklava_wrong_proof", token: token(acme(toPerson, toStrut, { ...toRun, holder: acmeKey })) },
  { name: "p256 key", code: "baklava_unknown_alg", token: token(acme(toPerson, toStrut, { ...toRun, holder: key("p", "p256") })) },
  // Terms.
  { name: "unknown term", code: "baklava_unknown_term", token: token(lastWith({ models: ["small"] })) },
  { name: "v2's name for the cap", code: "baklava_unknown_term", token: token(lastWith({ max_cost_usd: 2 })) },
  { name: "zero cap", code: "baklava_unknown_term", token: token(lastWith({ max_usd_micros: 0 })) },
  { name: "negative cap", code: "baklava_unknown_term", token: token(lastWith({ max_usd_micros: -1 })) },
  { name: "cap with a fraction", code: "baklava_malformed", token: token(lastWith({ max_usd_micros: 1.5 })) },
  { name: "cap in text", code: "baklava_unknown_term", token: token(lastWith({ max_usd_micros: "2000000" })) },
  { name: "null cap", code: "baklava_malformed", token: token(lastWith({ max_usd_micros: null })) },
  { name: "zero steps", code: "baklava_unknown_term", token: token(lastWith({ max_steps: 0 })) },
  { name: "no realms in realms", code: "baklava_unknown_term", token: token(lastWith({ realms: {} })) },
  { name: "unknown limit in a realm", code: "baklava_unknown_term", token: token(lastWith({ realms: { acme: { max_steps: 1 } } })) },
  { name: "zero cap in a realm", code: "baklava_unknown_term", token: token(lastWith({ realms: { acme: { max_usd_micros: 0 } } })) },
  { name: "no agents in agents", code: "baklava_unknown_term", token: token(lastWith({ agents: [] })) },
  { name: "empty agent", code: "baklava_unknown_term", token: token(lastWith({ agent: "" })) },
  { name: "number in agents", code: "baklava_unknown_term", token: token(lastWith({ agents: ["news", 1] })) },
  { name: "257 characters", code: "baklava_unknown_term", token: token(lastWith({ run_id: "r".repeat(257) })) },
  { name: "space in a run_id", code: "baklava_unknown_term", token: token(lastWith({ run_id: "r org=other" })) },
  { name: "slash in an agent", code: "baklava_unknown_term", token: token(lastWith({ agent: "a/b" })) },
  { name: "text that runs backwards in a user_id", code: "baklava_unknown_term", token: token(acme({ ...toPerson, terms: { run_id: "ua_x", user_id: "a\u202eb" } }, toRun)) },
  { name: "space in a realm", code: "baklava_malformed", token: token(lastWith({ realms: { "a b": {} } })) },
  { name: "line break in a run_id", code: "baklava_unknown_term", token: token(lastWith({ run_id: "r\nauth: verify ok" })) },
  { name: "no run_id", code: "baklava_malformed", token: token(lastWith({ run_id: undefined })) },
  { name: "user_id further on", code: "baklava_malformed", token: token(lastWith({ user_id: "bob@acme.test" })) },
  { name: "no user_id", code: "baklava_malformed", token: token(acme({ ...toPerson, terms: { run_id: "ua_x" } }, toRun)) },
  { name: "colon in the first run_id", code: "macaroon_malformed", token: token(acme({ ...toPerson, terms: { run_id: "ua_x:r", user_id: "x" } }, toRun)) },
  { name: "agent not allowed", code: "agent_not_permitted", token: token(acme(toPerson, { ...toStrut, terms: { ...toStrut.terms, agent: "coder" } })) },
  { name: "agent not allowed further on", code: "agent_not_permitted", token: token(acme(toPerson, { ...toStrut, terms: { ...toStrut.terms, agents: ["news"] } }, toStep)) },
  { name: "agent left out", code: "agent_not_permitted", token: token(acme(toPerson, toRun)) },
  // One spelling.
  { name: "with padding", code: "baklava_malformed", token: `${token(usual)}=` },
  { name: "with spaces inside", code: "baklava_malformed", token: `bklv1_${Buffer.from(JSON.stringify({ grant: grant(usual), secret: step.secret }, null, 1)).toString("base64url")}` },
  { name: "a field too many", code: "baklava_malformed", token: changed(usual, (g) => ((g as Obj)["proof"] = "x")) },
  { name: "nothing in it", code: "baklava_malformed", token: "bklv1_" },
  { name: "a v2 token under this prefix", code: "baklava_malformed", token: text({ v: 2, org_id: "stadeum_acme", blocks: [], proof: "00" }) },
];

/** What the gateway takes from a good one. */
const says = ({ org, layers }: TokenIn) => ({
  org,
  user: layers[0]!.terms["user_id"],
  layers: layers.map(({ terms, from = NOW - HOUR, until = NOW + 8 * HOUR }, i) => ({ nonce: nonce(i), from, until, terms })),
});

export const file = () =>
  `${JSON.stringify(
    {
      about: "Made by make-samples.ts. Checked by samples.test.ts and internal/auth/baklava_test.go.",
      now: NOW,
      orgs: Object.fromEntries(Object.entries(ORGS).map(([org, k]) => [org, { alg: k.alg, key: k.key }])),
      good: GOOD.map(({ name, token: t }) => ({ name, token: token(t), says: says(t) })),
      refused: REFUSED,
    },
    null,
    2,
  )}\n`;

if (import.meta.main) writeFileSync(new URL("samples.json", import.meta.url), file());
