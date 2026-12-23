/**
 * The gateway's Baklava app in TypeScript: the terms, and what no layer can say
 * by itself. The gateway's own is internal/auth/baklava.go, and samples.json
 * holds the two together.
 *
 * For these tests, and to read beside README.md. Whoever only makes tokens
 * needs none of it.
 */
import { AppSaysNo, asWhole, Refusal, Revoked, Signer, Token, Trust, Verifier } from "@stakwork/baklava";
import type { App, Json, PublicKey, Terms } from "@stakwork/baklava";

export const APP = "mothership";
const ALGS = ["ed25519", "secp256k1"] as const;

export interface LayerTerms {
  run_id: string;
  user_id?: string | undefined;
  agent?: string | undefined;
  agents?: readonly string[] | undefined;
  max_usd_micros?: number | undefined;
  max_steps?: number | undefined;
  realms?: Readonly<Record<string, { max_usd_micros?: number }>> | undefined;
}

const LABEL = /^[!-.0-~]{1,256}$/;
const label = (v: Json) => (typeof v === "string" && LABEL.test(v) ? v : undefined);
const above0 = (v: Json) => asWhole(v) || undefined;
const labels = (v: Json) =>
  Array.isArray(v) && v.length > 0 && v.every((one) => label(one)) ? (v as string[]) : undefined;
const isObject = (v: Json | undefined): v is { [key: string]: Json } =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const realms = (v: Json) => {
  if (!isObject(v) || Object.keys(v).length === 0) return undefined;
  const good = Object.values(v).every(
    (cap) => isObject(cap) && Object.entries(cap).every(([term, n]) => term === "max_usd_micros" && above0(n)),
  );
  return good ? (v as LayerTerms["realms"]) : undefined;
};

const app: App<LayerTerms, null> = {
  rules: { name: APP, algs: ALGS, types: {}, listBytes: 0 },
  terms(t: Terms): LayerTerms {
    const run_id = t.take("run_id", label);
    const rest = {
      user_id: t.take("user_id", label),
      agent: t.take("agent", label),
      agents: t.take("agents", labels),
      max_usd_micros: t.take("max_usd_micros", above0),
      max_steps: t.take("max_steps", above0),
      realms: t.take("realms", realms),
    };
    if (run_id === undefined) throw new Refusal("malformed", "a layer has a run_id");
    return { run_id, ...rest };
  },
  ask() {
    throw new AppSaysNo("this app takes no actions");
  },
  judge: () => true,
};

/** What the gateway says when it refuses one. */
export class Refused extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

/** Checks a token as the gateway does, up to what it asks Redis. `keys` has each organization's. */
export function check(text: string, keys: Readonly<Record<string, PublicKey>>, now: number) {
  try {
    const { grant } = Token.parse(text, ALGS);
    const key = Object.hasOwn(keys, grant.org) ? keys[grant.org] : undefined;
    if (!key) throw new Refused("untrusted_org", grant.org);
    const org = Signer.single(key);
    const verifier = new Verifier(app, Trust.first(grant.org, org, org), [APP]);
    const { layers } = verifier.token(text, null, now, new Revoked(grant.org)).stack;
    layers.forEach(({ terms }, i) => {
      const allowed = layers[i - 1]?.terms.agents;
      if ((i === 0) !== (terms.user_id !== undefined)) {
        throw new Refusal("malformed", "the first layer has a user_id, and no other");
      }
      if (i === 0 && terms.run_id.includes(":")) throw new Refused("macaroon_malformed", "the first run_id has a colon");
      if (allowed && !allowed.includes(terms.agent ?? "")) throw new Refused("agent_not_permitted", `layer ${i + 1}`);
    });
    return layers;
  } catch (err) {
    if (err instanceof Refusal) throw new Refused(`baklava_${err.code}`, err.message);
    throw err;
  }
}
