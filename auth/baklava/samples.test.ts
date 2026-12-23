import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { Grant, PublicKey, SecretKey, Signer, Token } from "@stakwork/baklava";
import type { Alg, JsonObject } from "@stakwork/baklava";
import { APP, check, Refused } from "./app.ts";
import { file, GOOD, nonce, NOW } from "./make-samples.ts";

const committed = readFileSync(new URL("samples.json", import.meta.url), "utf8");
const samples = JSON.parse(committed) as {
  now: number;
  orgs: Record<string, { alg: Alg; key: string }>;
  good: { name: string; token: string; says: { user: string; layers: { from: number; until: number; terms: JsonObject }[] } }[];
  refused: { name: string; code: string; token: string }[];
};
const keys = Object.fromEntries(Object.entries(samples.orgs).map(([org, k]) => [org, new PublicKey(k.alg, k.key)]));

it("samples.json is what make-samples.ts writes", () => assert.equal(committed, file()));

describe("good", () => {
  for (const { name, token, says } of samples.good) {
    it(name, () => {
      const said = check(token, keys, samples.now).map(({ from, until, terms }) => ({ from, until, terms }));
      // Through JSON, which leaves out what a layer does not say.
      assert.deepEqual(JSON.parse(JSON.stringify(said)), says.layers.map(({ from, until, terms }) => ({ from, until, terms })));
    });
  }
});

describe("refused", () => {
  for (const { name, code, token } of samples.refused) {
    it(`${name}: ${code}`, () =>
      assert.throws(
        () => check(token, keys, samples.now),
        (err) => err instanceof Refused && err.code === code,
      ));
  }
});

// README.md's way of making one, which strut and Stadeum follow.
describe("the package makes the same token", () => {
  GOOD.forEach(({ name, token: { org, orgKey, layers } }, n) => {
    it(name, () => {
      const secret = (k: { alg: Alg; secret: string }) => SecretKey.fromHex(k.alg, k.secret);
      const layer = (i: number) => {
        const { holder, terms, from = NOW - 3600, until = NOW + 8 * 3600, proof = "carry", pass = 15 - i } = layers[i]!;
        const key = Signer.single(secret(holder).publicKey);
        return { nonce: nonce(i), from, until, holder: key, proof: proof as "sign" | "carry", pass, terms: terms as JsonObject };
      };
      // The org signs the first layer, the person the second; then a token is passed on.
      const first = Grant.first(org, APP, layer(0));
      const second = first.add(secret(orgKey).sign(first.message)).passOn(layer(1));
      let token = Token.make(second.add(secret(layers[0]!.holder).sign(second.message)), secret(layers[1]!.holder));
      for (let i = 2; i < layers.length; i++) token = token.passOn(layer(i), secret(layers[i]!.holder));
      assert.equal(token.toText(), samples.good[n]!.token);
    });
  });
});
