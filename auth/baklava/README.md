# The gateway's Baklava tokens

How to make a token the gateway takes, once it is set to take them
([phase 14](../../plans/phases/phase-14-baklava.md) has the terms, what each
layer means, the switch and why). Baklava is a draft: see there before relying
on it.

```ts
import { Grant, newNonce, SecretKey, Signer, Token } from "@stakwork/baklava";

const now = Math.floor(Date.now() / 1000);
const until = now + 60 * 86_400;

// 1. The org to the person. `sign`: the person's key never travels.
const first = Grant.first("stadeum_acme", "mothership", {
  nonce: newNonce(), from: now, until, proof: "sign", pass: 15,
  holder: Signer.single(person.publicKey),
  terms: { run_id: `ua_${crypto.randomUUID()}`, user_id: "alice@acme.test", agents: ["strut-agent"] },
});
first.add(orgKey.sign(first.message));

// 2. The person to strut, with a fresh key.
const strutKey = SecretKey.generate("ed25519");
const second = first.passOn({
  nonce: newNonce(), from: now, until, proof: "carry", pass: 14,
  holder: Signer.single(strutKey.publicKey),
  terms: { run_id: crypto.randomUUID(), agent: "strut-agent", max_usd_micros: 10_000_000_000 },
});
second.add(person.sign(second.message));
const delegation = Token.make(second, strutKey).toText(); // "bklv1_…", a secret

// 3. strut to a step, again with a fresh key.
const held = Token.parse(delegation);
const stepKey = SecretKey.generate("ed25519");
const step = held.passOn({
  nonce: newNonce(), from: now, until: now + 8 * 3600, proof: "carry", pass: 0,
  holder: Signer.single(stepKey.publicKey),
  terms: { run_id: "run-1", agent: "news.summarize", max_usd_micros: 2_000_000 },
}, stepKey);
// x-macaroon: step.toText(), or `<virtual key>.<token>` where one header must do
```

- **Dollars are whole millionths.** Round a cap down. If that gives 0, there is
  nothing left to spend: make no token. 0 is refused, and left out means no cap.
- `from` is rounded down to the second. More than 60 s ahead of the gateway is
  refused.
- Every id, `agent` and `user_id` is 1 to 256 printable ASCII characters, no
  space and no `/`. Any other is refused.
- `pass` must be lower than the layer's before. 0 for whatever hands nothing on.
- The org's name must match `[a-z0-9][a-z0-9._-]{0,63}`.
- The gateway counts a layer's spend under `<first run_id>:<run_id>`, or the
  first `run_id` alone for that layer. That is the id in its refusals.

## Moving a delegation from v2, or back

It stays the same delegation: the new one takes both blocks' `run_id`, `nonce`,
`iat` (`from`), `exp` (`until`) and cap as they are. Then what was spent,
revoked or killed still is.

## Samples

`samples.json` has tokens that must be taken, with what they say, and tokens
that must be refused, with the gateway's code. `internal/auth/baklava_test.go`
and `samples.test.ts` check every one. `npm run samples` writes it again from
`make-samples.ts`, which makes them without the package, byte by byte.

```
npm install && npm run typecheck && npm test
```
