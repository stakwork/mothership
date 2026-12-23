# Phase 14: Baklava tokens

The gateway learns a second token format, [Baklava](../../third_party/baklava/README.md),
meant to replace macaroon v2 (phase 13). Counters, revocation, kill switches,
realms and logs stay as they are: only the signed permission changes.

**Baklava is a draft nobody outside has reviewed**, and says itself not to
guard anything real with it yet. So this phase builds and tests the change and
leaves every switch on v2. Turning a switch in production is a decision of its
own.

Not touched: Hive, the swarms and stakgraph. They use v1 and are being
replaced.

## The app

What Baklava asks an app to define (its SPEC.md, section 9):

| | |
| --- | --- |
| Name | `mothership` |
| Key kinds | `ed25519`, `secp256k1` (the two v2 takes) |
| Endpoints | every inference call takes a **token** (`carry`): a caller can only set a header |
| Actions | none |
| Header | `x-macaroon`, as v2. `bklv1_` starts a Baklava token, `eyJ` a v2 one, so a request carries one format and cannot offer a choice |

Terms, for each layer. They keep v2's names, so there is one vocabulary in the
code, Redis and the dashboard:

| Term | |
| --- | --- |
| `run_id` | text, required. The counter this layer's spend goes on |
| `user_id` | text, required in the first layer and refused in any other: the organization says who it is |
| `agent` | text: who holds this layer |
| `agents` | list of text: the next layer's `agent` must be one of these |
| `max_usd_micros` | whole number above 0: cap on spend, in millionths of a dollar |
| `max_steps` | whole number above 0: cap on calls |
| `realms` | `{ "<realm>": { "max_usd_micros"?: … } }`: the gateways it is good at |

A missing term is no limit, as in v2. Expiry is Baklava's own `until`.

Every id and agent is 1 to 256 printable ASCII characters, no space and no
`/`: what the kill and revoke routes can take back, and nothing that passes
for another field in a log. v2 lets anything through, and strut has a few run
ids with a `/`: it percent-encodes those in a Baklava layer. (Baklava itself
keeps a realm's name to letters, digits and `_.:/-`.)

There is no term for models: v2 has none. Which models a person may use is on
their virtual key.

What each layer is:

| Layer | Signed by | Held by | `proof`, `pass` | Life | Terms |
| --- | --- | --- | --- | --- | --- |
| 1 | the org | the person's key, in Stadeum | `sign`, 15 | 60 days | `run_id` `ua_…`, `user_id`, `agents: ["strut-agent"]` |
| 2 | the person | strut | `carry`, 14 | 60 days | `run_id`, `agent`, `max_usd_micros` |
| job, if it has a budget | strut | strut | `carry`, one less | layer 2's | `run_id` `job.…`, `max_usd_micros` |
| run | strut | strut | `carry`, one less | 8 h | `run_id`, `max_usd_micros` |
| step, chat turn, pod's grant | strut | whoever makes the call | `carry`, 0 | 8 h; a pod's up to 24 h | `run_id`, `agent`, `max_usd_micros` |

Two places where this is looser than Baklava's advice, both as v2 is today:

- A token SHOULD end within a day. Layer 2 lasts 60, because strut runs
  workflows for people who are not there. It sits encrypted in strut and is
  never sent to the gateway: what is sent ends within 8 or 24 hours.
- Counters SHOULD go under a layer's id. Ours go under `<layer 1's run_id>:<run_id>`,
  because all runs of one job, and all steps of one run, must share a counter.
  The part before `:` is the organization's word, so nobody reaches another
  person's counters.

## Every v2 rule

`B` is enforced by Baklava, `G` by the gateway (`internal/auth/baklava.go`, or
code both formats share). The last column is the sample in
`auth/baklava/samples.json` or the Go test.

| v2 rule | Now | | Test |
| --- | --- | --- | --- |
| The org's key signs block 0; grace keys count until `grace_until` | same, first layer | B | `signed by a stranger`, `TestBaklava_GraceKey` |
| Each block is signed by the key before it | same | B | `layer signed by the wrong key` |
| The proof is the last key's private half: no block can be dropped | the token's secret | B | `last layer dropped`, `cut back to the person` |
| Limits cannot be edited | every byte is signed | B | `cap removed`, `cap raised` |
| Unknown org refused | same | G | `unknown org`, `another org's name` |
| At most 16 blocks | 16 layers, and each says how many may follow | B | `17 layers`, `passed on past its pass` |
| Every block's `exp` | every layer's `until` | B | `last layer ended`, `parent ended`, `org's layer ended` |
| Unknown field, `null`, empty or zero limit refused | same, and only one spelling | B, G | `unknown term`, `zero cap`, `cap with a fraction`, … |
| `user_id` only in block 0 | same, and required there | G | `user_id further on`, `no user_id` |
| `run_id` required, no `:` in block 0's | same | G | `no run_id`, `colon in the first run_id` |
| `agents` binds the next block's `agent` | same | G | `agent not allowed`, `agent left out` |
| Ed25519 and secp256k1 keys | same | B | `p256 key` |
| Later run ids live under block 0's | same code | G | samples' `runs`, `TestBaklava_CannotReachAnotherPersonsCounters` |
| Spend, realm and step caps, every layer | same code | G | `TestBaklava_Caps` |
| Agent budgets, every agent in the chain | same code | G | `TestBaklava_AgentBudget` |
| Realms, every layer that names them | same code | G | `TestBaklava_Realms` |
| Revoke one block by its `nonce`, and all under it | same code: a layer has a `nonce` too | G | `TestBaklava_Revoked` |
| Revoke everything of a person issued before a time | same code, on layer 1's `from` | G | `TestBaklava_UserCutoff` |
| Kill a run or an agent | same code | G | `TestBaklava_Killed` |
| Multisig org keys | not carried over: the registry holds one key per org, so nothing can use it | | |

New with Baklava: a layer's `from` may be at most 60 s ahead of the gateway's
clock. v2 never looked at `iat`.

A token can be sent more than once, in both formats: that is what a header is.
Each call counts, and the caps stop it (`TestBaklava_EachUseCounts`).

Not used: Baklava's signed revoke messages, revoked lists and signed changes of
keys. Nobody here would send them. Revocation stays in Redis behind the admin
routes, and keys in the trust registry.

## No way round by format

- A signature for one format is never good for the other: Baklava signs
  `baklava/v1/layer\n…`, v2 signs bare JSON.
- Both end in the same `Claims`, so there is one revocation check, one kill
  check, one cap check and one set of counters.
- When Stadeum moves a person's delegation from one format to the other it is
  **the same delegation**: same run ids, nonces, start and end, as strut reports
  them, and Stadeum's own ceiling. So what was spent stays spent, a revoked
  nonce, a cutoff and a kill still hold, and it is due for renewal when it would
  have been. Ordinary renewals get new ids, as today. Stadeum takes from strut
  only ids of the right shape and at most 60 days, and otherwise mints a new
  one. A strut that lies could put one person's spending on another's counter,
  which it can do anyway: it holds both their tokens.
- The gateway takes only the formats its setting names.

## Settings

| Where | Setting | Values |
| --- | --- | --- |
| Gateway | `BIFROST_PLUGIN_TOKENS`, or `tokens` in the plugin's config | `v2` (default), `both`, `baklava` |
| Stadeum | `MOTHERSHIP_MINT` | `v2` (default), `baklava` |

`GET /_plugin/trust/status` says which the gateway takes (`tokens`), and strut's
`GET /llm/mothership` which delegations it does. Stadeum mints Baklava only if
both say so, and otherwise v2, so a box whose parts are of different ages keeps
working.

A value the gateway cannot read is logged as an error, and the config's, or v2,
stands.

## Order

Each step works with everything before it unchanged, and can stay as it is for
as long as we like.

1. **Gateway image.** Takes v2 only. Nothing changes, but for "Found on the way".
   Revoke again any single permission revoked by hand in the last 60 days: the
   old image remembered it for 7. (Cutting a person off always lasted.)
2. **strut image.** Can hold and pass on both. Nothing changes.
3. **Stadeum.** Can mint both, mints v2. Nothing changes.
4. **Gateway takes both** (`BIFROST_PLUGIN_TOKENS=both`). Nobody sends Baklava yet.
   *From here on it is a decision to rely on Baklava: anyone who can forge one
   can spend.*
5. **Stadeum mints Baklava** (`MOTHERSHIP_MINT=baklava`), one box first. The upkeep
   job, a minute after start and every six hours, moves every person's
   delegation; a visit moves it at once.
6. **Wait** until strut lists no delegation with `v: 2`, and a day more, for runs
   (8 h) and pods (24 h) that began before.
7. **Gateway takes Baklava only** (`baklava`).
8. **Remove v2**: `auth/ts` (gatekey) and the block code in `auth/go`, the v2
   branch in `verifier.go`, strut's and Stadeum's v2 code. A change of its own,
   after some weeks on step 7.

**60-day delegations** need no special care: the upkeep job re-mints whatever is
not in the format Stadeum is set to, and people who are away are included.

**If the two settings do not match**, Stadeum asks the gateway and strut what
they take before it mints. It mints v2 where Baklava is not taken, nothing
where v2 is not, and leaves what strut holds when nobody answers.

**A run's own cap can count anew once**, when the format changes while it is
going and its id has a space, a `/` or a letter outside ASCII: strut encodes
those for Baklava only. The caps of its job and its person still count on.

**Going back**, from any step before 8: gateway to `both` if it was at `baklava`,
then `MOTHERSHIP_MINT=v2`, wait as in step 6 until strut lists none with `v: 3`,
then the gateway to `v2`. *Stadeum first, gateway last*: the other way round
refuses every token still in use. An older strut or Stadeum image is safe only
once strut holds no Baklava delegation.

If Baklava itself turns out to be broken, do not wait: gateway to `v2` and
`MOTHERSHIP_MINT=v2` together. Calls fail until the upkeep job has run (about a
minute after Stadeum restarts). A run going on at that moment fails if it calls
a model in between; one that does not goes on in v2. Keys already given to
machines outside hold a Baklava token: they fail until asked for again.

## Found on the way

Fixed here, for both formats, because Baklava's 60-day layers would have
inherited it: a revoked nonce was forgotten after 7 days, and so was the spend
of a run nobody used for 7 days, though the token lived on. Both, once written by
this image, last as long as the token can.

A run whose own id was over 216 characters could spend but not be killed or
looked up: the routes took 256 with the grant's id in front. They take 513.

The registry took any 32 bytes as an Ed25519 key. For some, such as all zeros,
anybody can sign. It now refuses those.

## Baklava's code

`third_party/baklava` is a copy of one commit, never edited here: its repo was
private when this was built, so the image build and CI could not fetch it. It is
public now, but its npm package is not published. Once it is, normal
dependencies replace the copy.
