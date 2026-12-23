package auth

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	baklava "github.com/stakwork/baklava/go"

	macaroon "github.com/stakwork/mothership/auth/go"
	"github.com/stakwork/mothership/internal/trust"
)

// Baklava tokens, the format meant to replace macaroon v2. The terms and
// what each layer means are in plans/phases/phase-14-baklava.md; how to
// make one is in auth/baklava/README.md.
//
// Baklava checks the signatures, the times and that no layer was taken
// off. What a layer says becomes the same Caveats a v2 block has, so
// everything after Verify (revocation, kills, realms, caps, counters)
// does not know which format came in.

// baklavaApp is the app every layer is signed for.
const baklavaApp = "mothership"

// lastSecond is the last one RFC 3339 can write.
var lastSecond = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()

// gatewayApp is the app's part of Baklava (its SPEC.md, section 9).
type gatewayApp struct{}

func (gatewayApp) Rules() baklava.Rules {
	return baklava.Rules{Name: baklavaApp, Algs: []baklava.Alg{baklava.Ed25519, baklava.Secp256k1}}
}

// Terms reads one layer's. Baklava refuses a term that is not taken here,
// and one that is taken and could not be read.
func (gatewayApp) Terms(t *baklava.Terms) (macaroon.Caveats, error) {
	var c macaroon.Caveats
	var named bool
	c.RunID, named, _ = baklava.Take(t, "run_id", asLabel)
	c.UserID, _, _ = baklava.Take(t, "user_id", asLabel)
	c.Agent, _, _ = baklava.Take(t, "agent", asLabel)
	c.Agents, _, _ = baklava.Take(t, "agents", asLabels)
	c.MaxCostUSD, _, _ = baklava.Take(t, "max_usd_micros", asDollars)
	c.MaxSteps, _, _ = baklava.Take(t, "max_steps", asSteps)
	c.Realms, _, _ = baklava.Take(t, "realms", asRealms)
	if !named {
		return c, malformedLayer("a layer has a run_id")
	}
	return c, nil
}

// Ask is for actions, and this app has none.
func (gatewayApp) Ask(baklava.Action) (struct{}, error) {
	return struct{}{}, errors.New("this app takes no actions")
}

// Judge has nothing to compare one layer with: its limits are on what was
// spent and on where this is, which CheckCaps and CheckRealmMembership hold
// every layer to.
func (gatewayApp) Judge(baklava.OneLayer[macaroon.Caveats], struct{}) error { return nil }

// verifyBaklava checks a token against the org's key, and its old ones while
// they are in grace.
func verifyBaklava(text string, registry *trust.Registry, now time.Time) (*macaroon.Claims, *AdapterError) {
	token, err := baklava.ParseToken(text, gatewayApp{}.Rules().Algs)
	if err != nil {
		return nil, baklavaRefusal(err)
	}
	org, ok := registry.Get(token.Grant().Org())
	if !ok {
		return nil, ErrUntrustedOrg
	}
	refused := ErrUntrustedOrg
	for _, policy := range candidatePolicies(org, now) {
		stack, err := baklavaStack(text, org.OrgID, policy.Key, now)
		if err == nil {
			return baklavaClaims(token.Grant(), stack)
		}
		refused = baklavaRefusal(err)
		if baklava.CodeOf(err) != baklava.BadSignature {
			break // another key would not change it
		}
	}
	return nil, refused
}

func baklavaStack(text, org string, key *macaroon.PubKey, now time.Time) (*baklava.Stack[macaroon.Caveats], error) {
	alg := baklava.Secp256k1
	if key.Alg == macaroon.AlgEd25519 {
		alg = baklava.Ed25519
	}
	public, err := baklava.ParsePublicKey(alg, key.Key)
	if err != nil {
		return nil, err
	}
	// The trust registry says whose word counts. The record's second signer is
	// for changes of keys that come signed, which this gateway does not take.
	trusted, err := baklava.FirstTrust(org, baklava.Single(public), baklava.Single(public))
	if err != nil {
		return nil, err
	}
	verifier, err := baklava.NewVerifier(gatewayApp{}, trusted, baklavaApp)
	if err != nil {
		return nil, err
	}
	// Nothing is revoked as far as Baklava knows: CheckRevocations asks Redis.
	carried, err := verifier.Token(text, struct{}{}, now, baklava.NewRevoked(org))
	if err != nil {
		return nil, err
	}
	return carried.Stack(), nil
}

// baklavaClaims adds what no layer can say by itself: only the org names the
// person, and `agents` binds the layer after it.
func baklavaClaims(grant *baklava.Grant, stack *baklava.Stack[macaroon.Caveats]) (*macaroon.Claims, *AdapterError) {
	signed := grant.Layers()
	chain := make([]macaroon.Caveats, len(signed))
	for i, layer := range stack.Layers() {
		c := layer.Terms
		c.Nonce = signed[i].Nonce.String()
		c.IAT, c.Exp = rfc3339(layer.From), rfc3339(layer.Until)
		switch {
		case i == 0 && c.UserID == "":
			return nil, malformedLayer("the first layer has a user_id")
		case i > 0 && c.UserID != "":
			return nil, malformedLayer("only the first layer has a user_id")
		case i > 0 && chain[i-1].Agents != nil && !slices.Contains(chain[i-1].Agents, c.Agent):
			return nil, &AdapterError{
				Code:       string(macaroon.ErrAgentNotPermitted),
				HTTPStatus: 401,
				Message:    fmt.Sprintf("layer %d's agent %q is not in layer %d's agents", i+1, c.Agent, i),
			}
		}
		chain[i] = c
	}
	return macaroon.ClaimsOf(stack.Org(), chain), nil
}

func rfc3339(seconds int64) string {
	return time.Unix(min(seconds, lastSecond), 0).UTC().Format(time.RFC3339)
}

// baklavaRefusal keeps Baklava's own code, marked as its own.
func baklavaRefusal(err error) *AdapterError {
	var ours *AdapterError
	if errors.As(err, &ours) {
		return ours
	}
	code := baklava.CodeOf(err)
	if code == "" {
		return &AdapterError{Code: "verify_internal_error", HTTPStatus: 401, Message: err.Error()}
	}
	return &AdapterError{Code: "baklava_" + string(code), HTTPStatus: 401, Message: err.Error()}
}

func malformedLayer(why string) *AdapterError {
	return &AdapterError{Code: "baklava_" + string(baklava.Malformed), HTTPStatus: 401, Message: why}
}

// label is a name the admin routes can take back (validateKillID), and that
// cannot pass for something else in a log line.
var label = regexp.MustCompile(`\A[!-.0-~]{1,256}\z`)

func asLabel(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && label.MatchString(s)
}

func asLabels(v any) ([]string, bool) {
	list, ok := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, isLabel := asLabel(item)
		out, ok = append(out, s), ok && isLabel
	}
	return out, ok && len(out) > 0
}

// asDollars reads millionths of a dollar. 0 is refused: further on it would
// mean no cap.
func asDollars(v any) (float64, bool) {
	n, ok := baklava.AsWhole(v)
	return float64(n) / 1e6, ok && n > 0
}

func asSteps(v any) (int, bool) {
	n, ok := baklava.AsWhole(v)
	return int(n), ok && n > 0
}

func asRealms(v any) (map[string]macaroon.RealmCap, bool) {
	realms, ok := v.(map[string]any)
	out := make(map[string]macaroon.RealmCap, len(realms))
	for name, v := range realms {
		limits, isObject := v.(map[string]any)
		if !isObject {
			return nil, false
		}
		var limit macaroon.RealmCap
		for term, v := range limits {
			var isCap bool
			if limit.MaxCostUSD, isCap = asDollars(v); term != "max_usd_micros" || !isCap {
				return nil, false
			}
		}
		out[name] = limit
	}
	return out, ok && len(out) > 0
}
