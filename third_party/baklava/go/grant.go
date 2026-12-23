package baklava

// Section 6: a grant, and the layers it is made of.

import (
	"slices"
)

const (
	// MaxLayers is how many layers a grant may have.
	MaxLayers = 16
	maxPass   = 15
	// Every verifier a token meets sees its key.
	madeForOne = "a carried key is made for its one layer"
)

// Proof is how a layer's holder shows it is them.
type Proof string

const (
	// Sign: by signing each action (section 7).
	Sign Proof = "sign"
	// Carry: by showing the key itself, in a token (section 8).
	Carry Proof = "carry"
)

// Layer is what one layer says.
type Layer struct {
	// Nonce is random, so that two layers that say the same have different ids.
	Nonce       Nonce
	From, Until int64
	Holder      *Signer
	Proof       Proof
	// Pass is how many more layers may follow.
	Pass int
	// Terms are the app's own.
	Terms map[string]any
}

func layerNames() []string {
	return []string{"nonce", "from", "until", "holder", "proof", "pass", "terms", "sigs"}
}

func readLayer(f *fields, algs []Alg) (l Layer, err error) {
	l.From, l.Until = f.times()
	if f.err != nil {
		return l, f.err
	}
	if l.Holder, err = readSigner(f.m["holder"], algs); err != nil {
		return l, err
	}
	l.Proof = Proof(f.text("proof"))
	if f.err != nil {
		return l, f.err
	}
	if l.Proof != Sign && l.Proof != Carry {
		return l, refuse(WrongProof, "no such proof: %s", printable(string(l.Proof)))
	}
	if l.Proof == Carry && l.Holder.key == nil {
		return l, refuse(WrongProof, "a group cannot carry a key")
	}
	pass := f.whole("pass")
	if pass > maxPass {
		f.bad("pass", "0 to 15")
	}
	l.Pass = int(pass)
	f.hex("nonce", l.Nonce[:])
	l.Terms = f.object("terms")
	return l, f.err
}

func (l Layer) value() map[string]any {
	return map[string]any{
		"nonce": l.Nonce.String(), "from": l.From, "until": l.Until, "holder": l.Holder.value(),
		"proof": string(l.Proof), "pass": l.Pass, "terms": l.Terms,
	}
}

// carried gives its holder's key, if that is carried.
func (l Layer) carried() *PublicKey {
	if l.Proof == Carry && l.Holder != nil {
		return l.Holder.key
	}
	return nil
}

// checkFollows: pass falls with each layer, and carry is not turned into sign.
func (l Layer) checkFollows(before Layer) error {
	if l.Pass >= before.Pass {
		return refuse(NotAllowedToPass, "a layer passes on less than the one it stands on")
	}
	if before.Proof == Carry && l.Proof != Carry {
		return refuse(WrongProof, "after a carried layer, only carried ones")
	}
	return nil
}

// Grant is a stack of layers, for one organization and app.
//
// Its shape is right and each layer may follow the one before. Whether its
// signatures are good is for a [Verifier] to say.
type Grant struct {
	org, app string
	// Never empty.
	steps []step
}

type step struct {
	layer   Layer
	message Message
	sigs    []Sig
}

// FirstLayer makes the organization's own layer, not signed yet: its grants
// signer signs [Grant.Message], then [Grant.Add].
func FirstLayer(org, app string, layer Layer) (*Grant, error) {
	return (&Grant{org: org, app: app}).with(layer)
}

// PassOn gives this grant with a smaller one on top, not signed yet. The holder
// of the layer that is last now signs it.
func (g *Grant) PassOn(layer Layer) (*Grant, error) {
	if key := layer.carried(); key != nil {
		if err := g.checkSignsNothing(key); err != nil {
			return nil, err
		}
	}
	return g.with(layer)
}

// with reads the result back, so that nothing is made that a verifier would
// refuse to read, by itself or in a message, which nests it one deeper.
func (g *Grant) with(layer Layer) (*Grant, error) {
	if err := layer.Holder.checkGroups(0); err != nil {
		return nil, err
	}
	if layer.Nonce == (Nonce{}) {
		return nil, refuse(Malformed, "a layer's nonce is random: NewNonce")
	}
	v := g.value()
	top := layer.value()
	top["sigs"] = []any{}
	v["layers"] = append(v["layers"].([]any), top)
	b, err := writeMessage(map[string]any{"grant": v})
	if err != nil {
		return nil, err
	}
	again, err := Parse(b)
	if err != nil {
		return nil, err
	}
	return readGrant(again.(map[string]any)["grant"], Algs())
}

// checkSignsNothing: a key that has signed a layer here is not one to carry,
// even if no holder has it: it is the organization's.
func (g *Grant) checkSignsNothing(key *PublicKey) error {
	for _, s := range g.steps {
		if slices.ContainsFunc(s.sigs, func(sig Sig) bool { return sig.by == key.hex }) {
			return refuse(WrongProof, madeForOne)
		}
	}
	return nil
}

func readGrant(v any, algs []Alg) (*Grant, error) {
	f := readVersioned(v, "grant", "org", "app", "layers")
	g := &Grant{org: f.name("org"), app: f.name("app")}
	layers := f.list("layers")
	if f.err != nil {
		return nil, f.err
	}
	if len(layers) < 1 || len(layers) > MaxLayers {
		return nil, refuse(Malformed, "a grant has 1 to 16 layers")
	}
	for _, v := range layers {
		f := readFields(v, "layer", layerNames()...)
		if f.err != nil {
			return nil, f.err
		}
		layer, err := readLayer(f, algs)
		if err != nil {
			return nil, err
		}
		sigs, err := readSigs(f.m["sigs"])
		if err != nil {
			return nil, err
		}
		if err := g.push(layer, sigs); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// ReadGrant reads one out of a message that was parsed.
func ReadGrant(v any, algs []Alg) (*Grant, error) {
	v, err := normal(v)
	if err != nil {
		return nil, err
	}
	return readGrant(v, algs)
}

// ParseGrant is [ReadGrant] for one that comes by itself.
func ParseGrant(b []byte, algs []Alg) (*Grant, error) {
	v, err := Parse(b)
	if err != nil {
		return nil, err
	}
	return readGrant(v, algs)
}

func (g *Grant) push(layer Layer, sigs []Sig) error {
	prev := ""
	if len(g.steps) > 0 {
		if err := layer.checkFollows(g.Last()); err != nil {
			return err
		}
		prev = g.ID().String()
	}
	// Else whoever sees the token could act from the layer below, and the one
	// on top could be taken off after all.
	if key := layer.carried(); key != nil {
		for _, s := range g.steps {
			if s.layer.Holder.names(key) {
				return refuse(WrongProof, madeForOne)
			}
		}
	}
	message, err := newMessage(KindLayer, map[string]any{
		"v": 1, "org": g.org, "app": g.app, "prev": prev, "layer": layer.value(),
	})
	if err != nil {
		return err
	}
	g.steps = append(g.steps, step{layer, message, sigs})
	return nil
}

func (g *Grant) value() map[string]any {
	layers := make([]any, len(g.steps))
	for i, s := range g.steps {
		m := s.layer.value()
		m["sigs"] = sigsValue(s.sigs)
		layers[i] = m
	}
	return map[string]any{"v": 1, "org": g.org, "app": g.app, "layers": layers}
}

// Bytes gives it to send by itself.
func (g *Grant) Bytes() ([]byte, error) { return writeMessage(g.value()) }

// WithAction gives { "action", "grant" }: what goes to a verifier.
func (g *Grant) WithAction(action *Signed[Action]) ([]byte, error) {
	return writeMessage(map[string]any{"action": action.value(), "grant": g.value()})
}

// WithRevoke gives { "grant", "revoke" }. The grant may be cut off above the
// layer that is revoked: see [Grant.UpTo].
func (g *Grant) WithRevoke(revoke *Signed[Revoke]) ([]byte, error) {
	return writeMessage(map[string]any{"grant": g.value(), "revoke": revoke.value()})
}

// UpTo gives the grant that ends with this layer, or nil if it is not in here.
func (g *Grant) UpTo(layer ID) *Grant {
	at := g.position(layer)
	if at < 0 {
		return nil
	}
	return &Grant{g.org, g.app, slices.Clone(g.steps[:at+1])}
}

func (g *Grant) position(layer ID) int {
	return slices.IndexFunc(g.steps, func(s step) bool { return s.message.ID() == layer })
}

// Org is the organization's name.
func (g *Grant) Org() string { return g.org }

// App is the name of the app it is for.
func (g *Grant) App() string { return g.app }

// Layers gives every layer, the organization's first. They are not to be
// changed.
func (g *Grant) Layers() []Layer {
	out := make([]Layer, len(g.steps))
	for i, s := range g.steps {
		out[i] = s.layer
	}
	return out
}

// IDs gives every layer's id, in the order of [Grant.Layers].
func (g *Grant) IDs() []ID {
	out := make([]ID, len(g.steps))
	for i, s := range g.steps {
		out[i] = s.message.ID()
	}
	return out
}

func (g *Grant) top() *step { return &g.steps[len(g.steps)-1] }

// Last is the last layer: whoever holds it holds the grant.
func (g *Grant) Last() Layer { return g.top().layer }

// ID is the last layer's id. It covers every layer under it.
func (g *Grant) ID() ID { return g.top().message.ID() }

// Message is what signs the last layer.
func (g *Grant) Message() Message { return g.top().message }

// Sigs gives the last layer's signatures.
func (g *Grant) Sigs() []Sig { return slices.Clone(g.top().sigs) }

// Add puts one more signature on the last layer.
func (g *Grant) Add(sig Sig) { g.top().sigs = withSig(g.top().sigs, sig) }

// CheckSignatures says whether each layer is signed by the holder of the one
// before, and the first by grants.
func (g *Grant) CheckSignatures(grants *Signer) error {
	signer := grants
	for _, s := range g.steps {
		if _, err := signer.Check(s.message, s.sigs); err != nil {
			return err
		}
		signer = s.layer.Holder
	}
	return nil
}
