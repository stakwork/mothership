package baklava

// Section 7: one exact thing to do.

// Action is signed as a [Signed], and sent with its grant: [Grant.WithAction].
type Action struct {
	// Grant is the last layer's id.
	Grant ID
	// At is who it is for: a verifier's name, or a group's.
	At string
	// Type is a name the app chose, which says how to read Body.
	Type string
	// ID is random. An action used once is recorded under it.
	ID          Nonce
	From, Until int64
	// Body is the app's own.
	Body map[string]any
}

func (Action) kind() Kind { return KindAction }

func (Action) names() []string {
	return []string{"grant", "at", "type", "id", "from", "until", "body"}
}

func (Action) read(f *fields, _ []Alg) (a Action, err error) {
	a.From, a.Until = f.times()
	f.hex("grant", a.Grant[:])
	a.At, a.Type = f.name("at"), f.name("type")
	f.hex("id", a.ID[:])
	a.Body = f.object("body")
	return a, f.err
}

func (a Action) values() map[string]any {
	return map[string]any{
		"grant": a.Grant.String(), "at": a.At, "type": a.Type, "id": a.ID.String(),
		"from": a.From, "until": a.Until, "body": a.Body,
	}
}
