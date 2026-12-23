package baklava

// Section 11: the organization's keys, and taking a permission back.

import (
	"bytes"
	"maps"
	"slices"
	"time"
)

// Trust is the trust record: whose word a verifier takes for one organization.
//
// The first is put there by hand. A verifier MUST keep the last one it took
// where it survives a restart: [Trust.Bytes], and [ParseTrust].
type Trust struct {
	org             string
	seq             int64
	prev            string
	grants, changes *Signer
}

// FirstTrust makes an organization's first record. grants signs first layers
// and revocations, changes only the next record: they should differ.
func FirstTrust(org string, grants, changes *Signer) (*Trust, error) {
	return madeTrust(Trust{org: org, seq: 1, grants: grants, changes: changes})
}

func madeTrust(t Trust) (*Trust, error) {
	for _, s := range []*Signer{t.grants, t.changes} {
		if err := s.checkGroups(0); err != nil {
			return nil, err
		}
	}
	b, err := t.Bytes()
	if err != nil {
		return nil, err
	}
	return ParseTrust(b)
}

// ParseTrust reads a record this verifier already trusts: from its own config
// or disk, never from outside. It has no `sigs`. Someone may have written it by
// hand, so its spacing and the order of its keys are free.
func ParseTrust(b []byte) (*Trust, error) {
	v, err := parseLoose(b)
	if err != nil {
		return nil, err
	}
	t, err := readContent[Trust](v, Algs())
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// Bytes gives the record, to keep.
func (t Trust) Bytes() ([]byte, error) { return Write(contentValue(t)) }

// Next makes the next record, not signed yet. This one's changes and both of
// the new signers must sign it.
func (t *Trust) Next(grants, changes *Signer) (*Signed[Trust], error) {
	next, err := madeTrust(Trust{t.org, t.seq + 1, t.ID().String(), grants, changes})
	if err != nil {
		return nil, err
	}
	return NewSigned(*next)
}

// takeNext gives the next record, if it is signed as it must be and follows
// this one.
func (t *Trust) takeNext(next *Signed[Trust]) (*Trust, error) {
	made := next.content
	if made.org != t.org {
		return nil, refuse(WrongOrg, "the record is another organization's")
	}
	if made.seq != t.seq+1 || made.prev != t.ID().String() {
		return nil, refuse(BadSignature, "it was signed to follow another record")
	}
	three := []*Signer{t.changes, made.grants, made.changes}
	if _, err := checkEach(three, next.message, next.sigs); err != nil {
		return nil, err
	}
	for _, signer := range three {
		if err := signer.checkEnough(next.sigs); err != nil {
			return nil, err
		}
	}
	return &made, nil
}

// ID is what the next record names as its `prev`.
func (t Trust) ID() ID {
	message, err := newMessage(KindRoot, contentValue(t))
	if err != nil {
		// Whoever makes a Trust has written it once already.
		panic("baklava: a trust record that nobody made")
	}
	return message.ID()
}

func (t *Trust) Org() string      { return t.org }
func (t *Trust) Seq() int64       { return t.seq }
func (t *Trust) Grants() *Signer  { return t.grants }
func (t *Trust) Changes() *Signer { return t.changes }

func (Trust) kind() Kind      { return KindRoot }
func (Trust) names() []string { return []string{"org", "seq", "prev", "grants", "changes"} }

func (Trust) read(f *fields, algs []Alg) (t Trust, err error) {
	t.seq = readSeq(f)
	if t.prev = f.text("prev"); t.prev != "" {
		var prev ID
		f.hex("prev", prev[:])
	}
	if (t.seq == 1) != (t.prev == "") {
		f.bad("prev", `"" in the first record, and in no other`)
	}
	if f.err != nil {
		return t, f.err
	}
	if t.grants, err = readSigner(f.m["grants"], algs); err != nil {
		return t, err
	}
	if t.changes, err = readSigner(f.m["changes"], algs); err != nil {
		return t, err
	}
	t.org = f.name("org")
	return t, f.err
}

func (t Trust) values() map[string]any {
	return map[string]any{
		"org": t.org, "seq": t.seq, "prev": t.prev,
		"grants": t.grants.value(), "changes": t.changes.value(),
	}
}

// readSeq: counted from 1.
func readSeq(f *fields) int64 {
	seq := f.whole("seq")
	if seq < 1 {
		f.bad("seq", "1 or more")
	}
	return seq
}

// Revoke takes back one layer, and everything above it. Send it with the grant:
// [Grant.WithRevoke].
type Revoke struct {
	Org string
	// ID is the layer's.
	ID ID
}

func (Revoke) kind() Kind      { return KindRevoke }
func (Revoke) names() []string { return []string{"org", "id"} }

func (Revoke) read(f *fields, _ []Alg) (r Revoke, err error) {
	r.Org = f.name("org")
	f.hex("id", r.ID[:])
	return r, f.err
}

func (r Revoke) values() map[string]any {
	return map[string]any{"org": r.Org, "id": r.ID.String()}
}

// RevokedList is the organization's own list of every layer that is revoked and
// could still be in force.
type RevokedList struct {
	Org string
	// Seq only goes up.
	Seq, From int64
	// IDs has each layer's id, and its `until`.
	IDs map[ID]int64
}

func (RevokedList) kind() Kind      { return KindRevoked }
func (RevokedList) names() []string { return []string{"org", "seq", "from", "ids"} }

func (RevokedList) read(f *fields, _ []Alg) (r RevokedList, err error) {
	r.Org, r.Seq, r.From = f.name("org"), readSeq(f), f.whole("from")
	r.IDs = map[ID]int64{}
	var last ID
	for i, entry := range f.list("ids") {
		e := readFields(entry, "entry", "id", "until")
		var id ID
		e.hex("id", id[:])
		until := e.whole("until")
		if e.err != nil {
			return r, e.err
		}
		if i > 0 && bytes.Compare(last[:], id[:]) >= 0 {
			f.bad("ids", "sorted by id, each once")
		}
		r.IDs[id], last = until, id
	}
	return r, f.err
}

func (r RevokedList) values() map[string]any {
	// By the bytes, which is the order of their hex.
	sorted := slices.SortedFunc(maps.Keys(r.IDs), func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	ids := make([]any, len(sorted))
	for i, id := range sorted {
		ids[i] = map[string]any{"id": id.String(), "until": r.IDs[id]}
	}
	return map[string]any{"org": r.Org, "seq": r.Seq, "from": r.From, "ids": ids}
}

// Revoked is what a verifier has heard about revoked layers of one
// organization, single ones and lists together. Plain data: keep it where it
// survives a restart, as JSON if you like. It has no lock of its own.
//
// It only ever grows, but for [Revoked.Forget]: a later list that leaves a
// layer out does not bring it back.
type Revoked struct {
	// Org is whose layers these are. A verifier of another organization
	// refuses it.
	Org string `json:"org"`
	// IDs has each layer's id, and until when it has to be remembered.
	IDs map[ID]int64 `json:"ids"`
	// Seq is the highest of the lists taken so far; 0 for none.
	Seq int64 `json:"seq"`
	// From is the latest of those lists: how fresh the organization's word is.
	From int64 `json:"from"`
}

// NewRevoked is for a verifier that has heard nothing yet.
func NewRevoked(org string) *Revoked { return &Revoked{Org: org, IDs: map[ID]int64{}} }

func (r *Revoked) add(id ID, until int64) {
	if r.IDs == nil {
		r.IDs = map[ID]int64{}
	}
	r.IDs[id] = max(until, r.IDs[id])
}

func (r *Revoked) takeList(list RevokedList) error {
	if list.Seq < r.Seq {
		return refuse(ListTooOld, "a newer list has been seen")
	}
	r.Seq = list.Seq
	r.From = max(r.From, list.From)
	for id, until := range list.IDs {
		r.add(id, until)
	}
	return nil
}

// Forget drops what has ended by itself, so that this does not grow for ever.
func (r *Revoked) Forget(now time.Time) {
	maps.DeleteFunc(r.IDs, func(_ ID, until int64) bool { return until <= now.Unix() })
}
