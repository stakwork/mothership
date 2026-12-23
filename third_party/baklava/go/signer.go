package baklava

// Section 4: who must sign, and the list of signatures.

import (
	"encoding/hex"
	"slices"
	"strings"
)

const (
	// MaxMembers is how many members a group may have.
	MaxMembers = 16
	// MaxKeys is how many keys a signer may have in all.
	MaxKeys = 32
)

// Signer is a key, or a group of which some number must sign. Made by [Single]
// or [Group], it keeps the limits of section 4.
type Signer struct {
	key  *PublicKey
	need int64
	of   []*Signer
}

// Single is one key by itself.
func Single(key *PublicKey) *Signer { return &Signer{key: key} }

// Group is any `need` of these. A member may be a group of keys itself.
func Group(need int, of ...*Signer) (*Signer, error) {
	return checkedSigner(&Signer{need: int64(need), of: slices.Clone(of)})
}

func readSigner(v any, algs []Alg) (*Signer, error) {
	s, err := readNode(v, algs)
	if err != nil {
		return nil, err
	}
	return checkedSigner(s)
}

func readNode(v any, algs []Alg) (*Signer, error) {
	m, _ := v.(map[string]any)
	if _, group := m["need"]; !group {
		key, err := readPublicKey(v, algs)
		if err != nil {
			return nil, err
		}
		return Single(key), nil
	}
	f := readFields(v, "group", "need", "of")
	need, of := f.whole("need"), f.list("of")
	if f.err != nil {
		return nil, f.err
	}
	s := &Signer{need: need, of: make([]*Signer, len(of))}
	// JSON nests at most 16 deep, so this ends. Two is checked after.
	for i, member := range of {
		var err error
		if s.of[i], err = readNode(member, algs); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func checkedSigner(s *Signer) (*Signer, error) {
	if err := s.checkGroups(0); err != nil {
		return nil, err
	}
	keys := s.Keys()
	if len(keys) > MaxKeys {
		return nil, refuse(Malformed, "a signer has at most 32 keys")
	}
	// By their text alone: two kinds of key may share one.
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k.hex] {
			return nil, refuse(Malformed, "a signer names a key twice")
		}
		seen[k.hex] = true
	}
	return s, nil
}

func (s *Signer) checkGroups(above int) error {
	switch {
	case s == nil:
		return refuse(Malformed, "a signer that is not there")
	case s.key != nil:
		return nil
	case above >= 2:
		return refuse(Malformed, "groups go two deep")
	case len(s.of) < 1 || len(s.of) > MaxMembers:
		return refuse(Malformed, "a group has 1 to 16 members")
	case s.need < 1 || s.need > int64(len(s.of)):
		return refuse(Malformed, "need is from 1 to the number of members")
	}
	for _, member := range s.of {
		if err := member.checkGroups(above + 1); err != nil {
			return err
		}
	}
	return nil
}

func (s *Signer) value() any {
	if s.key != nil {
		return s.key.value()
	}
	of := make([]any, len(s.of))
	for i, member := range s.of {
		of[i] = member.value()
	}
	return map[string]any{"need": s.need, "of": of}
}

// Key gives the key, or nil if this is a group.
func (s *Signer) Key() *PublicKey { return s.key }

// Need is how many of [Signer.Members] must sign; 0 for a key by itself.
func (s *Signer) Need() int { return int(s.need) }

// Members gives a group's members; none for a key by itself.
func (s *Signer) Members() []*Signer { return slices.Clone(s.of) }

// Keys gives every key in it, groups inside too.
func (s *Signer) Keys() []*PublicKey {
	if s.key != nil {
		return []*PublicKey{s.key}
	}
	var out []*PublicKey
	for _, member := range s.of {
		out = append(out, member.Keys()...)
	}
	return out
}

// names goes by the key's text, whatever its alg.
func (s *Signer) names(key *PublicKey) bool {
	return slices.ContainsFunc(s.Keys(), func(k *PublicKey) bool { return k.hex == key.hex })
}

// Check says whether sigs are all good, all by keys in here, and enough. It
// gives the keys that signed.
func (s *Signer) Check(message Message, sigs []Sig) ([]*PublicKey, error) {
	by, err := checkEach([]*Signer{s}, message, sigs)
	if err != nil {
		return nil, err
	}
	return by, s.checkEnough(sigs)
}

// checkEnough says only whether they are enough. checkEach comes first.
func (s *Signer) checkEnough(sigs []Sig) error {
	if s.satisfied(sigs) {
		return nil
	}
	return refuse(NotEnough, "more signatures are needed")
}

func (s *Signer) satisfied(sigs []Sig) bool {
	if s.key != nil {
		return slices.ContainsFunc(sigs, func(sig Sig) bool { return sig.by == s.key.hex })
	}
	var met int64
	for _, member := range s.of {
		if member.satisfied(sigs) {
			met++
		}
	}
	// A Signer nobody made has a need of 0, which must not be met by nothing.
	return s.need >= 1 && met >= s.need
}

// checkEach says whether every signature is good, by a key in at least one of
// signers. Where several name that key, it must be good for each.
func checkEach(signers []*Signer, message Message, sigs []Sig) ([]*PublicKey, error) {
	var keys, by []*PublicKey
	for _, s := range signers {
		keys = append(keys, s.Keys()...)
	}
	for _, sig := range sigs {
		var signed *PublicKey
		for _, k := range keys {
			if k.hex != sig.by {
				continue
			}
			if !k.Verifies(message.b, sig.sig) {
				return nil, refuse(BadSignature, "a signature is not good")
			}
			if signed == nil {
				signed = k
			}
		}
		if signed == nil {
			return nil, refuse(BadSignature, "signed by a key that has no say here")
		}
		by = append(by, signed)
	}
	return by, nil
}

// Sig is one signature, and the key it is by.
type Sig struct {
	by  string
	sig []byte
}

// SigFromOutside takes in a signature made where this package cannot see the
// key: a phone's chip, a security key, another program.
//
// raw is the 64 bytes of section 3, not DER. If s is in the upper half it is
// replaced by the lower one. One that is not good for message is refused.
func SigFromOutside(by *PublicKey, message Message, raw []byte) (Sig, error) {
	sig := lowerS(by.alg, raw)
	if !by.Verifies(message.b, sig) {
		return Sig{}, refuse(BadSignature, "the signature is not good")
	}
	return Sig{by: by.hex, sig: sig}, nil
}

// By is the public key, in hex.
func (s Sig) By() string { return s.by }

// Bytes gives the signature itself.
func (s Sig) Bytes() []byte { return slices.Clone(s.sig) }

// readSigs reads the list of section 4: sorted by key, no key twice.
func readSigs(v any) ([]Sig, error) {
	items, ok := v.([]any)
	if !ok {
		return nil, refuse(Malformed, "sigs must be a list")
	}
	out := make([]Sig, 0, len(items))
	for i, item := range items {
		f := readFields(item, "signature", "by", "sig")
		by := f.text("by")
		sig, good := unhex(f.text("sig"))
		switch {
		case f.err != nil:
			return nil, f.err
		case !isHex(by) || !good:
			return nil, refuse(Malformed, "by and sig are lowercase hex")
		case i > 0 && out[i-1].by >= by:
			return nil, refuse(Malformed, "sigs are sorted by key, each once")
		}
		out = append(out, Sig{by: by, sig: sig})
	}
	return out, nil
}

func sigsValue(sigs []Sig) any {
	out := make([]any, len(sigs))
	for i, s := range sigs {
		out[i] = map[string]any{"by": s.by, "sig": hex.EncodeToString(s.sig)}
	}
	return out
}

// withSig gives a new list with one more in its place. One by the same key
// makes way for it.
func withSig(sigs []Sig, sig Sig) []Sig {
	at, there := slices.BinarySearchFunc(sigs, sig, func(a, b Sig) int { return strings.Compare(a.by, b.by) })
	out := slices.Clone(sigs)
	if there {
		out[at] = sig
		return out
	}
	return slices.Insert(out, at, sig)
}
