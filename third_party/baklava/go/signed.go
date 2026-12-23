package baklava

// Section 5: the exact bytes a signature covers, and what carries them.

import (
	"crypto/sha256"
	"maps"
	"math"
	"slices"
)

// Kind is what a signature is for. It is part of what is signed, so one kind is
// never good for another.
type Kind string

const (
	KindLayer   Kind = "layer"
	KindAction  Kind = "action"
	KindRoot    Kind = "root"
	KindRevoke  Kind = "revoke"
	KindRevoked Kind = "revoked"
)

// Message is the exact bytes to sign.
//
// Ed25519 signs [Message.Bytes]. P-256 and secp256k1 sign their SHA-256: give a
// chip the bytes if it hashes by itself, else [Message.Digest].
type Message struct{ b []byte }

func newMessage(kind Kind, content any) (Message, error) {
	b, err := appendValue([]byte("baklava/v1/"+string(kind)+"\n"), content, 0)
	return Message{b}, err
}

// Bytes gives the bytes themselves.
func (m Message) Bytes() []byte { return slices.Clone(m.b) }

// Digest gives their SHA-256.
func (m Message) Digest() [32]byte { return sha256.Sum256(m.b) }

// ID is the id of the thing signed. Who signed it is not part of it.
func (m Message) ID() ID { return ID(m.Digest()) }

// Content is what can be signed by itself: an [Action], a [Trust] record, a
// [Revoke] or a [RevokedList]. A layer needs its grant.
type Content[T any] interface {
	kind() Kind
	// names gives its fields, without `v`, which all have, and `sigs`, which
	// are not signed.
	names() []string
	read(f *fields, algs []Alg) (T, error)
	// values gives every one of names.
	values() map[string]any
}

// contentValue is content with "v": 1.
func contentValue[T Content[T]](content T) map[string]any {
	m := content.values()
	m["v"] = 1
	return m
}

func readContent[T Content[T]](v any, algs []Alg, also ...string) (T, error) {
	var none T
	f := readVersioned(v, string(none.kind()), append(also, none.names()...)...)
	if f.err != nil {
		return none, f.err
	}
	return none.read(f, algs)
}

// normal writes v and reads it back: a copy that is in the one form, and that
// nobody else holds.
func normal(v any) (any, error) {
	b, err := Write(v)
	if err != nil {
		return nil, err
	}
	return parseUpTo(b, math.MaxInt)
}

// Signed is something to sign, with the signatures it has so far.
//
// The signed bytes are written from the very content the caller gets, not from
// the text it came in. So whatever this package might misread or leave out
// makes the signature fail, instead of passing unseen.
type Signed[T Content[T]] struct {
	content T
	message Message
	sigs    []Sig
}

// NewSigned makes one that is not signed yet. It refuses what a verifier would
// refuse to read.
func NewSigned[T Content[T]](content T) (*Signed[T], error) {
	v, err := normal(contentValue(content))
	if err != nil {
		return nil, err
	}
	if content, err = readContent[T](v, Algs()); err != nil {
		return nil, err
	}
	if action, is := any(content).(Action); is {
		if action.ID == (Nonce{}) {
			return nil, refuse(Malformed, "an action's id is random: NewNonce")
		}
		// Else people would sign what cannot be sent, which nests it one deeper.
		if _, err := writeMessage(map[string]any{"action": v}); err != nil {
			return nil, err
		}
	}
	return newSigned(content, nil)
}

func newSigned[T Content[T]](content T, sigs []Sig) (*Signed[T], error) {
	message, err := newMessage(content.kind(), contentValue(content))
	if err != nil {
		return nil, err
	}
	return &Signed[T]{content, message, sigs}, nil
}

func readSigned[T Content[T]](v any, algs []Alg) (*Signed[T], error) {
	content, err := readContent[T](v, algs, "sigs")
	if err != nil {
		return nil, err
	}
	sigs, err := readSigs(v.(map[string]any)["sigs"])
	if err != nil {
		return nil, err
	}
	return newSigned(content, sigs)
}

// ReadSigned reads one out of a message that was parsed. Its signatures are
// checked by a [Verifier], or by [Signer.Check]. Until then nothing in it is to
// be believed: a [Trust] to go by comes from [Verifier.Change].
func ReadSigned[T Content[T]](v any, algs []Alg) (*Signed[T], error) {
	v, err := normal(v)
	if err != nil {
		return nil, err
	}
	return readSigned[T](v, algs)
}

// ParseSigned is [ReadSigned] for one that comes by itself.
func ParseSigned[T Content[T]](b []byte, algs []Alg) (*Signed[T], error) {
	v, err := Parse(b)
	if err != nil {
		return nil, err
	}
	return readSigned[T](v, algs)
}

// Content gives what is signed. It is not to be changed.
func (s *Signed[T]) Content() T { return s.content }

// Message gives the bytes to sign.
func (s *Signed[T]) Message() Message { return s.message }

// ID is the id of what is signed.
func (s *Signed[T]) ID() ID { return s.message.ID() }

// Sigs gives the signatures so far.
func (s *Signed[T]) Sigs() []Sig { return slices.Clone(s.sigs) }

// Add puts one more signature in its place in the list. One by the same key
// makes way for it.
func (s *Signed[T]) Add(sig Sig) { s.sigs = withSig(s.sigs, sig) }

func (s *Signed[T]) value() any {
	m := maps.Clone(contentValue(s.content))
	m["sigs"] = sigsValue(s.sigs)
	return m
}

// Bytes gives it with its signatures, to send.
func (s *Signed[T]) Bytes() ([]byte, error) { return Write(s.value()) }
