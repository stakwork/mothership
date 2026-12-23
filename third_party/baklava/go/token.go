package baklava

// Section 8: a grant with its last key's private half.

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Prefix starts every token.
const Prefix = "bklv1_"

// Token is a secret as a whole: whoever has it can use it until it ends.
type Token struct {
	grant  *Grant
	secret *SecretKey
}

// NewToken takes the last holder's key; that layer must be a carried one.
func NewToken(grant *Grant, secret *SecretKey) (*Token, error) {
	if err := grant.checkSignsNothing(secret.Public()); err != nil {
		return nil, err
	}
	return tokenWith(grant, secret)
}

func tokenWith(grant *Grant, secret *SecretKey) (*Token, error) {
	last := grant.Last()
	if last.Proof != Carry {
		return nil, refuse(WrongProof, "this grant's holder signs each action")
	}
	if !last.Holder.key.Equal(secret.Public()) {
		return nil, refuse(BadSignature, "the secret is not the last holder's key")
	}
	return &Token{grant, secret}, nil
}

// ParseToken reads one, and refuses every spelling but one. Its signatures and
// times are checked by [Verifier.Token].
func ParseToken(text string, algs []Alg) (*Token, error) {
	coded, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		return nil, refuse(Malformed, "a token starts with bklv1_")
	}
	if len(coded) > (MaxBytes+2)/3*4 {
		return nil, refuse(Malformed, "over 64 KiB in all")
	}
	b, err := base64.RawURLEncoding.DecodeString(coded)
	if err != nil {
		return nil, refuse(Malformed, "not base64url without padding")
	}
	// The decoder skips line ends, and bits that say nothing.
	if base64.RawURLEncoding.EncodeToString(b) != coded {
		return nil, refuse(Malformed, "not in the one spelling a token has")
	}
	v, err := Parse(b)
	if err != nil {
		return nil, err
	}
	f := readFields(v, "token", "grant", "secret")
	hidden := f.text("secret")
	if f.err != nil {
		return nil, f.err
	}
	grant, err := readGrant(f.m["grant"], algs)
	if err != nil {
		return nil, err
	}
	key := grant.Last().Holder.key
	if key == nil {
		return nil, refuse(WrongProof, "a group cannot carry a key")
	}
	secret, err := secretFromHex(key.alg, hidden)
	if err != nil {
		return nil, err
	}
	return tokenWith(grant, secret)
}

// Text gives what travels, encrypted only.
func (t *Token) Text() (string, error) {
	b, err := writeMessage(map[string]any{"grant": t.grant.value(), "secret": t.secret.ExposeHex()})
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// Grant gives the grant in it, which is no secret.
func (t *Token) Grant() *Grant { return t.grant }

// PassOn gives a smaller one to hand on, for a fresh key. What it holds is the
// new secret, so the layer added here cannot be taken off again.
func (t *Token) PassOn(layer Layer, secret *SecretKey) (*Token, error) {
	grant, err := t.grant.PassOn(layer)
	if err != nil {
		return nil, err
	}
	grant.Add(t.secret.Sign(grant.Message()))
	return NewToken(grant, secret)
}

// Format prints which one it is, whatever the verb, and never the secret.
func (t Token) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "[token under %s]", t.grant.ID())
}
