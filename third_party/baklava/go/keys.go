package baklava

// Section 3: Ed25519, P-256 and secp256k1 keys, one form for each.
//
// The calls into the libraries grew out of gatekey (auth/go in
// stakwork/mothership). What they let through is stricter here.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Alg is a kind of key: a row of the table in section 3.
type Alg string

const (
	Ed25519 Alg = "ed25519"
	// P256 is ECDSA over the SHA-256, as r then s, with the lower s.
	P256 Alg = "p256"
	// Secp256k1 is the same on the other curve.
	Secp256k1 Alg = "secp256k1"
)

// Algs gives every row of the table this package has.
func Algs() []Alg { return []Alg{Ed25519, P256, Secp256k1} }

const sigBytes = 64

// PublicKey is a public key that is on its curve, in its one form.
type PublicKey struct {
	alg Alg
	hex string
	// The one of these three that alg says.
	ed   ed25519.PublicKey
	p256 *ecdsa.PublicKey
	k1   *secp256k1.PublicKey
}

// ParsePublicKey reads a key as section 3 writes it: 32 bytes for Ed25519, a
// compressed point of 33 for the other two, in lowercase hex.
func ParsePublicKey(alg Alg, text string) (*PublicKey, error) {
	if b, ok := unhex(text); ok {
		k := &PublicKey{alg: alg, hex: text}
		switch alg {
		case Ed25519:
			ok = isEd25519Key(b)
			k.ed = b
		case P256:
			k.p256, ok = readP256(b)
		case Secp256k1:
			k.k1, ok = readSecp256k1(b)
		default:
			ok = false
		}
		if ok {
			return k, nil
		}
	}
	return nil, refuse(Malformed, "not a key of kind %s", printable(string(alg)))
}

// isEd25519Key: crypto/ed25519 takes any 32 bytes for a key, and looks at them
// only when it verifies. It then takes keys of small order, and a coordinate
// past the field's end.
func isEd25519Key(b []byte) bool {
	point, err := new(edwards25519.Point).SetBytes(b)
	return err == nil && slices.Equal(point.Bytes(), b) && !isSmallOrder(point)
}

func isSmallOrder(p *edwards25519.Point) bool {
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1
}

func readP256(b []byte) (*ecdsa.PublicKey, bool) {
	// It takes the compressed form only, below the field's end, on the curve.
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), b)
	if x == nil {
		return nil, false
	}
	whole := make([]byte, 65)
	whole[0] = 4
	x.FillBytes(whole[1:33])
	y.FillBytes(whole[33:])
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), whole)
	return key, err == nil
}

func readSecp256k1(b []byte) (*secp256k1.PublicKey, bool) {
	key, err := secp256k1.ParsePubKey(b)
	// It takes the uncompressed and hybrid forms too.
	return key, err == nil && slices.Equal(key.SerializeCompressed(), b)
}

// readPublicKey reads { "alg", "key" }. An alg that is not in algs is
// unknown_alg, whatever its key looks like.
func readPublicKey(v any, algs []Alg) (*PublicKey, error) {
	f := readFields(v, "key", "alg", "key")
	alg := Alg(f.name("alg"))
	if f.err != nil {
		return nil, f.err
	}
	if !slices.Contains(algs, alg) || !slices.Contains(Algs(), alg) {
		return nil, refuse(UnknownAlg, "keys of kind %s are not taken here", printable(string(alg)))
	}
	text := f.text("key")
	if f.err != nil {
		return nil, f.err
	}
	return ParsePublicKey(alg, text)
}

func (k *PublicKey) value() any { return map[string]any{"alg": string(k.alg), "key": k.hex} }

// Alg says which kind it is.
func (k *PublicKey) Alg() Alg { return k.alg }

// Hex is the `key` text, which is also what a signature's `by` holds.
func (k *PublicKey) Hex() string { return k.hex }

func (k *PublicKey) String() string { return string(k.alg) + ":" + k.hex }

// Equal says whether both are the same key of the same kind.
func (k *PublicKey) Equal(other *PublicKey) bool {
	return k != nil && other != nil && k.alg == other.alg && k.hex == other.hex
}

// Verifies says whether this key made the 64 bytes of sig over message, in the
// one form a signature may have.
func (k *PublicKey) Verifies(message, sig []byte) bool {
	if len(sig) != sigBytes {
		return false
	}
	digest := sha256.Sum256(message)
	switch k.alg {
	case Ed25519:
		// crypto/ed25519 checks that S is below the order, and the equation as
		// it stands, not multiplied by 8. It takes an R of small order.
		r, err := new(edwards25519.Point).SetBytes(sig[:32])
		return err == nil && !isSmallOrder(r) && ed25519.Verify(k.ed, message, sig)
	case P256:
		// It refuses 0, and whatever is not below the group order.
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return !isUpperHalf(s) && ecdsa.Verify(k.p256, digest[:], r, s)
	case Secp256k1:
		r, s, ok := readScalars(sig)
		return ok && !s.IsOverHalfOrder() && k1.NewSignature(r, s).Verify(digest[:], k.k1)
	}
	return false
}

func isUpperHalf(s *big.Int) bool {
	return new(big.Int).Lsh(s, 1).Cmp(elliptic.P256().Params().N) > 0
}

// readScalars gives r and s, neither 0 and both below the group order.
func readScalars(sig []byte) (r, s *secp256k1.ModNScalar, ok bool) {
	r, s = new(secp256k1.ModNScalar), new(secp256k1.ModNScalar)
	over := r.SetByteSlice(sig[:32])
	over = s.SetByteSlice(sig[32:]) || over
	return r, s, !over && !r.IsZero() && !s.IsZero()
}

// lowerS puts the lower of the two s an ECDSA signature can have. It needs no
// key: a signer whose hardware gives the upper one is put right here.
func lowerS(alg Alg, sig []byte) []byte {
	sig = slices.Clone(sig)
	if len(sig) != sigBytes {
		return sig
	}
	switch alg {
	case P256:
		n := elliptic.P256().Params().N
		s := new(big.Int).SetBytes(sig[32:])
		if isUpperHalf(s) && s.Cmp(n) < 0 {
			s.Sub(n, s).FillBytes(sig[32:])
		}
	case Secp256k1:
		if _, s, ok := readScalars(sig); ok && s.IsOverHalfOrder() {
			s.Negate().PutBytesUnchecked(sig[32:])
		}
	}
	return sig
}

// SecretKey is a private key held in memory. It prints as [key]. Where a chip
// holds the key, use [SigFromOutside] instead.
type SecretKey struct{ *secret }

// secret is behind a pointer, which fmt does not follow. Inside another struct
// it cannot ask a SecretKey how to print it.
type secret struct {
	// The form section 3 gives: a seed, or a scalar.
	raw    []byte
	public *PublicKey
	// The one of these three that the public half's alg says.
	ed   ed25519.PrivateKey
	p256 *ecdsa.PrivateKey
	k1   *secp256k1.PrivateKey
}

// GenerateKey makes a fresh key from the system's randomness.
func GenerateKey(alg Alg) (*SecretKey, error) {
	for {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw) // It never fails: without randomness the program ends.
		key, err := NewSecretKey(alg, raw)
		// One in 2^32 for P-256 is past the group order, and fewer for the other.
		if err == nil || !slices.Contains(Algs(), alg) {
			return key, err
		}
	}
}

// NewSecretKey takes the 32 bytes of section 3: a seed for Ed25519, a scalar
// below the group order for the others. They must come from good randomness.
func NewSecretKey(alg Alg, raw []byte) (*SecretKey, error) {
	bad := refuse(Malformed, "not a private key")
	if len(raw) != 32 {
		return nil, bad
	}
	k := &SecretKey{&secret{raw: slices.Clone(raw)}}
	var point []byte
	switch alg {
	case Ed25519:
		k.ed = ed25519.NewKeyFromSeed(raw)
		point = k.ed[32:]
	case P256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err != nil {
			return nil, bad
		}
		whole, err := key.PublicKey.Bytes()
		if err != nil {
			return nil, bad
		}
		k.p256 = key
		point = append([]byte{2 + whole[64]&1}, whole[1:33]...)
	case Secp256k1:
		// PrivKeyFromBytes would take a larger one modulo the order.
		var scalar secp256k1.ModNScalar
		if scalar.SetByteSlice(raw) || scalar.IsZero() {
			return nil, bad
		}
		k.k1 = secp256k1.NewPrivateKey(&scalar)
		point = k.k1.PubKey().SerializeCompressed()
	default:
		return nil, refuse(UnknownAlg, "no keys of kind %s", printable(string(alg)))
	}
	var err error
	k.public, err = ParsePublicKey(alg, hex.EncodeToString(point))
	return k, err
}

func secretFromHex(alg Alg, text string) (*SecretKey, error) {
	raw, ok := unhex(text)
	if !ok || len(raw) != 32 {
		return nil, refuse(Malformed, "a private key is 64 lowercase hex characters")
	}
	return NewSecretKey(alg, raw)
}

// ExposeHex gives the private half itself, for whoever has to keep it.
func (k *SecretKey) ExposeHex() string { return hex.EncodeToString(k.raw) }

// Public gives the public half.
func (k *SecretKey) Public() *PublicKey { return k.public }

// Sign signs. The same message always gives the same signature.
func (k *SecretKey) Sign(message Message) Sig {
	digest := message.Digest()
	var sig []byte
	switch k.public.alg {
	case Ed25519:
		sig = ed25519.Sign(k.ed, message.b)
	case P256:
		// Without randomness it is RFC 6979, as the other languages do it.
		der, err := k.p256.Sign(nil, digest[:], crypto.SHA256)
		var both struct{ R, S *big.Int }
		if err == nil {
			_, err = asn1.Unmarshal(der, &both)
		}
		if err != nil {
			panic(fmt.Sprintf("baklava: P-256 cannot sign: %v", err))
		}
		sig = make([]byte, sigBytes)
		both.R.FillBytes(sig[:32])
		both.S.FillBytes(sig[32:])
		sig = lowerS(P256, sig)
	case Secp256k1:
		both := k1.Sign(k.k1, digest[:]) // RFC 6979, and the lower s.
		r, s := both.R(), both.S()
		sig = make([]byte, sigBytes)
		r.PutBytesUnchecked(sig[:32])
		s.PutBytesUnchecked(sig[32:])
	}
	return Sig{by: k.public.hex, sig: sig}
}

// Format prints [key], whatever the verb, so that no log shows the secret.
func (k SecretKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[key]")) }
