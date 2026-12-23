package baklava

// Section 2: JSON with one way to write it.
//
// encoding/json takes a key twice, repairs bad UTF-8, and rounds numbers. So it
// only splits the text here: what it found is checked, written again, and must
// come out as the very bytes that went in.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"unicode/utf8"
)

const (
	// MaxBytes is the most a message may hold. Only a revoked list may be larger.
	MaxBytes = 64 * 1024
	// MaxDepth is how many objects and lists may be open at once, the outermost
	// counted.
	MaxDepth = 16
	// MaxInt is 2^53 - 1, the largest number either way.
	MaxInt = 1<<53 - 1
)

// Parse reads one JSON value of at most 64 KiB, written exactly as [Write]
// would. It gives a bool, an int64, a string, a []any or a map[string]any.
func Parse(b []byte) (any, error) { return parseUpTo(b, MaxBytes) }

func parseUpTo(b []byte, most int) (any, error) {
	if len(b) > most {
		return nil, refuse(Malformed, "over %d bytes", most)
	}
	v, err := parseLoose(b)
	if err != nil {
		return nil, err
	}
	again, err := Write(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, b) {
		return nil, refuse(Malformed, "not in the one form there is (RFC 8785)")
	}
	return v, nil
}

// parseLoose keeps every rule but the one form: spacing, key order and escapes
// are free. For what a verifier reads from its own config, never for what
// arrives.
func parseLoose(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, refuse(Malformed, "not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := readValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse(Malformed, "something after the JSON")
	}
	return v, nil
}

// token hides the decoder's own message, which can quote the input.
func token(d *json.Decoder) (json.Token, error) {
	t, err := d.Token()
	if err != nil {
		return nil, refuse(Malformed, "not JSON, at byte %d", d.InputOffset())
	}
	return t, nil
}

func readValue(d *json.Decoder, open int) (any, error) {
	t, err := token(d)
	if err != nil {
		return nil, err
	}
	return readFrom(d, t, open)
}

// readFrom reads the value that starts with t; open is how many objects and
// lists are around it.
func readFrom(d *json.Decoder, t json.Token, open int) (any, error) {
	switch t := t.(type) {
	case bool:
		return t, nil
	case string:
		return t, nil
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 64)
		if err != nil || n > MaxInt || n < -MaxInt {
			return nil, refuse(Malformed, "a number that is not whole, or beyond 2^53 - 1")
		}
		return n, nil
	case json.Delim:
		if open >= MaxDepth {
			return nil, refuse(Malformed, "nested too deep")
		}
		if t == '[' {
			return readList(d, open+1)
		}
		if t == '{' {
			return readObject(d, open+1)
		}
	case nil:
		return nil, refuse(Malformed, "a null")
	}
	return nil, refuse(Malformed, "not JSON")
}

func readList(d *json.Decoder, open int) (any, error) {
	out := []any{}
	for {
		t, err := token(d)
		if err != nil {
			return nil, err
		}
		if t == json.Delim(']') {
			return out, nil
		}
		v, err := readFrom(d, t, open)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

func readObject(d *json.Decoder, open int) (any, error) {
	out := map[string]any{}
	for {
		t, err := token(d)
		if err != nil {
			return nil, err
		}
		if t == json.Delim('}') {
			return out, nil
		}
		k, ok := t.(string)
		if !ok || !isKey(k) {
			return nil, refuse(Malformed, "an object key with other characters")
		}
		if _, twice := out[k]; twice {
			return nil, refuse(Malformed, "a key twice")
		}
		if out[k], err = readValue(d, open); err != nil {
			return nil, err
		}
	}
}

// Write gives utf8(JCS(v)). It refuses whatever [Parse] would, but for its
// size, so nothing is signed that a verifier must then refuse. Beside what
// Parse gives, it takes an int, a uint64 and a []string.
func Write(v any) ([]byte, error) { return appendValue(nil, v, 0) }

// writeMessage is Write for something to send: at most 64 KiB.
func writeMessage(v any) ([]byte, error) {
	b, err := Write(v)
	if err == nil && len(b) > MaxBytes {
		return nil, refuse(Malformed, "over 64 KiB in all")
	}
	return b, err
}

func appendValue(b []byte, v any, open int) ([]byte, error) {
	var err error
	switch v := v.(type) {
	case bool:
		return strconv.AppendBool(b, v), nil
	case int:
		return appendNumber(b, int64(v))
	case int64:
		return appendNumber(b, v)
	case uint64:
		return appendNumber(b, int64(min(v, MaxInt+1)))
	case string:
		return appendText(b, v)
	case []string:
		all := make([]any, len(v))
		for i, s := range v {
			all[i] = s
		}
		return appendValue(b, all, open)
	case []any:
		if open >= MaxDepth {
			return nil, refuse(Malformed, "nested too deep")
		}
		b = append(b, '[')
		for i, item := range v {
			if i > 0 {
				b = append(b, ',')
			}
			if b, err = appendValue(b, item, open+1); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case map[string]any:
		if open >= MaxDepth {
			return nil, refuse(Malformed, "nested too deep")
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			if !isKey(k) {
				return nil, refuse(Malformed, "an object key %s", printable(k))
			}
			keys = append(keys, k)
		}
		// They are ASCII, so bytes sort as RFC 8785's UTF-16 does.
		slices.Sort(keys)
		b = append(b, '{')
		for i, k := range keys {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, '"')
			b = append(b, k...)
			b = append(b, '"', ':')
			if b, err = appendValue(b, v[k], open+1); err != nil {
				return nil, err
			}
		}
		return append(b, '}'), nil
	case nil:
		return nil, refuse(Malformed, "a null")
	}
	return nil, refuse(Malformed, "a value of Go's type %T", v)
}

func appendNumber(b []byte, n int64) ([]byte, error) {
	if n > MaxInt || n < -MaxInt {
		return nil, refuse(Malformed, "a number beyond 2^53 - 1")
	}
	return strconv.AppendInt(b, n, 10), nil
}

// appendText escapes only what RFC 8785 does. encoding/json has more: <, >, &
// and two line separators.
func appendText(b []byte, s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, refuse(Malformed, "text that is not UTF-8")
	}
	b = append(b, '"')
	for i := range len(s) {
		switch c := s[i]; c {
		case '"', '\\':
			b = append(b, '\\', c)
		case '\b':
			b = append(b, '\\', 'b')
		case '\t':
			b = append(b, '\\', 't')
		case '\n':
			b = append(b, '\\', 'n')
		case '\f':
			b = append(b, '\\', 'f')
		case '\r':
			b = append(b, '\\', 'r')
		default:
			if c < 0x20 {
				b = fmt.Appendf(b, "\\u%04x", c)
			} else {
				b = append(b, c)
			}
		}
	}
	return append(b, '"'), nil
}

// isKey: [A-Za-z0-9_.:/-]{1,128}
func isKey(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isLowerOrDigit(c) && (c < 'A' || c > 'Z') && !slices.Contains([]byte("_.:/-"), c) {
			return false
		}
	}
	return true
}

// IsName says whether s is a name: [a-z0-9][a-z0-9._-]{0,63}
func IsName(s string) bool {
	if len(s) < 1 || len(s) > 64 || !isLowerOrDigit(s[0]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !isLowerOrDigit(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isLowerOrDigit(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// fields is an object with exactly the fields the spec names. The first thing
// wrong with it stays in err, and what is read after that is empty: whoever
// reads must look at err before using anything.
type fields struct {
	at  string
	m   map[string]any
	err error
}

func readFields(v any, at string, names ...string) *fields {
	f := &fields{at: at}
	m, ok := v.(map[string]any)
	if !ok {
		f.err = refuse(Malformed, "%s must be an object", at)
		return f
	}
	for k := range m {
		if !slices.Contains(names, k) {
			f.err = refuse(Malformed, "%s has an unknown field %s", at, printable(k))
			return f
		}
	}
	for _, k := range names {
		if _, there := m[k]; !there {
			f.err = refuse(Malformed, "%s lacks %s", at, k)
			return f
		}
	}
	f.m = m
	return f
}

// readVersioned is readFields for what has "v": 1. The version is looked at
// first: another one may well have other fields.
func readVersioned(v any, at string, names ...string) *fields {
	m, _ := v.(map[string]any)
	version, isNumber := m["v"].(int64)
	if isNumber && version != 1 {
		return &fields{at: at, err: refuse(WrongVersion, "%s is of another version", at)}
	}
	f := readFields(v, at, append([]string{"v"}, names...)...)
	if f.err == nil && !isNumber {
		f.bad("v", "1")
	}
	return f
}

func (f *fields) bad(name, must string) {
	if f.err == nil {
		f.err = refuse(Malformed, "%s.%s must be %s", f.at, name, must)
	}
}

func (f *fields) text(name string) string {
	s, ok := f.m[name].(string)
	if !ok {
		f.bad(name, "text")
	}
	return s
}

func (f *fields) name(name string) string {
	s := f.text(name)
	if !IsName(s) {
		f.bad(name, "a name: a-z, 0-9, and . _ - after the first")
	}
	return s
}

func (f *fields) whole(name string) int64 {
	n, ok := f.m[name].(int64)
	if !ok || n < 0 {
		f.bad(name, "a whole number, 0 or more")
	}
	return n
}

// times reads from and until.
func (f *fields) times() (from, until int64) {
	from, until = f.whole("from"), f.whole("until")
	if until <= from {
		f.bad("until", "after from")
	}
	return from, until
}

func (f *fields) hex(name string, into []byte) {
	b, ok := unhex(f.text(name))
	if !ok || len(b) != len(into) {
		f.bad(name, fmt.Sprintf("%d lowercase hex characters", 2*len(into)))
		return
	}
	copy(into, b)
}

func (f *fields) object(name string) map[string]any {
	m, ok := f.m[name].(map[string]any)
	if !ok {
		f.bad(name, "an object")
	}
	return m
}

func (f *fields) list(name string) []any {
	l, ok := f.m[name].([]any)
	if !ok {
		f.bad(name, "a list")
	}
	return l
}

// ID is the id of a signed thing: the SHA-256 of its signed bytes (section 5).
type ID [32]byte

// ParseID reads 64 lowercase hex characters.
func ParseID(s string) (id ID, err error) {
	err = id.UnmarshalText([]byte(s))
	return id, err
}

func (id ID) String() string               { return hex.EncodeToString(id[:]) }
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

// UnmarshalText reads 64 lowercase hex characters, and no other form.
func (id *ID) UnmarshalText(b []byte) error { return hexInto(id[:], b) }

// Nonce is 16 random bytes: a layer's `nonce`, or an action's `id` field.
type Nonce [16]byte

// NewNonce gives a fresh one, from the system's randomness.
func NewNonce() (n Nonce) {
	_, _ = rand.Read(n[:]) // It never fails: without randomness the program ends.
	return n
}

// ParseNonce reads 32 lowercase hex characters.
func ParseNonce(s string) (n Nonce, err error) {
	err = n.UnmarshalText([]byte(s))
	return n, err
}

func (n Nonce) String() string               { return hex.EncodeToString(n[:]) }
func (n Nonce) MarshalText() ([]byte, error) { return []byte(n.String()), nil }

// UnmarshalText reads 32 lowercase hex characters, and no other form.
func (n *Nonce) UnmarshalText(b []byte) error { return hexInto(n[:], b) }

func hexInto(into, text []byte) error {
	b, ok := unhex(string(text))
	if !ok || len(b) != len(into) {
		return refuse(Malformed, "not %d lowercase hex characters", 2*len(into))
	}
	copy(into, b)
	return nil
}

// isHex: lowercase, two characters a byte, and not empty.
func isHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func unhex(s string) ([]byte, bool) {
	if !isHex(s) {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}
