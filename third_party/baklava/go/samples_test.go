package baklava_test

// samples/: what every implementation of SPEC.md is tested against. It fails
// if a file, a check, a rule or a code there is not covered, so nothing is
// skipped silently. The layout grew out of auth/go/fixtures_test.go in
// stakwork/mothership.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	baklava "github.com/stakwork/baklava/go"
)

const samplesDir = "../samples"

type entry struct {
	ID    baklava.ID `json:"id"`
	Until int64      `json:"until"`
}

type given struct {
	Now     *int64          `json:"now"`
	Trust   json.RawMessage `json:"trust"`
	Names   []string        `json:"names"`
	Algs    []baklava.Alg   `json:"algs"`
	Revoked *struct {
		Seq  int64   `json:"seq"`
		From int64   `json:"from"`
		IDs  []entry `json:"ids"`
	} `json:"revoked"`
	Used *[]struct {
		Org string        `json:"org"`
		App string        `json:"app"`
		ID  baklava.Nonce `json:"id"`
	} `json:"used"`
	Asks    *int64 `json:"asks"`
	ListAge *int64 `json:"list_age"`
}

type sample struct {
	Name    string          `json:"name"`
	Rule    string          `json:"rule"`
	Check   string          `json:"check"`
	Sent    *string         `json:"sent"`
	SentHex *string         `json:"sent_hex"`
	Given   given           `json:"given"`
	Expect  string          `json:"expect"`
	Gives   json.RawMessage `json:"gives"`
	Signed  json.RawMessage `json:"signed"`
}

type setup struct {
	About string `json:"about"`
	Given given  `json:"given"`
	App   struct {
		Name      string `json:"name"`
		ListBytes int    `json:"list_bytes"`
		Types     map[string]struct {
			Used  string `json:"used"`
			Lasts int64  `json:"lasts"`
		} `json:"types"`
	} `json:"app"`
	Keys []struct {
		Label  string      `json:"label"`
		Alg    baklava.Alg `json:"alg"`
		Key    string      `json:"key"`
		Secret string      `json:"secret"`
	} `json:"keys"`
}

type rule struct {
	ID          string   `json:"id"`
	Says        string   `json:"says"`
	Refused     []string `json:"refused"`
	Good        []string `json:"good"`
	NoneRefused string   `json:"none_refused"`
}

// readFile fails on a field this test does not know: it could be one that
// changes what a sample means.
func readFile(t testing.TB, name string, into any) {
	t.Helper()
	b := must(os.ReadFile(filepath.Join(samplesDir, name)))(t)
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// readSamples reads every file there is, so that a new one cannot be missed.
func readSamples(t testing.TB) (setup, []rule, []sample) {
	t.Helper()
	var s setup
	var rules struct {
		Rules []rule `json:"rules"`
	}
	var all []sample
	for _, e := range must(os.ReadDir(samplesDir))(t) {
		switch name := e.Name(); {
		case name == "README.md":
		case name == "setup.json":
			readFile(t, name, &s)
		case name == "rules.json":
			readFile(t, name, &rules)
		case strings.HasSuffix(name, ".json"):
			var file struct {
				Samples []sample `json:"samples"`
			}
			readFile(t, name, &file)
			if len(file.Samples) == 0 {
				t.Fatalf("%s has no samples", name)
			}
			all = append(all, file.Samples...)
		default:
			t.Fatalf("nobody here knows what samples/%s is", name)
		}
	}
	if len(all) == 0 || len(rules.Rules) == 0 || len(s.Keys) == 0 {
		t.Fatal("no samples, no rules or no keys")
	}
	return s, rules.Rules, all
}

func (s sample) sent(t testing.TB) []byte {
	t.Helper()
	if (s.Sent == nil) == (s.SentHex == nil) {
		t.Fatalf("%s: one of sent and sent_hex", s.Name)
	}
	if s.Sent != nil {
		return []byte(*s.Sent)
	}
	return must(hex.DecodeString(*s.SentHex))(t)
}

// or gives what a sample says itself, or what setup.json has for all.
func (g given) or(all given) given {
	pick := func(mine, theirs reflect.Value) {
		for i := range mine.NumField() {
			if mine.Field(i).IsZero() {
				mine.Field(i).Set(theirs.Field(i))
			}
		}
	}
	pick(reflect.ValueOf(&g).Elem(), reflect.ValueOf(all))
	return g
}

// wrongSetup are the samples whose trust record is what breaks the rule. In any
// other, what is given is good, so that it is `sent` that is refused.
var wrongSetup = []string{
	"a trust record put there by hand with sigs",
	"a trust record with a kind of key this app does not take",
	"a first record that names one before it",
	"a second record that names none before it",
}

func toRevoked(g given, org string) *baklava.Revoked {
	r := baklava.NewRevoked(org)
	r.Seq, r.From = g.Revoked.Seq, g.Revoked.From
	for _, e := range g.Revoked.IDs {
		r.IDs[e.ID] = e.Until
	}
	return r
}

func revokedValue(r *baklava.Revoked) any {
	ids := []entry{}
	for id, until := range r.IDs {
		ids = append(ids, entry{id, until})
	}
	slices.SortFunc(ids, func(a, b entry) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return map[string]any{"revoked": map[string]any{"seq": r.Seq, "from": r.From, "ids": ids}}
}

func signerValue(s *baklava.Signer) any {
	if k := s.Key(); k != nil {
		return map[string]any{"alg": k.Alg(), "key": k.Hex()}
	}
	var of []any
	for _, m := range s.Members() {
		of = append(of, signerValue(m))
	}
	return map[string]any{"need": s.Need(), "of": of}
}

func stackValue(s *baklava.Stack[demoTerms]) map[string]any {
	var layers []any
	for _, l := range s.Layers() {
		layers = append(layers, map[string]any{
			"id": l.ID, "holder": signerValue(l.Holder), "from": l.From, "until": l.Until, "terms": l.Terms.all,
		})
	}
	return map[string]any{"org": s.Org(), "app": s.App(), "layers": layers}
}

// run does what the sample asks, with what it gives.
func run(t testing.TB, su setup, s sample, sent []byte) (any, error) {
	t.Helper()
	g := s.Given.or(su.Given)
	when := at(*g.Now)
	var org struct {
		Org string `json:"org"`
	}
	if err := json.Unmarshal(g.Trust, &org); err != nil {
		t.Fatal(err)
	}
	app := &demo{algs: g.Algs, server: g.Names[0], list: su.App.ListBytes, listAge: g.ListAge, types: map[string]baklava.Lasts{}}
	for name, lasts := range su.App.Types {
		app.types[name] = map[string]func(int64) baklava.Lasts{
			"once": baklava.Once, "standing": baklava.Standing,
		}[lasts.Used](lasts.Lasts)
	}
	trust, err := baklava.ParseTrust(g.Trust)
	var v *baklava.Verifier[demoTerms, int64]
	if err == nil {
		v, err = baklava.NewVerifier(app, trust, g.Names...)
	}
	if err != nil {
		if !slices.Contains(wrongSetup, s.Name) {
			t.Fatalf("%s: its own setup is %v", s.Name, err)
		}
		return nil, err
	}
	revoked, before := toRevoked(g, org.Org), toRevoked(g, org.Org)
	unchanged := func(err error) error {
		if err != nil && !reflect.DeepEqual(revoked, before) {
			t.Fatalf("%s: a refused one changes nothing", s.Name)
		}
		return err
	}

	switch s.Check {
	case "json":
		_, err := baklava.Parse(sent)
		return map[string]any{}, err
	case "grant":
		stack, err := v.Grant(sent, when, revoked)
		if err != nil {
			return nil, err
		}
		return stackValue(stack), nil
	case "token":
		carried, err := v.Token(string(sent), *g.Asks, when, revoked)
		if err != nil {
			return nil, err
		}
		return stackValue(carried.Stack()), nil
	case "action":
		used := &book{seen: map[baklava.Use]bool{}}
		for _, u := range *g.Used {
			used.seen[baklava.Use{Org: u.Org, App: u.App, ID: u.ID}] = true
		}
		checked, err := v.Action(sent, when, revoked)
		if err != nil {
			return nil, err
		}
		allowed, records := checked.Standing, any("nothing")
		if checked.Once != nil {
			if allowed, err = checked.Once.Record(context.Background(), when, used); err != nil {
				return nil, err
			}
			u := used.last
			records = map[string]any{"org": u.Org, "app": u.App, "id": u.ID, "keep_until": u.KeepUntil}
		}
		out := stackValue(allowed.Stack())
		by := []any{}
		for _, k := range allowed.SignedBy() {
			by = append(by, signerValue(baklava.Single(k)))
		}
		out["signed_by"], out["records"] = by, records
		out["type"], out["body"] = allowed.Action().Type, allowed.Action().Body
		return out, nil
	case "revoke":
		err := unchanged(v.Revoke(sent, revoked))
		return revokedValue(revoked), err
	case "revoked":
		err := unchanged(v.RevokedList(sent, when, revoked))
		return revokedValue(revoked), err
	case "root":
		next, err := v.Change(sent)
		if err != nil {
			return nil, err
		}
		return map[string]any{"trust": json.RawMessage(must(next.Bytes())(t)), "id": next.ID()}, nil
	}
	t.Fatalf("%s: no such check: %s", s.Name, s.Check)
	return nil, nil
}

func ending(err error) string {
	var no *baklava.AppSaysNo
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &no):
		return "app_says_no"
	case baklava.CodeOf(err) != "":
		return string(baklava.CodeOf(err))
	}
	return "neither good nor refused: " + err.Error()
}

// sameJSON compares by what is written, whatever the Go types.
func sameJSON(t testing.TB, a, b any) bool {
	t.Helper()
	flat := func(v any) (out any) {
		d := json.NewDecoder(bytes.NewReader(must(json.Marshal(v))(t)))
		d.UseNumber()
		if err := d.Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	return reflect.DeepEqual(flat(a), flat(b))
}

func TestEverySampleEndsAsItSays(t *testing.T) {
	su, rules, all := readSamples(t)
	ran := map[string]map[string]bool{} // by rule, then by name: whether it is a good one
	codes := map[string]bool{}
	good := 0
	for _, s := range all {
		gives, err := run(t, su, s, s.sent(t))
		if end := ending(err); end != s.Expect {
			t.Errorf("%s: %s expected, not %s (%v)", s.Name, s.Expect, end, err)
		} else if s.Gives != nil && !sameJSON(t, gives, s.Gives) {
			t.Errorf("%s: gave %s", s.Name, must(json.Marshal(gives))(t))
		}
		if s.Expect == "ok" {
			good++
		}
		if ran[s.Rule] == nil {
			ran[s.Rule] = map[string]bool{}
		}
		if _, twice := ran[s.Rule][s.Name]; twice {
			t.Errorf("%s: twice", s.Name)
		}
		ran[s.Rule][s.Name] = s.Expect == "ok"
		codes[s.Expect] = true
	}
	t.Logf("%d samples: %d good, %d refused", len(all), good, len(all)-good)

	// Every rule has just the samples it says, and each was run.
	for _, r := range rules {
		want := map[string]bool{}
		for _, name := range r.Good {
			want[name] = true
		}
		for _, name := range r.Refused {
			want[name] = false
		}
		if len(want) != len(r.Good)+len(r.Refused) || !maps.Equal(want, ran[r.ID]) {
			t.Errorf("rule %s: its samples are not the ones that ran", r.ID)
		}
		if (len(r.Refused) == 0) != (r.NoneRefused != "") {
			t.Errorf("rule %s: no refused sample, and no reason", r.ID)
		}
		delete(ran, r.ID)
	}
	for id := range ran {
		t.Errorf("rules.json has no rule %s", id)
	}
	for _, code := range baklava.Codes() {
		if !codes[string(code)] {
			t.Errorf("no sample has %s", code)
		}
	}
}

// Every rule stands in the spec as it is quoted, and the codes are the spec's.
func TestTheRulesAreThoseOfTheSpec(t *testing.T) {
	_, rules, _ := readSamples(t)
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	spec := string(must(os.ReadFile("../SPEC.md"))(t))
	for _, r := range rules {
		if r.Says == "" || !strings.Contains(flat(spec), flat(r.Says)) {
			t.Errorf("rule %s is not in the spec", r.ID)
		}
	}
	_, list, _ := strings.Cut(spec, "Or one of:")
	list, _, _ = strings.Cut(list, "## 11")
	var named []baklava.Code
	for i, part := range strings.Split(list, "`") {
		if i%2 == 1 {
			named = append(named, baklava.Code(part))
		}
	}
	if !slices.Equal(named, baklava.Codes()) {
		t.Errorf("the spec has %v", named)
	}
}

// secrets has every key the good samples sign with, by its public half.
type secrets map[string]*baklava.SecretKey

func readSecrets(t testing.TB, su setup) secrets {
	t.Helper()
	out := secrets{}
	put := func(k *baklava.SecretKey) { out[k.Public().Hex()] = k }
	for _, k := range su.Keys {
		made := testKey(t, k.Alg, k.Label)
		if made.Public().Hex() != k.Key || made.ExposeHex() != k.Secret {
			t.Errorf("the key of %s is another", k.Label)
		}
		put(made)
	}
	for i := range 33 {
		for _, of := range []string{"member", "floor"} {
			put(testKey(t, baklava.Algs()[i%3], fmt.Sprintf("%s %d", of, i)))
		}
	}
	small := sha256.Sum256([]byte("baklava test key: small"))
	for _, alg := range []baklava.Alg{baklava.P256, baklava.Secp256k1} {
		put(must(baklava.NewSecretKey(alg, append(make([]byte, 16), small[:16]...)))(t))
	}
	return out
}

func (k secrets) by(t testing.TB, sig baklava.Sig) *baklava.SecretKey {
	t.Helper()
	if k[sig.By()] == nil {
		t.Fatalf("nobody has the key %s", sig.By())
	}
	return k[sig.By()]
}

func signAgain[T baklava.Content[T]](t testing.TB, k secrets, old *baklava.Signed[T]) *baklava.Signed[T] {
	t.Helper()
	made := must(baklava.NewSigned(old.Content()))(t)
	for _, sig := range old.Sigs() {
		made.Add(k.by(t, sig).Sign(made.Message()))
	}
	return made
}

func (k secrets) grantAgain(t testing.TB, old *baklava.Grant) *baklava.Grant {
	t.Helper()
	var made *baklava.Grant
	for i, layer := range old.Layers() {
		if made == nil {
			made = must(baklava.FirstLayer(old.Org(), old.App(), layer))(t)
		} else {
			made = must(made.PassOn(layer))(t)
		}
		for _, sig := range old.UpTo(old.IDs()[i]).Sigs() {
			made.Add(k.by(t, sig).Sign(made.Message()))
		}
	}
	return made
}

// This package makes every good sample again from what it says and the test
// keys, byte for byte what Rust made. So whoever takes the one takes the other.
func TestEveryGoodSampleIsMadeAgain(t *testing.T) {
	su, _, all := readSamples(t)
	keys, algs := readSecrets(t, su), baklava.Algs()
	made := 0
	for _, s := range all {
		if s.Expect != "ok" || s.Check == "json" {
			continue
		}
		sent := s.sent(t)
		var things []any
		thing := func(kind baklava.Kind, m baklava.Message, sigs []baklava.Sig) {
			list := []any{}
			for _, sig := range sigs {
				list = append(list, map[string]any{"by": sig.By(), "sig": hex.EncodeToString(sig.Bytes())})
			}
			things = append(things, map[string]any{
				"kind": kind, "bytes": string(m.Bytes()), "id": m.ID(), "sigs": list,
			})
		}
		grantThings := func(g *baklava.Grant) *baklava.Grant {
			for _, id := range g.IDs() {
				upTo := g.UpTo(id)
				thing(baklava.KindLayer, upTo.Message(), upTo.Sigs())
			}
			return g
		}
		part := func(name string) any {
			return must(baklava.Parse(sent))(t).(map[string]any)[name]
		}
		var again []byte
		switch s.Check {
		case "grant":
			g := grantThings(keys.grantAgain(t, must(baklava.ParseGrant(sent, algs))(t)))
			again = must(g.Bytes())(t)
		case "token":
			old := must(baklava.ParseToken(string(sent), algs))(t).Grant()
			g := grantThings(keys.grantAgain(t, old))
			token := must(baklava.NewToken(g, keys[old.Last().Holder.Key().Hex()]))(t)
			again = []byte(must(token.Text())(t))
		case "action":
			g := grantThings(keys.grantAgain(t, must(baklava.ReadGrant(part("grant"), algs))(t)))
			a := signAgain(t, keys, must(baklava.ReadSigned[baklava.Action](part("action"), algs))(t))
			thing(baklava.KindAction, a.Message(), a.Sigs())
			again = must(g.WithAction(a))(t)
		case "revoke":
			g := grantThings(keys.grantAgain(t, must(baklava.ReadGrant(part("grant"), algs))(t)))
			r := signAgain(t, keys, must(baklava.ReadSigned[baklava.Revoke](part("revoke"), algs))(t))
			thing(baklava.KindRevoke, r.Message(), r.Sigs())
			again = must(g.WithRevoke(r))(t)
		case "revoked":
			r := signAgain(t, keys, listAgain(t, sent))
			thing(baklava.KindRevoked, r.Message(), r.Sigs())
			again = must(r.Bytes())(t)
		case "root":
			r := signAgain(t, keys, must(baklava.ParseSigned[baklava.Trust](sent, algs))(t))
			thing(baklava.KindRoot, r.Message(), r.Sigs())
			again = must(r.Bytes())(t)
		default:
			t.Fatalf("%s: no such check: %s", s.Name, s.Check)
		}
		if !bytes.Equal(again, sent) {
			t.Errorf("%s: made differently", s.Name)
		}
		if s.Signed != nil && !sameJSON(t, things, s.Signed) {
			t.Errorf("%s: signs something else", s.Name)
		}
		made++
	}
	t.Logf("%d made again", made)
	if made < 75 {
		t.Errorf("only %d", made)
	}
}

// listAgain reads a revoked list of any size: one is larger than Parse takes.
func listAgain(t testing.TB, sent []byte) *baklava.Signed[baklava.RevokedList] {
	t.Helper()
	var v any
	d := json.NewDecoder(bytes.NewReader(sent))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return must(baklava.ReadSigned[baklava.RevokedList](whole(t, v), baklava.Algs()))(t)
}

// whole turns encoding/json's numbers into this package's.
func whole(t testing.TB, v any) any {
	t.Helper()
	switch v := v.(type) {
	case json.Number:
		return must(v.Int64())(t)
	case []any:
		for i := range v {
			v[i] = whole(t, v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = whole(t, v[k])
		}
	}
	return v
}

// Every byte of every good sample, one at a time, but for the two long ones.
func TestAChangedByteIsRefused(t *testing.T) {
	su, _, all := readSamples(t)
	for i, s := range all {
		if s.Expect != "ok" || s.Check == "json" || s.Signed == nil {
			continue
		}
		t.Run(s.Name, func(t *testing.T) {
			t.Parallel()
			sent := s.sent(t)
			for n := range sent {
				bad := slices.Clone(sent)
				// Another bit each time, so that all are tried.
				bad[n] ^= 1 << ((n + i) % 7)
				if _, err := run(t, su, s, bad); baklava.CodeOf(err) == "" {
					t.Fatalf("at %d: %s", n, ending(err))
				}
			}
		})
	}
}

func FuzzNothingPanics(f *testing.F) {
	su, _, all := readSamples(f)
	for _, s := range all {
		if s.Signed != nil || s.Check == "json" {
			f.Add(s.sent(f))
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, err := baklava.Parse(b); err == nil {
			if again, err := baklava.Write(v); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("read, and written differently: %q", b)
			}
		}
		for _, check := range []string{"action", "grant", "token", "revoke", "revoked", "root"} {
			_, _ = run(t, su, sample{Name: "noise", Check: check}, b)
		}
		text := baklava.Prefix + base64.RawURLEncoding.EncodeToString(b)
		_, _ = run(t, su, sample{Name: "noise", Check: "token"}, []byte(text))
	})
}
