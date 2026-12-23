package baklava_test

// Making things, signing outside the package, recording, and an app that is
// careless: rust/tests/making.rs and properties.rs, in Go.

import (
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
	"time"

	baklava "github.com/stakwork/baklava/go"
)

func key(t testing.TB, label string) *baklava.SecretKey { return testKey(t, baklava.Ed25519, label) }

func holder(k *baklava.SecretKey) *baklava.Signer { return baklava.Single(k.Public()) }

func plainLayer(nonce byte, holder *baklava.Signer, pass int) baklava.Layer {
	l := baklava.Layer{
		From: 1_798_000_000, Until: 1_798_600_000, Holder: holder, Proof: baklava.Sign, Pass: pass,
	}
	for i := range l.Nonce {
		l.Nonce[i] = nonce
	}
	return l
}

func carriedLayer(nonce byte, k *baklava.SecretKey, pass int) baklava.Layer {
	l := plainLayer(nonce, holder(k), pass)
	l.Proof = baklava.Carry
	return l
}

func newTrust(t testing.TB) *baklava.Trust {
	return must(baklava.FirstTrust("acme", holder(key(t, "org")), holder(key(t, "offline"))))(t)
}

func newVerifier(t testing.TB) *baklava.Verifier[demoTerms, int64] {
	return must(baklava.NewVerifier(newDemo(), newTrust(t), "node-1"))(t)
}

// first is signed by the organization's one key.
func first(t testing.TB, l baklava.Layer) *baklava.Grant {
	t.Helper()
	g := must(baklava.FirstLayer("acme", "demo", l))(t)
	g.Add(key(t, "org").Sign(g.Message()))
	return g
}

func newAction(g *baklava.Grant, kind string) baklava.Action {
	return baklava.Action{
		Grant: g.ID(), At: "node-1", Type: kind, ID: baklava.Nonce{7},
		From: now - 10, Until: now + 600, Body: map[string]any{"sats": 5},
	}
}

func signed[T baklava.Content[T]](t testing.TB, content T, by ...*baklava.SecretKey) *baklava.Signed[T] {
	t.Helper()
	s := must(baklava.NewSigned(content))(t)
	for _, k := range by {
		s.Add(k.Sign(s.Message()))
	}
	return s
}

type shopTerms struct {
	levels, servers []string
	sats            int64
}

type shop struct{}

func (shop) Rules() baklava.Rules {
	return baklava.Rules{
		Name: "strut-run", Algs: baklava.Algs(), ListBytes: baklava.MaxBytes,
		Types: map[string]baklava.Lasts{"run": baklava.Once(3_600)},
	}
}

func (shop) Terms(t *baklava.Terms) (out shopTerms, err error) {
	// What Take finds wrong refuses the grant, even if an app forgets to look.
	out.levels, _, _ = baklava.Take(t, "levels", baklava.AsTexts)
	out.servers, _, _ = baklava.Take(t, "servers", baklava.AsTexts)
	out.sats, _, _ = baklava.Take(t, "sats", baklava.AsWhole)
	return out, nil
}

func (shop) Ask(a baklava.Action) (int64, error) {
	input, _ := a.Body["input"].(map[string]any)
	sats, ok := baklava.AsWhole(input["sats"])
	if !ok || a.Body["workflow"] != "pay-invoice" {
		return 0, errors.New("not a run")
	}
	return sats, nil
}

func (shop) Judge(l baklava.OneLayer[shopTerms], sats int64) error {
	if sats > l.Terms.sats || !strings.Contains(strings.Join(l.Terms.servers, " "), "node-1") {
		return errors.New("no")
	}
	return nil
}

// The example Node made and signed.
func TestThePaymentExampleIsAccepted(t *testing.T) {
	var example struct {
		Trust json.RawMessage `json:"trust"`
		Sent  map[string]map[string]any
		IDs   struct {
			Layer, Action baklava.ID
		} `json:"ids"`
		OnePerson any `json:"one_person"`
	}
	b := must(os.ReadFile("../examples/payment.json"))(t)
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if err := d.Decode(&example); err != nil {
		t.Fatal(err)
	}
	v := must(baklava.NewVerifier(shop{}, must(baklava.ParseTrust(example.Trust))(t), "node-1"))(t)
	check := func() (*baklava.Checked[shopTerms, int64], error) {
		sent := map[string]any{
			"action": whole(t, example.Sent["action"]), "grant": whole(t, example.Sent["grant"]),
		}
		return v.Action(must(baklava.Write(sent))(t), at(now), baklava.NewRevoked("acme"))
	}
	checked := must(check())(t)
	allowed := must(checked.Once.Record(context.Background(), at(now), &book{}))(t)
	if allowed.Ask() != 120_000 || allowed.SignedID() != example.IDs.Action ||
		allowed.Stack().Last().ID != example.IDs.Layer || len(allowed.SignedBy()) != 2 {
		t.Errorf("allowed %v by %v", allowed.Ask(), allowed.SignedBy())
	}
	example.Sent["action"]["sigs"] = example.OnePerson
	_, err := check()
	wantCode(t, err, baklava.NotEnough)
}

// A chip gives r and s, and now and then the upper s.
func TestASignatureMadeOutside(t *testing.T) {
	g := first(t, plainLayer(1, holder(key(t, "a")), 0))
	message := signed(t, newAction(g, "pay")).Message()
	orders := map[baklava.Alg]string{
		baklava.P256:      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
		baklava.Secp256k1: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
	}
	for alg, order := range orders {
		chip := testKey(t, alg, "chip")
		low := chip.Sign(message).Bytes()
		n, _ := new(big.Int).SetString(order, 16)
		high := append([]byte{}, low...)
		new(big.Int).Sub(n, new(big.Int).SetBytes(low[32:])).FillBytes(high[32:])
		if !chip.Public().Verifies(message.Bytes(), low) || chip.Public().Verifies(message.Bytes(), high) {
			t.Errorf("%s: only the lower s is good", alg)
		}
		for _, raw := range [][]byte{low, high} {
			taken := must(baklava.SigFromOutside(chip.Public(), message, raw))(t)
			if string(taken.Bytes()) != string(low) || taken.By() != chip.Public().Hex() {
				t.Errorf("%s: not made right", alg)
			}
		}
		der := must(asn1.Marshal(struct{ R, S *big.Int }{
			new(big.Int).SetBytes(low[:32]), new(big.Int).SetBytes(low[32:]),
		}))(t)
		for _, raw := range [][]byte{der, make([]byte, 64), nil} {
			_, err := baklava.SigFromOutside(chip.Public(), message, raw)
			wantCode(t, err, baklava.BadSignature)
		}
		_, err := baklava.SigFromOutside(testKey(t, alg, "stranger").Public(), message, low)
		wantCode(t, err, baklava.BadSignature)
	}
	card := key(t, "card")
	must(baklava.SigFromOutside(card.Public(), message, card.Sign(message).Bytes()))(t)
}

func TestNothingIsMadeThatAVerifierWouldRefuseToRead(t *testing.T) {
	a := holder(key(t, "a"))
	build := func(change func(*baklava.Layer)) error {
		l := plainLayer(1, a, 3)
		change(&l)
		_, err := baklava.FirstLayer("acme", "demo", l)
		return err
	}
	term := func(name string, v any) func(*baklava.Layer) {
		return func(l *baklava.Layer) { l.Terms = map[string]any{name: v} }
	}
	if err := build(func(*baklava.Layer) {}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*baklava.Layer){
		"ends as it starts":   func(l *baklava.Layer) { l.Until = l.From },
		"ends too late":       func(l *baklava.Layer) { l.Until = baklava.MaxInt + 1 },
		"starts before 1970":  func(l *baklava.Layer) { l.From = -1 },
		"passes on too often": func(l *baklava.Layer) { l.Pass = 16 },
		"passes on less":      func(l *baklava.Layer) { l.Pass = -1 },
		"nobody holds it":     func(l *baklava.Layer) { l.Holder = nil },
		"an empty signer":     func(l *baklava.Layer) { l.Holder = &baklava.Signer{} },
		"a term with a space": term("a b", 1),
		"a null":              term("a", nil),
		"a fraction":          term("a", 1.5),
		"too large":           term("a", uint64(1<<63)),
		"not UTF-8":           term("a", "\xff"),
		"no nonce":            func(l *baklava.Layer) { l.Nonce = baklava.Nonce{} },
	} {
		t.Run(name, func(t *testing.T) { wantCode(t, build(change), baklava.Malformed) })
	}
	group := must(baklava.Group(1, a))(t)
	wantCode(t, build(func(l *baklava.Layer) { l.Holder, l.Proof = group, baklava.Carry }), baklava.WrongProof)

	// 16 deep in all, the message and the grant counted.
	nested := func(deep int) (v any) {
		for v = 1; deep > 0; deep-- {
			v = []any{v}
		}
		return v
	}
	deep := plainLayer(1, a, 0)
	deep.Terms = map[string]any{"a": nested(11)}
	g := first(t, deep)
	must(baklava.Parse(must(g.WithAction(signed(t, newAction(g, "pay"))))(t)))(t)
	wantCode(t, build(term("a", nested(12))), baklava.Malformed)

	for _, names := range [][2]string{{"Acme", "demo"}, {"acme", ""}} {
		_, err := baklava.FirstLayer(names[0], names[1], plainLayer(1, a, 0))
		wantCode(t, err, baklava.Malformed)
	}
	_, err := baklava.FirstTrust("Acme", a, a)
	wantCode(t, err, baklava.Malformed)
	_, err = baklava.FirstTrust("acme", a, nil)
	wantCode(t, err, baklava.Malformed)

	bad := newAction(g, "Pay")
	_, err = baklava.NewSigned(bad)
	wantCode(t, err, baklava.Malformed)
	bad.Type, bad.Until = "pay", bad.From
	_, err = baklava.NewSigned(bad)
	wantCode(t, err, baklava.Malformed)
	long := newAction(g, "pay")
	long.Body = map[string]any{"note": strings.Repeat("a", baklava.MaxBytes)}
	_, err = baklava.NewSigned(long)
	wantCode(t, err, baklava.Malformed)
	// What can be made can be sent.
	long.Body = map[string]any{"a": nested(14)}
	_, err = baklava.NewSigned(long)
	wantCode(t, err, baklava.Malformed)
	long.Body = map[string]any{"a": nested(13)}
	must(g.WithAction(signed(t, long)))(t)
	long.ID = baklava.Nonce{}
	_, err = baklava.NewSigned(long)
	wantCode(t, err, baklava.Malformed)
}

// Section 8: a carried key is made for its one layer.
func TestACarriedKeyIsNotOneTheGrantNamesAlready(t *testing.T) {
	g := first(t, plainLayer(1, holder(key(t, "a")), 3))
	for _, label := range []string{"a", "org"} {
		_, err := g.PassOn(carriedLayer(2, key(t, label), 1))
		wantCode(t, err, baklava.WrongProof)
	}
	must(g.PassOn(carriedLayer(2, key(t, "fresh"), 1)))(t)
	// Nor the organization's own, in the layer it signs.
	_, err := baklava.NewToken(first(t, carriedLayer(1, key(t, "org"), 1)), key(t, "org"))
	wantCode(t, err, baklava.WrongProof)
}

func TestATokenIsPassedOnAndShowsNoSecret(t *testing.T) {
	g := first(t, carriedLayer(1, key(t, "a"), 1))
	_, err := baklava.NewToken(g, key(t, "b"))
	wantCode(t, err, baklava.BadSignature)
	token := must(baklava.NewToken(g, key(t, "a")))(t)
	next := must(token.PassOn(carriedLayer(2, key(t, "b"), 0), key(t, "b")))(t)
	_, err = token.PassOn(carriedLayer(2, key(t, "b"), 0), key(t, "c"))
	wantCode(t, err, baklava.BadSignature)
	_, err = token.PassOn(plainLayer(3, holder(key(t, "c")), 0), key(t, "c"))
	wantCode(t, err, baklava.WrongProof)

	text := must(next.Text())(t)
	carried := must(newVerifier(t).Token(text, 5, at(now), baklava.NewRevoked("acme")))(t)
	if len(carried.Stack().Layers()) != 2 || carried.Ask() != 5 || token.Grant().ID() != g.ID() {
		t.Error("the one passed on has two layers, and the first is as it was")
	}
	_, err = newVerifier(t).Token(text, 5, at(now+99_999_999), baklava.NewRevoked("acme"))
	wantCode(t, err, baklava.Expired)
	secret := key(t, "b")
	shown := err.Error()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		shown += fmt.Sprintf(verb+verb+verb+verb+verb, next, *next, secret, *secret, struct{ k baklava.SecretKey }{*secret})
	}
	raw := fmt.Sprint(new(big.Int).SetBytes([]byte(secret.ExposeHex())[:4]).Bytes())
	if strings.Contains(shown, secret.ExposeHex()[:8]) || strings.Contains(shown, strings.Trim(raw, "[]")) {
		t.Errorf("it shows the secret: %s", shown)
	}
}

func TestAnActionUsedOnceIsRecordedBeforeItIsAllowed(t *testing.T) {
	a, b, c := key(t, "a"), key(t, "b"), key(t, "c")
	g := first(t, plainLayer(1, must(baklava.Group(2, holder(a), holder(b), holder(c)))(t), 0))
	v, used := newVerifier(t), &book{}
	pay := func(by ...*baklava.SecretKey) error {
		sent := must(g.WithAction(signed(t, newAction(g, "pay"), by...)))(t)
		checked, err := v.Action(sent, at(now), baklava.NewRevoked("acme"))
		if err != nil {
			return err
		}
		if checked.Standing != nil {
			t.Fatal("a payment does not stand")
		}
		_, err = checked.Once.Record(context.Background(), at(now), used)
		return err
	}
	// Too few, twice over: the id is still free.
	wantCode(t, pay(a), baklava.NotEnough)
	wantCode(t, pay(a), baklava.NotEnough)
	if err := pay(a, b); err != nil {
		t.Fatal(err)
	}
	// The same one, by others.
	wantCode(t, pay(b, c), baklava.AlreadyUsed)
}

type store func(baklava.Use) (baklava.Recorded, error)

func (s store) Record(_ context.Context, u baklava.Use) (baklava.Recorded, error) { return s(u) }

func TestARecordThatFailsAllowsNothing(t *testing.T) {
	g := first(t, plainLayer(1, holder(key(t, "a")), 0))
	action := newAction(g, "pay")
	sent := must(g.WithAction(signed(t, action, key(t, "a"))))(t)
	once := must(newVerifier(t).Action(sent, at(now), baklava.NewRevoked("acme")))(t).Once
	full := errors.New("the disk is full")
	var asked baklava.Use
	for _, s := range []store{
		func(u baklava.Use) (baklava.Recorded, error) { asked = u; return baklava.New, full },
		func(baklava.Use) (baklava.Recorded, error) { return 0, nil },
	} {
		allowed, err := once.Record(context.Background(), at(now), s)
		if allowed != nil || err == nil || baklava.CodeOf(err) != "" {
			t.Errorf("got %v, %v", allowed, err)
		}
	}
	// `until`, and the 60 seconds a clock may be off.
	if want := (baklava.Use{Org: "acme", App: "demo", ID: action.ID, KeepUntil: now + 660}); asked != want {
		t.Errorf("recorded %v", asked)
	}
	// By then the store may have forgotten that it was used.
	_, err := once.Record(context.Background(), at(action.Until), &book{})
	wantCode(t, err, baklava.Expired)
	must(once.Record(context.Background(), at(action.Until-1), &book{}))(t)

	// The layer ends before the action does.
	short := plainLayer(1, holder(key(t, "a")), 0)
	short.Until = now + 600
	g = first(t, short)
	action = newAction(g, "pay")
	action.Until = now + 6_000
	sent = must(g.WithAction(signed(t, action, key(t, "a"))))(t)
	once = must(newVerifier(t).Action(sent, at(now), baklava.NewRevoked("acme")))(t).Once
	_, err = once.Record(context.Background(), at(now+600), &book{})
	wantCode(t, err, baklava.Expired)
	must(once.Record(context.Background(), at(now+599), &book{}))(t)
}

// greedy takes out what it reads, to see whether anything is left.
type greedy struct{ demo }

func (greedy) Ask(a baklava.Action) (int64, error) {
	sats, _ := baklava.AsWhole(a.Body["sats"])
	delete(a.Body, "sats")
	if len(a.Body) > 0 {
		return 0, errors.New("a field nobody knows")
	}
	return sats, nil
}

func TestWhatIsAllowedIsWhatWasSigned(t *testing.T) {
	g := first(t, plainLayer(1, holder(key(t, "a")), 0))
	sent := must(g.WithAction(signed(t, newAction(g, "publish"), key(t, "a"))))(t)
	trust := newTrust(t)
	v := must(baklava.NewVerifier(&greedy{*newDemo()}, trust, "node-1"))(t)
	allowed := must(v.Action(sent, at(now), baklava.NewRevoked("acme")))(t).Standing
	if allowed.Ask() != 5 || signed(t, allowed.Action()).ID() != allowed.SignedID() {
		t.Errorf("got %v", allowed.Action())
	}
	// Nor can its keys be changed under it.
	other := must(baklava.FirstTrust("acme", holder(key(t, "x")), holder(key(t, "y"))))(t)
	*trust, *v.Trust() = *other, *other
	must(v.Action(sent, at(now), baklava.NewRevoked("acme")))(t)
}

// Else another's revoked layers would pass as good.
func TestWhatAnotherOrganizationRevokedIsRefused(t *testing.T) {
	v, other := newVerifier(t), baklava.NewRevoked("other")
	g := first(t, plainLayer(1, holder(key(t, "erin")), 0))
	_, err := v.Grant(must(g.Bytes())(t), at(now), other)
	wantCode(t, err, baklava.WrongOrg)
	revoke := signed(t, baklava.Revoke{Org: "acme", ID: g.ID()}, key(t, "org"))
	wantCode(t, v.Revoke(must(g.WithRevoke(revoke))(t), other), baklava.WrongOrg)
	list := signed(t, baklava.RevokedList{Org: "acme", Seq: 1, From: now}, key(t, "org"))
	wantCode(t, v.RevokedList(must(list.Bytes())(t), at(now), other), baklava.WrongOrg)
	if !reflect.DeepEqual(other, baklava.NewRevoked("other")) {
		t.Error("a refused one changes nothing")
	}
}

func TestWhatStandsMayBeCheckedAgainUntilItIsTakenBack(t *testing.T) {
	g := first(t, plainLayer(1, holder(key(t, "a")), 0))
	sent := must(g.WithAction(signed(t, newAction(g, "publish"), key(t, "a"))))(t)
	v, revoked := newVerifier(t), baklava.NewRevoked("acme")
	for i := range int64(3) {
		checked := must(v.Action(sent, at(now+i), revoked))(t)
		if checked.Standing == nil || checked.Once != nil {
			t.Fatal("it stands")
		}
	}
	revoke := signed(t, baklava.Revoke{Org: "acme", ID: g.ID()}, key(t, "a"))
	if err := v.Revoke(must(g.WithRevoke(revoke))(t), revoked); err != nil {
		t.Fatal(err)
	}
	// As it would be read back from a disk.
	var kept baklava.Revoked
	if err := json.Unmarshal(must(json.Marshal(revoked))(t), &kept); err != nil {
		t.Fatal(err)
	}
	_, err := v.Action(sent, at(now), &kept)
	wantCode(t, err, baklava.IsRevoked)
}

func TestWhatIsRevokedStaysSoUntilItEndsByItself(t *testing.T) {
	v, revoked := newVerifier(t), baklava.NewRevoked("acme")
	take := func(seq, from int64, ids map[baklava.ID]int64) error {
		list := signed(t, baklava.RevokedList{Org: "acme", Seq: seq, From: from, IDs: ids}, key(t, "org"))
		return v.RevokedList(must(list.Bytes())(t), at(now), revoked)
	}
	one, two, three := baklava.ID{1}, baklava.ID{2}, baklava.ID{3}
	if err := take(5, 100, map[baklava.ID]int64{one: now + 5, two: now + 50}); err != nil {
		t.Fatal(err)
	}
	// Leaves one out, and says the other ends sooner.
	if err := take(6, 90, map[baklava.ID]int64{two: now + 1}); err != nil {
		t.Fatal(err)
	}
	want := &baklava.Revoked{Org: "acme", Seq: 6, From: 100, IDs: map[baklava.ID]int64{one: now + 5, two: now + 50}}
	wantCode(t, take(5, 200, map[baklava.ID]int64{three: now + 5}), baklava.ListTooOld)
	revoked.Forget(at(now + 4))
	if !reflect.DeepEqual(revoked, want) {
		t.Errorf("got %v", revoked)
	}
	revoked.Forget(at(now + 5))
	if len(revoked.IDs) != 1 || revoked.IDs[two] != now+50 {
		t.Errorf("got %v", revoked)
	}
}

func TestAChangeOfKeysStepByStep(t *testing.T) {
	v := newVerifier(t)
	org, offline := key(t, "new org"), key(t, "new offline")
	change := must(v.Trust().Next(holder(org), holder(offline)))(t)
	for _, k := range []*baklava.SecretKey{key(t, "offline"), org} {
		change.Add(k.Sign(change.Message()))
		_, err := v.Change(must(change.Bytes())(t))
		wantCode(t, err, baklava.NotEnough)
	}
	change.Add(offline.Sign(change.Message()))
	trust := must(v.Change(must(change.Bytes())(t)))(t)
	if trust.Seq() != 2 || trust.ID() != change.ID() {
		t.Errorf("got %d %v", trust.Seq(), trust.ID())
	}
	trust = must(baklava.ParseTrust(must(trust.Bytes())(t)))(t)

	old := must(first(t, plainLayer(1, holder(key(t, "a")), 0)).Bytes())(t)
	must(v.Grant(old, at(now), baklava.NewRevoked("acme")))(t)
	v = must(baklava.NewVerifier(newDemo(), trust, "node-1"))(t)
	_, err := v.Grant(old, at(now), baklava.NewRevoked("acme"))
	wantCode(t, err, baklava.BadSignature)
	// The same change does not fit a second time.
	_, err = v.Change(must(change.Bytes())(t))
	wantCode(t, err, baklava.BadSignature)
}

// careless takes one term, and forgets the rest.
type careless struct {
	demo
	judged int
}

func (*careless) Terms(t *baklava.Terms) (out demoTerms, err error) {
	sats, there, _ := baklava.Take(t, "sats", baklava.AsWhole)
	if there {
		out.sats = &sats
	}
	return out, nil
}

func (c *careless) Judge(l baklava.OneLayer[demoTerms], _ int64) error {
	c.judged++
	if l.Terms.sats == nil {
		return errors.New("no sats")
	}
	return nil
}

func TestATermAnAppForgetsIsRefusedAndEveryLayerIsJudged(t *testing.T) {
	app := &careless{demo: *newDemo()}
	v := must(baklava.NewVerifier(app, newTrust(t), "node-1"))(t)
	check := func(terms map[string]any) error {
		app.judged = 0
		one, two := carriedLayer(1, key(t, "a"), 1), carriedLayer(2, key(t, "b"), 0)
		one.Terms, two.Terms = map[string]any{"sats": 1}, terms
		token := must(must(baklava.NewToken(first(t, one), key(t, "a")))(t).PassOn(two, key(t, "b")))(t)
		_, err := v.Token(must(token.Text())(t), 0, at(now), baklava.NewRevoked("acme"))
		return err
	}
	if err := check(map[string]any{"sats": 2}); err != nil || app.judged != 2 {
		t.Errorf("got %v after %d", err, app.judged)
	}
	var no *baklava.AppSaysNo
	if err := check(nil); !errors.As(err, &no) || app.judged != 2 {
		t.Errorf("got %v after %d", err, app.judged)
	}
	for _, terms := range []map[string]any{{"sats": 2, "days": 3}, {"sats": "2"}, {"sats": -2}} {
		wantCode(t, check(terms), baklava.UnknownTerm)
		if app.judged != 0 {
			t.Error("it was judged")
		}
	}
}

func TestAVerifierIsSetUpRightOrNotAtAll(t *testing.T) {
	make := func(change func(*demo), names ...string) error {
		d := newDemo()
		change(d)
		_, err := baklava.NewVerifier(d, newTrust(t), names...)
		return err
	}
	same := func(*demo) {}
	wantCode(t, make(same), baklava.Malformed)
	wantCode(t, make(same, "Node"), baklava.Malformed)
	wantCode(t, make(func(d *demo) { d.listAge = new(int64(-1)) }, "node-1"), baklava.Malformed)
	wantCode(t, make(func(d *demo) { d.types["Pay"] = baklava.Once(1) }, "node-1"), baklava.Malformed)
	wantCode(t, make(func(d *demo) { d.algs = []baklava.Alg{baklava.P256} }, "node-1"), baklava.UnknownAlg)
	_, err := baklava.NewVerifier(newDemo(), nil, "node-1")
	wantCode(t, err, baklava.Malformed)

	// A type nobody said how long it lasts.
	d := newDemo()
	d.types["pay"] = baklava.Lasts{}
	v := must(baklava.NewVerifier(d, newTrust(t), "node-1"))(t)
	g := first(t, plainLayer(1, holder(key(t, "a")), 0))
	_, err = v.Action(must(g.WithAction(signed(t, newAction(g, "pay"), key(t, "a"))))(t), at(now), baklava.NewRevoked("acme"))
	wantCode(t, err, baklava.LastsTooLong)
	// An age of 0 is a real one, and asks for a list.
	strict := newDemo()
	strict.listAge = new(int64(0))
	_, err = must(baklava.NewVerifier(strict, newTrust(t), "node-1"))(t).
		Grant(must(g.Bytes())(t), at(now), baklava.NewRevoked("acme"))
	wantCode(t, err, baklava.ListTooOld)
	// A clock nobody set.
	_, err = v.Grant(must(g.Bytes())(t), time.Time{}, baklava.NewRevoked("acme"))
	wantCode(t, err, baklava.NotYet)
}

func TestASignerNobodyMadeIsNotSatisfied(t *testing.T) {
	message := signed(t, newAction(first(t, plainLayer(1, holder(key(t, "a")), 0)), "pay")).Message()
	_, err := new(baklava.Signer).Check(message, nil)
	wantCode(t, err, baklava.NotEnough)
}

func TestAFreshKeySignsAndNoncesDiffer(t *testing.T) {
	message := newTrustMessage(t)
	for _, alg := range baklava.Algs() {
		k := must(baklava.GenerateKey(alg))(t)
		again := must(baklava.ParsePublicKey(alg, k.Public().Hex()))(t)
		if !again.Verifies(message.Bytes(), k.Sign(message).Bytes()) || !again.Equal(k.Public()) {
			t.Errorf("%s: a fresh key does not sign", alg)
		}
	}
	_, err := baklava.GenerateKey("p521")
	wantCode(t, err, baklava.UnknownAlg)
	if baklava.NewNonce() == baklava.NewNonce() {
		t.Error("twice the same")
	}
}

func newTrustMessage(t testing.TB) baklava.Message {
	return must(newTrust(t).Next(holder(key(t, "x")), holder(key(t, "y"))))(t).Message()
}

func TestSignaturesHoldAndBreak(t *testing.T) {
	message, other := newTrustMessage(t), signed(t, baklava.Revoke{Org: "acme"}).Message()
	one := func(seed [32]byte, bit uint16) bool {
		for _, alg := range baklava.Algs() {
			k, err := baklava.NewSecretKey(alg, seed[:])
			if err != nil {
				continue // Past the group order.
			}
			sig := k.Sign(message).Bytes()
			bad := append([]byte{}, sig...)
			bad[bit%512/8] ^= 1 << (bit % 8)
			if string(sig) != string(k.Sign(message).Bytes()) || !k.Public().Verifies(message.Bytes(), sig) ||
				k.Public().Verifies(message.Bytes(), bad) || k.Public().Verifies(other.Bytes(), sig) {
				return false
			}
		}
		return true
	}
	if err := quick.Check(one, &quick.Config{MaxCount: 300}); err != nil {
		t.Error(err)
	}
}

// Any number of any group, for every choice of who signs.
func TestThresholdsHoldForEveryChoiceOfMembers(t *testing.T) {
	var keys []*baklava.SecretKey
	var ones []*baklava.Signer
	for i := range 6 {
		keys = append(keys, testKey(t, baklava.Algs()[i%3], fmt.Sprintf("member %d", i)))
		ones = append(ones, holder(keys[i]))
	}
	thing := signed(t, baklava.Revoke{Org: "acme"})
	var every [64][]baklava.Sig
	for chosen := range every {
		s := signed(t, thing.Content())
		for i, k := range keys {
			if chosen>>i&1 == 1 {
				s.Add(k.Sign(s.Message()))
			}
		}
		every[chosen] = s.Sigs()
	}
	check := func(s *baklava.Signer, chosen int, want baklava.Code) {
		t.Helper()
		by, err := s.Check(thing.Message(), every[chosen])
		if baklava.CodeOf(err) != want || err == nil && (want != "" || len(by) != bits.OnesCount(uint(chosen))) {
			t.Fatalf("%v by %06b: %v, want %q", s, chosen, err, want)
		}
	}
	for n := 1; n <= 6; n++ {
		for _, need := range []int{0, n + 1, -1} {
			if _, err := baklava.Group(need, ones[:n]...); err == nil {
				t.Errorf("%d of %d was made", need, n)
			}
		}
		for need := 1; need <= n; need++ {
			group := must(baklava.Group(need, ones[:n]...))(t)
			for chosen := range 64 {
				want := baklava.NotEnough
				if chosen>>n != 0 {
					want = baklava.BadSignature
				} else if bits.OnesCount(uint(chosen)) >= need {
					want = ""
				}
				check(group, chosen, want)
			}
		}
	}
	// Two groups of two and one of two, each with every need there is.
	for needs := range 2 * 2 * 2 * 3 {
		inner, need := []int{needs&1 + 1, needs>>1&1 + 1, needs>>2&1 + 1}, needs>>3+1
		var of []*baklava.Signer
		for i, n := range inner {
			of = append(of, must(baklava.Group(n, ones[2*i:2*i+2]...))(t))
		}
		group := must(baklava.Group(need, of...))(t)
		for chosen := range 64 {
			met := 0
			for i, n := range inner {
				if bits.OnesCount(uint(chosen>>(2*i)&3)) >= n {
					met++
				}
			}
			want := baklava.NotEnough
			if met >= need {
				want = ""
			}
			check(group, chosen, want)
		}
	}
}

func TestPassOnlyFalls(t *testing.T) {
	for low := range 16 {
		g := must(baklava.FirstLayer("acme", "demo", plainLayer(1, holder(key(t, "a")), low)))(t)
		for high := range 17 {
			_, err := g.PassOn(plainLayer(2, holder(key(t, "b")), high))
			if (err == nil) != (high < low) {
				t.Errorf("%d on %d: %v", high, low, err)
			}
		}
	}
}

// encoding/json is more lenient than section 2 in each of these.
func TestJSONIsStrict(t *testing.T) {
	for _, bad := range []string{
		``, ` 1`, `1 `, "1\n", `1 2`, `[1 2]`, `[1,]`, `[,1]`, `{"a" 1}`, `{"a":1,}`, `{"a":1,"a":1}`, `{"b":1,"a":1}`,
		`{"A":1,"a":1,"A":2}`, `{"":1}`, `{"a b":1}`, `{"é":1}`, `null`, `[null]`, `1.0`, `1e2`, `1E2`, `-0`, `+1`, `01`,
		`0x1`, `0.5`, `9007199254740992`, `-9007199254740992`, `99999999999999999999`, `1e999`, `NaN`, `Infinity`, `"a`,
		`"\/"`, `"\u0061"`, `"\u001F"`, `"\u000a"`, `"\u007f"`, `"\ud800"`, `"\udc00\ud800"`, `"\ud83d\ude00"`, "\"\n\"",
		"\"\xff\"", "\"\xc0\x80\"", "\"\xed\xa0\x80\"", "\ufeff1", `'a'`, `{a:1}`, `// a` + "\n1", `/**/1`, `[`, `]`, `{`, `}`, `:`,
		`true `, `True`, `tru`, `{"a":1}}`, `[1]]`, `{1:1}`, `{"a":[}`,
	} {
		if v, err := baklava.Parse([]byte(bad)); baklava.CodeOf(err) != baklava.Malformed {
			t.Errorf("%q was read as %v (%v)", bad, v, err)
		}
	}
	for _, good := range []string{
		`0`, `-1`, `9007199254740991`, `-9007199254740991`, `true`, `false`, `""`, `[]`, `{}`, `{"A":1,"_":2,"a":3}`,
		"\"<>&\u2028\u2029\u007f\ufffd\ufeff\U0001F600é/\"", `"\"\\\b\f\n\r\t\u0000\u001f"`, `{"__proto__":{"a":[]}}`,
	} {
		v, err := baklava.Parse([]byte(good))
		if err != nil || string(must(baklava.Write(v))(t)) != good {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
	if _, err := baklava.Parse([]byte(`"` + strings.Repeat("a", baklava.MaxBytes-2) + `"`)); err != nil {
		t.Error(err)
	}
	if _, err := baklava.Parse([]byte(`"` + strings.Repeat("a", baklava.MaxBytes-1) + `"`)); err == nil {
		t.Error("over 64 KiB")
	}
	deep := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	must(baklava.Parse(deep(16)))(t)
	for _, n := range []int{17, 30_000} {
		_, err := baklava.Parse(deep(n))
		wantCode(t, err, baklava.Malformed)
	}
	noise := make([]byte, 300)
	for range 2_000 {
		_, _ = rand.Read(noise)
		if v, err := baklava.Parse(noise); err == nil {
			t.Errorf("%q was read as %v", noise, v)
		}
	}
}

// What a verifier has in its own config may be laid out for a person, and is
// as strict in everything else.
func TestATrustRecordMayBeWrittenByHand(t *testing.T) {
	b := must(newTrust(t).Bytes())(t)
	var pretty map[string]any
	if err := json.Unmarshal(b, &pretty); err != nil {
		t.Fatal(err)
	}
	trust := must(baklava.ParseTrust(must(json.MarshalIndent(pretty, "", "  "))(t)))(t)
	if trust.ID() != newTrust(t).ID() {
		t.Error("another record")
	}
	for _, bad := range []string{
		strings.Replace(string(b), `{`, `{"seq":1,`, 1), strings.Replace(string(b), `"seq":1`, `"seq":1.0`, 1), string(b) + "{}",
	} {
		_, err := baklava.ParseTrust([]byte(bad))
		wantCode(t, err, baklava.Malformed)
	}
}
