package baklava

// Sections 9 and 10: the app's part, and checking everything in one place.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Ahead is how many seconds `from` may be ahead of the verifier's clock.
// `until` gets nothing.
const Ahead = 60

// Rules is what an app is specified by, but for its terms and bodies (section
// 9). A [Verifier] takes them once, when it is made.
type Rules struct {
	Name string
	// Algs are the kinds of key it takes. Any other refuses whatever names it.
	Algs []Alg
	// Types has each action type by name. Any other is refused.
	Types map[string]Lasts
	// ListBytes is the most bytes a revoked list may have.
	ListBytes int
	// ListAge is the greatest age, in seconds, of the newest revoked list. Past
	// it, or with no list yet, everything is refused. nil asks for no list.
	ListAge *int64
}

// Lasts says whether an action type is used once or stands, and the most
// seconds between its `from` and `until`. Made by [Once] or [Standing]; one
// that was not lets nothing through.
type Lasts struct {
	once bool
	most int64
}

// Once is for a type whose actions are used once.
func Once(seconds int64) Lasts { return Lasts{true, seconds} }

// Standing is for a type whose actions stand.
func Standing(seconds int64) Lasts { return Lasts{false, seconds} }

// App is the app's part. T is one layer's terms, read; A is what is asked for:
// an action's body, read, or what an endpoint that takes tokens was called for.
//
// It reads the terms of one layer and judges one layer at a time. That every
// layer must allow is not up to it.
type App[T, A any] interface {
	Rules() Rules

	// Terms reads the terms of one layer. Whatever is not taken with [Take] is
	// a term this app does not know, and refuses the grant: so a term cannot be
	// overlooked. Nor can an error of Take.
	Terms(t *Terms) (T, error)

	// Ask reads the body of an action, whose type is one of the rules'. Its
	// signatures and times are good by now; no layer has been judged.
	//
	// Nobody can tell what the app leaves unread in it, so say no to a field
	// that is not known.
	Ask(action Action) (A, error)

	// Judge gives an error unless this one layer allows it. Terms only limit:
	// nothing in one layer can make up for another. What a missing term means
	// is the app's, and the same in every layer.
	//
	// What was spent so far is not for here: a limit that counts is reserved
	// under every layer's id, before acting.
	Judge(layer OneLayer[T], ask A) error
}

// Terms are the terms of one layer, which keep track of what the app has read.
type Terms struct {
	all   map[string]any
	known map[string]bool
	err   error
}

// Take reads the term `name`, which the app knows. there is false if this layer
// lacks it. If read gives false it is not written as the app says, and what the
// app cannot read it must refuse. That goes for what is inside it too: only the
// names of the terms themselves are kept track of.
//
// [AsText], [AsWhole] and [AsTexts] read the usual ones.
func Take[V any](t *Terms, name string, read func(any) (V, bool)) (term V, there bool, err error) {
	var none V
	t.known[name] = true
	raw, there := t.all[name]
	if !there {
		return none, false, nil
	}
	term, ok := read(raw)
	if !ok {
		err = refuse(UnknownTerm, "%s is not written as it must be", name)
		if t.err == nil {
			t.err = err
		}
		return none, true, err
	}
	return term, true, nil
}

// AsText reads text.
func AsText(v any) (string, bool) { s, ok := v.(string); return s, ok }

// AsWhole reads a whole number, 0 or more.
func AsWhole(v any) (int64, bool) { n, ok := v.(int64); return n, ok && n >= 0 }

// AsTexts reads a list of text.
func AsTexts(v any) ([]string, bool) {
	list, ok := v.([]any)
	out := make([]string, len(list))
	for i, item := range list {
		s, isText := item.(string)
		out[i], ok = s, ok && isText
	}
	return out, ok
}

func readTerms[T, A any](app App[T, A], all map[string]any) (T, error) {
	var none T
	t := &Terms{all: all, known: map[string]bool{}}
	read, err := app.Terms(t)
	if t.err != nil {
		return none, t.err
	}
	if err != nil {
		var refusal *Refusal
		if errors.As(err, &refusal) {
			return none, err
		}
		return none, &AppSaysNo{err}
	}
	for name := range all {
		if !t.known[name] {
			return none, refuse(UnknownTerm, "no such term: %s", printable(name))
		}
	}
	return read, nil
}

// OneLayer is one layer of a grant that was checked.
type OneLayer[T any] struct {
	// ID is what an app counts under: no holder can choose it.
	ID          ID
	Holder      *Signer
	From, Until int64
	Terms       T
}

// Stack is every layer of a grant whose signatures, times and terms are good.
//
// By itself this is NOT permission: a grant is no secret, and nobody has shown
// yet that they hold it.
type Stack[T any] struct {
	org, app string
	layers   []OneLayer[T]
}

// Org is the organization's name.
func (s *Stack[T]) Org() string { return s.org }

// App is the app's name.
func (s *Stack[T]) App() string { return s.app }

// Layers gives the organization's layer first. An app that counts, counts under
// each.
func (s *Stack[T]) Layers() []OneLayer[T] { return slices.Clone(s.layers) }

// First is the one layer the organization signed itself. A name an app must be
// able to rely on is read from here.
func (s *Stack[T]) First() OneLayer[T] { return s.layers[0] }

// Last is the layer whose holder acts.
func (s *Stack[T]) Last() OneLayer[T] { return s.layers[len(s.layers)-1] }

// Carried is a token that was checked against Ask: whoever sent it may do that,
// and nothing else. Only this package can fill one: nil, or one made elsewhere,
// panics when it is asked anything.
//
// If the app counts (section 9), it has yet to reserve under each layer.
type Carried[T, A any] struct{ in *carriedIn[T, A] }

type carriedIn[T, A any] struct {
	stack *Stack[T]
	ask   A
}

// Stack gives every layer it stands on.
func (c *Carried[T, A]) Stack() *Stack[T] { return c.in.stack }

// Ask is what the endpoint was called for.
func (c *Carried[T, A]) Ask() A { return c.in.ask }

// Allowed is an action that may be done: its signatures, times and place are
// good, every layer allows it, and if it is used once, that is recorded. Only
// this package can fill one: nil, or one made elsewhere, panics when it is
// asked anything.
//
// If the app counts (section 9), it has yet to reserve under each layer.
type Allowed[T, A any] struct{ in *passed[T, A] }

type passed[T, A any] struct {
	stack    *Stack[T]
	action   Action
	ask      A
	signedID ID
	signedBy []*PublicKey
}

// Stack gives every layer it stands on.
func (a *Allowed[T, A]) Stack() *Stack[T] { return a.in.stack }

// Action gives the action itself. It is not to be changed.
func (a *Allowed[T, A]) Action() Action { return a.in.action }

// Ask is the body, as the app read it.
func (a *Allowed[T, A]) Ask() A { return a.in.ask }

// SignedID is the id of what was signed: the same content always has the same
// one. Not the action's own `id` field, which its signer chose.
func (a *Allowed[T, A]) SignedID() ID { return a.in.signedID }

// SignedBy gives the keys that signed the action.
func (a *Allowed[T, A]) SignedBy() []*PublicKey { return slices.Clone(a.in.signedBy) }

// Checked is an action that was checked in full. One of the two is there.
type Checked[T, A any] struct {
	// Standing may be done, now, and again as long as it still passes this
	// check. Check it anew each time: its grant may have been revoked, or the
	// organization's keys changed.
	Standing *Allowed[T, A]
	// Once may be done after it is recorded.
	Once *Unrecorded[T, A]
}

// Unrecorded is an action used once that passed every check but the last:
// whether it was used before. It can be looked at, and it is not permission.
type Unrecorded[T, A any] struct{ in *passed[T, A] }

// Stack gives every layer it stands on.
func (u *Unrecorded[T, A]) Stack() *Stack[T] { return u.in.stack }

// Action gives the action itself. It is not to be changed.
func (u *Unrecorded[T, A]) Action() Action { return u.in.action }

// Ask is the body, as the app read it.
func (u *Unrecorded[T, A]) Ask() A { return u.in.ask }

// Record records it, and only then hands out the permission. Do this soon after
// the check, which was for the time given then; now is the time now.
//
// A refusal is already_used, or that it has ended since it was checked. Any
// other error is the store's: it is not known then whether it was recorded, and
// it is not permission either.
func (u *Unrecorded[T, A]) Record(ctx context.Context, now time.Time, used Used) (*Allowed[T, A], error) {
	action := u.in.action
	// Past it, a record of an earlier use may be gone already.
	if err := checkTimes("the action", action.From, action.Until, now.Unix()); err != nil {
		return nil, err
	}
	for _, l := range u.in.stack.layers {
		if err := checkTimes("a layer", l.From, l.Until, now.Unix()); err != nil {
			return nil, err
		}
	}
	recorded, err := used.Record(ctx, Use{
		Org: u.in.stack.org, App: u.in.stack.app, ID: action.ID, KeepUntil: action.Until + Ahead,
	})
	if err != nil {
		return nil, fmt.Errorf("the action could not be recorded: %w", err)
	}
	switch recorded {
	case New:
		return &Allowed[T, A]{u.in}, nil
	case Known:
		return nil, refuse(AlreadyUsed, "this action was used before")
	}
	return nil, errors.New("the action could not be recorded: neither New nor Known")
}

// Use is what is recorded of an action used once.
type Use struct {
	Org, App string
	// ID is the action's `id` field.
	ID Nonce
	// KeepUntil is when it may be forgotten.
	KeepUntil int64
}

// Used is where a verifier records the actions it has used.
type Used interface {
	// Record records it, unless it is there already, in ONE step: of two calls
	// at once for the same Org, App and ID, one gets [New]. Return only when it
	// would survive a crash.
	Record(ctx context.Context, use Use) (Recorded, error)
}

// Recorded is what [Used] found.
type Recorded int

const (
	// New: it was not there, and is now.
	New Recorded = iota + 1
	// Known: it was there.
	Known
)

// Verifier checks what comes in, for one organization and one app, under the
// names this verifier answers to.
//
// It keeps nothing: the caller gives the time and what it knows to be revoked,
// and makes a new one when the organization's keys change.
type Verifier[T, A any] struct {
	app   App[T, A]
	rules Rules
	trust Trust
	names []string
}

// NewVerifier takes the verifier's own name, and those of groups it is in.
func NewVerifier[T, A any](app App[T, A], trust *Trust, names ...string) (*Verifier[T, A], error) {
	rules := app.Rules()
	rules.Algs, rules.Types = slices.Clone(rules.Algs), maps.Clone(rules.Types)
	for t := range rules.Types {
		if !IsName(t) {
			return nil, refuse(Malformed, "an action type has a name")
		}
	}
	if !IsName(rules.Name) {
		return nil, refuse(Malformed, "an app has a name")
	}
	if most := rules.ListAge; most != nil {
		if *most < 0 {
			return nil, refuse(Malformed, "a list's age is 0 or more")
		}
		rules.ListAge = new(*most)
	}
	if len(names) == 0 || !every(names, IsName) {
		return nil, refuse(Malformed, "a verifier has a name")
	}
	if trust == nil {
		return nil, refuse(Malformed, "a verifier has a trust record")
	}
	for _, k := range slices.Concat(trust.grants.Keys(), trust.changes.Keys()) {
		if !slices.Contains(rules.Algs, k.alg) {
			return nil, refuse(UnknownAlg, "the trust record has a kind of key this app does not take")
		}
	}
	return &Verifier[T, A]{app, rules, *trust, slices.Clone(names)}, nil
}

func every[E any](all []E, is func(E) bool) bool {
	return !slices.ContainsFunc(all, func(e E) bool { return !is(e) })
}

// Trust is the record it goes by: a copy.
func (v *Verifier[T, A]) Trust() *Trust {
	trust := v.trust
	return &trust
}

// Action checks { "action", "grant" }, for an endpoint that takes actions.
func (v *Verifier[T, A]) Action(b []byte, now time.Time, revoked *Revoked) (*Checked[T, A], error) {
	message, err := Parse(b)
	if err != nil {
		return nil, err
	}
	f := readFields(message, "message", "action", "grant")
	if f.err != nil {
		return nil, f.err
	}
	grant, err := readGrant(f.m["grant"], v.rules.Algs)
	if err != nil {
		return nil, err
	}
	signed, err := readSigned[Action](f.m["action"], v.rules.Algs)
	if err != nil {
		return nil, err
	}
	stack, err := v.stack(grant, now, revoked)
	if err != nil {
		return nil, err
	}

	action, last := signed.content, grant.Last()
	if last.Proof != Sign {
		return nil, refuse(WrongProof, "this grant is for a token, not for actions")
	}
	if action.Grant != grant.ID() {
		return nil, refuse(BadSignature, "the action was signed under another grant")
	}
	if !slices.Contains(v.names, action.At) {
		return nil, refuse(WrongPlace, "the action is for another place")
	}
	lasts, known := v.rules.Types[action.Type]
	if !known {
		return nil, refuse(UnknownType, "no such type: %s", printable(action.Type))
	}
	if err := checkTimes("the action", action.From, action.Until, now.Unix()); err != nil {
		return nil, err
	}
	if action.Until-action.From > lasts.most {
		return nil, refuse(LastsTooLong, "it may last %d seconds at most", lasts.most)
	}
	signedBy, err := last.Holder.Check(signed.message, signed.sigs)
	if err != nil {
		return nil, err
	}

	// A copy: an app may well take out what it has read.
	body, err := normal(action.Body)
	if err != nil {
		return nil, err
	}
	asked := action
	asked.Body = body.(map[string]any)
	ask, err := v.app.Ask(asked)
	if err != nil {
		return nil, &AppSaysNo{err}
	}
	if err := v.judge(stack, ask); err != nil {
		return nil, err
	}
	in := &passed[T, A]{stack, action, ask, signed.ID(), signedBy}
	if lasts.once {
		return &Checked[T, A]{Once: &Unrecorded[T, A]{in}}, nil
	}
	return &Checked[T, A]{Standing: &Allowed[T, A]{in}}, nil
}

// Token checks a token against what the endpoint was called for. Only for an
// endpoint that takes tokens: whoever sees one can use it.
//
// What it gives allows ask, and nothing else.
func (v *Verifier[T, A]) Token(text string, ask A, now time.Time, revoked *Revoked) (*Carried[T, A], error) {
	// This also checks that its secret is the last holder's.
	t, err := ParseToken(text, v.rules.Algs)
	if err != nil {
		return nil, err
	}
	stack, err := v.stack(t.grant, now, revoked)
	if err != nil {
		return nil, err
	}
	if err := v.judge(stack, ask); err != nil {
		return nil, err
	}
	return &Carried[T, A]{&carriedIn[T, A]{stack, ask}}, nil
}

// Grant checks a grant by itself, to show what it says or whether it is still
// good. It proves nothing about whoever sent it.
func (v *Verifier[T, A]) Grant(b []byte, now time.Time, revoked *Revoked) (*Stack[T], error) {
	grant, err := ParseGrant(b, v.rules.Algs)
	if err != nil {
		return nil, err
	}
	return v.stack(grant, now, revoked)
}

// Revoke takes { "grant", "revoke" }: one layer, taken back by someone who may.
// It changes revoked only if it gives no error.
func (v *Verifier[T, A]) Revoke(b []byte, revoked *Revoked) error {
	if err := v.checkOrg(revoked.Org); err != nil {
		return err
	}
	message, err := Parse(b)
	if err != nil {
		return err
	}
	f := readFields(message, "message", "grant", "revoke")
	if f.err != nil {
		return f.err
	}
	grant, err := readGrant(f.m["grant"], v.rules.Algs)
	if err != nil {
		return err
	}
	revoke, err := readSigned[Revoke](f.m["revoke"], v.rules.Algs)
	if err != nil {
		return err
	}
	if err := v.checkForUs(grant); err != nil {
		return err
	}
	if err := v.checkOrg(revoke.content.Org); err != nil {
		return err
	}
	if err := grant.CheckSignatures(v.trust.grants); err != nil {
		return err
	}
	at := grant.position(revoke.content.ID)
	if at < 0 {
		return refuse(Malformed, "the layer it takes back is not in the grant beside it")
	}
	// The organization, whoever stands under the layer, or its holder.
	may := []*Signer{v.trust.grants}
	until := grant.steps[at].layer.Until
	for _, s := range grant.steps[:at+1] {
		may = append(may, s.layer.Holder)
		until = min(until, s.layer.Until)
	}
	why := refuse(BadSignature, "signed by someone who may not")
	for _, signer := range may {
		_, err := signer.Check(revoke.message, revoke.sigs)
		if err == nil {
			revoked.add(revoke.content.ID, until)
			return nil
		}
		if CodeOf(err) == NotEnough {
			why = err
		}
	}
	return why
}

// RevokedList takes the organization's own revoked list. It changes revoked
// only if it gives no error.
func (v *Verifier[T, A]) RevokedList(b []byte, now time.Time, revoked *Revoked) error {
	if err := v.checkOrg(revoked.Org); err != nil {
		return err
	}
	value, err := parseUpTo(b, v.rules.ListBytes)
	if err != nil {
		return err
	}
	list, err := readSigned[RevokedList](value, v.rules.Algs)
	if err != nil {
		return err
	}
	if err := v.checkOrg(list.content.Org); err != nil {
		return err
	}
	if list.content.From-Ahead > now.Unix() {
		return refuse(NotYet, "the list is dated in the future")
	}
	if _, err := v.trust.grants.Check(list.message, list.sigs); err != nil {
		return err
	}
	return revoked.takeList(list.content)
}

// Change checks the next trust record. Keep what this gives where it survives a
// restart, then make a new verifier with it: grants that do not satisfy the new
// keys stop at once.
func (v *Verifier[T, A]) Change(b []byte) (*Trust, error) {
	next, err := ParseSigned[Trust](b, v.rules.Algs)
	if err != nil {
		return nil, err
	}
	return v.trust.takeNext(next)
}

func (v *Verifier[T, A]) checkOrg(org string) error {
	if org != v.trust.org {
		return refuse(WrongOrg, "it is another organization's")
	}
	return nil
}

func (v *Verifier[T, A]) checkForUs(grant *Grant) error {
	if err := v.checkOrg(grant.org); err != nil {
		return err
	}
	if grant.app != v.rules.Name {
		return refuse(WrongApp, "the grant is for another app")
	}
	return nil
}

// stack is steps 2 and 3 of section 10.
func (v *Verifier[T, A]) stack(grant *Grant, at time.Time, revoked *Revoked) (*Stack[T], error) {
	now := at.Unix()
	if most := v.rules.ListAge; most != nil && (revoked.Seq == 0 || now-revoked.From > *most) {
		return nil, refuse(ListTooOld, "no word on what is revoked for too long")
	}
	if err := v.checkOrg(revoked.Org); err != nil {
		return nil, err
	}
	if err := v.checkForUs(grant); err != nil {
		return nil, err
	}
	if err := grant.CheckSignatures(v.trust.grants); err != nil {
		return nil, err
	}
	out := &Stack[T]{org: grant.org, app: grant.app}
	for _, s := range grant.steps {
		id, layer := s.message.ID(), s.layer
		if key := layer.carried(); key != nil && (v.trust.grants.names(key) || v.trust.changes.names(key)) {
			return nil, refuse(WrongProof, madeForOne)
		}
		if err := checkTimes("a layer", layer.From, layer.Until, now); err != nil {
			return nil, err
		}
		if _, gone := revoked.IDs[id]; gone {
			return nil, refuse(IsRevoked, "layer %s was taken back", id)
		}
		terms, err := readTerms(v.app, layer.Terms)
		if err != nil {
			return nil, err
		}
		out.layers = append(out.layers, OneLayer[T]{id, layer.Holder, layer.From, layer.Until, terms})
	}
	return out, nil
}

// judge is step 5: every layer must allow it.
func (v *Verifier[T, A]) judge(stack *Stack[T], ask A) error {
	for _, layer := range stack.layers {
		if err := v.app.Judge(layer, ask); err != nil {
			return &AppSaysNo{err}
		}
	}
	return nil
}

func checkTimes(what string, from, until, now int64) error {
	if from-Ahead > now {
		return refuse(NotYet, "%s has not started", what)
	}
	if now >= until {
		return refuse(Expired, "%s has ended", what)
	}
	return nil
}
