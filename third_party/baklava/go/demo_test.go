package baklava_test

// The app the samples are for, and what the tests make things with. What it all
// means is in samples/README.md; rust/tests/common is the same.

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	baklava "github.com/stakwork/baklava/go"
)

// now is the one of samples/setup.json.
const now = 1_798_000_200

func at(seconds int64) time.Time { return time.Unix(seconds, 0) }

type demo struct {
	algs    []baklava.Alg
	listAge *int64
	// server is this verifier's own name.
	server string
	list   int
	types  map[string]baklava.Lasts
}

type demoTerms struct {
	all     map[string]any
	sats    *int64
	servers []string
	limited bool
}

func newDemo() *demo {
	return &demo{
		algs: baklava.Algs(), server: "node-1", list: 70_000,
		types: map[string]baklava.Lasts{"pay": baklava.Once(86_400), "publish": baklava.Standing(31_536_000)},
	}
}

func (d *demo) Rules() baklava.Rules {
	return baklava.Rules{Name: "demo", Algs: d.algs, Types: d.types, ListBytes: d.list, ListAge: d.listAge}
}

func (d *demo) Terms(t *baklava.Terms) (out demoTerms, err error) {
	out.all = map[string]any{}
	who, there, err := baklava.Take(t, "who", baklava.AsText)
	if err != nil {
		return out, err
	} else if there {
		out.all["who"] = who
	}
	sats, there, err := baklava.Take(t, "sats", baklava.AsWhole)
	if err != nil {
		return out, err
	} else if there {
		out.all["sats"], out.sats = sats, &sats
	}
	if out.servers, out.limited, err = baklava.Take(t, "servers", baklava.AsTexts); out.limited {
		out.all["servers"] = out.servers
	}
	return out, err
}

func (d *demo) Ask(a baklava.Action) (int64, error) {
	if a.Type != "pay" {
		return 0, nil
	}
	sats, ok := baklava.AsWhole(a.Body["sats"])
	if !ok {
		return 0, errors.New("a payment has sats")
	}
	return sats, nil
}

func (d *demo) Judge(layer baklava.OneLayer[demoTerms], sats int64) error {
	if layer.Terms.sats != nil && sats > *layer.Terms.sats {
		return errors.New("more sats than this layer allows")
	}
	if layer.Terms.limited && !slices.Contains(layer.Terms.servers, d.server) {
		return errors.New("not on this server")
	}
	return nil
}

// book is what was used so far.
type book struct {
	seen map[baklava.Use]bool
	last *baklava.Use
}

func (b *book) Record(_ context.Context, use baklava.Use) (baklava.Recorded, error) {
	last := use
	b.last, use.KeepUntil = &last, 0
	if b.seen[use] {
		return baklava.Known, nil
	}
	if b.seen == nil {
		b.seen = map[baklava.Use]bool{}
	}
	b.seen[use] = true
	return baklava.New, nil
}

// testKey is made from public text, as the samples' are. Never use one for
// anything.
func testKey(t testing.TB, alg baklava.Alg, label string) *baklava.SecretKey {
	t.Helper()
	raw := sha256.Sum256([]byte("baklava test key: " + label))
	return must(baklava.NewSecretKey(alg, raw[:]))(t)
}

func must[V any](v V, err error) func(testing.TB) V {
	return func(t testing.TB) V {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantCode(t testing.TB, err error, code baklava.Code) {
	t.Helper()
	if err == nil || baklava.CodeOf(err) != code {
		t.Fatalf("got %v, want %q", err, code)
	}
}
