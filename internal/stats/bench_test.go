package stats

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkQuery times the dashboard's reads against a busy swarm:
// 500k calls over 30 days (~16.7k a day), 25 agents and 4 models, with
// 10 or 60 users, in runs of 20 calls. 60 users with every agent and
// model, uniformly at random, is the worst case for the rollups: nearly
// every call in an hour is its own (agent, user, provider, model) row,
// and a run's 20 calls are spread over as many agents and users.
//
//	go test ./internal/stats -run '^$' -bench Query -benchtime 20x
func BenchmarkQuery(b *testing.B) {
	for _, users := range []int{10, 60} {
		s, now := benchStore(b, 500_000, users)
		for _, q := range []struct {
			name   string
			window time.Duration
			bucket time.Duration
			filter Dims
			group  []Field
		}{
			{"total-24h", 24 * time.Hour, 0, Dims{}, nil},
			{"total-7d", 7 * 24 * time.Hour, 0, Dims{}, nil},
			{"total-30d", 30 * 24 * time.Hour, 0, Dims{}, nil},
			{"by-agent-30d", 30 * 24 * time.Hour, 0, Dims{}, []Field{Agent}},
			{"by-agent-user-provider-30d", 30 * 24 * time.Hour, 0, Dims{}, []Field{Agent, User, Provider}},
			{"one-agent-30d", 30 * 24 * time.Hour, 0, Dims{Agent: "agent-3"}, nil},
			{"hourly-chart-by-agent-24h", 24 * time.Hour, time.Hour, Dims{}, []Field{Agent}},
			{"daily-chart-by-agent-30d", 30 * 24 * time.Hour, 24 * time.Hour, Dims{}, []Field{Agent}},
		} {
			b.Run(fmt.Sprintf("users=%d/%s", users, q.name), func(b *testing.B) {
				var rows []Row
				for i := 0; i < b.N; i++ {
					var err error
					rows, err = s.Query(context.Background(), Query{
						Start: now.Add(-q.window), End: now, Bucket: q.bucket, Filter: q.filter, Group: q.group,
					})
					if err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(rows)), "rows")
			})
		}
		// The agent page's runs table and the user page (run_usage).
		for _, q := range []struct {
			name   string
			window time.Duration
			agent  string
			user   string
		}{
			{"agent-runs-24h", 24 * time.Hour, "agent-3", ""},
			{"agent-runs-30d", 30 * 24 * time.Hour, "agent-3", ""},
			{"user-runs-30d", 30 * 24 * time.Hour, "", "user-3"},
		} {
			b.Run(fmt.Sprintf("users=%d/%s", users, q.name), func(b *testing.B) {
				var rows []RunRow
				for i := 0; i < b.N; i++ {
					var err error
					rows, err = s.Runs(context.Background(), RunQuery{
						Start: now.Add(-q.window), End: now, Agent: q.agent, User: q.user,
					})
					if err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(rows)), "rows")
			})
		}
	}
}

func benchStore(b *testing.B, calls, users int) (*Store, time.Time) {
	b.Helper()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	c := &clock{t: now}
	s, err := open(filepath.Join(b.TempDir(), "stats.db"), c.now)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	if err := s.Backfill(context.Background(), fakeSource{}); err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	models := []string{"claude-sonnet", "gpt-5", "gemini-4", "kimi-k3"}
	span := 30 * 24 * time.Hour
	start := time.Now()
	for i := 0; i < calls; i++ {
		s.Record(Event{
			Time: now.Add(-span + span/time.Duration(calls)*time.Duration(i)),
			// Runs of 20 calls each.
			Run: fmt.Sprintf("run-%d", i/20),
			Dims: Dims{
				Agent:    fmt.Sprintf("agent-%d", rng.Intn(25)),
				User:     fmt.Sprintf("user-%d", rng.Intn(users)),
				Provider: "p",
				Model:    models[rng.Intn(len(models))],
			},
			Usage: Usage{Requests: 1, Cost: 0.01, PromptTokens: 1000, CompletionTokens: 100, TotalTokens: 1100},
		})
	}
	if err := s.Flush(); err != nil {
		b.Fatal(err)
	}
	var rowsN int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&rowsN)
	b.Logf("users=%d: %d calls rolled up into %d rows in %s", users, calls, rowsN, time.Since(start))
	return s, now
}
