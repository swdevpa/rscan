package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

func crawlTestapp(t *testing.T, tune func(*config.Config)) *Crawler {
	t.Helper()
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	tune(cfg)
	if err := cfg.Compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	return c
}

// A read-only scan must not turn the POST comment form into injection points:
// probing it would store a comment on the target.
func TestReadOnlyDropsWritePoints(t *testing.T) {
	c := crawlTestapp(t, func(cfg *config.Config) { cfg.ReadOnly = true })

	gets := 0
	for _, p := range c.Points() {
		if m := p.Base.Method; m != "" && m != http.MethodGet && m != http.MethodHead {
			t.Errorf("read-only scan kept a %s injection point: %s %s", m, p.Base.URL, p.Name)
		}
		if p.Location == model.LocQuery {
			gets++
		}
	}
	if gets == 0 {
		t.Fatal("read-only must not remove GET query points")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.ReadOnlySkipped == 0 {
		t.Fatalf("the skipped POST form must be counted so the report can say so: %+v", d)
	}
}

// A header the user pinned (a program-mandated User-Agent or custom header)
// must never be an injection point: the probe would replace its value.
func TestPinnedHeadersAreNotInjectionPoints(t *testing.T) {
	c := crawlTestapp(t, func(cfg *config.Config) {
		cfg.TestHeaders = true
		cfg.UserAgent = "bugbounty-researcher"
		cfg.Headers = map[string]string{"x-forwarded-for": "203.0.113.7"}
	})

	seen := map[string]bool{}
	for _, p := range c.Points() {
		if p.Location == model.LocHeader {
			seen[p.Name] = true
		}
	}
	if seen["User-Agent"] || seen["X-Forwarded-For"] {
		t.Errorf("pinned headers were used as injection points: %v", seen)
	}
	if !seen["Referer"] {
		t.Errorf("unpinned headers must still be tested: %v", seen)
	}
}

// Without a custom User-Agent the default one is not pinned.
func TestDefaultUserAgentIsNotPinned(t *testing.T) {
	cfg := config.Default()
	if cfg.PinnedHeader("User-Agent") {
		t.Fatal("the built-in User-Agent must stay testable")
	}
	cfg.UserAgent = "custom"
	if !cfg.PinnedHeader("user-agent") {
		t.Fatal("a custom User-Agent must be pinned, case-insensitively")
	}
}
