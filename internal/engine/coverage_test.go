package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// memSink 把引擎的输出收进内存。
type memSink struct {
	mu   sync.Mutex
	logs []string
}

func (m *memSink) Log(format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = append(m.logs, fmt.Sprintf(format, args...))
}
func (m *memSink) Verbose(string, ...any)                 {}
func (m *memSink) CrawlProgress(int, int, string, string) {}
func (m *memSink) ScanProgress(scanner.Event)             {}
func (m *memSink) Finding(*model.Finding, int)            {}
func (m *memSink) joined() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.logs, "\n")
}
func (m *memSink) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.logs)
}

// notifySink 在 memSink 之上实现可选的 CapNotifier。
// 不关心撞顶通知的 Sink (命令行、别的测试) 就是裸的 memSink, 必须照常工作。
type notifySink struct {
	memSink
	capMu sync.Mutex
	caps  []string
}

func (n *notifySink) CapHit(kind string) {
	n.capMu.Lock()
	defer n.capMu.Unlock()
	n.caps = append(n.caps, kind)
}
func (n *notifySink) capsCopy() []string {
	n.capMu.Lock()
	defer n.capMu.Unlock()
	return append([]string(nil), n.caps...)
}

func farm(t *testing.T, n int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, `<a href="/s%c/index">p</a>`, 'a'+i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawled(t *testing.T, srv *httptest.Server, maxPages, maxRequests int) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxPages = maxPages
	if maxRequests > 0 {
		cfg.MaxRequests = maxRequests
	}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return cfg, cw, cli
}

func fastWatch(t *testing.T) {
	t.Helper()
	old := watchInterval
	watchInterval = 20 * time.Millisecond
	t.Cleanup(func() { watchInterval = old })
}

// 页数撞顶后, 覆盖留档要记下少抓了多少; 没撞顶时返回 nil (命令行 JSON 报告保持原样)。
func TestCollectCoverage(t *testing.T) {
	capped := farm(t, 26)
	cfg, cw, cli := crawled(t, capped, 5, 0)
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.PagesCapped == 0 {
		t.Fatalf("页数撞顶了, 覆盖留档却没记: %+v", cov)
	}
	if cov.BudgetExhausted {
		t.Error("预算远没用完, 不该标记耗尽")
	}

	roomy := farm(t, 4)
	cfg2, cw2, cli2 := crawled(t, roomy, 500, 0)
	if cov2 := collectCoverage(cfg2, cw2, cli2, 0, nil); cov2 != nil {
		t.Errorf("没被截断时应当返回 nil, 让 JSON 报告不多出 coverage 字段: %+v", cov2)
	}
}

// 预算耗尽要能从留档里看出来。
func TestCollectCoverageBudgetExhausted(t *testing.T) {
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if !cov.BudgetExhausted {
		t.Errorf("预算 6 个请求早就用完了, 留档却没标记: sent=%d %+v", cli.Sent(), cov)
	}
}

// 通配符展开后超出主机数上限的主机数, 原样进留档。
func TestCollectCoverageHostsDropped(t *testing.T) {
	srv := farm(t, 3)
	cfg, cw, cli := crawled(t, srv, 500, 0)
	if cov := collectCoverage(cfg, cw, cli, 12, nil); cov.HostsDropped != 12 || !cov.Any() {
		t.Errorf("整个没扫的主机数没进留档: %+v", cov)
	}
}

// 扫描进行中撞顶, 要立刻说一句并通知, 而且每种只说一次。
func TestWatchCapsSpeaksOnceAndNotifies(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	sink := &notifySink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		watchCaps(ctx, done, nil, cfg, cw, cli, sink)
		close(finished)
	}()

	deadline := time.After(3 * time.Second)
	for len(sink.capsCopy()) == 0 {
		select {
		case <-deadline:
			t.Fatal("页数早已撞顶, 3 秒内没收到通知")
		case <-time.After(10 * time.Millisecond):
		}
	}
	time.Sleep(150 * time.Millisecond) // 多跑几轮, 确认不重复
	if got := sink.capsCopy(); len(got) != 1 || got[0] != CapPages {
		t.Errorf("应当只通知一次页数撞顶, 实际 %v", got)
	}
	if n := strings.Count(sink.joined(), "page limit reached"); n != 1 {
		t.Errorf("同一提示应当只说一次, 实际 %d 次:\n%s", n, sink.joined())
	}
	if !strings.Contains(sink.joined(), "max pages") {
		t.Errorf("提示要点名该调哪个参数:\n%s", sink.joined())
	}

	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("扫描结束后监视协程没有退出, 会泄漏")
	}
}

// 不关心撞顶通知的 Sink 照常工作: 日志里仍有提示, 只是没有结构化通知。
func TestWatchCapsWorksWithPlainSink(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	sink := &memSink{}
	var asSink Sink = sink
	if _, ok := asSink.(CapNotifier); ok {
		t.Fatal("测试前提不成立: memSink 不该实现 CapNotifier")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)

	if got := sink.joined(); !strings.Contains(got, "page limit reached") {
		t.Errorf("没有 CapNotifier 时日志里也要有提示:\n%s", got)
	}
}

// 没撞任何上限时监视协程一句话都不该说。
func TestWatchCapsSilentWhenNothingCapped(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 4)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(150 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)
	if sink.count() != 0 || len(sink.capsCopy()) != 0 {
		t.Errorf("没撞顶却说话了: logs=%q caps=%v", sink.joined(), sink.capsCopy())
	}
}

// 预算耗尽要说, 而且要点破"无回显"不等于没有反射 —— 这是使用者最容易读错的地方。
func TestWatchCapsBudgetWarning(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)

	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)

	found := false
	for _, k := range sink.capsCopy() {
		if k == CapBudget {
			found = true
		}
	}
	if !found {
		t.Fatalf("预算用尽却没通知: %v", sink.capsCopy())
	}
	if !strings.Contains(sink.joined(), "no reflection") {
		t.Errorf("预算耗尽的提示要点明进度里的「无回显」不可信:\n%s", sink.joined())
	}
}

// 抓取结束之后不该再宣布页数撞顶: 结尾汇总已经说过, 而且"之后发现的新地址不再抓取"
// 这句话在抓取已经结束时是错的。预算耗尽则要继续盯。
func TestWatchCapsStopsAnnouncingPagesAfterCrawl(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	crawlDone := make(chan struct{})
	close(crawlDone) // 抓取早就结束了
	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, crawlDone, cfg, cw, cli, sink)

	if sink.count() != 0 || len(sink.capsCopy()) != 0 {
		t.Errorf("抓取已结束, 不该再宣布页数撞顶: logs=%q caps=%v", sink.joined(), sink.capsCopy())
	}
}

func TestWatchCapsStillWatchesBudgetAfterCrawl(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)

	crawlDone := make(chan struct{})
	close(crawlDone)
	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, crawlDone, cfg, cw, cli, sink)

	if got := sink.capsCopy(); len(got) != 1 || got[0] != CapBudget {
		t.Errorf("抓取结束后预算耗尽仍要通知, 实际 %v", got)
	}
}

func TestHostCapNamesWording(t *testing.T) {
	mk := func(n int) []crawler.HostCap {
		var hs []crawler.HostCap
		for i := 0; i < n; i++ {
			hs = append(hs, crawler.HostCap{Host: fmt.Sprintf("h%d.example.com", i), Dropped: 10 - i})
		}
		return hs
	}
	if got := hostCapNames(mk(2)); got != "h0.example.com, h1.example.com" {
		t.Errorf("两个主机不该带\"等\": %q", got)
	}
	got := hostCapNames(mk(5))
	if !strings.HasPrefix(got, "h0.example.com, h1.example.com, h2.example.com and others, 5 hosts in total") ||
		strings.Contains(got, ", and others") {
		t.Errorf("超过三个主机时措辞不对: %q", got)
	}
}
