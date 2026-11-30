package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 可调的固定上限 (crawler.CapOptions) 在引擎里的接线: 选项真的传到爬虫、默认时一字不差、
// 撞顶的文字点名选项并给出建议值、覆盖留档带着分账。

// capRecSite 起一个单页应用并记下每个请求: 入口脚本字面量引用 nChunks 个分包并声明 source map
// (与 deepChunkSite 同一形态, 只是多了请求记录)。
func capRecSite(t *testing.T, nChunks int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><script src="/static/app.js"></script></body></html>`)
		case r.URL.Path == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			var b strings.Builder
			for i := 0; i < nChunks; i++ {
				fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
			}
			b.WriteString("\n//# sourceMappingURL=app.js.map")
			fmt.Fprint(w, b.String())
		case strings.HasSuffix(r.URL.Path, ".map"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/x/y?z=1';"]}`)
		case strings.HasPrefix(r.URL.Path, "/static/"):
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var r=1;`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), hits...)
		sort.Strings(out)
		return out
	}
}

// capCrawl 对 srv 跑一遍抓取, 在 Run 之前按 caps 设置上限 (与引擎里同一个调用)。
func capCrawl(t *testing.T, srv *httptest.Server, caps *crawler.CapOptions) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxPages = 500
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if caps != nil {
		cw.SetCaps(*caps)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return cfg, cw, cli
}

func chunkHits(hits []string) (n int) {
	for _, h := range hits {
		if strings.Contains(h, "chunk-") {
			n++
		}
	}
	return
}

// 40 个分包 + source map = 41 个深挖需求, 默认每主机 30: 11 个轮不到, 调到 60 全部取回。
// 控制: 缺省 / 全填默认值 / 不设置, 三者的请求日志逐条一致。
func TestDeepPerHostOptionEndToEnd(t *testing.T) {
	logs := map[string][]string{}
	for name, caps := range map[string]*crawler.CapOptions{
		"不设置":  nil,
		"全缺省":  {},
		"填默认值": {DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300},
	} {
		srv, hits := capRecSite(t, 40)
		_, cw, _ := capCrawl(t, srv, caps)
		logs[name] = hits()
		if _, over, _, share := cw.DeepBudget(); over != 11 || share != 30 {
			t.Errorf("%s: 默认应有 11 个轮不到 (份额 30): over=%d share=%d", name, over, share)
		}
	}
	// 站点地址不同 (端口), 请求路径要逐条一致。
	for name, l := range logs {
		if !reflect.DeepEqual(l, logs["不设置"]) {
			t.Errorf("%s 的请求日志与不设置不同:\n%v\n%v", name, l, logs["不设置"])
		}
	}
	if n := chunkHits(logs["不设置"]); n != 30-1 { // 30 个名额里有一个给了 source map
		t.Errorf("默认应取回 29 个分包 + 1 个 source map, 实际分包请求 %d", n)
	}

	srv, hits := capRecSite(t, 40)
	_, cw, _ := capCrawl(t, srv, &crawler.CapOptions{DeepPerHost: 60})
	if used, over, _, share := cw.DeepBudget(); over != 0 || share != 60 || used != 41 {
		t.Errorf("调到 60 应全部取回: used=%d over=%d share=%d", used, over, share)
	}
	if n := chunkHits(hits()); n != 40 {
		t.Errorf("调到 60 应取回全部 40 个分包, 实际 %d", n)
	}
}

// 撞顶的文字点名选项并给建议值; 调到建议值之后同一个站点不再撞顶, 结尾汇总一个字都不说。
func TestDeepQuotaTextNamesTheOption(t *testing.T) {
	srv := deepChunkSite(t, 40) // 41 个需求, 默认每主机 30
	cfg, cw, cli := capCrawl(t, srv, nil)

	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	out := sink.joined()
	for _, want := range []string{"--deep-per-host", "share is 30", ">= 41", "--max-requests", "deep-fetch quota"} {
		if !strings.Contains(out, want) {
			t.Errorf("结尾汇总缺 %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "per-host share is fixed") {
		t.Errorf("份额现在能调, 不该再说它是固定的:\n%s", out)
	}
	if strings.Contains(out, "--deep-fetches") {
		t.Errorf("全局配额没撞顶, 不该让人去调它:\n%s", out)
	}

	// 覆盖留档带着分账, 建议值和日志一致。
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.CapAdvice == nil || cov.CapAdvice.Deep == nil {
		t.Fatalf("覆盖留档缺分账: %+v", cov)
	}
	d := cov.CapAdvice.Deep
	if d.NeedHost != 41 || d.OverHost != 11 || d.HostShare != 30 {
		t.Errorf("分账不对: %+v", d)
	}
	b, _ := json.Marshal(cov)
	if !strings.Contains(string(b), `"cap_advice"`) || !strings.Contains(string(b), `"need_host":41`) {
		t.Errorf("JSON 里要带 cap_advice.need_host: %s", b)
	}

	// 照建议调: 不再撞顶, 覆盖留档为 nil, 汇总沉默。
	cfg2, cw2, cli2 := capCrawl(t, srv, &crawler.CapOptions{DeepPerHost: d.NeedHost})
	if cov := collectCoverage(cfg2, cw2, cli2, 0, nil); cov != nil {
		t.Errorf("照建议值调整之后不该再撞顶: %+v", cov)
	}
	sink2 := &memSink{}
	reportCaps(cfg2, cw2, 0, sink2)
	if sink2.count() != 0 {
		t.Errorf("没撞顶却说话了:\n%s", sink2.joined())
	}
}

// 控制: 没撞顶的扫描, 覆盖留档的 JSON 里没有 cap_advice (没有 coverage 就不会有它)。
func TestCapAdviceAbsentWhenNothingBinds(t *testing.T) {
	srv := deepChunkSite(t, 10)
	cfg, cw, cli := capCrawl(t, srv, nil)
	if cw.CapAdvice() != nil {
		t.Error("没撞顶不该有分账")
	}
	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil {
		t.Errorf("没撞顶应返回 nil: %+v", cov)
	}
}

// 站点入口与通配符主机入口: 汇总点名 --sitemap-entries / --host-entries / --host-entries-total 并给数。
func TestWellKnownTextNamesTheOptions(t *testing.T) {
	target := wkCapsSite(t, 0, 620) // 620 条同一模板, 采纳上限 500
	host := wkCapsSite(t, 22, 0)    // 22 个目录, 每主机上限 15
	out := wkCapsReport(t, target, host)
	for _, want := range []string{"limit 500", "--sitemap-entries", ">= 620", "--host-entries", ">= 22", "at most 15 per host"} {
		if !strings.Contains(out, want) {
			t.Errorf("汇总缺 %q:\n%s", want, out)
		}
	}
	// 合计上限没撞 (22 < 300): 不该让人去调它。
	if strings.Contains(out, "--host-entries-total") {
		t.Errorf("合计上限没撞顶, 不该提它:\n%s", out)
	}
}

// 照建议调之后, 同样的站点不再被截断。
func TestWellKnownSuggestedValuesFixTheTruncation(t *testing.T) {
	target := wkCapsSite(t, 0, 620)
	host := wkCapsSite(t, 22, 0)
	run := func(caps crawler.CapOptions) string {
		cfg := config.Default()
		cfg.Targets = []string{target.URL + "/"}
		cfg.SeedURLs = []string{host.URL + "/"}
		cfg.MaxDepth = 0
		cfg.MaxPages = 3000
		cfg.RateLimit = 0
		cfg.Concurrency = 8
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		cw := crawler.New(cfg, httpx.New(cfg))
		cw.MaxPagesPerHost = 100 // 每主机页数的一半 (50) 不压住 22
		cw.SetCaps(caps)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := cw.Run(ctx); err != nil {
			t.Fatal(err)
		}
		sink := &memSink{}
		reportCaps(cfg, cw, 0, sink)
		return sink.joined()
	}
	if out := run(crawler.CapOptions{}); !strings.Contains(out, "robots.txt / sitemap") {
		t.Fatalf("前提不成立: 默认应当撞顶:\n%s", out)
	}
	if out := run(crawler.CapOptions{SitemapEntries: 620, HostEntries: 22}); strings.Contains(out, "robots.txt / sitemap") {
		t.Errorf("照建议值调整之后不该再说 robots/sitemap 被截断:\n%s", out)
	}
}

// Options.Caps 经 engine.Run 真的传到爬虫: 全流程跑一遍, 默认取不全, 调大取全。
// 全缺省 / 填默认值时日志里没有"Advanced limits"这一行 (默认扫描的输出一字不差)。
func TestEngineRunWiresCaps(t *testing.T) {
	count := func(caps crawler.CapOptions) (chunks int, log string) {
		srv, hits := capRecSite(t, 40)
		_, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{Caps: caps})
		return chunkHits(hits()), sink.joined()
	}
	n, log := count(crawler.CapOptions{})
	if n != 29 || strings.Contains(log, "Advanced limits") {
		t.Errorf("默认应取回 29 个分包且不提高级上限: n=%d\n%s", n, log)
	}
	if n, log := count(crawler.CapOptions{DeepPerHost: 30, SitemapEntries: 500}); n != 29 || strings.Contains(log, "Advanced limits") {
		t.Errorf("填默认值应与缺省一样: n=%d\n%s", n, log)
	}
	n, log = count(crawler.CapOptions{DeepPerHost: 60})
	if n != 40 {
		t.Errorf("DeepPerHost=60 应取回全部 40 个分包, 实际 %d", n)
	}
	if !strings.Contains(log, "Advanced limits") || !strings.Contains(log, "--deep-per-host 60") {
		t.Errorf("调了上限要在日志里说清楚:\n%s", log)
	}
	if strings.Contains(log, "deep-fetch quota") {
		t.Errorf("调大之后不该再撞深挖配额:\n%s", log)
	}
}
