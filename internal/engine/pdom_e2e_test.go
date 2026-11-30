package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// 引擎级的并行 DOM 端到端测试 (不起浏览器): 真实的爬虫 + 真实的扫描器 + 引擎里的启动 / 收尾代码
// (launchParallelDOM / scanDOMFinal, 和 Run 用的是同一份) + 进程内的假浏览器。
// 同一份最终目标清单分别交给默认流程 (ScanDOM) 和并行流程, 断言:
//   - 并行流程探测过的 (页面, 位置, 名字) 是默认流程的超集;
//   - 并行流程的发现是默认流程的超集;
//   - 并行流程真的在抓取期间做了提前检测 (否则这个测试什么也没验证)。
// 默认路径 (标志关闭) 的字节级不变由 dom.go / domsource.go 与基线 diff -q 为空保证, 见补丁说明。

type e2eVuln struct{ source, sink string }

// e2eBrowser 是假浏览器: 页面的数据流是一张表, 访问时按 URL 里实际带了什么污点产生 sink 事件。
type e2eBrowser struct {
	mu    sync.Mutex
	calls []e2eCall
	vulns map[string][]e2eVuln // 页面路径 -> 数据流
}

type e2eCall struct {
	kind, url, src string
	bg             bool
}

func (b *e2eBrowser) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (b *e2eBrowser) ConfirmURL(ctx context.Context, raw, token string) (bool, error) {
	return false, nil
}
func (b *e2eBrowser) Visit(ctx context.Context, raw, taint string) (verify.VisitResult, error) {
	return b.do(ctx, "visit", raw, verify.SourceTaints{})
}
func (b *e2eBrowser) VisitWithSources(ctx context.Context, raw, taint string, src verify.SourceTaints) (verify.VisitResult, error) {
	return b.do(ctx, "vws", raw, src)
}

func e2ePath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func (b *e2eBrowser) do(ctx context.Context, kind, raw string, src verify.SourceTaints) (verify.VisitResult, error) {
	select {
	case <-time.After(time.Millisecond):
	case <-ctx.Done():
		return verify.VisitResult{}, ctx.Err()
	}
	var srcs []string
	if src.Name != "" {
		srcs = append(srcs, "name")
	}
	if src.Message != "" {
		srcs = append(srcs, "message")
	}
	b.mu.Lock()
	b.calls = append(b.calls, e2eCall{kind, raw, strings.Join(srcs, ","), verify.IsBackground(ctx)})
	b.mu.Unlock()

	res := verify.VisitResult{URL: raw, Title: "ok", BodyLen: 1000}
	frag := ""
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		frag, raw = raw[i+1:], raw[:i]
	}
	pairs := map[string]string{}
	for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			pairs[k] = v
		}
	}
	var q url.Values
	if u, err := url.Parse(raw); err == nil {
		q = u.Query()
	}
	for _, v := range b.vulns[e2ePath(raw)] {
		var val string
		switch {
		case v.source == "location.hash":
			val = frag
		case strings.HasPrefix(v.source, "location.hash:?"):
			val = pairs[strings.TrimPrefix(v.source, "location.hash:?")]
		case strings.HasPrefix(v.source, "location.search:"):
			val = q.Get(strings.TrimPrefix(v.source, "location.search:"))
		case v.source == "window.name":
			val = src.Name
		}
		if val != "" {
			res.Hits = append(res.Hits, verify.Hit{Kind: "sink:" + v.sink, Value: val})
		}
	}
	return res, nil
}

// probed 把访问还原成 "页面|位置|名字" 的集合。
func (b *e2eBrowser) probed() map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]bool{}
	for _, c := range b.calls {
		page := e2ePath(c.url)
		if i := strings.IndexByte(c.url, '#'); i >= 0 {
			frag := c.url[i+1:]
			if strings.HasPrefix(frag, "?") {
				for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
					k, v, _ := strings.Cut(kv, "=")
					if k == v {
						out[page+"|hash|"] = true
					} else {
						out[page+"|hash|"+k] = true
					}
				}
			}
		}
		if u, err := url.Parse(c.url); err == nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					if strings.HasPrefix(v, "xq") {
						out[page+"|search|"+k] = true
					}
				}
			}
		}
		for _, s := range strings.Split(c.src, ",") {
			if s != "" {
				out[page+"|"+s+"|"] = true
			}
		}
	}
	return out
}

func (b *e2eBrowser) bgCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, c := range b.calls {
		if c.bg {
			n++
		}
	}
	return n
}

// e2eGov 是假的浏览器调度旋钮。
type e2eGov struct {
	mu       sync.Mutex
	lanes    []int
	prio     []bool
	released int
}

func (g *e2eGov) SetBackgroundLanes(n int) { g.mu.Lock(); g.lanes = append(g.lanes, n); g.mu.Unlock() }
func (g *e2eGov) SetOverlapLowPriority(on bool) {
	g.mu.Lock()
	g.prio = append(g.prio, on)
	g.mu.Unlock()
}
func (g *e2eGov) ReleaseBackgroundContext() { g.mu.Lock(); g.released++; g.mu.Unlock() }

// 生成一个有链接树、表单和共享脚本的站点, 页面响应带一点延迟让抓取持续一阵。
func newE2ESite(t *testing.T, n int) (*httptest.Server, map[string][]e2eVuln) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/js/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		var sb strings.Builder
		for j := 0; j < 8; j++ {
			fmt.Fprintf(&sb, "var v%d = getParameterByName('m_%c'); document.title = v%d;\n", j, 'a'+j, j)
		}
		sb.WriteString("var u = getParameterByName('redirect');\n")
		fmt.Fprint(w, sb.String())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "text/html")
		i := 0
		if r.URL.Path != "/" {
			if _, err := fmt.Sscanf(r.URL.Path, "/p%d", &i); err != nil || i < 0 || i >= n {
				http.NotFound(w, r)
				return
			}
		}
		fmt.Fprintf(w, `<html><head><title>p%d</title></head><body><script src="/js/g.js"></script>`, i)
		for _, c := range []int{2*i + 1, 2*i + 2, i + 5} {
			if c < n {
				fmt.Fprintf(w, `<a href="/p%d?s%d=1&common=1">c</a>`, c, i%3)
			}
		}
		if i%3 == 0 {
			fmt.Fprintf(w, `<form method="get" action="/p%d">`, (i*7+3)%n)
			for f := 0; f < 2+i%5; f++ {
				fmt.Fprintf(w, `<input name="f%d_%c">`, i, 'a'+f)
			}
			fmt.Fprint(w, `<input type="submit"></form>`)
		}
		fmt.Fprint(w, `</body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	vulns := map[string][]e2eVuln{}
	for i := 0; i < n; i++ {
		u := srv.URL + fmt.Sprintf("/p%d", i)
		if i == 0 {
			u = srv.URL + "/"
		}
		var vs []e2eVuln
		if i%4 == 0 {
			vs = append(vs, e2eVuln{"location.hash:?q", fmt.Sprintf("sq%d", i)})
		}
		if i%5 == 0 {
			vs = append(vs, e2eVuln{"location.hash:?m_c", fmt.Sprintf("sm%d", i)})
		}
		if i%6 == 0 {
			vs = append(vs, e2eVuln{"location.hash", fmt.Sprintf("sw%d", i)})
		}
		if i%7 == 0 {
			vs = append(vs, e2eVuln{"location.search:common", fmt.Sprintf("sc%d", i)})
		}
		if i%9 == 0 {
			vs = append(vs, e2eVuln{"location.hash:?redirect", fmt.Sprintf("sr%d", i)})
		}
		if i%11 == 0 {
			vs = append(vs, e2eVuln{"window.name", fmt.Sprintf("sn%d", i)})
		}
		vulns[u] = vs
	}
	return srv, vulns
}

func e2eConfig(srv *httptest.Server) *config.Config {
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.BrowserPool = 4
	cfg.MaxDepth = 12
	cfg.MaxPages = 2000
	cfg.MaxRequests = 100000
	cfg.TestPath = false
	cfg.EnableDOM = true
	cfg.Timeout = 5 * time.Second
	if err := cfg.Compile(); err != nil {
		panic(err)
	}
	return cfg
}

func tuples(fs []*model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s", f.Kind, e2ePath(f.TriggerURL), f.DOMSource, f.DOMSink, f.Confidence))
	}
	sort.Strings(out)
	return out
}

func TestParallelDOMEndToEndFakeBrowserIsSupersetOfDefault(t *testing.T) {
	srv, vulns := newE2ESite(t, 90)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// ---- 并行 DOM: 引擎里启动 / 收尾的同一份代码 ----
	cfg := e2eConfig(srv)
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	onBr := &e2eBrowser{vulns: vulns}
	sc := scanner.New(cfg, cli, onBr)
	sink := &logSink{}
	sc.Log = sink.Log
	gov := &e2eGov{}
	dom := launchParallelDOM(ctx, cfg, sc, cw, scanner.DOMStreamOptions{
		Pool: cfg.BrowserPool, Concurrency: cfg.Concurrency, CrawlUsesBrowser: true,
		Feed: cw.DOMFeedSince, Gov: gov, Logf: sink.Log, Verbosef: sink.Verbose,
		Tick: 5 * time.Millisecond, StopWait: 5 * time.Second,
		Gate: scanner.GateParams{Warmup: 15, Stable: 20}, // 小站点: 把闸门放低, 让提前检测真的发生
	}, sink)
	if dom == nil {
		t.Fatal("并行 DOM 应当启动")
	}
	// 开场白如实说明: 力求一致而非保证, 依赖浏览器状态的页面可能多报或漏报, 抓取可能略慢
	if len(sink.logs) == 0 {
		t.Fatal("应当有开场白")
	}
	start := sink.logs[0]
	for _, bad := range []string{"same coverage as the default", "coverage is unchanged", "superset"} {
		if strings.Contains(start, bad) {
			t.Errorf("开场白不该无条件承诺 %q: %s", bad, start)
		}
	}
	for _, must := range []string{"aims to", "extra or missed reports", "a little slower", "tested after the crawl"} {
		if !strings.Contains(start, must) {
			t.Errorf("开场白应当如实说明 %q: %s", must, start)
		}
	}
	func() {
		defer dom.Stop()
		if err := cw.Run(ctx); err != nil {
			t.Fatalf("crawl: %v", err)
		}
		dom.CrawlEnded()
		time.Sleep(20 * time.Millisecond)
		targets := scanner.BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
		dom.Quiesce()
		scanDOMFinal(ctx, sc, dom, targets, sink)
		st := dom.Stop()

		// ---- 默认流程: 同一份目标清单 ----
		offBr := &e2eBrowser{vulns: vulns}
		off := scanner.New(cfg, httpx.New(cfg), offBr)
		off.ScanDOM(ctx, targets)

		if len(off.Findings()) < 15 {
			t.Fatalf("夹具太弱: 默认流程只发现 %d 条", len(off.Findings()))
		}
		onSet := map[string]bool{}
		for _, x := range tuples(sc.Findings()) {
			onSet[x] = true
		}
		for _, x := range tuples(off.Findings()) {
			if !onSet[x] {
				t.Errorf("并行流程丢了默认流程的发现: %s", x)
			}
		}
		onProbed, offProbed := onBr.probed(), offBr.probed()
		var missing []string
		for k := range offProbed {
			if !onProbed[k] {
				missing = append(missing, k)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("并行流程缺 %d 个探测过的 (页面|位置|名字), 例如 %v", len(missing), missing[:min(5, len(missing))])
		}
		if st.EarlyLoads == 0 || onBr.bgCalls() == 0 {
			t.Errorf("测试没有走到提前检测 (没有任何后台访问), 什么也没验证: %+v", st)
		}
		if st.FinalSkipped+st.FinalDelta+st.FinalFresh != int64(len(targets)) {
			t.Errorf("收尾阶段应当覆盖全部 %d 个目标: %+v", len(targets), st)
		}
		onN, offN := len(onBr.calls), len(offBr.calls)
		t.Logf("目标 %d 个; 默认: 发现 %d 访问 %d | 并行: 发现 %d 访问 %d (后台 %d) | %s",
			len(targets), len(off.Findings()), offN, len(sc.Findings()), onN, onBr.bgCalls(), st)
		if extra := float64(onN-offN) / float64(offN) * 100; extra > 25 {
			t.Errorf("额外访问 %.1f%% 太多", extra)
		}
		// 调度旋钮被用到了, 结束时都已恢复
		gov.mu.Lock()
		defer gov.mu.Unlock()
		if len(gov.lanes) == 0 || gov.lanes[len(gov.lanes)-1] != 0 || gov.released == 0 {
			t.Errorf("车道上限应当最终撤销、独立上下文应当释放: lanes=%v released=%d", gov.lanes, gov.released)
		}
		if n := len(gov.prio); n > 0 && gov.prio[n-1] {
			t.Errorf("优先级最终应当恢复: %v", gov.prio)
		}
	}()
}
