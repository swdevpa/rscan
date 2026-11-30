package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// 这组测试钉住复审对账目功能证明的缺口 (端到端):
//   - 沉默的干净结论: 入口带查询串 302 到站外 (页面 1 / 端点 1)、一批页面全是跳去站外的存根 (页面 >= 2);
//   - 说错原因: 入口地址超过 120 字节丢了落点, 被中断 / 预算截断的扫描被说成"API-only host",
//     站外种子盖过真实的连接失败;
//   - 兄弟主机提示不能把共享托管后缀 (github.io 一类) 下互不相干的租户当成兄弟。

func lastLine(rep *report.Report) string {
	var buf bytes.Buffer
	rep.WriteText(&buf)
	s := strings.TrimSpace(buf.String())
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// 形态 (a): 入口带查询串, 302 到站外。存根页登记了一个带参数的端点, 页面 1 / 端点 1。
func TestEntryWithQueryRedirectingOffsiteIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/?lang=en", nil, Options{})
	rep := res.Report
	if rep.Summary.Pages != 1 || rep.Summary.Endpoints == 0 {
		t.Fatalf("前提不成立: 应当是 1 个页面 + 至少 1 个端点, 实际页面 %d 端点 %d", rep.Summary.Pages, rep.Summary.Endpoints)
	}
	if rep.Trustworthy() {
		t.Error("入口带查询串、302 到站外的扫描不能得到可信的干净结论")
	}
	w := rep.Warning()
	for _, want := range []string{"127.0.0.2", "302", "out of scope", "--scope", "never really got into the site"} {
		if !strings.Contains(w, want) {
			t.Errorf("警告里应当点名 %q:\n%s", want, w)
		}
	}
	if got := lastLine(rep); strings.Contains(got, "no vulnerabilities found") || !strings.Contains(got, "No usable results") {
		t.Errorf("文本报告的最后一句不对: %q", got)
	}
	// 账目随报告附带 (退化的扫描), 入口落点在里面。
	d := rep.Summary.Diagnostics
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Redirect != "127.0.0.2" || !d.NoUsablePage() {
		t.Fatalf("报告应当带账目且账目判为没有正常页面: %+v", d)
	}
	var js bytes.Buffer
	if err := json.NewEncoder(&js).Encode(rep); err != nil || !strings.Contains(js.String(), `"diagnostics"`) {
		t.Errorf("命令行 JSON 在这类扫描里应当带 diagnostics: %v", err)
	}
}

// 形态 (b): 喂入的每个种子都 302 到同一个站外 (单点登录): 页面 >= 2, 全是存根。
func TestManySeedsAllRedirectingOffsiteIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) {
		for i := 0; i < 5; i++ {
			c.SeedURLs = append(c.SeedURLs, fmt.Sprintf("%s/app/p%d?x=1", srv.URL, i))
		}
	}, Options{})
	rep := res.Report
	if rep.Summary.Pages < 2 {
		t.Fatalf("前提不成立: 应当抓到多个存根页, 实际 %d", rep.Summary.Pages)
	}
	if rep.Trustworthy() {
		t.Error("每个页面都是站外存根的扫描不能得到可信的干净结论")
	}
	w := rep.Warning()
	if !strings.Contains(w, "is a normal page of the site") || !strings.Contains(w, "127.0.0.2") || strings.Contains(w, "API-only host") {
		t.Errorf("警告不对:\n%s", w)
	}
	if got := lastLine(rep); strings.Contains(got, "no vulnerabilities found") {
		t.Errorf("文本报告不该写未发现: %q", got)
	}
	d := rep.Summary.Diagnostics
	if d == nil || d.Fetch == nil || !d.NoUsablePage() {
		t.Fatalf("报告应当带账目: %+v", d)
	}
	// 说明行把状态分布交代出来 (以前这类扫描里账目既不附带也不打印)。
	_, sink := diagRun(t, srv.URL+"/", func(c *config.Config) {
		for i := 0; i < 5; i++ {
			c.SeedURLs = append(c.SeedURLs, fmt.Sprintf("%s/app/p%d?x=1", srv.URL, i))
		}
	}, Options{})
	if !strings.Contains(sink.joined(), "3xx_outscope") {
		t.Errorf("日志应当交代响应的状态分布:\n%s", sink.joined())
	}
}

// 对照: 正常的多页扫描 (靶场) 命令行 JSON 里仍然没有 diagnostics, 仍然可信 —— 新判据没有误伤。
// 站点里混着几个站外存根也不误伤: 只要有一个正常页面, 就不是"没进站点"。
func TestNormalScanAndMixedStubsStayTrustworthy(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 40 }, Options{})
	if res.Report.Summary.Pages <= 1 || res.Report.Summary.Diagnostics != nil {
		t.Fatalf("前提不成立: pages=%d diag=%v", res.Report.Summary.Pages, res.Report.Summary.Diagnostics != nil)
	}
	if res.Diagnostics.NoUsablePage() {
		t.Error("靶场的扫描有大量 2xx 页面, 不能判成没有正常页面")
	}
	if !res.Report.Trustworthy() && len(res.Report.Findings) == 0 {
		t.Error("靶场扫描的可信判断不该变")
	}

	mixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sso") {
			w.Header().Set("Location", "http://127.0.0.2:9/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><a href="/sso1">a</a><a href="/sso2">b</a><a href="/s?q=1">c</a><form action="/s"><input name="q"></form></body></html>`)
	}))
	t.Cleanup(mixed.Close)
	res2, _ := diagRun(t, mixed.URL+"/", nil, Options{})
	if res2.Diagnostics.NoUsablePage() || !res2.Report.Trustworthy() || res2.Report.Warning() != "" {
		t.Errorf("有正常页面时不该按没进站点处理: noUsable=%v trustworthy=%v warning=%q",
			res2.Diagnostics.NoUsablePage(), res2.Report.Trustworthy(), res2.Report.Warning())
	}
}

// 入口地址超过 120 字节: 警告仍然点名跳转的主机 (以前落点丢了, 退回"API-only host"的泛泛说法)。
func TestLongEntryURLStillNamesTheRedirect(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/"+strings.Repeat("a", 150), nil, Options{})
	w := res.Report.Warning()
	if !strings.Contains(w, "127.0.0.2") || strings.Contains(w, "API-only host") {
		t.Errorf("长入口地址的警告应当点名跳转主机:\n%s", w)
	}
}

// cancelSink 在入口页抓完 (第一次进度回调) 时取消扫描。
type cancelSink struct {
	memSink
	once   sync.Once
	cancel context.CancelFunc
}

func (s *cancelSink) CrawlProgress(done, queued int, url, note string) {
	s.once.Do(s.cancel)
}

func linkedSite(t *testing.T, links int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/robots.txt" || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			fmt.Fprintf(&b, `<a href="/page%d">p</a>`, i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 入口页抓完时被中断: 警告说中断 (并给出排队中的地址数), 不说"纯接口主机 / 加大深度没有用"。
func TestInterruptedAfterEntryPageIsNotCalledAPIHost(t *testing.T) {
	srv := linkedSite(t, 20)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sink := &cancelSink{cancel: cancel}
	res, err := Run(ctx, cfg, Options{NoPassive: true, NoRender: true, Sequential: true}, sink)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Report.Summary
	if !res.Interrupted || s.Pages != 1 || s.Endpoints != 0 {
		t.Fatalf("前提不成立: interrupted=%v pages=%d endpoints=%d", res.Interrupted, s.Pages, s.Endpoints)
	}
	if d := res.Diagnostics; d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Fatalf("前提不成立: 应当有 20 个地址排在队列里: %+v", res.Diagnostics)
	}
	w := res.Report.Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "20 discovered URLs") || strings.Contains(w, "API-only host") || strings.Contains(w, "Raising the depth will not help") {
		t.Errorf("被中断的扫描应当说中断:\n%s", w)
	}
	if res.Report.Trustworthy() {
		t.Error("被中断在入口页的扫描不可信")
	}
}

// 请求预算在入口页附近用尽: 警告说预算并指向 --max-requests。
func TestBudgetCutAtEntryPageIsNotCalledAPIHost(t *testing.T) {
	srv := linkedSite(t, 20)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxRequests = 4 }, Options{})
	s := res.Report.Summary
	if s.Pages != 1 || s.Endpoints != 0 || s.Coverage == nil || !s.Coverage.BudgetExhausted {
		t.Fatalf("前提不成立: pages=%d endpoints=%d coverage=%+v", s.Pages, s.Endpoints, s.Coverage)
	}
	w := res.Report.Warning()
	if !strings.Contains(w, "request budget") || !strings.Contains(w, "--max-requests") || strings.Contains(w, "API-only host") {
		t.Errorf("预算用尽的扫描应当说预算:\n%s", w)
	}
}

// 目标拒绝连接、同时 --url-file 里夹着几个站外种子: 主要原因是连接被拒绝, 不是"入口不在作用域内"。
func TestRefusedConnectionNotShadowedBySkippedSeeds(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.Listener.Addr().String()
	srv.Close() // 端口关掉: 连接被拒绝
	res, _ := diagRun(t, "http://"+addr+"/", func(c *config.Config) {
		c.SeedURLs = []string{"http://elsewhere.example/a", "http://elsewhere.example/b"}
	}, Options{})
	w := res.Report.Warning()
	if !strings.Contains(w, "connection refused") || strings.Contains(w, "not a single request was sent") {
		t.Errorf("应当说连接被拒绝:\n%s", w)
	}
}

// ---- 兄弟主机提示 ----

func TestSiblingPredicateExcludesSharedHostingTenants(t *testing.T) {
	mk := func(target string) func(string) bool {
		cfg := config.Default()
		cfg.Targets = []string{target}
		return siblingPredicate(cfg)
	}
	// 共享托管后缀: 同一后缀下的别的租户不是兄弟。
	for _, c := range []struct{ target, other string }{
		{"https://alice.github.io/", "bob.github.io"},
		{"https://alice.github.io/", "alice.github.io"},
		{"https://app1.herokuapp.com/", "app2.herokuapp.com"},
		{"https://bucket-a.s3.amazonaws.com/", "bucket-b.s3.amazonaws.com"},
		{"https://a.netlify.app/", "b.netlify.app"},
		{"https://a.blob.core.windows.net/", "b.blob.core.windows.net"},
	} {
		if mk(c.target)(c.other) {
			t.Errorf("%s 与 %s 是共享托管后缀下互不相干的租户, 不该当作兄弟主机", c.target, c.other)
		}
	}
	// 对照: 普通域名和两段式后缀下, 同一可注册域的主机照旧是兄弟; 别的域名不是。
	isSib := mk("https://www.example.com/")
	if !isSib("api.example.com") || !isSib("cdn.static.example.com") || isSib("example.org") || isSib("evil-example.com") {
		t.Error("普通域名的兄弟判断不该变")
	}
	if !mk("https://shop.example.co.uk/")("api.example.co.uk") || mk("https://shop.example.co.uk/")("other.co.uk") {
		t.Error("两段式后缀的兄弟判断不该变")
	}
	// 通配符写法和 IP 目标。
	if !mk("*.example.com")("x.example.com") {
		t.Error("通配符目标应当识别兄弟")
	}
	if mk("http://10.1.0.5/")("192.168.0.5") {
		t.Error("IP 不参与兄弟判断")
	}
}

// 形状表满了 (账目只记下前若干类): 说明行要如实说"类数和榜单是下限", 总数不丢; 没满时一个字不多。
func TestReportLedgerSaysWhenFoldTableIsFull(t *testing.T) {
	say := func(overflow int) string {
		sink := &memSink{}
		d := &report.Diagnostics{Crawl: &report.CrawlLedger{
			SigFolded: 9000, SigFamilies: 4096, FoldOverflow: overflow,
			TopFolds: []report.FoldFamily{{Shape: "GET t.example/p [id]", Count: 50, Example: "http://t.example/p?id=1"}},
		}}
		reportLedger(d, 30, sink)
		return sink.joined()
	}
	full := say(77)
	if !strings.Contains(full, "shape table is full") || !strings.Contains(full, "77 more folds could not be grouped") || !strings.Contains(full, "9000 URLs") {
		t.Errorf("形状表满时应当如实交代:\n%s", full)
	}
	if plain := say(0); strings.Contains(plain, "shape table is full") || !strings.Contains(plain, "9000 URLs") {
		t.Errorf("没满时不该多说:\n%s", plain)
	}
}
