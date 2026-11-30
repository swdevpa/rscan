package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// 这组测试钉住"沉默的干净结论"这个最危险的失败模式: 入口根本没进站点 (被 302 到单点登录、
// 连接被拒绝) 的扫描, 不能再以"未发现 XSS 漏洞"收尾; 同时正常的多页扫描,
// 命令行 JSON 要跟以前一字不差 (账目只在退化的扫描里才写进去)。

// diagRun 对 target 跑一次无浏览器、无被动情报的扫描。
func diagRun(t *testing.T, target string, tune func(*config.Config), opts Options) (*Result, *memSink) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.Retries = 1
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	opts.NoPassive = true
	opts.NoRender = true
	opts.Sequential = true
	sink := &memSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, cfg, opts, sink)
	if err != nil {
		t.Fatal(err)
	}
	return res, sink
}

func ssoStub(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// nginx 风格的空跳转页: 没有 <a>, 页面内容里什么线索都没有
		w.Header().Set("Location", "http://127.0.0.2:9/sso/login")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 入口 302 到站外 (单点登录): 以前 Trustworthy 为真、Warning 为空、文本报告写"未发现 XSS 漏洞",
// 日志里也没有一个字提到被带去了哪个主机。
func TestEntryRedirectToOutOfScopeHostIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report

	if rep.Summary.Pages != 1 || rep.Summary.Endpoints != 0 {
		t.Fatalf("前提不成立: 应当只抓到入口这一个跳转页, 实际页面 %d 端点 %d", rep.Summary.Pages, rep.Summary.Endpoints)
	}
	if rep.Trustworthy() {
		t.Error("只抓到一个跳转页的扫描不能被当作可信的干净结论")
	}
	w := rep.Warning()
	for _, want := range []string{"127.0.0.2", "302", "out of scope", "--scope"} {
		if !strings.Contains(w, want) {
			t.Errorf("警告里应当点名 %q:\n%s", want, w)
		}
	}
	var buf bytes.Buffer
	rep.WriteText(&buf)
	if strings.Contains(buf.String(), "no vulnerabilities found") {
		t.Errorf("文本报告不该写\"未发现 XSS 漏洞\":\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "No usable results") {
		t.Errorf("文本报告应当说没有得到有效结果:\n%s", buf.String())
	}
	// 退化的扫描: 命令行 JSON 带上账目, 入口落点在里面。
	d := rep.Summary.Diagnostics
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Redirect != "127.0.0.2" || d.Entry[0].Status != 302 {
		t.Fatalf("退化的扫描应当在报告里带入口落点: %+v", d)
	}
}

// 连接被拒绝: 0 页的警告要点名原因 (以前只有一句泛泛的"请确认目标可达")。
func TestClosedPortScanNamesTheFailureClass(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res, _ := diagRun(t, "http://"+addr+"/", nil, Options{})
	rep := res.Report
	if rep.Summary.Pages != 0 {
		t.Fatalf("前提不成立: 关闭的端口抓到了 %d 页", rep.Summary.Pages)
	}
	d := rep.Summary.Diagnostics
	if d == nil || d.Fetch == nil || len(d.Fetch.Errors) == 0 || d.Fetch.Errors[0].Class != report.ErrClassRefused {
		t.Fatalf("失败原因应当归为 refused: %+v", d)
	}
	if d.Fetch.Errors[0].Count == 0 || d.Fetch.Errors[0].Example == "" {
		t.Errorf("每类失败要有计数和例子: %+v", d.Fetch.Errors[0])
	}
	w := rep.Warning()
	if !strings.Contains(w, "not a single page was crawled") || !strings.Contains(w, "connection refused") || !strings.Contains(w, "refused") {
		t.Errorf("0 页警告应当点名主要失败原因:\n%s", w)
	}
	if rep.Trustworthy() {
		t.Error("0 页不可信")
	}
}

// 真有一个只有一页的静态站点: 诚实地给出"only the entry page was crawled"的提示, 而不是说"未发现漏洞"。
func TestSingleStaticPageGetsTheEntryOnlyWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><head><title>hello</title></head><body>just text</body></html>")
	}))
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report
	if rep.Trustworthy() || !strings.Contains(rep.Warning(), "only the entry page was crawled") {
		t.Errorf("单页静态站点应当得到入口页提示: trustworthy=%v warning=%q", rep.Trustworthy(), rep.Warning())
	}
}

// 对照: 入口页上有一个带参数的表单 (哪怕只抓到这一页) 就是测过了一个端点, 照旧可信、没有警告。
func TestSinglePageWithParameterEndpointStaysTrustworthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>s</title></head><body><form action="/search" method="get"><input name="q"></form></body></html>`)
	}))
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report
	if rep.Summary.Endpoints == 0 {
		t.Fatalf("前提不成立: 表单应当登记一个端点")
	}
	if !rep.Trustworthy() || rep.Warning() != "" {
		t.Errorf("带参数端点的单页扫描应当照旧可信: trustworthy=%v warning=%q", rep.Trustworthy(), rep.Warning())
	}
	if rep.Summary.Diagnostics == nil {
		// 页数 <= 1 属于退化的扫描, 账目照样会附带 —— 这是预期的; 只是不影响可信判断。
		t.Log("(单页扫描附带了账目, 预期内)")
	}
}

// 正常的多页扫描: 命令行 JSON 里没有 diagnostics 这一项 (跟加这个功能之前一字不差);
// 完整的账目在 Result.Diagnostics 里 (网页版历史记录用)。--verbose-json 才在报告里带上。
func TestNormalScanJSONHasNoDiagnostics(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)
	tune := func(c *config.Config) { c.MaxPages = 40 }

	res, _ := diagRun(t, srv.URL+"/", tune, Options{})
	if res.Report.Summary.Pages <= 1 {
		t.Fatalf("前提不成立: 靶场应当抓到多个页面, 实际 %d", res.Report.Summary.Pages)
	}
	if res.Report.Summary.Diagnostics != nil {
		t.Errorf("正常的多页扫描不该在报告里带 diagnostics: %+v", res.Report.Summary.Diagnostics)
	}
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	if err := enc.Encode(res.Report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(js.String(), `"diagnostics"`) {
		t.Error("命令行 JSON 里出现了 diagnostics")
	}
	if res.Diagnostics == nil || res.Diagnostics.Fetch == nil || res.Diagnostics.Fetch.Attempts == 0 {
		t.Fatalf("Result.Diagnostics 应当带完整账目: %+v", res.Diagnostics)
	}
	if res.Diagnostics.Fetch.Failures != 0 {
		t.Errorf("靶场不该有传输失败: %+v", res.Diagnostics.Fetch)
	}

	// --verbose-json: 同一份扫描, 报告里带账目。
	res2, _ := diagRun(t, srv.URL+"/", tune, Options{VerboseJSON: true})
	if res2.Report.Summary.Diagnostics == nil {
		t.Error("VerboseJSON 下报告里应当带 diagnostics")
	}
}

func TestDiagnosticsWantedThresholds(t *testing.T) {
	health := func(attempts, failures int) *report.Diagnostics {
		return &report.Diagnostics{Fetch: &report.FetchHealth{Attempts: attempts, Failures: failures}}
	}
	for name, c := range map[string]struct {
		d       *report.Diagnostics
		pages   int
		verbose bool
		want    bool
	}{
		"正常多页":       {health(100, 0), 50, false, false},
		"失败不到一成":     {health(100, 9), 50, false, false},
		"失败正好一成":     {health(100, 10), 50, false, true},
		"失败一成以上":     {health(20, 4), 50, false, true},
		"只有一页":       {health(3, 0), 1, false, true},
		"零页":         {health(3, 3), 0, false, true},
		"两页不算退化":     {health(3, 0), 2, false, false},
		"verbose 总带": {health(100, 0), 50, true, true},
		"没有账目":       {nil, 1, true, false},
	} {
		if got := diagnosticsWanted(c.d, c.pages, c.verbose); got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func TestTargetHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://Www.Example.com/a/b?x=1":     "www.example.com",
		"example.com":                         "example.com",
		"*.example.com":                       "example.com",
		"http://user:pw@a.example.com:8080/x": "a.example.com",
		"http://[::1]:8080/":                  "[::1]",
	} {
		if got := targetHost(in); got != want {
			t.Errorf("targetHost(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 说明行: 折叠、站外 (带兄弟主机的 --scope 提示)、危险跳过、中断余量、渲染账;
// 没有任何可说的时一行都不打。
func TestReportLedgerLines(t *testing.T) {
	sink := &memSink{}
	reportLedger(nil, 5, sink)
	reportLedger(&report.Diagnostics{}, 5, sink)
	if sink.count() != 0 {
		t.Fatalf("没有账目不该打任何行: %v", sink.logs)
	}

	d := &report.Diagnostics{
		Fetch: &report.FetchHealth{Attempts: 20, Failures: 5,
			Errors: []report.ErrorClass{{Class: report.ErrClassTimeout, Count: 5, Example: "x"}},
			Status: []report.StatusCount{{Bucket: "2xx_html", Count: 15}}},
		Crawl: &report.CrawlLedger{
			SigFolded: 37, SigFamilies: 1,
			TopFolds:     []report.FoldFamily{{Shape: "GET h/post [id]", Count: 37, Example: "http://h/post?id=9"}},
			OutOfScope:   9,
			TopHosts:     []report.HostCount{{Host: "sso.example.net", Count: 7}},
			SiblingHosts: []report.HostCount{{Host: "app.example.com", Count: 4}},
			Excluded:     3, Dangerous: 2,
			DangerSamples:  []report.DangerousSample{{URL: "http://h/logout", Keyword: "logout"}},
			LeftoverAtStop: 341, LeftoverSeeds: 5,
		},
		Render: &report.RenderLedger{Rendered: 12, Failed: 1, Timeouts: 1, BrowserRequests: 340, StubRenders: 2},
	}
	reportLedger(d, 10, sink) // 失败 25% -> 退化, 抓取健康度也要说
	out := sink.joined()
	for _, want := range []string{
		"Note: 20 page fetches, 5 got no response: timeout 5",
		"same-template folding: 37 URLs", "GET h/post [id] 37, e.g.", "http://h/post?id=9",
		"the site links to 9 URLs outside the authorized scope", "sso.example.net (7)",
		"same domain as the target: app.example.com (4)", "--scope", "the scope is not widened automatically",
		"3 URLs have an in-scope host", "matched a destructive keyword", "[logout]",
		"341 found URLs were still queued", "plus 5 late seeds",
		"rendered 12 pages", "sent 340 requests", "do not count toward --max-requests", "2 3xx pages redirecting off-site",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("说明行里缺 %q\n%s", want, out)
		}
	}
	for _, l := range sink.logs {
		if l != "" && !strings.HasPrefix(l, "Note:") && !strings.HasPrefix(l, "      ") {
			t.Errorf("说明行格式不对: %q", l)
		}
	}

	// 健康的多页扫描: 不打抓取健康度 (只在退化时说), 折叠照说。
	quiet := &memSink{}
	healthy := &report.Diagnostics{
		Fetch: &report.FetchHealth{Attempts: 100, Failures: 1},
		Crawl: &report.CrawlLedger{SigFolded: 4, SigFamilies: 1},
	}
	reportLedger(healthy, 50, quiet)
	if strings.Contains(quiet.joined(), "page fetches") || !strings.Contains(quiet.joined(), "same-template folding") {
		t.Errorf("健康的扫描只说折叠、不说抓取健康度:\n%s", quiet.joined())
	}
}

// 站外链接榜单: 站点链到了兄弟子域时, 引擎给出的提示只是建议 ——
// 作用域本身绝不会因为账目而放宽。
func TestSiblingHostHintNeverWidensScope(t *testing.T) {
	var offHits int
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offHits++ }))
	t.Cleanup(off.Close)
	linkTo := strings.Replace(off.URL, "127.0.0.1", "127.0.0.2", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<html><head><title>t</title></head><body><a href="%s/x">sib</a><a href="/p?id=1">p</a></body></html>`, linkTo)
	}))
	t.Cleanup(srv.Close)
	res, sink := diagRun(t, srv.URL+"/", nil, Options{})
	c := res.Diagnostics.Crawl
	if c == nil || c.OutOfScope != 1 || len(c.TopHosts) != 1 || c.TopHosts[0].Host != "127.0.0.2" {
		t.Fatalf("站外链接应当记账: %+v", c)
	}
	if !strings.Contains(sink.joined(), "the site links to 1 URLs outside the authorized scope") {
		t.Errorf("说明行没有交代站外链接:\n%s", sink.joined())
	}
	if offHits != 0 {
		t.Error("站外地址被访问了")
	}
}

// 兄弟主机只认同一个可注册域的域名; IP 地址没有可注册域, 不能互相算兄弟
// (RegistrableDomain 会把 10.1.0.5 和 192.168.0.5 都归成 "0.5")。
func TestSiblingHostsRequireSameRegistrableDomain(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://www.example.com/", "http://10.1.0.5/", "*.shop.co.uk"}
	sib := siblingPredicate(cfg)
	for host, want := range map[string]bool{
		"app.example.com":    true,
		"example.com":        true,
		"static.example.net": false,
		"other.org":          false,
		"192.168.0.5":        false, // 与目标 10.1.0.5 的"可注册域"算出来相同, 但 IP 不算兄弟
		"10.1.0.5":           false,
		"api.shop.co.uk":     true,
		"x.other.co.uk":      false,
	} {
		if got := sib(host); got != want {
			t.Errorf("siblingPredicate(%q) = %v, 期望 %v", host, got, want)
		}
	}
}
