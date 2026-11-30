package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// 仿该物流站的夹具 (前 200 个请求正常, 随后到第 700 个全是 429, 再恢复; 限速页是带标题的大页面): 覆盖留档、
// 文本报告、日志都要如实交代, 且这样的扫描不能再印一句干巴巴的「未发现 XSS 漏洞」。
// 真有漏洞的 /v 页面也被限速 → 0 发现, 正是用户遇到的「假干净」。
func TestSustainedShapedScanSaysItWasRateLimited(t *testing.T) {
	site := rlLalaSite()
	decide := func(n int, r *http.Request) bool { return (n >= 200 && n < 700) || strings.HasPrefix(r.URL.Path, "/v") }
	rec := &rlRecorder{}
	var seen, limited atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(rlNormalize("A", r))
		if decide(int(seen.Add(1)), r) {
			limited.Add(1)
			rlWrite(w, r, rlHTML)
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)

	rep := r.Res.Report
	cov := rep.Summary.Coverage
	if cov == nil || !cov.Any() || !cov.RateLimitNotable() || !cov.RateLimitSustained {
		t.Fatalf("应留档限速情况: %+v", cov)
	}
	if wantLimited := int(limited.Load()); cov.RateLimitedRequests != wantLimited {
		t.Errorf("被限速的应答数 = %d, 服务端实际答了 %d 个 429", cov.RateLimitedRequests, wantLimited)
	}
	var incl int
	for _, res := range r.Results {
		if strings.HasPrefix(res, "inconclusive") {
			incl++
		}
	}
	if cov.ProbesInconclusive != incl || incl == 0 {
		t.Errorf("无法判断的探测点 = %d, 进度里是 %d 个", cov.ProbesInconclusive, incl)
	}
	if cov.RateLimitedPages == 0 {
		t.Errorf("抓取阶段被限速的页面应有记录")
	}
	if len(cov.RateLimitedHosts) != 1 || cov.RateLimitedHosts[0].Host != "127.0.0.1" ||
		cov.RateLimitedHosts[0].Count != cov.RateLimitedRequests || cov.RateLimitedHosts[0].Requests == 0 ||
		cov.RateLimitedHosts[0].Inconclusive != incl || cov.RateLimitedHosts[0].Pages != cov.RateLimitedPages {
		t.Errorf("逐主机明细不对: %+v", cov.RateLimitedHosts)
	}
	// 其他覆盖字段没有凭空出现 (没有任何上限被撞到)。
	if cov.PagesCapped != 0 || cov.BudgetExhausted || cov.HostPagesCapped != 0 {
		t.Errorf("不该有别的截断: %+v", cov)
	}

	// 0 发现: 文本报告不能印「未发现 XSS 漏洞。」, 要点明限速。
	if len(rep.Findings) != 0 {
		t.Fatalf("夹具应是 0 发现, 实际 %d", len(rep.Findings))
	}
	if rep.Trustworthy() {
		t.Error("大量因限速没看到的部分: Trustworthy 应为假")
	}
	var txt bytes.Buffer
	rep.WriteText(&txt)
	out := txt.String()
	if testing.Verbose() {
		t.Log(rlNL + out)
		t.Log(rlNL + strings.Join(r.Sink.logs[max(0, len(r.Sink.logs)-8):], rlNL))
	}
	if strings.Contains(out, "no vulnerabilities found.") {
		t.Errorf("不能印干巴巴的「未发现 XSS 漏洞。」:\n%s", out)
	}
	for _, want := range []string{"the target is rate limiting (HTTP 429)", "probe points could not be decided (this is not \"no reflection\")", "page limit", "allow the scanner's source IP"} {
		if !strings.Contains(out, want) {
			t.Errorf("文本报告里应有 %q:\n%s", want, out)
		}
	}
	// 结尾日志里也有同一段话 (界面控制台会显示)。
	logs := strings.Join(r.Sink.logs, "\n")
	if !strings.Contains(logs, "Note: the target is rate limiting (HTTP 429)") {
		t.Errorf("结尾日志应说明限速:\n%s", logs)
	}
	// 退出码不变: 门禁只看发现 (这里没有发现, 任何级别都不拦)。
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if rep.HasBlocking(model.Severity(sev)) {
			t.Errorf("限速不该影响退出码门禁 (%s)", sev)
		}
	}
	// JSON 里带上新字段, 键名固定。
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	if err := enc.Encode(rep.Summary.Coverage); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"rate_limited_requests"`, `"rate_limited_hosts"`, `"probes_inconclusive"`, `"rate_limited_pages"`, `"rate_limit_sustained"`} {
		if !strings.Contains(js.String(), key) {
			t.Errorf("JSON 里应有 %s: %s", key, js.String())
		}
	}
}

// 没有限速 / 只有偶发的几个 429: 覆盖留档里一个新键都没有, 文本报告和以前一字不差。
func TestNoRateLimitNoNewKeys(t *testing.T) {
	// 对照: 完全没有限速。
	rec := &rlRecorder{}
	srv := rlServer("A", nil, "", rec)
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)
	cov := r.Res.Report.Summary.Coverage
	if cov != nil && (cov.RateLimitNotable() || cov.RateLimitedRequests != 0 || cov.RateLimitedHosts != nil || cov.RateLimitedPages != 0 || cov.PassiveRateLimited != 0) {
		t.Errorf("没有限速却留了限速字段: %+v", cov)
	}
	js, _ := json.Marshal(r.Res.Report.Summary)
	for _, key := range []string{"rate_limit", "probes_inconclusive", "aux_inconclusive", "passive_rate"} {
		if strings.Contains(string(js), key) {
			t.Errorf("没有限速时 JSON 里不该有 %q", key)
		}
	}
	var txt bytes.Buffer
	r.Res.Report.WriteText(&txt)
	if strings.Contains(strings.ToLower(txt.String()), "rate limit") {
		t.Errorf("没有限速时文本报告不该提限速:\n%s", txt.String())
	}

	// 偶发: 只有三个 429, 什么都没丢。留档里不带限速字段, 日志只提一行。
	rec2 := &rlRecorder{}
	srv2 := rlServer("A", rlWindow(30, 33), rlHTML, rec2)
	defer srv2.Close()
	r2 := rlRun(t, []*httptest.Server{srv2}, rec2, true, 1, nil)
	cov2 := r2.Res.Report.Summary.Coverage
	if cov2 != nil && (cov2.RateLimitNotable() || cov2.RateLimitedRequests != 0) {
		t.Errorf("偶发的几个 429 不该写进留档: %+v", cov2)
	}
	logs := strings.Join(r2.Sink.logs, "\n")
	if !strings.Contains(logs, "Hint: the target answered 3 requests") {
		t.Errorf("偶发的限速只提一行:\n%s", logs)
	}
	if strings.Contains(logs, "Note: the target is rate limiting") {
		t.Errorf("偶发的限速不该喊:\n%s", logs)
	}
}

// 一个页面都没取到、而且目标在限速: 报告说的是限速, 不是「目标不可达 / 被防护设备拦截」。
func TestZeroPagesUnderRateLimitSaysRateLimit(t *testing.T) {
	for _, kind := range []string{rlShort, rlJSON} {
		rec := &rlRecorder{}
		srv := rlServer("A", rlAlways(), kind, rec)
		r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)
		srv.Close()
		rep := r.Res.Report
		if rep.Summary.Pages != 0 {
			t.Fatalf("%s: 夹具应是 0 页, 实际 %d", kind, rep.Summary.Pages)
		}
		w := rep.Warning()
		if !strings.Contains(w, "because the target is rate limiting (HTTP 429), not because it is unreachable") {
			t.Errorf("%s: 0 页 + 限速的警告不对:\n%s", kind, w)
		}
		if strings.Contains(w, "Check that the target is reachable") {
			t.Errorf("%s: 不该把使用者引到「确认目标可达」:\n%s", kind, w)
		}
		if rep.Trustworthy() {
			t.Errorf("%s: 0 页不可信", kind)
		}
	}
}

// withRateLimit 的判定: 持续限速 (>= 20 次, 或 >= 5 次且占 5%) 才留档; 偶发的不留; 探测点无法判断总是留。
func TestWithRateLimitThresholds(t *testing.T) {
	snap := func(count, reqs int64) httpx.RateSnapshot {
		return httpx.RateSnapshot{Requests: reqs, RateLimited: count,
			Hosts: []httpx.HostRate{{Host: "a.example", Requests: reqs, RateLimited: count}}}
	}
	cases := []struct {
		name string
		in   rateLimitInputs
		want bool
	}{
		{"没有限速", rateLimitInputs{Pages: 10}, false},
		{"零星一两个", rateLimitInputs{HTTP: snap(2, 1000), Pages: 100}, false},
		{"4 个占 50%: 次数不够 5", rateLimitInputs{HTTP: snap(4, 8), Pages: 100}, false},
		{"5 个占 5%", rateLimitInputs{HTTP: snap(5, 100), Pages: 100}, true},
		{"5 个占 4%", rateLimitInputs{HTTP: snap(5, 125), Pages: 100}, false},
		{"20 个即使占比很小", rateLimitInputs{HTTP: snap(20, 100000), Pages: 100}, true},
		{"几乎没抓到页面、页面抓取本身被限速", rateLimitInputs{HTTP: snap(1, 3), PagesLimited: 1, Pages: 0}, true},
		{"只有一页、这一页就是被限速的", rateLimitInputs{HTTP: snap(1, 3), PagesLimited: 1, Pages: 1}, true},
		{"只有一页、但被限速的只是别的请求 (例如 robots.txt)", rateLimitInputs{HTTP: snap(1, 3), Pages: 1}, false},
		{"有探测点无法判断", rateLimitInputs{HTTP: snap(1, 1000), Probes: 1, Pages: 100}, true},
		{"只有辅助探测无法判断", rateLimitInputs{HTTP: snap(1, 1000), Aux: 1, Pages: 100}, true},
	}
	for _, c := range cases {
		got := withRateLimit(nil, c.in)
		if (got != nil) != c.want {
			t.Errorf("%s: 留档 = %v, 应为 %v", c.name, got != nil, c.want)
			continue
		}
		if got != nil && !got.Any() {
			t.Errorf("%s: 留档了限速但 Any() 为假", c.name)
		}
	}
	// 已有别的截断时, 偶发的限速不并进去。
	other := &report.Coverage{PagesCapped: 5}
	if got := withRateLimit(other, rateLimitInputs{HTTP: snap(2, 1000), Pages: 100}); got.RateLimitedRequests != 0 || got.RateLimitedHosts != nil {
		t.Errorf("偶发的限速不该并进别的截断留档: %+v", got)
	}
}

// 逐主机明细有界且排序: 最多 8 个, 被拒多的在前; 三处来源 (应答计数、扫描器、爬虫) 按主机合并。
func TestMergeRateHostsBoundedAndMerged(t *testing.T) {
	var in rateLimitInputs
	for i := 0; i < 30; i++ {
		in.HTTP.Hosts = append(in.HTTP.Hosts, httpx.HostRate{Host: "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Requests: 100, RateLimited: int64(i + 1)})
	}
	in.ScanHosts = []scanner.HostInconclusive{{Host: "hxa", Probes: 7, Aux: 2}, {Host: "only-scanner.example", Probes: 1}}
	in.PageHosts = []report.HostCount{{Host: "hxa", Count: 4}}
	got := mergeRateHosts(in)
	if len(got) != maxRateHostsKept {
		t.Fatalf("应只留 %d 个: %d", maxRateHostsKept, len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Count < got[i].Count {
			t.Fatalf("应按被拒数降序: %+v", got)
		}
	}
	for _, h := range got {
		if h.Host == "hxa" && (h.Inconclusive != 7 || h.Aux != 2 || h.Pages != 4) {
			t.Errorf("三处来源应按主机合并: %+v", h)
		}
	}
}
