package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 入口页判定: 路径段注入点不算"测过的面"。默认配置下抓到的每个页面都会登记一个路径段注入点,
// 所以只看"注入点为 0"的话, 入口被跳走的扫描永远走不进告警分支, 最后一句是"未发现 XSS 漏洞"。
func TestEntryOnlyScanIsNotTrustworthyEvenWithPathPoints(t *testing.T) {
	r := Build([]string{"https://t.example/"}, time.Now(), nil, Summary{Requests: 5, Pages: 1, Endpoints: 0, InjectionPoints: 1})
	if r.Trustworthy() {
		t.Error("只抓到入口页、没有任何带参数端点的扫描不可信")
	}
	w := r.Warning()
	if w == "" || !strings.Contains(w, "only the entry page was crawled") {
		t.Errorf("应当给出入口页提示, 实际 %q", w)
	}
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "No vulnerabilities found") || !strings.Contains(buf.String(), "No usable results") {
		t.Errorf("文本报告的结论不对:\n%s", buf.String())
	}
}

// 对照: 这些情形的可信判断和告警跟改动前完全一样。
func TestTrustworthyUnchangedForOtherShapes(t *testing.T) {
	for name, c := range map[string]struct {
		s       Summary
		trusted bool
	}{
		"单页但有带参数端点": {Summary{Pages: 1, Endpoints: 2, InjectionPoints: 4}, true},
		"多页干净":      {Summary{Pages: 20, Endpoints: 15, InjectionPoints: 40}, true},
		"两页无端点有注入点": {Summary{Pages: 2, Endpoints: 0, InjectionPoints: 2}, true},
		"零页":        {Summary{Pages: 0}, false},
		"被拦":        {Summary{Pages: 10, Endpoints: 3, InjectionPoints: 9, Blocked: 1}, false},
		"多页无注入点":    {Summary{Pages: 18, InjectionPoints: 0}, false},
	} {
		r := Build(nil, time.Now(), nil, c.s)
		if r.Trustworthy() != c.trusted {
			t.Errorf("%s: Trustworthy = %v, 期望 %v", name, r.Trustworthy(), c.trusted)
		}
		if c.trusted && r.Warning() != "" {
			t.Errorf("%s: 可信时不该有告警: %q", name, r.Warning())
		}
	}
}

// 入口 302 到站外主机: 警告点名那个主机、状态码和下一步该做什么。
func TestWarningNamesOffsiteRedirect(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://www.t.example/", Status: 302, Redirect: "idp.example.net"}},
	}}
	w := Build(nil, time.Now(), nil, s).Warning()
	for _, want := range []string{"entry 302 -> idp.example.net (out of scope)", "never got into the site", `--scope "idp.example.net"`, "--cookie", "https://www.t.example/"} {
		if !strings.Contains(w, want) {
			t.Errorf("警告里缺 %q:\n%s", want, w)
		}
	}
	// 对照: 没有账目时还是原来那段"纯接口主机"的说明, 一个字没变。
	plain := Build(nil, time.Now(), nil, Summary{Pages: 1, InjectionPoints: 1}).Warning()
	if !strings.Contains(plain, "typical of an API-only host") || strings.Contains(plain, "idp.example.net") {
		t.Errorf("没有账目时应当是原来的说明: %q", plain)
	}
}

func TestWarningNamesEntryErrorStatus(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 404}},
	}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if !strings.Contains(w, "entry returned HTTP 404") {
		t.Errorf("警告里应当说入口返回 404: %q", w)
	}
	s.Diagnostics.Entry[0] = EntryOutcome{URL: "https://t.example/", Status: 301}
	if w := Build(nil, time.Now(), nil, s).Warning(); !strings.Contains(w, "entry returned a 301 redirect") {
		t.Errorf("站内跳转没跟进的入口应当单独说: %q", w)
	}
}

// 被页数 / 深度上限截断在入口页: 别说"加大深度没有用", 那是反话。
func TestEntryOnlyWithCapDoesNotClaimDepthIsUseless(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Coverage: &Coverage{DepthCapped: 12}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if strings.Contains(w, "Raising the depth will not help") || !strings.Contains(w, "cut off by a limit") {
		t.Errorf("被深度截断时应当提示调上限: %q", w)
	}
}

// 0 页: 警告点名主要失败原因和下一步。
func TestZeroPageWarningNamesDominantFailureClass(t *testing.T) {
	d := &Diagnostics{Fetch: &FetchHealth{Attempts: 9, Failures: 9, Errors: []ErrorClass{
		{Class: ErrClassRefused, Count: 7, Example: `Get "http://127.0.0.1:1/": dial tcp 127.0.0.1:1: connectex: refused`},
		{Class: ErrClassTimeout, Count: 2},
	}}}
	w := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d}).Warning()
	for _, want := range []string{"not a single page was crawled", "Main cause: connection refused (refused), 7 times", "connectex", "scheme"} {
		if !strings.Contains(w, want) {
			t.Errorf("0 页警告里缺 %q:\n%s", want, w)
		}
	}
	// 入口自己被挡在门外
	d2 := &Diagnostics{Entry: []EntryOutcome{{URL: "http://t.example/logout", Class: ErrClassSkippedDangerous}}}
	w2 := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d2}).Warning()
	if !strings.Contains(w2, "destructive keyword") || !strings.Contains(w2, "not a single request was sent") {
		t.Errorf("入口被危险关键字挡下时应当说清楚: %q", w2)
	}
	// 对照: 没有账目的 0 页警告一个字没变。
	if got := Build(nil, time.Now(), nil, Summary{Pages: 0}).Warning(); got != "Scan could not run: not a single page was crawled. Check that the target is reachable and that the scope is correct." {
		t.Errorf("没有账目时 0 页警告变了: %q", got)
	}
}

// JSON: 没有账目时没有 diagnostics 这一项 (命令行 JSON 一字不差); 有账目时字段名稳定;
// 账目不进 Coverage.Any() —— 读 JSON 的脚本把 coverage 当截断标志。
func TestDiagnosticsJSONContract(t *testing.T) {
	plain, _ := json.Marshal(Build([]string{"x"}, time.Now(), nil, Summary{Pages: 20, Endpoints: 9}).Summary)
	if strings.Contains(string(plain), "diagnostics") {
		t.Errorf("没有账目时不该有这一项: %s", plain)
	}

	d := &Diagnostics{
		Entry: []EntryOutcome{{URL: "u", Status: 302, FinalURL: "f", Redirect: "h", Class: ErrClassDNS, Error: "e", Blocked: true}},
		Fetch: &FetchHealth{Attempts: 3, Failures: 1, Errors: []ErrorClass{{Class: "dns", Count: 1, Example: "x"}}, Status: []StatusCount{{Bucket: "404", Count: 2}}},
		Crawl: &CrawlLedger{SigFolded: 5, SigFamilies: 1, TopFolds: []FoldFamily{{Shape: "s", Count: 5, Example: "e"}}, FoldOverflow: 1,
			FacetSkipped: 2, RouteCollapsed: 3, OutOfScope: 4, TopHosts: []HostCount{{Host: "h", Count: 4}}, SiblingHosts: []HostCount{{Host: "s", Count: 1}},
			HostsOverflow: 1, Excluded: 1, NonHTTP: 1, Dangerous: 2, DangerSamples: []DangerousSample{{URL: "u", Keyword: "exit"}},
			PageCapped: 1, DepthCapped: 2, HostCapped: 3, LateCapped: 4, LeftoverAtStop: 9, LeftoverSeeds: 1},
		Render: &RenderLedger{Rendered: 1, Failed: 1, Timeouts: 1, DialogStalls: 1, RequestCapHits: 1, LinkCapHits: 1, FallbackParses: 1,
			FallbackTruncated: 1, DroppedForms: 1, BrowserRequests: 1, RuntimeLeadsNonGet: 1, RuntimeLeadNames: []NameCount{{Name: "n", Count: 1}},
			StubRenders: 1, StubSkipped: 1},
	}
	b, err := json.Marshal(Summary{Diagnostics: d})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`"diagnostics"`, `"entry"`, `"redirect_host"`, `"error_class"`, `"final_url"`, `"fetch"`, `"attempts"`, `"failures"`, `"errors"`, `"status"`, `"bucket"`,
		`"crawl"`, `"sig_folded"`, `"sig_families"`, `"top_folds"`, `"shape"`, `"fold_overflow"`, `"facet_skipped"`, `"route_collapsed"`,
		`"out_of_scope"`, `"top_hosts"`, `"sibling_hosts"`, `"hosts_overflow"`, `"excluded"`, `"non_http"`, `"dangerous"`, `"danger_samples"`, `"keyword"`,
		`"page_capped"`, `"depth_capped"`, `"host_capped"`, `"late_capped"`, `"leftover_at_stop"`, `"leftover_seeds"`,
		`"render"`, `"pages_rendered"`, `"render_failed"`, `"render_timeouts"`, `"dialog_stalls"`, `"request_cap_hits"`, `"link_cap_hits"`,
		`"fallback_parses"`, `"fallback_truncated"`, `"dropped_forms"`, `"browser_requests_seen"`, `"runtime_leads_nonget"`, `"runtime_lead_names"`,
		`"offsite_stub_renders"`, `"offsite_stub_skipped"`,
	} {
		if !strings.Contains(string(b), key) {
			t.Errorf("JSON 里缺 %s", key)
		}
	}
	var back Summary
	if err := json.Unmarshal(b, &back); err != nil || back.Diagnostics == nil || back.Diagnostics.Crawl.SigFolded != 5 {
		t.Errorf("往返失败: %v %+v", err, back.Diagnostics)
	}

	// 账目不是截断: 不影响 Coverage.Any(), 也不会让 coverage 出现。
	if (&Coverage{}).Any() {
		t.Error("空 coverage 不该算截断")
	}
	if Build(nil, time.Now(), nil, Summary{Diagnostics: d}).Summary.Coverage != nil {
		t.Error("带账目不该顺带产生 coverage")
	}
}

// 老记录 (没有 diagnostics 这一项) 照常读得进来。
func TestOldSummaryWithoutDiagnosticsLoads(t *testing.T) {
	var s Summary
	old := `{"requests":10,"pages":2,"endpoints":1,"injection_points":1,"reflected_points":0,"protected_points":0,
	"payloads_sent":0,"browser_checks":0,"blocked_requests":0,"by_severity":{},"by_kind":{},"by_confidence":{},"coverage":{}}`
	if err := json.Unmarshal([]byte(old), &s); err != nil || s.Diagnostics != nil || s.Pages != 2 {
		t.Errorf("老记录读取失败: %v %+v", err, s)
	}
}
