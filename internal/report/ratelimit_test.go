package report

import (
	"bytes"
	"encoding/json"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func rlReport(sum Summary) *Report {
	return Build([]string{"https://t.example/"}, time.Now(), nil, sum)
}

func rlTextOf(r *Report) string {
	var b bytes.Buffer
	r.WriteText(&b)
	return b.String()
}

// Coverage 的 JSON: 新字段固定键名、全零时一个都不出现 (历史文件和命令行 JSON 不变样); 老记录能读回来。
func TestRateLimitCoverageJSON(t *testing.T) {
	b, _ := json.Marshal(Coverage{PagesCapped: 3})
	for _, key := range []string{"rate_limit", "probes_inconclusive", "aux_inconclusive", "passive_rate_limited"} {
		if strings.Contains(string(b), key) {
			t.Errorf("没有限速时不该出现 %q: %s", key, b)
		}
	}
	full := Coverage{
		RateLimitedRequests: 400, ProbesInconclusive: 30, AuxInconclusive: 2, RateLimitedPages: 366, PassiveRateLimited: 35,
		RateLimitSustained: true,
		RateLimitedHosts:   []RateLimitHost{{Host: "www.example.com", Count: 366, Requests: 516, Pages: 366, Inconclusive: 30, Aux: 2, RetryAfterSecs: 60}},
	}
	b, _ = json.Marshal(full)
	for _, key := range []string{`"rate_limited_requests":400`, `"probes_inconclusive":30`, `"aux_inconclusive":2`, `"rate_limited_pages":366`,
		`"passive_rate_limited":35`, `"rate_limit_sustained":true`, `"host":"www.example.com"`, `"count":366`, `"requests":516`,
		`"pages":366`, `"inconclusive":30`, `"retry_after_s":60`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("JSON 里应有 %s: %s", key, b)
		}
	}
	var back Coverage
	if err := json.Unmarshal(b, &back); err != nil || back.RateLimitedRequests != 400 || len(back.RateLimitedHosts) != 1 {
		t.Errorf("往返失败: %v %+v", err, back)
	}
	// 老记录 (没有这些键) 读得进来, 全零。
	var old Coverage
	if err := json.Unmarshal([]byte(`{"pages_capped":5,"budget_exhausted":true}`), &old); err != nil || old.RateLimitNotable() || old.RateLimitedRequests != 0 {
		t.Errorf("老记录读取失败: %v %+v", err, old)
	}
}

// Any(): 有探测因限速无法判断、辅助探测无法判断、或持续限速时为真; 偶发的限速计数 (不写进留档) 不算。
func TestCoverageAnyKnowsRateLimit(t *testing.T) {
	for name, c := range map[string]Coverage{
		"probes":    {ProbesInconclusive: 1},
		"aux":       {AuxInconclusive: 1},
		"sustained": {RateLimitSustained: true},
	} {
		c := c
		if !c.Any() {
			t.Errorf("%s: Any() 应为真", name)
		}
	}
	for name, c := range map[string]Coverage{
		"空":         {},
		"只有被拒页面数":   {RateLimitedPages: 3},
		"只有归档限速":    {PassiveRateLimited: 40},
		"只有主机明细和总数": {RateLimitedRequests: 4, RateLimitedHosts: []RateLimitHost{{Host: "a", Count: 4}}},
	} {
		c := c
		if c.Any() {
			t.Errorf("%s: Any() 不该为真 (本身不构成覆盖缺口)", name)
		}
	}
}

func TestRateLimitHostSustained(t *testing.T) {
	cases := []struct {
		h    RateLimitHost
		want bool
	}{
		{RateLimitHost{Count: 19, Requests: 100000}, false},
		{RateLimitHost{Count: 20, Requests: 100000}, true},
		{RateLimitHost{Count: 4, Requests: 4}, false},
		{RateLimitHost{Count: 5, Requests: 100}, true},
		{RateLimitHost{Count: 5, Requests: 101}, false},
		{RateLimitHost{Count: 5, Requests: 0}, false},
	}
	for _, c := range cases {
		if got := c.h.Sustained(); got != c.want {
			t.Errorf("%+v: Sustained = %v, 应为 %v", c.h, got, c.want)
		}
	}
}

// 缺口大 (无法判断的点 >= 注入点的 20%, 或被拒的页面 >= 页面的 20%): Trustworthy 为假, Warning 点明限速,
// 文本报告不能印「未发现 XSS 漏洞。」。缺口小: 结论可信, 但说明单独成段, 结尾那句带上前提。
func TestRateLimitLargeGapIsNotTrustworthy(t *testing.T) {
	mk := func(points, inconclusive, pages, limitedPages int) *Report {
		return rlReport(Summary{
			Requests: 2000, Pages: pages, Endpoints: 50, InjectionPoints: points,
			Coverage: &Coverage{RateLimitedRequests: 400, ProbesInconclusive: inconclusive, RateLimitedPages: limitedPages, RateLimitSustained: true,
				RateLimitedHosts: []RateLimitHost{{Host: "www.example.com", Count: 400, Requests: 1000, RetryAfterSecs: 30}}},
		})
	}

	large := mk(100, 20, 100, 0) // 20% 无法判断
	if large.Trustworthy() {
		t.Error("20% 的注入点无法判断: 不可信")
	}
	w := large.Warning()
	for _, want := range []string{"the target is rate limiting (HTTP 429)", "400 requests rejected (40% of requests to www.example.com)", "20 probe points could not be decided (this is not \"no reflection\")",
		"asked to wait up to 30 seconds", "<= 3", "concurrency to 2-4", "allow the scanner's source IP"} {
		if !strings.Contains(w, want) {
			t.Errorf("警告里应有 %q:\n%s", want, w)
		}
	}
	out := rlTextOf(large)
	if strings.Contains(out, "No vulnerabilities found") || !strings.Contains(out, "No usable results") {
		t.Errorf("缺口大时不能印「未发现」:\n%s", out)
	}
	if strings.Count(out, "the target is rate limiting (HTTP 429)") != 1 {
		t.Errorf("同一段说明不该印两遍:\n%s", out)
	}

	pagesGap := mk(100, 0, 100, 25) // 25% 的页面抓取被拒
	if pagesGap.Trustworthy() || !strings.Contains(pagesGap.Warning(), "25 page fetches were rejected") {
		t.Errorf("被拒页面占 25%%: 应不可信并写出页数\n%s", pagesGap.Warning())
	}

	small := mk(1000, 5, 100, 3) // 0.5% 无法判断、3% 页面被拒: 可信, 但要交代
	if !small.Trustworthy() {
		t.Error("缺口很小: 结论仍可信")
	}
	if small.Warning() != "" {
		t.Errorf("缺口小时 Warning 保持空 (可信 => 没有告警): %q", small.Warning())
	}
	out = rlTextOf(small)
	if !strings.Contains(out, "the target is rate limiting (HTTP 429)") || !strings.Contains(out, "No vulnerabilities found (except for the rate limited parts") {
		t.Errorf("缺口小时说明单独成段, 结尾带上前提:\n%s", out)
	}
	if strings.Contains(out, "No vulnerabilities found.") {
		t.Errorf("不能印干巴巴的「未发现 XSS 漏洞。」:\n%s", out)
	}
}

// 一个页面都没取到而目标在限速: 说限速, 不说「目标不可达」; 被拦占主导时仍说被拦。
func TestZeroPagesWithRateLimitWarning(t *testing.T) {
	cov := &Coverage{RateLimitedRequests: 4, RateLimitSustained: true, RateLimitedHosts: []RateLimitHost{{Host: "t.example", Count: 4, Requests: 4}}}
	r := rlReport(Summary{Requests: 4, Coverage: cov, Blocked: 4}) // 又短又没标题的 429 也被数进了「被拦」
	w := r.Warning()
	if !strings.Contains(w, "Scan could not run: not a single page was fetched because the target is rate limiting (HTTP 429), not because it is unreachable") || strings.Contains(w, "Check that the target is reachable") ||
		strings.Contains(w, "blocked by WAF") {
		t.Errorf("0 页 + 限速:\n%s", w)
	}
	r = rlReport(Summary{Requests: 40, Coverage: cov, Blocked: 40}) // 被拦远多于限速: 仍是被拦
	if w := r.Warning(); !strings.Contains(w, "blocked by WAF") || strings.Contains(w, "the target is rate limiting") {
		t.Errorf("被拦占主导时仍说被拦:\n%s", w)
	}
	r = rlReport(Summary{Requests: 4}) // 没有留档: 老话
	if w := r.Warning(); !strings.Contains(w, "Check that the target is reachable") {
		t.Errorf("没有限速痕迹时保持原话:\n%s", w)
	}
	if rlReport(Summary{Requests: 4, Coverage: cov}).Trustworthy() {
		t.Error("0 页不可信")
	}
}

// 没有限速: 文本报告、Warning、Trustworthy 与以前完全一样。
func TestNoRateLimitReportUnchanged(t *testing.T) {
	r := rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20, Coverage: &Coverage{PagesCapped: 3}})
	if r.RateLimitNote() != "" || !r.Trustworthy() || r.Warning() != "" {
		t.Errorf("没有限速时应保持原样: note=%q trust=%v warn=%q", r.RateLimitNote(), r.Trustworthy(), r.Warning())
	}
	if out := rlTextOf(r); !strings.Contains(out, "\nNo vulnerabilities found.\n") || strings.Contains(out, "rate limit") {
		t.Errorf("文本报告应保持原样:\n%s", out)
	}
	var nilCov *Coverage
	if nilCov.RateLimitText() != "" || nilCov.RateLimitNotable() {
		t.Error("nil 的 Coverage 不该有限速说明")
	}
}

// 主机名来自目标: 终端文本里控制字符换成空格; HTML 报告里被转义。
func TestRateLimitHostNamesAreSanitized(t *testing.T) {
	evil := "<img src=x onerror=alert(1)>\x1b[31m.example.com"
	r := rlReport(Summary{
		Requests: 500, Pages: 10, Endpoints: 5, InjectionPoints: 20,
		Coverage: &Coverage{RateLimitedRequests: 300, ProbesInconclusive: 10, RateLimitSustained: true,
			RateLimitedHosts: []RateLimitHost{{Host: evil, Count: 300, Requests: 500}}},
	})
	if strings.ContainsRune(rlTextOf(r), 0x1b) {
		t.Error("终端文本里不该带控制字符")
	}
	path := filepath.Join(t.TempDir(), "r.html")
	if err := r.WriteHTML(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	html := string(b)
	if strings.Contains(html, "<img src=x") || !strings.Contains(html, "&lt;img src=x") {
		t.Errorf("HTML 报告里主机名必须转义")
	}
	if !strings.Contains(html, "the target is rate limiting (HTTP 429)") {
		t.Errorf("HTML 报告应有限速说明")
	}
}

// HTML 模板: 没有限速时输出与改动前的模板逐字节相同 (不多一行空白); 有限速时多出一个 warn 块。
func TestHTMLReportByteIdenticalWithoutRateLimit(t *testing.T) {
	// 改动前的模板 = 把新增的两处还原。第一处必须紧贴在原有 Warning 块的末尾 (同一行, 中间没有任何空白),
	// 否则没有限速说明时也会多出一行空白; 还原之后必须正好是改动前的那一段 (Warning 行、一个空行、下一块)。
	const warnLine = "  {{with .Warning}}<div class=\"warn\">{{.}}</div>{{end}}"
	const noteBlock = "{{with .RateLimitNote}}\n  <div class=\"warn\">{{.}}</div>{{end}}"
	if !strings.Contains(htmlTemplate, warnLine+noteBlock+"\n\n  {{if not .Findings}}") {
		t.Fatalf("限速说明块必须紧贴在 Warning 块之后 (同一行, 不带任何空白)")
	}
	base := strings.Replace(htmlTemplate, noteBlock, "", 1)
	base = strings.Replace(base, "vulnerabilities found{{if .RateLimitNote}} (except for the rate limited parts that could not be checked, see the note above){{end}}.", "vulnerabilities found.", 1)
	if base == htmlTemplate || strings.Contains(base, "RateLimitNote") || !strings.Contains(base, warnLine+"\n\n  {{if not .Findings}}") {
		t.Fatalf("没能还原出改动前的模板, 测试失效")
	}
	render := func(src string, r *Report) string {
		tmpl, err := template.New("report").Funcs(template.FuncMap{
			"sev": severityLabel, "kind": kindLabel, "conf": confidenceLabel, "ctx": contextLabel,
			"sevClass": func(s model.Severity) string { return string(s) }, "inc": func(i int) int { return i + 1 },
		}).Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := tmpl.Execute(&b, r); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	f := &model.Finding{Kind: model.KindReflected, Severity: model.SevHigh, Confidence: model.ConfInjectable, URL: "https://t.example/x?q=1",
		Method: "GET", Param: "q", Context: model.CtxHTMLText, Remediation: "fix"}
	reports := map[string]*Report{
		"无发现可信":   rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20}),
		"无发现有告警":  rlReport(Summary{Requests: 100, Pages: 0}),
		"有发现":     Build([]string{"https://t.example/"}, time.Now(), []*model.Finding{f}, Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20}),
		"有别的截断留档": rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20, Coverage: &Coverage{PagesCapped: 3}}),
	}
	for name, r := range reports {
		r.StartedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		r.Duration = "1s"
		if got, want := render(htmlTemplate, r), render(base, r); got != want {
			t.Errorf("%s: 没有限速时 HTML 必须与改动前逐字节相同", name)
		}
	}
	// 有限速: 多出一个 warn 块, 且「无发现」的结尾句带上前提。
	lim := rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 1000,
		Coverage: &Coverage{RateLimitedRequests: 6, ProbesInconclusive: 2, RateLimitSustained: true,
			RateLimitedHosts: []RateLimitHost{{Host: "t.example", Count: 6, Requests: 100}}}})
	lim.StartedAt = reports["无发现可信"].StartedAt
	lim.Duration = "1s"
	got := render(htmlTemplate, lim)
	if strings.Count(got, `<div class="warn">`) != 1 || !strings.Contains(got, "No vulnerabilities found (except for the rate limited parts that could not be checked, see the note above).") {
		t.Errorf("有限速的 HTML 应有一个限速说明块和带前提的结尾句")
	}
}
