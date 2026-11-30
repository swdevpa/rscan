package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/model"
)

// 这组测试钉住复审（对账目功能）证明的几处缺口：
//   - 静默的干净结论：入口带查询串 302 到站外 (页面 1 / 端点 1)、一批页面全是跳去站外的存根 (页面 >= 2),
//     页数和端点数都不满足"只抓到入口"，却一个站内页面都没看过；
//   - 说错原因：站外种子盖过真实的连接失败、被中断 / 预算截断的扫描被说成"纯接口主机"、
//     401/403 只劝人检查地址、truncate 把多字节字符从中间切开。

// stubDiag 造一份"只拿到站外跳转存根"的账目: n 次抓取全是 3xx_outscope。
func stubDiag(n int, entry ...EntryOutcome) *Diagnostics {
	return &Diagnostics{
		Entry: entry,
		Fetch: &FetchHealth{Attempts: n, Status: []StatusCount{{Bucket: "3xx_outscope", Count: n}}},
	}
}

func TestNoUsablePageTruthTable(t *testing.T) {
	for name, c := range map[string]struct {
		d    *Diagnostics
		want bool
	}{
		"没有账目":              {nil, false},
		"没有抓取记录":            {&Diagnostics{}, false},
		"只有尝试数没有结果":         {&Diagnostics{Fetch: &FetchHealth{Attempts: 3}}, false}, // 全被中断: 不是"拿到过存根"
		"全是站外跳转":            {stubDiag(6), true},
		"站外跳转加被拦":           {&Diagnostics{Fetch: &FetchHealth{Attempts: 5, Status: []StatusCount{{Bucket: "3xx_outscope", Count: 3}, {Bucket: "blocked", Count: 2}}}}, true},
		"全是失败":              {&Diagnostics{Fetch: &FetchHealth{Attempts: 4, Failures: 4}}, true},
		"部分失败且没记到响应":        {&Diagnostics{Fetch: &FetchHealth{Attempts: 100, Failures: 1}}, false}, // 其余抓取没留下状态 (被中断), 不能据此判定
		"站外跳转加失败":           {&Diagnostics{Fetch: &FetchHealth{Attempts: 4, Failures: 1, Status: []StatusCount{{Bucket: "3xx_outscope", Count: 3}}}}, true},
		"有一个 2xx 页面":        {&Diagnostics{Fetch: &FetchHealth{Attempts: 6, Status: []StatusCount{{Bucket: "2xx_html", Count: 1}, {Bucket: "3xx_outscope", Count: 5}}}}, false},
		"有 2xx 非 HTML (接口)": {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "2xx_nonhtml", Count: 3}}}}, false},
		"全是 404 (站点的响应)":    {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "404", Count: 3}}}}, false},
		"全是 401/403":        {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "401_403", Count: 3}}}}, false},
		"站内跳转没跟进":           {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "3xx_inscope", Count: 3}}}}, false},
		"零计数的桶不算":           {&Diagnostics{Fetch: &FetchHealth{Attempts: 2, Status: []StatusCount{{Bucket: "2xx_html", Count: 0}, {Bucket: "3xx_outscope", Count: 2}}}}, true},
	} {
		if got := c.d.NoUsablePage(); got != c.want {
			t.Errorf("%s: NoUsablePage = %v, 期望 %v", name, got, c.want)
		}
	}
}

// 形态 (a): 入口带查询串, 302 到站外。存根页也登记了一个带参数的端点 (页面 1 / 端点 1),
// 以前 entryOnly 为假, Trustworthy 为真、警告为空、文本报告写"未发现 XSS 漏洞"。
func TestOffsiteStubWithEndpointIsNotACleanVerdict(t *testing.T) {
	d := stubDiag(1, EntryOutcome{URL: "https://www.t.example/?lang=en", Status: 302, Redirect: "idp.example.net"})
	r := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2, Diagnostics: d})
	if r.Trustworthy() {
		t.Error("只拿到一个站外跳转存根的扫描不可信 (即使它登记了一个带参数的端点)")
	}
	w := r.Warning()
	for _, want := range []string{"idp.example.net", "302", "out of scope", `--scope "idp.example.net"`, "--cookie", "never really got into the site"} {
		if !strings.Contains(w, want) {
			t.Errorf("警告里缺 %q:\n%s", want, w)
		}
	}
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "No vulnerabilities found") || !strings.Contains(buf.String(), "No usable results") {
		t.Errorf("文本报告的结论不对:\n%s", buf.String())
	}
	// 对照: 同样的页数 / 端点数, 但抓到了一个 2xx 页面 (没有账目表示站内页面的情形) 照旧可信, 一个字没变。
	ok := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2, Diagnostics: &Diagnostics{
		Fetch: &FetchHealth{Attempts: 1, Status: []StatusCount{{Bucket: "2xx_html", Count: 1}}},
	}})
	if !ok.Trustworthy() || ok.Warning() != "" {
		t.Errorf("抓到 2xx 页面的单页扫描应当照旧可信: trustworthy=%v warning=%q", ok.Trustworthy(), ok.Warning())
	}
	if plain := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2}); !plain.Trustworthy() {
		t.Error("没有账目时判断必须和改动前一样")
	}
}

// 形态 (b): 页面 >= 2, 抓到的全是跳去同一个站外 (单点登录) 的存根。
func TestManyOffsiteStubsIsNotACleanVerdict(t *testing.T) {
	d := stubDiag(6, EntryOutcome{URL: "https://t.example/", Status: 302, Redirect: "sso.example.net"})
	for _, ep := range []int{0, 3} {
		r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: ep, InjectionPoints: 6, Diagnostics: d})
		if r.Trustworthy() {
			t.Errorf("endpoints=%d: 6 个页面全是站外存根的扫描不可信", ep)
		}
		w := r.Warning()
		for _, want := range []string{"none of the 6 crawled pages", "redirected off-site 6 times", "sso.example.net", "never really got into the site"} {
			if !strings.Contains(w, want) {
				t.Errorf("endpoints=%d: 警告里缺 %q:\n%s", ep, want, w)
			}
		}
		// 不能说成"只抓到入口页"或"纯接口主机" —— 页面不止一个。
		if strings.Contains(w, "only the entry page was crawled") || strings.Contains(w, "API-only host") {
			t.Errorf("endpoints=%d: 多页存根不该用入口页的说法:\n%s", ep, w)
		}
	}
	// 对照: 有一个页面是正常的, 就不再按"没进站点"处理。
	mixed := stubDiag(6)
	mixed.Fetch.Status = []StatusCount{{Bucket: "2xx_html", Count: 1}, {Bucket: "3xx_outscope", Count: 5}}
	r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Diagnostics: mixed})
	if !r.Trustworthy() || r.Warning() != "" {
		t.Errorf("有正常页面的多页扫描应当照旧可信: %v %q", r.Trustworthy(), r.Warning())
	}
	// 被防护设备拦下的情形由 Blocked 分支先说, 不被新分支盖掉。
	bl := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Blocked: 4, Diagnostics: d})
	if !strings.Contains(bl.Warning(), "blocked by WAF") {
		t.Errorf("被拦的警告不该被盖掉: %q", bl.Warning())
	}
}

// Trustworthy 的新语义只影响最后一句话, 不影响退出码依赖的 HasBlocking。
func TestNoUsablePageDoesNotChangeExitCodeInputs(t *testing.T) {
	d := stubDiag(6)
	r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Diagnostics: d})
	for _, sev := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow, model.SevInfo} {
		if r.HasBlocking(sev) {
			t.Errorf("没有任何发现, HasBlocking(%s) 必须为假", sev)
		}
	}
}

// 0 页: 站外 / 危险种子不能盖过真实的连接失败 (入口自己发出过请求、被拒绝连接)。
func TestZeroPageCauseNotShadowedBySkippedSeeds(t *testing.T) {
	d := &Diagnostics{
		Entry: []EntryOutcome{
			{URL: "http://127.0.0.1:1/", Class: ErrClassRefused, Error: "connectex: refused"},
			{URL: "http://elsewhere.example/a", Class: ErrClassSkippedScope},
			{URL: "http://127.0.0.1:1/logout", Class: ErrClassSkippedDangerous},
		},
		Fetch: &FetchHealth{Attempts: 2, Failures: 2, Errors: []ErrorClass{{Class: ErrClassRefused, Count: 2, Example: "connectex: refused"}}},
	}
	w := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d}).Warning()
	if !strings.Contains(w, "connection refused") || strings.Contains(w, "not a single request was sent") {
		t.Errorf("应当说连接被拒绝, 而不是入口被挡在门外:\n%s", w)
	}
	// 对照: 所有入口都被挡下时才说"一个请求都没发"。
	only := &Diagnostics{Entry: []EntryOutcome{
		{URL: "http://elsewhere.example/a", Class: ErrClassSkippedScope},
		{URL: "http://t.example/exit", Class: ErrClassSkippedDangerous},
	}}
	w2 := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: only}).Warning()
	if !strings.Contains(w2, "is out of scope") || !strings.Contains(w2, "not a single request was sent") {
		t.Errorf("全部入口被挡下时应当照旧说明:\n%s", w2)
	}
}

// 只抓到入口页、但扫描是被中断 / 请求预算截断的: 不能说"纯接口主机的典型形态 / 加大深度没有用"。
func TestEntryOnlyStoppedOrBudgetCutIsNotCalledAPIHost(t *testing.T) {
	interrupted := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 200}},
		Crawl: &CrawlLedger{LeftoverAtStop: 18},
	}}
	w := Build(nil, time.Now(), nil, interrupted).Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "18 discovered URLs") || strings.Contains(w, "API-only host") || strings.Contains(w, "Raising the depth will not help") {
		t.Errorf("被中断的扫描应当说中断:\n%s", w)
	}
	seedsOnly := interrupted
	seedsOnly.Diagnostics = &Diagnostics{Crawl: &CrawlLedger{LeftoverSeeds: 3}}
	if w := Build(nil, time.Now(), nil, seedsOnly).Warning(); !strings.Contains(w, "interrupted") {
		t.Errorf("只有后到的种子没处理完也是中断:\n%s", w)
	}
	budget := Summary{Pages: 1, InjectionPoints: 1, Coverage: &Coverage{BudgetExhausted: true}}
	w = Build(nil, time.Now(), nil, budget).Warning()
	if !strings.Contains(w, "request budget") || !strings.Contains(w, "--max-requests") || strings.Contains(w, "API-only host") {
		t.Errorf("预算用尽的扫描应当说预算:\n%s", w)
	}
	both := interrupted
	both.Coverage = &Coverage{BudgetExhausted: true}
	w = Build(nil, time.Now(), nil, both).Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "request budget") {
		t.Errorf("两者都成立时两句都要说:\n%s", w)
	}
	// 入口自己的落点 (站外跳转) 比"被中断"更根本, 仍然先说它。
	redirected := interrupted
	redirected.Diagnostics = &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 302, Redirect: "idp.example.net"}},
		Crawl: &CrawlLedger{LeftoverAtStop: 18},
	}
	if w := Build(nil, time.Now(), nil, redirected).Warning(); !strings.Contains(w, "idp.example.net") {
		t.Errorf("入口被跳走应当先说跳走:\n%s", w)
	}
	// 对照: 既没被中断也没耗尽预算, 还是原来的说明, 一个字没变。
	plain := Build(nil, time.Now(), nil, Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 200}},
	}}).Warning()
	if !strings.Contains(plain, "typical of an API-only host") || !strings.Contains(plain, "Raising the depth will not help") {
		t.Errorf("没有中断 / 预算证据时应当是原来的说明:\n%s", plain)
	}
}

// 401 / 403: 不只是"确认地址写对了" —— 多半要登录态, 或被机器人防护挡了。
func TestEntry401And403MentionAuthAndBotProtection(t *testing.T) {
	for _, st := range []int{401, 403} {
		s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
			Entry: []EntryOutcome{{URL: "https://t.example/", Status: st}},
		}}
		w := Build(nil, time.Now(), nil, s).Warning()
		for _, want := range []string{"entry returned HTTP", "login", "--cookie", "bot protection", "--rate 2", "access denied"} {
			if !strings.Contains(w, want) {
				t.Errorf("%d: 警告里缺 %q:\n%s", st, want, w)
			}
		}
	}
	// 对照: 404 / 500 仍是原来的说法。
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{Entry: []EntryOutcome{{URL: "https://t.example/", Status: 404}}}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if !strings.Contains(w, "entry returned HTTP 404") || strings.Contains(w, "bot protection") {
		t.Errorf("404 不该带登录 / 防护的说法:\n%s", w)
	}
}

// truncate 按字节截断, 但不切断多字节字符; 短串原样返回。
func TestTruncateIsRuneSafe(t *testing.T) {
	s := strings.Repeat("检测", 100) // 每个字 3 字节
	for n := 1; n <= 20; n++ {
		got := truncate(s, n)
		body := strings.TrimSuffix(got, "...")
		if !utf8.ValidString(got) {
			t.Fatalf("n=%d: 截断出了非法 UTF-8: %q", n, got)
		}
		if len(body) > n {
			t.Errorf("n=%d: 截断后正文 %d 字节, 超过上限", n, len(body))
		}
		if !strings.HasPrefix(s, body) {
			t.Errorf("n=%d: 截断结果不是原串的前缀: %q", n, got)
		}
	}
	if got := truncate("abcdef", 6); got != "abcdef" {
		t.Errorf("恰好等长应当原样返回: %q", got)
	}
	if got := truncate("abcdefg", 6); got != "abcdef..." {
		t.Errorf("ASCII 行为不变: %q", got)
	}
	if got := truncate("检", 2); got != "..." { // 上限放不下一个字: 宁可空也不输出半个字符
		t.Errorf("放不下一个字符时应当只剩省略号: %q", got)
	}
}
