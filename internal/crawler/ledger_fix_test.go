package crawler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// 这组测试钉住复审对账目 (ledger.go) 证明的问题:
//   - 内存: 站外主机名、入口跳转主机等"出自目标"的字符串没有长度上限 (500 条 50 KB 主机名的链接让账目多占 27 MB,
//     单次扫描的 Diagnostics JSON 到 600 KB, 还要原样存进网页版历史);
//   - 入口地址超过 120 字节就查不到自己的抓取结果;
//   - 若干分支没有测试 (渲染失败 / 超时的接线、后到种子的账、各层边界上的中断、入口表满 16 项、榜单裁成 10 项)。

// ledgerStringBytes 统计账目里存着的、出自目标的字符串总字节数 (不含映射本身的开销)。
func ledgerStringBytes(l *Ledger) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.entries {
		n += len(e.URL) + len(e.FinalURL) + len(e.Redirect) + len(e.Class) + len(e.Error)
	}
	for _, e := range l.errs {
		n += len(e.Class) + len(e.Example)
	}
	for k, f := range l.folds {
		n += len(k) + len(f.ex)
	}
	for h := range l.hosts {
		n += len(h)
	}
	for _, d := range l.danger {
		n += len(d.URL) + len(d.Keyword)
	}
	for k := range l.leadNames {
		n += len(k)
	}
	return n
}

// ledgerByteBound 是上面那个统计量按各常量算出的理论上界 (再给每类的小开销留点余量)。
func ledgerByteBound() int {
	return maxEntryOutcomes*(3*maxLedgerURLLen+maxHostNameLen+maxErrExampleLen+32) +
		16*(maxErrExampleLen+16) +
		maxLedgerSigs*(maxLedgerKeyLen+maxLedgerURLLen) +
		maxLedgerHosts*maxHostNameLen +
		maxDangerSamples*(maxLedgerURLLen+64) +
		maxRuntimeLeadNames*maxLedgerURLLen
}

func ldTarget(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// 超过 253 字节的"主机名"不是主机: 不进主机表, 当作无法解析的链接计数。
// 正好 253 字节的合法主机照常登记 (对照), 边界上不能多杀。
func TestLedgerRejectsOversizedHostNames(t *testing.T) {
	cfg := ldTarget(t)
	var l Ledger
	label := strings.Repeat("a", 60)
	// 253 字节: 四个 60 字节的标签加三个点 = 243, 再补一个 10 字节的标签 = 254? 先拼再校准长度。
	host253 := strings.Join([]string{label, label, label, label[:57]}, ".") // 60*3+57+3 = 240
	host253 += "." + strings.Repeat("b", maxHostNameLen-len(host253)-1)
	if len(host253) != maxHostNameLen {
		t.Fatalf("构造的主机名长 %d, 期望 %d", len(host253), maxHostNameLen)
	}
	host254 := host253 + "c"

	l.noteRejected(cfg, "http://"+host253+"/ok")
	l.noteRejected(cfg, "http://"+host254+"/too-long")
	pad := strings.Repeat("a", 50000)
	for i := 0; i < 500; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://%s%d.evil.example/p", pad, i))
	}

	l.mu.Lock()
	hosts, nonHTTP, oos := len(l.hosts), l.nonHTTP, l.outOfScope
	_, has253 := l.hosts[host253]
	l.mu.Unlock()
	if !has253 || hosts != 1 {
		t.Errorf("只有 253 字节的合法主机该进表: 表里 %d 项, 含 253 字节主机=%v", hosts, has253)
	}
	if nonHTTP != 501 || oos != 1 {
		t.Errorf("501 个超长主机名应当按无法解析计数: nonHTTP=%d outOfScope=%d", nonHTTP, oos)
	}
	if n := ledgerStringBytes(&l); n > maxHostNameLen+16 {
		t.Errorf("账目里存着 %d 字节的字符串, 超长主机名不该留下任何东西", n)
	}
	// 非法 UTF-8 字节的主机名: 小写化时字节被换成 U+FFFD, 存进表里的一定是合法 UTF-8。
	l.noteRejected(cfg, "http://bad%ff%fe.example.org/")
	l.mu.Lock()
	for h := range l.hosts {
		if !utf8.ValidString(h) {
			t.Errorf("主机表里有非法 UTF-8: %q", h)
		}
	}
	l.mu.Unlock()
}

// 恶意输入把每一类出自目标的字符串都喂到极限: 账目总字节数不超过常量算出的上界,
// 快照序列化成 JSON 后也有明确的字节上界 (网页版把它整个存进历史记录)。
func TestLedgerHostileInputStaysWithinByteBudget(t *testing.T) {
	cfg := ldTarget(t)
	var l Ledger
	huge := strings.Repeat("x", 60000)
	// 入口: 比上限多的地址, 带超长地址 / 最终地址 / 错误文本 / 跳转主机。
	for i := 0; i < maxEntryOutcomes+8; i++ {
		u := fmt.Sprintf("http://t.example/%d/%s", i, huge)
		l.markEntry(u)
		if i%2 == 0 {
			l.noteResponse(u, &httpx.Response{Status: 302, URL: u + "/final"}, strings.Repeat("h", 70000)+".example")
		} else {
			l.noteFetchErr(u, report.ErrClassOther, errors.New(huge))
		}
	}
	// 抓取错误例子、折叠形状 (比表容量多)、站外主机 (比表容量多、每个都拉满 253 字节)、危险样本、运行期线索。
	for i := 0; i < 8; i++ {
		l.noteFetchErr("http://t.example/", fmt.Sprintf("class%d", i), errors.New(huge))
	}
	for i := 0; i < maxLedgerSigs*2; i++ {
		l.noteSigFold(fmt.Sprintf("GET t.example/%d/%s", i, huge), fmt.Sprintf("http://t.example/%d/%s", i, huge))
	}
	hostTail := strings.Repeat("h", maxHostNameLen-20)
	for i := 0; i < maxLedgerHosts*2; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://%07d%s.example/x", i, hostTail))
	}
	for i := 0; i < maxDangerSamples*3; i++ {
		l.noteDangerous(fmt.Sprintf("http://t.example/logout%d/%s", i, huge), "logout")
	}
	for i := 0; i < maxRuntimeLeadNames*2; i++ {
		l.NoteRuntimeLead(fmt.Sprintf("%d/%s", i, huge))
	}

	if got, bound := ledgerStringBytes(&l), ledgerByteBound(); got > bound {
		t.Errorf("账目里的字符串共 %d 字节, 超过按常量算出的上界 %d", got, bound)
	}
	// 上界本身也要卡紧, 否则上面那条断言什么都挡不住: 字符串部分的理论上界不得超过 2 MB
	// (设计时给整个账目估的总预算; 加上映射的开销和去重集合, 实测堆占用最坏约 2.4 MB, 典型约 1.9 MB)。
	// 把形状表调回 2 万项 (5.6 MB) 或主机表调到 4096 项都会在这里失败。
	if ledgerByteBound() > 2<<20 {
		t.Errorf("理论上界 %d 字节超过 2 MB 预算", ledgerByteBound())
	}

	d := l.snapshot(report.CrawlLedger{}, func(string) bool { return true })
	if d == nil || d.Crawl == nil {
		t.Fatalf("没有快照: %+v", d)
	}
	js, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	// 快照里的名单都是前 10 项 / 前 16 项, 每个字符串至多 253 / 160 / 120 字节: 上界约 20 KB。
	const jsonBound = 40 << 10
	if len(js) > jsonBound {
		t.Errorf("Diagnostics JSON %d 字节, 超过 %d (复审实测过 600 KB)", len(js), jsonBound)
	}
	for _, e := range d.Entry {
		if len(e.URL) > maxLedgerURLLen || len(e.FinalURL) > maxLedgerURLLen || len(e.Redirect) > maxHostNameLen || len(e.Error) > maxErrExampleLen {
			t.Errorf("入口落点里有字符串超过上限: url=%d final=%d redirect=%d error=%d", len(e.URL), len(e.FinalURL), len(e.Redirect), len(e.Error))
		}
	}
	for _, h := range append(append([]report.HostCount(nil), d.Crawl.TopHosts...), d.Crawl.SiblingHosts...) {
		if len(h.Host) > maxHostNameLen {
			t.Errorf("榜单里的主机名 %d 字节, 超过 %d", len(h.Host), maxHostNameLen)
		}
	}
	// 表容量: 超出的只计总数。
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hosts) > maxLedgerHosts || len(l.folds) > maxLedgerSigs || len(l.leadNames) > maxRuntimeLeadNames {
		t.Errorf("表超过容量: hosts=%d folds=%d leads=%d", len(l.hosts), len(l.folds), len(l.leadNames))
	}
	if l.hostsOverflow == 0 || l.foldOverflow == 0 {
		t.Errorf("超出容量的部分应当计入溢出: hostsOverflow=%d foldOverflow=%d", l.hostsOverflow, l.foldOverflow)
	}
}

// 真实抓取: 一个页面带一批 50 KB 主机名的链接, 账目 JSON 必须很小, 主机表必须是空的。
func TestLedgerHostileHostsEndToEnd(t *testing.T) {
	pad := strings.Repeat("a", 50000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `<a href="http://%s%d.evil.example/p">x</a>`, pad, i)
		}
		b.WriteString(`<a href="http://127.0.0.2:9/ok">fine</a></body></html>`)
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()
	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("没有账目: %+v", d)
	}
	js, _ := json.Marshal(d)
	if len(js) > 8<<10 {
		t.Errorf("Diagnostics JSON %d 字节, 一个正常大小的账目不该超过 8 KB", len(js))
	}
	if len(d.Crawl.TopHosts) != 1 || d.Crawl.TopHosts[0].Host != "127.0.0.2" {
		t.Errorf("只有正常的站外主机该上榜: %+v", d.Crawl.TopHosts)
	}
	if d.Crawl.NonHTTP != 40 || d.Crawl.OutOfScope != 1 {
		t.Errorf("40 个超长主机名按无法解析计数, 1 个正常站外主机: nonHTTP=%d outOfScope=%d", d.Crawl.NonHTTP, d.Crawl.OutOfScope)
	}
}

// 入口 302 到一个超长主机名: Redirect 被截短 (展示用), 而且仍然记作站外跳转。
func TestLedgerEntryRedirectHostIsClipped(t *testing.T) {
	longHost := strings.Repeat("a", 5000) + ".example"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://"+longHost+"/sso")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || len(d.Entry) != 1 {
		t.Fatalf("入口落点 = %+v", d)
	}
	e := d.Entry[0]
	if e.Status != 302 || e.Redirect == "" || len(e.Redirect) > maxHostNameLen {
		t.Errorf("跳转主机应当被截到 %d 字节以内且不为空: status=%d len=%d", maxHostNameLen, e.Status, len(e.Redirect))
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	if got[bucket3xxOut] != 1 {
		t.Errorf("超长主机的跳转仍然是站外跳转: %v", got)
	}
}

// 来自目标的字符串里的控制字符 (终端转义序列) 和非法 UTF-8 不能原样进报告: 控制字符换成空格,
// 非法字节换成 U+FFFD (否则 JSON 里每个字节膨胀成 6 字节, 终端里的 ESC 还会被当成转义序列执行)。
func TestLedgerStringsAreCleaned(t *testing.T) {
	var l Ledger
	evil := "http://t.example/a\x1b[31mred\x00\x07b\xff\xfec"
	l.markEntry(evil)
	l.noteFetchErr(evil, report.ErrClassOther, errors.New("boom\x1b[2J"+"\xc3"))
	l.noteDangerous(evil+"/logout", "logout")
	l.noteSigFold("GET t.example/\x1b]0;x\x07 []", evil)
	l.NoteRuntimeLead("\x1b[1mlead")
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || len(d.Entry) != 1 || d.Crawl == nil || len(d.Crawl.DangerSamples) != 1 || len(d.Crawl.TopFolds) != 1 || d.Render == nil || len(d.Render.RuntimeLeadNames) != 1 {
		t.Fatalf("前提不成立, 账目不完整: %+v", d)
	}
	js, _ := json.Marshal(d)
	// JSON 里控制字符会被转成 \u00XX; 只要这里没有 \u00 开头的转义 (和原始控制字节), 就说明清理过了。
	if strings.Contains(string(js), `\u00`) || strings.ContainsAny(string(js), "\x1b\x00\x07") {
		t.Errorf("控制字符漏进了账目: %s", js)
	}
	for _, s := range []string{d.Entry[0].URL, d.Entry[0].Error, d.Crawl.DangerSamples[0].URL, d.Crawl.TopFolds[0].Shape, d.Crawl.TopFolds[0].Example, d.Render.RuntimeLeadNames[0].Name} {
		if !utf8.ValidString(s) || strings.ContainsAny(s, "\x1b\x00\x07") {
			t.Errorf("字符串没清干净: %q", s)
		}
	}
	// 对照: 干净的字符串一个字节不变。
	if got := clipClone("http://t.example/path?q=检测", 120); got != "http://t.example/path?q=检测" {
		t.Errorf("干净字符串被改动了: %q", got)
	}
	// 截短不切断多字节字符。
	if got := clipClone(strings.Repeat("检", 100), 10); got != "检检检" || !utf8.ValidString(got) {
		t.Errorf("截短切断了多字节字符: %q", got)
	}
}

// 入口地址超过 120 字节: 抓取结果照样记到它名下 (以前用截短后的地址当键, 永远查不到)。
func TestLedgerEntryOutcomeSurvivesLongURL(t *testing.T) {
	// 单元: 标记、记响应, 地址 300 字节。
	var l Ledger
	long := "http://t.example/" + strings.Repeat("p", 283)
	l.markEntry(long)
	l.noteResponse(long, &httpx.Response{Status: 302, URL: long}, "idp.example.net")
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Status != 302 || d.Entry[0].Redirect != "idp.example.net" {
		t.Fatalf("长入口的结果丢了: %+v", d)
	}
	if len(d.Entry[0].URL) > maxLedgerURLLen {
		t.Errorf("展示用的地址仍要截短: %d 字节", len(d.Entry[0].URL))
	}
	// 失败也一样。
	var l2 Ledger
	l2.markEntry(long)
	l2.noteFetchErr(long, report.ErrClassRefused, errors.New("connection refused"))
	if d := l2.snapshot(report.CrawlLedger{}, nil); d == nil || len(d.Entry) != 1 || d.Entry[0].Class != report.ErrClassRefused {
		t.Errorf("长入口的失败原因丢了: %+v", d)
	}
	// 两个只在 120 字节之后才不同的入口不能被并成一个。
	var l3 Ledger
	a, b := "http://t.example/"+strings.Repeat("p", 200)+"A", "http://t.example/"+strings.Repeat("p", 200)+"B"
	l3.markEntry(a)
	l3.markEntry(b)
	l3.noteResponse(b, &httpx.Response{Status: 404, URL: b}, "")
	d3 := l3.snapshot(report.CrawlLedger{}, nil)
	if d3 == nil || len(d3.Entry) != 1 || d3.Entry[0].Status != 404 {
		t.Errorf("前 120 字节相同的两个入口应当分开记: %+v", d3)
	}

	// 端到端: 113 字节的路径入口 302 到站外, 账目里要有它的跳转主机。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://127.0.0.2:9/sso")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	c := ldRun(t, srv.URL+"/"+strings.Repeat("a", 150), nil)
	de := c.Diagnostics(nil)
	if de == nil || len(de.Entry) != 1 || de.Entry[0].Redirect != "127.0.0.2" || de.Entry[0].Status != 302 {
		t.Errorf("超过 120 字节的入口地址应当照样记下跳转: %+v", de)
	}
}

// 入口表最多 16 项: 第 17 个起不再登记, 它们的结果也不会写到别人名下。
func TestLedgerEntriesCappedAtSixteen(t *testing.T) {
	var l Ledger
	for i := 0; i < maxEntryOutcomes+5; i++ {
		u := fmt.Sprintf("http://t.example/e%d", i)
		l.markEntry(u)
		l.noteResponse(u, &httpx.Response{Status: 200 + i, URL: u}, "")
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if len(d.Entry) != maxEntryOutcomes {
		t.Fatalf("入口落点 %d 项, 期望封顶 %d", len(d.Entry), maxEntryOutcomes)
	}
	if last := d.Entry[len(d.Entry)-1]; last.URL != "http://t.example/e15" || last.Status != 215 {
		t.Errorf("第 16 项不对: %+v", last)
	}
	// 跳过的入口 (noteEntrySkipped) 也受同一个封顶约束。
	l.noteEntrySkipped("http://other.example/x", report.ErrClassSkippedScope)
	if d := l.snapshot(report.CrawlLedger{}, nil); len(d.Entry) != maxEntryOutcomes {
		t.Errorf("表满之后 noteEntrySkipped 不该再加: %d", len(d.Entry))
	}
	// 重复登记同一个入口不占新名额, 也不清掉已有的结果。
	var l2 Ledger
	l2.markEntry("http://t.example/a")
	l2.noteResponse("http://t.example/a", &httpx.Response{Status: 301, URL: "http://t.example/a"}, "")
	l2.markEntry("http://t.example/a")
	if d := l2.snapshot(report.CrawlLedger{}, nil); len(d.Entry) != 1 || d.Entry[0].Status != 301 {
		t.Errorf("重复登记应当是空操作: %+v", d)
	}
}

// 折叠榜单裁成前 10 类, 按次数降序; 类数 (SigFamilies) 仍是全部。
func TestLedgerTopFoldsTrimmedToTen(t *testing.T) {
	var l Ledger
	const families = 15
	for f := 0; f < families; f++ {
		for n := 0; n <= f; n++ { // 形状 f 被折叠 f+1 次
			l.noteSigFold(fmt.Sprintf("GET t.example/f%02d [id]", f), fmt.Sprintf("http://t.example/f%02d?id=%d", f, n))
		}
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || d.Crawl == nil {
		t.Fatal("没有地址账")
	}
	c := d.Crawl
	if c.SigFamilies != families || len(c.TopFolds) != ledgerTopK {
		t.Fatalf("类数应当是全部 %d, 榜单裁成 %d: families=%d top=%d", families, ledgerTopK, c.SigFamilies, len(c.TopFolds))
	}
	if c.TopFolds[0].Shape != "GET t.example/f14 [id]" || c.TopFolds[0].Count != 15 {
		t.Errorf("榜首应当是折叠最多的形状: %+v", c.TopFolds[0])
	}
	if c.TopFolds[ledgerTopK-1].Count != 6 {
		t.Errorf("第 10 名应当是折叠 6 次的形状 (f05): %+v", c.TopFolds[ledgerTopK-1])
	}
	for i := 1; i < len(c.TopFolds); i++ {
		if c.TopFolds[i].Count > c.TopFolds[i-1].Count {
			t.Errorf("榜单没有降序: %+v", c.TopFolds)
		}
	}
	// 并列时按形状名排, 结果确定。
	var l2 Ledger
	for _, s := range []string{"b", "a", "c"} {
		l2.noteSigFold("GET "+s, "http://t/"+s)
	}
	top := l2.snapshot(report.CrawlLedger{}, nil).Crawl.TopFolds
	if top[0].Shape != "GET a" || top[2].Shape != "GET c" {
		t.Errorf("并列时应当按形状名排序: %+v", top)
	}
}

// ---- 渲染失败 / 超时的接线 (Crawler 据渲染器返回的错误填渲染账) ----

type ldErrRenderer struct {
	err    error
	cancel context.CancelFunc // 非空时, 返回错误前先取消扫描 (模拟用户中途停止)
}

func (r *ldErrRenderer) Render(context.Context, string) (RenderResult, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return RenderResult{}, r.err
}

func TestLedgerRenderFailureWiring(t *testing.T) {
	srv, _ := hitServer(t, func(string) string { return "<html><body>plain</body></html>" })
	cases := []struct {
		name                    string
		err                     error
		wantFailed, wantTimeout int
	}{
		{"超时", context.DeadlineExceeded, 1, 1},
		{"超时 (被包了一层)", fmt.Errorf("render: %w", context.DeadlineExceeded), 1, 1},
		{"一般错误", errors.New("chrome crashed"), 1, 0},
		{"成功", nil, 0, 0},
	}
	for _, c := range cases {
		cr := ldRun(t, srv.URL+"/", func(_ *config.Config, cw *Crawler) { cw.Renderer = &ldErrRenderer{err: c.err} })
		r := cr.Diagnostics(nil).Render
		if r == nil || r.Rendered != 1 || r.Failed != c.wantFailed || r.Timeouts != c.wantTimeout {
			t.Errorf("%s: 渲染账 = %+v, 期望 渲染 1 / 失败 %d / 超时 %d", c.name, r, c.wantFailed, c.wantTimeout)
		}
	}
	// 扫描被用户中途停止时渲染器返回的错误不是目标的毛病: 不记失败 / 超时。
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cw := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cw.Renderer = &ldErrRenderer{err: context.DeadlineExceeded, cancel: cancel}
	_ = cw.Run(ctx)
	if r := cw.Diagnostics(nil).Render; r == nil || r.Rendered != 1 || r.Failed != 0 || r.Timeouts != 0 {
		t.Errorf("被取消时的渲染错误不该算失败: %+v", r)
	}
}

// ---- 后到种子的账 ----

// 起始之后才送进来的种子 (归档查询是并行跑的) 里的站外地址和危险地址, 与抓取中发现的一样记账。
func TestLedgerLateSeedsAreAccounted(t *testing.T) {
	srv, _ := hitServer(t, func(p string) string {
		if p == "/" {
			return "<html><body>no links here</body></html>"
		}
		return "<html><body>seed page</body></html>"
	})
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 2
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cw := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)
	gate := make(chan struct{})
	cw.SetSeedGate(gate)
	// 起始前送进来的一批, 和主循环结束之后才到的一批 (入口页没有链接, 主循环立刻结束, 进入等种子的状态)。
	cw.AddSeeds([]string{"http://127.0.0.8:9/early-offsite", srv.URL + "/exit-poll"})
	go func() {
		time.Sleep(300 * time.Millisecond)
		cw.AddSeeds([]string{"http://127.0.0.9:9/late-offsite", srv.URL + "/logout", srv.URL + "/late-ok"})
		close(gate)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	d := cw.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("没有地址账: %+v", d)
	}
	c := d.Crawl
	hosts := map[string]int{}
	for _, h := range c.TopHosts {
		hosts[h.Host] = h.Count
	}
	if c.OutOfScope != 2 || hosts["127.0.0.8"] != 1 || hosts["127.0.0.9"] != 1 {
		t.Errorf("两批种子里的站外地址都该记账: outOfScope=%d hosts=%v", c.OutOfScope, hosts)
	}
	samples := ""
	for _, s := range c.DangerSamples {
		samples += s.URL + " "
	}
	if c.Dangerous != 2 || !strings.Contains(samples, "/exit-poll") || !strings.Contains(samples, "/logout") {
		t.Errorf("两批种子里的危险地址都该记账: dangerous=%d samples=%v", c.Dangerous, c.DangerSamples)
	}
	// 对照: 正常的后到种子照常被抓 (账目不改变抓取结果)。
	found := false
	for _, p := range cw.Pages() {
		if strings.HasSuffix(p, "/late-ok") {
			found = true
		}
	}
	if !found {
		t.Errorf("后到的正常种子应当照样抓到: %v", cw.Pages())
	}
}

// ---- 各层边界上的中断 ----

// ldCancelAtFirstPage 跑一次抓取, 在入口页抓完 (响应已读完、链接尚未入队) 的那一刻取消扫描。
// 用 Progress 回调而不是服务端 handler 里取消: 回调发生在响应读完之后, 不会让这次抓取本身失败, 次序是确定的。
func ldCancelAtFirstPage(t *testing.T, maxDepth int, links int, setup func(*Crawler, context.CancelFunc)) (*Crawler, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "<html><body>leaf</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			// 三个字母的名字: 路径各不相同, 端点形状也各不相同, 不会被折叠
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = maxDepth
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fired := false
	c.Progress = func(done, queued int, target, note string) {
		if !fired && strings.HasPrefix(note, "status ") {
			fired = true
			cancel()
		}
	}
	if setup != nil {
		setup(c, cancel)
	}
	err := c.Run(ctx)
	return c, err
}

// 循环顶部: 入口页抓完时被中断, 下一层已经排好的 20 个地址一个都没抓 —— 全记在"中断时排队"里。
func TestLedgerLeftoverAtLoopTopBoundary(t *testing.T) {
	c, err := ldCancelAtFirstPage(t, 3, 20, nil)
	if err == nil {
		t.Fatal("上下文已取消, Run 应当返回错误")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Fatalf("循环顶部被中断时, 排好的 20 个地址应当记入账目: %+v", d)
	}
	if d.Fetch == nil || d.Fetch.Attempts != 1 {
		t.Errorf("只抓了入口页: %+v", d.Fetch)
	}
	// 对照: 同样的站点不被中断, 没有排队余量。
	if d2 := ldRun(t, ldPlainSite(t, 20)+"/", nil).Diagnostics(nil); d2.Crawl != nil && d2.Crawl.LeftoverAtStop != 0 {
		t.Errorf("没被中断却有排队余量: %+v", d2.Crawl)
	}
}

// ldPlainSite 起一个"首页 20 个互不相同的链接"的站点, 返回地址。
func ldPlainSite(t *testing.T, links int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			fmt.Fprint(w, "<html><body>leaf</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// 深度用完的那一层: MaxDepth=0 时入口页就是最后一层, 它引出的 20 个地址既是深度没展开的、
// 也是中断时还排着队的 (两本账各记一次, 见 Run 里的注释)。
func TestLedgerLeftoverAtDepthEndBoundary(t *testing.T) {
	c, err := ldCancelAtFirstPage(t, 0, 20, nil)
	if err == nil {
		// 深度循环正常退出时 Run 返回 nil (后到种子那一段不返回错误), 这里不要求错误。
		t.Log("Run 返回 nil (深度用完后正常结束)")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("没有地址账: %+v", d)
	}
	if d.Crawl.DepthCapped != 20 {
		t.Fatalf("前提: 深度上限应当截下 20 个地址, 实际 %d", d.Crawl.DepthCapped)
	}
	if d.Crawl.LeftoverAtStop != 20 {
		t.Errorf("恰好在最后一层被中断: 这 20 个地址也该记入\"中断时排队\", 实际 %d", d.Crawl.LeftoverAtStop)
	}
	// 对照: 同样的深度截断但没有被中断, 只记深度账。
	srv := ldPlainSite(t, 20)
	c2 := ldRun(t, srv+"/", func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 0 })
	d2 := c2.Diagnostics(nil)
	if d2.Crawl.DepthCapped != 20 || d2.Crawl.LeftoverAtStop != 0 {
		t.Errorf("没被中断: depthCapped=%d leftover=%d, 期望 20 / 0", d2.Crawl.DepthCapped, d2.Crawl.LeftoverAtStop)
	}
}

// 后到种子的波次里被中断: 刚排好、还没抓的下一层记入"中断时排队"。
func TestLedgerLeftoverAtLateSeedsBoundary(t *testing.T) {
	// 入口页没有链接, 主循环立刻结束并等种子; 种子页 (/seed) 有 20 个链接, 抓完它就中断。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/seed" {
			fmt.Fprint(w, "<html><body>nothing</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	gate := make(chan struct{})
	c.SetSeedGate(gate)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c.Progress = func(done, queued int, target, note string) {
		if strings.Contains(target, "/seed") && strings.HasPrefix(note, "status ") {
			cancel()
		}
	}
	go func() {
		time.Sleep(300 * time.Millisecond) // 主循环早已结束, 这批是真正的"后到种子"
		c.AddSeeds([]string{srv.URL + "/seed"})
		close(gate)
	}()
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Errorf("后到种子的波次被中断: 种子页引出的 20 个地址应当记入账目: %+v", d)
	}
}
