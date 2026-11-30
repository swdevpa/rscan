package scanner

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
	"github.com/r1s1226/rscan/internal/verify"
)

// TestDOMCoverage 是 DOM 检测能力的验收用例。
//
// 靶场里每一条 DOM 用例都对应一种真实存在的写法: 不同的数据来源
// (片段、查询串、window.name、referrer、postMessage、storage)
// 配上不同的危险接收点 (innerHTML、document.write、eval、Function、
// setAttribute、srcdoc、DOMParser 等)。全找出来才谈得上"覆盖全面"。
func TestDOMCoverage(t *testing.T) {
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 6
	cfg.BrowserPool = 6
	cfg.MaxDepth = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}

	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("无头浏览器不可用: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanDOM(ctx, BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers()))

	found := map[string]*model.Finding{}
	for _, f := range sc.Findings() {
		if f.Kind != model.KindDOM {
			continue
		}
		key := pathOf(f.TriggerURL) + "|" + f.DOMSink
		found[key] = f
	}

	var missed []string
	for _, c := range testapp.DOMCases() {
		hit := false
		for key, f := range found {
			if !strings.HasPrefix(key, c.Path+"|") {
				continue
			}
			// sink 名字允许带前缀, 例如 setAttribute:onerror
			if f.DOMSink == c.Sink || strings.HasPrefix(f.DOMSink, strings.Split(c.Sink, ":")[0]) {
				hit = true
			}
		}
		if !hit {
			missed = append(missed, c.Path+" ("+c.Source+" -> "+c.Sink+")")
		}
	}

	t.Logf("DOM 用例 %d 条, 检出 %d 条", len(testapp.DOMCases()), len(testapp.DOMCases())-len(missed))
	for key, f := range found {
		t.Logf("  命中 %-46s 源=%s 置信度=%s", key, f.DOMSource, f.Confidence)
	}
	for _, m := range missed {
		t.Errorf("漏报 DOM 用例: %s", m)
	}
}

func pathOf(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return "/"
	}
	p := rest[j:]
	if k := strings.IndexAny(p, "?#"); k >= 0 {
		p = p[:k]
	}
	return p
}

// TestTemplateInjection 验证客户端模板注入能被检出。
//
// 模板注入不需要尖括号也不需要引号, 只要一对花括号。
// 普通的字符存活检查完全看不出来 —— 所有特殊字符都可能被转义,
// 而 {{7*7}} 照样会被模板引擎求值。
func TestTemplateInjection(t *testing.T) {
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + testapp.TemplateCase}
	cfg.RateLimit = 0
	cfg.MaxDepth = 0
	cfg.BrowserPool = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("无头浏览器不可用: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanDOM(ctx, BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers()))

	var hit *model.Finding
	for _, f := range sc.Findings() {
		if strings.Contains(f.DOMSink, "template evaluation") {
			hit = f
		}
	}
	if hit == nil {
		var got []string
		for _, f := range sc.Findings() {
			got = append(got, f.DOMSink)
		}
		t.Fatalf("应当检出客户端模板注入, 实际结果: %v", got)
	}
	if hit.Confidence != model.ConfConfirmed {
		t.Errorf("模板求值出结果就是确凿证据, 置信度应为 confirmed, 实际 %s", hit.Confidence)
	}
	if !strings.Contains(hit.Payload, "{{") {
		t.Errorf("载荷应当是模板表达式, 实际 %q", hit.Payload)
	}
}
