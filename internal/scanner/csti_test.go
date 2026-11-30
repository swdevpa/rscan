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
	"github.com/r1s1226/rscan/internal/testapp"
	"github.com/r1s1226/rscan/internal/verify"
)

// 模板注入的载荷不能自己带着判据。
//
// 判定方式是"在页面 HTML 里搜得到标记串"。如果载荷里就写死了那串字面量,
// 那么任何把输入回显出来的页面 —— 哪怕只是 textContent, 根本不是漏洞 ——
// 都会被判成"模板已求值"。
//
// 这条守的是一次真实误报: vibe.example.com 被报成"已确认执行", 实际只是
// 页面把 location.hash 回显了出来, 换成 alert 载荷根本不弹。
// 正确做法是让标记由表达式算出来 (比如 42*42 拼成 1764),
// 标记出现在页面上就只可能是求值的结果。
func TestTemplatePayloadsDoNotCarryTheirOwnMarker(t *testing.T) {
	const marker = "__RSCAN_EVAL_1764__"
	for _, p := range templatePayloads() {
		if strings.Contains(p, marker) {
			t.Errorf("载荷自带判据标记, 任何回显页面都会被误判为已求值:\n  %s", p)
		}
	}
}

// 反过来: 每条载荷都必须真的能算出那串标记, 否则真漏洞会被漏掉。
func TestTemplatePayloadsComputeTheMarker(t *testing.T) {
	for _, p := range templatePayloads() {
		if !strings.Contains(p, "__RSCAN_EVAL_") {
			t.Errorf("载荷里没有标记前缀, 求值结果无法被识别: %s", p)
		}
		if !strings.Contains(p, "42*42") {
			t.Errorf("标记的数字部分应当由表达式算出而不是写死: %s", p)
		}
	}
}

// 端到端: 只把片段当纯文本回显的页面, 一条模板注入都不该报。
//
// 诱饵页带着 Vue 的 data-v-app 标记, 所以框架检测会通过, 模板注入探测会真的跑起来;
// 但它没有模板编译器, 片段只是被塞进 textContent。Vue 3 的生产构建正是这样。
// 判据写错的话这里会报出一条"已确认执行"。
func TestEchoOnlyPageIsNotTemplateInjection(t *testing.T) {
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + testapp.EchoCase}
	cfg.RateLimit = 0
	cfg.MaxDepth = 0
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

	for _, f := range sc.Findings() {
		if strings.Contains(f.Param, "template") {
			t.Errorf("纯文本回显被误报成模板注入:\n  地址 %s\n  载荷 %s\n  证据 %s",
				f.URL, f.Payload, f.Evidence)
		}
	}
}
