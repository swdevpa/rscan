package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// 只记日志的 Sink。
type logSink struct {
	mu   sync.Mutex
	logs []string
}

func (l *logSink) Log(f string, a ...any) {
	l.mu.Lock()
	l.logs = append(l.logs, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}
func (l *logSink) Verbose(string, ...any)                 {}
func (l *logSink) CrawlProgress(int, int, string, string) {}
func (l *logSink) ScanProgress(scanner.Event)             {}
func (l *logSink) Finding(*model.Finding, int)            {}

type fakeVer struct{ scanner.Verifier }

type nopCrawler struct{ enabled bool }

func (n *nopCrawler) EnableDOMFeed() { n.enabled = true }

// 条件不满足时说明原因并按默认流程走 (不启动, 不打开爬虫的登记); 没带选项时一个字都不多说。
func TestParallelDOMNotApplicableReasons(t *testing.T) {
	cfg := config.Default()
	cfg.EnableDOM = true
	cfg.BrowserPool = 4
	b := &verify.Browser{}
	var ver scanner.Verifier = fakeVer{}

	cases := []struct {
		name    string
		opts    Options
		cfg     func(c *config.Config)
		ver     scanner.Verifier
		browser *verify.Browser
		want    string
	}{
		{"没浏览器", Options{ParallelDOM: true}, nil, nil, nil, "no browser available or DOM testing is off"},
		{"关了 DOM 检测", Options{ParallelDOM: true}, func(c *config.Config) { c.EnableDOM = false }, ver, b, "no browser available or DOM testing is off"},
		{"顺序模式", Options{ParallelDOM: true, Sequential: true}, nil, ver, b, "test after crawl was chosen (sequential mode)"},
		{"验证模式", Options{ParallelDOM: true, Confirm: true}, nil, ver, b, "confirm mode (--confirm) does not run in parallel"},
		{"标签页只有一个", Options{ParallelDOM: true}, func(c *config.Config) { c.BrowserPool = 1 }, ver, b, "only 1 browser tab, no free slot to share"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := *cfg
			if c.cfg != nil {
				c.cfg(&cf)
			}
			if got := parallelDOMBlocker(c.opts, &cf, c.ver, c.browser); got != c.want {
				t.Fatalf("原因 %q, 想要 %q", got, c.want)
			}
			sink := &logSink{}
			nc := &nopCrawler{}
			dom := startParallelDOM(context.Background(), c.opts, &cf, c.ver, c.browser, nil, nc, scanner.DOMStreamOptions{}, sink)
			if dom != nil || nc.enabled {
				t.Fatal("不该启用, 也不该打开爬虫的完成页面登记")
			}
			if len(sink.logs) != 1 || !strings.HasPrefix(sink.logs[0], "Parallel DOM not enabled: "+c.want+", using the default flow") {
				t.Fatalf("应当恰好一行原因: %q", sink.logs)
			}
		})
	}

	// 条件齐全 (引擎在这之后才会真的启动) / 没带选项 / ctx 已取消: 阻塞原因为空, 不输出任何东西
	if got := parallelDOMBlocker(Options{ParallelDOM: true}, cfg, ver, b); got != "" {
		t.Fatalf("条件齐全时不该有阻塞原因: %q", got)
	}
	sink := &logSink{}
	if dom := startParallelDOM(context.Background(), Options{}, cfg, ver, b, nil, &nopCrawler{}, scanner.DOMStreamOptions{}, sink); dom != nil || len(sink.logs) != 0 {
		t.Fatalf("没带选项时必须完全无声: %v %q", dom, sink.logs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if dom := startParallelDOM(ctx, Options{ParallelDOM: true}, cfg, ver, b, nil, &nopCrawler{}, scanner.DOMStreamOptions{}, sink); dom != nil || len(sink.logs) != 0 {
		t.Fatalf("ctx 已取消时静默跳过: %v %q", dom, sink.logs)
	}
}
