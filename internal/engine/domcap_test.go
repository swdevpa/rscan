package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// capDOMTargets 的判据: 0 表示不限, 正数表示截断, 截断时必须说明。
func TestCapDOMTargets(t *testing.T) {
	mk := func(n int) []scanner.DOMTarget {
		out := make([]scanner.DOMTarget, n)
		for i := range out {
			out[i] = scanner.DOMTarget{URL: fmt.Sprintf("http://x/%d", i)}
		}
		return out
	}

	// 0 与负数都表示不限 —— 后者是防御性的: 万一有人算出负数,
	// 不该把目标整片清空。
	for _, cap := range []int{0, -1} {
		if got := capDOMTargets(mk(50), cap, quietSink{}); len(got) != 50 {
			t.Errorf("上限 %d 应当不限, 得到 %d 个", cap, len(got))
		}
	}

	// 刚好等于上限时不该截断。
	if got := capDOMTargets(mk(10), 10, quietSink{}); len(got) != 10 {
		t.Errorf("刚好等于上限时不该截断, 得到 %d", len(got))
	}

	// 超了要截, 并且把"少测了多少"在日志里说清楚。
	sink := &captureSink{}
	got := capDOMTargets(mk(3685), 300, sink)
	if len(got) != 300 {
		t.Fatalf("应当截到 300 个, 得到 %d", len(got))
	}
	// 从头取: 前面的目标是爬虫先找到的, 优先级更高。
	if got[0].URL != "http://x/0" || got[299].URL != "http://x/299" {
		t.Errorf("截断应当从头取: 首=%s 末=%s", got[0].URL, got[299].URL)
	}
	joined := strings.Join(sink.logs, "\n")
	if len(sink.logs) == 0 {
		t.Fatal("截断时必须在日志里说明 —— 不说的话使用者会以为没测到的部分没问题")
	}
	for _, want := range []string{"3685", "300", "3385", "does not mean they are free of issues"} {
		if !strings.Contains(joined, want) {
			t.Errorf("截断说明里应当提到 %q, 实际日志:\n%s", want, joined)
		}
	}
}

// captureSink 只把日志收起来。
type captureSink struct{ logs []string }

func (c *captureSink) Log(format string, args ...any) {
	c.logs = append(c.logs, fmt.Sprintf(format, args...))
}
func (c *captureSink) Verbose(string, ...any)                 {}
func (c *captureSink) CrawlProgress(int, int, string, string) {}
func (c *captureSink) ScanProgress(scanner.Event)             {}
func (c *captureSink) Finding(*model.Finding, int)            {}

// quietSink 什么都不做。
type quietSink struct{}

func (quietSink) Log(string, ...any)                     {}
func (quietSink) Verbose(string, ...any)                 {}
func (quietSink) CrawlProgress(int, int, string, string) {}
func (quietSink) ScanProgress(scanner.Event)             {}
func (quietSink) Finding(*model.Finding, int)            {}
