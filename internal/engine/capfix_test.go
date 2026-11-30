package engine

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/report"
)

// 审查 RL3 时补的几条建议文案 (只测纯函数, 文字取自 cap_advice 里已有的计数)。

// 全局配额刚好用满、只有每主机份额挡了人: 文字要把两个选项一起点名, 并说明为什么要一起调。
func TestDeepAdviceTextCoversGlobalWhenOnlyHostBlocked(t *testing.T) {
	d := &report.DeepAdvice{Limit: 120, HostShare: 30, OverHost: 30, NeedHost: 60, NeedGlobal: 150, MaxEffectiveGlobal: 5000}
	text := strings.Join(deepAdviceLines(d), "\n")
	for _, want := range []string{"--deep-fetches", "150", "--deep-per-host", "60", "pushes out"} {
		if !strings.Contains(text, want) {
			t.Errorf("建议文字缺 %q:\n%s", want, text)
		}
	}
	// 控制: 全局没有刚好用满时 (NeedGlobal == 0) 不提全局。
	quiet := strings.Join(deepAdviceLines(&report.DeepAdvice{Limit: 120, HostShare: 30, OverHost: 10, NeedHost: 40}), "\n")
	if strings.Contains(quiet, "--deep-fetches") {
		t.Errorf("全局有余量时不该点名 --deep-fetches:\n%s", quiet)
	}
}

// 默认没被合计挡过、但调大每主机会让合计撞顶: 合计的建议照样要出现; 每主机建议超过页数一半时说明最多生效多少。
func TestHostAdviceTextGivesTotalAndPagesLimit(t *testing.T) {
	h := &report.HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 900, NeedPerHost: 60, MaxEffectivePerHost: 25, NeedTotal: 500, MaxEffectiveTotal: 1200}
	text := strings.Join(hostAdviceLines(h), "\n")
	for _, want := range []string{"--host-entries", "60", "at most 25 takes effect", "--pages-per-host", "--host-entries-total", "500"} {
		if !strings.Contains(text, want) {
			t.Errorf("建议文字缺 %q:\n%s", want, text)
		}
	}
	// 控制: 合计没有超出现有上限 (NeedTotal == 0) 就不提合计; 每主机建议没超页数一半就不提页数。
	plain := strings.Join(hostAdviceLines(&report.HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 5, NeedPerHost: 20, MaxEffectivePerHost: 100}), "\n")
	if strings.Contains(plain, "--host-entries-total") || strings.Contains(plain, "--pages-per-host") {
		t.Errorf("没有撞合计、没超页数一半时不该多说:\n%s", plain)
	}
}
