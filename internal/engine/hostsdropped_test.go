package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/hosts"
)

// 通配符展开后被 --max-hosts 丢掉的主机, 要能说出具体是哪些。
//
// 只报一个个数的话, 使用者不知道丢的是哪些主机, 也就没法决定
// 是加大上限还是用 --scope 单独去扫其中某一个。
//
// 这里只做"点名", 不做"挑选": 保留哪些主机仍是探活结果的原有顺序, 一个字节都没变。
// 实测一次 门户 扫描里 37% 的抓取事件来自没被选中的主机之外的那些小主机,
// 按标题或状态码打分排序会把恰恰是出货的那批无标题小主机排到后面。

func mkDropHosts(n int) []hosts.Host {
	var out []hosts.Host
	for i := 0; i < n; i++ {
		out = append(out, hosts.Host{
			Name: fmt.Sprintf("h%03d.example.com", i), BaseURL: fmt.Sprintf("https://h%03d.example.com/", i),
			Status: 200, Alive: true,
		})
	}
	return out
}

func hostNames(hs []hosts.Host) string {
	var ns []string
	for _, h := range hs {
		ns = append(ns, h.Name)
	}
	return strings.Join(ns, ",")
}

// 控制用例: 保留下来的主机跟原来的 live[:max] 完全一样 (内容和顺序), 丢掉的是后面那些。
func TestSplitHostsByMaxKeepsExactlyTheOldPrefix(t *testing.T) {
	live := mkDropHosts(10)
	old := append([]hosts.Host(nil), live[:4]...) // 原来的做法: live[:MaxHosts]

	keep, dropped := splitHostsByMax(live, 4)
	if hostNames(keep) != hostNames(old) {
		t.Errorf("保留的主机变了:\n  原来 %s\n  现在 %s", hostNames(old), hostNames(keep))
	}
	for i := range keep {
		if keep[i] != old[i] {
			t.Errorf("第 %d 个主机的内容变了: %+v vs %+v", i, keep[i], old[i])
		}
	}
	want := "h004.example.com,h005.example.com,h006.example.com,h007.example.com,h008.example.com,h009.example.com"
	if strings.Join(dropped, ",") != want {
		t.Errorf("丢掉的名单不对:\n  期望 %s\n  实际 %s", want, strings.Join(dropped, ","))
	}
}

// 没超上限、上限为 0 (不限) 时什么都不丢, 保留的就是原来的全部。
func TestSplitHostsByMaxDropsNothingWhenWithinLimit(t *testing.T) {
	live := mkDropHosts(5)
	for _, max := range []int{0, -1, 5, 6, 100} {
		keep, dropped := splitHostsByMax(live, max)
		if len(dropped) != 0 || hostNames(keep) != hostNames(live) {
			t.Errorf("max=%d 不该丢主机: keep=%d dropped=%v", max, len(keep), dropped)
		}
	}
}

// 不能对入参做手脚: 名单是拷贝, 改它不会动到调用方的主机列表。
func TestSplitHostsByMaxDoesNotAliasInput(t *testing.T) {
	live := mkDropHosts(6)
	_, dropped := splitHostsByMax(live, 2)
	dropped[0] = "changed"
	if live[2].Name != "h002.example.com" {
		t.Errorf("改动名单影响了原列表: %s", live[2].Name)
	}
}

// 日志里只点名前 30 个, 并说清楚还有多少没列出。
func TestLogDroppedHostsCapsNamesAndSaysHowManyMore(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }

	var dropped []string
	for _, h := range mkDropHosts(75) {
		dropped = append(dropped, h.Name)
	}
	logDroppedHosts(logf, dropped)
	out := strings.Join(lines, "\n")

	if !strings.Contains(out, "h000.example.com") || !strings.Contains(out, "h029.example.com") {
		t.Errorf("前 30 个应当点名:\n%s", out)
	}
	if strings.Contains(out, "h030.example.com") {
		t.Errorf("第 31 个起不该点名:\n%s", out)
	}
	if !strings.Contains(out, "(75)") || !strings.Contains(out, "45 more") {
		t.Errorf("要说清总数 75 和没列出的 45:\n%s", out)
	}
	if !strings.Contains(out, "hosts_dropped_names") {
		t.Errorf("要指路完整名单在报告哪个字段:\n%s", out)
	}
}

// 不超过 30 个时全部点名, 不说"另有"。
func TestLogDroppedHostsListsAllWhenFew(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	logDroppedHosts(logf, []string{"a.example.com", "b.example.com"})
	out := strings.Join(lines, "\n")
	if !strings.Contains(out, "a.example.com") || !strings.Contains(out, "b.example.com") {
		t.Errorf("应当全部点名:\n%s", out)
	}
	if strings.Contains(out, "more not listed") {
		t.Errorf("没有截断时不该说另有:\n%s", out)
	}
	lines = nil
	logDroppedHosts(logf, nil)
	if len(lines) != 0 {
		t.Errorf("没有丢主机时不该输出任何东西: %v", lines)
	}
}
