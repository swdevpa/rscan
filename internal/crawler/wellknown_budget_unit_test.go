package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 请求预算份额的换算与读取规模的计划。走 seedWellKnown 的行为测试在 wellknown_budget_test.go 里。

func TestDiscoveredBudgetShare(t *testing.T) {
	for _, tc := range []struct {
		name      string
		max       int
		remaining int64
		want      int
	}{
		// 默认预算: 份额 1200, 装得下 100 个主机 x 5 个请求 (500), 行为不变
		{"默认预算", config.DefaultMaxRequests, config.DefaultMaxRequests - 20, 1200},
		// 复核里证明过的小预算: 预算 50 / 100 / 150 / 200 / 250
		{"预算50", 50, 47, 1},
		{"预算100", 100, 97, 2},
		{"预算150", 150, 147, 3},
		{"预算200", 200, 197, 4},
		{"预算250", 250, 247, 5},
		// 第二道上限: 剩余预算的二十分之一
		{"剩余预算更小", 3000, 1000, 50},
		{"剩余预算够大", 3000, 2900, 60},
		{"预算已耗尽", 3000, 0, 0},
		{"剩余为负也不出负数", 3000, -5, 0},
		// 没有预算限制: 不设份额
		{"没有预算限制", 0, 1 << 30, discoveredUnlimited},
		{"负数预算也是没有限制", -1, 1 << 30, discoveredUnlimited},
	} {
		if got := discoveredBudgetShare(tc.max, tc.remaining); got != tc.want {
			t.Errorf("%s: discoveredBudgetShare(%d, %d) = %d, 期望 %d", tc.name, tc.max, tc.remaining, got, tc.want)
		}
	}
	// 字面量钉住: 改这两个数等于改预算分配, 要有意识地改
	if discoveredSharePercent != 2 || discoveredRemainingDiv != 20 || discoveredMinHostCost != 3 {
		t.Errorf("份额参数变了: 百分比 %d, 剩余分母 %d, 每家最低 %d", discoveredSharePercent, discoveredRemainingDiv, discoveredMinHostCost)
	}
}

func TestDiscoveredPlan(t *testing.T) {
	full := 1 + hostLimits.maxFiles // 每家默认上限: 5 个请求
	if full != 5 {
		t.Fatalf("对照前提: 每家默认最多 5 个请求, 实际 %d", full)
	}

	// 份额装得下: 原样返回默认上限, 主机一个不少
	for _, tc := range []struct{ hosts, share int }{
		{40, 40 * 5}, {40, 1200}, {100, 1200}, {1, 5}, {7, discoveredUnlimited},
	} {
		n, lim := discoveredPlan(tc.hosts, tc.share)
		if n != tc.hosts || !reflect.DeepEqual(lim, hostLimits) {
			t.Errorf("hosts=%d share=%d: 应原样返回 (%d, 默认上限), 实际 (%d, %+v)", tc.hosts, tc.share, tc.hosts, n, lim)
		}
	}

	// 装不下: 先缩每家的上限 (主机不少), 再少读主机
	for _, tc := range []struct {
		hosts, share int
		wantN        int
		wantFiles    int
	}{
		{40, 199, 40, 3},   // 每家 4 个: robots + 3 个 sitemap
		{40, 120, 40, 2},   // 每家 3 个: robots + 2 个 sitemap, 恰好装下
		{40, 119, 39, 2},   // 每家 3 个装不下 40 个: 少读一个
		{40, 60, 20, 2},    // 每家最低 3 个: 读 20 个
		{40, 5, 1, 2},      // 一个主机 3 个请求
		{40, 2, 0, 2},      // 连一个主机的最低份额都不够: 不读
		{40, 0, 0, 2},      // 没有份额
		{1, 4, 1, 3},       // 单个主机份额 4: robots + 3 个 sitemap
		{1, 3, 1, 2},       // 单个主机份额 3
		{3, 8, 2, 2},       // 3 个主机 8 个: 每家 2 < 3, 按最低 3 个算, 读 2 个
		{100, 499, 100, 3}, // 100 个主机每家 4 个
	} {
		n, lim := discoveredPlan(tc.hosts, tc.share)
		if n != tc.wantN || lim.maxFiles != tc.wantFiles {
			t.Errorf("hosts=%d share=%d: 期望读 %d 个、每家最多 %d 个 sitemap, 实际 %d 个、%d 个", tc.hosts, tc.share, tc.wantN, tc.wantFiles, n, lim.maxFiles)
		}
		if lim.declared > lim.maxFiles {
			t.Errorf("hosts=%d share=%d: 声明的 sitemap 数 %d 不能超过读取上限 %d (失败的读取不算已读, 会突破上限)", tc.hosts, tc.share, lim.declared, lim.maxFiles)
		}
	}

	// 性质: 读的主机数 x 每家最多请求数永远不超过份额, 主机数不超过总数、随份额不减
	prev := map[int]int{}
	for hosts := 1; hosts <= 100; hosts++ {
		for share := 0; share <= 700; share++ {
			n, lim := discoveredPlan(hosts, share)
			if n < 0 || n > hosts {
				t.Fatalf("hosts=%d share=%d: 主机数 %d 越界", hosts, share, n)
			}
			if n*(1+lim.maxFiles) > share {
				t.Fatalf("hosts=%d share=%d: 读 %d 个主机 x 每家最多 %d 个请求 = %d, 超过份额", hosts, share, n, 1+lim.maxFiles, n*(1+lim.maxFiles))
			}
			if lim.maxFiles < 2 || lim.maxFiles > hostLimits.maxFiles || lim.declared > lim.maxFiles {
				t.Fatalf("hosts=%d share=%d: 每家上限不合理 %+v", hosts, share, lim)
			}
			if n < prev[hosts] {
				t.Fatalf("hosts=%d share=%d: 份额变大读的主机数反而变少 (%d -> %d)", hosts, share, prev[hosts], n)
			}
			prev[hosts] = n
		}
	}
}

// 份额不够读的主机数要如实记在账上: 一部分是计划里就没打算读的, 一部分是重试放大之后份额花超没再开读的。
func TestDiscoveredBudgetSkipIsCountedInStats(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 40; i++ {
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path == "/robots.txt" {
				fmt.Fprint(w, "Disallow: /d/\n")
				return
			}
			http.NotFound(w, r)
		}))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 3000 // 份额 60: 每家最低 3 个, 读 20 个
	})
	var logs []string
	c.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	wktSeeds(t, c)

	st := c.WellKnownStats()
	// 采纳的入口合计还按预算封顶: 3000/200 = 15 个
	if st.Hosts != 20 || st.HostBudgetSkipped != 20 || st.HostSeeds != 15 {
		t.Errorf("40 个主机读前 20 个、另 20 个记因预算没读, 实际 %+v", st)
	}
	joined := fmt.Sprint(logs)
	if !containsAll(joined, "gets only 60 requests", "reading only the first 20", "20 not read") {
		t.Errorf("跳过的原因和数量应有日志说明:\n%v", logs)
	}

	// 份额连一个主机都读不了: 整步跳过, 也要记账、要说原因
	c2 := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 100
	})
	logs = nil
	c2.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	if seeds := wktSeeds(t, c2); len(seeds) != 0 {
		t.Errorf("份额不够时一个入口也不该有, 实际 %v", seeds)
	}
	if st := c2.WellKnownStats(); st.Hosts != 0 || st.HostBudgetSkipped != 40 {
		t.Errorf("整步跳过时应记 40 个主机因预算没读, 实际 %+v", st)
	}
	if !containsAll(fmt.Sprint(logs), "gets only 2 requests", "40 not read") {
		t.Errorf("整步跳过的原因应有日志说明:\n%v", logs)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
