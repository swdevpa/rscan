package crawler

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// 已发现主机的 robots.txt / sitemap 读取发生在抓取之前, 花的是同一份全局请求预算。
//
// 复核里证明过的缺陷: 这一步不看预算大小, 40 个主机固定花掉 80 到 200 个请求,
// --max-requests 调小时抓取还没开始预算就没了 (预算 50: 老代码抓 47 个页面, 改后 0 个)。
// 这个文件里的测试只用 seedWellKnown、Run 和公共的构造函数, 不引用任何新增符号,
// 所以能原样放到修复之前的代码上跑 —— 那正是"改前失败"的证据。

// wktStarveFixture 造复核里的通配符场景: 一个目标 (apex) 加 n 个已发现主机。
// 每个主机 robots.txt 有 2 条 Disallow、首页链到 2 个页面; 目标只有首页。
// 不限速、不重试, 请求数才算得准。
func wktStarveFixture(t *testing.T, n int) (apex *wktSite, hosts []*wktSite, seedURLs []string) {
	t.Helper()
	apex = newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>apex</body></html>")
			return
		}
		http.NotFound(w, r)
	})
	for i := 0; i < n; i++ {
		s := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><body><a href="/p1?a=1">x</a><a href="/p2?b=1">y</a></body></html>`)
			case "/robots.txt":
				fmt.Fprint(w, "Disallow: /adm/\nDisallow: /exp/\n")
			default:
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html><body>leaf</body></html>")
			}
		})
		hosts = append(hosts, s)
		seedURLs = append(seedURLs, s.origin()+"/")
	}
	return apex, hosts, seedURLs
}

// wktWellKnownHits 数各主机上 robots.txt / sitemap 请求的总数 (即这一步花掉的预算)。
func wktWellKnownHits(hosts []*wktSite) (total, hostsRead int) {
	for _, h := range hosts {
		n := 0
		for _, r := range h.requests() {
			if r == "/robots.txt" || strings.HasPrefix(r, "/sitemap") {
				n++
			}
		}
		total += n
		if n > 0 {
			hostsRead++
		}
	}
	return total, hostsRead
}

// 预算很小时, 读已发现主机不能把抓取饿死。
//
// 期望值是修复前的老代码 (没有这一步) 在同一夹具上实测抓到的页数: 预算 50 抓 47 个
// (总共 3 个请求给了目标的 robots 与两个 sitemap 名字), 预算 100 抓 97 个,
// 预算够了 (150 以上) 抓满 121 个 —— 目标 1 + 首页 40 + 每主机两个链接页 80。
// 修复后的下限就是这些数: 预算紧的时候这一步宁可不读, 也不能吃掉抓取的份额。
func TestDiscoveredPhaseDoesNotStarveCrawlAtSmallBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, tc := range []struct {
		budget    int
		minPages  int // 老代码在同一预算下抓到的页数
		wantHosts int // 期望读了几个主机的 robots.txt (预算的百分之二能读得起几个)
	}{
		{50, 47, 0},
		{100, 97, 0},
		{150, 121, 1},
		{200, 121, 1},
		{250, 121, 1},
		{300, 121, 2},
	} {
		tc := tc
		t.Run(fmt.Sprintf("预算%d", tc.budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, cw *Crawler) {
				cfg.MaxRequests = tc.budget
				cfg.MaxDepth = 2
				cw.MaxPagesPerHost = 40
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			_ = c.Run(ctx)

			pages := len(c.Pages())
			if pages < tc.minPages {
				t.Errorf("预算 %d: 抓到 %d 个页面, 老代码能抓到 %d 个 —— 读已发现主机的 robots 把抓取饿死了",
					tc.budget, pages, tc.minPages)
			}
			spent, read := wktWellKnownHits(hosts)
			// 份额是预算的 2%: 这一步合计花的请求不能超过它
			if limit := tc.budget * 2 / 100; spent > limit {
				t.Errorf("预算 %d: robots/sitemap 读取花了 %d 个请求, 超过预算的 2%% (%d)", tc.budget, spent, limit)
			}
			if read != tc.wantHosts {
				t.Errorf("预算 %d: 应读 %d 个主机, 实际 %d 个 (请求 %d)", tc.budget, tc.wantHosts, read, spent)
			}
		})
	}
}

// 对照: 默认预算 (六万) 下这一步和以前一字不差 —— 40 个主机全读,
// 每家 robots.txt 一次 + sitemap.xml 一次, 采纳的入口 (每家 /adm/ 和 /exp/) 都被抓到。
// 没有预算限制 (MaxRequests <= 0) 时也一样。
func TestDiscoveredPhaseIsUnchangedAtDefaultBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, budget := range []int{config.DefaultMaxRequests, 0} {
		budget := budget
		t.Run(fmt.Sprintf("预算%d", budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, cw *Crawler) {
				cfg.MaxRequests = budget
				cfg.MaxDepth = 2
				cw.MaxPagesPerHost = 40
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}
			spent, read := wktWellKnownHits(hosts)
			if read != 40 || spent != 80 {
				t.Errorf("预算 %d: 40 个主机应全读、每家 2 个请求 (共 80), 实际读了 %d 个、%d 个请求", budget, read, spent)
			}
			// 目标 1 + 首页 40 + 链接页 80 + robots 入口 80 = 201
			if pages := len(c.Pages()); pages != 201 {
				t.Errorf("预算 %d: 应抓到 201 个页面, 实际 %d", budget, pages)
			}
			st := c.WellKnownStats()
			if st.Hosts != 40 || st.HostSeeds != 80 || st.HostRequests != 80 {
				t.Errorf("预算 %d: 账目变了: %+v", budget, st)
			}
		})
	}
}

// 份额不够读所有主机时按份额缩小规模, 而不是整个跳过或者照读不误。
//
// 预算 6000 的份额是 120 个请求, 40 个主机每家最多 5 个 (200) 装不下:
// 先把每家的读取上限压到 3 个请求 (robots.txt + 至多 2 个 sitemap), 40 x 3 = 120 恰好装下, 主机一个不少。
// 预算 3000 的份额是 60 个, 每家 3 个只装得下 20 个主机: 读前 20 个 (按 SeedURLs 的顺序), 其余不读。
func TestDiscoveredPhaseScalesToTheBudgetShare(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, tc := range []struct {
		budget    int
		wantHosts int
	}{
		{6000, 40},
		{3000, 20},
	} {
		tc := tc
		t.Run(fmt.Sprintf("预算%d", tc.budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
				cfg.MaxRequests = tc.budget
			})
			seeds := wktSeeds(t, c)

			spent, read := wktWellKnownHits(hosts)
			if read != tc.wantHosts {
				t.Errorf("应读 %d 个主机, 实际 %d 个", tc.wantHosts, read)
			}
			if limit := tc.budget * 2 / 100; spent > limit {
				t.Errorf("robots/sitemap 读取花了 %d 个请求, 超过预算的 2%% (%d)", spent, limit)
			}
			// 读的是排在前面的主机: 顺序由 SeedURLs 决定, 与响应快慢无关
			for i, h := range hosts {
				got := h.count("/robots.txt")
				want := 0
				if i < tc.wantHosts {
					want = 1
				}
				if got != want {
					t.Errorf("主机 #%d 的 robots.txt 应读 %d 次, 实际 %d", i, want, got)
				}
			}
			// 每个读到的主机贡献 /adm/ 和 /exp/ 两个入口; 合计入口数还按预算封顶 (预算的二百分之一)
			wantSeeds := min(2*tc.wantHosts, tc.budget/200)
			if len(seeds) != wantSeeds {
				t.Errorf("应有 %d 个入口, 实际 %d", wantSeeds, len(seeds))
			}
		})
	}
}

// 份额压小之后每个主机的读取上限也跟着压小, 总花费才有保证。
//
// 主机 robots.txt 里声明了 3 个 sitemap, 老上限下要发 1 + 3 = 4 个请求; 预算 6000 的份额下
// 每家只有 3 个请求的额度: 声明只采纳前两个。
func TestDiscoveredPhaseScaledHostLimitsHoldTheShare(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 40; i++ {
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			switch {
			case r.URL.Path == "/robots.txt":
				fmt.Fprintf(w, "Sitemap: %[1]s/s1.xml\nSitemap: %[1]s/s2.xml\nSitemap: %[1]s/s3.xml\n", o)
			case strings.HasSuffix(r.URL.Path, ".xml"):
				fmt.Fprint(w, wktURLSet(o+"/pg"+strings.TrimSuffix(r.URL.Path, ".xml")))
			default:
				http.NotFound(w, r)
			}
		}))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 6000
	})
	wktSeeds(t, c)

	total, over := 0, 0
	for i, h := range hosts {
		n := len(h.requests())
		total += n
		if n > 3 {
			if over == 0 {
				t.Errorf("主机 #%d 发了 %d 个请求, 份额下每家最多 3 个: %v", i, n, h.requests())
			}
			over++
		}
	}
	if over > 1 {
		t.Errorf("共 %d 个主机超过了每家最多 3 个请求", over)
	}
	if limit := 6000 * 2 / 100; total > limit {
		t.Errorf("合计 %d 个请求, 超过预算的 2%% (%d)", total, limit)
	}
	if total < 40*3 {
		// 40 个主机都读满 3 个 (robots + 2 个声明的 sitemap): 份额是用足的, 不是白白留着
		t.Errorf("份额 120 应当用足 (40 个主机 x 3), 实际只花了 %d", total)
	}
}

// 份额按"阶段开始时还剩的预算"再取一次小: 前面的阶段已经把预算花掉一大半时,
// 就算 MaxRequests 本身不小, 这一步也只该拿剩下的一小份。
func TestDiscoveredPhaseShareFollowsRemainingBudget(t *testing.T) {
	_, hosts, seedURLs := wktStarveFixture(t, 40)
	apex := wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 3000
	})
	// 预算已经花掉 2000 个, 只剩约 1000: 份额是 1000/20 = 50, 装得下 16 个主机 (每家至少 3 个)。
	// 光看 MaxRequests 的百分之二 (60) 会放行 20 个主机。
	spendBudget(t, c, apex, 2000)
	wktSeeds(t, c)

	spent, read := wktWellKnownHits(hosts)
	if spent > 50 {
		t.Errorf("剩余预算约 1000 的二十分之一是 50, 却花了 %d 个请求", spent)
	}
	if read == 0 || read > 16 {
		t.Errorf("剩余预算约 1000 时应读 1 到 16 个主机, 实际 %d 个", read)
	}
}

// spendBudget 向站点 site 发 n 个请求, 把客户端的预算花掉 n 个单位, 模拟前面阶段的花费。
func spendBudget(t *testing.T, c *Crawler, site *wktSite, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i := 0; i < n; i++ {
		req := &model.Request{Method: http.MethodGet, URL: site.origin() + "/spend", Headers: http.Header{}, BodyKind: model.BodyNone}
		if _, err := c.cli.Do(ctx, req); err != nil {
			t.Fatalf("第 %d 次预热请求失败: %v", i, err)
		}
	}
}

// 份额是按逻辑请求算的, 而连不上的主机每个请求会被客户端重试 (默认重试 2 次,
// 每次尝试都占一个预算单位): 一个主机最坏花掉计划的 3 倍。份额花超之后不再开读新的主机。
//
// 30 个连不上的主机, 预算 1500: 份额 30, 每家最低 3 个请求, 计划读 10 个。
// 8 路并发, 第一批 8 个主机每家发 robots.txt 与 sitemap.xml 两个请求 x 3 次尝试 = 6 个预算单位,
// 共 48 个 —— 已经超过份额 30, 第 9、10 个主机不再读。没有这道刹车时 10 个主机要花 60 个。
func TestDiscoveredPhaseRetriesCannotKeepSpendingPastTheShare(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var seedURLs []string
	for i := 0; i < 30; i++ {
		dead := wktHostSite(t, nil, nil)
		seedURLs = append(seedURLs, dead.origin()+"/")
		dead.srv.Close() // 连接被拒绝, 每次尝试都失败并被重试
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 1500
		cfg.Retries = 2
	})
	wktSeeds(t, c)

	phase := int(c.cli.Sent()) - len(apex.requests())
	if phase > 8*6 {
		t.Errorf("份额 30、8 路并发, 第一批 8 个主机之后就该收手 (至多 48 个预算单位), 实际花了 %d", phase)
	}
	if phase < 30 {
		t.Errorf("对照前提: 连不上的主机应当真的被重试并占预算, 实际只花了 %d", phase)
	}
}
