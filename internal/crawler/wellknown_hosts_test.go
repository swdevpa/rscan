package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 通配符扫描: 目标只有主域一个, 发现的主机只出现在 cfg.SeedURLs 里
// (见 cmd/rscan/main.go 与 engine/recon.go 的 discoverHosts)。
// 下面的测试都按这个形态搭: 第一个站点是目标, 其余是"已发现的主机"。

// wktHostSite 起一个已发现主机: robots / sitemap 为 nil 表示该文件不存在。
func wktHostSite(t *testing.T, robots, sitemap func(origin string) string) *wktSite {
	t.Helper()
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/robots.txt" && robots != nil:
			fmt.Fprint(w, robots(origin))
		case r.URL.Path == "/sitemap.xml" && sitemap != nil:
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, sitemap(origin))
		default:
			http.NotFound(w, r)
		}
	})
}

func wktRoots(sites ...*wktSite) []string {
	var out []string
	for _, s := range sites {
		out = append(out, s.origin()+"/")
	}
	return out
}

// 已发现的主机, 其 robots.txt 与 sitemap 也要读。
//
// 通配符扫描下 seedWellKnown 只看目标 (主域), 几十个已发现主机各自 robots.txt
// 里写明的后台、导出接口和 sitemap 里的入口一条都没读过 —— 而这些主机上
// 平时靠链接根本爬不到的地方, 恰恰是站点自己声明得最清楚的。
func TestDiscoveredHostsRobotsAndSitemapAreRead(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	// b 声明了自己的 sitemap, 默认名字不必再试
	b := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /admin-b/\nDisallow: /export-b/*.csv\nSitemap: "+o+"/sm-b.xml\n")
		case "/sm-b.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(o+"/only-in-sitemap-b?q=1"))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktHostSite(t, nil, func(o string) string { return wktURLSet(o + "/c-page") })

	crawler := wktCrawler(t, wktRoots(apex), wktRoots(b, c), nil)
	seeds := wktSeeds(t, crawler)

	for _, want := range []string{
		b.origin() + "/admin-b/", b.origin() + "/export-b/", b.origin() + "/only-in-sitemap-b?q=1",
		c.origin() + "/c-page",
	} {
		if !wktHas(seeds, want) {
			t.Errorf("已发现主机的入口 %s 没有读出来, 实际 %v", want, seeds)
		}
	}

	// 请求账: 目标源和以前一样 (robots + 两个默认名); 已发现主机每家只发必要的几个。
	if got := apex.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sitemap.xml", "/sitemap_index.xml"}) {
		t.Errorf("目标源的请求变了: %v", got)
	}
	if got := b.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sm-b.xml"}) {
		t.Errorf("主机 b 应恰好发 robots.txt + 声明的 sitemap, 实际 %v", got)
	}
	if got := c.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sitemap.xml"}) {
		t.Errorf("没有 robots.txt 的主机 c 应恰好发 2 个请求 (robots.txt + sitemap.xml), 实际 %v", got)
	}
	st := crawler.WellKnownStats()
	if st.Hosts != 2 || st.HostRequests != 4 || st.HostSeeds != 4 || st.HostTimedOut != 0 {
		t.Errorf("账目不对: %+v", st)
	}
}

// 已发现主机每家的请求数有硬上限: robots.txt 1 个 + 至多 4 个 sitemap 文件 = 5。
// 声明了十个 sitemap 也只采纳前三个, 索引再展开也只补到四个为止。
func TestDiscoveredHostRequestCostIsBounded(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	d := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/robots.txt":
			for i := 1; i <= 10; i++ {
				fmt.Fprintf(w, "Sitemap: %s/decl%d.xml\n", o, i)
			}
		case r.URL.Path == "/decl1.xml":
			var locs []string
			for i := 0; i < 20; i++ {
				locs = append(locs, fmt.Sprintf("%s/child%d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/decl"), strings.HasPrefix(r.URL.Path, "/child"):
			fmt.Fprint(w, wktURLSet(o+r.URL.Path+"-page"))
		default:
			http.NotFound(w, r)
		}
	})
	crawler := wktCrawler(t, wktRoots(apex), wktRoots(d), nil)
	seeds := wktSeeds(t, crawler)

	reqs := d.requests()
	if len(reqs) != 5 {
		t.Errorf("最坏情况应恰好 5 个请求 (robots.txt + 3 个声明 + 1 个索引子文件), 实际 %d: %v", len(reqs), reqs)
	}
	if d.count("/decl4") != 0 || d.count("/decl10") != 0 {
		t.Errorf("第 4 条及以后的 Sitemap 声明不该读: %v", reqs)
	}
	if st := crawler.WellKnownStats(); st.HostRequests != 5 {
		t.Errorf("账上的请求数应为 5, 实际 %+v", st)
	}
	// 索引 decl1 里的子文件没读完, 不能当页面入口
	for _, s := range seeds {
		if strings.Contains(s, ".xml") && !strings.HasSuffix(s, "-page") {
			t.Errorf("没读的子 sitemap 成了入口: %s", s)
		}
	}
}

// 读取是并发的, 而且并发数有上限: 几十个主机不能排成一条长队让抓取白屏几分钟,
// 也不能一下子把几十个连接同时打出去。
func TestDiscoveredHostsAreReadConcurrentlyAndBounded(t *testing.T) {
	wktNeedsOwnHosts(t)
	var inflight, peak atomic.Int32
	slow := func(t *testing.T) *wktSite {
		return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			n := inflight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(150 * time.Millisecond)
			inflight.Add(-1)
			fmt.Fprint(w, "Disallow: /slow-dir/\n")
		})
	}
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 24; i++ {
		hosts = append(hosts, slow(t))
	}
	start := time.Now()
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil))
	elapsed := time.Since(start)

	if got := peak.Load(); got < 2 {
		t.Errorf("已发现主机应并发读取, 同时在途最多只有 %d", got)
	}
	// 字面量 8, 不引用 discoveredWorkers: 常量被改成 100 时这里要能发现
	if got := peak.Load(); got > 8 {
		t.Errorf("并发数应不超过 8, 实际同时在途 %d", got)
	}
	// 串行要 24 x 150ms = 3.6s 以上; 并发 8 路约 0.5s。给足余量, 只防退化成串行。
	if elapsed > 3*time.Second {
		t.Errorf("24 个主机读了 %v, 像是串行了", elapsed)
	}
	if len(seeds) != 24 {
		t.Errorf("每个主机一个入口 (/slow-dir/), 应有 24 个, 实际 %d", len(seeds))
	}
}

// 每个已发现主机最多采纳 15 个入口, 按第一段路径轮转, 站点亲口声明的 robots 路径排在前面。
func TestDiscoveredHostSeedsAreSampledByFirstSegment(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string {
		var b strings.Builder
		for _, d := range []string{"admin", "export", "internal"} {
			fmt.Fprintf(&b, "Disallow: /%s/\nDisallow: /%s/deep/a\nDisallow: /%s/deep/b\n", d, d, d)
		}
		return b.String()
	}, func(o string) string {
		var locs []string
		for i := 0; i < 300; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, 1000+i))
		}
		for _, s := range []string{"about-us", "pricing", "contact", "careers", "press", "help", "status", "docs"} {
			locs = append(locs, o+"/"+s)
		}
		return wktURLSet(locs...)
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))

	if len(seeds) != maxDiscoveredSeedsPerOrigin {
		t.Fatalf("每主机应恰好采纳 %d 个入口, 实际 %d: %v", maxDiscoveredSeedsPerOrigin, len(seeds), seeds)
	}
	first := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		first[strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)[0]]++
	}
	// 12 个不同的第一段 (3 个 robots 目录 + blog + 8 个根目录单页) 各取一个,
	// 第二轮再从 robots 目录里补 3 个深层路径凑满 15
	if first["blog"] != 1 {
		t.Errorf("300 篇文章只该占一个名额, 实际 %d: %v", first["blog"], first)
	}
	for _, d := range []string{"admin", "export", "internal"} {
		if !wktHas(seeds, h.origin()+"/"+d+"/") {
			t.Errorf("robots 声明的 /%s/ 应当在入口里: %v", d, seeds)
		}
	}
	for _, s := range []string{"about-us", "pricing", "contact", "careers", "press", "help", "status", "docs"} {
		if !wktHas(seeds, h.origin()+"/"+s) {
			t.Errorf("根目录单页 /%s 被饿死了: %v", s, seeds)
		}
	}
}

// 合计最多 300 个入口, 而且按轮转均摊: 主机多了每家分到的少, 但谁也不会被排在前面的吃光。
func TestDiscoveredSeedsTotalCapIsFair(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 30; i++ {
		hosts = append(hosts, wktHostSite(t, func(o string) string {
			var b strings.Builder
			for j := 0; j < 30; j++ {
				fmt.Fprintf(&b, "Disallow: /dir%02d/\n", j)
			}
			return b.String()
		}, nil))
	}
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil))

	if len(seeds) != maxDiscoveredSeedsTotal {
		t.Fatalf("30 个主机 x 每家 15 = 450, 应被合计上限压到 %d, 实际 %d", maxDiscoveredSeedsTotal, len(seeds))
	}
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	if len(per) != 30 {
		t.Errorf("每个主机都该分到名额, 实际只有 %d 个主机有入口", len(per))
	}
	for h, n := range per {
		if n != maxDiscoveredSeedsTotal/30 {
			t.Errorf("均摊下每家应恰好 %d 个, %s 有 %d", maxDiscoveredSeedsTotal/30, h, n)
		}
	}
}

// 已发现主机的入口计入单主机页数上限, 而且最多占一半。
//
// 入口是第一层, 先于任何靠链接爬到的页面。不占名额的话, 单主机上限
// (--pages-per-host) 就成了摆设: 站点写多少条就抓多少页。
func TestDiscoveredSeedsCountAgainstPerHostCap(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	robots := func(o string) string {
		var b strings.Builder
		for j := 0; j < 30; j++ {
			fmt.Fprintf(&b, "Disallow: /dir%02d/\n", j)
		}
		return b.String()
	}
	h := wktHostSite(t, robots, nil)
	hostname := hostOfURL(h.origin())

	cases := []struct{ limit, wantSeeds int }{
		{40, 15}, // 命令行默认: 半数是 20, 取 15
		{10, 5},  // 半数
		{3, 1},
		{1, 0},  // 半数为 0: 一个都不读, 名额全留给首页链接
		{0, 15}, // 不限: 不记账
	}
	for _, tc := range cases {
		c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = tc.limit })
		h.reset()
		seeds := wktSeeds(t, c)
		if len(seeds) != tc.wantSeeds {
			t.Errorf("每主机上限 %d: 入口应为 %d, 实际 %d", tc.limit, tc.wantSeeds, len(seeds))
		}
		c.mu.Lock()
		got := c.hostPages[hostname]
		c.mu.Unlock()
		want := tc.wantSeeds
		if tc.limit == 0 {
			want = 0 // 不设上限时 hostPages 本来就不记
		}
		if got != want {
			t.Errorf("每主机上限 %d: hostPages 应记 %d, 实际 %d", tc.limit, want, got)
		}
		if tc.limit == 1 && len(h.requests()) != 0 {
			t.Errorf("名额为 0 时不该白发请求: %v", h.requests())
		}
	}
}

// 防御这一道: 万一别处已经占满了主机名额, 入口不能把主机顶过上限, 而且要记进"少抓"的账。
func TestDiscoveredSeedsRespectAlreadyFullHost(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /a/\nDisallow: /b/\nDisallow: /c/\n" }, nil)
	hostname := hostOfURL(h.origin())
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) {
		cw.MaxPagesPerHost = 10
		cw.hostPages[hostname] = 9 // 只剩一个名额
	})
	seeds := wktSeeds(t, c)
	if len(seeds) != 1 {
		t.Errorf("只剩一个名额, 应只放行 1 个入口, 实际 %v", seeds)
	}
	dropped, hosts := c.HostCapped()
	if dropped != 2 || len(hosts) != 1 || hosts[0].Host != hostname {
		t.Errorf("被上限挡掉的 2 个入口应记进单主机账, 实际 %d %+v", dropped, hosts)
	}
}

// 端到端: 入口第一层就被抓, 而主机页数上限依然是上限。
func TestDiscoveredSeedsEndToEndHonourPerHostCap(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var pagesHit sync.Map
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/robots.txt":
			for j := 0; j < 30; j++ {
				fmt.Fprintf(w, "Disallow: /robots-dir%02d/\n", j)
			}
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			var b strings.Builder
			b.WriteString("<html><body>")
			for j := 0; j < 30; j++ {
				fmt.Fprintf(&b, `<a href="/link-%02d/x">l</a>`, j)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(r.URL.Path, "/robots-dir"), strings.HasPrefix(r.URL.Path, "/link-"):
			pagesHit.Store(r.URL.Path, true)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>leaf</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxDepth = 2
		cfg.Concurrency = 1
		cw.MaxPagesPerHost = 10
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	robotsDirs, links := 0, 0
	pagesHit.Range(func(k, _ any) bool {
		if strings.HasPrefix(k.(string), "/robots-dir") {
			robotsDirs++
		} else {
			links++
		}
		return true
	})
	if robotsDirs != 5 {
		t.Errorf("上限 10 的一半 (5) 给 robots 入口, 实际抓了 %d 个", robotsDirs)
	}
	// 首页本身是喂入的种子, 不占名额; 入口 5 个 + 链接 5 个 = 10
	if robotsDirs+links > 10 {
		t.Errorf("单主机页数上限 10, 却抓了 %d 个页面 (入口 %d + 链接 %d)", robotsDirs+links, robotsDirs, links)
	}
	if links == 0 {
		t.Error("另一半名额应留给顺着首页链接爬到的页面, 实际一个都没抓")
	}
}

// 已发现主机上的入口同样过作用域和破坏性闸门, 且不重复采纳已经是抓取入口的地址。
func TestDiscoveredSeedsGoThroughScopeAndDangerGates(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string {
		return "Disallow: /logout-all\nDisallow: /account/delete\nDisallow: /reports/\n"
	}, func(o string) string {
		return wktURLSet(o+"/", o+"/keep-me", "http://elsewhere.invalid/x", o+"/purge-cache")
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	want := []string{h.origin() + "/reports/", h.origin() + "/keep-me"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("入口应为 %v, 实际 %v", want, seeds)
	}
}

// 整体时限: 个别主机把请求挂着不回, 不能拖住抓取开始。
func TestDiscoveredPhaseHasWallClockLimit(t *testing.T) {
	old := discoveredPhaseTimeout
	discoveredPhaseTimeout = 1500 * time.Millisecond
	t.Cleanup(func() { discoveredPhaseTimeout = old })

	apex := wktHostSite(t, nil, nil)
	release := make(chan struct{})
	hang := func() *wktSite {
		return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
	}
	fast := func() *wktSite {
		return wktHostSite(t, func(o string) string { return "Disallow: /fast-dir/\n" }, nil)
	}
	f1, f2 := fast(), fast()
	hosts := []*wktSite{f1, f2}
	for i := 0; i < 10; i++ {
		hosts = append(hosts, hang())
	}
	crawler := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil)
	// 挂着的处理器要在服务器关闭之前放走, 否则 Close 会一直等它们
	defer close(release)

	start := time.Now()
	seeds := wktSeeds(t, crawler)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("整体时限 1.5s, 却等了 %v", elapsed)
	}
	if !wktHas(seeds, f1.origin()+"/fast-dir/") || !wktHas(seeds, f2.origin()+"/fast-dir/") {
		t.Errorf("响应快的主机的入口应当保留, 实际 %v", seeds)
	}
	// 8 路并发, 前 8 个 (2 个快的 + 6 个挂着的) 占满, 快的读完后 2 个名额被挂着的接走,
	// 剩下 2 个从没轮到
	if st := crawler.WellKnownStats(); st.HostTimedOut != 2 {
		t.Errorf("应记 2 个主机没轮到, 实际 %+v", st)
	}
}

// 请求预算耗尽时读取立刻收手, 不 panic、不超发。
func TestDiscoveredReadingStopsAtBudget(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 6; i++ {
		hosts = append(hosts, wktHostSite(t, func(o string) string { return "Disallow: /d/\n" }, nil))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) { cfg.MaxRequests = 5 })
	wktSeeds(t, c)
	// 数服务端真的收到多少: 客户端的计数在并发下可能多记几个被拒的尝试
	total := len(apex.requests())
	for _, h := range hosts {
		total += len(h.requests())
	}
	if total > 5 {
		t.Errorf("请求预算 5, 服务端却收到了 %d 个请求", total)
	}
}

// 连不上的主机不能拖累别的主机。
func TestDiscoveredDeadHostDoesNotBlockOthers(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	dead := wktHostSite(t, nil, nil)
	deadURL := dead.origin() + "/"
	dead.srv.Close()
	live := wktHostSite(t, func(o string) string { return "Disallow: /live-dir/\n" }, nil)
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), []string{deadURL, live.origin() + "/"}, nil))
	if !wktHas(seeds, live.origin()+"/live-dir/") {
		t.Errorf("连不上的主机不该影响存活主机, 实际 %v", seeds)
	}
}

// 已发现主机的读取只取决于 SeedURLs: 每个主机只读一次, 与 SeedURLs 里它出现几次无关;
// 目标主机、作用域外的主机不算。
func TestDiscoveredOriginsAreDeduplicatedAndScoped(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /x/\n" }, nil)
	seedURLs := []string{
		h.origin() + "/", h.origin() + "/page1", h.origin() + "/page2?q=1", // 同一个主机三条
		apex.origin() + "/other",     // 目标自己: 不算已发现
		"http://elsewhere.invalid/z", // 作用域外
		"not a url",
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, nil)
	origins, skipped := c.discoveredOrigins()
	if !reflect.DeepEqual(origins, []string{h.origin()}) || skipped != 0 {
		t.Errorf("已发现的源应只有 %s, 实际 %v (略过 %d)", h.origin(), origins, skipped)
	}
	wktSeeds(t, c)
	if got := h.count("/robots.txt"); got != 1 {
		t.Errorf("robots.txt 应只读一次, 实际 %d", got)
	}
}

// 主机数超过上限时只读前面的, 并记下略过了多少。
func TestDiscoveredOriginsAreCapped(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var seedURLs []string
	// 字面量 100 / 107, 不引用 maxDiscoveredOrigins: 常量被调大时这里要能发现
	for i := 0; i < 107; i++ {
		seedURLs = append(seedURLs, fmt.Sprintf("http://127.0.0.1:%d/", 20000+i))
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, nil)
	origins, skipped := c.discoveredOrigins()
	if len(origins) != 100 || skipped != 7 {
		t.Errorf("应取 100 个、略过 7 个, 实际 %d 个、略过 %d", len(origins), skipped)
	}
}

// 已发现主机的读取过程要实时出声 (产品标准: 实时进度), 每读完一个主机就有一行 robots.txt 日志。
func TestDiscoveredHostsReportProgress(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h1 := wktHostSite(t, func(o string) string { return "Disallow: /one/\n" }, nil)
	h2 := wktHostSite(t, func(o string) string { return "Disallow: /two/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(h1, h2), nil)
	var mu sync.Mutex
	var lines []string
	c.Log = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	wktSeeds(t, c)
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(lines, "\n")
	for _, s := range []*wktSite{h1, h2} {
		if !strings.Contains(joined, "robots.txt: "+s.origin()) {
			t.Errorf("主机 %s 读完之后没有进度日志:\n%s", s.origin(), joined)
		}
	}
	if !strings.Contains(joined, "wildcard hosts: read 2 hosts") {
		t.Errorf("结尾应有汇总行:\n%s", joined)
	}
}

// 目标源已经采纳的入口, 已发现主机的 sitemap 再列一遍时不重复采纳, 也不白占主机配额。
func TestDiscoveredSeedsSkipWhatTargetAlreadyAdopted(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktAdminSite(t)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktURLSet(apex.origin()+"/admin/", o+"/own-page"))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 20 })
	seeds := wktSeeds(t, c)

	want := []string{apex.origin() + "/admin/", h.origin() + "/own-page"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("入口应为 %v, 实际 %v", want, seeds)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.hostPages[hostOfURL(apex.origin())]; got != 0 {
		t.Errorf("目标源已经采纳的入口不该再记进主机配额, 实际记了 %d", got)
	}
}

// wktAdminSite 起一个 robots.txt 里声明 /admin/ 的站点, 作为"目标源已经采纳了 /admin/"的前提。
func wktAdminSite(t *testing.T) *wktSite {
	t.Helper()
	return wktHostSite(t, func(o string) string { return "Disallow: /admin/\n" }, nil)
}

// 入口列表只取决于 SeedURLs 的顺序和各主机的内容, 与哪个主机先答完无关。
//
// 并发读取的顺序是不确定的, 但结果必须是确定的: 同一个目标两次扫描交出的
// 入口一字不差, 报告和复现才有意义。
func TestDiscoveredSeedsDoNotDependOnResponseOrder(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var pattern atomic.Int32
	var hosts []*wktSite
	for i := 0; i < 12; i++ {
		i := i
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			// 第一遍前面的主机答得慢, 第二遍反过来
			d := i
			if pattern.Load() == 1 {
				d = 11 - i
			}
			time.Sleep(time.Duration(d) * 15 * time.Millisecond)
			for j := 0; j < 20; j++ {
				fmt.Fprintf(w, "Disallow: /dir%02d/\n", j)
			}
		}))
	}
	cfgTune := func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 20 }

	first := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), cfgTune))
	pattern.Store(1)
	second := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), cfgTune))
	if len(first) == 0 {
		t.Fatal("对照前提: 应当有入口")
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("响应顺序变了, 入口列表不该变\n第一遍: %v\n第二遍: %v", first, second)
	}
}

// 已发现主机是新增的读取, 没有老行为要保留: 声明的 sitemap 和索引展开出来的子文件,
// 只要地址指向破坏性操作就一个都不读 (读它是一次 GET, /logout 这类地址 GET 就生效)。
func TestDiscoveredHostSitemapsGoThroughDangerGate(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %[1]s/logout-sitemap.xml\nSitemap: %[1]s/idx.xml\n", o)
		case "/idx.xml":
			fmt.Fprint(w, wktIndex(o+"/purge-list.xml", o+"/delete-old.php?x=1", o+"/good.xml"))
		case "/good.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-good"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	if !reflect.DeepEqual(seeds, []string{h.origin() + "/from-good"}) {
		t.Errorf("入口应只有 /from-good, 实际 %v", seeds)
	}
	for _, r := range h.requests() {
		if strings.Contains(r, "logout") || strings.Contains(r, "purge") || strings.Contains(r, "delete") {
			t.Errorf("破坏性的 sitemap 地址不该被请求: %s (全部请求 %v)", r, h.requests())
		}
	}
}
