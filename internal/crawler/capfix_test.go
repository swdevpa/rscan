package crawler

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 审查 RL3 时发现的三处问题 (调大上限反而让默认能采纳 / 能取回的东西丢了, 以及建议值不成套):
//
//  1. 调大 --host-entries 后, 候选数落在 (默认名额, 新名额] 之间的主机从"按形状轮转"变成"文档顺序";
//     合计上限再卡的时候, 默认采纳的不同形状的入口被同一个模板的前几条挤掉。
//  2. 深挖全局配额刚好用满、只有每主机份额挡了人时, 建议只让调每主机份额 —— 单调它会吃全局名额,
//     排在后面的主机反而取不到。
//  3. 主机入口的两条建议 (每主机 / 合计) 不成套: 合计是按当前每主机上限算的, 每主机一调大又不够了,
//     而且每主机建议没有按「每主机页数的一半」夹住。
//
// 下面的测试用回环站点搭出这几种形状, 并且照着建议值执行, 验证"照办之后不比默认差、也不再撞顶"。

// capShapeHosts 起 n 个已发现主机, 每个 sitemap 里是 locs(origin) 给的地址。
func capShapeHosts(t *testing.T, n int, locs func(origin string) []string) (apex *wktSite, hosts []*wktSite) {
	t.Helper()
	apex = wktHostSite(t, nil, nil)
	for i := 0; i < n; i++ {
		hosts = append(hosts, wktHostSite(t, nil, func(o string) string { return wktURLSet(locs(o)...) }))
	}
	return apex, hosts
}

// capNewsAndAreas 是"一个模板 + 若干互不相同的入口"的 sitemap: 文档顺序里模板排在最前 (现实里很常见)。
func capNewsAndAreas(news, areas int) func(origin string) []string {
	return func(o string) []string {
		var locs []string
		for j := 0; j < news; j++ {
			locs = append(locs, fmt.Sprintf("%s/news/%d", o, 100+j))
		}
		for j := 1; j <= areas; j++ {
			locs = append(locs, fmt.Sprintf("%s/area%d/index", o, j))
		}
		return locs
	}
}

// capRun 在同一批站点上用给定的上限各跑一遍, 返回入口身份 (主机下标 + 路径) 的有序列表和爬虫。
// 身份里不带端口, 两次运行才能互相比较。
func capRun(t *testing.T, apex *wktSite, hosts []*wktSite, caps *CapOptions, pagesPerHost int) (ids []string, c *Crawler) {
	t.Helper()
	index := map[string]int{}
	for i, h := range hosts {
		index[strings.TrimPrefix(h.origin(), "http://")] = i
	}
	for _, h := range hosts {
		h.reset()
	}
	c = wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = pagesPerHost })
	if caps != nil {
		c.SetCaps(*caps)
	}
	for _, s := range wktSeeds(t, c) {
		u, _ := url.Parse(s)
		if i, ok := index[u.Host]; ok {
			ids = append(ids, fmt.Sprintf("%d%s", i, u.Path))
		}
	}
	return ids, c
}

func capSet(ids []string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func capAreas(ids []string) int {
	n := 0
	for _, id := range ids {
		if strings.Contains(id, "/area") {
			n++
		}
	}
	return n
}

// 只调大每主机上限 (面板上单独能看到的那一条建议) 时, 默认采纳的入口一个都不能丢。
// 形状 A: 30 个主机, 每家 12 条 /news/N 加 8 条互不相同的 /areaN, 合计上限 300 卡着。
// 形状 B: 10 个主机, 每家 25 条 /news/N 加 15 条 /areaN, 默认没被合计挡过 (150 条), 照建议调到 40 后 400 条才撞合计。
func TestHostEntriesRaisedKeepsDefaultEntries(t *testing.T) {
	cases := []struct {
		name         string
		hosts        int
		news, areas  int
		raisedPerHos int
	}{
		{"A", 30, 12, 8, 22},
		{"B", 10, 25, 15, 40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apex, hosts := capShapeHosts(t, tc.hosts, capNewsAndAreas(tc.news, tc.areas))
			def, _ := capRun(t, apex, hosts, nil, 100)
			raised, _ := capRun(t, apex, hosts, &CapOptions{HostEntries: tc.raisedPerHos}, 100)
			rs := capSet(raised)
			lost := 0
			for _, id := range def {
				if !rs[id] {
					lost++
				}
			}
			if lost > 0 {
				t.Errorf("默认采纳 %d 条 (其中 /areaN %d), 只调 --host-entries %d 后采纳 %d 条 (其中 /areaN %d), 默认有而调大后没有的 %d 条",
					len(def), capAreas(def), tc.raisedPerHos, len(raised), capAreas(raised), lost)
			}
			if len(raised) < len(def) {
				t.Errorf("调大一个上限不该让采纳数变少: %d -> %d", len(def), len(raised))
			}
		})
	}
}

// 照着面板的两条建议 (每主机 + 合计) 一起调, 默认采纳的入口也一个都不能丢, 而且不再撞顶。
func TestHostAdviceFollowedKeepsDefaultsAndStopsTruncating(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 30, capNewsAndAreas(12, 8))
	def, dc := capRun(t, apex, hosts, nil, 100)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil || adv.HostEntries.NeedPerHost == 0 || adv.HostEntries.NeedTotal == 0 {
		t.Fatalf("默认运行应当给出成套的主机入口建议: %+v", adv)
	}
	h := adv.HostEntries
	raised, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: h.NeedPerHost, HostEntriesTotal: h.NeedTotal}, 100)
	rs := capSet(raised)
	for _, id := range def {
		if !rs[id] {
			t.Errorf("照建议调整后默认采纳的 %s 丢了 (默认 /areaN %d, 调整后 %d)", id, capAreas(def), capAreas(raised))
			break
		}
	}
	if len(raised) != 30*20 {
		t.Errorf("30 个主机各 20 个候选, 照建议调整应全部采纳 600 条, 实际 %d (建议 %+v)", len(raised), *h)
	}
	if a := rc.CapAdvice(); a != nil && a.HostEntries != nil {
		t.Errorf("照建议调整之后不该再撞顶: %+v", *a.HostEntries)
	}
}

// 两条建议必须成套: 合计要按"每主机调到建议值之后"算, 不能按当前的每主机上限算。
// 30 个主机各 25 个互不相同的候选: 默认每主机 15 -> 450 条被合计 300 压到 300; 每主机调到 25 后需要 750。
func TestHostAdviceIsJointlySufficient(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 30, func(o string) []string {
		var locs []string
		for j := 0; j < 25; j++ {
			locs = append(locs, fmt.Sprintf("%s/dir%02d/x", o, j))
		}
		return locs
	})
	_, dc := capRun(t, apex, hosts, nil, 0)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil {
		t.Fatalf("默认应撞顶: %+v", adv)
	}
	h := adv.HostEntries
	if h.NeedPerHost != 25 || h.NeedTotal != 750 {
		t.Errorf("建议要成套: 每主机 25、合计 30 x 25 = 750, 实际 %+v", *h)
	}
	ids, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: h.NeedPerHost, HostEntriesTotal: h.NeedTotal}, 0)
	if len(ids) != 750 {
		t.Errorf("两条建议都照办应全部采纳 750 条, 实际 %d", len(ids))
	}
	if a := rc.CapAdvice(); a != nil && a.HostEntries != nil {
		t.Errorf("照办之后不该再要求调整: %+v", *a.HostEntries)
	}
}

// 调大每主机上限会让合计撞顶、而默认并没有被合计挡过时, 也要给出合计的建议 (否则照办第一条之后马上又被挡)。
// 20 个主机各 40 个候选: 默认 20 x 15 = 300 恰好装满合计, 没有被挡在门外的; 每主机调到 40 需要 800。
func TestHostAdviceWarnsTotalBeforeItBinds(t *testing.T) {
	apex, hosts := capShapeHosts(t, 20, capNewsAndAreas(25, 15))
	_, dc := capRun(t, apex, hosts, nil, 0)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil {
		t.Fatalf("默认应撞每主机上限: %+v", adv)
	}
	h := adv.HostEntries
	if h.TotalDropped != 0 {
		t.Fatalf("夹具要求默认没有入口被合计挡在门外, 实际 %d", h.TotalDropped)
	}
	if h.NeedPerHost != 40 || h.NeedTotal != 800 {
		t.Errorf("每主机调到 40 之后合计需要 800, 建议要一并给出: %+v", *h)
	}
}

// 每主机建议不能超过「每主机页数」的一半, 合计也按夹住之后的每主机算。
// 20 个主机各 60 个候选, 每主机页数 50 (一半 25): 默认 20 x 15 = 300; 调到 25 后 500。
func TestHostAdviceIsClampedByPagesPerHost(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 20, func(o string) []string {
		var locs []string
		for j := 0; j < 60; j++ {
			locs = append(locs, fmt.Sprintf("%s/dir%02d/x", o, j))
		}
		return locs
	})
	def, dc := capRun(t, apex, hosts, nil, 50)
	if len(def) != 300 {
		t.Fatalf("夹具: 默认应采纳 300 条, 实际 %d", len(def))
	}
	h := dc.CapAdvice().HostEntries
	if h.NeedPerHost != 60 || h.MaxEffectivePerHost != 25 || h.PerHostBoundByPages {
		t.Errorf("想要 60 但页数一半只允许 25: 要同时说出两个数, 默认 15 还没顶到页数一半: %+v", *h)
	}
	if h.NeedTotal != 500 {
		t.Errorf("合计要按夹住之后的每主机 25 算 = 500 (不是 20 x 60 = 1200): %+v", *h)
	}
	ids, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: 25, HostEntriesTotal: h.NeedTotal}, 50)
	if len(ids) != 500 {
		t.Errorf("每主机 25、合计 500 应采纳 500 条, 实际 %d", len(ids))
	}
	if a := rc.CapAdvice(); a == nil || a.HostEntries == nil || !a.HostEntries.PerHostBoundByPages || a.HostEntries.NeedTotal != 0 {
		t.Errorf("照办之后只剩页数一半压着的每主机上限, 合计不该再撞顶: %+v", a)
	}
}

// 控制: 不调任何上限时, 两种候选形状 (超过 / 不超过默认名额) 的交出顺序与写明默认值的设置一字不差,
// 候选不超过默认名额的主机仍按文档顺序 (没有被新逻辑改成轮转)。
func TestHostEntriesDefaultOrderUnchanged(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 6; i++ {
		shape := capNewsAndAreas(14, 6) // 20 条, 超过 15: 轮转
		if i%2 == 0 {
			shape = capNewsAndAreas(10, 3) // 13 条, 不超过 15: 文档顺序
		}
		hosts = append(hosts, wktHostSite(t, nil, func(o string) string { return wktURLSet(shape(o)...) }))
	}
	a, _ := capRun(t, apex, hosts, nil, 100)
	b, _ := capRun(t, apex, hosts, &CapOptions{HostEntries: 15, HostEntriesTotal: 300}, 100)
	c, _ := capRun(t, apex, hosts, &CapOptions{}, 100)
	if strings.Join(a, "|") != strings.Join(b, "|") || strings.Join(a, "|") != strings.Join(c, "|") {
		t.Errorf("缺省 / 写明默认值 / 全 0 交出的入口与顺序应当一字不差")
	}
	of := func(host int) (out []string) {
		for _, id := range a {
			if strings.HasPrefix(id, fmt.Sprintf("%d/", host)) {
				out = append(out, strings.TrimPrefix(id, fmt.Sprintf("%d", host)))
			}
		}
		return out
	}
	docOrder := of(0) // 13 条: 文档顺序 = 10 条 /news 在前, 3 条 /areaN 在后
	if len(docOrder) != 13 || docOrder[0] != "/news/100" || docOrder[9] != "/news/109" || docOrder[10] != "/area1/index" {
		t.Errorf("候选不超过默认名额的主机应保持文档顺序: %v", docOrder)
	}
	rotated := of(1) // 20 条挑 15 条: 按第一段路径轮转, 第一轮 news + 6 个 area
	if len(rotated) != 15 || rotated[0] != "/news/100" || rotated[1] != "/area1/index" || rotated[6] != "/area6/index" || rotated[7] != "/news/101" {
		t.Errorf("候选超过默认名额的主机应按形状轮转: %v", rotated)
	}
}

// ---- 深挖: 全局配额刚好用满、只有每主机份额挡了人 ----

// a 主机 60 个分包 (先爬), b / c / d 各 30 个, 全局 120。
func capDeepRun(t *testing.T, caps *CapOptions) (granted map[string]int, c *Crawler) {
	t.Helper()
	c = newDeepUnitCrawler(t, 0)
	if caps != nil {
		c.SetCaps(*caps)
	}
	granted = map[string]int{}
	for _, h := range []struct {
		name string
		n    int
	}{{"a", 60}, {"b", 30}, {"c", 30}, {"d", 30}} {
		for i := 0; i < h.n; i++ {
			if c.takeDeep(fmt.Sprintf("https://%s.example.net/chunk-%02d.js", h.name, i)) {
				granted[h.name]++
			}
		}
	}
	return granted, c
}

func TestDeepAdviceNamesGlobalWhenItIsExactlyFull(t *testing.T) {
	def, c := capDeepRun(t, nil)
	if def["a"] != 30 || def["b"] != 30 || def["c"] != 30 || def["d"] != 30 {
		t.Fatalf("夹具: 默认每家 30 个, 实际 %v", def)
	}
	d := c.CapAdvice().Deep
	if d == nil || d.OverGlobal != 0 || d.OverHost != 30 || d.NeedHost != 60 {
		t.Fatalf("夹具: 只有每主机份额挡了人: %+v", d)
	}
	if d.NeedGlobal != 150 {
		t.Errorf("全局配额刚好用满 (120/120), 调大每主机会去吃它: 建议要同时给 --deep-fetches 150, 实际 %+v", *d)
	}
	if d.MaxEffectiveGlobal == 0 {
		t.Errorf("给了全局建议就要说明最多能生效到多少: %+v", *d)
	}

	// 只照办每主机那一条: 排在后面的 d 主机被挤掉 (这就是必须成套建议的原因)。
	only, _ := capDeepRun(t, &CapOptions{DeepPerHost: d.NeedHost})
	if only["d"] >= def["d"] {
		t.Logf("提示: 单调每主机份额没有挤掉 d (%v), 夹具失去意义", only)
	}
	// 两条一起照办: 每家都不比默认少, 而且全部取回。
	both, bc := capDeepRun(t, &CapOptions{DeepPerHost: d.NeedHost, DeepFetches: d.NeedGlobal})
	for h, n := range def {
		if both[h] < n {
			t.Errorf("主机 %s: 默认 %d 个, 两条建议都照办后只有 %d 个", h, n, both[h])
		}
	}
	if both["a"] != 60 {
		t.Errorf("a 的 60 个分包应全部取回: %v", both)
	}
	if bc.CapAdvice() != nil {
		t.Errorf("两条都照办之后不该再撞顶: %+v", bc.CapAdvice().Deep)
	}
}

// 控制: 全局配额还有余量时, 调大每主机份额不会去吃全局名额, 不必多给全局建议。
func TestDeepAdviceSkipsGlobalWhenThereIsRoom(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < 40; i++ { // 只有一个主机: 已放行 30 + 没轮到 10 = 40 < 120
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	d := c.CapAdvice().Deep
	if d.NeedGlobal != 0 || d.MaxEffectiveGlobal != 0 {
		t.Errorf("全局还有余量时不该建议调全局: %+v", *d)
	}
}

// ---- 建议值夹在选项最大值以内 ----

func TestCapAdviceNeedsAreClampedToOptionMaxima(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	c.deepAcct = deepAccount{
		used: 4800, overGlobal: 1, overUnion: 900, over: map[string]bool{"x": true},
	}
	if d := c.CapAdvice().Deep; d == nil || d.NeedGlobal != MaxDeepFetchesOpt {
		t.Errorf("全局建议 4800+900 应夹在最大值 %d: %+v", MaxDeepFetchesOpt, d)
	}

	w := newDeepUnitCrawler(t, 0)
	w.wk = WellKnownStats{HostQuota: 15, HostTotalCap: 300, HostQuotaDropped: 1, HostQuotaNeed: 900, HostNeedPerHost: 900, HostNeedTotal: 9000}
	h := w.CapAdvice().HostEntries
	if h == nil || h.NeedPerHost != MaxHostEntriesOpt || h.NeedTotal != MaxHostEntriesTotalOpt {
		t.Errorf("主机入口建议应夹在 %d / %d: %+v", MaxHostEntriesOpt, MaxHostEntriesTotalOpt, h)
	}
}

// ---- 选取函数本身 ----

// 调大名额不能改变前 keep 个: 轮转的输出与 max 无关, 只是截断位置不同。默认采纳的因此一定还排在最前面。
func TestPickRoundRobinKeepKeepsTheDefaultPrefix(t *testing.T) {
	var urls []string
	for i := 0; i < 12; i++ {
		urls = append(urls, fmt.Sprintf("https://h/news/%d", i))
	}
	for i := 1; i <= 8; i++ {
		urls = append(urls, fmt.Sprintf("https://h/area%d/x", i))
	}
	def := pickRoundRobin(urls, 15, firstSegmentKey)
	for _, max := range []int{16, 18, 20, 25, 100} {
		got := pickRoundRobinKeep(urls, max, 15, firstSegmentKey)
		if len(got) != min(max, len(urls)) {
			t.Errorf("max=%d 应交出 %d 个, 实际 %d", max, min(max, len(urls)), len(got))
		}
		if strings.Join(got[:15], "|") != strings.Join(def, "|") {
			t.Errorf("max=%d: 默认挑出的前 15 个应原样排在最前: %v / %v", max, def, got[:15])
		}
	}
	// keep == max 就是 pickRoundRobin 本身 (默认路径一字不差); 候选不超过 keep 时原样交出。
	for _, max := range []int{3, 15, 20, 30} {
		if a, b := pickRoundRobin(urls, max, firstSegmentKey), pickRoundRobinKeep(urls, max, max, firstSegmentKey); strings.Join(a, "|") != strings.Join(b, "|") {
			t.Errorf("keep == max 时应与 pickRoundRobin 一致 (max=%d)", max)
		}
	}
	if got := pickRoundRobinKeep(urls, 40, 20, firstSegmentKey); strings.Join(got, "|") != strings.Join(urls, "|") {
		t.Errorf("候选 20 个不超过 keep=20: 应原样交出")
	}
	if got := pickRoundRobinKeep(urls, 0, 0, firstSegmentKey); got != nil {
		t.Errorf("max <= 0 交出 nil")
	}
}

func TestHostKeepOrder(t *testing.T) {
	for _, tc := range []struct{ quota, pph, want int }{
		{15, 0, 15},   // 默认, 没有每主机页数限制
		{15, 100, 15}, // 页数一半 50 没压住
		{10, 20, 10},  // 页数一半 10 压住了: quota 本来就是 10, 与默认一致
		{22, 100, 15}, // 调大: keep 仍停在默认的 15
		{22, 20, 10},  // 调大但被页数一半压成 10: 调大没有生效 (quota 在调用处已被压成 10), 这里也只是 10
		{5, 100, 5},   // 调小: 不高于 quota
	} {
		quota := tc.quota
		if tc.pph > 0 && tc.pph/2 < quota {
			quota = tc.pph / 2 // 与 seedDiscovered 的压制一致
		}
		if got := hostKeepOrder(quota, tc.pph); got != tc.want {
			t.Errorf("hostKeepOrder(quota=%d, pph=%d) = %d, 想要 %d", quota, tc.pph, got, tc.want)
		}
	}
}

// ---- 合计建议在小预算下也必须能生效 ----

// 请求预算低于六万时, 默认合计 = 预算 / 200 (< 300)。面板建议的合计值如果不超过 300,
// 就会被当成"缺省"或再被老规则压回去, 照办等于没调。审查里的形状: 18 个主机各 15 条, 预算三万 ->
// 默认只采纳 150 条, 建议 270, 填 270 仍然只有 150。
func TestHostTotalAdviceWorksUnderSmallBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	for _, tc := range []struct {
		name         string
		hosts        int
		wantDefault  int
		wantNeed     int
		wantAdoptNew int
	}{
		{"建议值低于 300", 18, 150, 270, 270},
		{"建议值正好是 300", 20, 150, 301, 300}, // 300 是"缺省"的标记, 建议要给 301
	} {
		t.Run(tc.name, func(t *testing.T) {
			apex, hosts := capHostFixture(t, tc.hosts, 15)
			tune := func(cfg *config.Config, c *Crawler) {
				c.MaxPagesPerHost = 100
				cfg.MaxRequests = 30000
			}
			def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
			if n := len(wktSeeds(t, def)); n != tc.wantDefault {
				t.Fatalf("夹具: 预算三万下默认应采纳 %d 条, 实际 %d", tc.wantDefault, n)
			}
			h := def.CapAdvice().HostEntries
			if h == nil || h.NeedTotal != tc.wantNeed {
				t.Fatalf("建议的合计应为 %d: %+v", tc.wantNeed, h)
			}
			raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
			raised.SetCaps(CapOptions{HostEntriesTotal: h.NeedTotal})
			if n := len(wktSeeds(t, raised)); n != tc.wantAdoptNew {
				t.Errorf("照建议填 --host-entries-total %d 应采纳 %d 条, 实际 %d", h.NeedTotal, tc.wantAdoptNew, n)
			}
			if a := raised.CapAdvice(); a != nil && a.HostEntries != nil && a.HostEntries.NeedTotal > 0 {
				t.Errorf("照办之后不该再要求调合计: %+v", *a.HostEntries)
			}
		})
	}
}

// ---- 累计体积那道闸门的账 ----

// 256 MB 累计体积到顶后, 被它挡的地址记在 OverBytes 名下, 建议里据实说明 "这一道没有选项";
// 名额调得再大也放不过它, 所以也不会为它建议调 --deep-fetches / --deep-per-host。
func TestDeepAdviceBooksTheByteCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	c.noteDeepBytes(maxDeepBytes)
	for i := 0; i < 5; i++ {
		if c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i)) {
			t.Fatalf("体积到顶后不该放行")
		}
	}
	d := c.CapAdvice().Deep
	if d == nil || d.OverBytes != 5 || d.BytesCapMB != maxDeepBytes>>20 {
		t.Fatalf("5 个被体积挡的地址应记在 OverBytes 名下, 且写明封顶 %d MB: %+v", maxDeepBytes>>20, d)
	}
	if d.OverGlobal != 0 || d.OverHost != 0 || d.NeedGlobal != 0 || d.NeedHost != 0 {
		t.Errorf("只被体积挡时不该建议调名额 (调了也放不过): %+v", *d)
	}
}
