package crawler

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 五个可调的固定上限 (见 capopts.go)。
//
// 覆盖面板曾经告诉使用者"每个主机份额是固定的""上限 500", 可那几个数字调不了。
// 这里钉住四件事: 默认值一个数都没变; 缺省 / 填默认值 / 不调用 SetCaps 三者行为一字不差;
// 调大的值真的生效, 而且被请求预算 / 页数压在有界的范围里; 撞顶时能说出该调哪个选项、调到多少。

// 默认值就是原来写死的数字。改动其中任何一个都会让"不填"的行为变掉。
func TestCapOptionDefaultsArePinned(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"深挖每主机份额", DefaultDeepPerHost, 30},
		{"站点入口数", DefaultSitemapEntries, 500},
		{"每个已发现主机入口数", DefaultHostEntries, 15},
		{"已发现主机合计入口数", DefaultHostEntriesTotal, 300},
		{"深挖全局最大值", MaxDeepFetchesOpt, 5000},
		{"深挖每主机最大值", MaxDeepPerHostOpt, 500},
		{"站点入口数最大值", MaxSitemapEntriesOpt, 50000},
		{"每主机入口数最大值", MaxHostEntriesOpt, 200},
		{"合计入口数最大值", MaxHostEntriesTotalOpt, 5000},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, 期望 %d", c.name, c.got, c.want)
		}
	}
	// 默认值必须落在各自的合法范围里, 否则网页版把默认数字发回来会被拒绝。
	if err := (CapOptions{DeepPerHost: DefaultDeepPerHost, SitemapEntries: DefaultSitemapEntries,
		HostEntries: DefaultHostEntries, HostEntriesTotal: DefaultHostEntriesTotal}).Validate(); err != nil {
		t.Errorf("默认值自己过不了校验: %v", err)
	}
}

// 校验: 负数、超过最大值都报错, 错误里写明是哪一项、最大是多少; 0 和刚好等于最大值合法。
func TestCapOptionsValidate(t *testing.T) {
	cases := []struct {
		name string
		o    CapOptions
		max  int
		flag string
	}{
		{"深挖全局", CapOptions{DeepFetches: MaxDeepFetchesOpt + 1}, MaxDeepFetchesOpt, "--deep-fetches"},
		{"深挖每主机", CapOptions{DeepPerHost: MaxDeepPerHostOpt + 1}, MaxDeepPerHostOpt, "--deep-per-host"},
		{"站点入口", CapOptions{SitemapEntries: MaxSitemapEntriesOpt + 1}, MaxSitemapEntriesOpt, "--sitemap-entries"},
		{"每主机入口", CapOptions{HostEntries: MaxHostEntriesOpt + 1}, MaxHostEntriesOpt, "--host-entries"},
		{"合计入口", CapOptions{HostEntriesTotal: MaxHostEntriesTotalOpt + 1}, MaxHostEntriesTotalOpt, "--host-entries-total"},
	}
	for _, c := range cases {
		err := c.o.Validate()
		if err == nil {
			t.Errorf("%s: 超过最大值 %d 应当报错", c.name, c.max)
			continue
		}
		if !strings.Contains(err.Error(), c.flag) || !strings.Contains(err.Error(), fmt.Sprint(c.max)) {
			t.Errorf("%s: 错误里要写明选项名 %s 和最大值 %d, 实际 %q", c.name, c.flag, c.max, err)
		}
	}
	if err := (CapOptions{DeepFetches: -1}).Validate(); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Errorf("负数应当报错并说明是负数: %v", err)
	}
	if err := (CapOptions{HostEntriesTotal: -300}).Validate(); err == nil {
		t.Error("负数应当报错")
	}
	// 控制: 全 0 与恰好等于最大值都合法。
	if err := (CapOptions{}).Validate(); err != nil {
		t.Errorf("全缺省应当合法: %v", err)
	}
	max := CapOptions{MaxDeepFetchesOpt, MaxDeepPerHostOpt, MaxSitemapEntriesOpt, MaxHostEntriesOpt, MaxHostEntriesTotalOpt}
	if err := max.Validate(); err != nil {
		t.Errorf("恰好等于最大值应当合法: %v", err)
	}
}

// 填的正好是默认值 = 没填: Normalized 换回 0、IsZero 为真、SetCaps 什么都不设也不说话。
// 网页版每次都把每个框的值发过来, 没改过的框发来的就是默认数字, 它们不能触发任何新行为。
func TestCapOptionsEqualToDefaultsAreTreatedAsUnset(t *testing.T) {
	defaults := CapOptions{DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300}
	if !defaults.IsZero() || defaults.Normalized() != (CapOptions{}) {
		t.Fatalf("填默认值应当等同缺省: %+v", defaults.Normalized())
	}
	// 深挖全局配额没有固定默认数字, 只有 0 才是缺省。
	if (CapOptions{DeepFetches: 120}).IsZero() {
		t.Error("深挖全局配额填 120 不是缺省 (默认是按预算自动)")
	}
	for name, o := range map[string]CapOptions{"全 0": {}, "全是默认值": defaults} {
		c := newDeepUnitCrawler(t, 0)
		if notes := c.SetCaps(o); notes != nil {
			t.Errorf("%s: 不该有任何提示: %v", name, notes)
		}
		if c.caps != (capState{}) {
			t.Errorf("%s: 生效状态应当原封不动 (全零), 实际 %+v", name, c.caps)
		}
		if c.deepBudget != deepBudgetFor(c.cfg.MaxRequests) {
			t.Errorf("%s: 深挖全局余额被改动: %d", name, c.deepBudget)
		}
	}
	// 只改一项时, 其余仍是默认: 其他项不被连带设置。
	c := newDeepUnitCrawler(t, 0)
	c.SetCaps(CapOptions{DeepPerHost: 40, SitemapEntries: 500})
	if c.caps != (capState{deepPerHost: 40}) {
		t.Errorf("只该设深挖每主机份额: %+v", c.caps)
	}
}

// 各个天花板: 调大的值被预算 / 页数压住, 但永远不低于默认 / 自动值; 调低的照办。
func TestCapCeilingsAreBounded(t *testing.T) {
	// 深挖全局: 自动 = 千分之二 (30~300); 调大最多到预算的十分之一, 再受选项最大值 5000 压住。
	for _, c := range []struct{ opt, budget, want int }{
		{0, 60000, 120},     // 缺省: 与以前一字不差
		{0, 1000, 30},       // 小预算: 仍是下限 30
		{0, 0, 300},         // 不限预算: 仍是封顶 300
		{400, 60000, 400},   // 调大: 预算十分之一 = 6000, 没压住
		{5000, 60000, 5000}, // 选项最大值
		{5000, 20000, 2000}, // 被预算的十分之一压住
		{5000, 1000, 100},   // 小预算: 十分之一 = 100
		{5000, 100, 30},     // 极小预算: 不低于自动值 30
		{10, 60000, 10},     // 调低照办
		{5000, 0, 5000},     // 不限预算: 选项最大值
	} {
		if got := effectiveDeepFetches(c.opt, c.budget); got != c.want {
			t.Errorf("effectiveDeepFetches(%d, 预算 %d) = %d, 期望 %d", c.opt, c.budget, got, c.want)
		}
	}
	// 站点入口数: 最多页数的一半, 请求预算的二十分之一, 取小, 不低于默认 500。
	for _, c := range []struct {
		opt, pages, budget, want int
		by                       string
	}{
		{0, 5000, 60000, 500, ""},
		{800, 5000, 60000, 800, "max_pages"},         // 天花板是页数一半 2500, 800 没碰到它
		{50000, 5000, 60000, 2500, "max_pages"},      // 页数一半 2500 < 预算 3000
		{50000, 100000, 60000, 3000, "max_requests"}, // 预算二十分之一 3000
		{50000, 1000, 600, 500, "max_requests"},      // 都很小: 不低于默认 500
		{20, 5000, 60000, 20, "max_pages"},           // 调低照办
	} {
		if got := effectiveSitemapEntries(c.opt, c.pages, c.budget); got != c.want {
			t.Errorf("effectiveSitemapEntries(%d, 页数 %d, 预算 %d) = %d, 期望 %d", c.opt, c.pages, c.budget, got, c.want)
		}
		if c.opt > 0 {
			if _, by := sitemapEntriesCeiling(c.pages, c.budget); by != c.by {
				t.Errorf("天花板(页数 %d, 预算 %d)被谁压住: %q, 期望 %q", c.pages, c.budget, by, c.by)
			}
		}
	}
	// 已发现主机合计: 缺省 / 填 300 = 老规则 (预算二百分之一, 封顶 300); 调大最多到预算五十分之一。
	for _, c := range []struct{ opt, budget, want int }{
		{0, 60000, 300},
		{300, 60000, 300},
		{0, 10000, 50},   // 小预算: 老规则缩小
		{300, 10000, 50}, // 填默认值同样
		{600, 60000, 600},
		{5000, 60000, 1200}, // 预算五十分之一
		{600, 10000, 200},   // 小预算下调大: 预算五十分之一, 仍高于老规则的 50
		{100, 60000, 100},   // 调低照办
		{100, 10000, 100},   // 超过当前预算下的默认 50 就算调大 (预算五十分之一 200 以内); 以前被压回 50, 面板的建议因此失效
		{40, 10000, 40},     // 不超过当前默认的照办 (调低)
		{270, 30000, 270},   // 小预算下 (默认 150) 建议值低于 300 也要生效
		{5000, 0, 5000},     // 不限预算
		{0, 0, 300},
	} {
		if got := hostEntriesTotalFor(c.budget, c.opt); got != c.want {
			t.Errorf("hostEntriesTotalFor(预算 %d, %d) = %d, 期望 %d", c.budget, c.opt, got, c.want)
		}
		// 铁律: 调大 (>300, 或超过当前预算下的默认值) 的值永远不低于不填的值。
		if c.opt > discoveredSeedsTotalFor(c.budget) && hostEntriesTotalFor(c.budget, c.opt) < hostEntriesTotalFor(c.budget, 0) {
			t.Errorf("预算 %d: 调大到 %d 反而比默认少", c.budget, c.opt)
		}
	}
	// 候选池: 默认 4000 不变, 调大时跟着放大, 封顶 4 万。
	for _, c := range []struct{ entries, want int }{{0, 4000}, {500, 4000}, {800, 6400}, {50000, 40000}} {
		cr := newDeepUnitCrawler(t, 0)
		cr.caps.sitemapEntries = c.entries
		if got := cr.effWellKnownPool(); got != c.want {
			t.Errorf("采纳上限 %d 的候选池 = %d, 期望 %d", c.entries, got, c.want)
		}
	}
}

// 超过天花板的值被夹住, 并且说出来 (按几执行、被什么压住)。
func TestSetCapsReportsWhatBinds(t *testing.T) {
	c := newDeepUnitCrawler(t, 20000)
	notes := c.SetCaps(CapOptions{DeepFetches: 5000, SitemapEntries: 50000, HostEntriesTotal: 5000})
	if c.caps.deepFetches != 2000 || c.deepBudget != 2000 {
		t.Errorf("深挖全局 5000 在预算 20000 下应按 2000 执行: %+v 余额 %d", c.caps, c.deepBudget)
	}
	if c.caps.sitemapEntries != 1000 { // 页数 5000 的一半 2500、预算 20000 的二十分之一 1000
		t.Errorf("站点入口数应按 1000 执行: %d", c.caps.sitemapEntries)
	}
	if got := c.effHostTotal(); got != 400 { // 预算 20000 的五十分之一
		t.Errorf("合计入口数应按 400 执行: %d", got)
	}
	if len(notes) != 3 {
		t.Fatalf("三项都被压低, 应各说一句: %v", notes)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{"2000", "1000", "400"} {
		if !strings.Contains(joined, want) {
			t.Errorf("提示里要写明实际按多少执行 %s:\n%s", want, joined)
		}
	}
	// 控制: 没被压低的不说话。
	c2 := newDeepUnitCrawler(t, 0)
	if notes := c2.SetCaps(CapOptions{DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 700, HostEntries: 30, HostEntriesTotal: 600}); len(notes) != 0 {
		t.Errorf("没被压低不该有提示: %v", notes)
	}
}

// 深挖每主机份额: 默认 30 时 40 个分包有 10 个轮不到; 调到 40 全部取回, 且全局配额不受影响。
func TestDeepPerHostRaisedTakesEffect(t *testing.T) {
	demand := func(c *Crawler) (granted int) {
		for i := 0; i < 40; i++ {
			if c.takeDeep(fmt.Sprintf("https://a.example.net/chunk-%02d.js", i)) {
				granted++
			}
		}
		return
	}
	def := newDeepUnitCrawler(t, 0)
	if g := demand(def); g != 30 {
		t.Fatalf("默认每主机 30, 实际放行 %d", g)
	}
	if _, over, _, share := def.DeepBudget(); over != 10 || share != 30 {
		t.Errorf("默认: 应有 10 个没轮到, 份额 30: over=%d share=%d", over, share)
	}

	raised := newDeepUnitCrawler(t, 0)
	raised.SetCaps(CapOptions{DeepPerHost: 40})
	if g := demand(raised); g != 40 {
		t.Errorf("调到 40 应全部放行, 实际 %d", g)
	}
	if used, over, limit, share := raised.DeepBudget(); over != 0 || share != 40 || used != 40 || limit != 120 {
		t.Errorf("调大后: used=%d over=%d limit=%d share=%d", used, over, limit, share)
	}
	// 全局配额仍然是总闸: 每主机份额调大不能绕过它。
	capped := newDeepUnitCrawler(t, 0) // 全局 120
	capped.SetCaps(CapOptions{DeepPerHost: 500})
	granted := 0
	for i := 0; i < 200; i++ {
		if capped.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i)) {
			granted++
		}
	}
	if granted != 120 {
		t.Errorf("每主机 500 也不能越过全局 120, 实际 %d", granted)
	}
}

// 深挖全局配额: 默认 120 时 5 个满额主机 (150) 有 30 个轮不到; 调到 150 全部取回。
func TestDeepFetchesRaisedTakesEffect(t *testing.T) {
	run := func(c *Crawler) (granted int) {
		for h := 0; h < 5; h++ {
			for i := 0; i < 30; i++ {
				if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
					granted++
				}
			}
		}
		return
	}
	def := newDeepUnitCrawler(t, 0)
	if g := run(def); g != 120 {
		t.Fatalf("默认全局 120, 实际 %d", g)
	}
	raised := newDeepUnitCrawler(t, 0)
	raised.SetCaps(CapOptions{DeepFetches: 150})
	if g := run(raised); g != 150 {
		t.Errorf("调到 150 应全部放行, 实际 %d", g)
	}
	if _, over, limit, _ := raised.DeepBudget(); over != 0 || limit != 150 {
		t.Errorf("调大后 over=%d limit=%d", over, limit)
	}
	// 调低照办 (使用者明确要少取)。
	low := newDeepUnitCrawler(t, 0)
	low.SetCaps(CapOptions{DeepFetches: 10})
	if g := run(low); g != 10 {
		t.Errorf("调低到 10, 实际放行 %d", g)
	}
	// 累计体积那道仍然不可调: 调大名额不能绕过它。
	big := newDeepUnitCrawler(t, 0)
	big.SetCaps(CapOptions{DeepFetches: 400, DeepPerHost: 400})
	big.noteDeepBytes(maxDeepBytes)
	if big.takeDeep("https://a.example.net/x.js") {
		t.Error("累计体积到顶后, 名额调得再大也不能放行")
	}
}

// 撞顶的分账: 每个没轮到的地址记在卡住它的那道闸门名下, 建议值据此算。
func TestCapAdviceDeepAccounting(t *testing.T) {
	// 只被每主机份额挡: 一个主机 40 个分包。
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < 40; i++ {
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	adv := c.CapAdvice()
	if adv == nil || adv.Deep == nil {
		t.Fatalf("撞顶应当有深挖建议: %+v", adv)
	}
	d := adv.Deep
	if d.OverHost != 10 || d.OverGlobal != 0 || d.NeedHost != 40 || d.HostShare != 30 || d.Limit != 120 {
		t.Errorf("每主机份额撞顶的分账不对: %+v", d)
	}
	if d.NeedGlobal != 0 {
		t.Errorf("全局没撞顶, 不该建议调全局: %+v", d)
	}

	// 只被全局挡: 每主机份额放到 500, 全局 120, 一个主机 150 个。
	g := newDeepUnitCrawler(t, 0)
	g.SetCaps(CapOptions{DeepPerHost: 500})
	for i := 0; i < 150; i++ {
		g.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i))
	}
	d = g.CapAdvice().Deep
	if d.OverGlobal != 30 || d.OverHost != 0 || d.NeedGlobal != 150 || d.MaxEffectiveGlobal != 5000 {
		t.Errorf("全局撞顶的分账不对: %+v", d)
	}
	// 建议值照办就够用: 把全局调到 NeedGlobal, 同样的需求一个都不会轮不到。
	again := newDeepUnitCrawler(t, 0)
	again.SetCaps(CapOptions{DeepPerHost: 500, DeepFetches: d.NeedGlobal})
	for i := 0; i < 150; i++ {
		again.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i))
	}
	if _, over, _, _ := again.DeepBudget(); over != 0 || again.CapAdvice() != nil {
		t.Errorf("照建议值调整之后应当不再撞顶: over=%d", over)
	}

	// 同一个地址被两道闸门同时挡 (全局和每主机都满): 各记一次, 合计只算一个地址。
	both := newDeepUnitCrawler(t, 0)
	both.SetCaps(CapOptions{DeepFetches: 30, DeepPerHost: 30})
	for i := 0; i < 35; i++ {
		both.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	d = both.CapAdvice().Deep
	if d.OverGlobal != 5 || d.OverHost != 5 || d.NeedGlobal != 35 || d.NeedHost != 35 {
		t.Errorf("两道同时挡的分账不对: %+v", d)
	}

	// 控制: 没撞顶 -> 没有建议。
	quiet := newDeepUnitCrawler(t, 0)
	for i := 0; i < 5; i++ {
		quiet.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i))
	}
	if quiet.CapAdvice() != nil {
		t.Error("没撞顶不该有建议")
	}
}

// ---- robots.txt / sitemap ----

// capSitemapSite 起一个站点: sitemap.xml 里 n 条同一个模板的地址。
func capSitemapSite(t *testing.T, n int) *wktSite {
	t.Helper()
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < n; i++ {
			locs = append(locs, fmt.Sprintf("%s/item/%d", origin, 1000+i))
		}
		// 单个 sitemap 文件最多读 3000 条, 超过的拆成多个会让用例依赖索引逻辑; 这里 n <= 3000。
		fmt.Fprint(w, wktURLSet(locs...))
	})
}

// 站点入口数: 默认 500; 调到 800 采纳 700 条全部; 请求数不变 (多采纳的是入口, 不是读取)。
func TestSitemapEntriesRaisedTakesEffect(t *testing.T) {
	site := capSitemapSite(t, 700)
	def := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	defSeeds := wktSeeds(t, def)
	defHits := site.requests()
	if len(defSeeds) != 500 {
		t.Fatalf("默认应采纳 500 条, 实际 %d", len(defSeeds))
	}
	if wk := def.WellKnownStats(); wk.Candidates != 700 || wk.Adopted != 500 {
		t.Fatalf("默认的账: %+v", wk)
	}

	site.reset()
	raised := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	raised.SetCaps(CapOptions{SitemapEntries: 800})
	seeds := wktSeeds(t, raised)
	if len(seeds) != 700 {
		t.Errorf("调到 800 应采纳全部 700 条, 实际 %d", len(seeds))
	}
	if !reflect.DeepEqual(site.requests(), defHits) {
		t.Errorf("读取的请求应当和默认一样 (调大的是采纳数, 不是读取):\n默认 %v\n调大 %v", defHits, site.requests())
	}
	if wk := raised.WellKnownStats(); wk.Candidates != 700 || wk.Adopted != 700 {
		t.Errorf("调大后的账: %+v", wk)
	}
	if adv := raised.CapAdvice(); adv != nil {
		t.Errorf("全部采纳后不该再有建议: %+v", adv.Sitemap)
	}

	// 默认撞顶的建议: 现为 500, 想全采纳需要 >= 700, 在默认页数 / 预算下最多生效 2500。
	a := def.CapAdvice()
	if a == nil || a.Sitemap == nil {
		t.Fatal("默认撞顶应有站点入口建议")
	}
	if s := a.Sitemap; s.Cap != 500 || s.Need != 700 || s.MaxEffective != 2500 || s.BoundBy != "max_pages" {
		t.Errorf("站点入口建议不对: %+v", s)
	}
}

// 控制: 填默认值 500、缺省 0、不调用 SetCaps, 三者交出的入口一字不差, 请求也一样。
func TestSitemapEntriesDefaultIsByteForByte(t *testing.T) {
	site := capSitemapSite(t, 700)
	var lists [][]string
	var hits [][]string
	for _, setup := range []func(*Crawler){
		func(*Crawler) {},
		func(c *Crawler) { c.SetCaps(CapOptions{}) },
		func(c *Crawler) { c.SetCaps(CapOptions{SitemapEntries: 500}) },
	} {
		site.reset()
		c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
		setup(c)
		lists = append(lists, wktSeeds(t, c))
		hits = append(hits, site.requests())
	}
	for i := 1; i < len(lists); i++ {
		if !reflect.DeepEqual(lists[0], lists[i]) {
			t.Errorf("第 %d 种设置交出的入口与不设置不同", i)
		}
		if !reflect.DeepEqual(hits[0], hits[i]) {
			t.Errorf("第 %d 种设置的请求与不设置不同:\n%v\n%v", i, hits[0], hits[i])
		}
	}
}

// 站点入口数被最多页数的一半压住: 填 50000 但 --max-pages 只有 1200 时, 只采纳 600 条。
func TestSitemapEntriesBoundedByMaxPages(t *testing.T) {
	site := capSitemapSite(t, 1500)
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxPages = 1200
	})
	notes := c.SetCaps(CapOptions{SitemapEntries: 50000})
	seeds := wktSeeds(t, c)
	if len(seeds) != 600 {
		t.Errorf("最多页数 1200 的一半是 600, 实际采纳 %d", len(seeds))
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "600") || !strings.Contains(notes[0], "max pages") {
		t.Errorf("应当说明被最多页数压到 600: %v", notes)
	}
	// 调大永远不比默认少。
	if len(seeds) < 500 {
		t.Errorf("调大反而比默认 500 少: %d", len(seeds))
	}
}

// ---- 通配符发现的主机 ----

// capHostFixture 起 hosts 个已发现主机, 每个 robots.txt 有 dirs 个互不相同的目录。
func capHostFixture(t *testing.T, hosts, dirs int) (apex *wktSite, found []*wktSite) {
	t.Helper()
	apex = wktHostSite(t, nil, nil)
	for i := 0; i < hosts; i++ {
		found = append(found, wktHostSite(t, func(string) string {
			var b strings.Builder
			for j := 0; j < dirs; j++ {
				fmt.Fprintf(&b, "Disallow: /dir%03d/\n", j)
			}
			return b.String()
		}, nil))
	}
	return apex, found
}

func perHostCount(seeds []string) map[string]int {
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	return per
}

// 每个已发现主机的入口数: 默认 15; 调到 30 取 30 个 (每主机页数 100 的一半 50 没压住)。
func TestHostEntriesRaisedTakesEffect(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capHostFixture(t, 3, 40)
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }

	def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	for h, n := range perHostCount(wktSeeds(t, def)) {
		if n != 15 {
			t.Errorf("默认每主机 15 个, %s 有 %d", h, n)
		}
	}
	raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	raised.SetCaps(CapOptions{HostEntries: 30})
	seeds := wktSeeds(t, raised)
	per := perHostCount(seeds)
	if len(per) != 3 {
		t.Fatalf("三个主机都该有入口: %v", per)
	}
	for h, n := range per {
		if n != 30 {
			t.Errorf("调到 30, %s 有 %d", h, n)
		}
	}
	if len(seeds) != 90 {
		t.Errorf("3 x 30 = 90, 实际 %d", len(seeds))
	}

	// 每主机页数的一半仍然压着: 页数 40 的一半是 20, 调到 100 也只有 20。
	pages := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 40 })
	pages.SetCaps(CapOptions{HostEntries: 100})
	for h, n := range perHostCount(wktSeeds(t, pages)) {
		if n != 20 {
			t.Errorf("每主机页数 40 的一半是 20, %s 有 %d", h, n)
		}
	}
	a := pages.CapAdvice()
	if a == nil || a.HostEntries == nil || !a.HostEntries.PerHostBoundByPages || a.HostEntries.PerHost != 20 {
		t.Errorf("被每主机页数压住时要说出来, 不能让人去调没用的 --host-entries: %+v", a)
	}
}

// 已发现主机合计入口数: 默认 300 (30 个主机 x 15 = 450 被压到 300); 调到 450 全部采纳。
func TestHostEntriesTotalRaisedTakesEffect(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capHostFixture(t, 30, 15) // 每家恰好 15 个候选, 只有合计上限在挡
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }

	def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	if n := len(wktSeeds(t, def)); n != 300 {
		t.Fatalf("默认合计 300, 实际 %d", n)
	}
	wk := def.WellKnownStats()
	if wk.HostTotalCap != 300 || wk.HostTotalDropped != 150 {
		t.Errorf("默认的账: 合计上限 300、被它挡在门外 150: %+v", wk)
	}
	a := def.CapAdvice()
	if a == nil || a.HostEntries == nil || a.HostEntries.NeedTotal != 450 || a.HostEntries.TotalDropped != 150 {
		t.Fatalf("合计撞顶的建议不对: %+v", a)
	}

	raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	raised.SetCaps(CapOptions{HostEntriesTotal: a.HostEntries.NeedTotal})
	seeds := wktSeeds(t, raised)
	if len(seeds) != 450 {
		t.Errorf("照建议调到 450 应全部采纳, 实际 %d", len(seeds))
	}
	if raised.CapAdvice() != nil {
		t.Errorf("全部采纳后不该再有建议: %+v", raised.CapAdvice().HostEntries)
	}

	// 请求预算小时调大被预算的五十分之一压住: 预算 10000 -> 200 (仍高于老规则的 50)。
	small := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, c *Crawler) {
		c.MaxPagesPerHost = 100
		cfg.MaxRequests = 10000
	})
	notes := small.SetCaps(CapOptions{HostEntriesTotal: 450})
	if n := len(wktSeeds(t, small)); n != 200 {
		t.Errorf("预算 10000 下调大的合计入口数应被压到 200, 实际 %d", n)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "200") {
		t.Errorf("应当说明按 200 执行: %v", notes)
	}
}

// 控制: 通配符主机的入口, 缺省 / 填默认值 / 不调用 SetCaps 三者一字不差, 请求也一样。
func TestHostEntriesDefaultIsByteForByte(t *testing.T) {
	apex, hosts := capHostFixture(t, 12, 25)
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }
	var lists [][]string
	var reqs [][]int
	for _, setup := range []func(*Crawler){
		func(*Crawler) {},
		func(c *Crawler) { c.SetCaps(CapOptions{}) },
		func(c *Crawler) {
			c.SetCaps(CapOptions{HostEntries: 15, HostEntriesTotal: 300, DeepPerHost: 30, SitemapEntries: 500})
		},
	} {
		for _, h := range hosts {
			h.reset()
		}
		c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
		setup(c)
		lists = append(lists, wktSeeds(t, c))
		var counts []int
		for _, h := range hosts {
			counts = append(counts, len(h.requests()))
		}
		reqs = append(reqs, counts)
	}
	for i := 1; i < len(lists); i++ {
		if !reflect.DeepEqual(lists[0], lists[i]) {
			t.Errorf("第 %d 种设置交出的入口与不设置不同", i)
		}
		if !reflect.DeepEqual(reqs[0], reqs[i]) {
			t.Errorf("第 %d 种设置的请求数与不设置不同: %v vs %v", i, reqs[0], reqs[i])
		}
	}
}

// 候选池跟着采纳上限放大: 索引里有 3 x 2500 = 7500 条候选, 默认池 4000 装不下 (另有 3500 条没进池);
// 把站点入口数调到 5000 时, 池子要放大到装得下全部, 否则上限形同虚设。
func TestSitemapEntriesPoolGrowsWithTheCap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			fmt.Fprint(w, wktIndex(origin+"/s0.xml", origin+"/s1.xml", origin+"/s2.xml"))
		case r.URL.Path == "/s0.xml" || r.URL.Path == "/s1.xml" || r.URL.Path == "/s2.xml":
			var locs []string
			for i := 0; i < 2500; i++ {
				locs = append(locs, fmt.Sprintf("%s/p%s/item/%d", origin, r.URL.Path[2:3], i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		default:
			http.NotFound(w, r)
		}
	})
	big := func(cfg *config.Config, _ *Crawler) {
		cfg.MaxPages = 20000     // 页数的一半 10000 不压住 5000
		cfg.MaxRequests = 400000 // 预算的二十分之一 20000 也不压住
	}
	def := wktCrawler(t, []string{site.origin() + "/"}, nil, big)
	if n := len(wktSeeds(t, def)); n != 500 {
		t.Fatalf("默认采纳 500, 实际 %d", n)
	}
	if wk := def.WellKnownStats(); wk.Candidates != maxWellKnownPool || wk.PoolDropped != 3500 {
		t.Fatalf("默认池 4000 装不下 7500 条: %+v", wk)
	}

	raised := wktCrawler(t, []string{site.origin() + "/"}, nil, big)
	raised.SetCaps(CapOptions{SitemapEntries: 5000})
	if n := len(wktSeeds(t, raised)); n != 5000 {
		t.Errorf("调到 5000 应采纳 5000 条, 实际 %d", n)
	}
	if wk := raised.WellKnownStats(); wk.Candidates != 7500 || wk.PoolDropped != 0 {
		t.Errorf("调大后池子要装得下全部 7500 条: %+v", wk)
	}
}
