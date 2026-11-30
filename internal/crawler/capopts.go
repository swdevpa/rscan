package crawler

import (
	"fmt"

	"github.com/r1s1226/rscan/internal/report"
)

// 可调的固定上限 (高级选项)。
//
// 覆盖面板曾经告诉使用者"每个主机的份额是固定的""上限 500""每主机 15 个、合计 300 个",
// 可这几个数字根本调不了 —— 面板指给他的旋钮不存在。这里把它们变成五个高级选项,
// 命令行与网页版共用同一套校验和同一组默认值:
//
//	--deep-fetches        深挖 (惰性分包 / source map) 全局配额   0 = 按请求预算自动推算 (千分之二, 30~300)
//	--deep-per-host       深挖每主机份额                        0 = 30
//	--sitemap-entries     目标站点 robots/sitemap 采纳入口数     0 = 500
//	--host-entries        通配符发现的每个主机采纳入口数          0 = 15
//	--host-entries-total  通配符发现的主机合计采纳入口数          0 = 300 (同时仍按请求预算缩)
//
// 铁律: 全部取 0 (缺省) 时与加这组选项之前一字不差 —— 同样的请求、同样的顺序、同样的账目。
// 调大的值只会在使用者明确要求的方向上多发有界的请求, 而且每一项都另有一道随请求预算 /
// 页数走的天花板 (见各个 *Ceiling 函数), 不会因为填了一个大数就把预算花光。

// 各选项的默认值。导出, 命令行与网页版从这里取默认值展示, 不再各写一份数字。
const (
	// DefaultDeepPerHost 是深挖每主机份额的默认值, 就是原来的 deepHostShare。
	DefaultDeepPerHost = deepHostShare
	// DefaultSitemapEntries 是目标站点 robots/sitemap 采纳入口数的默认值。
	DefaultSitemapEntries = maxWellKnownURLs
	// DefaultHostEntries 是通配符发现的每个主机采纳入口数的默认值。
	DefaultHostEntries = maxDiscoveredSeedsPerOrigin
	// DefaultHostEntriesTotal 是通配符发现的主机合计采纳入口数的默认值。
	DefaultHostEntriesTotal = maxDiscoveredSeedsTotal
)

// 各选项允许填的最大值。再大没有意义: 每个深挖名额是一个真实请求加一份内存里的脚本正文,
// 每个入口是一个排进第一层的抓取地址。到这里还不够用, 说明该把站点拆开扫, 而不是继续加大。
const (
	MaxDeepFetchesOpt      = 5000  // 深挖全局配额: 再多多半是带哈希文件名的无限分包 (自动推算的封顶是 300)
	MaxDeepPerHostOpt      = 500   // 深挖每主机份额: 一个主机五百个分包已经是超大型单页应用
	MaxSitemapEntriesOpt   = 50000 // 目标站点入口数: 与 sitemap 协议单个文件 5 万条的上限一致
	MaxHostEntriesOpt      = 200   // 每个已发现主机的入口数: 它们跟主机自己的页数配额分同一份
	MaxHostEntriesTotalOpt = 5000  // 已发现主机合计入口数: 最多 100 个主机 (maxDiscoveredOrigins) x 每家 50
)

// 调大之后的天花板系数。填的数只是"想要多少", 实际生效值还要被请求预算 / 页数压住,
// 免得 --deep-fetches 5000 配 --max-requests 300 把预算全花在下载脚本上。
const (
	// deepUserMaxPermille: 调大后的深挖全局配额最多占请求预算的千分之一百 (十分之一)。
	// 自动推算只取千分之二; 使用者明确要更多时放宽到十分之一 —— 每个名额都是一个已知上限的请求,
	// 而且按地址去重, 取回的文件挖完即释放, 十分之一是"愿意用预算换分包"的合理上界。
	// 不低于自动推算值, 所以填大数永远不会比不填更少。
	deepUserMaxPermille = 100

	// sitemapEntriesPagesDiv: 目标站点的 robots/sitemap 入口都排在第一层, 先于任何顺着链接爬到的页面,
	// 最多占"最多页数"的一半 —— 另一半留给链接页面 (与已发现主机入口"最多占每主机页数一半"的做法一致)。
	sitemapEntriesPagesDiv = 2
	// sitemapEntriesBudgetDiv: 同时最多占请求预算的二十分之一 (每个入口页面还要跟着花若干探测请求)。
	sitemapEntriesBudgetDiv = 20

	// hostEntriesTotalRaisedDiv: 调大后的已发现主机合计入口数最多占请求预算的五十分之一
	// (默认预算六万 -> 1200)。原来的规则是二百分之一 (discoveredSeedsTotalFor), 只管默认的 300;
	// 调大的值若仍被二百分之一压着, 默认预算下这个选项就形同虚设。
	hostEntriesTotalRaisedDiv = 50

	// wellKnownPoolFactor: 候选池至少是采纳上限的这么多倍, 才挑得开 (见 maxWellKnownPool 的注释)。
	wellKnownPoolFactor = 8
	// wellKnownPoolCeiling: 候选池的封顶。单个 sitemap 最多读 3000 条、最多 12 个文件,
	// 再加 robots.txt 的 300 条路径, 候选本来就不会超过约 3.6 万; 取 4 万, 池子再大也只是白占内存。
	wellKnownPoolCeiling = 40000
)

// CapOptions 是五个可调上限, 全部 0 表示用默认值。
type CapOptions struct {
	DeepFetches      int // 深挖全局配额; 0 = 按请求预算自动推算
	DeepPerHost      int // 深挖每主机份额; 0 = DefaultDeepPerHost
	SitemapEntries   int // 目标站点 robots/sitemap 采纳入口数; 0 = DefaultSitemapEntries
	HostEntries      int // 通配符发现的每个主机采纳入口数; 0 = DefaultHostEntries
	HostEntriesTotal int // 通配符发现的主机合计采纳入口数; 0 = DefaultHostEntriesTotal
}

// Normalized 把"填的正好是默认值"的项换回 0 (缺省)。网页版的表单总会把每个框的值发过来,
// 没改过的框发来的就是默认数字 (30 / 500 / 15 / 300) —— 它们必须和没填一样对待:
// 不触发"高级上限"提示、走的代码路径也和缺省完全相同, 默认扫描一字不差。
// 深挖全局配额没有固定的默认数字 (按请求预算推算), 所以它只有 0 才算缺省。
func (o CapOptions) Normalized() CapOptions {
	if o.DeepPerHost == DefaultDeepPerHost {
		o.DeepPerHost = 0
	}
	if o.SitemapEntries == DefaultSitemapEntries {
		o.SitemapEntries = 0
	}
	if o.HostEntries == DefaultHostEntries {
		o.HostEntries = 0
	}
	if o.HostEntriesTotal == DefaultHostEntriesTotal {
		o.HostEntriesTotal = 0
	}
	return o
}

// IsZero 报告五个选项是否全是缺省值 (0, 或正好等于默认值), 即这次扫描没有改动任何上限。
func (o CapOptions) IsZero() bool { return o.Normalized() == CapOptions{} }

// Validate 校验取值范围: 负数、超过最大值都报错, 错误里写明是哪一项、允许多大。
// 命令行与网页版共用它, 所以措辞同时给出界面名与命令行名。
func (o CapOptions) Validate() error {
	for _, c := range []struct {
		val  int
		max  int
		name string
		note string
	}{
		{o.DeepFetches, MaxDeepFetchesOpt, "Deep-mining quota · global (deepFetches / --deep-fetches)", "0 means derived from the request budget"},
		{o.DeepPerHost, MaxDeepPerHostOpt, "Deep-mining quota · per host (deepPerHost / --deep-per-host)", fmt.Sprintf("0 means default %d", DefaultDeepPerHost)},
		{o.SitemapEntries, MaxSitemapEntriesOpt, "Site entries (sitemapEntries / --sitemap-entries)", fmt.Sprintf("0 means default %d", DefaultSitemapEntries)},
		{o.HostEntries, MaxHostEntriesOpt, "Host entries · per host (hostEntries / --host-entries)", fmt.Sprintf("0 means default %d", DefaultHostEntries)},
		{o.HostEntriesTotal, MaxHostEntriesTotalOpt, "Host entries · total (hostEntriesTotal / --host-entries-total)", fmt.Sprintf("0 means default %d", DefaultHostEntriesTotal)},
	} {
		if c.val < 0 {
			return fmt.Errorf("%s value %d is invalid: must not be negative (%s)", c.name, c.val, c.note)
		}
		if c.val > c.max {
			return fmt.Errorf("%s value %d is too large: max %d (%s). Each slot costs a real request plus memory; split very large sites into several scans", c.name, c.val, c.max, c.note)
		}
	}
	return nil
}

// capState 是爬虫里实际生效的值。零值 = 全部用默认, 所以不经 SetCaps 的爬虫行为不变。
type capState struct {
	deepFetches    int // 生效的深挖全局配额; 0 = 自动推算
	deepPerHost    int // 生效的深挖每主机份额; 0 = 默认
	sitemapEntries int // 生效的目标站点入口数; 0 = 默认
	hostEntries    int // 每个已发现主机的入口数 (使用时还要被每主机页数的一半压住); 0 = 默认
	hostTotal      int // 已发现主机合计入口数 (使用时还要被请求预算压住); 0 = 默认
}

// deepFetchesCeiling 是调大后深挖全局配额的最大有效值: 选项上限、请求预算的十分之一,
// 取小, 但不低于自动推算值。maxRequests <= 0 表示没有预算限制。
func deepFetchesCeiling(maxRequests int) int {
	ceil := MaxDeepFetchesOpt
	if maxRequests > 0 {
		if b := maxRequests * deepUserMaxPermille / 1000; b < ceil {
			ceil = b
		}
	}
	if auto := deepBudgetFor(maxRequests); ceil < auto {
		ceil = auto
	}
	return ceil
}

// effectiveDeepFetches 算深挖全局配额的生效值: 0 -> 自动推算 (与以前一字不差);
// 否则取使用者的值, 但不超过 deepFetchesCeiling。调低 (低于自动值) 照办。
func effectiveDeepFetches(opt, maxRequests int) int {
	if opt <= 0 {
		return deepBudgetFor(maxRequests)
	}
	if ceil := deepFetchesCeiling(maxRequests); opt > ceil {
		return ceil
	}
	return opt
}

// sitemapEntriesCeiling 是调大后目标站点入口数的最大有效值, 以及压住它的那一项
// ("max_pages" / "max_requests" / 空串表示只是选项自己的最大值)。不低于默认的 500。
func sitemapEntriesCeiling(maxPages, maxRequests int) (ceil int, by string) {
	ceil = MaxSitemapEntriesOpt
	if maxPages > 0 && maxPages/sitemapEntriesPagesDiv < ceil {
		ceil, by = maxPages/sitemapEntriesPagesDiv, "max_pages"
	}
	if maxRequests > 0 && maxRequests/sitemapEntriesBudgetDiv < ceil {
		ceil, by = maxRequests/sitemapEntriesBudgetDiv, "max_requests"
	}
	if ceil < DefaultSitemapEntries {
		ceil = DefaultSitemapEntries
	}
	return ceil, by
}

// effectiveSitemapEntries 算目标站点入口数的生效值: 0 -> 500 (与以前一字不差); 调大的值被天花板压住。
func effectiveSitemapEntries(opt, maxPages, maxRequests int) int {
	if opt <= 0 {
		return DefaultSitemapEntries
	}
	if ceil, _ := sitemapEntriesCeiling(maxPages, maxRequests); opt > ceil {
		return ceil
	}
	return opt
}

// hostEntriesTotalFor 算已发现主机合计入口数的生效值。
//
// 缺省 (0) 或正好等于默认 300: 走原来的 discoveredSeedsTotalFor, 一字不差。
// 其余的值以"当前预算下的默认值"为界:
//   - 不超过它: 照办 (调低), 与以前一样;
//   - 超过它: 算调大, 不超过请求预算的五十分之一 (默认预算六万 -> 1200), 且不低于默认值。
//
// 为什么界线是"当前预算下的默认值"而不是固定的 300: 请求预算低于六万时默认值是 预算/200, 小于 300。
// 面板建议的合计值常落在 (默认值, 300) 之间, 如果仍按"小于 300 就取小"处理, 照建议填了也被压回默认值, 等于没调。
func hostEntriesTotalFor(maxRequests, opt int) int {
	def := discoveredSeedsTotalFor(maxRequests)
	if opt <= 0 || opt == maxDiscoveredSeedsTotal {
		return def
	}
	if opt <= def {
		return opt
	}
	if maxRequests <= 0 {
		return opt
	}
	return min(opt, max(def, maxRequests/hostEntriesTotalRaisedDiv))
}

// SetCaps 设置五个可调上限, 必须在 Run 之前调用 (运行期间不再改)。
// 返回给使用者看的说明: 哪些值被预算 / 页数压低了。全部缺省时返回 nil, 什么都不改。
// 取值超出范围的 (应已被 Validate 拦下) 在这里夹到合法区间, 不会放出比最大值更大的数。
func (c *Crawler) SetCaps(o CapOptions) []string {
	clamp := func(v, max int) int {
		if v < 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	o.DeepFetches = clamp(o.DeepFetches, MaxDeepFetchesOpt)
	o.DeepPerHost = clamp(o.DeepPerHost, MaxDeepPerHostOpt)
	o.SitemapEntries = clamp(o.SitemapEntries, MaxSitemapEntriesOpt)
	o.HostEntries = clamp(o.HostEntries, MaxHostEntriesOpt)
	o.HostEntriesTotal = clamp(o.HostEntriesTotal, MaxHostEntriesTotalOpt)
	o = o.Normalized()
	if o.IsZero() {
		return nil
	}

	var notes []string
	maxReq, maxPages := c.cfg.MaxRequests, c.cfg.MaxPages

	c.mu.Lock()
	defer c.mu.Unlock()
	if o.DeepFetches > 0 {
		v := effectiveDeepFetches(o.DeepFetches, maxReq)
		c.caps.deepFetches = v
		c.deepBudget = v
		if v < o.DeepFetches {
			notes = append(notes, fmt.Sprintf("global deep-mining quota %d is above the ceiling, using %d (a tenth of the request budget %d, at least the auto value %d)",
				o.DeepFetches, v, maxReq, deepBudgetFor(maxReq)))
		}
	}
	if o.DeepPerHost > 0 {
		c.caps.deepPerHost = o.DeepPerHost
	}
	if o.SitemapEntries > 0 {
		v := effectiveSitemapEntries(o.SitemapEntries, maxPages, maxReq)
		c.caps.sitemapEntries = v
		if v < o.SitemapEntries {
			ceil, by := sitemapEntriesCeiling(maxPages, maxReq)
			notes = append(notes, fmt.Sprintf("site entries %d is above the ceiling, using %d (bound by %s; raise that first to get more)",
				o.SitemapEntries, ceil, capBoundName(by)))
		}
	}
	if o.HostEntries > 0 {
		c.caps.hostEntries = o.HostEntries
	}
	if o.HostEntriesTotal > 0 {
		c.caps.hostTotal = o.HostEntriesTotal
		if v := hostEntriesTotalFor(maxReq, o.HostEntriesTotal); v < o.HostEntriesTotal {
			notes = append(notes, fmt.Sprintf("total entries for discovered hosts %d is above the ceiling, using %d (bound by request budget %d)",
				o.HostEntriesTotal, v, maxReq))
		}
	}
	return notes
}

// capBoundName 把压住天花板的那一项翻成使用者看得懂的名字。
func capBoundName(by string) string {
	switch by {
	case "max_pages":
		return "half of max pages (--max-pages)"
	case "max_requests":
		return "a twentieth of the request budget (--max-requests)"
	}
	return "the option's own maximum"
}

// ---- 生效值的读取 (供各处闸门使用; 零值 = 默认) ----

// effDeepLimit 是深挖全局配额的生效值。
func (c *Crawler) effDeepLimit() int {
	if c.caps.deepFetches > 0 {
		return c.caps.deepFetches
	}
	return deepBudgetFor(c.cfg.MaxRequests)
}

// effDeepPerHost 是深挖每主机份额的生效值。
func (c *Crawler) effDeepPerHost() int {
	if c.caps.deepPerHost > 0 {
		return c.caps.deepPerHost
	}
	return deepHostShare
}

// effSitemapEntries 是目标站点 robots/sitemap 采纳入口数的生效值。
func (c *Crawler) effSitemapEntries() int {
	if c.caps.sitemapEntries > 0 {
		return c.caps.sitemapEntries
	}
	return maxWellKnownURLs
}

// effWellKnownPool 是目标站点候选池的容量: 默认 4000 (与以前一样); 采纳上限调大时跟着放大,
// 否则池子比上限还小, 上限形同虚设。
func (c *Crawler) effWellKnownPool() int {
	n := c.effSitemapEntries() * wellKnownPoolFactor
	if n > wellKnownPoolCeiling {
		n = wellKnownPoolCeiling
	}
	if n < maxWellKnownPool {
		n = maxWellKnownPool
	}
	return n
}

// effHostEntries 是每个已发现主机采纳入口数的生效值 (未计每主机页数一半的压制)。
func (c *Crawler) effHostEntries() int {
	if c.caps.hostEntries > 0 {
		return c.caps.hostEntries
	}
	return maxDiscoveredSeedsPerOrigin
}

// effHostTotal 是已发现主机合计采纳入口数的生效值 (已计请求预算的压制)。
func (c *Crawler) effHostTotal() int {
	return hostEntriesTotalFor(c.cfg.MaxRequests, c.caps.hostTotal)
}

// ---- 撞顶时的建议 ----

// CapAdvice 返回"哪个可调上限卡住了、建议调到多少"。没有任何可调上限撞顶时返回 nil。
// 全是已有计数的换算, 不发请求、不改变抓取结果。
func (c *Crawler) CapAdvice() *report.CapAdvice {
	c.mu.Lock()
	defer c.mu.Unlock()
	var adv report.CapAdvice
	found := false

	if a := &c.deepAcct; len(a.over) > 0 {
		found = true
		d := &report.DeepAdvice{
			Limit:      c.effDeepLimit(),
			HostShare:  c.effDeepPerHost(),
			OverGlobal: a.overGlobal,
			OverHost:   a.overHost,
			OverBytes:  a.overBytes,
			BytesCapMB: maxDeepBytes >> 20,
		}
		// 全局配额放宽之后, 被每主机份额挡的那些也会来要名额, 所以按"全部要取的"算。
		// 不只在全局配额已经挡了人时才算: 全局配额刚好用满、只有每主机份额挡了人的时候,
		// 单把每主机份额调大会去吃全局名额, 排在后面的主机反而被挤掉 (默认取得到的取不到了)。
		// 所以只要"已放行 + 没轮到的"超出全局配额, 就连全局配额的建议一起给。
		if a.overGlobal > 0 || (a.overHost > 0 && a.used+a.overUnion > d.Limit) {
			d.NeedGlobal = min(a.used+a.overUnion, MaxDeepFetchesOpt)
			d.MaxEffectiveGlobal = deepFetchesCeiling(c.cfg.MaxRequests)
		}
		if a.overHost > 0 {
			d.NeedHost = min(c.effDeepPerHost()+a.maxOverByHost(), MaxDeepPerHostOpt)
		}
		adv.Deep = d
	}

	if c.wk.Candidates > c.wk.Adopted || c.wk.PoolDropped > 0 {
		found = true
		ceil, by := sitemapEntriesCeiling(c.cfg.MaxPages, c.cfg.MaxRequests)
		adv.Sitemap = &report.SitemapAdvice{
			Cap:          c.effSitemapEntries(),
			Need:         min(c.wk.Candidates+c.wk.PoolDropped, MaxSitemapEntriesOpt),
			MaxEffective: ceil,
			BoundBy:      by,
		}
	}

	if c.wk.HostQuotaDropped > 0 || c.wk.HostTotalDropped > 0 {
		found = true
		h := &report.HostEntriesAdvice{
			PerHost:        c.wk.HostQuota,
			Total:          c.wk.HostTotalCap,
			PerHostDropped: c.wk.HostQuotaDropped,
			TotalDropped:   c.wk.HostTotalDropped,
		}
		if c.wk.HostQuotaDropped > 0 {
			h.NeedPerHost = min(c.wk.HostQuotaNeed, MaxHostEntriesOpt)
			if pph := c.MaxPagesPerHost; pph > 0 {
				// 每主机入口数最多占每主机页数的一半: 想要的比这个大, 单调 --host-entries 不会全部生效。
				h.MaxEffectivePerHost = pph / 2
				if pph/2 <= c.wk.HostQuota {
					h.PerHostBoundByPages = true // 已经顶在页数的一半上了: 调 --host-entries 一点用也没有
				}
			}
		}
		// 合计需求按"每主机调到建议值之后"重算 (wellknown.go 的 HostNeedTotal)。每主机上限一调大,
		// 只按当前上限算出来的合计就不够了; 没有主机被合计上限挡过时, 也要在调大每主机会让合计撞顶时提醒。
		if need := min(c.wk.HostNeedTotal, MaxHostEntriesTotalOpt); need > c.wk.HostTotalCap {
			if need == DefaultHostEntriesTotal {
				// 填 300 会被当成"缺省" (网页版没改过的框发来的就是 300), 在预算低于六万时仍是 预算/200:
				// 建议值正好是 300 时多给 1, 照办才真的生效 (需要 300 个, 给 301 个名额没有坏处)。
				need++
			}
			h.NeedTotal = need
			if c.cfg.MaxRequests > 0 {
				h.MaxEffectiveTotal = min(MaxHostEntriesTotalOpt, c.cfg.MaxRequests/hostEntriesTotalRaisedDiv)
			}
		}
		adv.HostEntries = h
	}

	if !found {
		return nil
	}
	return &adv
}

// hostKeepOrder 算"候选不超过它就保持文档顺序"的名额: 默认情形下的每主机名额
// (DefaultHostEntries, 再被每主机页数的一半压低), 且不高于实际生效的 quota。
// 未调大 --host-entries 时它恰好等于 quota, 选取逻辑与以前一字不差;
// 调大之后它仍停在默认名额上, 见 pickRoundRobinKeep 的注释。
func hostKeepOrder(quota, maxPagesPerHost int) int {
	base := DefaultHostEntries
	if maxPagesPerHost > 0 && maxPagesPerHost/2 < base {
		base = maxPagesPerHost / 2
	}
	return min(base, quota)
}
