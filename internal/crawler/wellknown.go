package crawler

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

// sitemapLocRe 从 sitemap 里取出地址。
// 不做完整 XML 解析: sitemap 经常带各种命名空间和格式瑕疵, 正则反而更稳。
var sitemapLocRe = regexp.MustCompile(`(?is)<loc>\s*([^<\s]{1,900})\s*</loc>`)

// sitemapTextLineRe 取出纯文本 sitemap 里的地址: 一行一个, 整行就是那个地址。
// 要求整行只有地址, 是为了不把 HTML 或脚本里碰巧出现的链接当成 sitemap 条目。
var sitemapTextLineRe = regexp.MustCompile(`(?m)^[ \t]*(https?://[^\s<>"']{1,900})[ \t]*\r?$`)

// robotsPathRe 取出 robots.txt 里声明的路径。
var robotsPathRe = regexp.MustCompile(`(?im)^\s*(?:dis)?allow\s*:\s*(\S+)`)

// robotsSitemapRe 取出 robots.txt 里声明的 sitemap 地址。
var robotsSitemapRe = regexp.MustCompile(`(?im)^\s*sitemap\s*:\s*(\S+)`)

const (
	maxWellKnownURLs  = 500 // 单个站点从这些文件里最多采纳的地址数
	maxSitemapFetches = 12  // sitemap 索引嵌套时最多抓几个子文件

	// maxWellKnownPool 是按形状挑选之前最多攒多少个候选地址。
	//
	// 要挑得开, 先得看得见: 候选池必须比采纳上限大。取 8 倍 ——
	// 单个 sitemap 文件最多读 3000 条, 这个池子装得下头一两个文件的全部内容;
	// 再大只是白占内存, 每条最长 900 字节, 4000 条最坏也就 3.6MB。
	maxWellKnownPool = 4000

	// maxSitemapBytes 是 sitemap 解压之后最多读多少字节, 与传输层单个响应的上限一致。
	//
	// gzip 的压缩比能高到上千倍, 8MB 的压缩包可以撑成几个 GB。
	// 所以要按解压后的字节数卡死, 不能只看响应体本身有多大。
	maxSitemapBytes = 8 << 20
)

// 通配符扫描下, 已发现主机 (不是目标、只出现在 cfg.SeedURLs 里) 的 robots.txt 与
// sitemap 也要读。这批主机可能有几十个, 每一项上限都得单独算清楚。
const (
	// discoveredWorkers 是并发读取已发现主机的协程数。
	// 请求仍走同一个客户端, 全局在途闸门 (默认 10) 才是真正的压力上限,
	// 这里取 8 只是让它们别排成一条长队, 再多也是在闸门外面干等。
	discoveredWorkers = 8

	// maxDiscoveredOrigins 是最多读几个已发现主机。
	// --max-hosts 默认 40, 取 100 给调大留余量。再往上不划算: 合计名额是定死的
	// (见 maxDiscoveredSeedsTotal), 100 个主机时每家均摊 3 个, 请求花得越来越多,
	// 每家所得越来越少。
	maxDiscoveredOrigins = 100

	// maxDiscoveredSitemapFiles 是每个已发现主机最多读几个 sitemap 文件,
	// 含 robots.txt 里声明的和索引展开出来的子文件。
	// 加上 robots.txt 本身, 每个主机最多 5 个逻辑请求, 没有 robots.txt 时是 2 个。
	// (失败的请求会被客户端重试, 每次尝试都占一个预算单位, 所以连不上的主机实际花得更多;
	// 合计的花费由 discoveredBudgetShare 的份额兜底, 见 seedDiscovered。)
	// 目标源那边的 12 是给"单个主机要扫透"准备的, 这里几十个主机摊一份预算,
	// 每家 4 个已经够读到主索引的头几个子文件。
	maxDiscoveredSitemapFiles = 4

	// maxDiscoveredDeclared 是 robots.txt 里最多采纳几条 Sitemap 声明。
	maxDiscoveredDeclared = 3

	// maxDiscoveredSeedsPerOrigin 是每个已发现主机最多采纳几个入口。
	//
	// 这批入口要跟主机自己的页数配额 (--pages-per-host, 默认 40) 分同一份,
	// 而且它们排在第一层, 先于任何靠链接爬到的页面。取 15: 站点亲口声明的路径
	// 值得优先, 但不能把配额吃到让首页的链接一个都轮不到 —— 所以在 seedDiscovered
	// 里还会再封到 --pages-per-host 的一半。
	maxDiscoveredSeedsPerOrigin = 15

	// maxDiscoveredSeedsTotal 是所有已发现主机合计最多采纳几个入口。
	//
	// 40 个主机 x 每家 15 个 = 600, 挤在第一层里占掉页数预算的一大块,
	// 而这些页面大多是同一类站点的内容页。合计封在 300: 按轮转分配,
	// 主机多的时候每家均摊, 主机少的时候每家仍然最多 15 个。
	maxDiscoveredSeedsTotal = 300

	// discoveredSharePercent 是读取已发现主机可以占用请求预算的比例, 按百分之几写: 百分之二。
	//
	// 这一步发生在抓取之前, 花的是抓取要用的同一份预算, 可原先它不看预算有多大:
	// 40 个主机固定花 80 到 200 个请求。默认预算六万下那只占千分之三, 无关紧要;
	// 可是 --max-requests 调到 100 时它把预算花光, 抓取一个页面都没抓到 (没有这一步的老代码抓 97 个)。
	// 跟 scriptbudget.go、passivebudget.go 的做法一样: 闸门得看预算有多大。
	// 默认预算的份额是 1200, 装得下 100 个主机 x 每家最多 5 个请求 (500), 行为一字不变。
	discoveredSharePercent = 2

	// discoveredRemainingDiv 是份额的第二道上限: 阶段开始时还剩的预算的这一分之一 (二十分之一)。
	// MaxRequests 很大而前面的阶段已经花掉大半时, 只按 MaxRequests 算份额会高估。
	discoveredRemainingDiv = 20

	// discoveredMinHostCost 是一个主机至少要分到几个请求才值得读: 3 ——
	// robots.txt 一个、默认的 sitemap.xml 一个, 再留一个给它是索引时的第一个子文件。
	// 份额装不下就先缩每家的读取上限、最低缩到这里, 再不够就少读几个主机 (见 discoveredPlan)。
	discoveredMinHostCost = 3
)

// discoveredSeedsTotalFor 按请求预算算出已发现主机合计最多采纳几个入口:
// 预算的二百分之一, 封顶 maxDiscoveredSeedsTotal (默认预算六万正好是 300, 一字不变)。
//
// 这批入口排在第一层、先于靠链接爬到的页面, 每个页面还要跟着花几个侦察请求。
// 预算小的时候不按预算缩的话, 它们会不成比例地挤占原本该给链接页面的那一份 ——
// 复审在紧预算下量出过"新增的入口把预算花在前面、原来找得到的发现反而少了"。
// 没有预算限制 (MaxRequests <= 0) 时用封顶值。
func discoveredSeedsTotalFor(maxRequests int) int {
	if maxRequests <= 0 {
		return maxDiscoveredSeedsTotal
	}
	return min(maxDiscoveredSeedsTotal, maxRequests/200)
}

// discoveredPhaseTimeout 是读取已发现主机的整体时限。
//
// 第 0 层要等这一步做完才收尾 (读到的入口并回第 0 层, 见 crawlFirstLevel), 但第一个目标请求不再等它:
// 读取排在起始目标和种子抓完之后。存活的主机一两百毫秒就答完了, 时限只为兜住个别把 robots.txt
// 挂着不回的主机: 单个请求的超时是 15 秒, 几十个主机排队挂起就是几分钟白屏, 而它们挂满时限只会
// 拖住第 1 层的开始。是变量而不是常量, 只为让测试不必真等 10 秒; 缺省值由测试钉死 (见
// TestDiscoveredPhaseTimeoutIsPinned), 改回 30 秒或者去掉它会被发现。
var discoveredPhaseTimeout = 10 * time.Second

// WellKnownStats 是 robots.txt 与 sitemap 入口的取舍账目。
//
// 采纳上限截断了多少、索引里有多少子文件没读, 都得说出来: 不说的话,
// "sitemap 里的地址都扫过了"这个印象是假的。
type WellKnownStats struct {
	// 目标源: 通过作用域与破坏性过滤的候选、最终采纳的入口, 以及候选池撑满后
	// 丢掉的个数 (没去重, 是上界)。
	Candidates  int
	Adopted     int
	PoolDropped int
	// UnreadSitemaps 是索引里列出、但因读取上限没有读的子 sitemap 数。
	UnreadSitemaps int

	// 已发现主机 (通配符扫描): 读了几个、发了多少请求、有多少因时限没轮到,
	// 以及候选与采纳的入口数。
	Hosts        int
	HostRequests int
	HostTimedOut int
	HostCands    int
	HostSeeds    int
	// HostBudgetSkipped 是因为请求预算份额不够 (见 discoveredBudgetShare) 没有读的主机数。
	HostBudgetSkipped int
	// HostUnreachable 是第 0 层里它们自己的抓取全部因"域名不存在 / 拨号失败"失败、
	// 因而没有再去读 robots.txt 与 sitemap 的主机数, 见 dropUnreachableOrigins。
	HostUnreachable int
	// 已发现主机入口的取舍按闸门分账 (撞顶时告诉使用者该调 --host-entries 还是 --host-entries-total):
	// HostQuota / HostTotalCap 是本次实际生效的每主机、合计上限; HostQuotaDropped 是被每主机上限
	// 挡掉的候选数 (各主机候选数超出上限的部分之和), HostQuotaNeed 是候选最多的那个主机的候选数;
	// HostTotalDropped 是过了每主机上限、却被合计上限挡在门外的入口数。
	HostQuota        int
	HostTotalCap     int
	HostQuotaDropped int
	HostQuotaNeed    int
	HostTotalDropped int
	// HostNeedPerHost 是"想让每个主机的候选都被采纳"所需的每主机上限: 候选最多的主机的候选数,
	// 夹在选项最大值与每主机页数的一半以内 (超出页数一半的部分填了也不会生效)。
	// HostNeedTotal 是按 HostNeedPerHost 重算的合计需求: 各主机 min(候选数, HostNeedPerHost) 之和。
	// 建议值必须成套给: 只看当前每主机上限算出的合计需求, 在每主机上限调大之后就不够了。
	HostNeedPerHost int
	HostNeedTotal   int
}

// WellKnownStats 返回 robots.txt 与 sitemap 入口的取舍账目。
func (c *Crawler) WellKnownStats() WellKnownStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wk
}

// harvestLimits 是读取一个源时的各项上限。目标源和已发现主机各用一套。
type harvestLimits struct {
	maxFiles int      // 最多读几个 sitemap 文件, 含默认名和索引展开出来的子文件
	declared int      // robots.txt 里最多采纳几条 Sitemap 声明
	defaults []string // 没有声明时试的默认文件, 相对于源
	// strict 为真时, 每一个要读的 sitemap 地址都先过破坏性闸门。
	//
	// 目标源不开: 那里 .xml 结尾的 sitemap 老代码就不查, 原样保留才不会
	// 改变已有的覆盖面。已发现主机是新增的读取, 没有老行为要保留, 一律严格。
	strict bool
	// stopOnNoSuchHost 为真时, robots.txt 一读就得到干净的"域名不存在" (NXDOMAIN),
	// 这个源的 sitemap 就不再试了: 名字都不存在, 同一个名字下的 sitemap 不可能存在。
	//
	// 只给已发现主机开, 目标源不开 (目标源的请求账要跟以前一字不差), 而且只对没有任何应答记录的主机
	// 生效 (见 harvestDiscovered): 应答过的主机上出现的 NXDOMAIN 是假的, 该让后面的请求再试一次。
	stopOnNoSuchHost bool
}

var (
	targetLimits = harvestLimits{
		maxFiles: maxSitemapFetches,
		declared: 20,
		defaults: []string{"/sitemap.xml", "/sitemap_index.xml"},
	}
	hostLimits = harvestLimits{
		maxFiles: maxDiscoveredSitemapFiles,
		declared: maxDiscoveredDeclared,
		defaults: []string{"/sitemap.xml"},
		strict:   true,
		// 没有应答记录的主机 robots.txt 得到 NXDOMAIN 就收手, 一个死域名只花一次 Do。
		stopOnNoSuchHost: true,
	}
)

// harvestStats 是读完一个源之后的账。
type harvestStats struct {
	requests int // 发出的请求数
	unread   int // 索引里列出、因读取上限没读的子文件数
}

// seedWellKnown 从 robots.txt 和 sitemap.xml 里收集入口。
//
// 先读目标源 (seedTargetWellKnown), 再读通配符扫描发现的主机 (seedDiscovered)。
// Run 不走这一个: 它只在开头读目标源, 已发现主机要等第 0 层里它们自己的抓取结果出来之后再读,
// 见 crawlFirstLevel。这个函数把两步串在一起, 是给不关心这个区别的调用方 (测试) 用的。
func (c *Crawler) seedWellKnown(ctx context.Context) []string {
	out := c.seedTargetWellKnown(ctx)
	return append(out, c.seedDiscovered(ctx, out)...)
}

// seedTargetWellKnown 从目标源的 robots.txt 和 sitemap.xml 里收集入口。
//
// 这两个文件是最划算的侦察来源, 一共就几个请求。
// robots.txt 的 Disallow 条目尤其有价值: 站点主动写出来不让爬的路径,
// 往往正是后台、导出接口、调试页面这类平时找不到入口的地方。
func (c *Crawler) seedTargetWellKnown(ctx context.Context) []string {
	// 采纳上限与候选池容量: 缺省时是 500 和 4000, 与以前一样; 调大 --sitemap-entries 时池子跟着放大。
	entryCap, poolCap := c.effSitemapEntries(), c.effWellKnownPool()
	seen := map[string]bool{}
	var pool []string
	poolDropped := 0
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		if len(pool) >= poolCap {
			poolDropped++
			return
		}
		seen[u] = true
		pool = append(pool, u)
	}

	unread := 0
	for _, origin := range c.targetOrigins() {
		if ctx.Err() != nil {
			break
		}
		unread += c.harvestOrigin(ctx, origin, targetLimits, add).unread
	}

	// 候选不超过上限时原样交出, 顺序和以前一字不差。
	// 超过时才轮转挑选: 文档顺序的前 500 条常常是同一个模板的几百个详情页,
	// 后面几种不同的入口一个也轮不到。
	out := pickRoundRobin(pool, entryCap, shapeKey)
	if len(out) < len(pool) || poolDropped > 0 {
		c.Log("robots and sitemap gave %d candidate URLs (%d more did not enter the pool), above the limit %d, adopted %d round-robin by shape"+
			" (to adopt more: --sitemap-entries, max %d; web UI \"Site entries\")",
			len(pool), poolDropped, entryCap, len(out), MaxSitemapEntriesOpt)
	}
	c.mu.Lock()
	c.wk.Candidates = len(pool)
	c.wk.Adopted = len(out)
	c.wk.PoolDropped = poolDropped
	c.wk.UnreadSitemaps = unread
	c.mu.Unlock()

	return out
}

// harvestOrigin 读一个源的 robots.txt 与 sitemap, 把读到的地址按文档顺序交给 add。
//
// 目标源和已发现主机走同一条路, 上限由 lim 决定。
func (c *Crawler) harvestOrigin(ctx context.Context, origin string, lim harvestLimits, add func(string)) harvestStats {
	var st harvestStats
	var sitemaps []string

	data, ok, err := c.fetchRawErr(ctx, origin+"/robots.txt", &st.requests)
	if !ok && lim.stopOnNoSuchHost && cleanNoSuchHost(err) {
		// 域名不存在: 同一个名字下的 sitemap 不可能存在, 再试只是多付一轮重试的代价。
		c.Log("robots.txt: %s domain does not exist, not reading its sitemap", origin)
		return st
	}
	if ok {
		body := string(data)
		paths := 0
		for _, m := range robotsPathRe.FindAllStringSubmatch(body, 300) {
			p := robotsPath(m[1])
			if p == "" {
				continue
			}
			if abs, err := url.Parse(origin); err == nil {
				if ref, err := url.Parse(p); err == nil {
					add(abs.ResolveReference(ref).String())
					paths++
				}
			}
		}
		for _, m := range robotsSitemapRe.FindAllStringSubmatch(body, lim.declared) {
			sitemaps = append(sitemaps, m[1])
		}
		c.Log("robots.txt: %s adopted %d paths, declares %d sitemaps", origin, paths, len(sitemaps))
	}

	if len(sitemaps) == 0 {
		for _, d := range lim.defaults {
			sitemaps = append(sitemaps, origin+d)
		}
	}
	// 同一个 sitemap 只读一次。robots.txt 里按 User-agent 分组重复写同一条
	// Sitemap 很常见, 索引也可能把自己或兄弟文件再列一遍 —— 重复读既白花请求,
	// 也白占读取名额。
	queued := map[string]bool{}
	uniq := sitemaps[:0]
	for _, s := range sitemaps {
		if k := normalizeURL(strings.TrimSpace(s)); !queued[k] {
			queued[k] = true
			uniq = append(uniq, s)
		}
	}
	sitemaps = uniq

	// asPage 记下队列里哪些位置是索引里"不带 .xml"的子文件: 老代码把它们当页面入口,
	// 现在先当 sitemap 读。读下来发现根本不是 sitemap (写错的索引, 列的其实是 HTML 页面)
	// 时退回老办法, 交给 add 当页面入口 —— 不然请求花了, 页面却再也没人看。
	asPage := map[int]bool{}
	notSitemap := 0

	fetched := 0
	for i := 0; i < len(sitemaps) && fetched < lim.maxFiles; i++ {
		if ctx.Err() != nil {
			break
		}
		if lim.strict && c.cfg.IsDangerous(sitemaps[i]) {
			continue
		}
		doc, ok := c.fetchSitemap(ctx, sitemaps[i], &st.requests)
		if !ok {
			continue
		}
		fetched++
		if asPage[i] && !doc.isSitemap() {
			add(sitemaps[i])
			notSitemap++
			continue
		}
		n := 0
		for _, loc := range doc.locs {
			// 索引里的 loc 指向的还是 sitemap, 不管它叫什么。
			// 原先只认 .xml 结尾, 于是 sitemap.php?type=cats、.xml.gz 这类子文件
			// 被当成普通页面去抓, 里面的地址一条也没读。
			// 不是索引 (urlset、订阅源等) 时沿用老规则: .xml 结尾的按 sitemap 处理。
			if doc.index || strings.HasSuffix(strings.ToLower(loc), ".xml") {
				// 作用域外的地址读不了, 别让它先占一个读取名额: 索引前面排着一批
				// 作用域外的子文件时, 后面作用域内的会被挤成"没读"。
				// 落到 add() 也是被作用域挡掉, 所以直接跳过, 结果不变。
				if !c.cfg.InScope(loc) {
					continue
				}
				// 索引里冒出来的新写法 (sitemap.php?...、.xml.gz) 老代码从来不会
				// 去读, 现在要读, 就不能顺带打开一个通往破坏性操作的口子:
				// 任何地址都是 GET 一下, 而 /logout、/purge 这类地址 GET 就生效。
				if (lim.strict || !strings.HasSuffix(strings.ToLower(loc), ".xml")) && c.cfg.IsDangerous(loc) {
					continue
				}
				k := normalizeURL(loc)
				if queued[k] {
					continue
				}
				if len(sitemaps) < lim.maxFiles {
					queued[k] = true
					if doc.index && !strings.HasSuffix(strings.ToLower(loc), ".xml") {
						asPage[len(sitemaps)] = true
					}
					sitemaps = append(sitemaps, loc)
					continue
				}
				if doc.index {
					// 索引的子文件没有页面价值, 别拿去占入口名额; 但要记账。
					st.unread++
					continue
				}
			}
			add(loc)
			n++
		}
		if n > 0 {
			c.Log("sitemap: %s adopted %d URLs", shortenURL(sitemaps[i]), n)
		}
	}
	if notSitemap > 0 {
		c.Log("sitemap: %s index has %d child URLs that are not sitemaps, treated as page entries", origin, notSitemap)
	}
	if st.unread > 0 {
		c.Log("sitemap: %s index has %d more child files over the read limit (%d), not read", origin, st.unread, lim.maxFiles)
	}
	return st
}

// sitemapDoc 是解析之后的一个 sitemap 文件。
type sitemapDoc struct {
	locs  []string
	index bool   // 根元素是 <sitemapindex>: locs 是子 sitemap, 不是页面
	root  string // 根元素的本地名 (小写), 认不出是空串
}

// isSitemap 报告读到的内容是不是 sitemap: 根元素是 urlset 或 sitemapindex (哪怕一条地址也没有),
// 或者读出了地址 (文本 sitemap、根元素写得不规范的)。200 状态的 HTML 页面、订阅源都不是。
func (d sitemapDoc) isSitemap() bool {
	return d.index || d.root == "urlset" || len(d.locs) > 0
}

// fetchSitemap 取回并解析一个 sitemap 文件。gzip 压缩的按魔数解开, 不多发请求。
func (c *Crawler) fetchSitemap(ctx context.Context, rawURL string, reqs *int) (sitemapDoc, bool) {
	data, ok := c.fetchRaw(ctx, rawURL, reqs)
	if !ok {
		return sitemapDoc{}, false
	}
	data, ok = gunzipSitemap(data)
	if !ok {
		return sitemapDoc{}, false
	}
	return parseSitemap(data), true
}

// gunzipSitemap 把 gzip 压缩的 sitemap 解开, 不是 gzip 的原样返回。
//
// 认魔数 1f 8b 而不认文件名或 Content-Type: 传输层只会替 Content-Encoding: gzip
// 的响应解压, 而 sitemap.xml.gz 这种文件本身就是压缩包, 服务器常标成
// application/x-gzip 甚至 application/octet-stream; 反过来也有 .xml 结尾
// 的地址实际返回压缩内容的。解压后的字节数封在 maxSitemapBytes, 防压缩炸弹。
// 压缩流中途截断或损坏时保留已经解出的部分: 正则只取完整的 <loc>, 残尾无害。
func gunzipSitemap(data []byte) ([]byte, bool) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, true
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, _ := io.ReadAll(io.LimitReader(zr, maxSitemapBytes))
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// parseSitemap 按内容而不是文件名判断 sitemap 的种类, 取出里面的地址。
func parseSitemap(data []byte) sitemapDoc {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	root := sitemapRootName(data)
	var doc sitemapDoc
	doc.index = root == "sitemapindex"
	doc.root = root

	if root == "" && looksLikeTextSitemap(data) {
		for _, m := range sitemapTextLineRe.FindAllSubmatch(data, 3000) {
			doc.locs = append(doc.locs, string(m[1]))
		}
		return doc
	}
	for _, m := range sitemapLocRe.FindAllSubmatch(data, 3000) {
		doc.locs = append(doc.locs, strings.TrimSpace(string(m[1])))
	}
	return doc
}

// sitemapRootName 返回 XML 根元素的本地名 (小写、去掉命名空间前缀), 认不出返回空串。
//
// 跳过 XML 声明、样式表指令、注释和 DOCTYPE。只看开头一小段:
// 正常的 sitemap 根元素就在文件开头, 找不到就当成不是 XML (比如 200 状态的 HTML
// 错误页), 交给调用方按老办法处理。
func sitemapRootName(data []byte) string {
	const scan = 16 << 10
	if len(data) > scan {
		data = data[:scan]
	}
	for {
		i := bytes.IndexByte(data, '<')
		if i < 0 {
			return ""
		}
		data = data[i+1:]
		switch {
		case bytes.HasPrefix(data, []byte("?")):
			j := bytes.Index(data, []byte("?>"))
			if j < 0 {
				return ""
			}
			data = data[j+2:]
		case bytes.HasPrefix(data, []byte("!--")):
			j := bytes.Index(data, []byte("-->"))
			if j < 0 {
				return ""
			}
			data = data[j+3:]
		case bytes.HasPrefix(data, []byte("!")):
			// DOCTYPE。带内部子集的写法不值得解析, 直接放弃
			j := bytes.IndexByte(data, '>')
			if j < 0 || bytes.IndexByte(data[:j], '[') >= 0 {
				return ""
			}
			data = data[j+1:]
		default:
			end := bytes.IndexAny(data, " \t\r\n/>")
			if end < 0 {
				end = len(data)
			}
			name := strings.ToLower(string(data[:end]))
			if k := strings.LastIndexByte(name, ':'); k >= 0 {
				name = name[k+1:]
			}
			return name
		}
	}
}

// looksLikeTextSitemap 判断内容是不是纯文本 sitemap (一行一个地址)。
// 只认以 http 开头的: 200 状态的 HTML 错误页和脚本都不会是这个样子。
func looksLikeTextSitemap(data []byte) bool {
	t := bytes.TrimLeft(data, "\xef\xbb\xbf \t\r\n")
	return len(t) >= 4 && strings.EqualFold(string(t[:4]), "http")
}

// seedDiscovered 读通配符扫描发现的主机的 robots.txt 与 sitemap。
//
// 通配符模式下目标只有主域一个, 发现的主机只出现在 cfg.SeedURLs 里,
// 而 seedWellKnown 只看目标: 几十个主机各自 robots.txt 里写明的后台、导出接口,
// 和 sitemap 里列出的入口, 从来没有人读过。
//
// 代价和边界:
//   - 每个主机最多 5 个请求 (robots.txt + 至多 4 个 sitemap 文件), 没有 robots.txt
//     时 2 个; 走同一个客户端, 预算、限速、作用域、拦截识别全部照常生效。
//     这里数的是逻辑请求: 失败的请求会被 Client.Do 重试 (cfg.Retries), 每次尝试都占
//     一个预算单位, 所以连不上、超时的主机最坏按 (1+Retries) 倍花
//   - 合计只拿请求预算的一小份 (discoveredBudgetShare): 预算小时先缩每家的读取上限,
//     再少读几个主机, 不把抓取的预算吃掉; 重试放大导致实际花超时, 不再开读新的主机
//   - 8 个协程并发, 整体不超过 discoveredPhaseTimeout, 抓取不会因它白屏几分钟
//   - 每主机最多采纳 15 个入口, 按第一段路径轮转, 合计最多 300 个
//   - 采纳的入口计入单主机页数上限 (c.hostPages), 而且最多占一半:
//     另一半留给顺着链接爬到的页面
//   - Run 在第 0 层的起始目标和种子抓完之后才调它 (见 crawlFirstLevel): 那时每个已发现主机自己的
//     种子抓取结果已经有了, 全都因"域名不存在 / 连接被拒"失败的主机不读 (dropUnreachableOrigins),
//     死主机不再白付两个 Do 的重试, 第一个目标请求也不等它。没有抓取结果可参考时 (直接调用) 全部照读
//
// 没有已发现的主机时什么都不做 —— 单目标扫描与以前完全一样。
func (c *Crawler) seedDiscovered(ctx context.Context, already []string) []string {
	origins, skipped := c.discoveredOrigins()
	origins, unreachable := c.dropUnreachableOrigins(origins)
	if unreachable > 0 {
		c.Log("wildcard hosts: %d hosts failed all their depth-0 fetches (domain does not exist or dial failed), not reading their robots.txt and sitemap",
			unreachable)
		c.mu.Lock()
		c.wk.HostUnreachable = unreachable
		c.mu.Unlock()
	}
	if len(origins) == 0 || ctx.Err() != nil {
		return nil
	}
	quota := c.effHostEntries()
	if limit := c.MaxPagesPerHost; limit > 0 && limit/2 < quota {
		quota = limit / 2
	}
	if quota <= 0 {
		return nil
	}
	keep := hostKeepOrder(quota, c.MaxPagesPerHost)

	// 按预算份额定读取规模。份额装得下全部主机时 n == len(origins)、lim == hostLimits, 与以前一样。
	share, spent := c.discoveredShare()
	n, lim := discoveredPlan(len(origins), share)
	budgetSkipped := len(origins) - n
	if budgetSkipped > 0 {
		c.Log("wildcard hosts: this step gets only %[2]d requests of the request budget %[1]d (at most %[3]d%% of the budget), "+
			"reading only the first %[5]d of %[4]d hosts (at most %[6]d requests per host), %[7]d not read (they are still crawled)",
			c.cfg.MaxRequests, share, discoveredSharePercent, len(origins), n, 1+lim.maxFiles, budgetSkipped)
		if n == 0 {
			c.mu.Lock()
			c.wk.HostBudgetSkipped = budgetSkipped
			c.mu.Unlock()
			return nil
		}
		origins = origins[:n]
	}
	c.Log("wildcard hosts: reading robots.txt and sitemap of %d hosts (concurrency %d, at most %d requests per host)",
		len(origins), discoveredWorkers, 1+lim.maxFiles)
	if skipped > 0 {
		c.Log("wildcard hosts: %d more hosts over the read limit (%d), not read", skipped, maxDiscoveredOrigins)
	}

	// 已经是抓取入口的地址 (目标、喂入的 URL、目标源已经采纳的入口) 不再算作新入口:
	// 后面 Run 会把它们去掉, 而它们不该白占主机配额。
	known := map[string]bool{}
	for _, t := range c.cfg.Targets {
		known[normalizeURL(t)] = true
	}
	for _, s := range c.cfg.SeedURLs {
		known[normalizeURL(s)] = true
	}
	for _, s := range already {
		known[s] = true
	}

	phase, cancel := context.WithTimeout(ctx, discoveredPhaseTimeout)
	defer cancel()

	results := make([]*discoveredHarvest, len(origins))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := discoveredWorkers
	if workers > len(origins) {
		workers = len(origins)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if phase.Err() != nil {
					continue
				}
				// 份额是按逻辑请求算的, 失败被重试的请求每次尝试都占一个预算单位。
				// 花超了份额就不再开读新的主机 (已经在读的读完, 它们各自有上限)。
				// 没有重试放大时, 开读新主机之前已花的一定小于份额 (计划装得下), 这里不会触发。
				if spent() >= int64(share) {
					results[i] = &discoveredHarvest{overBudget: true}
					continue
				}
				results[i] = c.harvestDiscovered(phase, origins[i], known, quota, keep, lim)
			}
		}()
	}
feed:
	for i := range origins {
		select {
		case jobs <- i:
		case <-phase.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	// 各主机之间按轮转分配合计名额, 主机多了每家均摊, 不让排在前面的吃光。
	// 顺序只取决于 SeedURLs 的顺序和各主机自己的读取结果, 与谁先读完无关。
	var out []string
	var st WellKnownStats
	seen := map[string]bool{}
	byHost := map[string]int{}
	capDropped := 0
	c.mu.Lock()
	st.HostBudgetSkipped = budgetSkipped
	st.HostUnreachable = unreachable
	for _, r := range results {
		if r == nil {
			st.HostTimedOut++
			continue
		}
		if r.overBudget {
			st.HostBudgetSkipped++
			continue
		}
		st.Hosts++
		st.HostRequests += r.requests
		st.HostCands += r.candidates
	}
	totalCap := c.effHostTotal()
	visited, offered := 0, 0 // 轮转里看过几个入口 / 各主机过了每主机上限的入口一共几个: 差值就是被合计上限挡在门外的
	for _, r := range results {
		if r != nil && !r.overBudget {
			offered += len(r.seeds)
			if r.candidates > len(r.seeds) { // 候选超过每主机上限的部分: 被每主机上限挡掉
				st.HostQuotaDropped += r.candidates - len(r.seeds)
			}
			if r.candidates > st.HostQuotaNeed {
				st.HostQuotaNeed = r.candidates
			}
		}
	}
	// 建议值成套算: 先定"每主机要多大才装得下候选最多的那家" (夹在选项最大值与每主机页数的一半以内),
	// 再按这个每主机上限重算合计需求。只用当前每主机上限算合计, 调大每主机之后合计还是不够。
	needPer := 0
	for _, r := range results {
		if r != nil && !r.overBudget && r.candidates > needPer {
			needPer = r.candidates
		}
	}
	needPer = min(needPer, MaxHostEntriesOpt)
	if limit := c.MaxPagesPerHost; limit > 0 && limit/2 < needPer {
		needPer = limit / 2
	}
	st.HostNeedPerHost = needPer
	for _, r := range results {
		if r != nil && !r.overBudget {
			st.HostNeedTotal += min(r.candidates, needPer)
		}
	}
	for round, progressed := 0, true; progressed && len(out) < totalCap; round++ {
		progressed = false
		for _, r := range results {
			if r == nil || round >= len(r.seeds) {
				continue
			}
			progressed = true
			visited++
			u := r.seeds[round]
			h := hostOfURL(u)
			if seen[u] || byHost[h] >= quota {
				continue
			}
			// 计入单主机页数上限。配额已经封在上限的一半, 这里再卡一道是防御:
			// 万一别处先占了名额, 种子也不能把主机顶过上限。
			if c.MaxPagesPerHost > 0 {
				if c.hostPages[h] >= c.MaxPagesPerHost {
					c.cappedByHost[h]++
					capDropped++
					continue
				}
				c.hostPages[h]++
			}
			seen[u] = true
			byHost[h]++
			out = append(out, u)
			if len(out) >= totalCap {
				break
			}
		}
	}
	st.HostSeeds = len(out)
	st.HostQuota, st.HostTotalCap = quota, totalCap
	if len(out) >= totalCap { // 因合计上限停下来的才有"被挡在门外"的; 没停下来时没看过的是零
		st.HostTotalDropped = offered - visited
	}
	st.Candidates, st.Adopted = c.wk.Candidates, c.wk.Adopted
	st.PoolDropped, st.UnreadSitemaps = c.wk.PoolDropped, c.wk.UnreadSitemaps
	c.wk = st
	c.mu.Unlock()

	c.Log("wildcard hosts: read %d hosts (%d requests), %d candidates, adopted %d entries (at most %d per host, %d total)",
		st.Hosts, st.HostRequests, st.HostCands, len(out), quota, totalCap)
	if st.HostQuotaDropped > 0 {
		c.Log("wildcard hosts: %d entries cut off by the per-host limit (%d) (to adopt more: --host-entries, max %d; web UI \"Host entries · per host\")",
			st.HostQuotaDropped, quota, MaxHostEntriesOpt)
	}
	if st.HostTotalDropped > 0 {
		c.Log("wildcard hosts: %d entries cut off by the total limit (%d) (to adopt more: --host-entries-total, max %d, and at most 1/%d of the request budget)",
			st.HostTotalDropped, totalCap, MaxHostEntriesTotalOpt, hostEntriesTotalRaisedDiv)
	}
	if over := st.HostBudgetSkipped - budgetSkipped; over > 0 {
		c.Log("wildcard hosts: retries pushed the requests spent over the share (%d), %d hosts not read", share, over)
	}
	if st.HostTimedOut > 0 {
		c.Log("wildcard hosts: %d hosts not finished (overall time limit %v or cancelled), their robots.txt and sitemap were not read",
			st.HostTimedOut, discoveredPhaseTimeout)
	}
	if capDropped > 0 {
		c.Log("wildcard hosts: %d entries not adopted because of the per-host page limit (%d)", capDropped, c.MaxPagesPerHost)
	}
	return out
}

// 已发现主机的死活, 靠第 0 层里它们自己的抓取结果来判断。
//
// 通配符扫描 / --url-file 里, cfg.SeedURLs 的主机是喂进来的, 没人保证它们活着。原先在第 0 层之前
// 先读每个已发现主机的 robots.txt 和 sitemap: 死域名的每个请求都要付满 (1+Retries) 次尝试,
// 而这两个请求是老代码根本没有的 —— 40 个死主机白多花一倍请求和 DNS 查询、几十秒时间,
// 还让第一个目标请求等在它们后面。
//
// 这些主机的种子地址本来就要在第 0 层里抓 (老代码就抓), 抓的结果免费: 应答了就是活的,
// 全都因为"域名不存在 / 拨号失败"失败的就是死的。所以已发现主机的 robots.txt 与 sitemap 改成
// 在第 0 层的起始目标和种子抓完之后再读, 死的不读; 活的读到的入口并回同一个第 0 层 (crawlFirstLevel),
// 深度、页数上限、单主机配额的记法都跟原来一样。

// originOutcome 是第 0 层里对一个已发现主机自己的抓取结果: 只数三种情形各有几次。
type originOutcome struct {
	answered    int // 拿到了 HTTP 响应 (任何状态码)
	unreachable int // 失败, 而且是"这个源根本连不上": 域名不存在、拨号失败 (见 originUnreachable)
	other       int // 别的失败 (响应读到一半超时、重定向层数过多、TLS 失败、被取消, 或失败出在跳转链后一跳的另一个主机上……), 说明不了主机死活
}

// originLiveness 记着已发现主机 (至多 maxDiscoveredOrigins 个, 开始记之前就定死了) 的抓取结果。
// 键集合固定, 不在里面的地址一律忽略, 所以内存有界。
type originLiveness struct {
	mu sync.Mutex
	m  map[string]*originOutcome
}

// liveSlot 是 Crawler 上放 originLiveness 的槽。零值可用; 为空表示没有在记 (单目标扫描、第 0 层之后)。
type liveSlot struct {
	p atomic.Pointer[originLiveness]
}

// originKey 把地址规范成"协议://主机:端口"的键, 默认端口补全: normalizeURL 会去掉 :80 / :443,
// 而 cfg.SeedURLs 里的写法可能带着, 两边要落在同一个键上。解析不了返回空串。
func originKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// cleanNoSuchHost 报告 err 是不是干净的"域名不存在" (NXDOMAIN)。
//
// 只认 *net.DNSError 且 IsNotFound、不带超时和临时性故障的标记 —— 与传输层判 NXDOMAIN 的口径一致。
// 不引用 httpx 的内部实现: 客户端返回的错误链里本来就带着这个 *net.DNSError (包括对已确认死域名的快速失败)。
func cleanNoSuchHost(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound && !de.IsTimeout && !de.IsTemporary
}

// originUnreachable 报告 err 是不是"这个源根本连不上"的定论: 域名不存在, 或者拨号失败
// (连接被拒、网络不可达、拨号超时 —— 防火墙直接丢包的死主机就是这一种)。
//
// 拨号都没拨通, 同一个源上的 robots.txt 和 sitemap 不可能读得到。
// 有意收得很窄: 已经连上之后的失败 (读响应超时、被重置)、重定向层数过多 (cookie 门户之类活着却
// 抓不下来的主机)、TLS 失败、DNS 的超时和临时故障都不算, 它们说明不了主机死活, 这样的主机照旧读。
func originUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return cleanNoSuchHost(err)
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}

// failedAtOrigin 报告 err 是不是出在 key 这个源自己身上。
//
// 抓取是按被请求的地址记账的, 可失败的可能是跳转链后一跳的另一个主机: 存活主机的首页 302 到一个域名
// 已下线 (或端口已关) 的作用域内主机时, 客户端返回的是后一跳的 NXDOMAIN / 拨号被拒, 记到被请求的主机名下
// 就把存活主机当成了"连不上", 它的 robots.txt 与 sitemap 整个不读 (V4 与改动之前的读取阶段都读)。
// *url.Error 带着失败的那一跳的地址: 只有它落在这个源自己身上, 失败才说明这个源的死活。
//
// 没有 *url.Error 的是客户端对已确认死域名的快速失败: 它发生在请求发出去之前、只按被请求的主机名判,
// 说的就是被请求的主机自己。带着 *url.Error 却认不出那一跳的地址 (空、解析不了) 的, 说不清 —— 不算:
// 说不清时宁可像 V4 一样多读两个请求, 也不冒把存活主机整个丢掉的险。
func failedAtOrigin(err error, key string) bool {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return true
	}
	return originKey(ue.URL) == key
}

// note 记一次抓取结果。err 为空表示拿到了响应。
func (l *originLiveness) note(target string, err error) {
	k := originKey(target)
	if k == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.m[k]
	if o == nil {
		return
	}
	switch {
	case err == nil:
		o.answered++
	case originUnreachable(err) && failedAtOrigin(err, k):
		o.unreachable++
	default:
		o.other++
	}
}

// verdict 返回一个源的死活线索: answered 表示应答过 (活的); unreachable 表示抓过、没有一次应答、
// 而且失败全都是"连不上" (死的)。两个都是 false 表示没有线索 (没抓过, 或者失败的原因说明不了什么)。
func (l *originLiveness) verdict(origin string) (answered, unreachable bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.m[originKey(origin)]
	if o == nil {
		return false, false
	}
	return o.answered > 0, o.answered == 0 && o.unreachable > 0 && o.other == 0
}

// answered 报告这个源在第 0 层里应答过。没有在记 (nil 槽) 时是 false。
func (s *liveSlot) answered(origin string) bool {
	l := s.p.Load()
	if l == nil {
		return false
	}
	a, _ := l.verdict(origin)
	return a
}

// noteOriginFetch 由 fetchOne 在每次抓取之后调用: 记下已发现主机自己的抓取结果。
// 没有在记的时候 (绝大多数抓取) 只是读一个原子指针。
func (c *Crawler) noteOriginFetch(target string, err error) {
	if l := c.wkLive.p.Load(); l != nil {
		l.note(target, err)
	}
}

// trackDiscoveredOrigins 在第 0 层开始之前登记已发现的主机, 让 noteOriginFetch 开始记它们的抓取结果。
// 没有已发现主机 (单目标扫描) 时什么都不做 —— Run 走的还是原来的路径。
func (c *Crawler) trackDiscoveredOrigins() {
	origins, _ := c.discoveredOrigins()
	if len(origins) == 0 {
		return
	}
	l := &originLiveness{m: make(map[string]*originOutcome, len(origins))}
	for _, o := range origins {
		if k := originKey(o); k != "" {
			l.m[k] = &originOutcome{}
		}
	}
	c.wkLive.p.Store(l)
}

// dropUnreachableOrigins 去掉第 0 层里已经证明连不上的主机, 返回剩下的和去掉的个数。
// 没有在记 (nil 槽) 时原样返回。剩下的主机的顺序不变。
func (c *Crawler) dropUnreachableOrigins(origins []string) ([]string, int) {
	l := c.wkLive.p.Load()
	if l == nil {
		return origins, 0
	}
	kept := origins[:0]
	dropped := 0
	for _, o := range origins {
		if _, dead := l.verdict(o); dead {
			dropped++
			continue
		}
		kept = append(kept, o)
	}
	return kept, dropped
}

// crawlFirstLevel 抓第 0 层: 起始目标、喂入的 URL、目标源的入口 (base), 之后再读已发现主机的
// robots.txt 与 sitemap, 把读到的入口和途中到达的种子接在后面抓, 最后一起过滤出第 1 层。
//
// 与"先读完已发现主机、再抓第 0 层"的老顺序等价, 只是把读取挪到 base 抓完之后:
//   - 第一个目标请求不再等在已发现主机后面 (一个把 robots.txt 挂着不回的主机不再拖住整个扫描开局);
//   - 死主机 (第 0 层里自己的抓取都因连不上失败) 不再读, 不多花一个请求;
//   - 入口仍是第 0 层, 后代拿到完整的深度; 排在 base 之后、途中到达的种子之前, 顺序与老代码一样;
//   - 单主机页数配额在过滤 (collect) 之前记账, 与老代码里"入口先占名额、链接后占"的顺序一样;
//   - 两批用同一个 collect 过滤一次, 页数上限撞顶时未抓的地址照样计入 cappedPages (见 fetchLevel)。
//
// ran 为假表示第 0 层一个地址也没有 (Run 据此收工, 与老代码一样)。
func (c *Crawler) crawlFirstLevel(ctx context.Context, base, already []string) (next []string, ran bool) {
	defer c.wkLive.p.Store(nil)
	if len(base) > 0 {
		c.Log("crawl depth 0: %d URLs", len(base))
	}
	found := c.fetchLevel(ctx, base)

	extra := c.admitSeeds(c.seedDiscovered(ctx, already))
	c.wkLive.p.Store(nil) // 结果已用完, 后面的抓取不再记
	extra = append(extra, c.admitSeeds(c.takePendingSeeds())...)
	if len(base)+len(extra) == 0 {
		return nil, false
	}
	if len(extra) > 0 {
		c.Log("crawl depth 0 (cont.): %d URLs from discovered-host entries and seeds that arrived meanwhile", len(extra))
		found = append(found, c.fetchLevel(ctx, extra)...)
	}
	return c.collect(found), true
}

// discoveredUnlimited 是没有预算限制 (MaxRequests <= 0) 时的份额: 大到装得下任何计划。
const discoveredUnlimited = 1 << 30

// discoveredBudgetShare 算读取已发现主机最多可以花多少个请求: 预算的百分之二,
// 再不超过阶段开始时剩余预算的二十分之一。maxRequests <= 0 表示没有预算限制, 不设份额。
func discoveredBudgetShare(maxRequests int, remaining int64) int {
	if maxRequests <= 0 {
		return discoveredUnlimited
	}
	share := int64(maxRequests) * discoveredSharePercent / 100
	if r := remaining / discoveredRemainingDiv; r < share {
		share = r
	}
	if share < 0 {
		share = 0
	}
	return int(share)
}

// discoveredShare 返回这一步的请求份额, 以及一个报告"这一步已经花了多少个预算单位"的函数。
// 后者按客户端的剩余预算差值算, 连重试的每次尝试都算在内。
func (c *Crawler) discoveredShare() (share int, spent func() int64) {
	if c.cfg.MaxRequests <= 0 || c.cli == nil {
		return discoveredUnlimited, func() int64 { return 0 }
	}
	start := c.cli.Remaining()
	return discoveredBudgetShare(c.cfg.MaxRequests, start), func() int64 { return start - c.cli.Remaining() }
}

// discoveredPlan 按请求预算份额算出读取规模: 读几个主机 (SeedURLs 顺序里靠前的) 和每个主机的读取上限。
//
// 份额装得下全部主机的默认上限 (每家 1+maxDiscoveredSitemapFiles 个请求) 时原样返回,
// 与没有份额限制时完全一样。装不下时先缩每家的读取上限 (最低 discoveredMinHostCost 个请求,
// 主机一个不少), 还不够再少读几个主机。保证: 读的主机数 x 每家最多请求数 <= 份额。
//
// 每家请求数的上限是 1 + maxFiles: sitemap 队列里的地址数不会超过 maxFiles
// (声明的被压到 maxFiles 以内, 索引的子文件只在队列没满时才追加)。
func discoveredPlan(hosts, share int) (int, harvestLimits) {
	lim := hostLimits
	if hosts <= 0 || share < 0 {
		return 0, lim
	}
	if share >= hosts*(1+hostLimits.maxFiles) {
		return hosts, lim
	}
	per, n := share/hosts, hosts
	if per < discoveredMinHostCost {
		per = discoveredMinHostCost
		n = share / per
	}
	lim.maxFiles = per - 1
	if lim.declared > lim.maxFiles {
		lim.declared = lim.maxFiles
	}
	return n, lim
}

// discoveredHarvest 是读完一个已发现主机之后的产物。
type discoveredHarvest struct {
	seeds      []string // 按第一段路径轮转挑出的入口, 至多 quota 个
	candidates int      // 挑选之前的候选数
	requests   int      // 该主机上发出的请求数
	overBudget bool     // 份额已经花超, 这个主机没有读
}

// harvestDiscovered 读一个已发现主机, 把候选按第一段路径轮转挑成不超过 quota 个。
//
// keep 是"保持文档顺序"的候选数上限: 候选不超过它时原样交出 (与默认完全一样);超过它就一律按形状轮转,
// 哪怕候选数还没超过 quota。默认 (未调大) 时 keep == quota, 行为与以前一字不差。
// 调大 --host-entries 后 keep 仍是默认的名额: 默认能采纳的前 keep 个入口因此一定还在列表最前面,
// 合计上限再卡的时候也不会反而挤掉默认采纳过的入口 (见 seedDiscovered 里的 hostKeepOrder)。
func (c *Crawler) harvestDiscovered(ctx context.Context, origin string, known map[string]bool, quota, keep int, lim harvestLimits) *discoveredHarvest {
	// 第 0 层里应答过的主机是活的: 它上面出现的 NXDOMAIN 是假的, 不能据此放弃 sitemap。
	if c.wkLive.answered(origin) {
		lim.stopOnNoSuchHost = false
	}
	seen := map[string]bool{}
	var pool []string
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] || known[u] {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		if len(pool) >= maxWellKnownPool {
			return
		}
		seen[u] = true
		pool = append(pool, u)
	}
	st := c.harvestOrigin(ctx, origin, lim, add)
	return &discoveredHarvest{
		seeds:      pickRoundRobinKeep(pool, quota, keep, firstSegmentKey),
		candidates: len(pool),
		requests:   st.requests,
	}
}

// discoveredOrigins 返回扫描已经知道、但不是目标的那些源, 以及因数量上限被略过的个数。
//
// "已经知道"指出现在 cfg.SeedURLs 里且在作用域内。同一个主机只取第一次出现的写法;
// 已经是目标的主机不算, 目标那边 seedWellKnown 已经读过了。
func (c *Crawler) discoveredOrigins() (origins []string, skipped int) {
	targets := map[string]bool{}
	for _, o := range c.targetOrigins() {
		if u, err := url.Parse(o); err == nil {
			targets[strings.ToLower(u.Host)] = true
		}
	}
	seen := map[string]bool{}
	for _, s := range c.cfg.SeedURLs {
		u, err := url.Parse(strings.TrimSpace(s))
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		h := strings.ToLower(u.Host)
		if targets[h] || seen[h] {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if !c.cfg.InScope(origin + "/") {
			continue
		}
		seen[h] = true
		if len(origins) >= maxDiscoveredOrigins {
			skipped++
			continue
		}
		origins = append(origins, origin)
	}
	return origins, skipped
}

// pickRoundRobin 从 urls 里挑出不超过 max 个, 按 key 归组后轮流从每组取一个。
//
// 不超过 max 时原样返回, 顺序不变。超过时按"组"而不是按文档顺序挑:
// 文档顺序的前 max 条往往是同一个模板的几百个详情页, 后面几种不同的入口
// 一个也轮不到 —— 同样的请求数, 覆盖的形状却少得多。
//
// 轮转而不是"每组取 N 个其余丢掉": 组数少于 max 时, 一轮取完再取第二轮,
// 直到凑满, 所以没有任何一个组会被整个丢掉, 大组也不会被砍到只剩 N 个。
// 组按首次出现的顺序排, 组内按文档顺序取 —— 结果是确定的。
func pickRoundRobin(urls []string, max int, key func(string) string) []string {
	return pickRoundRobinKeep(urls, max, max, key)
}

// pickRoundRobinKeep 是 pickRoundRobin 的推广: 候选不超过 keep 个时原样交出 (文档顺序),
// 否则按形状轮转挑出不超过 max 个。pickRoundRobin 就是 keep == max 的情形。
//
// 为什么需要 keep: 调大每主机上限 (--host-entries) 之后, 候选数落在 (默认上限, 新上限] 之间的主机
// 如果改回"原样交出", 它的列表顺序就从"形状轮转"变成了"文档顺序"。合计上限再卡的时候,
// 各主机按轮次一个一个取, 文档顺序里同一个模板排在最前, 默认已经采纳的那些不同形状的入口会被挤出去 ——
// 调大一个上限反而让覆盖变差。让 keep 固定在默认名额上, 轮转的前 keep 个就永远是默认采纳的那些,
// 调大只会在它们后面追加。轮转的输出与 max 无关 (只是截断位置不同), 所以这个前缀关系严格成立。
func pickRoundRobinKeep(urls []string, max, keep int, key func(string) string) []string {
	if max <= 0 {
		return nil
	}
	if len(urls) <= keep && len(urls) <= max {
		return urls
	}
	index := map[string]int{}
	var groups [][]string
	for _, u := range urls {
		k := key(u)
		g, ok := index[k]
		if !ok {
			g = len(groups)
			index[k] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], u)
	}
	out := make([]string, 0, min(max, len(urls)))
	for round := 0; len(out) < max; round++ {
		progressed := false
		for _, g := range groups {
			if round >= len(g) {
				continue
			}
			progressed = true
			out = append(out, g[round])
			if len(out) >= max {
				break
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

// shapeKey 给一个候选地址算形状键: 主机 + 折叠后的前两段路径 + 扩展名 + 参数名集合。
//
// 参数值不进键, 路径里的编号折叠掉: /blog/post-1000 和 /blog/post-1007 走的是
// 同一个处理器, 而 /search 和 /account/orders 是两回事。
// 只取前两段是刻意的: 顶层段区分的是彼此独立的子系统, 第二段区分的是功能,
// 再往后基本是这个功能下的具体条目。
func shapeKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	segs := model.SplitPathSegments(u.Path)
	var b strings.Builder
	b.WriteString(strings.ToLower(u.Host))
	for i := 0; i < 2; i++ {
		b.WriteByte('|')
		if i < len(segs) {
			b.WriteString(foldShapeSegment(strings.TrimSuffix(segs[i], path.Ext(segs[i]))))
		}
	}
	b.WriteByte('|')
	if n := len(segs); n > 0 {
		if ext := strings.ToLower(path.Ext(segs[n-1])); len(ext) <= 6 {
			b.WriteString(ext)
		}
	}
	names := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	b.WriteByte('|')
	b.WriteString(strings.Join(names, ","))
	return b.String()
}

// firstSegmentKey 给一个候选地址算按第一段路径归组的键 (主机 + 折叠后的第一段)。
// 已发现主机每家只采纳十几个入口, 用来保证它们分散在不同的顶层目录上。
func firstSegmentKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	first := ""
	if segs := model.SplitPathSegments(u.Path); len(segs) > 0 {
		first = foldShapeSegment(strings.TrimSuffix(segs[0], path.Ext(segs[0])))
	}
	return strings.ToLower(u.Host) + "|" + first
}

// foldShapeSegment 把路径段里的编号折叠掉, 让同一模板的条目落在同一个键上。
//
// 整段是编号、哈希、UUID、随机串的 (见 digitsToPlaceholder) 折成一个记号;
// 段里夹着两位以上的数字串的 (post-1000、2023-05-title) 把数字串换成 #。
// 单个数字不折: v1、v2 是不同的版本。
func foldShapeSegment(seg string) string {
	// 先判编号再转小写: 随机串的判据里有"大小写混排", 转了小写就认不出来了
	if strings.HasPrefix(digitsToPlaceholder("/"+seg), "/{") {
		return "{id}"
	}
	seg = strings.ToLower(seg)
	var b strings.Builder
	for i := 0; i < len(seg); {
		if seg[i] < '0' || seg[i] > '9' {
			b.WriteByte(seg[i])
			i++
			continue
		}
		j := i
		for j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
			j++
		}
		if j-i >= 2 {
			b.WriteByte('#')
		} else {
			b.WriteString(seg[i:j])
		}
		i = j
	}
	return b.String()
}

// targetOrigins 返回扫描目标涉及的各个源。
func (c *Crawler) targetOrigins() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range c.cfg.Targets {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			continue
		}
		o := u.Scheme + "://" + u.Host
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out
}

// fetchText 取回一个文本文件, 失败或被拦时返回 false。
func (c *Crawler) fetchText(ctx context.Context, rawURL string) (string, bool) {
	data, ok := c.fetchRaw(ctx, rawURL, nil)
	return string(data), ok
}

// fetchRaw 取回一个文件的原始字节, 失败或被拦时返回 false。
// reqs 非 nil 时, 每真的发出一个请求就加一, 用来给读取过程记账。
func (c *Crawler) fetchRaw(ctx context.Context, rawURL string, reqs *int) ([]byte, bool) {
	data, ok, _ := c.fetchRawErr(ctx, rawURL, reqs)
	return data, ok
}

// fetchRawErr 与 fetchRaw 一样, 另外把传输层的错误交出来 (没出错, 或者只是状态码不对、被拦、
// 内容为空时是 nil), 让调用方分得清"这个源连不上"和"这个文件不存在"。
func (c *Crawler) fetchRawErr(ctx context.Context, rawURL string, reqs *int) ([]byte, bool, error) {
	if !c.cfg.InScope(rawURL) {
		return nil, false, nil
	}
	if reqs != nil {
		*reqs++
	}
	resp, err := c.cli.Do(ctx, &model.Request{
		Method: http.MethodGet, URL: rawURL,
		Headers: http.Header{}, BodyKind: model.BodyNone,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Blocked || resp.Status >= 400 || len(resp.Body) == 0 {
		return nil, false, nil
	}
	return resp.Body, true, nil
}

// robotsPath 把一条 robots.txt 条目变成可以跟进的路径, 不能跟进的返回空串。
//
// 通配条目原先整条丢掉, 那是把最值钱的一批扔了。站点写
//
//	Disallow: /admin/*
//	Disallow: /export/*.csv
//
// 等于亲口说出这两个目录存在。星号前面那一段是实打实的路径,
// 跟进它跟猜路径是两码事 —— 地址是站点自己给的。
//
// 实测过的形态都在这里:
//
//	/admin/*      -> /admin/
//	/x/*.csv      -> /x/
//	/private$     -> /private
//	/*            -> 丢掉 (等于整站, 没有信息量)
//	/             -> 丢掉
func robotsPath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.TrimSuffix(p, "$") // 行尾锚点, 去掉就是原路径
	if i := strings.IndexByte(p, '*'); i >= 0 {
		p = p[:i]
	}
	if p == "" || p == "/" {
		return ""
	}
	return p
}
