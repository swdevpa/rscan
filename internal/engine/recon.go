package engine

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/hosts"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/verify"
)

// collectPassive 从历史归档与被动情报源收集地址, 并作为抓取起点喂给爬虫。
//
// 这一步不向目标发任何请求, 目标侧完全无感。收集到的地址是真实被访问并归档过的,
// 里面常有已下线但服务端仍然可达的老接口, 每条地址还带着真实的参数名 ——
// 参数名恰恰是主动爬虫最难拿全的东西。
func collectPassive(ctx context.Context, cfg *config.Config, cw *crawler.Crawler, opts Options, logf func(string, ...any)) {
	host := ""
	if u, err := url.Parse(cfg.Targets[0]); err == nil {
		host = u.Hostname()
	}
	if !passive.IsPublicDomain(host) {
		logf("Target is not a public domain, skipping passive sources")
		logf("")
		return
	}
	domain := passive.RegistrableDomain(host)
	urlScope := PassiveURLScope(cfg, host)

	if urlScope == domain {
		logf("Querying passive sources (invisible to the target): %s", urlScope)
	} else {
		logf("Querying passive sources (invisible to the target): URLs for %s, subdomains for %s", urlScope, domain)
	}
	pc := newPassive(opts.passiveRL)
	pc.Log = logf

	// 十分钟。原来是四分钟, 加了逐主机查询之后不够用了:
	// 实测九个主机就要七十六秒, 六十个主机约六分钟。
	//
	// 放长不会拖慢扫描 —— 这一整块是跟抓取并行跑的, 归档回来的地址
	// 随后插进抓取队列。只有抓取队列先空了才会等它, 而那种情况下
	// 与其空等不如让归档把地址查全。
	pctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res := pc.Collect(pctx, passive.Query{
		URLScope:   urlScope,
		Domain:     domain,
		Subdomains: opts.PassiveSubs,
	})

	if len(res.Subdomains) > 0 {
		seeds, dropped := cw.PassiveSubdomains(res.Subdomains)
		logf("Subdomains: %d found, %d in scope, %d dropped as out of scope",
			len(res.Subdomains), len(seeds), dropped)
		if dropped > 0 {
			logf("      To cover the dropped subdomains, set the target to the main domain or add --scope \"*.%s\"", domain)
		}
		cw.AddSeeds(seeds)
	}

	// 逐个主机再查一遍归档。
	//
	// 域级那一次查询是按"主机倒写 + 路径"排序后抽样的, 而各主机占的区间
	// 大小差几千倍: 实测 *.example.com 共 40472 页, blog 一家就占 5563 页,
	// 前三大主机占掉 97%。二十四个抽样点几乎必然全落进巨站内部,
	// 小主机根本没有被抽中的机会 —— 那不是运气不好, 是结构性的。
	//
	// 而小主机才是值钱的那批: admin.pay、api-guestbook、apis.fleamarket
	// 这些各自只有一两页, 防护比主站弱, 也少有人扫。本项目拿到过的
	// 反射型漏洞, 全部出自这种一页量级的主机。
	//
	// 分开查之后它们可以一条不漏地全取回来。
	// 单独给它一道时限。它排在域级查询之后, 不该把剩下的窗口全吃掉 ——
	// 超时就用已经拿到的那部分, 小主机是一个一个独立完成的,
	// 中途停下损失的只是还没轮到的那几个。
	hctx, hcancel := context.WithTimeout(pctx, 6*time.Minute)
	perHostURLs := collectPerHost(hctx, cfg, res.Subdomains, host, logf, opts.passiveRL)
	hcancel()
	if len(perHostURLs) > 0 {
		res.URLs = append(res.URLs, perHostURLs...)
	}

	// 有源掉队就直说。覆盖面打了折而使用者不知道, 比覆盖面小本身更糟:
	// 他会把这次扫描的结果当成这个资产的全貌。
	if res.URL.Degraded() {
		logf("      Note: %[2]d of %[1]d URL sources failed, web archive coverage is reduced this time",
			res.URL.Tried, res.URL.Failed)
		for _, r := range res.URL.Reasons() {
			logf("            %s", r)
		}
	}
	if res.Sub.Degraded() {
		logf("      Note: %[2]d of %[1]d subdomain sources failed, some subdomains may be missing",
			res.Sub.Tried, res.Sub.Failed)
		for _, r := range res.Sub.Reasons() {
			logf("            %s", r)
		}
	}

	if len(res.URLs) == 0 {
		// 先分清是"查不到"还是"没查到"。
		//
		// 这两句话对使用者的意义完全相反: 一句是"这个站没什么好挖的, 换目标吧",
		// 另一句是"侦察根本没跑起来, 重试或换网络"。原来的代码不分青红皂白
		// 一律报前者 —— 而实测同一时刻四个地址源里有两个是连不上的
		// (明文 http 被重置、某索引服务超时), 也就是说这句错话是会真的说出口的。
		//
		// 这跟 Wayback 内部"全部分页失败却返回空切片"是同一个毛病,
		// 那次修在源内部, 这次修在源之间。
		if res.URL.AllFailed() {
			logf("All passive source queries failed, no web archive URLs are available for this scan")
			logf("      None of the %d URL sources could be reached. This does not mean %s has no archive footprint:", res.URL.Tried, urlScope)
			logf("      we could not query it, not that there is nothing. Failure reasons:")
			for _, r := range res.URL.Reasons() {
				logf("            %s", r)
			}
			logf("      Suggestion: check that this machine can reach the archive services (plain http is often reset by middleboxes),")
			logf("      or feed known URLs directly with --url-file.")
			logf("")
			return
		}
		logf("Passive sources returned no usable URLs")
		// 归档是按访问量沉淀的。纯接口主机、内部系统、新上线的站点
		// 在归档里天然没有足迹, 这跟"查询失败"完全是两回事, 要说清楚。
		logf("      %s has no footprint in the major web archives.", urlScope)
		if urlScope != domain {
			logf("      Add --scope \"*.%s\" to include sibling subdomains; their front-end scripts", domain)
			logf("      often contain this host's API URLs. Or feed known URLs directly with --url-file.")
		} else {
			logf("      You can feed known URLs directly with --url-file.")
		}
		logf("")
		return
	}

	seeds, st := cw.AbsorbPassive(res.URLs)
	logf("Archive URLs: %d raw -> %d distinct endpoints, %d adopted (those with parameters first), %d seeds, %d new injection points",
		st.Raw, st.Distinct, st.Endpoints, st.Seeds, st.Points)
	if st.OutOfScope > 0 || st.Static > 0 {
		logf("          Dropped: %d out of scope, %d static assets, %d destructive",
			st.OutOfScope, st.Static, st.Dangerous)
	}
	// 绝大多数归档地址被范围挡掉时给出提示。
	// 归档是按主域组织的, 而扫描目标常常只是其中一个子域,
	// 不说明的话使用者会以为"归档里没东西", 实际是自己把门关小了。
	if st.OutOfScope > st.Seeds*4 && st.OutOfScope > 100 {
		logf("          %d archived URLs belong to other subdomains of %s and were dropped by scope.",
			st.OutOfScope, domain)
		logf("          If these assets are also in the authorized scope, add --scope \"*.%s\" to cover them.", domain)
	}
	// 直接塞进抓取队列, 而不是写 cfg.SeedURLs ——
	// 后者在抓取开始时只读一遍, 并行跑的时候已经来不及了。
	cw.AddSeeds(seeds)
	logf("")
}

// hostOfSeed 从种子地址里取出主机名。
func hostOfSeed(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// newPassive 构造被动情报收集器; rl 非空时顺带数一数它的查询被限速了几次 (只数, 行为不变)。
func newPassive(rl *passive.RateTally) *passive.Collector {
	pc := passive.New()
	if rl != nil {
		pc.CountRateLimits(rl)
	}
	return pc
}

// collectPerHost 对作用域内的每个主机单独查一遍归档。
//
// 只查作用域内的主机 —— 证书透明度里查出来的域名不等于有权扫描它,
// 这条边界在任何一条侦察路径上都不能松。
func collectPerHost(ctx context.Context, cfg *config.Config, subdomains []string,
	target string, logf func(string, ...any), rl *passive.RateTally) []string {

	hosts := inScopeHosts(cfg, subdomains, target)
	if len(hosts) == 0 {
		return nil
	}
	logf("Querying web archives host by host (%d hosts, small hosts can be fetched completely)...", len(hosts))

	pc := newPassive(rl)
	urls, st := passive.Summarize(passive.FetchPerHost(ctx, pc.Client(), hosts))

	logf("Per-host archives: %d queried, %d fetched completely, %d sampled (too large), %d failed, %d new URLs",
		st.Queried, st.Complete, st.TooBig, st.Failed, st.URLs)
	if st.TooBig > 0 {
		logf("      The too-large hosts are covered by domain-level sampling. Their archives are mostly content pages,")
		logf("      with a small API surface, so missing some does not hurt endpoint coverage.")
	}
	return urls
}

// inScopeHosts 挑出值得单独查的主机, 去重并排序。
//
// 排序是为了结果可复现: 情报源返回的顺序每次都不一样,
// 不排的话同一个目标两次扫描单独查的会是不同的主机子集。
func inScopeHosts(cfg *config.Config, subdomains []string, target string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] || !passive.IsPublicDomain(h) {
			return
		}
		if !cfg.InScope("https://" + h + "/") {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	// 目标主机自己排第一位 —— 它一定是要查的
	add(target)

	// 通配符扫描发现的主机在 cfg.SeedURLs 里, 不在 subdomains 里。
	//
	// 这一段是补回来的。第一版只看 subdomains, 而那个列表要开
	// --passive-subdomains 才有值; 通配符扫描走的是另一条路 ——
	// discoverHosts 先把子域查齐、探活、按内容归并, 结果写进 cfg.SeedURLs。
	// 结果就是逐主机查询在通配符扫描上一次都没跑起来, 而那恰恰是它
	// 唯一真正有用的场景: 单主机扫描的域级查询本来就只查那一个主机,
	// 分不分开没区别; 几十个主机挤在一次域级抽样里, 才会被巨站吃光额度。
	for _, u := range cfg.SeedURLs {
		add(hostOfSeed(u))
	}

	for _, h := range subdomains {
		add(h)
	}
	if len(out) > 1 {
		rest := out[1:]
		sort.Strings(rest)
	}
	return out
}

// PassiveURLScope 选出查历史地址时该用的范围。
//
// 规则是"取作用域真正覆盖得到的最宽主机后缀"。归档接口按 URL 排序后截断返回,
// 查得比作用域宽, 配额就会被扫不到的兄弟子域吃掉, 等于白查一遍。
func PassiveURLScope(cfg *config.Config, host string) string {
	widest := host
	for _, a := range cfg.AllowHosts {
		suffix, ok := strings.CutPrefix(strings.TrimSpace(a), "*.")
		if !ok || suffix == "" {
			continue
		}
		if host != suffix && !strings.HasSuffix(host, "."+suffix) {
			continue // 这条通配符盖不住目标主机
		}
		if len(suffix) < len(widest) {
			widest = suffix
		}
	}
	return widest
}

// discoverHosts 把通配符域名展开成一组具体的、值得扫的主机。
//
// 分三步: 先从证书透明度和被动 DNS 把子域名收集齐, 再逐个探测存活,
// 最后按内容归并。三步缺一不可 —— 子域发现能一次交出几百个名字,
// 但其中能用的往往只有一小部分: 有的不解析, 有的指向内网从外面够不着,
// 更多的是几十个域名共用同一个停放页或者一起跳到 www。
// 不筛就开扫, 预算会全花在重复和无效的目标上。
//
// 返回因 MaxHosts 上限整个没扫的主机名, 没有被截断时为 nil。
// 保留哪些主机 (探活结果的原有顺序取前 MaxHosts 个) 一个字节都没变, 这里只是点名。
func discoverHosts(ctx context.Context, cfg *config.Config, opts Options, logf func(string, ...any)) (dropped []string) {
	domain := opts.Wildcards[0]
	logf("Wildcard mode: discovering hosts under %s", domain)

	pc := newPassive(opts.passiveRL)
	pc.Log = func(format string, a ...any) { logf("  "+format, a...) }
	pctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	var names []string
	seen := map[string]bool{}
	for _, d := range opts.Wildcards {
		res := pc.Collect(pctx, passive.Query{URLScope: d, Domain: d, Subdomains: true})
		for _, h := range res.Subdomains {
			if !seen[h] {
				seen[h] = true
				names = append(names, h)
			}
		}
		// 归档地址一并收下, 后面 collectPassive 还会再用一次
		if !seen[d] {
			seen[d] = true
			names = append(names, d)
		}
	}
	if len(names) == 0 {
		logf("  No subdomains found, scanning the main domain only")
		logf("")
		return
	}
	logf("  Found %d subdomains, checking which are alive", len(names))

	p := hosts.New()
	p.Concurrency = cfg.Concurrency * 2
	p.Timeout = cfg.Timeout
	p.UserAgent = cfg.UserAgent
	p.Headers = cfg.Headers
	p.AllowPrivate = opts.AllowPrivate
	p.Log = func(format string, a ...any) { logf("  "+format, a...) }

	all := p.Probe(ctx, names)
	alive, dup, dead, private, blocked := hosts.Summary(all)
	logf("  Probe results: %d scannable, %d duplicate content, %d blocked by WAF, %d private address, %d unreachable",
		alive, dup, blocked, private, dead)

	live := hosts.Scannable(all)
	if opts.MaxHosts > 0 && len(live) > opts.MaxHosts {
		logf("  Over --max-hosts %d, taking only the first %d", opts.MaxHosts, opts.MaxHosts)
		live, dropped = splitHostsByMax(live, opts.MaxHosts)
		logDroppedHosts(logf, dropped)
	}
	if len(live) == 0 {
		logf("  No scannable hosts")
		logf("")
		return
	}

	for _, h := range live {
		cfg.SeedURLs = append(cfg.SeedURLs, h.BaseURL)
		logf("    %-3d %-46s %s", h.Status, h.Name, truncate(h.Title, 34))
	}
	if opts.PagesPerHost > 0 {
		logf("  At most %d pages per host", opts.PagesPerHost)
	}
	logf("")
	return dropped
}

// maxHostsDroppedLogged 是日志里最多点名几个被丢掉的主机。
// 一屏放得下, 又足够让使用者看出丢的是哪一类; 更多的只报个数, 完整名单在报告里。
const maxHostsDroppedLogged = 30

// splitHostsByMax 按 --max-hosts 切分探活成功的主机: 保留前 max 个 (原有顺序, 不排序、
// 不打分), 其余的只取名字。max <= 0 或没超上限时什么都不丢。
//
// 只点名不挑选是有意的。实测一次 门户 扫描里 37% 的抓取事件来自没被选中的那 40 个之外的
// 小主机, 按标题或状态码给主机打分, 会把出货最多的那批无标题小主机排到后面。
func splitHostsByMax(live []hosts.Host, max int) (keep []hosts.Host, dropped []string) {
	if max <= 0 || len(live) <= max {
		return live, nil
	}
	dropped = make([]string, 0, len(live)-max)
	for _, h := range live[max:] {
		dropped = append(dropped, h.Name)
	}
	return live[:max], dropped
}

// logDroppedHosts 把因主机数上限没扫的主机名说出来, 最多点名 maxHostsDroppedLogged 个,
// 并说清还有多少没列出。
func logDroppedHosts(logf func(string, ...any), dropped []string) {
	if len(dropped) == 0 {
		return
	}
	shown := dropped
	if len(shown) > maxHostsDroppedLogged {
		shown = shown[:maxHostsDroppedLogged]
	}
	logf("  Hosts not included in the scan (%d): %s", len(dropped), strings.Join(shown, ", "))
	if more := len(dropped) - len(shown); more > 0 {
		logf("  ...%d more not listed here, see coverage.hosts_dropped_names in the report (up to %d names)",
			more, maxHostsDroppedKept)
	}
}

// truncate 截短字符串用于单行显示。
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// browserRenderer 把无头浏览器适配成爬虫需要的渲染器。
//
// 放在这一层做转换, 是为了让 crawler 不必依赖 verify 包:
// 爬虫只关心"给我链接和运行期请求", 至于这些东西从哪来它不需要知道。
type browserRenderer struct{ br *verify.Browser }

func (r browserRenderer) Render(ctx context.Context, rawURL string) (crawler.RenderResult, error) {
	cap, err := r.br.CaptureNetwork(ctx, rawURL)
	if err != nil {
		return crawler.RenderResult{}, err
	}
	out := crawler.RenderResult{Links: cap.Links}
	for _, q := range cap.Requests {
		out.Requests = append(out.Requests, crawler.RenderRequest{
			Method: q.Method, URL: q.URL, Type: q.Type,
		})
	}
	return out, nil
}
