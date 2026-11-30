package engine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/report"
)

// 这一层只做"看见"和"说出来", 不参与任何放行或截断的决定:
// 读的都是各闸门本来就在记的计数, 不改变哪些地址被抓、哪些请求被发。

// maxHostCapsKept 是留档里最多记几个"少抓得最多"的主机。
const maxHostCapsKept = 8

// maxHostsDroppedKept 是留档里最多记几个"因主机数上限整个没扫"的主机名。
// 通配符展开动辄几百个主机, 留一百个足够使用者看出丢的是哪一类; 真实总数另有计数。
const maxHostsDroppedKept = 100

// 上限撞顶的种类, 传给 CapNotifier。界面按种类自己拼提示 (带上对应的参数名和当前值),
// 引擎这边只负责说"哪一道撞顶了"。
const (
	CapPages  = "pages"  // 全局页数上限
	CapHost   = "host"   // 单主机页数上限
	CapBudget = "budget" // 请求预算
)

// CapNotifier 是 Sink 可以选择实现的扩展: 某道上限第一次撞顶时收到一次通知。
//
// 做成可选接口而不是给 Sink 加方法, 是为了不动命令行和测试里现成的那些实现 ——
// 不关心的 Sink 什么都不用改, 照样能从日志里看到同样的提示。
type CapNotifier interface {
	CapHit(kind string)
}

// collectCoverage 把各道上限的截断情况汇成一份留档, 一道都没卡住时返回 nil。
//
// 返回 nil 是为了让命令行的 JSON 报告在没被截断时跟以前一字不差。
// 网页版需要分辨"确实没被截断"和"老记录", 由它自己在收尾时补一个全零的 (见 web.Scan.finish)。
//
// hostsDropped 是因主机数上限整个没扫的主机数, droppedNames 是其中的主机名 (可为 nil),
// 留档里最多留 maxHostsDroppedKept 个, 总数以 hostsDropped 为准。
func collectCoverage(cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client, hostsDropped int, droppedNames []string) *report.Coverage {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, _ := cw.PassiveCapped()
	_, jsQuota, jsUnread, _ := cw.ScriptBudget()
	_, deepOver, _, _ := cw.DeepBudget()
	wk := cw.WellKnownStats()

	cov := &report.Coverage{
		PagesCapped:      byPages,
		DepthCapped:      byDepth,
		HostPagesCapped:  hostDropped,
		HostsDropped:     hostsDropped,
		PassiveDropped:   ppDropped,
		ScriptsOverQuota: jsQuota,
		ScriptsUnread:    jsUnread,
		DeepOverQuota:    deepOver,
		LateSeedsCapped:  cw.LateSeedsCapped(),
		WellKnownDropped: wellKnownDropped(wk),
		SitemapsUnread:   wk.UnreadSitemaps,
		FacetSkipped:     cw.FacetSkipped(),
		RouteCollapsed:   cw.RouteCollapsed(),
		BudgetExhausted:  cfg.MaxRequests > 0 && cli.Remaining() <= 0,
	}
	// 可调上限撞顶的分账: 只在已有的计数撞顶时才会非 nil, 而且不参与 Any(),
	// 所以没撞顶的扫描, JSON 报告里仍然没有 coverage、一字不差。
	cov.CapAdvice = cw.CapAdvice()
	if n := min(len(droppedNames), maxHostsDroppedKept); n > 0 {
		cov.HostsDroppedNames = append([]string(nil), droppedNames[:n]...)
	}
	for i, h := range hostCaps {
		if i >= maxHostCapsKept {
			break
		}
		cov.HostCaps = append(cov.HostCaps, report.HostCap{Host: h.Host, Dropped: h.Dropped})
	}
	// 只有真的被截断了才写留档。有意折叠的计数 (分面导航、取值路由) 只在同时有截断时随之带上:
	// 单独存在时不写, 命令行的 JSON 报告在没被截断时要跟以前一字不差 (读它的脚本会拿
	// "有没有 coverage 这一项"当截断的标志)。折叠本身照样在日志里交代 (reportFolds)。
	if !cov.Any() {
		return nil
	}
	return cov
}

// withQueryProbeOff 把"哪些主机的 DOM 查询串探测因持续被拦而停掉了"并进覆盖留档。
//
// 这是真实的覆盖缺口 (这些主机上"往查询串放污点让页面脚本读取"这一轮没做完), 所以算截断:
// cov 为 nil 时新建一份只含这一项的留档。名单已由 scanner 排序并封顶, total 是总数。
// 没有停用任何主机时原样返回 cov, 命令行 JSON 与加这一项之前一字不差。
func withQueryProbeOff(cov *report.Coverage, names []string, total int) *report.Coverage {
	if total <= 0 && len(names) == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.QueryProbeOffHosts = append([]string(nil), names...)
	cov.QueryProbeOffCount = max(total, len(names))
	return cov
}

// queryProbeReporter 是扫描器里"哪些主机的 DOM 查询串轮被省掉了"的只读视图 (便于测试替身)。
type queryProbeReporter interface {
	QueryProbeOffHosts() (names []string, total int)
}

// queryProbeCoverage 只在 DOM 阶段确实跑过 (domRan) 时才把查询串探测被停掉的主机并进留档。
//
// 实测教训: 第一版无条件并入。--no-dom、浏览器起不来、扫描在 DOM 阶段之前被中断, 或者只是抓取阶段
// 的 429/403 把计数推到了阈值, 这些情形下并没有什么 DOM 查询串探测被"停掉", 留档却会凭空多出一个
// coverage 键 (命令行 JSON 里它的出现意味着"被截断"), 还附带"片段探测照常进行"的保证。
// 现在 DOM 阶段没跑就原样返回 cov (nil 仍是 nil), 与加这一项之前一字不差;
// 跑过时也只报"这一轮确实因停用而被省掉"的主机 (见 scanner.QueryProbeOffHosts)。
func queryProbeCoverage(cov *report.Coverage, domRan bool, r queryProbeReporter) *report.Coverage {
	if !domRan || r == nil {
		return cov
	}
	names, total := r.QueryProbeOffHosts()
	return withQueryProbeOff(cov, names, total)
}

// failureShareForDiagnostics 是"抓取失败占比"的触发线: 失败次数达到尝试次数的 10% 时,
// 抓取健康度值得写进命令行 JSON (退化的扫描); 低于它的偶发失败不写。
const failureShareForDiagnostics = 10 // 百分比

// collectDiagnostics 取抓取账目。账目全是计数和有界的名单, 读它不发请求、不改变任何结果。
//
// 站外链接里与目标同属一个可注册域的主机会单独列成"兄弟主机", 只是提示使用者可以用
// --scope 把它们纳入, 作用域本身绝不会因此自动放宽。
func collectDiagnostics(cfg *config.Config, cw *crawler.Crawler) *report.Diagnostics {
	return cw.Diagnostics(siblingPredicate(cfg))
}

// sharedHostingSuffixes 是"很多互不相干的租户共用的域名后缀": alice.github.io 和 bob.github.io
// 同属 github.io, 却是两个不同的主人, 不能因此当作"兄弟主机"提示使用者纳入扫描范围
// (那等于诱导他去扫别人的站点)。RegistrableDomain 只认一小撮两段式后缀, 认不出这些,
// 所以这里内嵌一份常见的共享托管 / 平台后缀 (公共后缀表里 PRIVATE 部分的常见项)。
// 列表之外的共享后缀仍可能被当作兄弟——但它只是个提示, 作用域从不因此放宽。
var sharedHostingSuffixes = map[string]bool{
	"github.io": true, "githubusercontent.com": true, "gitlab.io": true, "bitbucket.io": true,
	"herokuapp.com": true, "herokudns.com": true, "amazonaws.com": true, "cloudfront.net": true,
	"azurewebsites.net": true, "azureedge.net": true, "cloudapp.net": true, "trafficmanager.net": true,
	"blob.core.windows.net": true, "windows.net": true, "appspot.com": true, "web.app": true,
	"firebaseapp.com": true, "netlify.app": true, "netlify.com": true, "vercel.app": true,
	"now.sh": true, "pages.dev": true, "workers.dev": true, "onrender.com": true, "fly.dev": true,
	"railway.app": true, "surge.sh": true, "glitch.me": true, "repl.co": true, "replit.app": true,
	"blogspot.com": true, "wordpress.com": true, "wixsite.com": true, "weebly.com": true,
	"tumblr.com": true, "myshopify.com": true, "shopifypreview.com": true, "squarespace.com": true,
	"ngrok.io": true, "ngrok-free.app": true, "elasticbeanstalk.com": true, "oraclecloud.com": true,
	"myqcloud.com": true, "aliyuncs.com": true, "vercel.dev": true, "deno.dev": true,
}

// siblingPredicate 返回"这个站外主机是不是目标的兄弟主机"的判断: 与某个目标同属一个可注册域。
// IP 地址没有可注册域 (RegistrableDomain 会把 10.1.0.5 和 192.168.0.5 都归成 0.5), 不参与;
// 共享托管后缀 (github.io、herokuapp.com 一类, 见 sharedHostingSuffixes) 下的不同租户互不相干, 也不参与。
func siblingPredicate(cfg *config.Config) func(host string) bool {
	isIP := func(h string) bool { return net.ParseIP(strings.Trim(h, "[]")) != nil }
	domains := map[string]bool{}
	for _, t := range cfg.Targets {
		if h := targetHost(t); h != "" && !isIP(h) {
			if d := passive.RegistrableDomain(h); !sharedHostingSuffixes[d] {
				domains[d] = true
			}
		}
	}
	return func(host string) bool {
		return !isIP(host) && domains[passive.RegistrableDomain(host)]
	}
}

// targetHost 取目标写法里的主机名: 兼容 https://a.b/x、a.b、*.a.b 几种写法。
func targetHost(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	t = strings.TrimPrefix(t, "*.")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.LastIndexByte(t, ':'); i >= 0 && !strings.Contains(t[i:], "]") {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// degenerateScan 判断这是不是退化的扫描: 只抓到不超过 1 页、抓取失败占尝试次数的一成以上,
// 或抓取到的响应里一个正常页面都没有 (全是跳到站外的 3xx 存根 / 被拦 / 失败, 见 Diagnostics.NoUsablePage)。
// 退化的扫描最容易被读成"站点干净", 所以命令行 JSON 在这时才附带账目 (正常的多页扫描不带)。
//
// 第三种不看页数: 入口带查询串 302 到单点登录、或一批页面全是跳去同一个站外的存根时,
// 页数和端点数都不为零, 只数它们会漏掉 (复审实测)。账目附带之后 report.Trustworthy / Warning 据此判断。
func degenerateScan(d *report.Diagnostics, pages int) bool {
	if pages <= 1 || d.NoUsablePage() {
		return true
	}
	f := d.Fetch
	return f != nil && f.Attempts > 0 && f.Failures*100 >= f.Attempts*failureShareForDiagnostics
}

// diagnosticsWanted: 报告 (命令行 JSON) 里要不要带账目。
func diagnosticsWanted(d *report.Diagnostics, pages int, verbose bool) bool {
	if d == nil {
		return false
	}
	return verbose || degenerateScan(d, pages)
}

// wellKnownDropped 是 robots.txt / sitemap 因采纳上限没采纳的入口数。
// 目标源的候选没选上的、候选池撑满后丢掉的, 加上已发现主机那边没选上的; 都是上界。
func wellKnownDropped(wk crawler.WellKnownStats) int {
	n := wk.PoolDropped
	if wk.Candidates > wk.Adopted {
		n += wk.Candidates - wk.Adopted
	}
	if wk.HostCands > wk.HostSeeds {
		n += wk.HostCands - wk.HostSeeds
	}
	return n
}

// watchInterval 是盯上限的轮询间隔。计数都是内存里的整数, 读一次几乎没有成本。
// 是变量而不是常量, 只为让测试不必真等两秒。
var watchInterval = 2 * time.Second

// watchCaps 在扫描进行中盯着各道上限, 第一次撞顶时立刻说一句。
//
// 结尾的汇总只在扫描结束时才出现, 而一次大扫描要跑几个小时 —— 页数或预算
// 早在开头就卡死了, 使用者却要等到最后才知道这几个小时是在白扫。
// 每种情况只说一次, 不刷屏; 说的内容和结尾汇总一致, 只是提前。
//
// crawlDone 关闭表示抓取已经结束。那之后页数和单主机上限的事已经由结尾汇总说清楚了,
// 再说一遍 (而且是"之后发现的新地址不再抓取"这种已经不成立的话) 只会误导人;
// 只有预算耗尽还要继续盯, 因为侦察和 DOM 检测是在抓取之后才把预算吃光的。
// 传 nil 表示抓取没有"结束"这回事 (测试里用)。
func watchCaps(ctx context.Context, done <-chan struct{}, crawlDone <-chan struct{},
	cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client, sink Sink) {

	logf := sink.Log
	notify := func(kind string) {
		if n, ok := sink.(CapNotifier); ok {
			n.CapHit(kind)
		}
	}

	tick := time.NewTicker(watchInterval)
	defer tick.Stop()

	var saidPages, saidHost, saidBudget bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-tick.C:
		}
		select {
		case <-crawlDone:
			saidPages, saidHost = true, true
		default:
		}

		if !saidPages {
			if byPages, _ := cw.Capped(); byPages > 0 {
				saidPages = true
				logf("Hint: page limit reached (max pages / --max-pages %d), new URLs found from now on will not be crawled.", cfg.MaxPages)
				logf("      Parameters in their URLs are still tested, but links, forms and scripts in those pages are not expanded.")
				logf("      For a full scan: stop, raise \"max pages\" and scan again.")
				notify(CapPages)
			}
		}
		if !saidHost {
			if dropped, hosts := cw.HostCapped(); dropped > 0 {
				saidHost = true
				logf("Hint: some hosts reached the per-host page limit (pages per host / --pages-per-host %d), e.g. %s. More pages on these hosts will not be crawled.",
					cw.MaxPagesPerHost, hosts[0].Host)
				logf("      Raising \"max pages\" has no effect here, raise \"pages per host\" instead.")
				notify(CapHost)
			}
		}
		if !saidBudget && cfg.MaxRequests > 0 && cli.Remaining() <= 0 {
			saidBudget = true
			logf("Warning: the request budget (request budget / --max-requests %d) ran out, later injection point recon cannot send requests.", cfg.MaxRequests)
			logf("      \"no reflection\" in the progress does not mean nothing is reflected: that part was not scanned at all.")
			logf("      For a full scan: stop, raise \"request budget\" and scan again.")
			notify(CapBudget)
		}
		if saidPages && saidHost && saidBudget {
			return
		}
	}
}

// hostCapNames 把少抓得最多的几个主机拼成一句, 最多列三个。
func hostCapNames(hosts []crawler.HostCap) string {
	var parts []string
	for i, h := range hosts {
		if i >= 3 {
			break
		}
		parts = append(parts, h.Host)
	}
	out := strings.Join(parts, ", ")
	if len(hosts) > 3 {
		out += fmt.Sprintf(" and others, %d hosts in total", len(hosts))
	}
	return out
}
