// Package engine 把一次完整扫描的流程编排在一处。
//
// 抽出来是为了让命令行和 Web 界面跑的是同一段代码。两边各自实现一遍的话,
// 一定会漂移 —— 命令行上修好的误报, 界面上还在。所以这里只负责"按什么顺序
// 做哪些事", 至于结果怎么呈现、往哪里落盘, 全部交给调用方通过 Sink 决定。
package engine

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// Options 是 config.Config 之外的流程开关。
//
// 放在这里而不是塞进 config.Config, 是因为它们决定的是"这一趟怎么跑",
// 而不是"扫描的作用域和限额"。后者需要跟着报告一起留档, 前者不需要。
type Options struct {
	// Confirm 为真时发送真实攻击载荷验证执行, 否则只发无害探针。
	Confirm bool
	// Sequential 为真时抓取全部结束后才开始检测, 不并行。
	Sequential bool
	// ParamFuzz 为真时把脚本里挖到的参数名拿到已知端点上试一遍。
	ParamFuzz bool
	// BlindURL 非空时投放盲打载荷并以它作为回调地址。
	BlindURL string
	// NoRender 为真时不用浏览器渲染页面 (只影响抓取, 不影响 DOM 检测)。
	NoRender bool
	// NoFingerprint 为真时跳过技术识别与已知入口探测。
	NoFingerprint bool
	// NoPassive 为真时不查历史归档等被动情报源。
	NoPassive bool
	// PassiveSubs 为真时额外查子域。
	PassiveSubs bool
	// PassiveMax 限制从被动情报源采纳多少个端点。
	PassiveMax int
	// Wildcards 是通配符目标的主域列表, 非空时先做主机发现。
	Wildcards []string
	// PagesPerHost 限制单个主机最多抓多少页, 仅通配符模式下有意义。
	PagesPerHost int
	// MaxHosts 限制通配符模式下最多扫几个主机。
	MaxHosts int
	// AllowPrivate 为真时不过滤解析到内网地址的主机。
	AllowPrivate bool
	// ParallelDOM 为真时抓取期间就对已抓完的页面提前做 DOM 检测 (默认要等抓完才开始)。
	// 与 Sequential / Confirm / 没有浏览器同用时不生效, 引擎会说明原因并按默认流程跑。
	ParallelDOM bool
	// DOMPageCap 限制 DOM 检测这一轮最多测多少个页面, 0 表示不限 (与以前一样)。
	//
	// 这一轮的规模按"页面 + 带参端点"算, 大站点上能到几千个目标, 每个都要
	// 用浏览器打开并跑完污点追踪, 是整轮扫描里最耗时的一步。要快速出结论时
	// (尤其是图形界面里) 应当把它压到一个能接受的范围, 而不是只能干等。
	DOMPageCap int
	// VerboseJSON 为真时报告 (Summary) 里总是带 Diagnostics; 否则只在退化的扫描里带,
	// 见 diagnosticsWanted。网页版不用它: 历史记录一律从 Result.Diagnostics 取。
	VerboseJSON bool
	// Caps 是五个可调的固定上限 (深挖配额、robots/sitemap 入口数), 全 0 = 全部默认,
	// 与加这组选项之前一字不差。取值范围由调用方先用 Caps.Validate 校验, 见 crawler/capopts.go。
	Caps crawler.CapOptions

	// passiveRL 数历史归档 / 被动情报源的查询被限速的应答 (只数, 行为不变); Run 开头设置, 调用方不用管。
	passiveRL *passive.RateTally
}

// Sink 接收引擎跑出来的一切。
//
// 命令行把它们打到终端, Web 界面推给浏览器, 测试里可以收进内存。
// 引擎本身不碰任何输出设备, 也不写文件。
type Sink interface {
	// Log 是面向使用者的过程信息。
	Log(format string, args ...any)
	// Verbose 是只在排查问题时才需要看的细节。
	Verbose(format string, args ...any)
	// CrawlProgress 每抓完一个页面回调一次。
	CrawlProgress(done, queued int, url, note string)
	// ScanProgress 每测完一个注入点回调一次。
	ScanProgress(ev scanner.Event)
	// Finding 在发现一个问题时立刻回调, seq 是从 1 开始的统一编号。
	//
	// 立刻回调而不是等扫完再一起给, 是因为一次扫描动辄几十分钟:
	// 中途被打断、被封禁或者断电, 已经查到的东西不能跟着没了。
	Finding(f *model.Finding, seq int)
}

// Result 是一次扫描的产出。
type Result struct {
	Report *report.Report
	// Pages 是抓到的页面地址。
	Pages []string
	// Points 是登记的全部注入点。
	Points []*model.InjectionPoint
	// BlindTable 是盲打投放的对照表, 没投放时为空。
	BlindTable string
	// Interrupted 为真表示扫描被中断, 结果只覆盖已完成的部分。
	Interrupted bool
	// Diagnostics 是抓取账目 (入口落点、抓取健康度、发现的地址为什么没抓、渲染账), 每次扫描都有。
	//
	// 它不在命令行 JSON 的 coverage 里: coverage 的含义是"发生过截断", 而折叠、站外链接的计数
	// 几乎每次扫描都非零。报告 (Report.Summary.Diagnostics) 里只在退化的扫描或 VerboseJSON 时才带;
	// 网页版的历史记录一律用这里的完整版。
	Diagnostics *report.Diagnostics
	// PartialPoints 是有回显但探针未完整回显、判不准的注入点数。
	PartialPoints int64
	// GadgetReads 是脚本里挖到的"读了从没被赋值的属性、而它流向危险接收点"的位置。
	//
	// 只在这个主机确实能被原型链污染时才给出 —— 污染不了的话,
	// 这些位置就只是普通的默认值处理, 报出来是噪声。
	// 有污染的话它们就是从原语走到任意代码执行的那一环。
	GadgetReads map[string][]crawler.GadgetRead
	// BlockedHosts 是因持续拦截被放弃的主机。
	BlockedHosts []string
	// Outliers 是转义方式异常、值得人工过一眼的回显。
	Outliers []scanner.EscapeOutlier
	// Session 是登录凭据的实际状况。
	//
	// 凭据坏掉时"未发现漏洞"毫无意义 —— 扫的根本不是要扫的那片区域。
	Session scanner.SessionState
	// Gadgets 是页面所用前端库命中的已知可利用构造。
	//
	// 它回答的是字符探针答不上来的问题: 这个库这个版本有没有公开的打法。
	// 最值钱的是那些在站点做了净化之后依然成立的 —— 常规检查到那里就停了。
	Gadgets []scanner.MatchedGadget
	// MessageLeads 是不检查来源、又能落到危险接收点的 message 处理器。
	//
	// 它们不是发现, 是线索: 入口确实敞着, 但要打通往往得构造出处理器认得的
	// 消息结构, 通用探针发个字符串进不了那条分支。把入口列出来, 人接手才有的做。
	MessageLeads map[string][]crawler.MessageHandler
}

// Run 执行一次完整扫描。
//
// ctx 被取消时会尽快停下, 但仍然返回已经跑出来的结果而不是丢掉 ——
// 半小时的扫描成果不该因为按了一次 Ctrl+C 就全没。
func Run(ctx context.Context, cfg *config.Config, opts Options, sink Sink) (*Result, error) {
	started := time.Now()
	cli := httpx.New(cfg)
	opts.passiveRL = &passive.RateTally{}

	// ---- 登录凭据先验一次 ----
	//
	// 放在最前面, 是因为凭据坏掉的代价太大: 使用者以为自己在扫登录后的区域,
	// 实际扫的还是公开页面, 而公开页面早被几千个人扫过了。
	// 扫完几十分钟才发现凭据是过期的, 那一整轮都白费。
	sessionState := checkSession(ctx, cfg, cli, sink.Log)

	// ---- 浏览器 ----
	// 要在抓取之前就绪: 前端渲染的站点得靠它才爬得动。
	var ver scanner.Verifier
	var renderer crawler.Renderer
	var browser *verify.Browser
	if (cfg.VerifyExec || cfg.EnableDOM) && ctx.Err() == nil {
		sink.Log("Starting headless browser...")
		br, err := verify.NewBrowser(ctx, cfg)
		if err != nil {
			sink.Log("Warning: %v", err)
			sink.Log("      Browser verification will be skipped: confidence goes no higher than probable, DOM-based detection is unavailable.")
			sink.Log("      Sites that render client-side cannot be crawled either. Use --browser-path to set the browser path.")
		} else {
			browser = br
			br.Log = sink.Verbose // 浏览器回收之类的过程信息
			defer br.Close()
			ver = br
			if !opts.NoRender {
				renderer = browserRenderer{br}
			}
		}
	}
	_ = browser

	// ---- 爬虫 ----
	cw := crawler.New(cfg, cli)
	cw.Log = sink.Verbose
	cw.Progress = sink.CrawlProgress
	cw.Renderer = renderer
	cw.NoFingerprint = opts.NoFingerprint
	cw.MaxPassiveEndpoints = opts.PassiveMax
	// 可调上限必须在 Run 之前设好。全缺省时 SetCaps 什么都不改、不说话。
	if !opts.Caps.IsZero() {
		sink.Log("Advanced limits: %s", describeCaps(opts.Caps.Normalized()))
		for _, n := range cw.SetCaps(opts.Caps) {
			sink.Log("      Note: %s", n)
		}
	}

	hostsDropped := 0
	var droppedNames []string
	if len(opts.Wildcards) > 0 && ctx.Err() == nil {
		cw.MaxPagesPerHost = opts.PagesPerHost
		seedsBefore := len(cfg.SeedURLs)
		droppedNames = discoverHosts(ctx, cfg, opts, sink.Log)
		hostsDropped = len(droppedNames)
		protectDiscoveredHosts(cli, cfg, seedsBefore)
	}
	// 各道上限第一次撞顶时立刻提示, 不必等几个小时后的结尾汇总。
	//
	// 返回前要等监视协程真的退出: 只发信号不等的话, 它可能在 Run 返回、
	// 扫描已经收尾之后才说出最后一句, 那句话就落在"已完成"之后了。
	watchDone := make(chan struct{})
	crawlDone := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		watchCaps(ctx, watchDone, crawlDone, cfg, cw, cli, sink)
	}()
	defer func() {
		close(watchDone)
		<-watchExited
	}()
	// ---- 被动情报与抓取并行 ----
	//
	// 查历史归档要花两三分钟 (大站点上光 Wayback 就要分页取二十几次)。
	// 以前它阻塞在抓取之前, 使用者开局盯着一行"正在查询被动情报源"干等,
	// 一条进度都没有, 分不清是在干活还是卡死了。
	//
	// 现在两件事同时跑: 抓取立刻从起始目标开始, 归档回来的地址随后
	// 插进抓取队列。抓取队列空了但归档还没回来时, 抓取会等它一下,
	// 否则那些地址等于白查。
	var passiveDone chan struct{}
	if !opts.NoPassive && ctx.Err() == nil {
		passiveDone = make(chan struct{})
		cw.SetSeedGate(passiveDone)
		go func() {
			defer close(passiveDone)
			collectPassive(ctx, cfg, cw, opts, sink.Log)
		}()
	}

	sc := scanner.New(cfg, cli, ver)
	sc.Log = sink.Log
	sc.Verbose = sink.Verbose
	sc.Progress = sink.ScanProgress

	// 发现回调串行执行并统一编号。
	//
	// 检测是并发的, 结果登记顺序不固定。不串行的话编号会跳着走,
	// 落档文件里的顺序也和编号对不上, 事后很难核对。
	seq := newCounter()
	sc.OnFinding = func(fd *model.Finding, _ int) {
		sink.Finding(fd, seq.next())
	}

	// ---- 抓取与侦察并行 ----
	//
	// 抓一个大站点要几分钟到几十分钟。等全部抓完再开测, 这段时间里使用者
	// 一条结果都看不到, 中途按停更是什么都没留下。所以注入点一被发现就推给
	// 侦察协程, 两件事同时跑。
	//
	// 这不会加重目标的负担: 速率、请求预算和在途并发都由同一个 HTTP 客户端
	// 统一管着, 并行只是改变了配额在两个阶段之间的分配, 不改变总量。
	//
	// Confirm 模式不走这条路。那个模式会真的发攻击载荷, 让它和抓取交织在一起,
	// 出了问题很难判断是哪一步惹的, 收益也不值这个不确定性。
	streaming := !opts.Sequential && !opts.Confirm
	stream := startReconStream(ctx, cw, sc, streaming)
	if streaming {
		sink.Log("Crawling the site and running recon on found injection points (harmless probes only)...")
	} else {
		sink.Log("Crawling the site...")
	}

	// ---- 并行 DOM ----
	//
	// 默认关闭。开启且条件满足时, 抓取的同时就对已抓完的页面做 DOM 检测; 没来得及测的
	// 抓取之后补测 (见 scanner/domstream.go)。下面的 defer 保证无论从哪条路径返回,
	// 提前检测的协程都已停下, 才会去关浏览器 / 出报告。
	dom := startParallelDOM(ctx, opts, cfg, ver, browser, sc, cw, scanner.DOMStreamOptions{
		Pool:             cfg.BrowserPool,
		Concurrency:      cfg.Concurrency,
		CrawlUsesBrowser: renderer != nil,
		Feed:             cw.DOMFeedSince,
		Logf:             sink.Log,
		Verbosef:         sink.Verbose,
	}, sink)
	defer func() {
		if dom != nil {
			dom.Stop()
		}
	}()

	crawlErr := cw.Run(ctx)
	close(crawlDone)
	if dom != nil {
		dom.CrawlEnded() // 不等它: 提前检测在抓取结束后继续, 和反射型侦察的收尾同时进行
	}
	// 抓取器自己会在主循环结束后等归档门 (crawlLateSeeds), 层数用完了也一样;
	// 这里只是兜底: Run 因取消等原因提前返回时, 归档协程可能还在写统计数字,
	// 等它收尾, 免得后面用到的数字只是半截。
	if passiveDone != nil {
		<-passiveDone
	}
	stream.wait()
	if crawlErr != nil && ctx.Err() == nil {
		return nil, crawlErr
	}

	points := cw.Points()
	pages := cw.Pages()
	if techs := cw.Techs(); len(techs) > 0 {
		names := make([]string, 0, len(techs))
		for t := range techs {
			names = append(names, t)
		}
		sort.Strings(names)
		sink.Log("Detected technologies: %s", strings.Join(names, ", "))
	}
	sink.Log("Found %d pages, %d endpoints, %d injection points", len(pages), cw.Endpoints(), len(points))
	reportCaps(cfg, cw, hostsDropped, sink)
	reportFolds(cw, sink)
	diag := collectDiagnostics(cfg, cw)
	reportLedger(diag, len(pages), sink)

	// ---- 参数试探 ----
	//
	// 爬虫只能发现页面上写出来的参数。很多参数既不在链接里也不在表单里,
	// 只在前端脚本拼 URL 时出现过一次。把这些名字拿到已知端点上批量试一遍,
	// 有回显的才算数, 这样既补上覆盖面, 又不会凭空造出大量不存在的注入点。
	var fuzzExtra []*model.InjectionPoint
	if opts.ParamFuzz && ctx.Err() == nil {
		pool := scanner.ParamPool(cw.ScriptParams(), points, 120)
		eps := scanner.EndpointsForFuzz(pages, points)
		if len(pool) > 0 && len(eps) > 0 {
			sink.Log("Trying candidate parameters: %d names x %d endpoints...", len(pool), len(eps))
			if extra := sc.DiscoverParams(ctx, eps, pool); len(extra) > 0 {
				sink.Log("Parameter discovery found %d new reflected parameters", len(extra))
				fuzzExtra = extra
				points = append(points, extra...)
			}
		}
	}

	// ---- 反射型 ----
	if ctx.Err() == nil {
		switch {
		case opts.Confirm:
			sink.Log("")
			sink.Log("Verifying Reflected XSS (sends attack payloads)...")
			sc.Mode = scanner.ModeConfirm
			sc.ScanReflected(ctx, points)
		case streaming:
			// 抓取阶段发现的注入点已经边爬边测完了, 这里只补参数试探
			// 新造出来的那些 —— 它们是抓取结束之后才出现的。
			if len(fuzzExtra) > 0 {
				sink.Log("")
				sink.Log("Running recon on %d injection points found by parameter discovery...", len(fuzzExtra))
				sc.ScanRecon(ctx, fuzzExtra)
			}
		default:
			sink.Log("")
			sink.Log("Running recon on injection points, %d parameters (harmless probes only)...", len(points))
			sc.ScanRecon(ctx, points)
		}
	}

	// ---- 盲打投放 ----
	//
	// 盲打针对的是当场看不到结果的位置: 工单、后台日志、管理面板、邮件通知。
	// 数据在那些地方渲染时触发的是别人的浏览器, 扫描器永远看不到响应,
	// 只能靠外带回调确认。所以这一步不产出结论, 只把投放位置记清楚。
	var blindTable string
	if opts.BlindURL != "" && ctx.Err() == nil {
		sink.Log("")
		sink.Log("Planting Blind payloads (callback %s)...", opts.BlindURL)
		if plants := sc.ScanBlind(ctx, points, opts.BlindURL); len(plants) > 0 {
			blindTable = scanner.BlindTable(plants, opts.BlindURL)
			sink.Log("Planted %d payloads, lookup table saved. Callbacks may take minutes to days to arrive.", len(plants))
		} else {
			sink.Log("No places to plant payloads")
		}
	}

	// ---- 存储型 ----
	if cfg.EnableStored && ctx.Err() == nil {
		sink.Log("Testing for Stored XSS...")
		sc.ScanStored(ctx, points, pages)
	}

	// ---- 多参数组合 ----
	//
	// 放在逐参数侦察之后: 那一轮已经判定了每个参数单独能不能利用,
	// 这一轮只报"非组合不可"的, 避免和前面重复。
	if cfg.TestCombo && ctx.Err() == nil {
		sc.ScanMultiParam(ctx, points)
	}

	// ---- DOM 型 ----
	//
	// 并行 DOM 在这里叫停 (不论 ctx 是否已取消), 但不干等还在手头那一步上的协程;
	// 出报告之前一定会等它们全部退出 (见下面的 dom.Stop)。
	dom.Quiesce()

	domRan := false // DOM 阶段是否真的进入过; 覆盖留档里的"查询串探测被停掉"以此为前提
	if cfg.EnableDOM && ver != nil && ctx.Err() == nil {
		domRan = true
		targets := scanner.BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers())
		targets = capDOMTargets(targets, opts.DOMPageCap, sink)
		if dom == nil {
			sink.Log("Testing for DOM-based XSS on %d pages...", len(targets))
			sc.ScanDOM(ctx, targets)
		} else {
			scanDOMFinal(ctx, sc, dom, targets, sink)
		}
	}

	// 出报告之前, 提前检测的协程必须已经全部退出: 它们不能还在登记发现。
	dom.Stop()

	interrupted := ctx.Err() != nil
	if interrupted {
		sink.Log("")
		sink.Log("Scan interrupted. Results below cover the completed part.")
	}

	// ---- 报告 ----
	// 预算是否用尽要在所有阶段跑完之后再看, 所以覆盖情况在这里才汇总。
	sum := report.Summary{
		Requests:        cli.Sent(),
		Pages:           len(pages),
		Endpoints:       cw.Endpoints(),
		InjectionPoints: len(points),
		ReflectedPoints: sc.Stats.PointsReflect.Load(),
		ProtectedPoints: sc.Stats.PointsProtect.Load(),
		PayloadsSent:    sc.Stats.PayloadsSent.Load(),
		BrowserChecks:   sc.Stats.BrowserChecks.Load(),
		Blocked:         cli.Blocked() + sc.Stats.Blocked.Load(),
		Coverage:        collectCoverage(cfg, cw, cli, hostsDropped, droppedNames),
	}
	if diagnosticsWanted(diag, len(pages), opts.VerboseJSON) {
		sum.Diagnostics = diag
	}
	// 累计被拦而停掉 DOM 查询串探测、且这一轮确实因此被省掉的主机并进覆盖留档
	// (按主机, 不再是全局一刀切; DOM 阶段没跑就不并, 见 queryProbeCoverage)。
	sum.Coverage = queryProbeCoverage(sum.Coverage, domRan, sc)
	// 目标限速 (HTTP 429, 或带 Retry-After 的 503) 只读地并进来: 不改变任何请求, 偶发的几个 429 不写进留档。
	rlProbes, rlAux, rlScanHosts := sc.RateLimitStats()
	rlPages, rlPageHosts := cw.RateLimitedPages()
	rlIn := rateLimitInputs{
		HTTP: cli.RateStats(), Probes: rlProbes, Aux: rlAux, ScanHosts: rlScanHosts,
		PagesLimited: rlPages, PageHosts: rlPageHosts, PassiveLimited: opts.passiveRL.Count(), Pages: len(pages),
	}
	sum.Coverage = withRateLimit(sum.Coverage, rlIn)
	rep := report.Build(cfg.Targets, started, sc.Findings(), sum)
	rep.Techs = cw.Techs()

	// 被折叠掉的数据流模式单独交代一下, 免得使用者以为漏扫了。
	if folded := sc.DOMPatternSummary(); len(folded) > 0 {
		sink.Log("")
		sink.Log("These data flows repeat across many pages, only the first %d of each were kept:", 4)
		for _, k := range report.SortedKeys(folded) {
			sink.Log("  %-48s %d times", k, folded[k])
		}
	}

	reportBudget(cfg, cli, sink)
	reportRateLimit(sum.Coverage, rlIn, sink)

	return &Result{
		Report:        rep,
		PartialPoints: sc.Stats.PointsPartial.Load(),
		Outliers:      sc.EscapeOutliers(),
		Gadgets:       sc.Gadgets(),
		Session:       sessionState,
		MessageLeads:  riskyMessageHandlers(cw),
		GadgetReads:   reachableGadgetReads(cw, sc),
		BlockedHosts:  sc.BlockedHosts(),
		Pages:         pages,
		Points:        points,
		BlindTable:    blindTable,
		Interrupted:   interrupted,
		Diagnostics:   diag,
	}, nil
}

// reportBudget 在请求预算见底时说清楚。
//
// 预算耗尽是最隐蔽的一种"没扫到"。页数上限、深度上限都会明确报出来,
// 唯独预算用完之后是这样: 客户端对之后每一个请求都返回"预算已用尽",
// 抓取当成抓取失败记一笔, 侦察和 DOM 检测则什么都发现不了 ——
// 全程没有一句话提到预算, 最后报告照样写"未发现漏洞"。
//
// 这跟"被防护设备拦截"是同一类问题, 而那个早就单独报了。
// 原来 ErrBudgetExhausted 只在客户端里返回, Remaining 一个调用者都没有,
// 等于这道闸门是个哑巴闸门。
//
// 把页数上限调大之后这件事更要紧: 大多数站点会在撞到页数上限之前
// 先把预算耗光, 不说的话使用者只会看到"调了没用", 却不知道该调哪个。
func reportBudget(cfg *config.Config, cli *httpx.Client, sink Sink) {
	if cfg.MaxRequests <= 0 {
		return // 没设预算, 无从耗尽
	}
	left := cli.Remaining()
	if left > 0 {
		return
	}
	sink.Log("")
	sink.Log("Note: the request budget (--max-requests %d) ran out, the scan stopped partway.",
		cfg.MaxRequests)
	sink.Log("      After the budget ran out, later injection point recon and DOM tests could not send requests,")
	sink.Log("      so that part was not scanned at all. Do not read it as free of issues.")
	sink.Log("      This limit is usually hit before --max-pages. Raise it first for a fuller scan.")
}

// reportFolds 如实交代有意的折叠 (不是截断): 为了不把页数花在同一个模板的参数排列组合上,
// 分面导航和取值路由跳过了一些只有参数组合不同的地址。它们的参数照常检测, 所以说得很轻,
// 也不放进"被上限截断"那一段 —— 混在一起会让使用者去加大一个根本没卡住的上限。
func reportFolds(cw *crawler.Crawler, sink Sink) {
	facet, route := cw.FacetSkipped(), cw.RouteCollapsed()
	if facet == 0 && route == 0 {
		return
	}
	sink.Log("")
	if facet > 0 {
		sink.Log("Note: %d URLs in faceted navigation are only parameter combinations of pages already crawled. They were not crawled again, to avoid spending pages on one template (their parameters are still tested).", facet)
	}
	if route > 0 {
		sink.Log("Note: %d URLs in value routes (?page=/?mod=/?r= and similar) went over the per-path value quota and were folded, not crawled (their parameters are still tested).", route)
	}
}

// ledgerHostsShown / ledgerFoldsShown 是说明行里最多点名几个主机 / 几类折叠。
const (
	ledgerHostsShown = 5
	ledgerFoldsShown = 3
)

// reportLedger 把抓取账目说成几行"说明:" (不是截断, 不进 Any()): 发现的地址为什么没抓,
// 以及 (只在退化的扫描里) 抓取健康度。没有可说的就一行都不打。
//
// 和 reportFolds 一样, 这里只"说", 不改变任何抓或不抓的决定。
func reportLedger(d *report.Diagnostics, pages int, sink Sink) {
	if d == nil {
		return
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }

	if d.Fetch != nil && degenerateScan(d, pages) && (d.Fetch.Failures > 0 || pages <= 1 || d.NoUsablePage()) {
		s := fmt.Sprintf("Note: %d page fetches, %d got no response", d.Fetch.Attempts, d.Fetch.Failures)
		if len(d.Fetch.Errors) > 0 {
			var parts []string
			for _, e := range d.Fetch.Errors {
				parts = append(parts, fmt.Sprintf("%s %d", failClassName(e.Class), e.Count))
			}
			s += ": " + strings.Join(parts, ", ")
		}
		s += "."
		lines = append(lines, s)
		if len(d.Fetch.Status) > 0 {
			var parts []string
			for _, st := range d.Fetch.Status {
				parts = append(parts, fmt.Sprintf("%s %d", st.Bucket, st.Count))
			}
			add("Note: fetches with a response, by status: %s.", strings.Join(parts, ", "))
		}
	}
	if c := d.Crawl; c != nil {
		if c.SigFolded > 0 {
			s := fmt.Sprintf("Note: same-template folding: %d URLs belong to endpoint shapes that already had %d instances crawled (%d shapes), not crawled again (parameters in their URLs are still tested)",
				c.SigFolded, crawler.MaxPagesPerEndpoint, c.SigFamilies)
			if c.FoldOverflow > 0 {
				// 形状表满了: "共几类"和榜单只覆盖表里的那部分, 总数 (上面的地址数) 不丢。
				s += fmt.Sprintf("; the shape table is full, %d more folds could not be grouped, so the shape count and top list are lower bounds", c.FoldOverflow)
			}
			var tops []string
			for i, f := range c.TopFolds {
				if i >= ledgerFoldsShown {
					break
				}
				tops = append(tops, fmt.Sprintf("%s %d, e.g. %s", f.Shape, f.Count, f.Example))
			}
			if len(tops) > 0 {
				s += ". Most common: " + strings.Join(tops, "; ")
			}
			lines = append(lines, s+".")
		}
		if c.OutOfScope > 0 {
			var hs []string
			for i, h := range c.TopHosts {
				if i >= ledgerHostsShown {
					break
				}
				hs = append(hs, fmt.Sprintf("%s (%d)", h.Host, h.Count))
			}
			add("Note: the site links to %d URLs outside the authorized scope, not visited. Top hosts: %s.", c.OutOfScope, strings.Join(hs, ", "))
			if len(c.SiblingHosts) > 0 {
				var sh []string
				for i, h := range c.SiblingHosts {
					if i >= ledgerHostsShown {
						break
					}
					sh = append(sh, fmt.Sprintf("%s (%d)", h.Host, h.Count))
				}
				add("      Sibling hosts under the same domain as the target: %s.", strings.Join(sh, ", "))
				add("      If they are also in the authorized scope, add --scope \"*.<domain>\" or list the hosts to scan them too (this is only a hint, the scope is not widened automatically).")
			}
		}
		if c.Excluded > 0 {
			add("Note: %d URLs have an in-scope host but were blocked by --exclude / --include rules, not visited.", c.Excluded)
		}
		if c.Dangerous > 0 {
			var ex []string
			for i, s := range c.DangerSamples {
				if i >= ledgerFoldsShown {
					break
				}
				ex = append(ex, fmt.Sprintf("%s [%s]", s.URL, s.Keyword))
			}
			add("Note: %d URLs matched a destructive keyword (logout, delete and similar), not visited per the read-only rule, e.g.: %s.", c.Dangerous, strings.Join(ex, "; "))
		}
		if c.ReadOnlySkipped > 0 {
			ex := c.ReadOnlySamples
			if len(ex) > ledgerFoldsShown {
				ex = ex[:ledgerFoldsShown]
			}
			add("Note: %d write requests (POST forms, JSON APIs) were not tested per the read-only rule, e.g.: %s. Add --test-post to test them (submits data to the target).", c.ReadOnlySkipped, strings.Join(ex, "; "))
		}
		if c.LeftoverAtStop > 0 || c.LeftoverSeeds > 0 {
			add("Note: when the scan was interrupted, %d found URLs were still queued and not crawled (plus %d late seeds not processed).", c.LeftoverAtStop, c.LeftoverSeeds)
		}
	}
	if r := d.Render; r != nil {
		if r.Rendered > 0 {
			add("Note: the browser rendered %d pages (%d failed, %d timed out); while rendering, the browser itself sent %d requests, which bypass the rate limit and do not count toward --max-requests.",
				r.Rendered, r.Failed, r.Timeouts, r.BrowserRequests)
		}
		if r.StubRenders > 0 {
			add("Note: %d 3xx pages redirecting off-site were sent to the browser to render, and the browser follows them off-site.", r.StubRenders)
		}
	}
	if len(lines) == 0 {
		return
	}
	sink.Log("")
	for _, l := range lines {
		sink.Log("%s", l)
	}
}

// failClassName 是失败原因类别在说明行里的叫法。
func failClassName(class string) string {
	switch class {
	case report.ErrClassDNS:
		return "DNS lookup failed"
	case report.ErrClassRefused:
		return "connection refused"
	case report.ErrClassReset:
		return "connection reset"
	case report.ErrClassTimeout:
		return "timeout"
	case report.ErrClassTLS:
		return "TLS handshake failed"
	case report.ErrClassBudget:
		return "budget exhausted"
	}
	return "other error"
}

// reportCaps 在上限真的把抓取截断时说明情况。
//
// 不说的话, 结尾那句"未发现漏洞"会被理解成"这个站点是干净的",
// 而实际情况是扫描器只看了其中一部分。使用者得知道该不该加大上限重跑。
func reportCaps(cfg *config.Config, cw *crawler.Crawler, hostsDropped int, sink Sink) {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, ppLimit := cw.PassiveCapped()
	_, jsQuota, jsUnread, jsLimit := cw.ScriptBudget()
	_, deepOver, deepLimit, deepShare := cw.DeepBudget()
	lateCapped := cw.LateSeedsCapped()
	wk := cw.WellKnownStats()
	wkDropped := wellKnownDropped(wk)
	adv := cw.CapAdvice() // 可调上限撞顶的分账; 没撞顶时为 nil
	if byPages == 0 && byDepth == 0 && hostDropped == 0 && hostsDropped == 0 &&
		ppDropped == 0 && jsQuota == 0 && jsUnread == 0 && deepOver == 0 &&
		lateCapped == 0 && wkDropped == 0 && wk.UnreadSitemaps == 0 {
		return
	}
	sink.Log("")
	// 抬头要跟实际发生的事对上。只有脚本抓失败的时候, 并没有任何上限起作用,
	// 说"被上限截断"会把人引去加大上限 —— 那个旋钮根本没卡住。
	capped := byPages > 0 || byDepth > 0 || hostDropped > 0 || hostsDropped > 0 ||
		ppDropped > 0 || jsQuota > 0 || deepOver > 0 || lateCapped > 0 ||
		wkDropped > 0 || wk.UnreadSitemaps > 0
	if capped {
		sink.Log("Note: this crawl was cut off by a limit, results cover only the crawled part.")
	} else {
		sink.Log("Note: some content could not be fetched, results cover only the crawled part.")
	}
	if byPages > 0 {
		sink.Log("      %d found URLs were not crawled because of the page limit (max pages / --max-pages %d).", byPages, cfg.MaxPages)
	}
	if byDepth > 0 {
		sink.Log("      %d URLs were not expanded because of the depth limit (crawl depth / --depth %d).", byDepth, cfg.MaxDepth)
	}
	if hostDropped > 0 {
		// 单主机页数上限跟全局页数上限是两道闸门: 调大后者对它没有作用,
		// 不分开说, 使用者会照着上一条去加大"最多页数", 然后发现毫无变化。
		sink.Log("      %d URLs were not crawled because of the per-host page limit (pages per host / --pages-per-host %d), mostly on: %s.",
			hostDropped, cw.MaxPagesPerHost, hostCapNames(hostCaps))
		sink.Log("      This is separate from \"max pages\". Raising \"max pages\" has no effect on it.")
	}
	if hostsDropped > 0 {
		sink.Log("      After wildcard expansion, %d scannable hosts were skipped entirely because of the host limit (--max-hosts).", hostsDropped)
		sink.Log("      The host discovery log names them, and so does coverage.hosts_dropped_names in the report.")
	}
	if ppDropped > 0 {
		// 这道上限和上面两道不一样: 被丢掉的端点是整个不存在的,
		// 参数也不会登记成注入点, 等于那部分资产从没进过视野。
		sink.Log("      %d more distinct endpoints from web archives were dropped entirely because of the quota (--passive-endpoints %d).",
			ppDropped, ppLimit)
		sink.Log("      This one matters more than the two above: dropped endpoints do not even register injection points,")
		sink.Log("      so those assets were never seen in this scan. Old APIs in the archives that no page")
		sink.Log("      links to are often where findings are.")
		sink.Log("      The quota is derived from --max-requests. Raise it to adopt more, or set")
		sink.Log("      --passive-endpoints directly.")
	}
	// 脚本没读到跟页面没抓到不是一回事。一个打包产物里能挖出几十个端点、
	// 上百个参数名, 还带着 source map 和惰性分包这两条向下的路 ——
	// 少读一个脚本, 丢的是一整片视野, 而不是一个地址。
	//
	// 两种原因分开说: 撞配额该去加预算, 抓不下来是那个文件够不着,
	// 合成一句就会把人引去调一个根本没卡住的旋钮。
	if jsQuota > 0 {
		sink.Log("      %d more on-site scripts were not read because of the quota (limit %d).", jsQuota, jsLimit)
		sink.Log("      Scripts are where most endpoints hide, so each unread script can hide many of them;")
		sink.Log("      raising --max-requests also raises this quota.")
	}
	if jsUnread > 0 {
		sink.Log("      %d more on-site scripts could not be read after retries (timeout, blocked or too large).", jsUnread)
		sink.Log("      This is not a quota issue, a bigger budget does not help; endpoints in them were not seen in this scan.")
	}
	// 惰性分包和 source map 走的是另一道配额, 跟上面的入口脚本配额不是一回事:
	// 入口脚本读到了, 它引用的分包却可能没轮到 —— 路由表和接口调用多半在分包里。
	if deepOver > 0 {
		sink.Log("      %d more lazy chunks or source maps were not fetched because of the deep-fetch quota (%d global, at most %d per host).",
			deepOver, deepLimit, deepShare)
		sink.Log("      This number is an upper bound: it may include candidate URLs that do not exist. Routes and APIs in chunks not fetched were not seen in this scan;")
		// 自动推算的全局配额取预算的千分之二 (30~300), 每主机份额默认 30; 两者现在都能用选项调大。
		sink.Log("      the automatic global quota is 0.2%% of the request budget (--max-requests) (30 to 300), the per-host share defaults to %d; both can be raised with the options below.", crawler.DefaultDeepPerHost)
		if adv != nil {
			for _, l := range deepAdviceLines(adv.Deep) {
				sink.Log("%s", l)
			}
		}
	}
	// 归档种子有两拨: 抓取期间到的排进队列, 抓取主体结束之后才到的单独有一份页数预算
	// (最多页数的四分之一)。后一拨被挡下的这里点名, 免得以为归档地址都抓过了。
	if lateCapped > 0 {
		sink.Log("      Of the web archive seeds that arrived after the main crawl, %d were not crawled because of the late-seed page budget (a quarter of max pages) or pages per host.", lateCapped)
	}
	// robots.txt 和 sitemap 是站点亲口列出的入口, 采纳有上限 (500, 按形状轮转选取)。
	if wkDropped > 0 || wk.UnreadSitemaps > 0 {
		targetDropped := wk.PoolDropped
		if wk.Candidates > wk.Adopted {
			targetDropped += wk.Candidates - wk.Adopted
		}
		if targetDropped > 0 {
			entryCap := crawler.DefaultSitemapEntries
			if adv != nil && adv.Sitemap != nil {
				entryCap = adv.Sitemap.Cap
			}
			sink.Log("      About %d more entries in the target's robots.txt / sitemap were not adopted (limit %d, picked round-robin by shape).", targetDropped, entryCap)
			if adv != nil {
				if l := sitemapAdviceLine(adv.Sitemap); l != "" {
					sink.Log("%s", l)
				}
			}
		}
		if hostEntriesDropped := wk.HostCands - wk.HostSeeds; hostEntriesDropped > 0 {
			perHost, total := crawler.DefaultHostEntries, crawler.DefaultHostEntriesTotal
			if wk.HostQuota > 0 {
				perHost, total = wk.HostQuota, wk.HostTotalCap
			}
			sink.Log("      About %d more entries in the robots.txt / sitemap of wildcard-discovered hosts were not adopted (at most %d per host, at most %d in total, the total also shrinks with the request budget).", hostEntriesDropped, perHost, total)
			if adv != nil {
				for _, l := range hostAdviceLines(adv.HostEntries) {
					sink.Log("%s", l)
				}
			}
		}
		if wk.UnreadSitemaps > 0 {
			sink.Log("      %d child sitemaps in sitemap indexes were not read because of the read limit.", wk.UnreadSitemaps)
		}
	}
	if byPages > 0 || byDepth > 0 || hostDropped > 0 || lateCapped > 0 {
		sink.Log("      Parameters of URLs not crawled because of page or depth limits are still registered as injection points and tested.")
	}
	if capped {
		sink.Log("      For a full scan, raise the matching limit and run again, and mind the overall --max-requests %d limit.", cfg.MaxRequests)
	}
}

// capDOMTargets 按调用方给的上限截断 DOM 检测目标, 上限 <= 0 时原样返回。
//
// 为什么需要这道闸门: 这一轮的规模是按"页面 + 带参端点"算出来的, 实测一个
// 门户站能到三千六百多个目标, 而每个目标都要用浏览器打开并跑完污点追踪 ——
// 那是几个小时。没有上限的话, 命令行和界面上都只能整轮等下去。
//
// 截断是有代价的, 所以要如实报出来: 被截掉的那部分这次算没覆盖到,
// 不能让人以为"没报就是没问题"。
func capDOMTargets(targets []scanner.DOMTarget, cap int, sink Sink) []scanner.DOMTarget {
	if cap <= 0 || len(targets) <= cap {
		return targets
	}
	sink.Log("Note: there were %d DOM test targets, only the first %d were tested because of the configured limit.", len(targets), cap)
	sink.Log("      The other %d were not tested. They have no result, which does not mean they are free of issues.", len(targets)-cap)
	sink.Log("      For a full scan, raise the DOM page limit (--dom-max-pages on the command line, the option of the same name in the UI).")
	return targets[:cap]
}

// protectDiscoveredHosts 把 discoverHosts 追加进 cfg.SeedURLs 的主机 (下标 from 起) 登记成扫描目标自己的主机。
// 客户端在 New 时只登记了当时的种子, 探活出来的通配符主机是之后才追加的, 不补登记就享受不到
// "永不进域名不存在记忆"的保护。
func protectDiscoveredHosts(cli *httpx.Client, cfg *config.Config, from int) {
	if from >= 0 && from < len(cfg.SeedURLs) {
		cli.MarkAuthoritative(cfg.SeedURLs[from:]...)
	}
}

// reachableGadgetReads 只保留"这个主机确实能被原型链污染"的那些页面。
//
// 这道条件是必须的。脚本里"读一个没设过的键"本身很常见 —— 那就是默认值处理;
// 只有在原型能被污染的前提下, 那个位置才变成攻击者可控的入口。
// 不加条件就会对每个站点吐出一堆无法利用的位置, 而噪声会把真的那条埋掉。
//
// 实测 post.ch: 一兆的打包产物里只有两处命中, 其中
// new Function(settings.variable...) 正是当时手工挖了几小时才找到、
// 并且实际打通了任意代码执行的那一环。
func reachableGadgetReads(cw *crawler.Crawler, sc *scanner.Scanner) map[string][]crawler.GadgetRead {
	all := cw.GadgetReads()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.GadgetRead{}
	for page, gs := range all {
		if !sc.PageHostPolluted(page) {
			continue
		}
		out[page] = gs
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// riskyMessageHandlers 挑出值得人工看的 message 处理器。
//
// 只留"不检查来源 + 有危险接收点"的。检查了来源的外站发不进去,
// 没有接收点的打通了也没用 —— 两类都报出来只是噪声。
func riskyMessageHandlers(cw *crawler.Crawler) map[string][]crawler.MessageHandler {
	all := cw.MessageHandlers()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.MessageHandler{}
	for page, hs := range all {
		var keep []crawler.MessageHandler
		for _, h := range hs {
			if h.Risky() {
				keep = append(keep, h)
			}
		}
		if len(keep) > 0 {
			out[page] = keep
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// checkSession 在扫描开始前验一次登录凭据。
//
// 做法是同一个地址取两次: 一次带凭据, 一次不带。凭据真的生效时,
// 两次拿到的页面在"登录态特征"上必然不同 —— 带凭据的有登出链接,
// 不带的有登录表单。没有区别就说明凭据没起作用。
//
// 只比登录态特征, 不比长度或内容哈希: 页面上随处可见时间戳、随机 id、
// 广告位, 两次取回本来就不会一模一样, 按内容比会一直误报。
func checkSession(ctx context.Context, cfg *config.Config, cli *httpx.Client, logf func(string, ...any)) scanner.SessionState {
	if strings.TrimSpace(cfg.Cookies) == "" || len(cfg.Targets) == 0 || ctx.Err() != nil {
		return scanner.SessionNone
	}
	target := cfg.Targets[0]

	// 限速的错误页上看不出登录态, 拿它去比对只会得出「凭据没生效」的假结论: 当作取不到, 不下结论。
	// 只改结论, 不改请求: 两次请求照旧都发 (第一次限速也不跳过第二次), 判断放在两次都回来之后。
	limited := false
	noteLimited := func(r *httpx.Response) {
		if r != nil && r.RateLimited && !limited {
			limited = true
			logf("Cannot verify the login credentials: the target is rate limiting (HTTP %d), the fetched page is not the real page. Whether the credentials work is unknown, which does not mean they work.", r.Status)
		}
	}

	withCred, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
	if err != nil || withCred == nil || !withCred.IsHTML() {
		noteLimited(withCred)
		return scanner.SessionNone // 取不到就不下结论, 别凭空吓人
	}
	noteLimited(withCred)

	// 同一个地址再取一次, 这次不带会话。
	//
	// 配置里的 Cookie 是"头为空时才填"的, 所以这里预先放一个不含任何会话的
	// 占位值, 填充就会跳过。这样走的还是同一个客户端 ——
	// 速率、预算、作用域闸门全都照旧生效, 不会绕开任何一道。
	anon := &model.Request{Method: http.MethodGet, URL: target, Headers: http.Header{}}
	anon.Headers.Set("Cookie", "rscan=0")
	without, err := cli.Do(ctx, anon)
	if err != nil || without == nil || !without.IsHTML() {
		noteLimited(without)
		return scanner.SessionNone
	}
	noteLimited(without)
	if limited {
		return scanner.SessionNone
	}

	st := scanner.ClassifySession(withCred.Text(), without.Text())
	if w := scanner.SessionWarning(st); w != "" {
		logf("%s", w)
		logf("")
	} else if st == scanner.SessionActive {
		logf("Login credentials work, this scan covers the logged-in area.")
		logf("")
	}
	return st
}
