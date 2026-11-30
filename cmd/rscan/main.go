// 命令 rscan 是一个默认不打攻击载荷的 XSS 扫描器。
package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

type flags struct {
	scope       []string
	exclude     []string
	include     []string
	depth       int
	maxPages    int
	maxRequests int
	concurrency int
	rate        float64
	timeout     time.Duration
	headers     []string
	cookie      string
	userAgent   string
	urlFile     string
	skipParams  []string

	noBrowser     bool
	browserPath   string
	browserPool   int
	stored        bool
	noPath        bool
	testPost      bool
	noCombo       bool
	sequential    bool
	parallelDOM   bool
	noDOM         bool
	paramFuzz     bool
	confirm       bool
	noFingerprint bool
	noPassive     bool
	noRender      bool
	noLive        bool
	outDir        string
	maxHosts      int
	pagesPerHost  int
	allowPrivate  bool
	blindURL      string
	// wildcards 保存命令行里给出的通配符域名, 由 buildConfig 填入。
	wildcards   []string
	passiveSubs bool
	passiveMax  int
	noHeaders   bool

	// 五个可调的固定上限 (高级选项), 0 = 默认; 说明见 crawler/capopts.go。
	deepFetches      int
	deepPerHost      int
	sitemapEntries   int
	hostEntries      int
	hostEntriesTotal int

	outJSON string
	outHTML string
	failOn  string
	verbose bool
	quiet   bool

	// verboseJSON 为真时 JSON 报告里总带 diagnostics (抓取账目); 否则只在退化的扫描里带。
	verboseJSON bool
}

// memLimitInEffect 是本次实际生效的内存软上限, 0 表示不限。
// 供子命令在启动信息里如实告知使用者。
var memLimitInEffect int64

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var f flags
	var memLimit string

	cmd := &cobra.Command{
		Use:   "rscan [flags] <target URL or *.domain>...",
		Short: "XSS scanner that sends only harmless probes by default",
		Long: "rscan is an XSS scanner for reflected and DOM-based XSS.\n" +
			"By default it sends only harmless probes: one request shows in which syntax context a parameter is reflected and which special characters survive.\n" +
			"From that it decides whether the point is injectable and suggests payloads, but does not send them. Attack payloads are left to a human,\n" +
			"so the scan does not reveal itself to a WAF and does not waste the chance to craft a bypass by hand.\n" +
			"Add --confirm to have execution verified automatically.\n\n" +
			"A target can be a URL or a wildcard such as *.example.com. A wildcard first collects subdomains from certificate transparency\n" +
			"and passive DNS, probes which are alive, groups them by content, and then scans them one by one.",
		// 给了地址清单就不必再重复写一遍目标: 清单本身已经说清了要扫什么。
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && f.urlFile == "" {
				return errors.New("give a scan target, or a URL list with --url-file")
			}
			return nil
		},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args, &f)
		},
	}

	fs := cmd.Flags()
	fs.StringSliceVarP(&f.scope, "scope", "s", nil, "additional host that may be contacted, *.example.com wildcards allowed, repeatable")
	fs.StringSliceVar(&f.exclude, "exclude", nil, "skip URLs matching this regex, repeatable")
	fs.StringSliceVar(&f.include, "include", nil, "scan only URLs matching this regex, repeatable")
	fs.IntVarP(&f.depth, "depth", "d", 3, "crawl depth")
	fs.IntVar(&f.maxPages, "max-pages", config.DefaultMaxPages, "maximum number of pages to crawl. Coverage is usually limited by --max-requests instead")
	fs.IntVar(&f.maxRequests, "max-requests", config.DefaultMaxRequests,
		"global request budget. The main coverage limit; the web archives endpoint quota and the script quota are derived from it")
	fs.IntVarP(&f.concurrency, "concurrency", "c", 10,
		"concurrency. With rendering on it also sets how many pages render at once; the main throughput setting of the crawl")
	fs.Float64Var(&f.rate, "rate", 20, "maximum requests per second, 0 means no limit")
	fs.DurationVar(&f.timeout, "timeout", 15*time.Second, "timeout per request")
	fs.StringArrayVarP(&f.headers, "header", "H", nil, "extra request header such as \"Authorization: Bearer xxx\", repeatable")
	fs.StringVar(&f.cookie, "cookie", "", "Cookie header, for scanning pages that need a login")
	fs.StringVar(&f.userAgent, "user-agent", "", "custom User-Agent")
	fs.StringVar(&f.urlFile, "url-file", "", "read known URLs from a file, one per line, merged with the crawl results")
	fs.StringSliceVar(&f.skipParams, "skip-param", nil, "parameter name not to inject into, repeatable")

	fs.BoolVar(&f.noBrowser, "no-browser", false, "never start a headless browser; this also disables DOM-based checks and lowers confidence to probable")
	fs.StringVar(&f.browserPath, "browser-path", "", "path to the Chrome or Edge executable")
	fs.IntVar(&f.browserPool, "browser-tabs", 4,
		"number of concurrent headless browser tabs. With rendering on, keep it at least --concurrency or it becomes the bottleneck")
	fs.BoolVar(&f.stored, "stored", false, "also run stored XSS checks (off by default: writes data to the target)")
	fs.BoolVar(&f.noPath, "no-path", false, "do not treat URL path segments as injection points")
	fs.BoolVar(&f.noCombo, "no-combo", false, "skip multi-parameter combination checks")
	fs.BoolVar(&f.sequential, "sequential", false, "start checks only after the crawl has finished, not in parallel")
	fs.BoolVar(&f.parallelDOM, "parallel-dom", false,
		"run DOM checks during the crawl for earlier results; the rest are checked afterwards. Aims for default coverage, but state-dependent pages may differ slightly; crawl may be slower, ~0-3% more browser visits. "+
			"No effect with --sequential/--confirm/--no-dom/--no-browser")
	fs.BoolVar(&f.noDOM, "no-dom", false, "disable DOM-based checks")
	fs.BoolVar(&f.noFingerprint, "no-fingerprint", false, "disable fingerprinting and known-endpoint probing")
	fs.BoolVar(&f.noRender, "no-render", false,
		"do not render pages in the browser while crawling. About three times faster, but misses much on client-side rendered sites; DOM checks are not affected")
	fs.BoolVar(&f.noPassive, "no-passive", false,
		"disable passive sources. By default web archives (Wayback, Common Crawl, OTX, URLScan) are queried for the target's historical URLs")
	fs.IntVar(&f.passiveMax, "passive-endpoints", 0,
		"maximum number of endpoints taken from web archives; 0 derives it from --max-requests")
	fs.BoolVar(&f.passiveSubs, "passive-subdomains", false,
		"also collect subdomains from certificate transparency and passive DNS. Found subdomains are scanned only if they are in scope")
	fs.BoolVar(&f.paramFuzz, "param-fuzz", false, "try candidate parameter names on known endpoints; sends many requests and easily triggers a WAF")
	fs.StringVar(&f.blindURL, "blind-url", "",
		"blind XSS callback URL, e.g. https://xxx.oast.me. When set, payloads with unique IDs are planted in writable parameters "+
			"and a table mapping IDs to injection points is printed. This step really sends attack payloads")
	fs.BoolVar(&f.confirm, "confirm", false,
		"after recon, also send attack payloads and verify execution in the browser. Reveals the scanner; use only on your own systems")
	fs.BoolVar(&f.noHeaders, "no-headers", false,
		"do not use request headers such as Referer and User-Agent as injection points")
	fs.BoolVar(&f.testPost, "test-post", false,
		"also test write requests such as POST forms and JSON APIs (off by default: the probes are harmless, but the forms are really submitted)")

	fs.IntVar(&f.maxHosts, "max-hosts", 40, "maximum number of hosts in a wildcard scan, in order of discovery")
	fs.IntVar(&f.pagesPerHost, "pages-per-host", 40, "maximum pages per host in a wildcard scan, 0 means no limit")
	// 覆盖面板指给使用者的旋钮: 以前这几个数字是写死的。缺省 (0) 与以前一字不差;
	// 每个名额都是一次真实请求加内存, 所以都有上限, 实际生效值还被请求预算 / 页数压着。
	fs.IntVar(&f.deepFetches, "deep-fetches", 0,
		fmt.Sprintf("global quota for deep fetches (lazy chunks and source maps); 0 derives it from --max-requests (0.2%%, 30-300). Maximum %d, and no more than a tenth of the request budget. Each unit costs one request plus one script body in memory", crawler.MaxDeepFetchesOpt))
	fs.IntVar(&f.deepPerHost, "deep-per-host", 0,
		fmt.Sprintf("deep fetch quota per host; 0 means the default %d. Maximum %d. Still limited by --deep-fetches", crawler.DefaultDeepPerHost, crawler.MaxDeepPerHostOpt))
	fs.IntVar(&f.sitemapEntries, "sitemap-entries", 0,
		fmt.Sprintf("maximum entries taken from the target's robots.txt / sitemap (extra ones are picked round-robin by URL shape); 0 means the default %d. Maximum %d, and no more than half of --max-pages or a twentieth of --max-requests. Each entry is a page queued at the first level", crawler.DefaultSitemapEntries, crawler.MaxSitemapEntriesOpt))
	fs.IntVar(&f.hostEntries, "host-entries", 0,
		fmt.Sprintf("maximum robots/sitemap entries per discovered host in a wildcard scan; 0 means the default %d. Maximum %d, and no more than half of --pages-per-host", crawler.DefaultHostEntries, crawler.MaxHostEntriesOpt))
	fs.IntVar(&f.hostEntriesTotal, "host-entries-total", 0,
		fmt.Sprintf("maximum robots/sitemap entries across all discovered hosts in a wildcard scan; 0 means the default %d (still scaled down by the request budget). Maximum %d, and when raised no more than a fiftieth of the request budget", crawler.DefaultHostEntriesTotal, crawler.MaxHostEntriesTotalOpt))
	fs.BoolVar(&f.allowPrivate, "allow-private", false,
		"allow scanning hosts that resolve to private addresses. Needed when scanning inside a corporate network")
	fs.StringVar(&f.outDir, "out-dir", ".", "output directory for the live result files")
	fs.BoolVar(&f.noLive, "no-live", false, "disable live result files. By default every finding is written to disk immediately")
	fs.StringVar(&f.outJSON, "json", "", "output path for the JSON report")
	fs.StringVar(&f.outHTML, "html", "", "output path for the HTML report")
	fs.BoolVar(&f.verboseJSON, "verbose-json", false,
		"always include diagnostics in the JSON report (where the entry landed, crawl health, why discovered URLs were not crawled, render stats); by default they are included only when at most 1 page was crawled, at least 10% of fetches failed, or no crawled response was a normal page (all off-site redirects / blocked / failed)")
	fs.StringVar(&f.failOn, "fail-on", "", "exit non-zero if a finding at this severity or above is found: critical/high/medium/low")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "verbose output")
	fs.BoolVarP(&f.quiet, "quiet", "q", false, "do not print progress; results are still written to stdout")

	// 内存软上限对所有子命令生效。服务模式尤其需要: 它一开就是几天不关,
	// 没有上限的话每跑一轮扫描进程就胖一圈, 最后拖垮的是整台机器。
	cmd.PersistentFlags().StringVar(&memLimit, "mem-limit", "",
		"soft memory limit for the process, e.g. 8GiB / 512m, 0 means no limit. Default 8GiB; can also be set with the GOMEMLIMIT environment variable")
	cmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		n, err := applyMemLimit(memLimit)
		if err != nil {
			return err
		}
		memLimitInEffect = n
		watchMemLimit(n)
		return nil
	}

	cmd.AddCommand(newServeCmd())
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Show the version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("rscan v%s\n", report.Version)
		},
	})
	return cmd
}

// capOptions 把五个可调上限的命令行取值收成一个结构 (校验与引擎共用)。
func (f *flags) capOptions() crawler.CapOptions {
	return crawler.CapOptions{
		DeepFetches:      f.deepFetches,
		DeepPerHost:      f.deepPerHost,
		SitemapEntries:   f.sitemapEntries,
		HostEntries:      f.hostEntries,
		HostEntriesTotal: f.hostEntriesTotal,
	}
}

// buildConfig 把命令行参数翻译成扫描配置。
func buildConfig(args []string, f *flags) (*config.Config, error) {
	// 可调上限先校验: 负数和超过最大值的取值当场报错, 不要等扫了一半才发现没生效。
	if err := f.capOptions().Validate(); err != nil {
		return nil, err
	}
	cfg := config.Default()

	// 通配符目标要单独拆出来: https://*.example.com 不是合法 URL,
	// 它表达的是"这个域名下的所有主机", 具体有哪些要先去发现。
	var plain []string
	for _, a := range args {
		if crawler.IsWildcard(a) {
			d := crawler.WildcardDomain(a)
			if d == "" {
				return nil, fmt.Errorf("invalid wildcard target %q, expected the form *.example.com", a)
			}
			f.wildcards = append(f.wildcards, d)
			cfg.AllowHosts = append(cfg.AllowHosts, "*."+d, d)
			// 主域作为引导目标, 作用域校验和起始抓取都需要一个具体地址
			plain = append(plain, "https://"+d+"/")
			continue
		}
		plain = append(plain, a)
	}
	cfg.Targets = normalizeTargets(plain)
	// 用追加而不是赋值: 通配符目标在上面已经往 AllowHosts 里写过主域了。
	// 作用域判定本身不依赖这两条 (AllowSubdoms 恒为真, 目标主域已经盖住子域),
	// 但 passiveURLScope 要靠它们才知道这次查归档可以查多宽。
	cfg.AllowHosts = append(cfg.AllowHosts, f.scope...)
	cfg.ExcludeRe = f.exclude
	cfg.IncludeRe = f.include
	cfg.MaxDepth = f.depth
	cfg.MaxPages = f.maxPages
	cfg.MaxRequests = f.maxRequests
	cfg.Concurrency = f.concurrency
	cfg.RateLimit = f.rate
	cfg.Timeout = f.timeout
	cfg.Cookies = f.cookie
	cfg.TestHeaders = !f.noHeaders
	// --stored has to submit forms to plant its seeds, so it implies --test-post.
	cfg.ReadOnly = !f.testPost && !f.stored
	cfg.EnableStored = f.stored
	cfg.TestPath = !f.noPath
	cfg.TestCombo = !f.noCombo
	cfg.VerifyExec = !f.noBrowser
	// DOM 型检测完全依赖无头浏览器: 服务端响应里看不到这类漏洞。
	// --no-browser 必须把它一并关掉, 否则浏览器照样会被启起来,
	// 结果置信度也会被标成 confirmed, 与用户的预期不符。
	cfg.EnableDOM = !f.noDOM && !f.noBrowser
	cfg.BrowserPath = f.browserPath
	cfg.BrowserPool = f.browserPool
	cfg.OutJSON = f.outJSON
	cfg.OutHTML = f.outHTML
	cfg.Verbose = f.verbose

	if f.userAgent != "" {
		cfg.UserAgent = f.userAgent
	}
	for _, h := range f.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("request header must have the form \"Name: value\", got %q", h)
		}
		cfg.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	cfg.SkipParams = append(cfg.SkipParams, f.skipParams...)

	if f.urlFile != "" {
		seeds, err := readURLFile(f.urlFile)
		if err != nil {
			return nil, err
		}
		cfg.SeedURLs = seeds
		if len(cfg.Targets) == 0 {
			cfg.Targets = targetsFromSeeds(seeds)
			if len(cfg.Targets) == 0 {
				return nil, fmt.Errorf("no usable URLs in %s", f.urlFile)
			}
		}
	}

	if err := cfg.Compile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// targetsFromSeeds 从地址清单里取出每个不同主机的根地址, 用作扫描目标。
// 目标决定作用域, 所以清单里出现过的主机都要算进去, 否则自己喂进去的地址
// 反而会被作用域挡在门外。
func targetsFromSeeds(seeds []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range seeds {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			continue
		}
		root := u.Scheme + "://" + u.Host + "/"
		if seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	return out
}

// normalizeTargets 给缺少协议的目标补上 https。
func normalizeTargets(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !strings.HasPrefix(a, "http://") && !strings.HasPrefix(a, "https://") {
			a = "https://" + a
		}
		out = append(out, a)
	}
	return out
}

// severityFromString 解析门禁级别。
func severityFromString(s string) (model.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.SevCritical, true
	case "high":
		return model.SevHigh, true
	case "medium":
		return model.SevMedium, true
	case "low":
		return model.SevLow, true
	case "":
		return "", false
	}
	return "", false
}

// printPlan 在开扫之前把这次扫描要做什么讲清楚。
// 安全工具的行为应当对使用者完全透明, 尤其是会写入数据的部分。
func printPlan(cfg *config.Config, f *flags, logf func(string, ...any)) {
	if len(f.wildcards) > 0 {
		var w []string
		for _, d := range f.wildcards {
			w = append(w, "*."+d)
		}
		logf("Targets:  %s (wildcard, hosts to be discovered)", strings.Join(w, ", "))
	} else {
		logf("Targets:  %s", strings.Join(cfg.Targets, ", "))
	}
	logf("Scope:    target hosts only%s; depth %d, max %d pages, request budget %d",
		subdomNote(cfg.AllowSubdoms), cfg.MaxDepth, cfg.MaxPages, cfg.MaxRequests)
	logf("Rate:     concurrency %d, %s", cfg.Concurrency, rateNote(cfg.RateLimit))

	var modes []string
	modes = append(modes, "Reflected")
	if cfg.EnableStored {
		modes = append(modes, "Stored")
	}
	if cfg.EnableDOM {
		modes = append(modes, "DOM-based")
	}
	logf("Checks:   %s; browser verification %s", strings.Join(modes, " + "), onOff(cfg.VerifyExec))

	if cfg.EnableStored {
		logf("")
		logf("Hint: stored XSS checks write test data to the target, prefixed with \"rscan\" for later cleanup.")
		logf("      Remove --stored on production systems.")
	}
	logf("")
}

func subdomNote(b bool) string {
	if b {
		return " and their subdomains"
	}
	return ""
}

func rateNote(r float64) string {
	if r <= 0 {
		return "no rate limit"
	}
	return fmt.Sprintf("at most %g requests per second", r)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// cliSink 把引擎的回调打到终端, 并负责即时落档。
//
// 引擎本身不碰输出设备也不写文件, 呈现方式全在这里决定 ——
// Web 界面换一个 Sink 实现就行, 检测逻辑一行都不用改。
type cliSink struct {
	quiet   bool
	verbose bool
	live    *report.LiveWriter
	logf    func(string, ...any)
}

func (s *cliSink) Log(format string, args ...any) { s.logf(format, args...) }

func (s *cliSink) Verbose(format string, args ...any) {
	if s.verbose {
		s.logf(format, args...)
	}
}

func (s *cliSink) CrawlProgress(done, queued int, url, note string) {
	// 抓取阶段逐页反馈。没有它的话, 种子多的时候使用者会看到
	// 一行"正在抓取站点..."挂好几分钟, 分不清是在干活还是卡死了。
	if s.quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "  [crawl %4d/%-4d] %-58s %s\n", done, queued, url, note)
}

func (s *cliSink) ScanProgress(ev scanner.Event) {
	if s.quiet {
		return
	}
	// 边爬边测的时候总数还没定下来, 印成问号而不是 0 ——
	// "12/0" 看着像是出了错。
	total := fmt.Sprintf("%4d", ev.Total)
	if ev.Total == 0 {
		total = "   ?"
	}
	fmt.Fprintf(os.Stderr, "  [%4d/%s] %-4s %-58s %-26s %s\n",
		ev.Done, total, ev.Method, ev.URL, truncParam(ev.Param), ev.Result)
}

func (s *cliSink) Finding(fd *model.Finding, seq int) {
	if !s.quiet {
		fmt.Fprint(os.Stderr, report.RenderFindingBrief(fd, seq))
	}
	if s.live != nil {
		if err := s.live.Write(fd, seq); err != nil {
			s.logf("Warning: writing live result file failed: %v", err)
		}
	}
}

// engineOptions 把命令行参数翻译成引擎的流程开关 (单独成函数, 测试可以直接看每个字段有没有接上)。
func engineOptions(f *flags) engine.Options {
	return engine.Options{
		Confirm:       f.confirm,
		Sequential:    f.sequential,
		ParamFuzz:     f.paramFuzz,
		BlindURL:      f.blindURL,
		NoRender:      f.noRender,
		NoFingerprint: f.noFingerprint,
		NoPassive:     f.noPassive,
		PassiveSubs:   f.passiveSubs,
		PassiveMax:    f.passiveMax,
		Wildcards:     f.wildcards,
		PagesPerHost:  f.pagesPerHost,
		MaxHosts:      f.maxHosts,
		AllowPrivate:  f.allowPrivate,
		VerboseJSON:   f.verboseJSON,
		Caps:          f.capOptions(),
		ParallelDOM:   f.parallelDOM,
	}
}

func runScan(cmd *cobra.Command, args []string, f *flags) error {
	cfg, err := buildConfig(args, f)
	if err != nil {
		return err
	}

	var failLevel model.Severity
	if f.failOn != "" {
		lvl, ok := severityFromString(f.failOn)
		if !ok {
			return fmt.Errorf("invalid --fail-on value %q, use critical/high/medium/low", f.failOn)
		}
		failLevel = lvl
	}

	logf := func(format string, a ...any) {
		if f.quiet {
			return
		}
		fmt.Fprintf(os.Stderr, format+"\n", a...)
	}

	// 中断信号下要能优雅停止, 并且把已经跑出来的结果写成报告,
	// 而不是把半小时的扫描成果直接丢掉。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	printPlan(cfg, f, logf)

	// 即时落档。
	//
	// 一次完整扫描动辄几十分钟, 中途被 Ctrl+C、被目标封禁或者机器断电,
	// 已经查到的东西就全没了。每发现一条就立刻写盘并 fsync, 文件里有的就一定还在。
	// 人也可以边扫边验, 前面的注入点拿去手工调, 不必干等扫完。
	var live *report.LiveWriter
	if !f.noLive {
		lw, lerr := report.NewLiveWriter(f.outDir, cfg.Targets[0])
		if lerr != nil {
			logf("Warning: live result files unavailable: %v", lerr)
		} else {
			live = lw
			jp, tp := lw.Paths()
			logf("Live results: %s", tp)
			logf("              %s", jp)
			logf("")
			defer func() {
				live.Close(fmt.Sprintf("scan finished, %d findings written", live.Count()))
			}()
		}
	}

	sink := &cliSink{quiet: f.quiet, verbose: f.verbose, live: live, logf: logf}

	res, err := engine.Run(ctx, cfg, engineOptions(f), sink)
	if err != nil {
		return err
	}

	if res.BlindTable != "" {
		fmt.Fprint(os.Stdout, "\n"+res.BlindTable)
		if live != nil {
			if err := live.WriteNote(res.BlindTable); err != nil {
				logf("Warning: writing blind XSS ID table failed: %v", err)
			}
		}
	}

	// 进度信息走 stderr, 扫描结果走 stdout。--quiet 只安静掉前者,
	// 这样 rscan ... --quiet 拿到的就是干净的结果, 而重定向 stdout 也不会丢掉过程日志。
	rep := res.Report
	// 判不准的注入点单独交代。
	//
	// 不说的话, 使用者看到"发现 0 条"会当成"站点是干净的", 而实际情况可能是
	// 一大批参数有长度限制、探针没能完整回显, 我们根本没看清。
	// 转义异常的端点单独列出来。
	//
	// 成熟站点由框架统一转义, 全站几百处回显会收敛成一两种转义指纹。
	// 落单的那几处 —— 关键字符居然活下来了 —— 才是真正值得人过一眼的,
	// 而它们在"发现 0 条"的报告里是完全看不见的。
	if gs := res.Gadgets; len(gs) > 0 {
		logf("")
		logf("Known exploitable gadgets in front-end libraries (%d):", len(gs))
		logf("These are separate from the character probes: even if the site encodes characters correctly, these gadgets may still work,")
		logf("because the problem is in the library's own logic. Entries with a confirmed data flow come first.")
		for _, g := range gs {
			mark := "version match"
			if g.ReachedSink != "" {
				mark = "data flow confirmed: " + g.ReachedSink
			}
			id := g.ID
			if id == "" {
				id = "no public ID"
			}
			logf("  %s %s   [%s]  %s", g.Lib, g.Version, id, mark)
			logf("      page:    %s", shortenTarget(g.Page))
			logf("      payload: %s", g.Payload)
			logf("      reason:  %s", g.Why)
		}
	}

	if reads := res.GadgetReads; len(reads) > 0 {
		n := 0
		for _, gs := range reads {
			n += len(gs)
		}
		logf("")
		logf("Prototype pollution gadget chains (%d): prototypes on this host can be polluted, and a script", n)
		logf("reads a property that is never assigned and passes it to a dangerous sink - that is the step from the primitive")
		logf("to arbitrary code execution. Pollute the matching key to complete the chain.")
		pages := make([]string, 0, len(reads))
		for page := range reads {
			pages = append(pages, page)
		}
		sort.Strings(pages) // 顺序固定, 同一次扫描的输出可复现
		shown := 0
		for _, page := range pages {
			for _, g := range reads[page] {
				if shown >= 10 {
					break
				}
				shown++
				logf("  %s", shortenTarget(page))
				logf("      sink: %s   read: %s", g.Sink, g.Expr)
				logf("      pollute this key: #__proto__[%s]=<payload>", g.Key)
				if g.Snippet != "" {
					logf("      code: %s", g.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... %d more, see the JSON report for the full list", n-shown)
		}
	}

	if leads := res.MessageLeads; len(leads) > 0 {
		n := 0
		for _, hs := range leads {
			n += len(hs)
		}
		logf("")
		logf("postMessage entry points (%d): the message handler does not check the origin and can reach a dangerous sink.", n)
		logf("Any web page can send data to these entry points. The scanner sends generic messages; if a handler")
		logf("only accepts a specific structure, that branch is not reached - build a message from the field names by hand and try again.")
		shown := 0
		pages := make([]string, 0, len(leads))
		for page := range leads {
			pages = append(pages, page)
		}
		sort.Strings(pages) // 顺序固定, 同一次扫描的输出可复现
		for _, page := range pages {
			for _, h := range leads[page] {
				if shown >= 10 {
					break
				}
				shown++
				logf("  %s", shortenTarget(page))
				logf("      sink: %s", strings.Join(h.Sinks, ", "))
				if len(h.Fields) > 0 {
					logf("      fields read: %s", strings.Join(h.Fields, ", "))
				}
				if h.Snippet != "" {
					logf("      code: %s", h.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... %d more, see the JSON report for the full list", n-shown)
		}
	}

	if out := res.Outliers; len(out) > 0 {
		logf("")
		logf("Injection points with unusual encoding (%d): not exploitable, but the key characters for the context survived.", len(out))
		logf("They differ from how the rest of the site encodes output and are worth a manual look.")
		n := len(out)
		if n > 12 {
			n = 12
		}
		for _, o := range out[:n] {
			logf("  %-52s %-16s surviving: %q  (same shape on %d points site-wide)",
				shortenTarget(o.Point.Base.URL), o.Point.Label(), o.Survived, o.SameShape)
			// 被拦下的结构片段要写清楚被改成了什么。
			//
			// 只说"打不通"等于把人晾在那里。知道对方是转成 &lt;/script、
			// </script 还是 <\/script, 才知道下一步该往哪个方向试 ——
			// 这三种背后是三套不同的处理逻辑, 绕法完全不一样。
			if bs := o.Info.BlockedSeqs(); len(bs) > 0 {
				logf("      blocked sequences: %s", strings.Join(bs, ", "))
			}
		}
		if len(out) > n {
			logf("  ... %d more, see the JSON report for the full list", len(out)-n)
		}
	}

	if n := res.PartialPoints; n > 0 {
		logf("")
		logf("Note: %d injection points are reflected, but the probe was not fully reflected, so exploitability could not be decided.", n)
		logf("      Usually the parameter has a length limit or format validation. These points are worth a manual look -")
		logf("      add -v to see their URLs and parameters.")
	}
	if hosts := res.BlockedHosts; len(hosts) > 0 {
		logf("")
		logf("Note: these hosts were dropped after being blocked repeatedly; their results are not reliable:")
		for _, h := range hosts {
			logf("      %s", h)
		}
	}

	if c := rep.Summary.Coverage; c != nil && c.QueryProbeOffCount > 0 {
		logf("")
		logf("Note: these hosts were blocked many times (including rate limits), so DOM query string probing was stopped on them and skipped for some pages (%d hosts; fragments and other client-only sources were still checked):", c.QueryProbeOffCount)
		for _, h := range c.QueryProbeOffHosts {
			if h == "*" { // 超出跟踪上限而合并的其余主机 (不是真实主机名)
				h = "* (remaining hosts beyond the tracking limit, counted together)"
			}
			logf("      %s", h)
		}
	}

	rep.WriteText(os.Stdout)
	if cfg.OutJSON != "" {
		if err := rep.WriteJSON(cfg.OutJSON); err != nil {
			return fmt.Errorf("write JSON report: %w", err)
		}
		logf("JSON report written to %s", cfg.OutJSON)
	}
	if cfg.OutHTML != "" {
		if err := rep.WriteHTML(cfg.OutHTML); err != nil {
			return fmt.Errorf("write HTML report: %w", err)
		}
		logf("HTML report written to %s", cfg.OutHTML)
	}

	if failLevel != "" && rep.HasBlocking(failLevel) {
		logf("Found vulnerabilities at %s level or above; exiting non-zero as requested by --fail-on.", failLevel)
		os.Exit(1)
	}
	return nil
}

// readURLFile 读取外部 URL 列表。
//
// 挖洞和资产盘点的常规流程是先用 gau、waybackurls、katana 之类的工具
// 把历史 URL 收集出来, 再交给扫描器。这些 URL 里带着大量爬虫自己
// 发现不了的参数, 往往比现场爬取的覆盖面大得多。
func readURLFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read URL list: %w", err)
	}
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			line = "https://" + line
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable URLs in URL list %s", path)
	}
	return out, nil
}

// truncParam shortens a parameter label to keep progress lines aligned.
//
// The column is 26 wide so that the English path labels fit
// ("appended path segment", "path segment 2 (was 1001)"). It counts runes,
// not bytes, so a non-ASCII parameter name is never cut inside a character.
func truncParam(s string) string {
	r := []rune(s)
	if len(r) <= 26 {
		return s
	}
	return string(r[:23]) + "..."
}

// shortenTarget 截短地址以适配终端单行显示。
func shortenTarget(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 52 {
		return u
	}
	return u[:28] + "..." + u[len(u)-21:]
}
