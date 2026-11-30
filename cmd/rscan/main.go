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
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var f flags
	var memLimit string

	cmd := &cobra.Command{
		Use:   "rscan [flags] <目标 URL 或 *.域名>...",
		Short: "XSS 扫描器, 默认只发无害探针",
		Long: "rscan 是一个 XSS 扫描器, 覆盖反射型和 DOM 型。\n" +
			"默认只发无害探针: 一个请求就能问清参数回显在什么语法位置、哪些特殊字符活着,\n" +
			"据此判定能否注入并给出建议载荷, 但不发送它们。攻击载荷留给人打,\n" +
			"这样不会把扫描特征暴露给防护设备, 也不浪费手工调绕过的机会。\n" +
			"需要自动验证执行时加 --confirm。\n\n" +
			"目标可以是具体 URL, 也可以是 *.example.com 这样的通配符。后者会先从证书透明度\n" +
			"和被动 DNS 把子域找齐, 探测存活并按内容归并, 再逐个扫描。",
		// 给了地址清单就不必再重复写一遍目标: 清单本身已经说清了要扫什么。
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && f.urlFile == "" {
				return errors.New("请给出扫描目标, 或用 --url-file 指定地址清单")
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
	fs.StringSliceVarP(&f.scope, "scope", "s", nil, "额外允许触达的主机, 支持 *.example.com 通配, 可重复")
	fs.StringSliceVar(&f.exclude, "exclude", nil, "命中该正则的 URL 跳过, 可重复")
	fs.StringSliceVar(&f.include, "include", nil, "只扫描命中该正则的 URL, 可重复")
	fs.IntVarP(&f.depth, "depth", "d", 3, "爬取深度")
	fs.IntVar(&f.maxPages, "max-pages", config.DefaultMaxPages, "最多抓取的页面数。真正卡住覆盖面的通常是 --max-requests")
	fs.IntVar(&f.maxRequests, "max-requests", config.DefaultMaxRequests,
		"全局请求预算上限。覆盖面的总闸, 归档端点与脚本配额都按它推算")
	fs.IntVarP(&f.concurrency, "concurrency", "c", 10,
		"并发数。开启渲染时它同时决定同时渲染几个页面, 是抓取阶段的主要吞吐开关")
	fs.Float64Var(&f.rate, "rate", 20, "每秒请求数上限, 0 表示不限速")
	fs.DurationVar(&f.timeout, "timeout", 15*time.Second, "单请求超时")
	fs.StringArrayVarP(&f.headers, "header", "H", nil, "附加请求头, 形如 \"Authorization: Bearer xxx\", 可重复")
	fs.StringVar(&f.cookie, "cookie", "", "Cookie 请求头, 用于扫描需登录的页面")
	fs.StringVar(&f.userAgent, "user-agent", "", "自定义 User-Agent")
	fs.StringVar(&f.urlFile, "url-file", "", "从文件读入已知 URL 列表, 每行一个, 与爬虫结果合并")
	fs.StringSliceVar(&f.skipParams, "skip-param", nil, "不注入的参数名, 可重复")

	fs.BoolVar(&f.noBrowser, "no-browser", false, "完全不启动无头浏览器, 将同时禁用 DOM 型检测, 置信度降为 probable")
	fs.StringVar(&f.browserPath, "browser-path", "", "指定 Chrome 或 Edge 可执行文件路径")
	fs.IntVar(&f.browserPool, "browser-tabs", 4,
		"无头浏览器并发标签页数。开渲染时建议不低于 --concurrency, 否则会成为瓶颈")
	fs.BoolVar(&f.stored, "stored", false, "额外开启存储型检测 (默认关闭: 会向目标写入数据)")
	fs.BoolVar(&f.noPath, "no-path", false, "不把 URL 路径段当作注入点")
	fs.BoolVar(&f.noCombo, "no-combo", false, "不做多参数组合注入检测")
	fs.BoolVar(&f.sequential, "sequential", false, "抓取全部结束后再开始检测, 不并行")
	fs.BoolVar(&f.parallelDOM, "parallel-dom", false,
		"抓取的同时提前做 DOM 检测, 结果更早出现, 没测完的抓完补测; 力求覆盖与默认一致, 依赖浏览器状态的页面可能略有差异, 抓取可能略慢, 浏览器访问约多 0~3%。"+
			"与 --sequential / --confirm / --no-dom / --no-browser 同用不生效")
	fs.BoolVar(&f.noDOM, "no-dom", false, "关闭 DOM 型检测")
	fs.BoolVar(&f.noFingerprint, "no-fingerprint", false, "关闭技术识别与已知入口探测")
	fs.BoolVar(&f.noRender, "no-render", false,
		"抓取时不用浏览器渲染页面。快约三倍, 但前端渲染的站点会大幅漏发现, DOM 检测不受影响")
	fs.BoolVar(&f.noPassive, "no-passive", false,
		"关闭被动情报源。默认会向 Wayback、Common Crawl、OTX、URLScan 查询目标的历史地址")
	fs.IntVar(&f.passiveMax, "passive-endpoints", 0,
		"从归档里最多采纳多少个端点; 0 表示按 --max-requests 自动推算")
	fs.BoolVar(&f.passiveSubs, "passive-subdomains", false,
		"同时从证书透明度与被动 DNS 收集子域。发现的子域仍需落在作用域内才会被扫描")
	fs.BoolVar(&f.paramFuzz, "param-fuzz", false, "对已知端点批量试探候选参数名, 会产生较多请求且容易触发防护")
	fs.StringVar(&f.blindURL, "blind-url", "",
		"盲打回调地址, 例如 https://xxx.oast.me。给出后会向可写入的参数投放带唯一 ID 的载荷, "+
			"并输出 ID 与注入点的对照表。这一步会真的发送攻击载荷")
	fs.BoolVar(&f.confirm, "confirm", false,
		"在侦察之外继续发送攻击载荷并用浏览器验证执行。会暴露扫描特征, 仅建议在自有环境使用")
	fs.BoolVar(&f.noHeaders, "no-headers", false,
		"不把 Referer、User-Agent 等请求头作为注入点")
	fs.BoolVar(&f.testPost, "test-post", false,
		"同时检测 POST 表单与 JSON 接口等写入类请求 (默认关闭: 探针虽无害, 表单却是真的提交了)")

	fs.IntVar(&f.maxHosts, "max-hosts", 40, "通配符扫描时最多扫几个主机, 按发现顺序取")
	fs.IntVar(&f.pagesPerHost, "pages-per-host", 40, "通配符扫描时单个主机最多抓几页, 0 表示不限")
	// 覆盖面板指给使用者的旋钮: 以前这几个数字是写死的。缺省 (0) 与以前一字不差;
	// 每个名额都是一次真实请求加内存, 所以都有上限, 实际生效值还被请求预算 / 页数压着。
	fs.IntVar(&f.deepFetches, "deep-fetches", 0,
		fmt.Sprintf("深挖 (惰性分包与 source map) 全局名额; 0 表示按 --max-requests 自动推算 (千分之二, 30~300)。最大 %d, 且不超过请求预算的十分之一。每个名额是一次请求加一份内存里的脚本正文", crawler.MaxDeepFetchesOpt))
	fs.IntVar(&f.deepPerHost, "deep-per-host", 0,
		fmt.Sprintf("深挖每个主机的名额; 0 表示默认 %d。最大 %d。仍受 --deep-fetches 总闸限制", crawler.DefaultDeepPerHost, crawler.MaxDeepPerHostOpt))
	fs.IntVar(&f.sitemapEntries, "sitemap-entries", 0,
		fmt.Sprintf("目标站点 robots.txt / sitemap 最多采纳多少个入口 (超出按形状轮转选取); 0 表示默认 %d。最大 %d, 且不超过 --max-pages 的一半、--max-requests 的二十分之一。每个入口是一个排进第一层的页面", crawler.DefaultSitemapEntries, crawler.MaxSitemapEntriesOpt))
	fs.IntVar(&f.hostEntries, "host-entries", 0,
		fmt.Sprintf("通配符扫描时每个已发现主机最多采纳多少个 robots/sitemap 入口; 0 表示默认 %d。最大 %d, 且不超过 --pages-per-host 的一半", crawler.DefaultHostEntries, crawler.MaxHostEntriesOpt))
	fs.IntVar(&f.hostEntriesTotal, "host-entries-total", 0,
		fmt.Sprintf("通配符扫描时所有已发现主机合计最多采纳多少个 robots/sitemap 入口; 0 表示默认 %d (同时仍按请求预算缩)。最大 %d, 且调大后不超过请求预算的五十分之一", crawler.DefaultHostEntriesTotal, crawler.MaxHostEntriesTotalOpt))
	fs.BoolVar(&f.allowPrivate, "allow-private", false,
		"允许扫描解析到内网地址的主机。在企业内网里扫描时需要打开")
	fs.StringVar(&f.outDir, "out-dir", ".", "即时落档文件的输出目录")
	fs.BoolVar(&f.noLive, "no-live", false, "关闭即时落档。默认每发现一条就立刻写入文件")
	fs.StringVar(&f.outJSON, "json", "", "JSON 报告输出路径")
	fs.StringVar(&f.outHTML, "html", "", "HTML 报告输出路径")
	fs.BoolVar(&f.verboseJSON, "verbose-json", false,
		"JSON 报告里总是附带 diagnostics (入口落点、抓取健康度、发现的地址为什么没抓、渲染账); 默认只在只抓到不超过 1 页、抓取失败占一成以上、或抓到的响应里没有一个正常页面 (全是站外跳转 / 被拦 / 失败) 时才附带")
	fs.StringVar(&f.failOn, "fail-on", "", "发现达到该级别的漏洞时以非零码退出: critical/high/medium/low")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "输出详细过程")
	fs.BoolVarP(&f.quiet, "quiet", "q", false, "不打印过程信息, 扫描结果仍输出到标准输出")

	// 内存软上限对所有子命令生效。服务模式尤其需要: 它一开就是几天不关,
	// 没有上限的话每跑一轮扫描进程就胖一圈, 最后拖垮的是整台机器。
	cmd.PersistentFlags().StringVar(&memLimit, "mem-limit", "",
		"进程内存软上限, 如 8GiB / 512m, 0 表示不限。默认 8GiB, 也可用环境变量 GOMEMLIMIT 指定")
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
		Short: "显示版本号",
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
				return nil, fmt.Errorf("通配符目标格式不对: %q, 应当形如 *.example.com", a)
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
			return nil, fmt.Errorf("请求头格式应为 \"名称: 值\", 收到 %q", h)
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
				return nil, fmt.Errorf("%s 里没有可用的地址", f.urlFile)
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
		logf("扫描目标: %s (通配符, 主机待发现)", strings.Join(w, ", "))
	} else {
		logf("扫描目标: %s", strings.Join(cfg.Targets, ", "))
	}
	logf("作用域:   仅限目标主机%s; 深度 %d, 最多 %d 个页面, 请求预算 %d",
		subdomNote(cfg.AllowSubdoms), cfg.MaxDepth, cfg.MaxPages, cfg.MaxRequests)
	logf("速率:     并发 %d, %s", cfg.Concurrency, rateNote(cfg.RateLimit))

	var modes []string
	modes = append(modes, "反射型")
	if cfg.EnableStored {
		modes = append(modes, "存储型")
	}
	if cfg.EnableDOM {
		modes = append(modes, "DOM 型")
	}
	logf("检测类型: %s; 浏览器验证 %s", strings.Join(modes, " + "), onOff(cfg.VerifyExec))

	if cfg.EnableStored {
		logf("")
		logf("提示: 存储型检测会向目标系统写入测试数据, 内容带 \"rscan\" 前缀便于事后清理。")
		logf("      生产环境上请去掉 --stored。")
	}
	logf("")
}

func subdomNote(b bool) string {
	if b {
		return "及其子域"
	}
	return ""
}

func rateNote(r float64) string {
	if r <= 0 {
		return "不限速"
	}
	return fmt.Sprintf("每秒最多 %g 个请求", r)
}

func onOff(b bool) string {
	if b {
		return "已开启"
	}
	return "已关闭"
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
	fmt.Fprintf(os.Stderr, "  [抓取 %4d/%-4d] %-58s %s\n", done, queued, url, note)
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
	fmt.Fprintf(os.Stderr, "  [%4d/%s] %-4s %-58s %-18s %s\n",
		ev.Done, total, ev.Method, ev.URL, truncParam(ev.Param), ev.Result)
}

func (s *cliSink) Finding(fd *model.Finding, seq int) {
	if !s.quiet {
		fmt.Fprint(os.Stderr, report.RenderFindingBrief(fd, seq))
	}
	if s.live != nil {
		if err := s.live.Write(fd, seq); err != nil {
			s.logf("警告: 落档写入失败: %v", err)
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
			return fmt.Errorf("--fail-on 取值无效: %q, 可选 critical/high/medium/low", f.failOn)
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
			logf("警告: 即时落档不可用: %v", lerr)
		} else {
			live = lw
			jp, tp := lw.Paths()
			logf("即时落档: %s", tp)
			logf("          %s", jp)
			logf("")
			defer func() {
				live.Close(fmt.Sprintf("扫描结束, 共落档 %d 条", live.Count()))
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
				logf("警告: 盲打对照表落档失败: %v", err)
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
		logf("前端库已知可利用构造 (%d 条):", len(gs))
		logf("这一类和字符探测是两回事 —— 站点把字符转义干净了, 这些构造照样可能成立,")
		logf("因为问题出在库自己的处理逻辑上。数据流已经对上的排在前面。")
		for _, g := range gs {
			mark := "版本命中"
			if g.ReachedSink != "" {
				mark = "数据流已对上: " + g.ReachedSink
			}
			id := g.ID
			if id == "" {
				id = "无公开编号"
			}
			logf("  %s %s   [%s]  %s", g.Lib, g.Version, id, mark)
			logf("      页面: %s", shortenTarget(g.Page))
			logf("      构造: %s", g.Payload)
			logf("      原因: %s", g.Why)
		}
	}

	if reads := res.GadgetReads; len(reads) > 0 {
		n := 0
		for _, gs := range reads {
			n += len(gs)
		}
		logf("")
		logf("原型链污染的利用链 (%d 处): 这个主机的原型可以被污染, 而脚本里有位置", n)
		logf("读了从没被赋值的属性, 再把它交给危险接收点 —— 那就是从原语走到")
		logf("任意代码执行的那一环。污染对应的键即可打通。")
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
				logf("      接收点: %s   读取: %s", g.Sink, g.Expr)
				logf("      污染这个键: #__proto__[%s]=<载荷>", g.Key)
				if g.Snippet != "" {
					logf("      代码: %s", g.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... 另有 %d 处, 完整列表见 JSON 报告", n-shown)
		}
	}

	if leads := res.MessageLeads; len(leads) > 0 {
		n := 0
		for _, hs := range leads {
			n += len(hs)
		}
		logf("")
		logf("跨窗口通信入口 (%d 处): message 处理器没有检查来源, 而且能落到危险接收点。", n)
		logf("任何网页都能往这些入口投数据。扫描器发的是通用消息, 处理器要是")
		logf("只认特定结构就进不了那条分支 —— 这类要照着字段名手工构造消息再试。")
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
				logf("      接收点: %s", strings.Join(h.Sinks, ", "))
				if len(h.Fields) > 0 {
					logf("      读取字段: %s", strings.Join(h.Fields, ", "))
				}
				if h.Snippet != "" {
					logf("      代码: %s", h.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... 另有 %d 处, 完整列表见 JSON 报告", n-shown)
		}
	}

	if out := res.Outliers; len(out) > 0 {
		logf("")
		logf("转义异常的注入点 (%d 处): 打不通, 但该上下文的关键字符活了下来。", len(out))
		logf("这些是全站转义方式里的少数派, 值得手工过一眼。")
		n := len(out)
		if n > 12 {
			n = 12
		}
		for _, o := range out[:n] {
			logf("  %-52s %-16s 活下来: %q  (全站同款 %d 处)",
				shortenTarget(o.Point.Base.URL), o.Point.Label(), o.Survived, o.SameShape)
			// 被拦下的结构片段要写清楚被改成了什么。
			//
			// 只说"打不通"等于把人晾在那里。知道对方是转成 &lt;/script、
			// </script 还是 <\/script, 才知道下一步该往哪个方向试 ——
			// 这三种背后是三套不同的处理逻辑, 绕法完全不一样。
			if bs := o.Info.BlockedSeqs(); len(bs) > 0 {
				logf("      被拦的结构: %s", strings.Join(bs, ", "))
			}
		}
		if len(out) > n {
			logf("  ... 另有 %d 处, 完整列表见 JSON 报告", len(out)-n)
		}
	}

	if n := res.PartialPoints; n > 0 {
		logf("")
		logf("注意: 有 %d 个注入点有回显, 但探针未能完整回显, 无法判定是否可利用。", n)
		logf("      常见原因是参数有长度限制或格式校验。这些点值得手工看一眼 ——")
		logf("      加 -v 能看到它们的地址和参数。")
	}
	if hosts := res.BlockedHosts; len(hosts) > 0 {
		logf("")
		logf("注意: 以下主机因持续拦截已被放弃, 它们的结果不可信:")
		for _, h := range hosts {
			logf("      %s", h)
		}
	}

	if c := rep.Summary.Coverage; c != nil && c.QueryProbeOffCount > 0 {
		logf("")
		logf("注意: 以下主机累计被拦多次 (含限流), DOM 查询串探测在它们身上停掉了, 部分页面的这一轮没做 (共 %d 个; 片段等不经服务端的输入源照常检测):", c.QueryProbeOffCount)
		for _, h := range c.QueryProbeOffHosts {
			if h == "*" { // 超出跟踪上限而合并的其余主机 (不是真实主机名)
				h = "* (超出跟踪上限的其余主机, 合并计)"
			}
			logf("      %s", h)
		}
	}

	rep.WriteText(os.Stdout)
	if cfg.OutJSON != "" {
		if err := rep.WriteJSON(cfg.OutJSON); err != nil {
			return fmt.Errorf("写 JSON 报告失败: %w", err)
		}
		logf("JSON 报告已写入 %s", cfg.OutJSON)
	}
	if cfg.OutHTML != "" {
		if err := rep.WriteHTML(cfg.OutHTML); err != nil {
			return fmt.Errorf("写 HTML 报告失败: %w", err)
		}
		logf("HTML 报告已写入 %s", cfg.OutHTML)
	}

	if failLevel != "" && rep.HasBlocking(failLevel) {
		logf("存在达到 %s 级别的漏洞, 按 --fail-on 约定以非零码退出。", failLevel)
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
		return nil, fmt.Errorf("读取 URL 列表失败: %w", err)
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
		return nil, fmt.Errorf("URL 列表 %s 里没有可用的地址", path)
	}
	return out, nil
}

// truncParam 截短参数名以保持进度行对齐。
func truncParam(s string) string {
	if len(s) <= 18 {
		return s
	}
	return s[:15] + "..."
}

// shortenTarget 截短地址以适配终端单行显示。
func shortenTarget(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 52 {
		return u
	}
	return u[:28] + "..." + u[len(u)-21:]
}
