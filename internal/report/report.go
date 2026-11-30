// Package report 负责输出扫描结果。
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/model"
)

// Version 是工具版本号。
//
// 三条来源, 按优先级:
//
//  1. 发布流水线用 -ldflags -X 注入的版本号;
//  2. 构建信息 (见 init): go install module@version 装的会拿到那个版本号;
//     在 git 工作树里 go build 的, Go 自己会按最近的 tag 推一个出来,
//     有未提交改动时还会缀上 +dirty;
//  3. 两样都没有 (比如从 tar 包解开的源码, 没有 VCS 信息) 就是 0.0.0-dev。
//
// 第 2 条是必要的而不是锦上添花: go install 不经过发布流水线, 拿不到
// -ldflags 注入的值。没有它, 照着 README 装的人跑 rscan version 会看到
// 0.0.0-dev, 而他装的明明是 v1.0.0。
var Version = "0.0.0-dev"

func init() {
	if Version != "0.0.0-dev" {
		return // 已经注入过, 不覆盖
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	// 没有 VCS 信息时 Go 给的是 "(devel)", 那种情况保持 0.0.0-dev。
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		Version = strings.TrimPrefix(v, "v")
	}
}

// Summary 是一次扫描的汇总数据。
type Summary struct {
	Requests        int64          `json:"requests"`
	Pages           int            `json:"pages"`
	Endpoints       int            `json:"endpoints"`
	InjectionPoints int            `json:"injection_points"`
	ReflectedPoints int64          `json:"reflected_points"`
	ProtectedPoints int64          `json:"protected_points"`
	PayloadsSent    int64          `json:"payloads_sent"`
	BrowserChecks   int64          `json:"browser_checks"`
	Blocked         int64          `json:"blocked_requests"`
	BySeverity      map[string]int `json:"by_severity"`
	ByKind          map[string]int `json:"by_kind"`
	ByConfidence    map[string]int `json:"by_confidence"`
	// Coverage 记录这次扫描被哪些上限截断了; 没有被截断时为空。
	//
	// 结论"未发现漏洞"只对扫到的那部分成立。这里把"哪道闸门卡住了、少看了多少"
	// 结构化留档, 界面才能明确告诉使用者该调哪个参数, 而不是让他去翻控制台里
	// 一闪而过的文字。
	Coverage *Coverage `json:"coverage,omitempty"`
	// Diagnostics 是"为什么结果可能比看上去的少"的账目: 入口落点、抓取健康度、
	// 发现的地址去了哪里、渲染情况。见 Diagnostics。
	//
	// 它不是 Coverage, 也不进 Coverage.Any(): 折叠、站外链接这类计数在几乎每次扫描里都非零,
	// 而读命令行 JSON 的脚本把"有没有 coverage 这一项"当作"发生过截断"的标志。
	// 所以命令行 JSON 里它只在两种情况下出现: 退化的扫描 (只抓到不超过 1 页, 抓取失败占比
	// 达到一成, 或抓取到的响应里一个正常的 2xx 页面都没有, 见 NoUsablePage) 和使用者明确要求
	// (--verbose-json); 正常的多页扫描里这一项不存在, JSON 与加这个字段之前一字不差。
	// 网页版的历史记录则一律带上它。
	Diagnostics *Diagnostics `json:"diagnostics,omitempty"`
}

// Coverage 是一次扫描里各道上限的截断情况。字段为零表示那道闸门没有卡住。
type Coverage struct {
	// PagesCapped 是因"最多页数"没有抓取的已发现地址数。
	PagesCapped int `json:"pages_capped,omitempty"`
	// DepthCapped 是因"抓取深度"没有展开的地址数。
	DepthCapped int `json:"depth_capped,omitempty"`
	// HostPagesCapped 是因"每主机页数"(通配符模式) 没有抓取的地址数,
	// HostCaps 是其中少抓得最多的几个主机。调大"最多页数"对这一道没有作用。
	HostPagesCapped int       `json:"host_pages_capped,omitempty"`
	HostCaps        []HostCap `json:"host_caps,omitempty"`
	// HostsDropped 是通配符展开后因"最多主机数"整个没扫的主机数。
	HostsDropped int `json:"hosts_dropped,omitempty"`
	// HostsDroppedNames 是其中被丢掉的主机名 (最多列 100 个, 按探活结果的原有顺序),
	// 让使用者知道具体是哪些没扫, 而不只是一个个数。它是 HostsDropped 的明细,
	// 数量以 HostsDropped 为准。
	HostsDroppedNames []string `json:"hosts_dropped_names,omitempty"`
	// PassiveDropped 是归档里因端点配额被整个丢弃的端点数 (按请求预算推算)。
	PassiveDropped int `json:"passive_dropped,omitempty"`
	// ScriptsOverQuota 是因脚本配额没轮到读取的站内脚本数 (按请求预算推算)。
	ScriptsOverQuota int `json:"scripts_over_quota,omitempty"`
	// ScriptsUnread 是重试后仍读不下来的脚本数, 与任何上限无关, 调参数没用。
	ScriptsUnread int `json:"scripts_unread,omitempty"`
	// DeepOverQuota 是因深挖配额没轮到取回的惰性分包和 source map 个数
	// (全局上限按请求预算推算, 另有每主机份额和累计体积两道)。
	// 里面可能含本来就不存在的候选地址, 所以是个上界。
	DeepOverQuota int `json:"deep_over_quota,omitempty"`
	// LateSeedsCapped 是抓取主体结束之后才到的归档种子里, 因"后到种子预算"
	// (最多页数的四分之一) 或每主机页数没有抓取的个数。它们上的参数仍已登记为注入点。
	LateSeedsCapped int `json:"late_seeds_capped,omitempty"`
	// WellKnownDropped 是 robots.txt / sitemap 里因采纳上限 (500, 已按形状轮转选取)
	// 没有采纳的入口数 (上界, 未去重); SitemapsUnread 是索引里因读取上限没读的子 sitemap 数。
	WellKnownDropped int `json:"well_known_dropped,omitempty"`
	SitemapsUnread   int `json:"sitemaps_unread,omitempty"`
	// FacetSkipped 和 RouteCollapsed 不是"丢失", 是有意的折叠: 只有参数组合不同的地址
	// (分面导航, 默认关) 和取值路由里超出名额的取值没有重复抓取。它们的参数照常检测,
	// 所以不算截断 (不进 Any()); 只在同时有截断时随留档带上, 单独存在时不写。
	FacetSkipped   int `json:"facet_skipped,omitempty"`
	RouteCollapsed int `json:"route_collapsed,omitempty"`
	// BudgetExhausted 为真表示请求预算用尽, 之后的侦察发不出请求。
	BudgetExhausted bool `json:"budget_exhausted,omitempty"`
	// QueryProbeOffHosts 是累计被拦 (含 429 限流) 到阈值而停掉了 DOM 查询串探测、并且确实有页面的
	// 这一轮因此没做或没做完的主机 (最多列 100 个, 已排序; 若有超出跟踪上限而合并的主机, 以 "*" 排在最后)。
	// DOM 阶段没跑过, 或开关关了却没有页面受影响的主机不在其中。这些主机上片段等不经服务端的输入源
	// 照常检测, 只是"往查询串里放污点让页面脚本读取"这一轮没做完, 属于覆盖面的真实缺口。
	// QueryProbeOffCount 是总数 (名单被截断时以它为准)。
	QueryProbeOffHosts []string `json:"query_probe_off_hosts,omitempty"`
	QueryProbeOffCount int      `json:"query_probe_off_count,omitempty"`
	// CapAdvice 是"可调上限卡住了哪一道、建议调到多少"的明细 (深挖配额、robots/sitemap 入口数),
	// 只在对应的闸门真的撞顶时才有; 不进 Any(): 它只是上面几个计数的换算。
	CapAdvice *CapAdvice `json:"cap_advice,omitempty"`
	// ---- 目标在限速 (HTTP 429, 或带 Retry-After 的 503), 见 ratelimit.go ----
	// 扫描器对限速没有任何反应 (不等待、不重试、不降速, 发出的请求与以前一样), 这几项只是把「被限速」如实记下来:
	// 限速的应答里没有应用自己的输出, 对应的探测既不是「没有回显」也不是「防护有效」。
	// 只在限速值得说 (见 RateLimitNotable) 时才带上; 没有限速的扫描, JSON 里一个新键都没有。
	//
	// RateLimitedRequests 是被限速的应答总数; RateLimitedHosts 是被拒最多的主机 (最多 8 个)。
	RateLimitedRequests int             `json:"rate_limited_requests,omitempty"`
	RateLimitedHosts    []RateLimitHost `json:"rate_limited_hosts,omitempty"`
	// ProbesInconclusive 是因限速无法判断的注入点数 (只数注入点, 每个至多一次); AuxInconclusive 是辅助探测
	// (参数试探 / 组合 / 存储型 / 盲打) 里同样没有结论的次数, 单位不同, 单独计数。
	ProbesInconclusive int `json:"probes_inconclusive,omitempty"`
	AuxInconclusive    int `json:"aux_inconclusive,omitempty"`
	// RateLimitedPages 是页面抓取被限速的次数。这些页面照旧登记、照旧占页数额度 (只是数一数),
	// 它们没有引出链接和参数。PassiveRateLimited 是历史归档 / 被动情报源的查询被限速的应答数 (其行为不变, 只数)。
	RateLimitedPages   int `json:"rate_limited_pages,omitempty"`
	PassiveRateLimited int `json:"passive_rate_limited,omitempty"`
	// RateLimitSustained 为真表示限速不是偶发: 某个主机被拒不少于 20 次, 或不少于 5 次且占其应答的 5% 以上,
	// 或几乎没抓到页面 (不超过 1 页) 而入口页本身被限速。
	RateLimitSustained bool `json:"rate_limit_sustained,omitempty"`
}

// CapAdvice 把撞顶的可调上限和建议值写下来, 覆盖面板与日志据此点名选项
// (--deep-fetches / --deep-per-host / --sitemap-entries / --host-entries / --host-entries-total)。
// 建议值已夹在选项允许的最大值以内; 取 0 的 Need* 表示这一道没有撞顶。
type CapAdvice struct {
	Deep        *DeepAdvice        `json:"deep,omitempty"`
	Sitemap     *SitemapAdvice     `json:"sitemap,omitempty"`
	HostEntries *HostEntriesAdvice `json:"host_entries,omitempty"`
}

// DeepAdvice 是深挖配额的分账。
type DeepAdvice struct {
	Limit      int `json:"limit"`                 // 本次生效的全局配额
	HostShare  int `json:"host_share"`            // 本次生效的每主机份额
	OverGlobal int `json:"over_global,omitempty"` // 被全局配额挡的地址数
	OverHost   int `json:"over_host,omitempty"`   // 被每主机份额挡的地址数
	OverBytes  int `json:"over_bytes,omitempty"`  // 被累计体积挡的地址数 (没有选项可调)
	BytesCapMB int `json:"bytes_cap_mb,omitempty"`
	// NeedGlobal / NeedHost 是建议的 --deep-fetches / --deep-per-host (已夹在最大值以内)。
	NeedGlobal int `json:"need_global,omitempty"`
	NeedHost   int `json:"need_host,omitempty"`
	// MaxEffectiveGlobal 是在这次的请求预算下, --deep-fetches 最多能生效到多少 (预算的十分之一)。
	MaxEffectiveGlobal int `json:"max_effective_global,omitempty"`
}

// SitemapAdvice 是目标站点 robots/sitemap 入口数的分账。
type SitemapAdvice struct {
	Cap          int    `json:"cap"`                // 本次生效的采纳上限
	Need         int    `json:"need"`               // 想全部采纳需要的上限 (候选数, 已夹在最大值以内)
	MaxEffective int    `json:"max_effective"`      // 在这次的页数 / 预算下, --sitemap-entries 最多能生效到多少
	BoundBy      string `json:"bound_by,omitempty"` // 压住 MaxEffective 的是 "max_pages" 还是 "max_requests"
}

// HostEntriesAdvice 是通配符发现的主机的入口数分账。
type HostEntriesAdvice struct {
	PerHost        int `json:"per_host"`                   // 本次生效的每主机上限
	Total          int `json:"total"`                      // 本次生效的合计上限
	PerHostDropped int `json:"per_host_dropped,omitempty"` // 被每主机上限挡掉的入口数
	TotalDropped   int `json:"total_dropped,omitempty"`    // 被合计上限挡掉的入口数
	NeedPerHost    int `json:"need_per_host,omitempty"`    // 建议的 --host-entries
	NeedTotal      int `json:"need_total,omitempty"`       // 建议的 --host-entries-total
	// MaxEffectivePerHost 是在这次的「每主机页数」下, --host-entries 最多能生效到多少 (页数的一半);
	// NeedPerHost 比它大时, 单调 --host-entries 不会全部生效, 要同时加大每主机页数。没有每主机页数限制时为 0。
	MaxEffectivePerHost int `json:"max_effective_per_host,omitempty"`
	// PerHostBoundByPages 为真表示每主机上限是被「每主机页数」的一半压住的, 调 --host-entries 没用。
	PerHostBoundByPages bool `json:"per_host_bound_by_pages,omitempty"`
	// MaxEffectiveTotal 是在这次的请求预算下, --host-entries-total 最多能生效到多少 (预算的五十分之一)。
	MaxEffectiveTotal int `json:"max_effective_total,omitempty"`
}

// HostCap 是某个主机因单主机页数上限少抓的地址数。
type HostCap struct {
	Host    string `json:"host"`
	Dropped int    `json:"dropped"`
}

// Diagnostics 汇总一次扫描里"没看到的东西为什么没看到": 全是计数和有界的名单,
// 不含任何请求, 也不改变抓取结果。
type Diagnostics struct {
	// Entry 是起始目标和喂入地址的抓取结果 (最多记前 16 个)。
	Entry []EntryOutcome `json:"entry,omitempty"`
	// Fetch 是抓取健康度: 失败按原因分类, 响应状态按桶计数。
	Fetch *FetchHealth `json:"fetch,omitempty"`
	// Crawl 是"发现的地址去了哪里"的账: 折叠、站外、危险跳过、各道上限、中断时还在队列里的。
	Crawl *CrawlLedger `json:"crawl,omitempty"`
	// Render 是渲染账: 渲染了几页、几次超时、浏览器自己发了多少请求。没渲染过时为空。
	Render *RenderLedger `json:"render,omitempty"`
}

// bucketOffsiteRedirect / bucketBlockedResp 是 FetchHealth.Status 里"没有进入站点"的两个状态桶名
// (与 crawler 包记账时用的桶名一致, 这里只认这两个)。
const (
	bucketOffsiteRedirect = "3xx_outscope"
	bucketBlockedResp     = "blocked"
)

// NoUsablePage 判断抓取是不是"一个正常页面都没拿到": 抓取有过结果, 但拿到的响应全是
// 跳转到授权范围外的 3xx 存根或被防护设备拦下的, 其余都是失败 (或每一次抓取都失败) ——
// 没有任何一次 2xx、404 一类的"确实到过站点"的响应。账目缺失 (nil) 或没有抓取记录时返回 false。
//
// 这类扫描不管抓到了几个"页面"、登记了几个端点 (例如入口地址带着查询串 302 到单点登录,
// 存根页也会登记一个带参数的端点), 实际上一个站内页面都没看过, 结尾那句"未发现漏洞"说明不了任何事。
// 只认这两个桶是有意收窄: 返回 401 / 403 / 404 / 5xx 的页面也是站点的响应, 上面的参数照常被检测。
func (d *Diagnostics) NoUsablePage() bool {
	if d == nil || d.Fetch == nil {
		return false
	}
	responses := 0
	for _, st := range d.Fetch.Status {
		if st.Count <= 0 {
			continue
		}
		if st.Bucket != bucketOffsiteRedirect && st.Bucket != bucketBlockedResp {
			return false
		}
		responses += st.Count
	}
	// 一个响应都没记到时, 只有"每次抓取都失败"才算没拿到正常页面; 失败只占一小部分、
	// 其余抓取没有留下状态 (被中断的) 不能据此判定。
	return responses > 0 || (d.Fetch.Failures > 0 && d.Fetch.Failures >= d.Fetch.Attempts)
}

// EntryOutcome 是一个入口地址 (起始目标或喂入地址) 最终落到了哪里。
//
// 只读: 它不是新的种子来源, 站外的 Location 只是记下来告诉使用者, 不会被抓取。
type EntryOutcome struct {
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	FinalURL string `json:"final_url,omitempty"`
	// Redirect 是 3xx 的 Location 指向的主机, 只在它超出作用域 (扫描因此没能进入站点) 时才填。
	Redirect string `json:"redirect_host,omitempty"`
	// Class 是抓取失败的原因类别 (ErrClassDNS 等), 或 ErrClassSkippedScope /
	// ErrClassSkippedDangerous: 这个入口压根没被抓取。
	Class   string `json:"error_class,omitempty"`
	Error   string `json:"error,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
}

// 抓取失败的原因类别。
const (
	ErrClassDNS     = "dns"
	ErrClassRefused = "refused"
	ErrClassReset   = "reset"
	ErrClassTimeout = "timeout"
	ErrClassTLS     = "tls"
	ErrClassBudget  = "budget"
	ErrClassOther   = "other"
	// 入口地址压根没被抓取 (被作用域或破坏性关键字挡在门外), 只出现在 EntryOutcome.Class 里。
	ErrClassSkippedScope     = "skipped_scope"
	ErrClassSkippedDangerous = "skipped_dangerous"
)

// FetchHealth 是抓取健康度。
type FetchHealth struct {
	// Attempts 是页面抓取的次数 (一次可能内部重试几遍), Failures 是其中一个响应都没拿到的次数。
	Attempts int `json:"attempts"`
	Failures int `json:"failures,omitempty"`
	// Errors 按次数从多到少排, 每类带第一个例子。
	Errors []ErrorClass `json:"errors,omitempty"`
	// Status 是拿到响应的那些抓取按状态分桶, 只列非零的桶。
	Status []StatusCount `json:"status,omitempty"`
}

// ErrorClass 是一类抓取失败。
type ErrorClass struct {
	Class   string `json:"class"`
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

// StatusCount 是一个状态桶 (2xx_html / 2xx_nonhtml / 3xx_inscope / 3xx_outscope / 401_403 /
// 404 / other_4xx / 429 / 5xx / blocked / other) 的计数。
type StatusCount struct {
	Bucket string `json:"bucket"`
	Count  int    `json:"count"`
}

// CrawlLedger 记录发现的地址没有被抓取的原因。计数都是"地址个数", 不是抓取次数。
type CrawlLedger struct {
	// SigFolded 是同一个端点形状已抓满 3 个、后面的实例被折叠没抓的地址数;
	// SigFamilies 是出现过折叠的不同端点形状数; TopFolds 是折叠最多的几类 (各带一个例子);
	// FoldOverflow 是因形状表满 (2 万) 而没能归类、只计了总数的折叠数。
	SigFolded    int          `json:"sig_folded,omitempty"`
	SigFamilies  int          `json:"sig_families,omitempty"`
	TopFolds     []FoldFamily `json:"top_folds,omitempty"`
	FoldOverflow int          `json:"fold_overflow,omitempty"`
	// FacetSkipped / RouteCollapsed 是分面导航和取值路由的有意折叠 (同 Coverage)。
	FacetSkipped   int `json:"facet_skipped,omitempty"`
	RouteCollapsed int `json:"route_collapsed,omitempty"`
	// OutOfScope 是指向授权范围外主机的不同链接数; TopHosts 是其中最多的几个主机;
	// SiblingHosts 是其中与目标同属一个可注册域、使用者可能想用 --scope 纳入的主机
	// (只是建议, 作用域不会自动放宽); HostsOverflow 是主机表满 (4096) 后没能归类的链接数。
	OutOfScope    int         `json:"out_of_scope,omitempty"`
	TopHosts      []HostCount `json:"top_hosts,omitempty"`
	SiblingHosts  []HostCount `json:"sibling_hosts,omitempty"`
	HostsOverflow int         `json:"hosts_overflow,omitempty"`
	// Excluded 是主机在范围内、但被 --exclude / --include 挡下的不同链接数;
	// NonHTTP 是不是 http(s) 或无法解析的不同链接数。
	Excluded int `json:"excluded,omitempty"`
	NonHTTP  int `json:"non_http,omitempty"`
	// Dangerous 是因命中破坏性关键字 (登出、删除一类) 没有访问的不同链接数, 附最多 20 个样本。
	Dangerous int `json:"dangerous,omitempty"`
	// ReadOnlySkipped is the number of distinct write requests (POST forms,
	// JSON bodies) that were not tested because the scan is read-only.
	ReadOnlySkipped int               `json:"read_only_skipped,omitempty"`
	ReadOnlySamples []string          `json:"read_only_samples,omitempty"`
	DangerSamples   []DangerousSample `json:"danger_samples,omitempty"`
	// 下面几项是各道上限挡下的地址数, 与 Coverage 里的同名字段是同一批数字。
	PageCapped  int `json:"page_capped,omitempty"`
	DepthCapped int `json:"depth_capped,omitempty"`
	HostCapped  int `json:"host_capped,omitempty"`
	LateCapped  int `json:"late_capped,omitempty"`
	// LeftoverAtStop 是扫描被中断时已排进队列、还没轮到抓取的地址数 (至少这么多);
	// LeftoverSeeds 是中断时还没来得及过闸门的后到种子数。
	LeftoverAtStop int `json:"leftover_at_stop,omitempty"`
	LeftoverSeeds  int `json:"leftover_seeds,omitempty"`
}

// FoldFamily 是一类被折叠的端点形状。
type FoldFamily struct {
	Shape   string `json:"shape"`
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

// HostCount 是一个主机上的不同链接数。
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// NameCount 是一个名字出现的次数。
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// DangerousSample 是一条因危险关键字被跳过的链接。
type DangerousSample struct {
	URL     string `json:"url"`
	Keyword string `json:"keyword"`
}

// RenderLedger 是浏览器渲染的账。浏览器自己发出的请求不经过 HTTP 客户端的限速和
// --max-requests 预算, 所以这里单独数, 免得使用者以为 --rate 管住了全部流量。
type RenderLedger struct {
	Rendered int `json:"pages_rendered,omitempty"`
	Failed   int `json:"render_failed,omitempty"`
	Timeouts int `json:"render_timeouts,omitempty"`
	// DialogStalls / RequestCapHits / LinkCapHits 由运行期渲染那一路填 (本包只留位置)。
	DialogStalls   int `json:"dialog_stalls,omitempty"`
	RequestCapHits int `json:"request_cap_hits,omitempty"`
	LinkCapHits    int `json:"link_cap_hits,omitempty"`
	// FallbackParses / FallbackTruncated / DroppedForms 对应页面提取阶段的降级与丢弃, 同样由别处填。
	FallbackParses    int `json:"fallback_parses,omitempty"`
	FallbackTruncated int `json:"fallback_truncated,omitempty"`
	DroppedForms      int `json:"dropped_forms,omitempty"`
	// BrowserRequests 是渲染期间捕获到的浏览器请求数, 不计入 --max-requests。
	BrowserRequests int `json:"browser_requests_seen,omitempty"`
	// RuntimeLeadsNonGet 是页面运行时发现的非 GET 调用线索数, RuntimeLeadNames 是其中最常见的几个名字。
	RuntimeLeadsNonGet int         `json:"runtime_leads_nonget,omitempty"`
	RuntimeLeadNames   []NameCount `json:"runtime_lead_names,omitempty"`
	// StubRenders 是被送进浏览器的"跳转到站外的 3xx 存根"数: 浏览器会一路跟到站外。
	// StubSkipped 是按设置跳过没渲染的同类存根数。
	StubRenders int `json:"offsite_stub_renders,omitempty"`
	StubSkipped int `json:"offsite_stub_skipped,omitempty"`
}

// Any 报告是否有任何一道上限真的卡住了。
func (c *Coverage) Any() bool {
	return c != nil && (c.PagesCapped > 0 || c.DepthCapped > 0 || c.HostPagesCapped > 0 ||
		c.HostsDropped > 0 || c.PassiveDropped > 0 || c.ScriptsOverQuota > 0 ||
		c.ScriptsUnread > 0 || c.DeepOverQuota > 0 || c.LateSeedsCapped > 0 ||
		c.WellKnownDropped > 0 || c.SitemapsUnread > 0 || c.BudgetExhausted ||
		c.QueryProbeOffCount > 0 || len(c.QueryProbeOffHosts) > 0 || c.RateLimitNotable())
}

// Report 是完整的扫描报告。
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	Duration  string    `json:"duration"`
	Targets   []string  `json:"targets"`
	// Techs 是识别到的技术及其判定依据。
	// 写进报告是有用的: 它解释了某些端点是怎么被发现的, 也方便复核判断是否合理。
	Techs    map[string]string `json:"technologies,omitempty"`
	Summary  Summary           `json:"summary"`
	Findings []*model.Finding  `json:"findings"`
}

// Build 汇总扫描结果生成报告。
func Build(targets []string, started time.Time, findings []*model.Finding, s Summary) *Report {
	s.BySeverity = countBy(findings, func(f *model.Finding) string { return string(f.Severity) })
	s.ByKind = countBy(findings, func(f *model.Finding) string { return string(f.Kind) })
	s.ByConfidence = countBy(findings, func(f *model.Finding) string { return string(f.Confidence) })

	sorted := append([]*model.Finding(nil), findings...)
	model.SortFindings(sorted)

	return &Report{
		Tool:      "rscan",
		Version:   Version,
		StartedAt: started,
		Duration:  time.Since(started).Round(time.Second).String(),
		Targets:   targets,
		Summary:   s,
		Findings:  sorted,
	}
}

func countBy(fs []*model.Finding, key func(*model.Finding) string) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[key(f)]++
	}
	return out
}

// WriteJSON 输出 JSON 报告, 供 CI 流水线和安全平台消费。
func (r *Report) WriteJSON(path string) error {
	if err := ensureDir(path); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	// 报告里含有 payload 原文, 关掉 HTML 转义才能保持可读,
	// 同时也保证复制出来的 payload 可以直接用来复现。
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func ensureDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}

// HasBlocking 判断是否存在达到给定级别的漏洞, 用于 CI 卡门禁。
func (r *Report) HasBlocking(min model.Severity) bool {
	rank := map[model.Severity]int{
		model.SevCritical: 0, model.SevHigh: 1, model.SevMedium: 2,
		model.SevLow: 3, model.SevInfo: 4,
	}
	threshold, ok := rank[min]
	if !ok {
		return false
	}
	for _, f := range r.Findings {
		if rank[f.Severity] <= threshold {
			return true
		}
	}
	return false
}

// WriteText 把结果以紧凑的文本形式写到终端。
func (r *Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "\nscan finished in %s\n", r.Duration)
	fmt.Fprintf(w, "  requests %d  pages %d  endpoints %d  injection points %d\n",
		r.Summary.Requests, r.Summary.Pages, r.Summary.Endpoints, r.Summary.InjectionPoints)
	if len(r.Techs) > 0 {
		fmt.Fprintf(w, "  fingerprint: %s\n", strings.Join(SortedKeys2(r.Techs), ", "))
	}
	fmt.Fprintf(w, "  reflected %d, of which %d reflected but encoded; payloads sent %d, browser checks %d\n",
		r.Summary.ReflectedPoints, r.Summary.ProtectedPoints,
		r.Summary.PayloadsSent, r.Summary.BrowserChecks)

	if warn := r.Warning(); warn != "" {
		fmt.Fprintf(w, "\n%s\n", warn)
	}
	note := r.RateLimitNote()
	if note != "" {
		fmt.Fprintf(w, "\n%s\n", note)
	}

	if len(r.Findings) == 0 {
		if r.Trustworthy() {
			if note != "" {
				// 撞过限速但缺口不大: 结论仍然可信, 只是不能印一句干巴巴的「未发现」。
				fmt.Fprintf(w, "\nNo vulnerabilities found (except for the rate limited parts that could not be checked, see the note above).\n")
			} else {
				fmt.Fprintf(w, "\nNo vulnerabilities found.\n")
			}
		} else {
			fmt.Fprintf(w, "\nNo usable results. Until the problem above is fixed, this scan proves nothing.\n")
		}
		return
	}

	fmt.Fprintf(w, "\n%d findings:", len(r.Findings))
	for _, sev := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow} {
		if n := r.Summary.BySeverity[string(sev)]; n > 0 {
			fmt.Fprintf(w, "  %s %d", severityLabel(sev), n)
		}
	}
	fmt.Fprintln(w)

	for i, f := range r.Findings {
		fmt.Fprintf(w, "\n%d. [%s / %s] %s\n", i+1, severityLabel(f.Severity), kindLabel(f.Kind), f.URL)
		fmt.Fprintf(w, "   parameter: %s (%s)   context: %s   confidence: %s\n",
			f.Param, locationLabel(f.Location), contextLabel(f.Context), confidenceLabel(f.Confidence))
		if f.TriggerURL != "" && f.TriggerURL != f.URL {
			fmt.Fprintf(w, "   trigger page: %s\n", f.TriggerURL)
		}

		// 跨主机重定向必须写出来。
		//
		// 上面那行地址是我们请求的, 而目标可能 301 到别的站点, 数据流是在
		// 那边观测到的。不写清楚的话, 照着这份报告提赏金会提错项目 ——
		// 实测 blogs.bing.com 的一篇文章就 301 到了 azure.microsoft.com。
		if f.FinalURL != "" {
			fmt.Fprintf(w, "   Note: this URL redirects to another host; the issue is actually at: %s\n", f.FinalURL)
		}
		if f.DOMSink != "" {
			fmt.Fprintf(w, "   data flow: %s -> %s\n", f.DOMSource, f.DOMSink)
		}
		if f.Kept != "" {
			fmt.Fprintf(w, "   surviving characters: %s\n", f.Kept)
		}
		if f.Filtered != "" {
			fmt.Fprintf(w, "   filtered: %s\n", f.Filtered)
		}
		if f.Payload != "" {
			fmt.Fprintf(w, "   verified payload: %s\n", truncate(f.Payload, 120))
		}
		if len(f.Suggested) > 0 {
			fmt.Fprintf(w, "   Suggested for manual verification (not sent by the scanner):\n")
			for _, sg := range f.Suggested {
				fmt.Fprintf(w, "     %s\n", truncate(sg, 110))
			}
		}
		if f.ProbeURL != "" {
			fmt.Fprintf(w, "   probe URL: %s\n", truncate(f.ProbeURL, 160))
		}
		fmt.Fprintf(w, "   fix: %s\n", f.Remediation)
	}
	fmt.Fprintln(w)
}

// truncate 按字节截断, 但不会把一个多字节字符从中间切开
// (报告里的地址和错误文本含中文、IDN 主机名时, 从中间切会输出乱码字节)。
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func severityLabel(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return "Critical"
	case model.SevHigh:
		return "High"
	case model.SevMedium:
		return "Medium"
	case model.SevLow:
		return "Low"
	}
	return "Info"
}

func kindLabel(k model.XSSKind) string {
	switch k {
	case model.KindReflected:
		return "Reflected"
	case model.KindStored:
		return "Stored"
	case model.KindDOM:
		return "DOM-based"
	}
	return string(k)
}

func confidenceLabel(c model.Confidence) string {
	switch c {
	case model.ConfConfirmed:
		return "confirmed"
	case model.ConfProbable:
		return "probable"
	case model.ConfInjectable:
		return "injectable (no payload sent)"
	case model.ConfPossible:
		return "possible"
	}
	return string(c)
}

// locationLabel 把参数位置翻成中文。
//
// 原来是直接打印枚举值。对 query/path 还算看得懂, 但 DOM 型的源以前全落在
// fragment 上, 报告里就会写着"参数 localStorage (fragment)" —— 自相矛盾,
// localStorage 根本不在 URL 上。拿这种报告去提赏金, 评审第一眼就会
// 怀疑提交者有没有搞清楚状况。
func locationLabel(l model.ParamLocation) string {
	m := map[model.ParamLocation]string{
		model.LocQuery:    "query parameter",
		model.LocForm:     "form field",
		model.LocJSON:     "JSON field",
		model.LocMulti:    "multipart field",
		model.LocHeader:   "request header",
		model.LocCookie:   "cookie",
		model.LocPath:     "path",
		model.LocFragment: "URL fragment",
		model.LocBrowser:  "browser-side source",
	}
	if v, ok := m[l]; ok {
		return v
	}
	return string(l)
}

func contextLabel(c model.Context) string {
	m := map[model.Context]string{
		model.CtxHTMLText:      "HTML text",
		model.CtxHTMLComment:   "HTML comment",
		model.CtxAttrDouble:    "double-quoted attribute",
		model.CtxAttrSingle:    "single-quoted attribute",
		model.CtxAttrUnquoted:  "unquoted attribute",
		model.CtxAttrName:      "attribute name",
		model.CtxTagName:       "tag name",
		model.CtxURLAttr:       "URL attribute",
		model.CtxEventHandler:  "event handler",
		model.CtxScriptString:  "JS string",
		model.CtxScriptTmpl:    "template literal",
		model.CtxScriptRegex:   "regex literal",
		model.CtxScriptBlock:   "script block",
		model.CtxScriptComment: "script comment",
		model.CtxScriptData:    "script data block (not executed)",
		model.CtxStyleBlock:    "style",
		model.CtxRCDATA:        "RCDATA",
		model.CtxUnknown:       "client-side render",
	}
	if v, ok := m[c]; ok {
		return v
	}
	return string(c)
}

// SortedKeys 返回排序后的 map 键, 保证报告可复现。
func SortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pageOnly 判断这次扫描是不是只抓到了入口: 页面不超过 1 个、没有一个带参数的端点。
//
// 路径段注入点不算"测过的面": 只要抓到一个页面, 路径段就会登记一个注入点 (默认开启),
// 所以原来"注入点为 0"这个条件在默认配置下永远不成立 —— 入口 302 到单点登录、
// 只抓到一个空跳转页的扫描照样走到"未发现 XSS 漏洞"。
func (s Summary) pageOnly() bool {
	return s.Pages <= 1 && s.Endpoints == 0
}

// entryOnly 判断这次扫描有没有真正看过站点: 只抓到入口 (pageOnly), 或者抓取到的响应里
// 一个正常页面都没有 (Diagnostics.NoUsablePage: 全是站外跳转存根 / 被拦 / 失败)。
//
// 第二种不看页数和端点数: 入口地址带查询串、302 到站外时存根页也会登记一个带参数的端点
// (页面 1、端点 1), 一堆页面全是跳去同一个单点登录的存根时页面数也不止 1 ——
// 只数页面和端点, 这两种形态都会以"未发现 XSS 漏洞"收尾 (复审实测)。
func (s Summary) entryOnly() bool {
	return s.pageOnly() || s.Diagnostics.NoUsablePage()
}

// Trustworthy 判断这次扫描的结论是否可信。
//
// 不可信的情况下绝不能说"未发现漏洞" —— 这句话会被理解成"目标是安全的",
// 而真实情况是扫描器压根没能好好看一眼。给出虚假的安全结论,
// 比直接报错要危险得多: 报错至少会让人去查, 假的安全结论不会。
//
// 只抓到入口页、没有任何带参数端点的扫描同样不可信 (见 entryOnly), 抓到的响应里
// 一个正常页面都没有的扫描也一样 (它的账目会随报告一起带上, 见 Summary.Diagnostics)。
// 调用方只有 WriteText 和 HTML 报告模板, 都只用它决定最后一句话怎么说, 不影响退出码
// (退出码只看 --fail-on 和 HasBlocking): 用退出码做门禁的脚本行为不变,
// 变的只是文本 / HTML 报告的最后一句话, 以及 JSON 在这类扫描里多带一项 diagnostics。
func (r *Report) Trustworthy() bool {
	s := r.Summary
	return s.Blocked == 0 && s.Pages > 0 && s.InjectionPoints > 0 && !s.entryOnly() && !s.rateLimitLarge()
}

// Warning 返回需要提醒使用者的问题, 没有问题时返回空串。
func (r *Report) Warning() string {
	s := r.Summary
	switch {
	case s.Pages == 0 && s.Coverage.RateLimitNotable() && s.Coverage.RateLimitedRequests > 0 &&
		(s.Blocked == 0 || s.rateLimitDominates()):
		// 一个页面都没取到、而且目标在限速 (HTTP 429): 原因是限速, 不是目标不可达, 也不是被防护设备盯上了 ——
		// 别把使用者引到错的方向。又短又没标题的 429 也会被判成「被拦」, 所以这一条排在「被拦」前面。
		return "Scan could not run: not a single page was fetched because the target is rate limiting (HTTP 429), not because it is unreachable.\n" + s.Coverage.RateLimitText()
	case s.Blocked > 0 && s.Pages == 0:
		return fmt.Sprintf("Scan could not run: %d requests were blocked by WAF and not a single page was crawled.\n"+
			"  This is not \"the target is secure\" but \"the scanner was not let in\".\n"+
			"  Try: lower the rate with --rate 2, add a valid session with --cookie, or scan from an allowed source IP.", s.Blocked)
	case s.Blocked > 0:
		return fmt.Sprintf("Note: %d requests were blocked by WAF; the blocked parts were not scanned.\n"+
			"  These results cover only the parts that could be reached; do not assume the rest is safe.", s.Blocked)
	case s.Pages == 0:
		return "Scan could not run: not a single page was crawled. Check that the target is reachable and that the scope is correct." + noPageCause(s.Diagnostics)
	case s.rateLimitLarge():
		// 因目标限速没看到的部分占比大 (见 rateLimitLarge): 单独点出来, 并且 Trustworthy 为假。
		return s.Coverage.RateLimitText()
	case s.entryOnly():
		return s.entryOnlyWarning()
	case s.InjectionPoints == 0:
		return fmt.Sprintf("Note: %d pages were crawled, but no parameter to inject into was found.\n"+
			"  The target may be a purely static site, or its endpoints are hidden in client-side scripts the crawler did not find.\n"+
			"  Try: raise the depth with --depth 5, or feed a list of known URLs with --url-file.", s.Pages)
	}
	return ""
}

// entryOnlyWarning 是 entryOnly 的扫描该说的话。
func (s Summary) entryOnlyWarning() string {
	d := s.Diagnostics
	if !s.pageOnly() {
		// 页面不止一个 / 有带参数的端点, 却一个正常页面都没拿到 (走到这里就是 NoUsablePage)。
		return s.noUsablePageWarning()
	}
	// 只抓到入口页、一条带参数的链接都没引出来。几种形态要分开说, 按证据的硬度排:
	// 入口被跳走 (单点登录 / 站外域名) 或返回错误, 扫描根本没进站点;
	// 扫描被中断 / 请求预算用尽, 没来得及往下走;
	// 被页数 / 深度上限截断;
	// 最后才是接口主机——根目录空白, 真正的接口一个都没链出去。
	// 这跟"扫了一圈没找到参数"是两回事, 否则使用者会以为提高深度就能解决。
	if msg := entryCause(d); msg != "" {
		return msg
	}
	if msg := s.stoppedCause(); msg != "" {
		return msg
	}
	if c := s.Coverage; c != nil && (c.PagesCapped > 0 || c.DepthCapped > 0) {
		return "Note: the crawl was cut off by a limit at the entry page; the result covers only that one page.\n" +
			"  Raise the limit named in the coverage note (--max-pages / --depth) and scan again."
	}
	return "Note: only the entry page was crawled; it yielded no links and no endpoint with parameters.\n" +
		"  This is typical of an API-only host: the root returns no content, the API is called by a front end hosted elsewhere,\n" +
		"  it links to nothing and leaves no trace in web archives. Raising the depth will not help.\n" +
		"  Try: feed known API URLs with --url-file, or add --scope \"*.<parent domain>\"\n" +
		"  to include the sibling subdomains that call it and extract API paths from their client-side scripts."
}

// stoppedCause: 扫描是被中断或被请求预算截断的 (而不是自然走完只剩入口页) 时返回说明, 否则返回空串。
//
// 被中断的扫描里排在队列里的地址和预算用尽都有账可查 (LeftoverAtStop / BudgetExhausted),
// 这时再说"纯接口主机 / 加大深度没有用"就是错的 —— 该做的是让它跑完、或调大 --max-requests。
func (s Summary) stoppedCause() string {
	var parts []string
	if c := s.Diagnostics; c != nil && c.Crawl != nil && (c.Crawl.LeftoverAtStop > 0 || c.Crawl.LeftoverSeeds > 0) {
		parts = append(parts, fmt.Sprintf("Note: the scan was interrupted right after the entry page; %d discovered URLs were still queued and not crawled,\n"+
			"  so the result covers only the entry page. This is not \"the site is fine\"; let the scan finish and check again.", c.Crawl.LeftoverAtStop))
	}
	if s.Coverage != nil && s.Coverage.BudgetExhausted {
		parts = append(parts, "Note: the request budget (--max-requests) ran out; the scan was most likely cut off near the entry page,\n"+
			"  so the result covers only the entry page. This is not \"the site is fine\"; raise --max-requests and scan again.")
	}
	return strings.Join(parts, "\n")
}

// noUsablePageWarning: 抓到了页面 (甚至登记了端点), 但抓取到的响应全是站外跳转存根 / 被拦 / 失败。
func (s Summary) noUsablePageWarning() string {
	d := s.Diagnostics
	var mix []string
	for _, st := range d.Fetch.Status {
		if st.Count <= 0 {
			continue
		}
		name := "blocked by WAF"
		if st.Bucket == bucketOffsiteRedirect {
			name = "redirected off-site"
		}
		mix = append(mix, fmt.Sprintf("%s %d times", name, st.Count))
	}
	if d.Fetch.Failures > 0 {
		mix = append(mix, fmt.Sprintf("no response %d times", d.Fetch.Failures))
	}
	msg := fmt.Sprintf("Note: none of the %d crawled pages is a normal page of the site (%s); the scan never really got into the site.\n"+
		"  This is not \"the site is fine\"; the scanner never got in, and no page of the site was scanned.",
		s.Pages, strings.Join(mix, ", "))
	for _, e := range d.Entry {
		if e.Redirect != "" {
			msg += fmt.Sprintf("\n  Entry %d -> %s (out of scope). If %s is in your authorized scope, add --scope \"%s\" and scan again; for single sign-on also provide a session with --cookie.\n"+
				"  (entry: %s)", e.Status, e.Redirect, e.Redirect, e.Redirect, truncate(e.URL, 120))
			break
		}
	}
	if c := s.stoppedCause(); c != "" {
		msg += "\n" + c
	}
	return msg
}

// errClassLabel 是失败原因类别的中文名, 括号里留英文类别名方便对照 JSON。
func errClassLabel(c string) string {
	switch c {
	case ErrClassDNS:
		return "DNS lookup failed (dns)"
	case ErrClassRefused:
		return "connection refused (refused)"
	case ErrClassReset:
		return "connection reset by peer (reset)"
	case ErrClassTimeout:
		return "connection or response timed out (timeout)"
	case ErrClassTLS:
		return "TLS handshake failed (tls)"
	case ErrClassBudget:
		return "request budget used up (budget)"
	case ErrClassSkippedScope:
		return "entry URL is out of scope (skipped_scope)"
	case ErrClassSkippedDangerous:
		return "entry URL matches a destructive keyword (skipped_dangerous)"
	}
	return "other network error (other)"
}

// errClassAdvice 给每类失败一句下一步该做什么。
func errClassAdvice(c string) string {
	switch c {
	case ErrClassDNS:
		return "Check the spelling of the domain and that this machine's DNS / proxy can resolve it."
	case ErrClassRefused:
		return "The port is closed or blocked by a firewall; check the scheme (http / https) and the port."
	case ErrClassReset, ErrClassTimeout:
		return "The target or a WAF in front of it dropped the connection / did not respond. Lower the rate with --rate 2 and check that your source IP is not restricted."
	case ErrClassTLS:
		return "Check whether this port speaks https or http."
	case ErrClassBudget:
		return "The request budget ran out before the crawl; raise --max-requests."
	case ErrClassSkippedScope:
		return "Check whether --scope / --exclude / --include exclude the entry URL itself."
	case ErrClassSkippedDangerous:
		return "The entry path or query contains a destructive keyword such as logout / delete, so it is not visited under the read-only rule."
	}
	return ""
}

// noPageCause 在 0 页扫描里点出抓取失败的主要原因 (有账目时), 没有可说的返回空串。
func noPageCause(d *Diagnostics) string {
	if d == nil {
		return ""
	}
	// "入口被挡在门外所以一个请求都没发"只在所有入口都被挡下时才成立。只要有一个入口真的发出过请求
	// (有失败原因、有状态码、被拦), 主要原因就该看抓取失败 —— 目标拒绝连接时,
	// 夹在 --url-file 里的几个站外种子不能抢了这个结论 (复审实测)。
	var skipped *EntryOutcome
	fetched := false
	for i := range d.Entry {
		e := &d.Entry[i]
		if e.Class == ErrClassSkippedScope || e.Class == ErrClassSkippedDangerous {
			if skipped == nil {
				skipped = e
			}
			continue
		}
		fetched = true
	}
	if skipped != nil && !fetched {
		return "\n  Cause: " + errClassLabel(skipped.Class) + ", so not a single request was sent.\n  " + errClassAdvice(skipped.Class)
	}
	if d.Fetch == nil || len(d.Fetch.Errors) == 0 {
		return ""
	}
	top := d.Fetch.Errors[0]
	msg := fmt.Sprintf("\n  Main cause: %s, %d times", errClassLabel(top.Class), top.Count)
	if top.Example != "" {
		msg += "; e.g. " + truncate(top.Example, 160)
	}
	if a := errClassAdvice(top.Class); a != "" {
		msg += "\n  " + a
	}
	return msg
}

// entryCause 在"只抓到入口页"的扫描里说明入口落到了哪里, 没有可说的返回空串。
func entryCause(d *Diagnostics) string {
	if d == nil || len(d.Entry) == 0 {
		return ""
	}
	for _, e := range d.Entry {
		if e.Redirect != "" {
			return fmt.Sprintf("Note: entry %d -> %s (out of scope); the scan never got into the site and saw only a redirect page.\n"+
				"  This is not \"the site is fine\"; the scanner never got in, and no page of the site was scanned.\n"+
				"  If %s is in your authorized scope, add --scope \"%s\" and scan again; for single sign-on also provide a session with --cookie.\n"+
				"  (entry: %s)", e.Status, e.Redirect, e.Redirect, e.Redirect, truncate(e.URL, 120))
		}
	}
	for _, e := range d.Entry {
		if (e.Status == 401 || e.Status == 403) && !e.Blocked {
			// 401 / 403 多半不是地址写错: 要么需要登录态, 要么被机器人防护 / WAF 按来源挡了
			// (没被识别为拦截页的那种)。只劝"确认地址"会把人引到错的方向。
			return fmt.Sprintf("Note: the entry returned HTTP %d (access denied); there was nothing to crawl and the scan saw only this page.\n"+
				"  This is not \"the site is fine\". Common causes: login required - provide a valid session with --cookie / --header; or bot protection / a WAF blocked you by source or fingerprint -\n"+
				"  lower the rate with --rate 2 and use an allowed source IP. The entry URL may also simply be wrong.\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
		if e.Status >= 400 && !e.Blocked {
			return fmt.Sprintf("Note: the entry returned HTTP %d; there was nothing to crawl and the scan saw only this error page.\n"+
				"  This is not \"the site is fine\". Check the entry URL, or start from a page that opens normally (--url-file accepts several).\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
	}
	for _, e := range d.Entry {
		if e.Status >= 300 && e.Status < 400 {
			return fmt.Sprintf("Note: the entry returned a %d redirect that was not followed; the scan saw only a redirect page.\n"+
				"  This is not \"the site is fine\". Check the entry URL, or start from the redirect target directly.\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
	}
	return ""
}

// SortedKeys2 返回排序后的字符串 map 键, 保证报告可复现。
func SortedKeys2(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
