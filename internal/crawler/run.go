package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
)

// 可尝试注入的请求头。这些头在错误页、日志回显页里经常被原样打印出来。
var injectableHeaders = []string{"Referer", "User-Agent", "X-Forwarded-For"}

// RenderRequest 是页面运行期间实际发出的一个请求。
type RenderRequest struct {
	Method string
	URL    string
	Type   string
}

// RenderResult 是一次渲染的产物。
type RenderResult struct {
	Links    []string
	Requests []RenderRequest
}

// Renderer 把页面真正跑起来, 返回渲染后的链接和期间发出的网络请求。
// 由无头浏览器实现, 爬虫本身不依赖浏览器包。
type Renderer interface {
	Render(ctx context.Context, rawURL string) (RenderResult, error)
}

// Crawler 负责抓取站点并产出注入点。
type Crawler struct {
	cfg *config.Config
	cli *httpx.Client
	Log func(format string, args ...any)
	// Progress 每抓完一个页面回调一次, 用于向使用者实时反馈。
	//
	// 抓取阶段可能持续好几分钟: 种子多、每页还要渲染。没有逐条反馈的话,
	// 用户看到的就是一行"正在抓取站点..."挂在那里不动, 分不清是在干活还是卡死了。
	Progress func(done, queued int, url, note string)

	// OnPoints 在新注入点被发现时立刻回调一次。
	//
	// 有了它, 检测就不必等整轮抓取结束 —— 大站点抓完要几十分钟,
	// 干等着等于把前面所有时间都浪费掉。回调在抓取协程里同步执行,
	// 所以接收方不能在里面做耗时的事, 只该把东西转交出去。
	OnPoints func([]*model.InjectionPoint)
	// Renderer 可为 nil。非 nil 时, 每个页面都会交给浏览器渲染一遍。
	Renderer Renderer
	// NoFingerprint 为真时不做技术识别, 也不探测已知入口。
	NoFingerprint bool
	// MaxPassiveEndpoints 限制从归档里采纳的端点数, 0 表示用默认值。
	MaxPassiveEndpoints int
	// MaxPagesPerHost 限制单个主机最多抓多少页, 0 表示不限。
	//
	// 通配符扫描下这个上限是必须的: 几十个主机共用一份全局页数预算,
	// 其中随便一个内容站点就能把预算吃光, 剩下的主机连首页都轮不到。
	MaxPagesPerHost int

	mu      sync.Mutex
	seenURL map[string]bool // 抓取去重, 键是 sessionKey(URL): 没有会话令牌时就是 URL 本身
	// deadVariant 记着"带会话令牌、抓取失败 (出错或状态码 >= 400)"的那个具体写法。
	//
	// 这种失败不该让 sessionKey 的名额白白烧掉: 陈旧的令牌 (归档、喂入的种子里常见) 先到并失败了,
	// 之后从正确会话里链出来的有效令牌那一条就不该被挡。释放名额的同时记下这个失败的写法,
	// 免得同一条失效链接被反复重取。有界: 满了就不再释放 (退回"先到先得")。
	deadVariant map[string]bool
	seenSig     map[string]bool // 端点签名去重
	points      []*model.InjectionPoint
	pages       []string
	// seenParam 按"方法+路径+位置+参数名"去重注入点
	seenParam map[string]bool
	// crawlSig 记录每个端点已经抓过几个实例
	crawlSig map[string]int
	// hostPages 记录每个主机已经抓了多少页
	hostPages map[string]int
	// techs 记录识别到的技术及判定依据
	techs map[string]string
	// techHosts 记录"技术|主机"是否已登记过该产品的已知入口, 见 noteTech。
	techHosts map[string]bool
	// jsParams 记录每个页面从脚本里挖出的候选参数名
	jsParams map[string][]string
	// jsMessages 记录每个页面上装的 message 事件处理器
	jsMessages map[string][]MessageHandler
	// jsGadgets 记录脚本里挖到的危险数据流, 按页面归。
	//
	// 这些是原型链污染从原语变成任意代码执行的那一环。详见 jssink.go。
	jsGadgets map[string][]GadgetRead

	// pendingSeeds 是抓取开始之后才到达的种子。
	//
	// 查历史归档要花几分钟, 以前是阻塞在抓取之前跑完的 —— 大目标上开局就是
	// 两三分钟白屏, 一条进度都没有。现在两件事同时跑, 归档回来的地址
	// 从这里插进抓取队列。
	pendingSeeds []string
	// pathShapeSeen 记录每个路径形状已经测了几条
	pathShapeSeen map[string]map[string]bool
	// passiveDropped 是归档端点因配额被丢掉的个数, passiveLimit 是当时的配额。
	passiveDropped int
	passiveLimit   int
	// seedGate 关闭表示不会再有新种子送进来。
	//
	// 主循环结束之后 (队列空了, 或者层数用完了), Run 还要在 crawlLateSeeds 里等这道门:
	// 门还开着就等种子, 否则归档还没回来抓取就先结束了, 那些地址等于白查。
	// nil 表示没有外部种子来源, 主循环一结束就收工。
	seedGate <-chan struct{}
	// scriptMined 按脚本地址缓存挖掘结果。站点的几十个页面通常引用同一批
	// 打包产物, 不缓存的话光下载脚本就能把请求预算耗光。
	scriptMined map[string][]string

	// 脚本抓取的全局配额。详见 scriptbudget.go ——
	// 简单说: 闸门要看预算有多大, 而不是按"每页八个"这种跟预算无关的数来卡。
	scriptFetched int
	scriptLimit   int
	// 没读到的脚本分两本账记, 因为原因不同, 使用者该做的事也不同。
	//
	// 合成一个数就会说出"1 个脚本因配额没读取, 上限 600"这种话 ——
	// 上限六百、脚本才二十几个, 根本不可能撞配额, 真实原因是抓不下来。
	// 一句自相矛盾的提示比不提示更糟: 它会把人引去调一个根本没卡住的旋钮。
	scriptOverQuota map[string]bool // 配额用完, 没轮到它
	scriptUnread    map[string]bool // 试到头仍然抓不下来
	// scriptFails 记录每个脚本失败过几次, 用来限制重试。
	scriptFails map[string]int

	// slotValues 记录每个"父路径 + 段位置"上见过哪些不同取值,
	// 用来认出路由里的占位段, 把模板化的路径折叠成一个形状。
	slotValues map[string]map[string]bool

	// cappedPages 是因页数上限而没有抓取的地址数。
	cappedPages int
	// cappedDepth 是因深度上限而没有展开的地址数。
	cappedDepth int
	// cappedByHost 记录每个主机因单主机页数上限少抓了多少地址。
	//
	// 这道闸门原来是静默的 —— 通配符扫描下它比全局页数上限更早卡住,
	// 而使用者调大"最多页数"对它毫无作用, 又看不到任何提示。
	cappedByHost map[string]int
	// lateCapped 是后到的种子 (及其后代) 因两道闸门没有抓取的个数:
	// 后到种子的页数预算, 以及单主机页数上限。详见 crawlLateSeeds。
	lateCapped int
	// facetSkipped 是分面导航闸门挡下、没有排进抓取队列的地址数。
	// 这些地址上的参数照样登记成了注入点, 少的只是重复抓同一个模板。
	facetSkipped int
	// routeCollapsed 是取值路由 (?page=X 这一类) 里, 因"每个路径每个参数名最多
	// 八个不同取值"而依旧被折叠、没有抓取的地址数。
	routeCollapsed int
	// facet 记录每个 (主机, 路径形状) 上见过哪些查询参数名, 以及额外名额用了几个。
	facet map[string]*facetState
	// routeVals 记录每个 (主机, 路径形状, 路由参数名) 上已经各自成为签名一部分的取值。
	routeVals map[string]map[string]bool
	// routeCombos 记录每个 (主机, 路径形状) 上已经各自成为签名的路由取值组合。
	routeCombos map[string]map[string]bool
	// routedUnder 记录每个原签名 (没拼路由取值) 下已经放行了几个路由页。
	// 只给带动词取值的地址算账: 它们按原签名折叠, 而原来那三个名额里被路由页占去的
	// 部分不能再让给它们, 否则抓到的动词类页面会比原来多。至多 routeMaxKeys 条。
	routedUnder map[string]int

	// deepDone 记录已经深挖过的脚本地址与 source map 地址, 避免重复取。
	deepDone map[string]bool
	// deepBudget 是本次扫描还能为深挖花掉的请求数。
	//
	// 分包和 source map 动辄几十个文件、每个几 MB, 没有全局预算的话
	// 一个大型单页应用就能把整轮扫描的请求全花在下载脚本上。
	deepBudget int
	deepAcct   deepAccount // 逐主机份额、没轮到的地址、累计体积, 详见 jsdeep.go
	// caps 是五个可调上限的生效值 (深挖配额、robots/sitemap 入口数), 零值 = 全部默认, 见 capopts.go。
	caps capState

	// swBudget 是本次扫描还能为 service worker 花掉的请求数。
	//
	// 单开一份预算, 不跟 deepBudget 合用 —— 合用的话, 一个切了几百个分包的
	// 应用会把额度先吃光, service worker 永远轮不到。而那份预缓存清单
	// 恰恰是单页应用里最值钱的一个文件, 值得单独留几个名额。
	swBudget int
	swDone   map[string]bool

	// wk 是 robots.txt 与 sitemap 入口的取舍账目, 见 wellknown.go。
	wk WellKnownStats

	// dom 是并行 DOM 模式的完成页面登记, 默认关闭, 见 domfeed.go。
	dom domFeed

	// [钩子 wellknown.go] wkLive 记着第 0 层里已发现主机自己的抓取结果 (只在第 0 层里有值)。
	wkLive liveSlot

	// ledger 是抓取账目 (入口落点、抓取健康度、地址去了哪里、渲染账), 见 ledger.go。
	// 只记数, 不参与任何抓或不抓的决定。
	ledger Ledger

	// SkipOffsiteStubRender 为真时, 对"3xx 且 Location 超出作用域"的存根不再交给浏览器渲染。
	//
	// 默认关: 这个存根没有内容, 浏览器渲染它只会一路跟到站外 (单点登录、站外域名),
	// 但跳去站外之后又跳回站内的链路 (同意页、地域跳转) 只有浏览器走得通, 关掉渲染就看不到
	// 回来之后的页面 —— 在"不能负优化"的约束下没法证明这永远不会发生, 所以不替使用者做主。
	// 被渲染的这类存根数会记在渲染账 (StubRenders) 里; 想关就在构造爬虫之后把它设成 true。
	// 目前命令行和网页版都没有任何开关去设置它, 所以现有的所有扫描行为与改动前完全一致;
	// 是否要提供这个开关 (用浏览器时间换掉站外跳转存根的渲染) 由产品方决定。
	SkipOffsiteStubRender bool

	// variants 记着"占着 sessionKey 名额、已排进抓取队列、还没抓完"的那个带令牌写法 (占位者),
	// 以及同一个键下之后又到的另一个写法 (备用, 至多一个)。见 variantSlot。
	variants map[string]variantSlot
}

// New 构造爬虫。
func New(cfg *config.Config, cli *httpx.Client) *Crawler {
	return &Crawler{
		cfg:          cfg,
		cli:          cli,
		Log:          func(string, ...any) {},
		seenURL:      map[string]bool{},
		seenSig:      map[string]bool{},
		seenParam:    map[string]bool{},
		crawlSig:     map[string]int{},
		hostPages:    map[string]int{},
		cappedByHost: map[string]int{},
		facet:        map[string]*facetState{},
		routeVals:    map[string]map[string]bool{},
		routeCombos:  map[string]map[string]bool{},
		routedUnder:  map[string]int{},
		techs:        map[string]string{},
		jsParams:     map[string][]string{},
		jsMessages:   map[string][]MessageHandler{},
		jsGadgets:    map[string][]GadgetRead{},
		scriptMined:  map[string][]string{},
		slotValues:   map[string]map[string]bool{},
		deepDone:     map[string]bool{},
		deepBudget:   deepBudgetFor(cfg.MaxRequests),
		swBudget:     maxServiceWorkers,
		swDone:       map[string]bool{},
	}
}

// Pages 返回已成功抓取的页面 URL, 存储型检测的第二阶段会重新遍历它们。
func (c *Crawler) Pages() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.pages...)
}

// Endpoints 返回识别出的不同端点数量。
func (c *Crawler) Endpoints() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seenSig)
}

// ScriptParams 返回每个页面从前端脚本里挖出的候选参数名。
// 这些参数往往只存在于 JS 中, 表单和链接里根本看不到。
func (c *Crawler) ScriptParams() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]string, len(c.jsParams))
	for k, v := range c.jsParams {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// admitSeeds 把一批地址过作用域闸门和去重, 返回可以入队的那些。
//
// 起始种子和抓取中途到达的种子走同一条路: 闸门只写一遍, 就不会出现
// "某条路径上的种子绕过了作用域检查"这种事。
func (c *Crawler) admitSeeds(urls []string) []string {
	if len(urls) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, u := range urls {
		n := normalizeURL(u)
		// 判重按 sessionKey: 同一个页面换个会话令牌再来只放行先到的, 放行的仍是原样地址。
		key := sessionKey(n)
		// 三道闸门任何一道不过都不收 (与原来的合并判断等价); 拆开写只是为了把原因记进账目。
		if !c.cfg.InScope(n) {
			c.ledger.noteRejected(c.cfg, n)
			continue
		}
		if c.cfg.IsDangerous(n) {
			c.ledger.noteDangerous(n, c.cfg.DangerousKeyword(n))
			continue
		}
		if c.deadVariant[n] {
			continue
		}
		if c.seenURL[key] {
			c.parkSpare(key, n) // 同 collect: 名额被占时留一个备用
			continue
		}
		c.seenURL[key] = true
		c.trackVariant(key, n)
		out = append(out, n)
	}
	return out
}

// PassiveCapped 返回归档端点被配额丢掉了多少, 以及当时的配额。
//
// 用于结尾的截断汇总: 这道上限在实测里是覆盖面损失最大的一处,
// 不单独点出来, 使用者不会知道自己只扫了三分之一。
func (c *Crawler) PassiveCapped() (dropped, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.passiveDropped, c.passiveLimit
}

// SetSeedGate 告诉抓取器还会有外部种子送进来。
//
// 门关上之前, 抓取即使队列空了、层数用完了也要等一等 —— 归档查询比抓取慢得多,
// 不等的话大站点上归档地址还没回来抓取就结束了。
func (c *Crawler) SetSeedGate(gate <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seedGate = gate
}

// AddSeeds 在抓取进行中追加种子。作用域过滤在取用时统一做。
func (c *Crawler) AddSeeds(urls []string) {
	if len(urls) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendingSeeds = append(c.pendingSeeds, urls...)
}

// takePendingSeeds 取走并清空待处理的种子。
func (c *Crawler) takePendingSeeds() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.pendingSeeds
	c.pendingSeeds = nil
	return out
}

func (c *Crawler) hasPendingSeeds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pendingSeeds) > 0
}

// awaitSeeds 在抓取已经没有东西可抓、但外部种子还可能到来时等一等。
//
// 返回 true 表示等到了新种子, 抓取可以继续; false 表示不会再有了。
// 这一等不该占掉一层深度 —— 后到的种子和起始目标是平级的入口。
func (c *Crawler) awaitSeeds(ctx context.Context) bool {
	c.mu.Lock()
	gate := c.seedGate
	c.mu.Unlock()
	if gate == nil {
		return false
	}
	for {
		if c.hasPendingSeeds() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-gate:
			// 门已关上, 最后再看一眼有没有刚放进来的
			return c.hasPendingSeeds()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// MessageHandlers 返回每个页面上装的 message 事件处理器。
//
// 这是跨窗口通信那条入口的地图。污点追踪只能告诉你"我发的消息有没有流到危险的地方",
// 而真实处理器往往要求特定的消息结构, 通用探针进不了那条分支, 于是什么也测不出来。
// 把处理器本身列出来, 至少能让人知道这个入口存在、检不检查来源、读哪些字段。
// GadgetReads 返回各页面脚本里挖到的危险数据流。
//
// 只在这个主机确实能被原型链污染时才值得报 —— 判定在扫描器那边做,
// 爬虫这边只负责如实交出挖到的东西。
func (c *Crawler) GadgetReads() map[string][]GadgetRead {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]GadgetRead, len(c.jsGadgets))
	for k, v := range c.jsGadgets {
		out[k] = append([]GadgetRead(nil), v...)
	}
	return out
}

func (c *Crawler) MessageHandlers() map[string][]MessageHandler {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]MessageHandler, len(c.jsMessages))
	for k, v := range c.jsMessages {
		out[k] = append([]MessageHandler(nil), v...)
	}
	return out
}

// Points 返回已发现的注入点。
func (c *Crawler) Points() []*model.InjectionPoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*model.InjectionPoint(nil), c.points...)
}

// takeSignature 对端点做一次性认领, 返回 true 表示此前没见过。
func (c *Crawler) takeSignature(sig string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenSig[sig] {
		return false
	}
	c.seenSig[sig] = true
	return true
}

// takeParam 对一个"端点 + 参数"做一次性认领, 返回 true 表示此前没见过。
func (c *Crawler) takeParam(method, rawURL string, loc model.ParamLocation, name string) bool {
	u, err := url.Parse(rawURL)
	path := rawURL
	host := ""
	if err == nil {
		// 令牌取值不进键: 每页一个新令牌的表单提交地址、跳转落点, 同一个参数只登记一次。
		path = digitsToPlaceholder(sessionKey(u.Path))
		// 主机名不分大小写: 与 normalizeURL 同口径, 别处传进来的大写写法 (跳转落点、脚本里的绝对地址) 不会另起一份。
		host = strings.ToLower(u.Host)
	}
	key := strings.ToUpper(method) + " " + host + path + " " + string(loc) + ":" + name

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenParam[key] {
		return false
	}
	c.seenParam[key] = true
	return true
}

// addPointsForRequest 为一个请求上的每个参数生成注入点。
//
// 去重按"方法 + 归一化路径 + 位置 + 参数名"逐个参数进行, 而不是按整个端点。
//
// 按端点去重是错的: 端点签名里含全部参数名, 于是 ?a=1 和 ?a=1&b=2 算两个端点,
// 参数 a 就被登记两遍。归档数据里同一个路径往往有几十种参数组合,
// 实测一个站点因此撑出五千多个注入点, 其中九成以上是同一批参数的重复。
// 而测 /search 的 q 就是一件事, 旁边有没有别的参数并不改变它。
func (c *Crawler) addPointsForRequest(r *model.Request, loc model.ParamLocation) {
	names := paramNamesOf(r)
	if len(names) == 0 {
		return
	}
	if c.cfg.ReadOnly && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		c.ledger.noteReadOnly(r.Method + " " + r.URL)
		return
	}
	// 端点签名仍然登记, 它用来统计"发现了多少个不同端点"
	c.takeSignature(endpointSignature(r.Method, r.URL, names))

	var added []*model.InjectionPoint
	for name, vals := range r.Params {
		if c.cfg.SkipParam(name) {
			continue
		}
		if !c.takeParam(r.Method, r.URL, loc, name) {
			continue
		}
		orig := ""
		if len(vals) > 0 {
			orig = vals[0]
		}
		added = append(added, &model.InjectionPoint{
			Base:     r,
			Location: loc,
			Name:     name,
			Original: orig,
		})
	}

	// 请求头注入点按端点挂一次即可
	if c.cfg.TestHeaders {
		for _, h := range injectableHeaders {
			if c.cfg.PinnedHeader(h) {
				continue
			}
			if !c.takeParam(r.Method, r.URL, model.LocHeader, h) {
				continue
			}
			added = append(added, &model.InjectionPoint{
				Base:     r,
				Location: model.LocHeader,
				Name:     h,
				Original: "",
			})
		}
	}

	if len(added) == 0 {
		return
	}
	c.mu.Lock()
	c.points = append(c.points, added...)
	c.mu.Unlock()
	if c.OnPoints != nil {
		c.OnPoints(added)
	}
}

// pointsFromURL 把 URL 上的查询参数变成注入点。
func (c *Crawler) pointsFromURL(rawURL string) {
	// 作用域与破坏性判定在这里再做一次。调用方已经过滤过, 但注入点一旦生成
	// 就会被反复请求几十次, 这个位置漏掉的后果比别处都严重。
	if !c.cfg.InScope(rawURL) || c.cfg.IsDangerous(rawURL) {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	// u 是指针, 必须先取出查询串再清空, 否则下面读到的是空的。
	// 这里踩过一次: 清空放在前面, 查询型注入点会被整片吞掉。
	q := u.Query()
	base := *u
	base.RawQuery = ""
	bare := newRequest(http.MethodGet, base.String())

	// 路径段本身也是可控输入, 跟有没有查询参数无关。
	// 纯静态的、一个参数都没有的站点依然可能在面包屑或 404 页上回显路径。
	c.addPathPoints(bare)

	if len(q) == 0 {
		return
	}
	r := newRequest(http.MethodGet, base.String())
	for k, v := range q {
		r.Params[k] = append([]string(nil), v...)
	}
	c.addPointsForRequest(r, model.LocQuery)
}

// addPathPoints 为一个 URL 的路径段生成注入点。
//
// 去重和参数一样走 takeParam: 归一化后的路径 + 段名。这样 /user/123 和
// /user/456 只会登记一次 —— 它们背后是同一段路由代码。
func (c *Crawler) addPathPoints(r *model.Request) {
	if !c.cfg.TestPath {
		return
	}
	// 去重按"路径形状"而不是按具体路径。/blog/文章A 和 /blog/文章B 背后
	// 是同一个处理器, 逐篇测一遍是在重复做同一件事, 而且会把请求预算吃光。
	added := c.pathPointsFor(r)
	if len(added) == 0 {
		return
	}
	c.mu.Lock()
	c.points = append(c.points, added...)
	c.mu.Unlock()
	if c.OnPoints != nil {
		c.OnPoints(added)
	}
}

// pointsFromForm 把一个表单变成注入点。
func (c *Crawler) pointsFromForm(f *Form) {
	if f.Action == "" || !c.cfg.InScope(f.Action) || c.cfg.IsDangerous(f.Action) {
		return
	}
	r := newRequest(f.Method, f.Action)
	loc := model.LocForm

	if f.Method == http.MethodGet {
		// GET 表单的字段最终会进查询串
		u, err := url.Parse(f.Action)
		if err != nil {
			return
		}
		for k, v := range u.Query() {
			r.Params[k] = append([]string(nil), v...)
		}
		u.RawQuery = ""
		r.URL = u.String()
		r.BodyKind = model.BodyNone
		loc = model.LocQuery
	} else {
		if f.Enctype == "multipart/form-data" {
			r.BodyKind = model.BodyMultipart
			loc = model.LocMulti
		} else {
			r.BodyKind = model.BodyForm
		}
	}

	for _, name := range f.Order {
		r.Params[name] = []string{f.Fields[name]}
	}
	c.addPointsForRequest(r, loc)
}

// maxDeadVariants 是 deadVariant 最多记多少条。一条是一个失败的具体地址, 几千条已经是
// "整站的会话令牌都是坏的"了, 再往上记只占内存; 满了就不再释放名额, 行为退回先到先得。
const maxDeadVariants = 4096

// maxVariantSlots 是 variants 最多同时记多少个键。
//
// 一个键只在"占位者排进抓取队列、还没抓完"期间存在, 抓完 (成功、或失败后备用也抓完) 立刻删掉,
// 所以常态下只有一层队列里带令牌的地址那么多。四千个够放下一层里带令牌的页面, 再宽的一层
// 里后来的键没有备用名额, 行为退回先到先得 —— 只损失优化、不损失覆盖, 内存也有硬上限。
const maxVariantSlots = 4096

// variantSlot 是 sessionKey 名额上的两个写法: 占位者, 和至多一个备用。
//
// 同一批里同一个页面带着不同令牌出现两次 (一个陈旧、一个有效) 时, 只放行先到的那个,
// 后到的有效那条就被挡在外面 —— 而先到的若是陈旧令牌, 抓下来就是 403, 私有区域整块丢了。
// 改动之前每种写法各抓一遍, 不会丢。备用把它补回来, 又不把放大放回来:
//   - 备用只在占位者抓取失败 (出错、被拦截、状态码 >= 400) 之后才抓, 占位者成功就不抓,
//     所以令牌每条链接一换、页面又都正常的站点, 请求数和不带备用时一模一样;
//   - 一个键只留一个备用, 顶上之后再失败也不再往下找 (键随之释放, 后面的层里新写法照旧可以进);
//     令牌每条链接一换、页面又都 404 的站点, 每个键每层至多多抓一次。
//
// 代价是同一批里同一个页面出现三个以上写法时, 只有先到的前两个有机会 (第三个起被挡, 和改动之前的
// 先到先得一样)。这是上界换来的: 备用要是留两个, 每个键每层就可能多抓两次。
type variantSlot struct {
	claimant string // 占着名额的那个写法, 抓取和登记用的就是它
	spare    string // 之后到的另一个写法; 空表示没有
}

// trackVariant 给一个刚放行 (已排进抓取队列) 的带令牌地址建立占位记录。调用方须持有 c.mu。
// 没有令牌的地址 (键就是它自己) 不记: 它没有"另一个写法"。
func (c *Crawler) trackVariant(key, l string) {
	if key == l || len(c.variants) >= maxVariantSlots {
		return
	}
	if c.variants == nil {
		c.variants = map[string]variantSlot{}
	}
	c.variants[key] = variantSlot{claimant: l}
}

// parkSpare 把一个"名额已被占、只差令牌不同"的地址留作备用。调用方须持有 c.mu。
// 只留第一个; 和占位者、或和已有备用是同一个写法的不算。
func (c *Crawler) parkSpare(key, l string) {
	if len(c.variants) == 0 || key == l {
		return
	}
	slot, ok := c.variants[key]
	if !ok || slot.spare != "" || slot.claimant == l {
		return
	}
	slot.spare = l
	c.variants[key] = slot
}

// settleSessionKey 在一个带令牌的地址抓取成功之后收掉它的占位记录 (备用随之作废)。
// 名额本身照旧占着: 之后到的别的写法只放行先到的那个。
func (c *Crawler) settleSessionKey(target string) {
	key := sessionKey(target)
	if key == target {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot, ok := c.variants[key]; ok && slot.claimant == target {
		delete(c.variants, key)
	}
}

// releaseSessionKey 在一个带会话令牌的地址抓取失败之后释放它占的判重名额, 见 deadVariant。
// 没有令牌的地址 (键就是它自己) 什么都不做。
//
// 有备用时名额不释放而是转手: 备用成了新的占位者, 返回它, 由调用方立刻抓一次
// (占位者抓取失败, 备用才是这个页面的另一次机会)。没有备用则和以前一样, 名额释放、失败的写法记进 deadVariant。
func (c *Crawler) releaseSessionKey(target string) (spare string) {
	key := sessionKey(target)
	if key == target {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, tracked := c.variants[key]
	if tracked && slot.claimant != target {
		// 名额现在归另一个写法 (占位者还没抓完): 这一个失败与它无关, 名额也不归它释放。
		// 正常流程里走不到 —— 同一个键同一时刻只有一个占位者在抓 —— 这里是兜底, 免得误删别人的名额。
		return ""
	}
	released := false
	if len(c.deadVariant) < maxDeadVariants {
		if c.deadVariant == nil {
			c.deadVariant = map[string]bool{}
		}
		c.deadVariant[target] = true
		released = true
	}
	if tracked && slot.spare != "" {
		// 转手不受 maxDeadVariants 管: 备用有自己的上限 (maxVariantSlots), 而且名额没有释放。
		c.variants[key] = variantSlot{claimant: slot.spare}
		return slot.spare
	}
	if tracked {
		delete(c.variants, key)
	}
	if released {
		delete(c.seenURL, key)
	}
	return ""
}

// pagesFull 判断页数上限是不是已经用完了。
func (c *Crawler) pagesFull() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pages) >= c.cfg.MaxPages
}

// fetchOne 抓取单个页面并提取其中的信息, 返回页面上发现的链接。
//
// 带令牌的写法抓失败、又有备用写法时, 紧接着把备用抓一次 (同一层、同一个名额, 不再走 collect 的闸门:
// 它顶替的是占位者, 占位者的各道名额已经记过账)。至多一次: 备用再失败也不再往下找。
//
// 备用不走 collect, 但它是多出来的一次抓取: 单主机页数上限 (MaxPagesPerHost) 得由它自己在这里查、
// 自己记账, 见 takeSpareHostSlot。
func (c *Crawler) fetchOne(ctx context.Context, target string) []string {
	links, spare := c.fetchPage(ctx, target)
	if spare == "" || ctx.Err() != nil || c.pagesFull() || !c.takeSpareHostSlot(spare) {
		return links
	}
	more, _ := c.fetchPage(ctx, spare)
	return append(links, more...)
}

// rateLimitedNote 给被目标限速的页面抓取在进度文字后加一句交代 (其余情况为空串, 进度文字一字不变)。
func rateLimitedNote(resp *httpx.Response) string {
	if resp != nil && resp.RateLimited {
		return " (target is rate limiting, got no real content for this page)"
	}
	return ""
}

// takeSpareHostSlot 给备用抓取在单主机页数上限里占一个名额, 名额用完返回 false (备用就不抓了)。
//
// 占位者在 collect 里已经记过一份账, 备用是占位者失败之后多出来的又一次抓取, 不记的话一个"带令牌的
// 页面都失败"的主机每个键会抓两次, 抓到的页数是上限的两倍 (改动之前每种写法各抓一遍、各占一份名额,
// 上限守得住)。查和记在同一把锁里做完: 同一层里几个备用同时来, 名额也只会放出剩下的那几个。
// 没设上限 (MaxPagesPerHost 为 0) 时 hostPages 本来就不记, 什么都不做、备用照抓。
func (c *Crawler) takeSpareHostSlot(spare string) bool {
	if c.MaxPagesPerHost <= 0 {
		return true
	}
	h := hostOfURL(spare)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostPages[h] >= c.MaxPagesPerHost {
		// 没抓的备用也是一个被上限挡下的地址: 计进去, 不然"只剩备用被挡"的主机汇总里看不出撞过上限。
		c.cappedByHost[h]++
		return false
	}
	c.hostPages[h]++
	return true
}

// fetchPage 抓取一个页面。第二个返回值是占位者抓取失败之后转手过来的备用写法, 没有就是空。
func (c *Crawler) fetchPage(ctx context.Context, target string) ([]string, string) {
	var spare string
	req := newRequest(http.MethodGet, target)
	resp, err := c.cli.Do(ctx, req)
	c.noteOriginFetch(target, err) // [钩子 wellknown.go] 已发现主机的死活线索 (只在第 0 层里记)
	// 抓取账目: 失败原因 / 状态桶 / 入口落点; offsite 是 3xx 存根指向的站外主机 (没有则空)。
	offsite := c.noteFetch(ctx, target, resp, err)
	if err != nil {
		spare = c.releaseSessionKey(target)
		c.Log("crawl failed %s: %v", target, err)
		return nil, spare
	}
	if resp.Blocked || resp.Status >= 400 {
		spare = c.releaseSessionKey(target)
	} else {
		c.settleSessionKey(target)
	}

	if resp.Blocked {
		// 拦截页里没有真实内容, 继续解析只会得到一堆噪声
		if resp.RateLimited {
			// 又短又没标题的 429 同时被判成了「被拦」: 行为照旧 (止损计数等都不变), 进度里如实写成限速。
			c.report(target, fmt.Sprintf("rate limited by target (HTTP %d), rejected", resp.Status))
		} else {
			c.report(target, "blocked by WAF")
		}
		return nil, spare
	}

	// 跳转落点的主机名可能带大写 (IIS / NetBIOS 企业环境常见: 302 到 http://INTRANET01/…)。
	// 页面里解析出来的链接都过了 normalizeURL, 主机名是小写; 落点只在这里折一次小写, 此后一律用 landing:
	// base (同源判断: mineScripts 比较 u.Host != base.Host, 不折的话会认为自己的脚本是外站的而整批不抓)、
	// 页面清单 c.pages、脚本线索的键 (jsParams / jsMessages / jsGadgets) 全部同一个写法。
	// 键不统一的话, 页面上指回自己的链接 (小写) 和落点 (大写) 会让 BuildDOMTargets 把同一页拆成两个目标,
	// DOM 阶段白多一次浏览器访问。主机名本来就是小写的 (绝大多数) 原样不动, 字节都不变。
	landing := resp.URL
	var base *url.URL
	if u, perr := url.Parse(landing); perr == nil {
		if lower := strings.ToLower(u.Host); lower != u.Host {
			u.Host = lower
			landing = u.String()
		}
		base = u
	}

	c.mu.Lock()
	c.pages = append(c.pages, landing)
	c.mu.Unlock()

	// 当前页面 URL 上的查询参数本身就是注入点
	c.pointsFromURL(target)

	if base == nil {
		return nil, spare
	}

	// 跳转之后的地址也要登记。
	//
	// 服务端把 /dashboard 打到 /login?returnUrl=%2Fdashboard&sso=1 是最常见的
	// 一种跳转, 而 returnUrl 这类参数正是重点。只认发出去的那个地址,
	// 跳转过程中新长出来的参数一个都看不见 —— 而它们是服务端自己加的,
	// 比任何猜出来的参数都实在。
	if resp.URL != target {
		c.pointsFromURL(normalizeURL(resp.URL))
	}

	// 技术识别放在内容解析之前。
	// 没内容可爬的响应恰恰最有价值: 只返回 JSON 错误的根路径页面上什么都没有,
	// 但那段错误结构写明了后端是什么产品, 而这往往是这类主机唯一的入口来源。
	techPaths := c.noteTech(base, resp)

	// 响应头是一份零成本的情报。最值钱的是 CSP: 站点为了让自己的前端能跑,
	// 必须把它调用的每一个主机写进去 —— 那是应用自己写的权威主机清单。
	// 这些字节每个响应都带着, 原先一个都没读。
	techPaths = append(techPaths, MineHeaders(base, resp.Header)...)

	if !resp.IsHTML() {
		// 非 HTML 不等于没情报。渲染器抓到的运行期请求几乎全是 JSON 接口,
		// 响应里写着下一页地址、关联资源地址、以及一整套只有后端知道的 URL。
		// 请求已经发了, 只差读一下。
		fromBody := c.mineNonHTML(base, resp)
		c.report(target, fmt.Sprintf("status %d, not HTML, %d URLs read", resp.Status, len(fromBody))+rateLimitedNote(resp))
		return append(techPaths, fromBody...), spare
	}

	// 错误页照样解析。
	//
	// 以前状态码一过 400 就整页扔掉, 那等于把两类东西一起丢了:
	// 单页应用对深层路由普遍返回 404 却照发整个应用外壳, 里面是完整的
	// 导航和打包产物; 传统站点的 404 页上常挂着站内搜索表单 ——
	// 而搜索框正是反射型最容易出的地方。
	//
	// 只是不把浏览器花在错误页上: 渲染一次的代价比解析高一个量级,
	// 而错误页跑起来通常也长不出新东西。
	errorPage := resp.Status >= 400

	info := Extract(base, resp.Body)
	// 提取阶段的降级与丢弃记进账: 被当作危险而没登记的表单数、超深嵌套页改用后备树读取的次数。
	// 只记数, 不影响抓取; 它们回答"为什么这页的表单/链接比预期少"。
	c.ledger.NoteExtract(info.DroppedForms, info.ParsedFallback, info.FallbackTruncated)
	// 内容类型写的是 HTML, 内容却是 JSON: 老后端常见。HTML 解析读不出任何东西,
	// 就再按非 HTML 响应挖一遍, 两边的结果并起来。零额外请求, 新地址照样走 collect 的各道闸门。
	if looksLikeJSONBody(resp.Body) {
		info.Links = append(info.Links, c.mineBodyText(base, resp)...)
	}
	mined := c.mineScripts(ctx, base, info.Scripts)
	var domSeq uint64 // 并行 DOM 模式用的写入流水号, 没开启时恒为 0
	if len(mined.Params) > 0 {
		c.mu.Lock()
		c.jsParams[stripFragmentURL(landing)] = mined.Params
		domSeq = c.nextDOMSeqLocked()
		c.mu.Unlock()
	}
	if len(mined.Messages) > 0 {
		c.mu.Lock()
		c.jsMessages[stripFragmentURL(landing)] = mined.Messages
		domSeq = c.nextDOMSeqLocked()
		c.mu.Unlock()
	}
	if len(mined.Gadgets) > 0 {
		c.mu.Lock()
		c.jsGadgets[stripFragmentURL(landing)] = mined.Gadgets
		c.mu.Unlock()
	}
	// 脚本里读出的"端点 + 参数"直接登记成注入点。
	// 这些参数是应用代码里写明的, 不是猜的, 所以值得当作一等入口。
	for _, e := range mined.Endpoints {
		c.pointsFromMinedEndpoint(base, e)
	}
	links := append(info.Links, mined.Paths...)
	links = append(links, techPaths...)
	c.report(target, fmt.Sprintf("status %d, %d links, %d params", resp.Status, len(links), len(mined.Params))+rateLimitedNote(resp))

	// 把页面真正跑一遍。
	//
	// 只解析服务端返回的 HTML 是不够的: 前端应用的导航、列表、接口调用
	// 全都是 JS 执行之后才产生的。更重要的是, 页面跑起来时会把真实的接口
	// 连同真实的参数原原本本发出去 —— 直接记录下来就行, 不需要靠正则
	// 从压缩过的打包产物里抠, 更不需要靠猜。
	skipStub := offsite != "" && c.SkipOffsiteStubRender
	if skipStub && c.Renderer != nil && ctx.Err() == nil && !errorPage {
		c.ledger.NoteRenderSkipped() // 站外跳转存根: 按设置不交给浏览器 (它会一路跟到站外)
	}
	if c.Renderer != nil && ctx.Err() == nil && !errorPage && !skipStub {
		rr, rerr := c.Renderer.Render(ctx, resp.URL)
		c.ledger.NoteRender(RenderStat{
			Failed:          rerr != nil && ctx.Err() == nil,
			Timeout:         rerr != nil && ctx.Err() == nil && errors.Is(rerr, context.DeadlineExceeded),
			OffsiteStub:     offsite != "",
			BrowserRequests: len(rr.Requests),
		})
		if rerr == nil {
			before := len(links)
			links = append(links, rr.Links...)
			xhr := c.absorbRequests(rr.Requests)
			links = append(links, xhr...)
			if len(rr.Links) > before || len(xhr) > 0 {
				c.Log("render %s: %d links in HTML, %d after render, %d runtime requests",
					shortenURL(target), before, len(rr.Links), len(rr.Requests))
			}
		}
	}
	for _, f := range info.Forms {
		c.pointsFromForm(f)
		// GET 表单的提交地址本身就是一个可访问页面, 但通常没有任何 a 标签链到它。
		// 不把它加进抓取队列, 搜索结果页这类入口就会整个漏掉。
		if f.Method == http.MethodGet && f.Action != "" {
			links = append(links, f.Action)
		}
	}
	// 页面到这里才算处理完 (链接、表单、注入点、脚本名字都已登记): 登记给并行 DOM 模式。
	//
	// 键必须和 jsParams / jsMessages / c.pages 用的是同一个写法 (landing, 落点折过小写),
	// 不是 resp.URL: 消费方要凭这个键和抓取结束后的 BuildDOMTargets 取到同一份脚本名字,
	// 键不统一会让同一页被拆成两个目标、挖出的参数名查不到 —— 静默少测, 看不出来。
	c.noteDonePage(stripFragmentURL(landing), mined.Params, mined.Messages, domSeq)
	return links, spare
}

// collect 对一层抓取产出的链接做过滤与去重, 返回下一层要抓的 URL。
func (c *Crawler) collect(found []string) []string {
	var next, register []string
	skipped := 0

	c.mu.Lock()
	for _, l := range found {
		// 普通锚点 (#content) 不是新页面: 先去掉, 渲染器返回的链接也由此统一。
		l = dropPlainFragment(l)
		if !c.cfg.InScope(l) {
			c.ledger.noteRejected(c.cfg, l) // 只记账: 站外主机 / 被排除规则挡下
			continue
		}
		if c.cfg.IsDangerous(l) {
			// 登出、删除这类链接绝不主动访问, 否则扫描器会把自己踢下线,
			// 或者直接破坏业务数据。
			skipped++
			c.ledger.noteDangerous(l, c.cfg.DangerousKeyword(l))
			continue
		}
		// 判重按 sessionKey, 抓取和登记的仍是原样的 l: 同一个页面换个令牌再来 (令牌每条链接
		// 一换的站点会让链接数成倍放大) 只放行先到的那个, 令牌稳定的站点里先到的就是会话本身。
		// 先到的若抓失败了, 同一批里后到的那个写法 (至多一个, 见 variantSlot) 顶上。
		key := sessionKey(l)
		if c.deadVariant[l] {
			continue
		}
		if c.seenURL[key] {
			// 名额已被同一页面的另一个令牌写法占了: 留一个备用, 占位者抓失败时顶上 (见 variantSlot)。
			c.parkSpare(key, l)
			continue
		}
		c.seenURL[key] = true
		register = append(register, l)

		// 同一个端点只抓有限几个实例。
		//
		// 内容型站点上, /notice?id=xxx 这样的详情页可能有上万个, 但它们走的是
		// 同一段模板代码, 扫第一个和扫第一万个结果完全一样。不做这道限制的话,
		// 页面预算会被一类页面全部吃掉, 站点上其余的端点根本轮不到。
		sig := endpointSignature(http.MethodGet, l, queryNamesOf(l))
		// 带查询串的地址再过两道签名闸门 (详见 crawlgate.go)。没有查询串的不多走一步。
		var qg *queryGate
		if strings.IndexByte(l, '?') >= 0 {
			qg = newQueryGate(l)
		}
		slots := 0 // 这个签名下路由页占去的名额 (只有带动词取值的地址才算, 见 routedUnder)
		if qg != nil {
			// 取值路由: ?page=X 这类由取值决定处理器的参数, 取值也算进签名。
			qg.baseSig = sig
			sig += c.routeSuffix(qg)
			if qg.verbLike {
				slots = c.routedUnder[sig]
			}
		}
		if c.crawlSig[sig]+slots >= maxPagesPerEndpoint {
			if qg != nil && qg.overflow {
				c.routeCollapsed++
			} else {
				c.ledger.noteSigFold(sig, l) // 同模板已抓满: 记形状和一个例子, 让使用者看见折叠了什么
			}
			continue
		}
		// 分面导航: 已知参数名的又一种组合只能用共享的额外名额。
		// 注入点不受影响 —— register 里的地址照样都会登记, 少的只是重复抓同一个模板。
		if qg != nil && !c.facetAdmit(qg) {
			// 名额照记: 同签名的后续地址参数名一样、分面判断也一样, 会被同样挡下 ——
			// 让它们由"同签名最多三个"照旧丢掉, 而不是每个都算成被分面闸门挡下。
			// 计数只数"原来会抓、现在不抓"的地址。
			c.crawlSig[sig]++
			c.facetSkipped++
			continue
		}

		// 单个主机的页数上限。通配符扫描时几十个主机共用全局预算,
		// 不设这道闸门, 其中一个内容站点就能把预算吃光。
		if c.MaxPagesPerHost > 0 {
			h := hostOfURL(l)
			if c.hostPages[h] >= c.MaxPagesPerHost {
				c.cappedByHost[h]++
				continue
			}
			c.hostPages[h]++
		}
		c.crawlSig[sig]++
		if qg != nil {
			c.routeCommit(qg)
		}

		if len(c.pages) < c.cfg.MaxPages {
			next = append(next, l)
			c.trackVariant(key, l)
		} else {
			// 记下来有多少地址是因为页数上限没去抓的。
			// 不说出来的话, 使用者看到"未发现漏洞"会以为站点已经扫全了,
			// 实际上只看了一部分 —— 这和被防护拦掉却不吭声是同一类问题。
			c.cappedPages++
		}
	}
	c.mu.Unlock()

	// pointsFromURL 内部要取同一把锁, 必须在锁外调用。
	// 即使某些链接因深度或页数上限不再抓取, 它们 URL 上的参数依然登记为注入点,
	// 这样检测覆盖面不会被爬取预算卡死。
	for _, l := range register {
		c.pointsFromURL(l)
	}
	if skipped > 0 {
		c.Log("skipped %d destructive links", skipped)
	}
	return next
}

// crawlLevel 并发抓取一层。
func (c *Crawler) crawlLevel(ctx context.Context, urls []string) []string {
	return c.collect(c.fetchLevel(ctx, urls))
}

// fetchLevel 并发抓取一层里的全部地址, 返回从中发现的链接 (还没过滤和去重)。
// [钩子 wellknown.go] 从 crawlLevel 里拆出来, 只为让第 0 层能分两批抓、再一起过滤, 见 crawlFirstLevel。
func (c *Crawler) fetchLevel(ctx context.Context, urls []string) []string {
	sem := make(chan struct{}, c.cfg.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var found []string

	for i, u := range urls {
		if ctx.Err() != nil {
			c.ledger.addLeftover(len(urls) - i) // 被中断: 本层还没轮到的地址 (已排队、没抓)
			break
		}
		c.mu.Lock()
		over := len(c.pages) >= c.cfg.MaxPages
		if over {
			// 本层还没轮到的地址是页数上限丢下的, 记进账里。
			//
			// 它们当初入队时页数还没满, 所以 collect 里那道计数没有算过它们;
			// 不在这里补上, 页数在本层中途撞顶时结尾汇总会少报甚至完全不报。
			c.cappedPages += len(urls) - i
		}
		c.mu.Unlock()
		if over {
			break
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(target string) {
			defer wg.Done()
			defer func() { <-sem }()
			links := c.fetchOne(ctx, target)
			if len(links) == 0 {
				return
			}
			mu.Lock()
			found = append(found, links...)
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	return found
}

// Run 以广度优先方式抓取站点, 直到耗尽深度、页数或请求预算。
func (c *Crawler) Run(ctx context.Context) error {
	// 被中断时, 还没来得及过闸门的后到种子也是"发现了、没抓到"的, 记进账目 (只读一个长度)。
	defer func() {
		if ctx.Err() != nil {
			c.mu.Lock()
			n := len(c.pendingSeeds)
			c.mu.Unlock()
			c.ledger.setLeftoverSeeds(n)
		}
	}()
	// 先把 robots.txt 和 sitemap 里的入口捞出来, 和起始目标一起作为第一层。
	// 几个请求换一批平时爬不到的路径, 性价比最高。
	// [钩子 wellknown.go] 已发现主机 (cfg.SeedURLs 里的主机) 的 robots.txt 与 sitemap 不在这里读: 要等第 0 层里它们
	// 自己的抓取结果出来再读 (死主机不读, 第一个目标请求也不等它们), 见 crawlFirstLevel。
	wellKnown := c.seedTargetWellKnown(ctx)
	if len(wellKnown) > 0 {
		c.Log("robots and sitemap gave %d entry points", len(wellKnown))
	}
	c.trackDiscoveredOrigins()

	var frontier []string
	skipped := 0
	c.mu.Lock()
	// 起始目标和外部喂入的 URL 一起作为第一层。
	// 喂入的 URL 同样要过作用域闸门, 否则一个 URL 列表就能把扫描带出授权范围。
	seeds := append([]string{}, c.cfg.Targets...)
	seeds = append(seeds, c.cfg.SeedURLs...)
	seeds = append(seeds, wellKnown...)
	nEntries := len(c.cfg.Targets) + len(c.cfg.SeedURLs) // 前面这些是入口, 其后是 robots / sitemap 带来的
	for si, t := range seeds {
		n := normalizeURL(t)
		if !c.cfg.InScope(n) {
			skipped++
			c.ledger.noteRejected(c.cfg, n)
			if si < nEntries {
				c.ledger.noteEntrySkipped(n, report.ErrClassSkippedScope)
			}
			continue
		}
		if c.cfg.IsDangerous(n) {
			skipped++
			c.ledger.noteDangerous(n, c.cfg.DangerousKeyword(n))
			if si < nEntries {
				c.ledger.noteEntrySkipped(n, report.ErrClassSkippedDangerous)
			}
			continue
		}
		// 使用者贴来的起始地址可能带着会话令牌: 原样抓取, 令牌只参与判重 (见 sessionKey)。
		key := sessionKey(n)
		if c.seenURL[key] {
			c.parkSpare(key, n) // 同 collect: 名额被占时留一个备用
			continue
		}
		c.seenURL[key] = true
		c.trackVariant(key, n)
		frontier = append(frontier, n)
		if si < nEntries {
			c.ledger.markEntry(n) // 记它抓取的结果, 见 EntryOutcome
		}
	}
	c.mu.Unlock()
	if skipped > 0 {
		c.Log("%d fed URLs skipped (out of scope or destructive)", skipped)
	}

	depth := 0
	for depth <= c.cfg.MaxDepth {
		if err := ctx.Err(); err != nil {
			c.ledger.addLeftover(len(frontier)) // 被中断: 下一层已经排好、还没抓的地址
			return err
		}
		if depth == 0 && c.wkLive.p.Load() != nil { // [钩子 wellknown.go] 有已发现主机: 第 0 层分两批抓, 见 crawlFirstLevel
			var ran bool
			if frontier, ran = c.crawlFirstLevel(ctx, frontier, wellKnown); !ran {
				break
			}
			depth++
			continue
		}
		// 抓取过程中到达的种子 (归档查询是并行跑的) 并进本层。
		frontier = append(frontier, c.admitSeeds(c.takePendingSeeds())...)
		if len(frontier) == 0 {
			// 队列空了, 归档可能还没回来: 交给下面的 crawlLateSeeds 去等。
			break
		}
		c.Log("crawl depth %d: %d URLs", depth, len(frontier))
		frontier = c.crawlLevel(ctx, frontier)
		depth++
	}
	// 层数用完时队列里还剩着东西, 说明是深度上限把抓取截断的。
	if len(frontier) > 0 {
		c.mu.Lock()
		c.cappedDepth = len(frontier)
		c.mu.Unlock()
		if ctx.Err() != nil {
			// 恰好在最后一层被中断: 这些地址既是深度没展开的、也是中断时还排着队的。
			// 两本账各记一次 (只在这一个边界上有重叠, 账目里的"中断时排队"是下限)。
			c.ledger.addLeftover(len(frontier))
		}
	}
	// 主循环结束 (队列空了或层数用完) 之后才到的种子在这里接。
	c.crawlLateSeeds(ctx, depth)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.Log("crawl finished: %d pages, %d endpoints, %d injection points",
		len(c.pages), len(c.seenSig), len(c.points))
	return nil
}

// lateSeedBudgetDiv 决定后到种子多出来的那部分抓取最多占页数上限的几分之几: 四分之一。
//
// 后到种子的抓取是在主循环之外多出来的一轮, 不能让它不设上限地吃掉页数预算 ——
// 归档一次能带回几千条地址, 每条还要再往下展开几层。四分之一足够把那批地址
// 本身和它们的前几层走完, 又给页数上限留下四分之三的余地。
// 不为它预留名额: 主抓取先跑, 后到种子只吃主抓取剩下的。
const lateSeedBudgetDiv = 4

// admitLateSeeds 与 admitSeeds 一样过作用域和去重; chargeHost 为真时再把种子记到单主机页数上限的账上。
//
// 只有旧逻辑本来抓不到的那部分 (影子深度已经超过 MaxDepth) 才记账: 那是主循环之外
// 多出来的一轮, 一批归档地址在几十个主机共用预算的通配符扫描里, 其中一个大主机的地址
// 能把后面所有主机的名额挤光 —— 正是单主机上限要挡的事。
// 旧逻辑本来就会抓的部分 (深度循环还活着时到的种子, 旧逻辑不设单主机上限) 不记账:
// 复审证明, 一律记账会让"主机已经到顶、后来又送来种子"的场景抓得比改动之前更少。
func (c *Crawler) admitLateSeeds(urls []string, chargeHost bool) []string {
	admitted := c.admitSeeds(urls)
	if !chargeHost || c.MaxPagesPerHost <= 0 || len(admitted) == 0 {
		return admitted
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := admitted[:0]
	for _, u := range admitted {
		h := hostOfURL(u)
		if c.hostPages[h] >= c.MaxPagesPerHost {
			c.lateCapped++
			continue
		}
		c.hostPages[h]++
		out = append(out, u)
	}
	return out
}

// crawlLateSeeds 接住主循环结束之后才到达的种子, 每一批都当作起始目标的平级入口,
// 从第 0 层重新数深度。
//
// 原来有两个缺口。其一, 主循环只在队列空了时才等种子: 层数先用完的站点上,
// 归档晚到的地址没有任何人去取 (引擎只是等归档结束, AddSeeds 喂给谁都不是)。
// 其二, 队列空了之后等来的种子是接着已用的深度往下抓, 而注释里写的是
// "和起始目标平级, 不占深度", 于是一个只有两层的站点后面接的种子只能抓两层。
//
// 上限 (缺一不可):
//   - 只在主循环结束后才取, 不抢主抓取的名额;
//   - 深度按旧逻辑本来就会抓的那几层 (depth <= MaxDepth) 不设额外限制, 与原来完全一样;
//     旧逻辑抓不到的层 (多出来的部分) 合起来最多占 MaxPages 的四分之一;
//   - 旧逻辑抓不到的那部分 (深度已经用完之后) 才记到单主机页数上限的账上 (admitLateSeeds);
//   - 页数上限本身照旧由 crawlLevel 把关。
//
// 后到的种子不止一批 (引擎先送子域种子、几分钟后再送归档地址), 第二批常常是在第一批的波次
// 正在抓的时候到的。旧逻辑在每一层开头把途中到达的种子并进队列, 并且不设额外预算;
// 这里同样在每一波开头并进来 —— 但只在影子深度还没超过 MaxDepth 时 (旧逻辑的深度循环还活着,
// 它也会并), 否则第二批会等第一批的波次跑完、落进上面的四分之一预算里, 旧逻辑抓得到的页面就抓不到了。
// 影子深度已经超过 MaxDepth 时到的一批不并: 旧逻辑根本不会去抓它, 留给外层循环当作平级的新一批、
// 从第 0 层完整地数深度。
//
// 被这两道上限挡下的种子 (及其后代) 记进 lateCapped, 见 LateSeedsCapped。
func (c *Crawler) crawlLateSeeds(ctx context.Context, depth int) {
	budget := c.cfg.MaxPages / lateSeedBudgetDiv
	for ctx.Err() == nil && (c.hasPendingSeeds() || c.awaitSeeds(ctx)) {
		frontier := c.admitLateSeeds(c.takePendingSeeds(), depth > c.cfg.MaxDepth)
		wave := 0
		for ; wave <= c.cfg.MaxDepth && ctx.Err() == nil; wave++ {
			if wave > 0 && depth <= c.cfg.MaxDepth {
				// 途中到达的种子并进本波 (与旧逻辑在层首并进队列一样, 不设额外预算)。
				//
				// 并进来的种子从第 0 层算起, 拿到完整的深度: 旧逻辑里它们是"跟起始目标平级"的,
				// 后代能一直走满 MaxDepth 层。接着前一批剩下的层数走的话, 第二批的最深几层就丢了
				// (引擎正好会送两批: 子域种子和几分钟后的归档种子)。
				if late := c.admitLateSeeds(c.takePendingSeeds(), false); len(late) > 0 {
					frontier = append(frontier, late...)
					wave = 0
				}
			}
			if len(frontier) == 0 {
				break // 并进之后仍然是空的才收工
			}
			if depth > c.cfg.MaxDepth {
				// 旧逻辑到不了的层: 占多出来的那份预算。
				frontier = c.trimToLateBudget(frontier, &budget)
				if len(frontier) == 0 {
					break
				}
			}
			c.Log("crawl late seeds wave %d: %d URLs", wave, len(frontier))
			frontier = c.crawlLevel(ctx, frontier)
			depth++
			if ctx.Err() != nil {
				c.ledger.addLeftover(len(frontier)) // 被中断: 这一批刚排好的下一层
			}
		}
		// 这一批的层数用完时队列里还剩着东西: 同样是深度上限截断的。
		if wave > c.cfg.MaxDepth && len(frontier) > 0 {
			c.mu.Lock()
			c.cappedDepth += len(frontier)
			c.mu.Unlock()
		}
	}
}

// trimToLateBudget 把旧逻辑到不了的那一层裁到预算以内, 并把预算扣掉本层用的部分。
//
// 挡下的地址记到哪本账取决于谁更紧: 后到种子的预算更紧就记 lateCapped;
// 全局页数上限剩下的名额更少, 就记 cappedPages (crawlLevel 遇到页数撞顶时也是这么记的) ——
// 两本账互不重叠, 也不会把本来就该记在页数上限头上的地址算到种子头上。
func (c *Crawler) trimToLateBudget(frontier []string, budget *int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := *budget
	byPages := false
	if room := max(c.cfg.MaxPages-len(c.pages), 0); room < limit {
		limit, byPages = room, true
	}
	if len(frontier) > limit {
		if byPages {
			c.cappedPages += len(frontier) - limit
		} else {
			c.lateCapped += len(frontier) - limit
		}
		frontier = frontier[:limit]
	}
	*budget -= len(frontier)
	return frontier
}

// LateSeedsCapped 返回后到的种子 (及其后代) 因两道上限没有抓取的个数: 后到种子多出来的
// 那部分抓取的页数预算 (MaxPages 的四分之一), 以及单主机页数上限。
//
// 与 Capped、HostCapped 互不重叠: 那里面没有这些地址, 汇总时可以直接相加。
// 挡下的地址上的参数照样已经登记成了注入点 (归档地址进队列之前就登记过), 少的只是抓页面本身。
func (c *Crawler) LateSeedsCapped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lateCapped
}

// FacetSkipped 返回被分面导航闸门挡下、没有排进抓取队列的地址数。
//
// 这些地址上的参数照样登记成了注入点, 少的只是把同一个模板重复抓一遍。
func (c *Crawler) FacetSkipped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.facetSkipped
}

// RouteCollapsed 返回取值路由里依然被折叠、没有抓取的地址数: 一个路径上同一个路由参数
// 的不同取值超过 routeValueCap 个之后, 多出来的取值回落到原签名, 名额用完的就丢掉。
//
// 地址上的参数照样登记成了注入点, 少的只是那几个取值对应的页面没抓。
func (c *Crawler) RouteCollapsed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.routeCollapsed
}

// pointsFromMinedEndpoint 把脚本里读出的端点变成注入点。
func (c *Crawler) pointsFromMinedEndpoint(base *url.URL, e MinedEndpoint) {
	ref, err := url.Parse(e.Path)
	if err != nil {
		return
	}
	abs := normalizeURL(base.ResolveReference(ref).String())
	if !c.cfg.InScope(abs) || c.cfg.IsDangerous(abs) {
		return
	}

	r := newRequest(http.MethodGet, abs)
	for _, name := range e.Params {
		if c.cfg.SkipParam(name) {
			continue
		}
		// 取值留空。真实取值未知, 但注入测试关心的是参数名能不能回显,
		// 空值反而避免了带上业务数据。
		r.Params[name] = []string{""}
	}
	if len(r.Params) == 0 {
		return
	}
	c.addPointsForRequest(r, model.LocQuery)
}

// report 上报一次抓取进度。
func (c *Crawler) report(target, note string) {
	if c.Progress == nil {
		return
	}
	c.mu.Lock()
	done := len(c.pages)
	queued := len(c.seenURL)
	c.mu.Unlock()
	c.Progress(done, queued, shortenURL(target), note)
}

// Capped 返回因各项上限而没有抓取的地址数。
//
// 报出来是必要的: 上限截断之后, "没发现漏洞"这句话的适用范围就只剩抓到的那部分,
// 使用者得知道该不该加大上限重跑。这和被防护拦掉却不吭声是同一类问题。
func (c *Crawler) Capped() (byPages, byDepth int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cappedPages, c.cappedDepth
}

// HostCap 是某个主机因单主机页数上限少抓的地址数。
type HostCap struct {
	Host    string
	Dropped int
}

// HostCapped 返回因单主机页数上限 (通配符模式) 没有抓取的地址总数,
// 以及各主机的明细, 少抓得最多的排在前面。
//
// 单独成一个方法而不并进 Capped: 这道上限只在通配符扫描里存在, 而且
// 调大全局的"最多页数"对它没有任何作用 —— 得让使用者看清该调哪一个。
func (c *Crawler) HostCapped() (dropped int, hosts []HostCap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for h, n := range c.cappedByHost {
		dropped += n
		hosts = append(hosts, HostCap{Host: h, Dropped: n})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Dropped != hosts[j].Dropped {
			return hosts[i].Dropped > hosts[j].Dropped
		}
		return hosts[i].Host < hosts[j].Host
	})
	return dropped, hosts
}
