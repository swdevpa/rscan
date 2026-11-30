package crawler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ---------- source map ----------

// sourceMapRe 匹配打包产物末尾的 source map 声明。
//
// 两种写法都要认: //# 是现行标准, //@ 是旧版 Chrome 和老工具链留下的。
var sourceMapRe = regexp.MustCompile(`[#@]\s*sourceMappingURL\s*=\s*([^\s'"*;]{1,512})`)

// SourceMapURL 取出脚本声明的 source map 地址, 没有则返回空串。
//
// 内联的 data: URI 直接忽略 —— 它的内容已经在手里这份脚本文本中,
// 再当成地址去请求一遍没有意义。
func SourceMapURL(js string) string {
	// 只看尾部: 声明按规范写在文件末尾, 而在几 MB 的 bundle 全文上跑正则
	// 又慢又容易撞上代码里的字符串常量。
	tail := js
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	m := sourceMapRe.FindStringSubmatch(tail)
	if m == nil {
		return ""
	}
	u := strings.TrimSpace(m[1])
	if u == "" || strings.HasPrefix(strings.ToLower(u), "data:") {
		return ""
	}
	return u
}

// sourceMap 是 source map 文件里我们关心的那两个字段。
type sourceMap struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// MineSourceMap 从 source map 里取出打包前的原始源码和源文件路径。
//
// 这是挖掘收益最高的一步。打包压缩后的产物里变量名全被改成单字母,
// 路由表和接口常量混在一坨里, 正则能认出来的只是一部分; 而 sourcesContent
// 装的是压缩前的原文 —— 参数名、路由定义、接口常量全部以人写的形式摆在那里,
// 拿它去跑现有的挖掘逻辑, 结果比在压缩产物上跑干净得多。
//
// sources 里的文件路径本身也有用: src/views/admin/UserList.vue 这种路径
// 直接说明了应用有哪些模块, 是判断还有什么没爬到的线索。
func MineSourceMap(body []byte) (sources []string, content string) {
	var sm sourceMap
	if err := json.Unmarshal(body, &sm); err != nil {
		return nil, ""
	}
	var b strings.Builder
	for _, c := range sm.SourcesContent {
		if c == "" {
			continue
		}
		b.WriteString(c)
		// 各文件之间插一个换行, 免得前一个文件的末尾和后一个的开头
		// 粘成一个正则能匹配上的假串。
		b.WriteByte('\n')
	}
	return sm.Sources, b.String()
}

// ---------- 前端路由表 ----------

// routePathRe 匹配路由配置里的 path 字段。
//
// React Router、Vue Router、Angular Router 的配置写法不同, 但都收敛到
// path: "..." 这一个形式上, 所以一条规则能覆盖三家。
var routePathRe = regexp.MustCompile(`\bpath\s*:\s*["'` + "`" + `](/[^"'` + "`" + `\n]{0,160})["'` + "`" + `]`)

// routeElemRe 匹配 JSX 里直接写在组件上的路由。
var routeElemRe = regexp.MustCompile(`<Route[^>]{0,200}?\bpath\s*=\s*["'{]{1,2}(/[^"'}\n]{0,160})["'}]`)

// routeParamRe 匹配路由里的占位段: :id、:slug? 这一类。
var routeParamRe = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]{0,40}\??`)

const maxRoutesPerScript = 80

// MineRoutes 从脚本里读出前端路由表, 并把占位段填成可以直接请求的具体路径。
//
// 单页应用的路由是路由器在浏览器里接管的, 页面上根本没有对应的 a 标签,
// 靠爬链接永远到不了。但路由表就明写在打包产物里 —— 读它不是猜,
// 是应用自己声明了"我有这些入口"。
//
// 占位段要填成具体值才能请求。填 1 而不是随机串: 数字型 ID 最常见,
// 而且真实存在的概率更高, 拿到的才是真实页面而不是错误页。
func MineRoutes(js string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= maxRoutesPerScript {
			return
		}
		p := normalizeRoute(raw)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, m := range routePathRe.FindAllStringSubmatch(js, -1) {
		add(m[1])
	}
	for _, m := range routeElemRe.FindAllStringSubmatch(js, -1) {
		add(m[1])
	}
	return out
}

// normalizeRoute 把一条路由定义变成可以直接请求的路径。
func normalizeRoute(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" || !strings.HasPrefix(p, "/") {
		return ""
	}
	// 通配和可选段没有对应的真实页面, 填进去只会拿到错误页。
	if strings.Contains(p, "(") || strings.Contains(p, "[") {
		return ""
	}
	p = routeParamRe.ReplaceAllString(p, "1")
	p = strings.ReplaceAll(p, "/*", "/1")
	p = strings.ReplaceAll(p, "*", "")
	if strings.Contains(p, "//") {
		return ""
	}
	if hasStaticSuffix(p) {
		return ""
	}
	return p
}

// ---------- 惰性加载的分包 ----------

// chunkRe 匹配脚本里引用的其他脚本文件名。
var chunkRe = regexp.MustCompile(`["'` + "`" + `]([A-Za-z0-9_./\-]{1,200}\.js)(?:\?[^"'` + "`" + `]{0,80})?["'` + "`" + `]`)

const maxChunksPerScript = 40

// MineChunkURLs 从脚本里读出它会惰性加载的其他脚本。
//
// 单页应用把绝大部分代码切成了按需加载的分包, 首页只加载入口那一个。
// 剩下的分包里装着其余全部路由和接口调用 —— 不把它们取回来,
// 相当于只看了应用的一个角。分包文件名就写在入口脚本里, 照着读就行。
//
// 相对路径按脚本自己所在的目录解析, 而不是按页面地址。打包产物里写的
// "js/chunk-abc.js" 指的是 /static/js/chunk-abc.js, 按页面解析会算成
// /js/chunk-abc.js, 全部取不到。
//
// 两类必然 404 的假地址在这里就挡掉, 不让它们去占深挖名额 (每个名额都是一次真请求):
// 一是文件名以点开头的 (CRA 运行时里单独写着的 ".chunk.js" 后缀片段),
// 二是 webpack 运行时里相对 publicPath 写的 "static/chunks/x.js"
// (见 webpackPublicPath), 按脚本目录解析会把目录叠一层。
func MineChunkURLs(js string, scriptURL *url.URL) []string {
	if scriptURL == nil {
		return nil
	}
	dir := *scriptURL
	dir.RawQuery = ""
	dir.Fragment = ""
	if i := strings.LastIndexByte(dir.Path, '/'); i >= 0 {
		dir.Path = dir.Path[:i+1]
	}
	pubDir := webpackPublicPath(js, scriptURL)

	seen := map[string]bool{}
	var out []string
	for _, m := range chunkRe.FindAllStringSubmatch(js, -1) {
		if len(out) >= maxChunksPerScript {
			break
		}
		name := m[1]
		// 自引用没有意义, source map 也不是脚本。
		if strings.HasSuffix(name, ".min.js.map") || name == "" {
			continue
		}
		// 文件名以点开头的不是分包, 是拼接文件名时的后缀片段。
		// 只看最后一段: 目录名以点开头 (.well-known/app.js) 是正常的。
		if base := name[strings.LastIndexByte(name, '/')+1:]; base == "" || base[0] == '.' {
			continue
		}
		ref, err := url.Parse(name)
		if err != nil {
			continue
		}
		// 带目录的裸写法 (static/chunks/x.js) 相对 publicPath, 不是相对脚本;
		// ./ ../ / 开头的写法不受 publicPath 影响, 走原来的解析。
		root := &dir
		if pubDir != nil && strings.Contains(name, "/") &&
			!strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "../") && !strings.HasPrefix(name, "/") {
			root = pubDir
		}
		abs := root.ResolveReference(ref)
		abs.RawQuery = ""
		abs.Fragment = ""
		s := abs.String()
		if s == scriptURL.String() || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// publicPathNeedles 是 webpack 运行时里给 publicPath 赋值的几种写法的开头:
// __webpack_require__.p = "/_next/" (未压缩), f.p="/_next/" (压缩之后属性名还是 .p),
// 各有双引号和单引号两种。
//
// 用固定字符串而不是正则去找: 这一步对每个含 "webpack" 字样的入口脚本都要跑,
// 而它们多半是几 MB 的打包产物 —— 正则在这类文件上是每 MB 几十毫秒, 固定字符串搜索
// 快一个数量级, 而运行时里就这几种写法。
var publicPathNeedles = [...]string{`.p="`, `.p='`, `.p = "`, `.p = '`}

// maxPublicPathCandidates 是最多看几个 ".p=" 赋值。真的运行时里这个赋值只有一处,
// 多看几个是给同一个包里混进别的 ".p=" 留余地; 设上界是不让它在大文件上白扫。
const maxPublicPathCandidates = 8

// maxPublicPathLen 是 publicPath 字面量的长度上限, 再长的不是路径。
const maxPublicPathLen = 200

// isPublicPathByte 判断一个字节能不能出现在 publicPath 字面量里: 可见字符, 且不是引号。
func isPublicPathByte(c byte) bool { return c > ' ' && c < 0x7f && c != '"' && c != '\'' }

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// publicPathHit 是脚本里一处 "标识符.p = 字符串字面量" 的赋值: 字面量的内容和 ".p=" 所在的位置。
type publicPathHit struct {
	pos int
	lit string
}

// publicPathHits 按出现先后取出脚本里 "标识符.p = 字符串字面量" 的赋值, 至多
// maxPublicPathCandidates 个。字面量里不含引号和空白, 长度 1 到 maxPublicPathLen。
func publicPathHits(js string) []publicPathHit {
	var hits []publicPathHit
	for _, nd := range publicPathNeedles {
		quote := nd[len(nd)-1]
		n := 0
		for from := 0; n < maxPublicPathCandidates; {
			i := strings.Index(js[from:], nd)
			if i < 0 {
				break
			}
			pos := from + i
			from = pos + len(nd)
			// 点前面得是标识符的最后一个字符 (f.p= 、__webpack_require__.p = ),
			// 而不是 "x".p= 或行首的 .p= 这类不是属性赋值的东西。
			if pos == 0 || !isIdentByte(js[pos-1]) {
				continue
			}
			end := from
			for end < len(js) && end-from <= maxPublicPathLen && isPublicPathByte(js[end]) {
				end++
			}
			if end == from || end >= len(js) || js[end] != quote || end-from > maxPublicPathLen {
				continue
			}
			hits = append(hits, publicPathHit{pos, js[from:end]})
			n++
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].pos < hits[j].pos })
	if len(hits) > maxPublicPathCandidates {
		hits = hits[:maxPublicPathCandidates]
	}
	return hits
}

// publicPathLiterals 只要字面量的内容, 按出现先后。
func publicPathLiterals(js string) []string {
	hits := publicPathHits(js)
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.lit
	}
	return out
}

// webpackRuntimeMarkers 是 webpack 运行时自己留下的标识: 未压缩的运行时里到处是
// __webpack_require__, 分包加载的运行时里有全局的 webpackChunk<名字> (webpack 5) 或
// webpackJsonp (webpack 4), 脚本加载器 (webpack 5 的 __webpack_require__.l) 会按
// data-webpack 属性找已经插入过的 <script>。压缩之后变量名都没了, 这几个字符串是留得下来的;
// data-webpack 是给自定义了全局名 (output.chunkLoadingGlobal) 的构建留的一条路。
//
// 光有 "webpack" 这个词不算数: 注释、库的文档字符串、别人的字符串常量里都会出现它,
// 跟 ".p=" 挨得上的才是运行时。
var webpackRuntimeMarkers = [...]string{"__webpack_require__", "webpackChunk", "webpackJsonp", "data-webpack"}

// webpackMarkerWindow 是 ".p=" 赋值前后各看多少字节找运行时标识。
//
// 实测真实的 Next.js 运行时 (压缩后) 里 f.p="/_next/" 到 self.webpackChunk_N_E 只隔约 0.7KB;
// webpack 4 压缩后 o.p="/" 后面几百字节就是 window.webpackJsonp; 未压缩的写法里
// __webpack_require__.p 自己就带着标识。取 8KB 是这些间距的十倍以上, 放得下运行时里
// 夹着的 css 加载器等模块, 又远小于一个打包产物, 挡得住"文件别处提到过 webpack、
// 而 .p= 是另一段无关代码"的情况。每个候选至多扫 16KB, 候选至多 maxPublicPathCandidates 个。
const webpackMarkerWindow = 8 << 10

// nearWebpackRuntime 判断 pos 附近有没有 webpack 运行时的标识。
func nearWebpackRuntime(js string, pos int) bool {
	seg := js[max(0, pos-webpackMarkerWindow):min(len(js), pos+webpackMarkerWindow)]
	for _, m := range webpackRuntimeMarkers {
		if strings.Contains(seg, m) {
			return true
		}
	}
	return false
}

// webpackPublicPath 读出脚本自己声明的 webpack publicPath, 解析成绝对地址。
// 读不到、或不敢确定时返回 nil, 调用方回到按脚本所在目录解析的原有行为。
//
// webpack 运行时里的分包文件名是相对 publicPath 写的:
// Next.js 的 f.p="/_next/" 加上 "static/chunks/2974-xxxx.js"。而运行时脚本自己
// 就躺在 /_next/static/chunks/ 下面, 按脚本目录解析会得到
// /_next/static/chunks/static/chunks/2974-xxxx.js, 目录叠了一层, 必然 404。
//
// 采信的条件收得很紧, 宁可不认也不认错:
//   - ".p=" 这处赋值前后 webpackMarkerWindow 字节内要有 webpack 运行时的标识
//     (__webpack_require__ / webpackChunk / webpackJsonp, 见 webpackRuntimeMarkers),
//     免得任何一个 x.p="/" 的普通赋值都被当成分包的根。只在文件别处出现 "webpack" 这个词不算:
//     那样一个不相干的库里的 lib.p="/" 会把 "js/chunk-7.js" 从脚本所在目录
//     错解成站点根, 而原来 (没有这条采信) 是解对的;
//   - 只认绝对形态 (以 / 开头, 含 // 协议相对写法, 或以 http(s):// 开头) 且以斜杠结尾: webpack 是把
//     publicPath 和文件名直接拼接的, 缺斜杠拼出来是另一个名字; 相对形态是相对
//     页面而不是相对脚本, 这里确定不了。
//
// 认不出运行时的时候返回 nil, 调用方回到按脚本所在目录解析的原有行为 —— 也就是说这道
// 门槛最坏只是退回改动之前, 不会比改动之前更糟。
//
// publicPath 是 "auto" 的构建里没有这个字面量 (运行时按脚本地址现算),
// 那种情况本来就等于脚本所在目录, 也就不需要特殊处理。
func webpackPublicPath(js string, scriptURL *url.URL) *url.URL {
	// 三个标识都含 "webpack": 整个文件里连这个词都没有就不必再找 .p= 了 (大文件上这一步最便宜)。
	if !strings.Contains(js, "webpack") {
		return nil
	}
	for _, h := range publicPathHits(js) {
		p := h.lit
		if !strings.HasSuffix(p, "/") ||
			!(strings.HasPrefix(p, "/") || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://")) {
			continue
		}
		if !nearWebpackRuntime(js, h.pos) {
			continue
		}
		ref, err := url.Parse(p)
		if err != nil {
			continue
		}
		abs := scriptURL.ResolveReference(ref)
		abs.RawQuery = ""
		abs.Fragment = ""
		return abs
	}
	return nil
}

// ---------- 深挖流程 ----------

// 深挖 (惰性分包与 source map) 的配额。
//
// 大型单页应用能切出几百个分包, 每个还带一份几 MB 的 source map。
// 没有配额的话, 整轮扫描的请求会全花在下载脚本上, 一个注入点都测不到。
//
// 原来是一个写死的 30, 全轮扫描、所有主机共用, 撞顶时一声不吭:
// 通配符扫描里排在前面的主机把 30 个名额吃光, 后面的主机连一个分包都读不到,
// 使用者也看不到任何提示。现在分成三道, 每道都有数字可查:
//
//	全局上限 deepBudgetFor  跟着请求预算走, 是总闸
//	每主机份额 deepHostShare 保证一个主机吃不光别人的
//	累计体积 maxDeepBytes   给"名额变多了"配一道体积上的底
const (
	// minDeepBudget 是全局上限的下限, 也就是原来那个写死的 30。
	// 预算再小也不比原来少, 这样小预算下的行为跟改动之前一字不差。
	minDeepBudget = 30

	// maxDeepBudget 是全局上限的封顶。三百个已经是一个站点的量级了,
	// 再多多半是撞上了带哈希文件名的无限分包, 该停下来。
	maxDeepBudget = 300

	// deepSharePermille 是深挖可以占请求预算的比例, 按千分之几写: 千分之二。
	// 默认预算六万对应 120 个, 只占预算的 0.2%, 而且这些文件按地址去重、
	// 不会被重复抓取。
	deepSharePermille = 2

	// deepHostShare 是单个主机最多分到几个名额。取原来的 30:
	// 单主机扫描时行为跟原来完全一样, 多主机扫描时每个主机至少还能拿到
	// 它以前独占时的那么多 (前提是全局上限够分, 默认 120 够四个主机)。
	deepHostShare = 30

	// maxDeepBytes 是深挖文件累计体积的上限。
	//
	// 名额从 30 放宽到最多 300, 而单个响应最多读 8MB (httpx.maxBodyBytes),
	// 理论上会下载到两个多 GB。取 256MB: 不低于原来的理论最大值 30 x 8MB = 240MB,
	// 所以凡是原来能取完的扫描它都不会截断, 只挡"每个文件都顶到 8MB"的极端站点。
	// 这里数的是取回来的字节, 不是留在内存里的 —— 正文挖完就释放。
	maxDeepBytes = 256 << 20

	// maxDeepOverTracked 是"没轮到的地址"清单最多记多少条。
	// 清单只为了按地址去重、报出准确的个数; 到顶之后不再记新的,
	// 报出来的数字就停在这个值 —— 已经是"非常多"了, 精确到个位没有意义。
	maxDeepOverTracked = 4096
)

// deepBudgetFor 按请求预算算出全轮扫描最多做多少次深挖请求。
//
// budget <= 0 表示没有预算限制, 这时用封顶值 (跟 distinctScriptBudget 的做法一致)。
func deepBudgetFor(budget int) int {
	if budget <= 0 {
		return maxDeepBudget
	}
	n := budget * deepSharePermille / 1000
	if n < minDeepBudget {
		return minDeepBudget
	}
	if n > maxDeepBudget {
		return maxDeepBudget
	}
	return n
}

// maxSourceMapBytes 是单个 source map 的体积上限。
// 它装着打包前的全部源码, 通常比产物本身还大一截。
const maxSourceMapBytes = 32 << 20

// deepMineResult 是深挖一个脚本得到的收获。
type deepMineResult struct {
	Params    []string
	Paths     []string
	Endpoints []MinedEndpoint
}

// merge 并入地址和端点。参数名不在这里并: 每个来源的名单是各自排好序的,
// 要按名次轮流取 (mergeRanked), 直接首尾相接会让后面来源的头名排到几十名之外。
func (r *deepMineResult) merge(o deepMineResult) {
	r.Paths = append(r.Paths, o.Paths...)
	r.Endpoints = append(r.Endpoints, o.Endpoints...)
}

// deepAccount 是深挖配额的细账, 由 c.mu 保护。
type deepAccount struct {
	used   int             // 已放行的深挖请求数
	byHost map[string]int  // 各主机已经用掉的份额
	over   map[string]bool // 因配额没轮到的地址 (按地址去重)
	bytes  int64           // 已取回的深挖文件累计字节数

	// 没轮到的地址按"卡住它的是哪道闸门"分账, 撞顶时据此告诉使用者该调哪个选项 (见 CapAdvice)。
	// 只在地址第一次进入 over 时记一次, 与 over 同样按地址去重; 一个地址可能同时被两道闸门挡。
	overGlobal int            // 被全局配额挡的 (调 --deep-fetches)
	overHost   int            // 被每主机份额挡的 (调 --deep-per-host)
	overUnion  int            // 被全局或每主机挡的 (放宽之后会来要全局名额的总数)
	overBytes  int            // 被累计体积挡的 (没有选项: maxDeepBytes 是内存与流量的底线)
	overByHost map[string]int // 各主机被份额挡的个数, 算建议的每主机份额用; 条数 <= maxDeepOverTracked
}

// maxOverByHost 是被每主机份额挡得最多的那个主机挡了几个。
func (a *deepAccount) maxOverByHost() int {
	m := 0
	for _, n := range a.overByHost {
		if n > m {
			m = n
		}
	}
	return m
}

// deepHostKey 是份额记在哪个主机名下。带端口: 同一个 IP 上不同端口是不同的站点。
func deepHostKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// takeDeep 申请一次深挖请求配额。同一个地址只放行一次。
//
// 闸门任何一道关着都拒绝: 全局上限用完、这个主机的份额用完、累计体积到顶。
// 被拒绝的地址记进"没轮到"的清单 (按地址去重), 扫描结束时如实报出来 ——
// 覆盖面打了折而使用者不知道, 比覆盖面小本身更糟。
func (c *Crawler) takeDeep(rawURL string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deepDone[rawURL] {
		return false
	}
	a := &c.deepAcct
	host := deepHostKey(rawURL)
	used := a.byHost[host]
	globalFull, hostFull, bytesFull := c.deepBudget <= 0, used >= c.effDeepPerHost(), a.bytes >= maxDeepBytes
	if globalFull || hostFull || bytesFull {
		if a.over == nil {
			a.over = map[string]bool{}
		}
		if len(a.over) < maxDeepOverTracked {
			if !a.over[rawURL] { // 第一次没轮到: 按闸门分账 (只记账, 不影响放行与否)
				if globalFull {
					a.overGlobal++
				}
				if hostFull {
					a.overHost++
					if a.overByHost == nil {
						a.overByHost = map[string]int{}
					}
					a.overByHost[host]++
				}
				if globalFull || hostFull {
					a.overUnion++
				}
				if bytesFull {
					a.overBytes++
				}
			}
			a.over[rawURL] = true
		}
		return false
	}
	if a.byHost == nil {
		a.byHost = map[string]int{}
	}
	c.deepDone[rawURL] = true
	c.deepBudget--
	a.used++
	a.byHost[host]++
	return true
}

// noteDeepBytes 记下一次深挖取回的字节数, 给 maxDeepBytes 那道闸门用。
func (c *Crawler) noteDeepBytes(n int) {
	c.mu.Lock()
	c.deepAcct.bytes += int64(n)
	c.mu.Unlock()
}

// DeepBudget 返回深挖的用量, 供扫描结束时如实报告。
//
// overQuota 是因配额 (全局上限、主机份额或累计体积) 没轮到取回的分包和 source map 个数,
// 其中可能含本来就不存在的候选地址, 所以是个上界。
// hostShare 是单个主机的份额 (deepHostShare)。全局上限按预算算出来, 默认 120 个只够四个
// 满额的主机: 一个主机接着一个主机来的时候, 前面的吃光了后面的就没有 —— 没轮到的会计入
// overQuota 如实报出来, 而不是悄悄丢掉。
func (c *Crawler) DeepBudget() (used, overQuota, limit, hostShare int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deepAcct.used, len(c.deepAcct.over), c.effDeepLimit(), c.effDeepPerHost()
}

// deepMine 对一个已经取到手的脚本做深挖: 还原 source map, 取回惰性分包。
//
// depth 为 0 表示这是页面直接引用的入口脚本, 会同时追 source map 和分包;
// depth 为 1 表示这是一个分包, 只追它自己的 source map, 不再往下展开 ——
// 分包之间常常互相引用, 不设边界会绕着圈把整个 chunk 图走完。
func (c *Crawler) deepMine(ctx context.Context, scriptURL, js string, depth int) deepMineResult {
	var out deepMineResult
	u, err := url.Parse(scriptURL)
	if err != nil {
		return out
	}
	// 各来源 (source map、每个分包) 挖出的参数名各成一份已排序的名单,
	// 最后按名次并成一份。
	var paramLists [][]string
	finish := func() deepMineResult {
		out.Params = mergeRanked(paramLists...)
		return out
	}

	// 1. 前端路由表。单页应用的入口全在这里, 页面上没有任何链接指向它们。
	out.Paths = append(out.Paths, MineRoutes(js)...)

	// 2. source map: 拿到打包前的原文, 在原文上挖比在压缩产物上挖干净得多。
	if smRef := SourceMapURL(js); smRef != "" {
		if ref, e := url.Parse(smRef); e == nil {
			abs := u.ResolveReference(ref).String()
			// IsDangerous 这一道不能漏: 脚本本体的下载有闸门, 从脚本正文里派生出去的下载
			// (source map 引用、惰性分包地址) 以前没有 —— 一个指向 /logout 之类地址的
			// sourceMappingURL 就能让扫描器真的 GET 过去。
			if c.cfg.InScope(abs) && !c.cfg.IsDangerous(abs) && c.takeDeep(abs) {
				if resp, e := c.cli.Do(ctx, newRequest(http.MethodGet, abs)); e == nil {
					c.noteDeepBytes(len(resp.Body))
					if !resp.Blocked && resp.Status < 400 && len(resp.Body) <= maxSourceMapBytes {
						if _, content := MineSourceMap(resp.Body); content != "" {
							c.Log("source map restored %s (%d bytes of original source)", shortenURL(abs), len(content))
							paramLists = append(paramLists, MineParamNames(content))
							out.Paths = append(out.Paths, MinePaths(content)...)
							out.Paths = append(out.Paths, MineRoutes(content)...)
							out.Endpoints = append(out.Endpoints, MineEndpoints(content)...)
							out.Paths = append(out.Paths, MineAbsURLs(content)...)
							out.Endpoints = append(out.Endpoints, MineAbsEndpoints(content)...)
						}
					}
				}
			}
		}
	}

	// 3. 惰性分包: 首页只加载入口那一个, 其余路由和接口调用都在分包里。
	if depth > 0 {
		return finish()
	}
	for _, chunk := range MineChunkURLs(js, u) {
		if ctx.Err() != nil {
			break
		}
		// 同上: 分包地址是从脚本正文里挖出来的, 同样要过破坏性端点闸门。
		if !c.cfg.InScope(chunk) || c.cfg.IsDangerous(chunk) || !c.takeDeep(chunk) {
			continue
		}
		resp, e := c.cli.Do(ctx, newRequest(http.MethodGet, chunk))
		if e != nil {
			continue
		}
		c.noteDeepBytes(len(resp.Body))
		if resp.Blocked || resp.Status >= 400 || len(resp.Body) > maxScriptBytes {
			continue
		}
		body := resp.Text()
		paramLists = append(paramLists, MineParamNames(body))
		out.Paths = append(out.Paths, MinePaths(body)...)
		out.Endpoints = append(out.Endpoints, MineEndpoints(body)...)
		out.Paths = append(out.Paths, MineAbsURLs(body)...)
		out.Endpoints = append(out.Endpoints, MineAbsEndpoints(body)...)
		sub := c.deepMine(ctx, chunk, body, depth+1)
		paramLists = append(paramLists, sub.Params)
		out.merge(sub)
	}
	return finish()
}
