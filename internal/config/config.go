// Package config 负责扫描配置与作用域控制。
// 作用域是安全工具的第一道闸门: 扫描器绝不应该把流量打到授权范围之外的资产上。
package config

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Config 是一次扫描任务的完整配置。
type Config struct {
	// ---- 目标与作用域 ----
	Targets      []string // 起始 URL
	SeedURLs     []string // 额外喂入的已知 URL, 不参与作用域判定但会被直接抓取
	AllowHosts   []string // 允许触达的主机, 支持 *.example.com 通配
	ExcludeRe    []string // 命中则跳过的 URL 正则
	IncludeRe    []string // 非空时, 只有命中的 URL 才扫描
	AllowSubdoms bool     // 是否自动允许目标域的子域
	TestPath     bool     // 是否把 URL 路径段也当作注入点
	TestCombo    bool     // 是否做多参数组合注入检测

	// ---- 爬虫 ----
	MaxDepth    int // 从起始 URL 出发的最大跳数
	MaxPages    int // 最多抓取的页面数
	MaxRequests int // 全局请求预算, 硬上限

	// ---- 并发与限速 ----
	Concurrency int           // 并发 worker 数
	RateLimit   float64       // 每秒请求数上限, 0 表示不限
	Timeout     time.Duration // 单请求超时
	Retries     int           // 失败重试次数

	// ---- 认证 ----
	Headers   map[string]string // 附加请求头, 通常放 Authorization
	Cookies   string            // 原始 Cookie 头
	UserAgent string

	// ---- 检测 ----
	SkipParams  []string // 不注入的参数名, 如 csrf_token
	TestHeaders bool     // 是否把 Referer/UA 等请求头也当注入点
	// ReadOnly drops every injection point whose request is not GET or HEAD
	// (POST forms, JSON bodies seen at runtime). A harmless probe in a POST
	// form is still a submitted form: a comment, a contact request, an order.
	// Off in Default() so library callers and tests keep the old behaviour;
	// the CLI and the web UI turn it on unless asked otherwise.
	ReadOnly     bool
	EnableDOM    bool   // 是否做 DOM XSS 运行时污点检测
	EnableStored bool   // 是否做存储型两阶段检测
	VerifyExec   bool   // 是否用无头浏览器验证实际执行
	BrowserPath  string // Chrome/Edge 可执行文件路径, 空则自动探测
	BrowserPool  int    // 浏览器标签页并发数

	// ---- 输出 ----
	OutJSON string
	OutHTML string
	Verbose bool

	// 编译后的内部状态
	allowMatchers []hostMatcher
	excludeRes    []*regexp.Regexp
	includeRes    []*regexp.Regexp
}

// 默认的危险路径关键字。扫描器点到这些链接会把自己登出, 或者删掉业务数据。
var defaultDangerous = []string{
	"logout", "signout", "sign-out", "log-out", "exit",
	"delete", "remove", "destroy", "drop", "purge",
	"reset-password", "deactivate", "unsubscribe",
}

// defaultSkipParams 是默认不注入的参数名。
//
// 两类: 一类是 CSRF 令牌, 改动它会让请求直接被服务端打回, 测了也白测;
// 另一类是广告平台的点击标识, 它们是不透明的随机串, 服务端只做透传统计,
// 不会进入页面渲染。归档地址里这类参数占比很高, 不排掉会白白吃掉大量探测额度。
//
// utm_* 系列刻意保留: 它们经常被回显进 canonical 链接或统计脚本, 是真实的注入点。
func defaultSkipParams() []string {
	return []string{
		// CSRF 令牌
		"csrf_token", "csrfmiddlewaretoken", "_token", "authenticity_token",
		"__RequestVerificationToken", "_csrf", "csrfToken",
		// 广告与统计平台的点击标识
		"gclid", "gclsrc", "fbclid", "msclkid", "dclid", "wbraid", "gbraid",
		"ttclid", "twclid", "yclid", "igshid", "li_fat_id", "s_kwcid",
		"mc_cid", "mc_eid", "_ga", "_gl", "epik", "rdt_cid",
	}
}

// DefaultMaxPages 是默认的页面数上限。
//
// 一千五。这个数不是"能扫多少页"的答案, 而是一道防失控的底 ——
// 真正决定能扫多少页的是 MaxRequests, 而且几乎总是它先卡住。
//
// 实测某科研站 (深度 3): 抓 89 个页面用掉 5491 个请求, 约合每页 62 个。
// 请求绝大多数花在注入点侦察上, 不是花在取页面本身。按这个比例,
// 两万的请求预算大概在三百二十页上就见底了。也就是说原来那个 500
// 在这类站点上根本够不着 —— 调它不会改变任何事, 因为卡住的是另一道闸。
//
// 页面稀疏的站点则相反: 同一个目标深度 2 时每页只要 25 个请求,
// 预算能撑到七百多页, 这时 500 就成了真闸门, 白白截断。
//
// 所以定成一千五: 让请求预算在所有现实情形下都是唯一的调节阀,
// 页数上限只负责挡住日历翻页那种无底洞式的抓取。
// 想扫更全该加的是 --max-requests, 不是这个数。
//
// 代价要说清楚: 页数上多了, DOM 检测要跑的页面也多, 耗时和内存跟着涨。
// 预算耗尽现在会明确报出来, 不会再悄无声息地停止发现。
const DefaultMaxPages = 5000

// DefaultMaxRequests 是默认的全局请求预算, 也是覆盖面的真正总闸。
//
// 六万。原来是两万, 实测在中大型目标上会在半途耗尽。
//
// 实测 example.com 通配符扫描 (2026-09-26): 抓到 1502 个页面、4355 个端点、
// 20584 个注入点, 之后还要对 8522 个页面做 DOM 检测。两万的预算在
// 逐参数侦察跑完之后就见底了, DOM 型那一整轮一个请求都没发出去 ——
// 也就是说那次扫描的 DOM 结论是空的, 而不是"没问题"。
// 按各阶段实际用量估, 那个目标至少需要三万, 而预算调大之后
// 归档配额和脚本配额也跟着涨, 发现的注入点还会更多, 所以取六万。
//
// 代价要说清楚:
//
//	时间。默认限速每秒 20 个请求, 六万个请求光发请求就要五十分钟,
//	加上渲染和浏览器验证, 大目标一次扫描可能要两三个小时。
//	小目标不受影响 —— 预算是上限不是配额, 扫完就结束。
//
//	内存。页面、注入点、发现都要留在内存里。这台机器上出过
//	单进程提交 48.92 GB 的事故, 所以 serve 一直带着 --mem-limit。
//	六万个请求对应的驻留数据是几十 MB 量级, 不是那次事故的量级,
//	但预算再往上调的话要一起盯着内存。
//
// 由它推算出来的另外两道闸门也跟着放宽:
//
//	归档端点配额 3200 -> 9600
//	站内脚本配额  600 -> 1800
const DefaultMaxRequests = 60000

// Default 返回一份保守的默认配置。
func Default() *Config {
	return &Config{
		AllowSubdoms: true,
		TestPath:     true,
		TestCombo:    true,
		MaxDepth:     3,
		MaxPages:     DefaultMaxPages,
		MaxRequests:  DefaultMaxRequests,
		Concurrency:  10,
		RateLimit:    20,
		Timeout:      15 * time.Second,
		Retries:      2,
		UserAgent:    DefaultUserAgent,
		Headers:      map[string]string{},
		SkipParams:   defaultSkipParams(),
		EnableDOM:    true,
		EnableStored: true,
		VerifyExec:   true,
		BrowserPool:  4,
	}
}

type hostMatcher struct {
	wildcard bool
	host     string // wildcard 为 true 时存的是 .example.com 后缀
}

func (m hostMatcher) match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	if m.wildcard {
		return host == strings.TrimPrefix(m.host, ".") || strings.HasSuffix(host, m.host)
	}
	return host == m.host
}

// Compile 校验配置并编译内部匹配器。必须在扫描开始前调用一次。
func (c *Config) Compile() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("no scan target given")
	}
	// 目标自身的 host 永远在允许范围内
	seen := map[string]bool{}
	add := func(h string, wild bool) {
		h = strings.ToLower(h)
		key := fmt.Sprintf("%v|%s", wild, h)
		if seen[key] {
			return
		}
		seen[key] = true
		c.allowMatchers = append(c.allowMatchers, hostMatcher{wildcard: wild, host: h})
	}

	for _, t := range c.Targets {
		u, err := url.Parse(t)
		if err != nil {
			return fmt.Errorf("cannot parse target URL %q: %w", t, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("target URL must be http/https: %q", t)
		}
		if u.Hostname() == "" {
			return fmt.Errorf("target URL has no host name: %q", t)
		}
		add(u.Hostname(), false)
		if c.AllowSubdoms {
			add("."+u.Hostname(), true)
		}
	}

	for _, h := range c.AllowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			add("."+strings.TrimPrefix(h, "*."), true)
		} else {
			add(h, false)
		}
	}

	for _, re := range c.ExcludeRe {
		r, err := regexp.Compile(re)
		if err != nil {
			return fmt.Errorf("invalid exclude regex %q: %w", re, err)
		}
		c.excludeRes = append(c.excludeRes, r)
	}
	for _, re := range c.IncludeRe {
		r, err := regexp.Compile(re)
		if err != nil {
			return fmt.Errorf("invalid include regex %q: %w", re, err)
		}
		c.includeRes = append(c.includeRes, r)
	}

	if c.Concurrency < 1 {
		c.Concurrency = 1
	}
	if c.BrowserPool < 1 {
		c.BrowserPool = 1
	}
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	return nil
}

// InScope 判断一个 URL 是否在授权扫描范围内。
// 这是爬虫和扫描器每次发请求前都要过的闸门。
func (c *Config) InScope(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	ok := false
	for _, m := range c.allowMatchers {
		if m.match(host) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	// 用户的 --exclude / --include 正则是照"人读得懂的写法"写的 (删除、name='x'), 而爬虫交过来的地址里
	// 非 ASCII 字节、引号、空格已经按浏览器的规则编码成 %XX 了 (normalizeURL), 正则对着编码形式就匹配不上 ——
	// 本来被排除的"删除"类链接会被放进来扫。所以两种写法都试: 排除是任一命中就排除, 包含是任一命中就算命中,
	// 只会比只看原样多排除 / 多包含, 不会放过原来排除掉的地址。没配正则 (默认) 或地址里没有 % 时不多做任何事。
	decoded := ""
	if (len(c.excludeRes) > 0 || len(c.includeRes) > 0) && strings.IndexByte(rawURL, '%') >= 0 {
		decoded = percentDecodeLenient(rawURL)
	}
	for _, r := range c.excludeRes {
		if r.MatchString(rawURL) || (decoded != "" && r.MatchString(decoded)) {
			return false
		}
	}
	if len(c.includeRes) > 0 {
		hit := false
		for _, r := range c.includeRes {
			if r.MatchString(rawURL) || (decoded != "" && r.MatchString(decoded)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// percentDecodeLenient 把字符串里合法的 %XX 解成字节, 不合法的 (孤立的 %、%zz) 原样留着。
// 不能用 url.PathUnescape: 它遇到一处坏转义就整个报错, 而 "?q=100%&op=%E5%88%A0" 这种混着裸百分号的地址
// 正是爬虫常见的输入。结果只给正则匹配用, 不拿去请求。
func percentDecodeLenient(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			b.WriteByte(unhexByte(s[i+1])<<4 | unhexByte(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhexByte(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// IsDangerous 判断 URL 是否指向破坏性操作。爬虫不应主动点击这类链接。
//
// 判定只看 scheme 和主机之后的部分: 路径、查询串、片段。关键字表是拿来认"操作"的,
// 主机名不是操作 —— 原来对整条 URL 做子串匹配, 目标主机名里只要带 drop / exit /
// remove / delete / purge (dropzone.example.com、exit.example.org), 这个站上每一条地址都
// 成了"破坏性链接", 连起始地址自己都被跳过, 整轮扫描一个页面也抓不到。
//
// 路径和查询串上的每一条关键字判定和原来完全一样严 (?action=delete、
// ?redirect=/logout、/admin/delete/1 都照旧命中), 唯一放开的是主机名。
func (c *Config) IsDangerous(rawURL string) bool {
	low := strings.ToLower(withoutHost(rawURL))
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// DangerousKeyword 返回让 rawURL 被判为破坏性操作的第一个关键字, 没有命中时返回空串。
//
// 它只用来在账目里说明"这条链接为什么被跳过" (覆盖说明里给使用者看), 放行与否仍然只由
// IsDangerous 决定 —— 两者用同一张表、同样的判定文本, 调用方应当先问 IsDangerous,
// 命中了再用它取关键字, 不要拿它的结果去做放行判断。
func (c *Config) DangerousKeyword(rawURL string) string {
	low := strings.ToLower(withoutHost(rawURL))
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return kw
		}
	}
	return ""
}

// HostInScope 只看主机名是否落在允许的范围内, 不看 --exclude / --include 正则。
//
// 同样只用于账目: 一条链接被 InScope 挡下时, 靠它分清是"主机在授权范围之外"
// (使用者可能想加 --scope) 还是"主机没问题、被排除规则挡了"。作用域闸门本身仍是 InScope。
func (c *Config) HostInScope(host string) bool {
	for _, m := range c.allowMatchers {
		if m.match(host) {
			return true
		}
	}
	return false
}

// withoutHost 去掉 "scheme://主机[:端口]" 前缀, 返回其后的路径、查询串和片段。
//
// 拿不准的一律原样返回整串 (让判定和以前一样严): 没有 scheme://、
// "://" 出现在路径或查询串里 (/go?u=http://x/logout)、主机部分带有不寻常的字符
// (用户信息 user:pw@、分号、空白、非数字端口) —— 这些形态下宁可多判几条危险,
// 也不能因为解析得不像样而放过一个真正的破坏性地址。
func withoutHost(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 || !isSchemeToken(raw[:i]) {
		return raw
	}
	rest := raw[i+3:]
	// 反斜杠也算主机的终点: 浏览器把 http://a.com\logout 当成 /logout 处理。
	end := strings.IndexAny(rest, "/?#\\")
	if end < 0 {
		end = len(rest)
	}
	if !isPlainHostPort(rest[:end]) {
		return raw
	}
	return rest[end:]
}

// isSchemeToken 判断 s 是否是合法的 URL scheme (字母开头, 其后字母数字和 +-.)。
func isSchemeToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return len(s) > 0
}

// isPlainHostPort 判断 s 是不是一个寻常的 "主机[:端口]": 主机由字母数字和 . - _ 构成
// (含 IPv6 的方括号写法与非 ASCII 的国际化域名), 端口只能是数字。
func isPlainHostPort(s string) bool {
	host, port := s, ""
	if strings.HasPrefix(s, "[") { // IPv6 字面量, 如 [::1]:8080
		j := strings.IndexByte(s, ']')
		if j < 0 {
			return false
		}
		for k := 1; k < j; k++ {
			c := s[k]
			if !(c == ':' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		host, port = "", s[j+1:]
		if port != "" {
			if port[0] != ':' {
				return false
			}
			port = port[1:]
		}
	} else if j := strings.LastIndexByte(s, ':'); j >= 0 {
		host, port = s[:j], s[j+1:]
	}
	for k := 0; k < len(port); k++ {
		if port[k] < '0' || port[k] > '9' {
			return false
		}
	}
	for k := 0; k < len(host); k++ {
		c := host[k]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '-' || c == '_' || c >= 0x80) {
			return false
		}
	}
	return true
}

// SkipParam 判断某个参数是否应跳过注入。
func (c *Config) SkipParam(name string) bool {
	low := strings.ToLower(name)
	for _, s := range c.SkipParams {
		if strings.ToLower(s) == low {
			return true
		}
	}
	return false
}

// PinnedHeader reports whether the user fixed this request header.
//
// Bug bounty programs often require an identifying User-Agent or a custom
// header on every request. A header probe replaces the header's value with
// the probe string, so a pinned header must never be used as an injection
// point: that one request would go out without the required value.
func (c *Config) PinnedHeader(name string) bool {
	for k := range c.Headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	if strings.EqualFold(name, "User-Agent") {
		return c.UserAgent != "" && c.UserAgent != DefaultUserAgent
	}
	return false
}

// ApplyAuth 把配置里的认证信息附加到请求头上。
//
// 只在请求尚未设置该头时才填入。请求头本身也是注入点之一,
// 如果这里无条件覆盖, 针对 User-Agent 或 Referer 的注入就会被自己抹掉。
func (c *Config) ApplyAuth(h http.Header) {
	if h == nil {
		return
	}
	setIfAbsent := func(k, v string) {
		if v != "" && h.Get(k) == "" {
			h.Set(k, v)
		}
	}
	for k, v := range c.Headers {
		setIfAbsent(k, v)
	}
	setIfAbsent("Cookie", c.Cookies)
	setIfAbsent("User-Agent", c.UserAgent)
	ApplyFingerprint(h)
}
