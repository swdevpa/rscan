package crawler

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// 这一层只做"看见"和"说出来": 全是计数和有界的名单, 不发任何请求,
// 不参与任何抓或不抓的决定 (唯一的例外见 Crawler.SkipOffsiteStubRender, 默认关)。
//
// 它要回答的是使用者最怕的那个问题 —— 结尾那句"未发现漏洞"到底有多可信:
//   - 入口到底进没进站点 (被 302 到单点登录? 连接被拒? 被防护设备拦?);
//   - 抓取健康吗 (失败按原因分类、响应状态按桶计数);
//   - 发现的地址为什么没抓 (同模板折叠、站外、危险跳过、各道上限、被中断时还排着队的);
//   - 浏览器渲染花了多少、浏览器自己发了多少不计入 --max-requests 的请求。

const (
	// maxEntryOutcomes 是最多记几个入口 (起始目标 + 喂入地址) 的落点。
	// 入口通常就一两个; 喂入一个几千行的 URL 列表时只看前 16 个已经足以认出"整批都进不去"。
	maxEntryOutcomes = 16
	// maxLedgerSigs 是"被折叠的端点形状"表的容量, 满了之后新形状只计总数 (FoldOverflow)。
	//
	// 内存账 (实测堆占用): 形状键和例子取满长度时每项约 320 字节, 4096 项约 1.3 MB;
	// 典型长度 (各约 100 字节) 约 1.2 MB。原先定的 2 万项实测 5.6 MB, 远超设计时估的 2 MB 总预算 (复审实测)。
	// 三张表 (形状 + 主机 + 去重集合) 合计: 典型约 1.9 MB, 全部取满的最坏约 2.4 MB。
	// 真实扫描里出现过折叠的形状数在几十到几百量级 (franceinfo 5002 页只对应 235 个端点),
	// 4096 对单站点绰绰有余; 通配符扫描几十个主机合起来超过它时, 溢出的只是榜单和"共几类"的精度
	// (总数 SigFolded 不丢, 报告里会明说形状表已满), 不影响任何抓取决定。
	maxLedgerSigs = 4096
	// maxLedgerHosts 是"被链接指向的站外主机"表的容量。一个页面链接到的第三方主机很少超过几百个,
	// 2048 足够; 满了之后新主机只计总数 (HostsOverflow)。每项最多 253 字节主机名 (见 maxHostNameLen),
	// 最坏约 0.7 MB。
	maxLedgerHosts = 2048
	// maxHostNameLen 是主机名的长度上限: DNS 限定完整域名不超过 253 字节。
	// 更长的"主机名"只会出自目标页面里畸形或恶意的链接 (一个 50 KB 的主机名也能通过 url.Parse),
	// 不当作主机记 —— 否则 500 条这样的链接就能让账目多占 27 MB, 再原样写进网页版的历史记录。
	maxHostNameLen = 253
	// maxLedgerSeen 是去重集合的容量 (只存 64 位散列, 不存地址本身, 约 0.4 MB)。
	// 站外链接、危险链接几乎每个页面上都重复出现, 不去重的话计数会随页数成倍放大;
	// 集合满了之后新地址不再去重 (计数略偏大), 但内存仍然有界。
	maxLedgerSeen = 20000
	// ledgerTopK 是各类榜单里最多列几项。
	ledgerTopK = 10
	// maxDangerSamples 是危险跳过最多留几个样本 (带命中的关键字)。
	maxDangerSamples = 20
	// maxLedgerKeyLen / maxLedgerURLLen / maxErrExampleLen 是账目里各类字符串的长度上限。
	// 存进来的串都用 strings.Clone 另存一份: 不然截短后的子串会把整条原始地址一直拖在内存里。
	maxLedgerKeyLen  = 120
	maxLedgerURLLen  = 120
	maxErrExampleLen = 160
	// maxRuntimeLeadNames 是运行期发现的非 GET 线索名字表的容量。
	maxRuntimeLeadNames = 256
)

// 响应状态桶。
const (
	bucket2xxHTML    = "2xx_html"
	bucket2xxNonHTML = "2xx_nonhtml"
	bucket3xxIn      = "3xx_inscope"
	bucket3xxOut     = "3xx_outscope"
	bucket401403     = "401_403"
	bucket404        = "404"
	bucketOther4xx   = "other_4xx"
	bucket429        = "429"
	bucket5xx        = "5xx"
	bucketBlocked    = "blocked"
	bucketOther      = "other"
)

// statusBucketOrder 是报告里状态桶的固定顺序。
var statusBucketOrder = []string{
	bucket2xxHTML, bucket2xxNonHTML, bucket3xxIn, bucket3xxOut, bucket401403,
	bucket404, bucketOther4xx, bucket429, bucket5xx, bucketBlocked, bucketOther,
}

// RenderStat 是一次浏览器渲染留下的统计。Crawler 在调用 Renderer 之后据它能看到的东西填
// (成败、超时、捕获到的请求数); 对话框卡住、请求/链接撞顶这几项要渲染器自己报告,
// 由运行期渲染那一路通过 Ledger.NoteRender 填。
type RenderStat struct {
	Failed        bool
	Timeout       bool
	DialogStall   bool
	RequestCapHit bool
	LinkCapHit    bool
	// OffsiteStub 为真表示这次渲染的是"跳转到站外的 3xx 存根": 浏览器会一路跟到站外。
	OffsiteStub bool
	// BrowserRequests 是这次渲染捕获到的浏览器请求数 (不经过 HTTP 客户端, 不计入 --max-requests)。
	BrowserRequests int
}

type foldStat struct {
	n  int
	ex string
}

// Ledger 是抓取账目。零值可用; 方法都自带锁, 可以在抓取协程里直接调。
// 加锁顺序固定为 Crawler.mu -> Ledger.mu, 账目这一层不会反过来去拿 Crawler.mu。
type Ledger struct {
	mu sync.Mutex

	// 入口落点: 按登记顺序排, 抓取返回时原位填写。
	entries []report.EntryOutcome
	// entryIdx 以完整入口地址的散列为键: 地址本身可能很长, 只有留给报告的展示副本才截短。
	// 用截短后的地址当键的话, 超过 maxLedgerURLLen 的入口永远查不到自己的抓取结果 (复审实测)。
	entryIdx map[uint64]int

	// 抓取健康度。
	attempts int
	failures int
	errs     map[string]*report.ErrorClass
	status   map[string]int

	// 发现的地址去了哪里。
	seen            map[uint64]struct{}
	sigFolded       int
	foldOverflow    int
	folds           map[string]*foldStat
	outOfScope      int
	hosts           map[string]int
	hostsOverflow   int
	excluded        int
	nonHTTP         int
	dangerous       int
	readOnly        int
	readOnlySamples []string
	danger          []report.DangerousSample
	leftover        int
	leftoverSeeds   int

	// 渲染账。
	render    report.RenderLedger
	leadNames map[string]int

	// 被目标限速 (HTTP 429, 或带 Retry-After 的 503) 的页面抓取: 只计数, 不参与任何抓或不抓的决定
	// (这些页面照旧登记、照旧占页数额度, 与没有这项计数时完全一样)。键是小写主机名, 表有界 (见 maxLedgerRLHosts)。
	rlPages int
	rlHosts map[string]int
}

// maxLedgerRLHosts 是被限速页面的主机表容量; 满了之后新主机并进 rlOverflowHost。总数不丢。
const maxLedgerRLHosts = 1024

// rlOverflowHost 是超出容量的其余主机的桶名 (不是合法主机名)。
const rlOverflowHost = "*"

// Ledger 返回这个爬虫的账目。
func (c *Crawler) Ledger() *Ledger { return &c.ledger }

// clipClone 取 s 的前 n 个字节 (不切断多字节字符), 另存一份并清掉控制字符和非法 UTF-8。
//
// 账目里的字符串全部出自目标 (地址、主机名、错误文本), 会原样进报告、日志和网页版历史记录:
// 控制字符 (例如 ESC) 写到终端会变成终端转义序列, 非法 UTF-8 会让 JSON 里每个字节膨胀成 6 字节。
func clipClone(s string, n int) string {
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return cleanText(s)
}

// cleanText 返回 s 的一份拷贝: 控制字符换成空格, 非法 UTF-8 字节换成 U+FFFD。
func cleanText(s string) string {
	clean := utf8.ValidString(s)
	for i := 0; clean && i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			clean = false
		}
	}
	if clean {
		return strings.Clone(s)
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// entryKey 是入口地址在 entryIdx 里的键。
func entryKey(u string) uint64 { return fnvSeen('e', u) }

// fnvSeen 是 64 位 FNV-1a, 带一个类别字节, 不分配。
func fnvSeen(kind byte, s string) uint64 {
	h := uint64(14695981039346656037)
	h ^= uint64(kind)
	h *= 1099511628211
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// firstSeen 记下 (类别, 地址), 第一次见返回 true。调用方持有 l.mu。
func (l *Ledger) firstSeen(kind byte, s string) bool {
	h := fnvSeen(kind, s)
	if _, ok := l.seen[h]; ok {
		return false
	}
	if l.seen == nil {
		l.seen = map[uint64]struct{}{}
	}
	if len(l.seen) < maxLedgerSeen {
		l.seen[h] = struct{}{}
	}
	return true
}

// ---- 入口 ----

// markEntry 登记一个入口地址, 之后它的抓取结果会进 EntryOutcome。只登记前 maxEntryOutcomes 个。
func (l *Ledger) markEntry(u string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.markEntryLocked(u)
}

func (l *Ledger) markEntryLocked(u string) int {
	k := entryKey(u)
	if i, ok := l.entryIdx[k]; ok {
		return i
	}
	if len(l.entries) >= maxEntryOutcomes {
		return -1
	}
	if l.entryIdx == nil {
		l.entryIdx = map[uint64]int{}
	}
	l.entries = append(l.entries, report.EntryOutcome{URL: clipClone(u, maxLedgerURLLen)})
	l.entryIdx[k] = len(l.entries) - 1
	return len(l.entries) - 1
}

// noteEntrySkipped 登记一个压根没被抓取的入口 (被作用域或危险关键字挡在门外)。
func (l *Ledger) noteEntrySkipped(u, class string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.markEntryLocked(u); i >= 0 {
		l.entries[i].Class = class
	}
}

// ---- 抓取健康度 ----

// noteCanceled 记一次因扫描被停止而中断的抓取: 只算一次尝试, 不算目标的故障。
func (l *Ledger) noteCanceled() {
	l.mu.Lock()
	l.attempts++
	l.mu.Unlock()
}

func (l *Ledger) noteFetchErr(target, class string, err error) {
	text := clipClone(err.Error(), maxErrExampleLen)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	l.failures++
	if l.errs == nil {
		l.errs = map[string]*report.ErrorClass{}
	}
	e := l.errs[class]
	if e == nil {
		e = &report.ErrorClass{Class: class, Example: text}
		l.errs[class] = e
	}
	e.Count++
	if i, ok := l.entryIdx[entryKey(target)]; ok {
		l.entries[i].Class = class
		l.entries[i].Error = text
	}
}

func (l *Ledger) noteResponse(target string, resp *httpx.Response, offsiteHost string) {
	b := statusBucket(resp, offsiteHost != "")
	rlHost := ""
	if resp.RateLimited {
		rlHost = limitedHostKey(target)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	if resp.RateLimited {
		l.noteRateLimitedLocked(rlHost)
	}
	if l.status == nil {
		l.status = map[string]int{}
	}
	l.status[b]++
	if i, ok := l.entryIdx[entryKey(target)]; ok {
		e := &l.entries[i]
		e.Status = resp.Status
		e.Blocked = resp.Blocked
		if resp.URL != "" && resp.URL != target {
			e.FinalURL = clipClone(resp.URL, maxLedgerURLLen)
		}
		if offsiteHost != "" {
			e.Redirect = clipClone(offsiteHost, maxHostNameLen)
		}
	}
}

// limitedHostKey 取被限速页面所属主机的小写名 (取不出时是其余主机桶)。
func limitedHostKey(target string) string {
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		if h := strings.ToLower(u.Hostname()); len(h) <= maxHostNameLen {
			return h
		}
	}
	return rlOverflowHost
}

// noteRateLimitedLocked 记一次页面抓取被限速。调用方持有 l.mu。
func (l *Ledger) noteRateLimitedLocked(host string) {
	l.rlPages++
	if _, ok := l.rlHosts[host]; !ok && len(l.rlHosts) >= maxLedgerRLHosts-1 {
		host = rlOverflowHost
	}
	if l.rlHosts == nil {
		l.rlHosts = map[string]int{}
	}
	if _, ok := l.rlHosts[host]; !ok {
		host = strings.Clone(host)
	}
	l.rlHosts[host]++
}

// RateLimitedPages 返回被目标限速 (HTTP 429, 或带 Retry-After 的 503) 的页面抓取次数和逐主机明细
// (多的在前, 同数按主机名)。这些页面照旧登记、照旧占页数额度 —— 这里只是数一数。
func (c *Crawler) RateLimitedPages() (total int, hosts []report.HostCount) {
	l := &c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	for h, n := range l.rlHosts {
		hosts = append(hosts, report.HostCount{Host: h, Count: n})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Count != hosts[j].Count {
			return hosts[i].Count > hosts[j].Count
		}
		return hosts[i].Host < hosts[j].Host
	})
	return l.rlPages, hosts
}

// statusBucket 把一个响应归进状态桶。
func statusBucket(resp *httpx.Response, offsiteRedirect bool) string {
	switch s := resp.Status; {
	case resp.Blocked:
		return bucketBlocked
	case s >= 200 && s < 300:
		if resp.IsHTML() {
			return bucket2xxHTML
		}
		return bucket2xxNonHTML
	case s >= 300 && s < 400:
		if offsiteRedirect {
			return bucket3xxOut
		}
		return bucket3xxIn
	case s == 401 || s == 403:
		return bucket401403
	case s == 404:
		return bucket404
	case s == 429:
		return bucket429
	case s >= 400 && s < 500:
		return bucketOther4xx
	case s >= 500 && s < 600:
		return bucket5xx
	}
	return bucketOther
}

// winErrno 报告 err 链里有没有数值为 code 的系统错误号。
// Windows 的连接错误是 WSA 系列错误号 (10061 拒绝、10054 重置), 跟 syscall.ECONNREFUSED 这些常量对不上;
// 直接比数值, 不必为此分平台编译 (其他平台上这两个数值不是连接错误号)。
func winErrno(err error, code uintptr) bool {
	var en syscall.Errno
	return errors.As(err, &en) && uintptr(en) == code
}

// classifyFetchErr 把抓取错误归成 report.ErrClass* 之一。
func classifyFetchErr(err error) string {
	low := strings.ToLower(err.Error())
	var dnsErr *net.DNSError
	var netErr net.Error
	var tlsHdr tls.RecordHeaderError
	switch {
	case errors.Is(err, httpx.ErrBudgetExhausted):
		return report.ErrClassBudget
	case errors.Is(err, httpx.ErrHostUnresolvable), errors.As(err, &dnsErr):
		return report.ErrClassDNS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return report.ErrClassTimeout
	case errors.As(err, &tlsHdr), strings.Contains(low, "tls:"), strings.Contains(low, "x509:"),
		strings.Contains(low, "server gave http response to https client"):
		return report.ErrClassTLS
	case errors.Is(err, syscall.ECONNREFUSED), winErrno(err, 10061),
		strings.Contains(low, "connection refused"), strings.Contains(low, "actively refused"):
		return report.ErrClassRefused
	case errors.Is(err, syscall.ECONNRESET), winErrno(err, 10054),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		strings.Contains(low, "connection reset"), strings.Contains(low, "forcibly closed"),
		strings.Contains(low, "broken pipe"):
		return report.ErrClassReset
	}
	return report.ErrClassOther
}

// offsiteRedirectHost: resp 是 3xx、且它的 Location 解析后落在授权范围之外时, 返回那个主机。
//
// HTTP 客户端只在重定向目标超出作用域时才会把 3xx 原样交回来, 所以走到这里的 3xx
// 几乎都是"想把我们带出站"的存根 (单点登录、站外域名)。只读: 不请求、不入队这个 Location。
func (c *Crawler) offsiteRedirectHost(resp *httpx.Response) string {
	if resp.Status < 300 || resp.Status > 399 {
		return ""
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return ""
	}
	base, err := url.Parse(resp.URL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Hostname() == "" || (abs.Scheme != "http" && abs.Scheme != "https") {
		return ""
	}
	if c.cfg.InScope(abs.String()) {
		return ""
	}
	// 超长的 Location 主机名在 noteResponse 里存入入口落点时截短 (展示用; 是否站外这里已经判定过了)。
	return strings.ToLower(abs.Hostname())
}

// noteFetch 在每次页面抓取返回后记账, 返回 3xx 存根指向的站外主机 (没有则空)。
func (c *Crawler) noteFetch(ctx context.Context, target string, resp *httpx.Response, err error) string {
	if err != nil {
		if ctx.Err() != nil {
			c.ledger.noteCanceled()
			return ""
		}
		c.ledger.noteFetchErr(target, classifyFetchErr(err), err)
		return ""
	}
	off := c.offsiteRedirectHost(resp)
	c.ledger.noteResponse(target, resp, off)
	return off
}

// ---- 发现的地址去了哪里 ----

// noteRejected 记一条被作用域闸门挡下的链接: 站外主机 / 被 --exclude --include 挡下 / 不是 http(s)。
//
// 同一条链接几乎在每个页面上都会重复出现 (导航、页脚), 所以先用散列去重, 重复的直接返回,
// 不再解析地址 —— 这是整个账目里被调用得最频繁的一条路径。
func (l *Ledger) noteRejected(cfg *config.Config, link string) {
	l.mu.Lock()
	first := l.firstSeen('r', link)
	l.mu.Unlock()
	if !first {
		return
	}
	host := ""
	if u, err := url.Parse(link); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host = strings.ToLower(u.Hostname())
		// 超长的"主机名"不是主机: 当作无法解析的链接计数 (见 maxHostNameLen)。
		// 此处 host 已过 ToLower, 非法 UTF-8 字节已被换成 U+FFFD, 存进表里的一定是合法 UTF-8。
		if len(host) > maxHostNameLen {
			host = ""
		}
	}
	hostOK := host != "" && cfg.HostInScope(host)

	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case host == "":
		l.nonHTTP++
	case hostOK:
		l.excluded++
	default:
		l.outOfScope++
		if _, ok := l.hosts[host]; !ok && len(l.hosts) >= maxLedgerHosts {
			l.hostsOverflow++
			return
		}
		if l.hosts == nil {
			l.hosts = map[string]int{}
		}
		if _, ok := l.hosts[host]; !ok {
			host = strings.Clone(host)
		}
		l.hosts[host]++
	}
}

// noteDangerous 记一条因命中破坏性关键字没有访问的链接。
func (l *Ledger) noteDangerous(link, keyword string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.firstSeen('d', link) {
		return
	}
	l.dangerous++
	if len(l.danger) < maxDangerSamples {
		l.danger = append(l.danger, report.DangerousSample{URL: clipClone(link, maxLedgerURLLen), Keyword: keyword})
	}
}

// noteReadOnly counts a write request (POST form, JSON body) that was not
// turned into injection points because the scan is read-only.
func (l *Ledger) noteReadOnly(req string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.firstSeen('w', req) {
		return
	}
	l.readOnly++
	if len(l.readOnlySamples) < maxDangerSamples {
		l.readOnlySamples = append(l.readOnlySamples, clipClone(req, maxLedgerURLLen))
	}
}

// noteSigFold 记一条因"同一端点形状已抓满"被折叠的地址。
func (l *Ledger) noteSigFold(sig, example string) {
	// 键只截短、不复制: 每条被折叠的地址都会走到这里, 绝大多数命中已有的形状, 查表不该分配内存。
	// 真正要存进表里时才 Clone (见下)。
	key := sig
	if len(key) > maxLedgerKeyLen {
		n := maxLedgerKeyLen
		for n > 0 && !utf8.RuneStart(key[n]) {
			n--
		}
		key = key[:n]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sigFolded++
	f := l.folds[key]
	if f == nil {
		if len(l.folds) >= maxLedgerSigs {
			l.foldOverflow++
			return
		}
		if l.folds == nil {
			l.folds = map[string]*foldStat{}
		}
		f = &foldStat{ex: clipClone(example, maxLedgerURLLen)}
		l.folds[strings.Clone(key)] = f
	}
	f.n++
}

// addLeftover 记中断时还排在队列里、没轮到抓取的地址数。
func (l *Ledger) addLeftover(n int) {
	if n <= 0 {
		return
	}
	l.mu.Lock()
	l.leftover += n
	l.mu.Unlock()
}

func (l *Ledger) setLeftoverSeeds(n int) {
	l.mu.Lock()
	l.leftoverSeeds = n
	l.mu.Unlock()
}

// ---- 渲染账 (运行期渲染那一路也通过这里填) ----

// NoteRender 记一次浏览器渲染。
func (l *Ledger) NoteRender(st RenderStat) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := &l.render
	r.Rendered++
	if st.Failed {
		r.Failed++
	}
	if st.Timeout {
		r.Timeouts++
	}
	if st.DialogStall {
		r.DialogStalls++
	}
	if st.RequestCapHit {
		r.RequestCapHits++
	}
	if st.LinkCapHit {
		r.LinkCapHits++
	}
	if st.OffsiteStub {
		r.StubRenders++
	}
	if st.BrowserRequests > 0 {
		r.BrowserRequests += st.BrowserRequests
	}
}

// NoteRenderSkipped 记一个按设置跳过渲染的站外跳转存根。
func (l *Ledger) NoteRenderSkipped() {
	l.mu.Lock()
	l.render.StubSkipped++
	l.mu.Unlock()
}

// NoteRuntimeLead 记一个页面运行时发现、但没有跟进的非 GET 调用线索 (name 是调用的路径或名字)。
func (l *Ledger) NoteRuntimeLead(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.render.RuntimeLeadsNonGet++
	if _, ok := l.leadNames[name]; !ok && len(l.leadNames) >= maxRuntimeLeadNames {
		return
	}
	if l.leadNames == nil {
		l.leadNames = map[string]int{}
	}
	if _, ok := l.leadNames[name]; !ok {
		name = clipClone(name, maxLedgerURLLen)
	}
	l.leadNames[name]++
}

// NoteExtract 记页面提取阶段的降级与丢弃 (PageInfo.DroppedForms / ParsedFallback / FallbackTruncated)。
func (l *Ledger) NoteExtract(droppedForms int, parsedFallback, fallbackTruncated bool) {
	if droppedForms <= 0 && !parsedFallback && !fallbackTruncated {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if droppedForms > 0 {
		l.render.DroppedForms += droppedForms
	}
	if parsedFallback {
		l.render.FallbackParses++
	}
	if fallbackTruncated {
		l.render.FallbackTruncated++
	}
}

// ---- 快照 ----

// Diagnostics 取一份账目快照。sibling 判断一个站外主机是不是"值得提示 --scope"的兄弟主机
// (通常是与目标同属一个可注册域), 可以为 nil。
//
// 没有任何内容可报时返回 nil。上限类的数字取自爬虫已有的那几个计数 (与覆盖留档同源), 这里不重复记账。
func (c *Crawler) Diagnostics(sibling func(host string) bool) *report.Diagnostics {
	c.mu.Lock()
	cl := report.CrawlLedger{
		FacetSkipped:   c.facetSkipped,
		RouteCollapsed: c.routeCollapsed,
		PageCapped:     c.cappedPages,
		DepthCapped:    c.cappedDepth,
		LateCapped:     c.lateCapped,
	}
	for _, n := range c.cappedByHost {
		cl.HostCapped += n
	}
	c.mu.Unlock()
	return c.ledger.snapshot(cl, sibling)
}

func (l *Ledger) snapshot(cl report.CrawlLedger, sibling func(host string) bool) *report.Diagnostics {
	l.mu.Lock()
	defer l.mu.Unlock()

	d := &report.Diagnostics{}
	for _, e := range l.entries {
		if e.Status == 0 && e.Class == "" && !e.Blocked {
			continue // 登记了但没等到结果 (扫描被停)
		}
		d.Entry = append(d.Entry, e)
	}

	if l.attempts > 0 {
		fh := &report.FetchHealth{Attempts: l.attempts, Failures: l.failures}
		for _, e := range l.errs {
			fh.Errors = append(fh.Errors, *e)
		}
		sort.Slice(fh.Errors, func(i, j int) bool {
			if fh.Errors[i].Count != fh.Errors[j].Count {
				return fh.Errors[i].Count > fh.Errors[j].Count
			}
			return fh.Errors[i].Class < fh.Errors[j].Class
		})
		for _, b := range statusBucketOrder {
			if n := l.status[b]; n > 0 {
				fh.Status = append(fh.Status, report.StatusCount{Bucket: b, Count: n})
			}
		}
		d.Fetch = fh
	}

	cl.SigFolded = l.sigFolded
	cl.SigFamilies = len(l.folds)
	cl.FoldOverflow = l.foldOverflow
	for k, f := range l.folds {
		cl.TopFolds = append(cl.TopFolds, report.FoldFamily{Shape: k, Count: f.n, Example: f.ex})
	}
	sort.Slice(cl.TopFolds, func(i, j int) bool {
		if cl.TopFolds[i].Count != cl.TopFolds[j].Count {
			return cl.TopFolds[i].Count > cl.TopFolds[j].Count
		}
		return cl.TopFolds[i].Shape < cl.TopFolds[j].Shape
	})
	if len(cl.TopFolds) > ledgerTopK {
		cl.TopFolds = cl.TopFolds[:ledgerTopK]
	}
	for i := range cl.TopFolds {
		// 形状键里有目标的路径和参数名: 表里按原样查找, 只在输出时清掉控制字符 (见 cleanText)。
		cl.TopFolds[i].Shape = cleanText(cl.TopFolds[i].Shape)
	}

	cl.OutOfScope = l.outOfScope
	cl.HostsOverflow = l.hostsOverflow
	var all []report.HostCount
	for h, n := range l.hosts {
		all = append(all, report.HostCount{Host: h, Count: n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		return all[i].Host < all[j].Host
	})
	for _, h := range all {
		if len(cl.TopHosts) < ledgerTopK {
			cl.TopHosts = append(cl.TopHosts, h)
		}
		if sibling != nil && len(cl.SiblingHosts) < ledgerTopK && sibling(h.Host) {
			cl.SiblingHosts = append(cl.SiblingHosts, h)
		}
	}
	cl.Excluded = l.excluded
	cl.NonHTTP = l.nonHTTP
	cl.Dangerous = l.dangerous
	cl.ReadOnlySkipped = l.readOnly
	cl.ReadOnlySamples = append([]string(nil), l.readOnlySamples...)
	cl.DangerSamples = append([]report.DangerousSample(nil), l.danger...)
	cl.LeftoverAtStop = l.leftover
	cl.LeftoverSeeds = l.leftoverSeeds
	if !crawlLedgerEmpty(cl) {
		d.Crawl = &cl
	}

	rl := l.render
	if len(l.leadNames) > 0 {
		for n, c := range l.leadNames {
			rl.RuntimeLeadNames = append(rl.RuntimeLeadNames, report.NameCount{Name: n, Count: c})
		}
		sort.Slice(rl.RuntimeLeadNames, func(i, j int) bool {
			if rl.RuntimeLeadNames[i].Count != rl.RuntimeLeadNames[j].Count {
				return rl.RuntimeLeadNames[i].Count > rl.RuntimeLeadNames[j].Count
			}
			return rl.RuntimeLeadNames[i].Name < rl.RuntimeLeadNames[j].Name
		})
		if len(rl.RuntimeLeadNames) > ledgerTopK {
			rl.RuntimeLeadNames = rl.RuntimeLeadNames[:ledgerTopK]
		}
	}
	if !renderLedgerEmpty(rl) {
		d.Render = &rl
	}

	if d.Entry == nil && d.Fetch == nil && d.Crawl == nil && d.Render == nil {
		return nil
	}
	return d
}

// renderLedgerEmpty 判断渲染账是否一项都没有 (RenderLedger 含切片, 不能直接用 == 比较)。
func renderLedgerEmpty(r report.RenderLedger) bool {
	return len(r.RuntimeLeadNames) == 0 && reflect.ValueOf(r).IsZero()
}

// crawlLedgerEmpty 判断地址账是否一项都没有 (含切片, 不能直接用 == 比较)。
func crawlLedgerEmpty(c report.CrawlLedger) bool {
	return len(c.TopFolds) == 0 && len(c.TopHosts) == 0 && len(c.SiblingHosts) == 0 &&
		len(c.DangerSamples) == 0 && reflect.ValueOf(c).IsZero()
}
