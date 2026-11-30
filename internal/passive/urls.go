package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 单个源最多采纳的原始地址数。
//
// 大站点在 Wayback 里能有几十万条记录, 但它们绝大多数是同一段模板的不同实例。
// 后面会按端点签名归并, 所以这里取够样本就行, 拉全量只是浪费时间和内存。
const maxPerSource = 60000

// DefaultURLSources 返回默认启用的地址来源。全部免费且无需 API key。
func DefaultURLSources() []Source {
	return []Source{
		wayback{},
		commonCrawl{},
		otx{},
		urlscan{},
	}
}

// ---------- Wayback Machine ----------

type wayback struct{}

func (wayback) Name() string { return "Wayback" }

// cdxBase 是 CDX 检索接口的地址。
//
// 必须走 https。这不是洁癖, 是实测出来的: 明文 http 在某些网络下
// 根本连不上 —— 同一台机器同一时刻, http 连续三次都是连接被重置
// (2.7 秒即失败, 收不到一个字节), 换成 https 立刻就能握手。
// 中间设备对明文流量做干扰是很常见的事, 而归档地址源是整个侦察阶段
// 最值钱的一环: 它一挂, 端点数就是断崖式下跌, 偏偏失败得悄无声息。
//
// archive.org 自己也会把 http 三〇一到 https, 所以直接写 https
// 连那一跳重定向都省了, 没有任何一面是变差的。
const cdxBase = "https://web.archive.org/cdx/search/cdx"

// cdxBaseOverride 让测试把请求指到本地服务器。
//
// 取页的失败处理是这部分最容易写错、也最要紧的地方 (全败要报错、半败要留数据),
// 而这些分支靠真实归档服务是测不出来的 —— 没法让它按要求失败,
// 为了触发限流去猛敲人家的免费接口更不合适。
var cdxBaseOverride string

func cdxEndpoint() string {
	if cdxBaseOverride != "" {
		return cdxBaseOverride
	}
	return cdxBase
}

// wayback 分页抽样的参数。
const (
	// waybackPageSamples 是跨键空间抽取的页数。
	//
	// CDX 按 urlkey (主机反写 + 路径) 排序返回, 一次只能取连续的一段。
	// 大站点的键空间有几万页, 只取开头等于只扫到字母表最前面那一小撮路径。
	// 均匀铺开抽样才能让各个子域、各个目录都有机会进入视野。
	//
	// 二十四这个数是实测站住的: 对 *.example.com/* 能取回约五万五千条、
	// 三万四千个不同端点, 耗时两分钟。再往上加页数要么超时要么被限流。
	waybackPageSamples = 24
	// waybackRowsPerPage 是每页最多取多少行。
	//
	// 关键取舍在这里: 单页的耗时由服务端扫描决定, 取一千行和取五千行一样慢,
	// 所以行数预算应该摊到更多的页上, 而不是在少数几页里取满。
	// 同一页内的地址在字母序上紧挨着, 往往是同一个端点的不同实例 ——
	// 实测 blog.example.com 上 /mapview/MapView.do 这一个端点就铺满了连续三整页,
	// 一万五千行只换来一个端点。跨页取才换得到不同的端点。
	//
	// 它同时还是一道公平闸门: 没有它的话, 开头几页要是特别大, 行数上限
	// 会在前半段就被吃光, 后面那些页等于白抽, 抽样又退回只看键空间前半段。
	waybackRowsPerPage = maxPerSource / waybackPageSamples
	// waybackPageWorkers 是并发取页数。
	//
	// 四是实测出来的上限, 不是拍的。调到八之后归档服务直接回 503 限流,
	// 整个源一条都拿不到 —— 比慢一点严重得多。宁可慢也不要被掐断。
	waybackPageWorkers = 4
)

// Fetch 查询 Wayback 的 CDX 接口。
//
// 走分页而不是一次性 limit=N, 有两个都经过实测的理由。
//
// 其一, 大站点上那条大查询根本取不回来。实测 *.example.com/* 带 limit=60000
// 稳定返回 504 —— 服务端要扫的区间太大, 网关先超时了。而同一个目标问它
// 总页数只要 0.7 秒 (回答 40472 页), 单独取一页也能正常返回。
// 也就是说, 我们最主要的历史地址源在最需要它的大目标上一条都拿不到,
// 而失败是安静的: 源报个错, 扫描照常进行, 最后给出"没发现"。
//
// 其二, limit 是按字母序截断的, 这等于把样本全押在键空间的开头。
// 实测 blog.example.com 取前两万条, 全部卡在 %22 开头的韩文标题上,
// 连 /mapview/ 这样的真实功能目录都没轮到。均匀抽页则能覆盖整个字母区间。
//
// collapse=urlkey 让归档侧先按完整地址去重。注意它不是按端点去重 ——
// 同一个端点带上千种不同查询串仍会各占一行, 实测 /mapview/MapView.do
// 一个端点就铺满了连续三整页。所以抽样要铺开, 不能指望在一段连续区间里
// 见到足够多的不同端点。
func (wayback) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	scope := "*." + domain + "/*"

	pages, err := waybackNumPages(ctx, c, scope)
	if err != nil || pages <= 1 {
		// 问不到页数 (老接口、网络异常), 或者本来就只有一页:
		// 退回原来那条单次查询。小站点上它一直是好用的。
		return waybackSinglePass(ctx, c, scope)
	}
	return waybackSampled(ctx, c, scope, pages)
}

// waybackNumPages 问 CDX 这个范围一共有多少页。这是个廉价的元数据查询,
// 大目标上也只要一秒不到, 所以即使随后要退回单次查询, 问一下也不亏。
func waybackNumPages(ctx context.Context, c *http.Client, scope string) (int, error) {
	u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) + "&showNumPages=true"
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(body))
	if err != nil {
		return 0, fmt.Errorf("page count is not a number: %q", firstLine(body))
	}
	if n < 0 {
		return 0, fmt.Errorf("page count is negative: %d", n)
	}
	return n, nil
}

// waybackPageURL 拼出取某一页的地址。
func waybackPageURL(scope string, page int) string {
	return cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&page=" + strconv.Itoa(page) +
		"&limit=" + strconv.Itoa(waybackRowsPerPage)
}

// waybackSinglePass 是原来的单次查询, 作为退路保留。
func waybackSinglePass(ctx context.Context, c *http.Client, scope string) ([]string, error) {
	u := cdxBase + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&limit=" + strconv.Itoa(maxPerSource)
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return nil, err
	}
	return splitLines(body), nil
}

// samplePages 挑出要抽取的页号, 在 [0, pages) 上尽量均匀铺开。
//
// 单独拆出来是为了能直接测: 抽样是否真的覆盖整个区间、会不会重复取同一页,
// 都是靠这个函数的返回值说话, 不必发一个请求。
func samplePages(pages, want int) []int {
	if pages <= 0 || want <= 0 {
		return nil
	}
	if pages <= want {
		out := make([]int, pages)
		for i := range out {
			out[i] = i
		}
		return out
	}
	out := make([]int, 0, want)
	for i := 0; i < want; i++ {
		// 乘法在前、除法在后, 保证末尾那几页也能取到,
		// 并且步长不会因为整数除法退化成 0。
		out = append(out, i*pages/want)
	}
	return out
}

// waybackSampled 并发抽取若干页并汇总。
//
// 单页失败只跳过这一页, 不让整个源失败 —— 归档服务偶发超时很常见,
// 为一页放弃其余二十几页的成果不值得。
//
// 但"每页都失败"必须报错, 不能返回空切片了事。空切片和"归档里确实没有记录"
// 长得一模一样, 而两者的含义天差地别: 前者是我们没看成, 后者是真的没有。
// 分不清的后果实测过 —— 被限流之后整个历史地址源归零, 扫描照常跑完,
// 最后给出"未发现漏洞"。那句话是假的, 而且没有任何迹象提示它是假的。
func waybackSampled(ctx context.Context, c *http.Client, scope string, pages int) ([]string, error) {
	targets := samplePages(pages, waybackPageSamples)

	var (
		mu       sync.Mutex
		out      []string
		wg       sync.WaitGroup
		sem      = make(chan struct{}, waybackPageWorkers)
		full     bool
		failed   int
		firstErr error
	)

	for _, p := range targets {
		select {
		case <-ctx.Done():
			// 上层喊停: 把已经在跑的收完, 交出手头的成果。
			// 这不算失败, 所以不报错。
			wg.Wait()
			return out, nil
		default:
		}
		mu.Lock()
		stop := full
		mu.Unlock()
		if stop {
			break
		}

		wg.Add(1)
		go func(page int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			body, err := getTextRetry(ctx, c, waybackPageURL(scope, page))
			if err != nil {
				mu.Lock()
				failed++
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			lines := splitLines(body)

			mu.Lock()
			defer mu.Unlock()
			if len(out) >= maxPerSource {
				full = true
				return
			}
			if room := maxPerSource - len(out); len(lines) > room {
				lines = lines[:room]
				full = true
			}
			out = append(out, lines...)
		}(p)
	}
	wg.Wait()

	// 一页都没取成: 这是失败, 不是"没有记录"。
	if len(out) == 0 && failed > 0 {
		return nil, fmt.Errorf("all %d sampled pages failed, first error: %w", failed, firstErr)
	}
	return out, nil
}

// splitLines 把响应体拆成非空行。
func splitLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

// firstLine 取首行, 用于把 HTML 错误页塞进报错信息时不刷屏。
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// ---------- Common Crawl ----------

type commonCrawl struct{}

func (commonCrawl) Name() string { return "CommonCrawl" }

// 查询最近几期索引。更早的索引收益递减, 每查一期都要几十秒。
const commonCrawlIndexes = 3

// Fetch 取 Common Crawl 里这个域名的地址。
//
// 走两条路, 先试直读索引文件那条。
//
// 顺序是有理由的, 不是随手排的: index.commoncrawl.org 这个查询接口
// 长期不可用 (实测连着两天三次测量, 换代理再试也一样, 一律连接超时),
// 而索引数据本身在 data.commoncrawl.org 这个 CDN 上好好的, 七百毫秒就能连上。
// 把查询接口当主路等于把一个能用的源拱手让掉 —— 实测它手里就有
// 本项目早先报出过、后来在别处再也扫不到的那个端点。
//
// 查询接口仍然留作退路: 它的实现简单得多, 哪天恢复了照样能用,
// 而且万一索引文件的布局变了, 还有一条活路。
func (cc commonCrawl) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	out, err := cc.fetchFromIndexFiles(ctx, c, domain)
	if err == nil && len(out) > 0 {
		return out, nil
	}
	fallback, ferr := cc.fetchFromQueryAPI(ctx, c, domain)
	if ferr == nil {
		return fallback, nil
	}
	// 两条路都不通时, 报直读那条的错 —— 它才是主路。
	if err != nil {
		return nil, err
	}
	return nil, ferr
}

// fetchFromIndexFiles 直接读索引文件。详见 ccindex.go。
func (commonCrawl) fetchFromIndexFiles(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	all, err := ccCollections(ctx, c)
	if err != nil {
		return nil, err
	}
	colls := spreadCollections(all, ccMaxCollections, ccYearGap)
	prefix := ccSURTPrefix(domain)

	seen := map[string]bool{}
	var out []string
	var lastErr error
	fetched := 0
	// 每期各自一份额度。
	//
	// 不分的话先查的那一期会把总量吃光, 后面的期一个块都轮不到 ——
	// 实测就是这样: 最近一期拿满六万条就停了, 而目标端点只在
	// 两年前那一期里有。这跟归档端点配额被高分档吃光是同一类毛病。
	perColl := maxPerSource / ccMaxCollections
	for _, coll := range colls {
		if ctx.Err() != nil || fetched >= ccMaxBlocksTotal {
			break
		}
		collStart := len(out)
		blocks, err := ccBlocksFor(ctx, c, coll, prefix)
		if err != nil {
			lastErr = err
			continue // 某一期不可用不影响其余几期
		}
		// 能全取就全取。只有超出上限时才退回均匀抽样 ——
		// 抽样对任何一个具体端点都是抽奖, 详见 sampleBlocks。
		room := ccMaxBlocks
		if left := ccMaxBlocksTotal - fetched; left < room {
			room = left
		}
		for _, b := range sampleBlocks(blocks, room) {
			if ctx.Err() != nil || len(out)-collStart >= perColl || len(out) >= maxPerSource {
				break
			}
			fetched++
			urls, err := ccFetchBlock(ctx, c, coll, b, domain)
			if err != nil {
				lastErr = err
				continue // 单个块失败只跳过这一块
			}
			for _, u := range urls {
				if !seen[u] {
					seen[u] = true
					out = append(out, u)
				}
			}
		}
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

// fetchFromQueryAPI 是原来那条路, 留作退路。
func (commonCrawl) fetchFromQueryAPI(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	info, err := getText(ctx, c, "https://index.commoncrawl.org/collinfo.json")
	if err != nil {
		return nil, fmt.Errorf("fetch index list: %w", err)
	}
	var colls []struct {
		ID     string `json:"id"`
		CDXAPI string `json:"cdx-api"`
	}
	if err := json.Unmarshal([]byte(info), &colls); err != nil {
		return nil, fmt.Errorf("parse index list: %w", err)
	}

	var out []string
	n := commonCrawlIndexes
	if len(colls) < n {
		n = len(colls)
	}
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		api := colls[i].CDXAPI
		if api == "" {
			continue
		}
		q := fmt.Sprintf("%s?url=*.%s/*&output=json&fl=url&limit=%d",
			api, url.QueryEscape(domain), maxPerSource/commonCrawlIndexes)
		body, err := getText(ctx, c, q)
		if err != nil {
			continue // 某一期不可用不影响其余几期
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var rec struct {
				URL string `json:"url"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.URL != "" {
				out = append(out, rec.URL)
			}
		}
	}
	if len(out) == 0 && len(colls) > 0 {
		return nil, fmt.Errorf("index reachable but has no records for this domain")
	}
	return out, nil
}

// ---------- AlienVault OTX ----------

type otx struct{}

func (otx) Name() string { return "AlienVaultOTX" }

const otxPages = 20 // 每页 500 条, 最多取一万条

func (otx) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	var out []string
	for page := 1; page <= otxPages; page++ {
		if ctx.Err() != nil {
			break
		}
		u := fmt.Sprintf(
			"https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=500&page=%d",
			url.PathEscape(domain), page)
		body, err := getText(ctx, c, u)
		if err != nil {
			if page == 1 {
				return nil, err
			}
			break
		}
		var res struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			break
		}
		for _, r := range res.URLList {
			if r.URL != "" {
				out = append(out, r.URL)
			}
		}
		if !res.HasNext || len(res.URLList) == 0 {
			break
		}
	}
	return out, nil
}

// ---------- URLScan.io ----------

type urlscan struct{}

func (urlscan) Name() string { return "URLScan" }

// urlscan 分页参数。
const (
	// urlscanPageSize 是单次能取回的最大条数。
	//
	// 一百。这是服务端的硬上限, 不是我们挑的 —— 原来代码里写 size=10000,
	// 接口照样只回一百条, 而且回包里明明白白写着 total 10000、has_more true。
	// 等于九成九的数据就摆在那里, 我们自己没去拿。
	urlscanPageSize = 100

	// urlscanMaxPages 是最多翻几页。
	//
	// 三十页, 也就是三千条。接口说 total 最多一万, 但这是别人的免费服务,
	// 一次扫描为一个域名连敲一百次不合适。三十页实测约四十秒,
	// 跟其他几个源一个量级, 而拿到的地址比原来多三十倍。
	urlscanMaxPages = 30

	// urlscanPageDelay 是翻页之间的间隔, 避免把免费接口敲出限流。
	urlscanPageDelay = 400 * time.Millisecond
)

// urlscanResult 是搜索接口的返回结构。
//
// Sort 是翻页游标: 把上一页最后一条的 sort 原样传给 search_after,
// 服务端就从那条之后继续给。它是个混合类型的数组 (时间戳 + uuid),
// 所以用 json.RawMessage 收着再格式化, 不去猜每一项的类型。
type urlscanResult struct {
	Results []struct {
		Page struct {
			URL    string `json:"url"`
			Domain string `json:"domain"`
		} `json:"page"`
		Sort []json.RawMessage `json:"sort"`
	} `json:"results"`
	HasMore bool `json:"has_more"`
}

// searchAfter 把一条结果的 sort 游标拼成查询参数的值。
func searchAfter(sort []json.RawMessage) string {
	parts := make([]string, 0, len(sort))
	for _, v := range sort {
		t := strings.TrimSpace(string(v))
		// 字符串项带着引号, 传参时要去掉
		t = strings.Trim(t, `"`)
		if t == "" {
			return ""
		}
		parts = append(parts, t)
	}
	return strings.Join(parts, ",")
}

func (urlscan) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	// 用 page.domain 而不是 domain。后者会把"页面里提到过这个域名"的记录也算进来,
	// 实测能返回一堆仿冒站点的地址, 那些既不属于目标也不在授权范围内。
	base := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=page.domain%%3A%s&size=%d",
		url.QueryEscape(domain), urlscanPageSize)
	return fetchURLScanFrom(ctx, c, domain, base)
}

// fetchURLScanFrom 把翻页过程单独拆出来, 好让测试指到本地服务器。
//
// 翻页的几个分支 (第一页就失败、翻到一半失败、拿不到游标) 都是
// 真实接口上没法按要求触发的, 而它们恰恰是最要紧的:
// 第一页失败要报错, 中途失败要保住已有的, 没游标要停下。
func fetchURLScanFrom(ctx context.Context, c *http.Client, domain, base string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	cursor := ""

	for page := 0; page < urlscanMaxPages; page++ {
		if ctx.Err() != nil {
			break
		}
		u := base
		if cursor != "" {
			u += "&search_after=" + url.QueryEscape(cursor)
		}
		body, err := getTextRetry(ctx, c, u)
		if err != nil {
			if page == 0 {
				return nil, err // 第一页就失败, 这个源等于没查到
			}
			break // 翻到一半失败, 保住已经拿到的
		}
		var res urlscanResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			if page == 0 {
				return nil, err
			}
			break
		}
		if len(res.Results) == 0 {
			break
		}
		for _, r := range res.Results {
			if r.Page.URL == "" || seen[r.Page.URL] {
				continue
			}
			// 再核一遍主机名。搜索结果里混入无关域名时必须丢掉,
			// 否则扫描器会拿着别人的资产当目标。
			h := hostOf(r.Page.URL)
			if h == "" || !sameSite(h, domain) {
				continue
			}
			seen[r.Page.URL] = true
			out = append(out, r.Page.URL)
		}
		if !res.HasMore {
			break
		}
		cursor = searchAfter(res.Results[len(res.Results)-1].Sort)
		if cursor == "" {
			break // 拿不到游标就没法继续, 硬翻会一直拿到同一页
		}
		select {
		case <-ctx.Done():
			return out, nil
		case <-time.After(urlscanPageDelay):
		}
	}
	return out, nil
}

// sameSite 判断主机名是否属于该域名。
func sameSite(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}
