package passive

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"
)

// 按主机分别查归档, 而不是一次查整个域。
//
// 这个文件解决的是"为什么有些端点怎么都扫不到"。
//
// CDX 的索引按 urlkey 排序, 也就是"主机名倒写 + 路径"。同一个主机的记录
// 因此挤在一段连续的区间里, 而区间长度差得非常离谱。实测 *.example.com:
//
//     blog.example.com             5563 页
//     cafe.example.com             2610 页
//     search.example.com            701 页
//     sh.game.example.com             1 页
//     gf.game.example.com             1 页
//     isale.land.example.com          1 页
//     api-guestbook.blog.example.com  1 页
//     admin.pay.example.com           2 页
//
// 整个域一共 40472 页, 而抽样只取 24 个点。这 24 个点几乎必然全部落进
// 那几个巨型内容站的内部 —— 实测抽 4 整页出来, 只碰到 5 个不同主机,
// 其中两整页分别落在 contents.premium 和 myhome 里面。
//
// 所以小主机不是"运气不好没抽中", 是系统性地根本没有机会:
// 抽中它的概率约等于它的页数除以四万。
//
// 而小主机恰恰是最值钱的。上面那几个一页的主机是什么? 管理后台、
// 各种 api 子域、游戏活动站 —— 防护比主站弱, 被人扫过的次数也少得多。
// 实测本项目拿到过的反射型漏洞, 出自 sh.game、gf.game、
// isale.land 这三个主机, 全都是一页的量级。
//
// 按主机分别查之后, 这些主机的归档可以一条不漏地全部取回。
// 实测样本里 71% 的主机在 24 页以内, 也就是现有的抽样额度就能吃满。
// 剩下那几个巨站仍然只能抽样 —— 六千多万条记录、绝大部分是博客文章
// 这类内容页而不是接口, 那部分确实拿不全, 也没必要拿全。

const (
	// perHostFullPages 是"小主机"的页数上限。
	//
	// 不超过这个数就整个取回来, 一页不落。三十二比抽样用的 24 略高一点:
	// 对这个量级的主机, 与其抽 24 页不如直接全取, 多出来的几页很便宜。
	perHostFullPages = 32

	// perHostMaxHosts 是一次扫描最多按主机单独查几个。
	//
	// 四十, 跟 --max-hosts 的默认值对齐 —— 通配符扫描本来也只扫这么多主机,
	// 查更多主机的归档没有意义。
	//
	// 归档服务是别人的免费资源, 一个域名一次敲上百次不合适。
	// 实测九个主机七十六秒 (四个并发), 四十个约五分钟,
	// 正好落在给它的六分钟时限内。
	perHostMaxHosts = 40

	// perHostWorkers 是并发数。跟域级抽样用同一个数 ——
	// 那个 4 是实测出来的上限, 调到 8 会被归档服务直接 503。
	perHostWorkers = waybackPageWorkers

	// perHostDelay 是每个主机查完之后的间隔, 把请求摊开一点。
	perHostDelay = 150 * time.Millisecond
)

// HostArchive 是一个主机的归档查询结果。
type HostArchive struct {
	Host     string
	Pages    int      // 该主机在 CDX 里占多少页
	URLs     []string // 取回的地址
	Complete bool     // 是否一条不漏地全部取回
	Err      error
}

// FetchPerHost 逐个主机查归档。
//
// 页数在 perHostFullPages 以内的整个取回, 超过的交给域级抽样去覆盖 ——
// 在这里对巨站再抽一次样是浪费: 域级查询已经把抽样额度几乎全花在它们身上了。
//
// 任何一个主机失败都只影响它自己。这类查询天生就会有一部分失败
// (限流、超时), 为一个主机放弃其余几十个不值得。
func FetchPerHost(ctx context.Context, c *http.Client, hosts []string) []HostArchive {
	if len(hosts) > perHostMaxHosts {
		hosts = hosts[:perHostMaxHosts]
	}
	out := make([]HostArchive, len(hosts))

	var wg sync.WaitGroup
	sem := make(chan struct{}, perHostWorkers)
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = HostArchive{Host: h, Err: ctx.Err()}
				return
			}
			defer func() { <-sem }()
			out[i] = fetchOneHost(ctx, c, h)
			select {
			case <-ctx.Done():
			case <-time.After(perHostDelay):
			}
		}(i, h)
	}
	wg.Wait()
	return out
}

// fetchOneHost 查一个主机的归档。
func fetchOneHost(ctx context.Context, c *http.Client, host string) HostArchive {
	res := HostArchive{Host: host}
	scope := host + "/*"

	pages, err := waybackNumPages(ctx, c, scope)
	if err != nil {
		res.Err = err
		return res
	}
	res.Pages = pages

	// 页数为 0 或 1 的时候不用分页, 一次查询就够。
	if pages <= 1 {
		urls, err := hostSinglePass(ctx, c, scope)
		if err != nil {
			res.Err = err
			return res
		}
		res.URLs = urls
		res.Complete = true
		return res
	}
	if pages > perHostFullPages {
		// 巨站留给域级抽样。这里不做事, 但页数要记下来并如实报出去 ——
		// "这个主机太大, 只能抽样"跟"这个主机查过了"是两回事。
		return res
	}

	// 小主机: 一页一页全取。
	var (
		mu     sync.Mutex
		all    []string
		wg     sync.WaitGroup
		sem    = make(chan struct{}, perHostWorkers)
		failed int
	)
	for p := 0; p < pages; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
				"&output=text&fl=original&collapse=urlkey&page=" + strconv.Itoa(p)
			body, err := getTextRetry(ctx, c, u)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				return
			}
			all = append(all, splitLines(body)...)
		}(p)
	}
	wg.Wait()

	res.URLs = all
	// 只有一页都没失败才算"一条不漏"。这个标记会被如实报给使用者,
	// 所以不能含糊 —— 差一页就不是完整覆盖。
	res.Complete = failed == 0
	if failed == pages {
		// 全部失败是失败, 不是"这个主机没有归档记录"。
		// 返回空切片会让两者长得一模一样, 而含义天差地别。
		res.Err = fmt.Errorf("all %d pages failed", failed)
		res.URLs = nil
	}
	return res
}

// hostSinglePass 是单页主机的一次性查询。
func hostSinglePass(ctx context.Context, c *http.Client, scope string) ([]string, error) {
	u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&limit=" + strconv.Itoa(maxPerSource)
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return nil, err
	}
	return splitLines(body), nil
}

// PerHostSummary 把逐主机的结果汇总成一句话能说清的数字。
type PerHostSummary struct {
	Queried  int // 查了几个主机
	Complete int // 其中几个是完整取回的
	TooBig   int // 因为太大而留给域级抽样的
	Failed   int // 查失败的
	URLs     int // 一共拿到多少条地址
}

// Summarize 汇总, 并把全部地址按主机名排序后合并返回。
//
// 排序是为了结果可复现: 并发查询的完成顺序每次都不一样,
// 不排的话同样的目标两次扫描会得到不同顺序的种子。
func Summarize(res []HostArchive) ([]string, PerHostSummary) {
	sorted := make([]HostArchive, len(res))
	copy(sorted, res)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Host < sorted[j].Host })

	var st PerHostSummary
	var urls []string
	for _, r := range sorted {
		st.Queried++
		switch {
		case r.Err != nil:
			st.Failed++
		case r.Pages > perHostFullPages:
			st.TooBig++
		case r.Complete:
			st.Complete++
		}
		urls = append(urls, r.URLs...)
	}
	st.URLs = len(urls)
	return urls, st
}
