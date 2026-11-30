package passive

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// 直接读 Common Crawl 的索引文件, 不走它那个查询接口。
//
// 为什么要绕开查询接口: index.commoncrawl.org 长期不可用。
// 实测连着两天、三次测量、换本机代理再试, 一律连接超时零字节;
// 而同一个代理下 example.com 秒回 —— 挂的是它自己, 不是这边的网络。
//
// 但索引数据本身好好地放在 data.commoncrawl.org 上, 那是 CDN,
// 实测七百毫秒就能连上, 最近七期抓取的索引文件全部在线。
//
// 这件事的份量不止"补回一个源"。实测拿下来一个块 (215 KB、3000 条记录),
// 里面有 1146 条 blog.example.com/mapview/ForeignSingleMapView.do
// —— 本项目早先报出过、后来在别处再也扫不到的那个端点。
// 同一个端点在 Wayback 里要碰 5563 页中的 9 页才抽得中, 概率不到百分之一,
// 而它在 Common Crawl 的索引里就是明明白白排在那儿的。
//
// 原因在于两家索引的性质不同: Wayback 记的是"任何人存过的任何快照",
// 于是几百万篇用户博客文章把键空间淹掉; Common Crawl 记的是
// "我们这一轮真正抓过的页面", 密度高得多, 而且带查询串的地址一条不少。
//
// 索引的组织方式让"只取需要的那部分"成为可能:
//
//	cluster.idx   按 SURT 键排序的块索引, 每行指向某个分片里的一段
//	cdx-000NN.gz  三百个分片, 每段是独立压缩的 gzip 成员, 可以单独解压
//
// 所以流程是: 对 cluster.idx 做 Range 二分, 找到目标域名对应的那几段,
// 再 Range 取回那几段解压。整个过程只下载几 MB, 而不是 114 MB 的全量索引。

const (
	// ccDataBase 是索引数据所在的 CDN。
	ccDataBase = "https://data.commoncrawl.org"

	// ccMaxCollections 是查几期抓取。
	//
	// 三, 而且不是"最近三期"—— 是在时间轴上铺开取三期。
	//
	// 理由是实测出来的: 同一个域名在各期里的抓取量差一个数量级。
	// example.com 在 CC-MAIN-2024-33 里占 158 个块, 到 CC-MAIN-2026-39
	// 只剩 17 个。只查最近几期等于只看到这个站点最近的、也是最小的那一面。
	//
	// 而对找漏洞来说老批次反而更值钱: 那里面有已经下线、但服务端
	// 其实还能访问的老接口。上面说的那个端点
	// (blog.example.com/mapview/ForeignSingleMapView.do) 就只在
	// 2024 年那期里找得到, 最近四期一条都没有。
	ccMaxCollections = 3

	// ccYearGap 是往前回溯时每期之间隔几年。
	//
	// 一年。取最新一期、去年最新的一期、前年最新的一期,
	// 覆盖从当下到两年前的跨度。实测目标端点就在两年前那一期里。
	ccYearGap = 1

	// ccMaxBlocks 是单期最多下载几个块。
	//
	// 两百五十 —— 定得足够高, 是为了让常见规模的域名能被**整段取回**
	// 而不是抽样。这一条是踩出来的:
	//
	// 第一版定六十并且取前六十个块, example.com 拿回六万条地址、看着漂亮,
	// 但目标端点一条都没有 —— 索引按 SURT 键排序, 从头连着取只覆盖
	// com,example,blog)/library 那一带, 排在后面的 /mapview 永远轮不到。
	// 这正是 Wayback 当初 limit= 按字母序截断的同一个毛病。
	//
	// 改成均匀抽样之后仍然抓不到: 158 个块里抽 8 个是 5% 的采样率,
	// 对任何一个具体端点都还是抽奖。
	//
	// 全取才行。实测 example.com 在 CC-MAIN-2024-33 的 158 个块全取:
	// 46.7 万条地址、33 MB、47 秒, 目标端点命中。
	// 作为对比, Wayback 抽样两分十二秒只换来 5.2 万条。
	ccMaxBlocks = 250

	// ccMaxBlocksTotal 是所有批次加起来最多下载几个块。
	//
	// 单期两百五十只是单期的底, 三期加起来还得有个总闸 ——
	// 否则遇到超大域名会连着下载一百多 MB。
	// 四百块约合 85 MB、两分钟, 跟 Wayback 一个量级, 而产出多得多。
	ccMaxBlocksTotal = 400

	// ccMaxListed 是最多把多少个块登记进候选名单。
	//
	// 这个数可以比 ccMaxBlocks 大得多, 因为登记只是读 cluster.idx 的几行,
	// 不下载任何块内容。名单齐全是均匀抽样的前提:
	// 名单本身就截断的话, 后面怎么抽都只抽得到前面那一段。
	ccMaxListed = 4000

	// ccProbeWindow 是二分时每次取多大一窗。
	//
	// cluster.idx 的行长在一百到三百字节之间 (SURT 键可以很长),
	// 四千字节保证窗内一定能截到完整的行。
	ccProbeWindow = 4096

	// ccScanWindow 是定位之后向前扫描收集块时每次取多大。
	ccScanWindow = 256 << 10
)

// ccBlock 是 cluster.idx 里的一条: 某个分片里的一段。
type ccBlock struct {
	Shard  string
	Offset int64
	Length int64
}

// ccCollectionRe 从目录页里认出抓取批次的名字。
var ccCollectionRe = regexp.MustCompile(`CC-MAIN-\d{4}-\d{2}`)

// ccCollections 列出可用的抓取批次, 最新的排在前面。
func ccCollections(ctx context.Context, c *http.Client) ([]string, error) {
	body, err := getTextRetry(ctx, c, ccDataBase+"/cc-index/collections/index.html")
	if err != nil {
		return nil, fmt.Errorf("fetch crawl list: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range ccCollectionRe.FindAllString(body, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CC-MAIN crawl recognized in the crawl list")
	}
	// 名字里带年份和周次, 倒序排就是最新的在前。
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

// ccRange 取回一段字节。
//
// 单独包一层是因为这里必须用 Range —— 直接 GET 会把 114 MB 的索引
// 整个拉下来, 那正是要避免的事。
func ccRange(ctx context.Context, c *http.Client, url string, from, to int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, to))
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, statusError{Code: resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, to-from+2))
}

// ccFileSize 问出一个文件有多大, 二分要用。
func ccFileSize(ctx context.Context, c *http.Client, url string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", browserUA)
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, statusError{Code: resp.StatusCode}
	}
	if resp.ContentLength <= 0 {
		return 0, fmt.Errorf("cannot get file size")
	}
	return resp.ContentLength, nil
}

// ccKeyOf 取出一行的 SURT 键。
//
// 行的样子: "<SURT键> <时间戳>\t<分片>\t<偏移>\t<长度>\t<块号>"
func ccKeyOf(line string) string {
	if i := strings.IndexByte(line, ' '); i > 0 {
		return line[:i]
	}
	return line
}

// ccSeek 在 cluster.idx 上二分, 返回一个不晚于 target 的字节位置。
//
// 返回的是"安全的起点"而不是精确位置: 调用方从这里向前顺序扫,
// 靠键比较自己找准。二分只负责把 114 MB 缩到几十 KB。
func ccSeek(ctx context.Context, c *http.Client, idxURL string, size int64, target string) (int64, error) {
	lo, hi := int64(0), size
	for lo+ccProbeWindow < hi {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		mid := (lo + hi) / 2
		buf, err := ccRange(ctx, c, idxURL, mid, mid+ccProbeWindow)
		if err != nil {
			return 0, err
		}
		// 跳到窗内第一个完整的行, 半截行的键是不可比的。
		nl := bytes.IndexByte(buf, '\n')
		if nl < 0 {
			hi = mid
			continue
		}
		rest := string(buf[nl+1:])
		line := rest
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line = rest[:i]
		}
		if ccKeyOf(line) < target {
			lo = mid
		} else {
			hi = mid
		}
	}
	// 往回退一窗, 保证目标那一行的前一行也在视野里。
	if lo > ccProbeWindow {
		lo -= ccProbeWindow
	} else {
		lo = 0
	}
	return lo, nil
}

// ccBlocksFor 找出覆盖某个 SURT 前缀的全部块。
//
// 一个域名在索引里是连续的一段 (SURT 把主机名倒过来写, 所以
// com,example) 和 com,example,blog) 挨在一起), 定位到起点之后顺序扫即可。
func ccBlocksFor(ctx context.Context, c *http.Client, coll, prefix string) ([]ccBlock, error) {
	idxURL := fmt.Sprintf("%s/cc-index/collections/%s/indexes/cluster.idx", ccDataBase, coll)
	size, err := ccFileSize(ctx, c, idxURL)
	if err != nil {
		return nil, err
	}
	pos, err := ccSeek(ctx, c, idxURL, size, prefix)
	if err != nil {
		return nil, err
	}

	var out []ccBlock
	carry := ""
	started := false
	for pos < size && len(out) < ccMaxListed {
		if ctx.Err() != nil {
			break
		}
		end := pos + ccScanWindow
		if end > size {
			end = size
		}
		buf, err := ccRange(ctx, c, idxURL, pos, end)
		if err != nil {
			if len(out) > 0 {
				break // 取到一部分就先用着
			}
			return nil, err
		}
		text := carry + string(buf)
		lines := strings.Split(text, "\n")
		// 最后一行可能被窗切断, 留到下一轮拼。
		carry = lines[len(lines)-1]
		lines = lines[:len(lines)-1]

		done := false
		for _, l := range lines {
			key := ccKeyOf(l)
			if key == "" {
				continue
			}
			if !strings.HasPrefix(key, prefix) {
				if started {
					done = true // 已经走过这一段了
					break
				}
				continue // 还没到
			}
			started = true
			if b, ok := parseCCBlock(l); ok {
				out = append(out, b)
				if len(out) >= ccMaxListed {
					done = true
					break
				}
			}
		}
		if done {
			break
		}
		pos = end
	}
	return out, nil
}

// parseCCBlock 解析 cluster.idx 的一行。
func parseCCBlock(line string) (ccBlock, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 4 {
		return ccBlock{}, false
	}
	off, err1 := strconv.ParseInt(parts[2], 10, 64)
	ln, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || ln <= 0 {
		return ccBlock{}, false
	}
	return ccBlock{Shard: parts[1], Offset: off, Length: ln}, true
}

// ccFetchBlock 取回一个块并解压出里面的地址。
//
// 每一段都是独立压缩的 gzip 成员, 所以 Range 取下来能直接解 ——
// 这正是这套索引能被随机访问的原因。
func ccFetchBlock(ctx context.Context, c *http.Client, coll string, b ccBlock, domain string) ([]string, error) {
	u := fmt.Sprintf("%s/cc-index/collections/%s/indexes/%s", ccDataBase, coll, b.Shard)
	blob, err := ccRange(ctx, c, u, b.Offset, b.Offset+b.Length-1)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return nil, fmt.Errorf("decompress: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxBodyBytes))
	if err != nil && !strings.Contains(err.Error(), "EOF") {
		return nil, err
	}

	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		// CDXJ 的样子: "<SURT键> <时间戳> {json}"
		i := strings.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line[i:]), &rec) != nil || rec.URL == "" {
			continue
		}
		// 再核一遍主机名。索引是按前缀取的, 相邻的域名可能混进来 ——
		// 比如查 example.com 时 example.com.cn 的记录就排在附近。
		h := hostOf(rec.URL)
		if h == "" || !sameSite(h, domain) {
			continue
		}
		out = append(out, rec.URL)
	}
	return out, nil
}

// ccSURTPrefix 把域名转成 SURT 前缀。
//
// example.com -> "com,example" 这个前缀同时盖住 com,example) 本身
// 和 com,example,www) 这类子域, 正好是我们要的范围。
func ccSURTPrefix(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(domain)), ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, ",")
}

// sampleBlocks 从候选块里均匀抽出最多 want 个。
//
// 这一步不能省, 而且代价是踩出来的。第一版直接取前六十个块,
// 实测 example.com 拿回六万条地址、看着很漂亮, 但
// blog.example.com/mapview/ForeignSingleMapView.do 一条都没有 ——
// 而手工二分到那一段时, 单独一个块里就有一千一百四十六条。
//
// 原因是索引按 SURT 键排序, 从头连着取六十个块只覆盖
// com,example,blog)/library 这一带, 排在后面的 /mapview 永远轮不到。
// 这正是 Wayback 当初 limit= 按字母序截断的同一个毛病,
// 换了个地方又犯了一次。
//
// 均匀铺开抽才能让各个目录都有机会进入视野。
func sampleBlocks(blocks []ccBlock, want int) []ccBlock {
	if want <= 0 || len(blocks) <= want {
		return blocks
	}
	out := make([]ccBlock, 0, want)
	for i := 0; i < want; i++ {
		// 乘法在前、除法在后, 保证末尾那几块也能取到,
		// 并且步长不会因为整数除法退化成 0。
		out = append(out, blocks[i*len(blocks)/want])
	}
	return out
}

// spreadCollections 在时间轴上铺开挑几期抓取, 而不是只取最近几期。
//
// 按年份挑, 不按下标步长挑。Common Crawl 的出版频率这些年变过
// (早年每年十几期, 近年四到六期), 固定步长回溯多少年是不确定的 ——
// 实测隔八期只回到一年多以前, 而目标数据在两年前那一期。
//
// 为什么要回溯: 实测同一个域名在各期里的抓取量差一个数量级,
// example.com 从 2024 年那期的 158 个块缩到最近一期的 17 个。
// 只看最近几期就只看到这个站点最近的、也是最小的那一面;
// 而老批次里那些已经下线、服务端却还能访问的接口, 恰恰是最容易出货的。
//
// 取法: 最新那一期, 外加往前每隔 yearGap 年各取该年最新的一期。
func spreadCollections(all []string, want, yearGap int) []string {
	if want <= 0 || len(all) == 0 {
		return nil
	}
	if len(all) <= want {
		return all
	}
	// all 已按名字倒序, 所以每一年第一次出现的就是那年最新的一期。
	newestOfYear := map[int]string{}
	var years []int
	for _, c := range all {
		y := ccYearOf(c)
		if y == 0 {
			continue
		}
		if _, ok := newestOfYear[y]; !ok {
			newestOfYear[y] = c
			years = append(years, y)
		}
	}
	if len(years) == 0 {
		return all[:want]
	}
	sort.Sort(sort.Reverse(sort.IntSlice(years)))

	out := []string{all[0]} // 最新一期总是要的
	for i := 1; i < want; i++ {
		target := years[0] - i*yearGap
		best := 0
		for _, y := range years {
			// 取不晚于目标年份的最近一年
			if y <= target && y > best {
				best = y
			}
		}
		if best == 0 {
			break
		}
		c := newestOfYear[best]
		if c != "" && !containsStr(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// ccYearOf 从批次名里取出年份, 形如 CC-MAIN-2026-39 -> 2026。
func ccYearOf(coll string) int {
	parts := strings.Split(coll, "-")
	if len(parts) < 3 {
		return 0
	}
	y, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0
	}
	return y
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
