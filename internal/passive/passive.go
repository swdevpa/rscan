// Package passive 从历史归档与被动情报源收集目标的已知 URL 和子域。
//
// 这些地址是真实被访问过、被归档下来的, 不是猜出来的。价值在两处:
// 一是归档里常有已经下线、但服务端其实还能访问的老接口;
// 二是每条历史 URL 都带着真实的参数名, 而参数名恰恰是主动爬虫最难拿全的东西。
//
// 全程不向目标发一个请求, 目标侧完全无感。
package passive

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Source 是一个被动情报源。
type Source interface {
	Name() string
	// Fetch 返回该源掌握的地址。域名为裸域, 不带协议。
	Fetch(ctx context.Context, client *http.Client, domain string) ([]string, error)
}

// Result 是一次收集的结果。
type Result struct {
	URLs       []string          // 收集到的地址
	Subdomains []string          // 收集到的子域
	PerSource  map[string]int    // 每个源各贡献了多少条
	Errors     map[string]string // 失败的源及原因
	// URL 与 Sub 分别记录两类源的查询成败。
	//
	// 这两个计数存在的唯一理由, 是让调用方能分清两件完全不同的事:
	// "归档里确实没有这个站" 和 "我们一个源都没连上"。
	// 原来 Errors 是写了没人看的, 于是四个源全部超时的时候,
	// 用户看到的提示是"该域名在各大归档里没有留下足迹" ——
	// 一句完全错误、而且会让人就此收手的话。
	//
	// 这正是 Wayback 内部那个"全页失败返回空切片"的老毛病,
	// 只不过换到了源与源之间这一层。
	URL SourceTally
	Sub SourceTally
}

// SourceTally 是一类情报源的查询成败统计。
type SourceTally struct {
	Tried  int               // 查了几个源
	Failed int               // 其中几个失败了
	Why    map[string]string // 失败的源各自的原因
}

// AllFailed 表示这类源全军覆没: 查了, 而且没有一个成功。
//
// 一个源都没查 (Tried 为零) 不算全军覆没 —— 那是"没开这个功能",
// 跟"查了但都连不上"是两回事, 提示语也该不一样。
func (t SourceTally) AllFailed() bool { return t.Tried > 0 && t.Failed == t.Tried }

// Degraded 表示成功了一部分, 但有源掉队, 覆盖面是打过折的。
func (t SourceTally) Degraded() bool { return t.Failed > 0 && t.Failed < t.Tried }

// Reasons 按源名排序返回失败原因, 便于稳定输出。
func (t SourceTally) Reasons() []string {
	names := make([]string, 0, len(t.Why))
	for n := range t.Why {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, n+": "+t.Why[n])
	}
	return out
}

// Collector 负责并发查询各个源并汇总结果。
type Collector struct {
	client     *http.Client
	Log        func(format string, args ...any)
	URLSources []Source
	SubSources []Source
}

// browserUA 是查第三方情报源时用的标识。
//
// 用普通浏览器标识, 不是客气 —— 部分归档服务会拒绝空 UA 或明显的脚本 UA。
const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// maxBodyBytes 限制单个源的响应体积。
// Wayback 对大站点能返回几百 MB, 不设上限会直接把内存吃光。
const maxBodyBytes = 64 << 20

// New 构造收集器。
//
// 这里刻意不用扫描器那个受作用域约束的客户端: 归档服务是第三方主机,
// 本来就不在授权扫描范围内, 走那条路会被作用域闸门拦掉。
// 两者的职责必须分开 —— 一个是"对目标发起请求", 一个是"向第三方查资料"。
func New() *Collector {
	return &Collector{
		client: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
				TLSHandshakeTimeout: 15 * time.Second,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				MaxIdleConnsPerHost: 4,
			},
		},
		Log:        func(string, ...any) {},
		URLSources: DefaultURLSources(),
		SubSources: DefaultSubdomainSources(),
	}
}

// Client 暴露内部的 HTTP 客户端, 供逐主机查询复用。
//
// 复用是要紧的: 这个客户端是专门为查第三方情报源配的 (超时更长、
// 不受扫描作用域约束)。用扫描器那个客户端去查归档会被作用域闸门直接拦掉。
func (c *Collector) Client() *http.Client { return c.client }

// Collect 并发查询全部源。includeSubdomains 决定是否同时收集子域。
// Query 描述一次被动情报查询的范围。
//
// 地址源和子域源必须用不同的范围。归档接口都有返回条数上限, 而且是按 URL 排序
// 截断的: 拿注册域去查, 配额会被访问量最大的那个兄弟子域吃光, 剩下的又全部
// 会被作用域挡掉。实测扫 dg.example.net 时按 example.net 查, 60000 条返回里
// 属于目标主机的是 0 条 —— 全被 bbs.example.net 占满了。
// 子域源则相反, 必须查注册域, 否则一个兄弟子域都发现不了。
type Query struct {
	// URLScope 查历史地址时用的范围, 取扫描作用域覆盖到的最宽主机后缀。
	URLScope string
	// Domain 查子域时用的注册域。
	Domain string
	// Subdomains 为 true 时才查子域源。
	Subdomains bool
}

func (c *Collector) Collect(ctx context.Context, q Query) Result {
	res := Result{
		PerSource: map[string]int{},
		Errors:    map[string]string{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup

	run := func(s Source, scope string, into *[]string, tally *SourceTally) {
		defer wg.Done()
		start := time.Now()
		got, err := s.Fetch(ctx, c.client, scope)

		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			res.Errors[s.Name()] = err.Error()
			tally.Failed++
			if tally.Why == nil {
				tally.Why = map[string]string{}
			}
			tally.Why[s.Name()] = err.Error()
			c.Log("  %-14s failed: %v", s.Name(), err)
			return
		}
		res.PerSource[s.Name()] = len(got)
		*into = append(*into, got...)
		c.Log("  %-14s %d results in %s", s.Name(), len(got), time.Since(start).Round(time.Millisecond))
	}

	res.URL.Tried = len(c.URLSources)
	for _, s := range c.URLSources {
		wg.Add(1)
		go run(s, q.URLScope, &res.URLs, &res.URL)
	}
	if q.Subdomains {
		res.Sub.Tried = len(c.SubSources)
		for _, s := range c.SubSources {
			wg.Add(1)
			go run(s, q.Domain, &res.Subdomains, &res.Sub)
		}
	}
	wg.Wait()

	res.URLs = dedupe(res.URLs)
	res.Subdomains = dedupe(res.Subdomains)
	return res
}

// statusError 带上状态码, 让调用方能分清"这次不行"和"别再试了"。
type statusError struct{ Code int }

func (e statusError) Error() string { return fmt.Sprintf("status code %d", e.Code) }

// Transient 判断这个状态码值不值得再试一次。
//
// 429 和 503 是归档服务限流时给的, 它们说的是"现在太挤", 不是"你不该来"。
// 实测把并发从四提到八, 整个 Wayback 源就被 503 掐断, 一条都没拿到 ——
// 这种失败等一等就能好, 而放弃的代价是整个历史地址源归零。
// 4xx 里的其余状态是请求本身的问题, 重试只是白费。
func (e statusError) Transient() bool {
	return e.Code == 429 || e.Code == 503 || e.Code == 502 || e.Code == 504
}

// retryDelays 是重试前的等待时长。递增而不是等间隔:
// 限流通常要几秒才松开, 第一次失败就等很久没必要, 一直等同样的短间隔又没用。
var retryDelays = []time.Duration{2 * time.Second, 6 * time.Second, 15 * time.Second}

// getTextRetry 在遇到限流类错误时退避重试。
//
// 只对限流重试, 并且次数有限。归档服务是别人的免费资源, 被拒之后还猛敲
// 既不礼貌也会换来更长的封禁。
func getTextRetry(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		body, err := getText(ctx, client, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err

		var se statusError
		if !errors.As(err, &se) || !se.Transient() || attempt >= len(retryDelays) {
			return "", lastErr
		}
		select {
		case <-ctx.Done():
			return "", lastErr
		case <-time.After(retryDelays[attempt]):
		}
	}
}

// getText 发起一次 GET 并读回文本, 带体积上限。
func getText(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	// 用普通浏览器标识。部分归档服务会拒绝空 UA 或明显的脚本 UA。
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", statusError{Code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && !strings.Contains(err.Error(), "EOF") {
		return "", err
	}
	return string(b), nil
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// IsPublicDomain 判断一个目标是否是公网域名。
//
// 内网资产不应该被送去查归档: 那些服务查不到任何东西, 而"我们正在扫这个域名"
// 这件事本身反倒泄露给了第三方。企业内网域名尤其敏感。
func IsPublicDomain(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return false // 纯 IP 查归档没有意义
	}
	if !strings.Contains(host, ".") {
		return false // 单段主机名, 一定是内网
	}
	for _, suffix := range []string{
		".local", ".internal", ".intranet", ".lan", ".corp", ".home",
		".test", ".example", ".invalid", ".localhost",
	} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// RegistrableDomain 从主机名取出可注册域, 例如 a.b.example.com 得到 example.com。
//
// 归档服务按域名组织数据, 用完整主机名去查会漏掉同一站点的其他子域。
func RegistrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	// 处理 co.uk、com.au 这类两段式后缀
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.cn": true, "net.cn": true, "org.cn": true,
		"co.jp": true, "co.kr": true, "co.in": true, "com.tw": true,
	}
	last2 := strings.Join(parts[len(parts)-2:], ".")
	if twoLevel[last2] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

// hostOf 取出 URL 的主机名。
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
