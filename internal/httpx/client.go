// Package httpx 提供受限速、受预算约束、强制作用域的 HTTP 客户端。
// 所有对外流量都必须经过这里, 作用域检查在传输层再做一次, 属于纵深防御。
package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/r1s1226/rscan/internal/block"
	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// ErrBudgetExhausted 表示全局请求预算已用尽。
var ErrBudgetExhausted = errors.New("request budget exhausted")

// ErrOutOfScope 表示请求目标不在授权范围内。
var ErrOutOfScope = errors.New("target is out of the authorized scope")

const maxBodyBytes = 8 << 20 // 单个响应最多读 8MB, 防止被大文件拖死

// Response 是一次请求的结果快照。
type Response struct {
	Status      int
	Header      http.Header
	Body        []byte
	URL         string // 经过重定向后的最终 URL
	Elapsed     time.Duration
	ContentType string
	// Blocked 表示这次响应来自防护设备, 不是目标应用本身的输出。
	Blocked bool
	// RateLimited 表示目标在限速: HTTP 429, 或带 Retry-After 头的 503。
	//
	// 它与 Blocked 正交、互不影响: 又短又没标题的 429 照旧会被判成 Blocked, 同时 RateLimited 也为真。
	// 限速的响应里没有应用自己的输出, 所以"没有回显"之类的结论不能建立在它上面 ——
	// 调用方据此把相应的探测记成"无法判断", 而不是"没有回显 / 防护有效"。
	RateLimited bool
	// RetryAfter 是目标在 Retry-After 里要求等待的时间 (秒数或 HTTP 日期, 夹在 0..10 分钟; 缺失或写坏为 0)。
	// 只是信息: 客户端不会因此等待或重试。
	RetryAfter time.Duration
}

// IsHTML 判断响应是否值得做 HTML 解析与反射分析。
func (r *Response) IsHTML() bool {
	ct := strings.ToLower(r.ContentType)
	return strings.Contains(ct, "html") || strings.Contains(ct, "xml") || ct == ""
}

// Text 以字符串形式返回响应体。
func (r *Response) Text() string { return string(r.Body) }

// Client 是带限速与预算控制的 HTTP 客户端。
type Client struct {
	cfg     *config.Config
	http    *http.Client
	limiter *rate.Limiter
	// gate 限制同时在途的请求数。
	//
	// 抓取和侦察可以并行跑, 两边各自还有自己的工作协程池; 没有这道全局闸门的话,
	// 目标侧看到的并发就是两个阶段之和, 等于用户设的 --concurrency 被悄悄翻倍。
	// 放在这里而不是各阶段内部, 是因为"对目标的压力"本来就该按客户端算,
	// 而不是按调用方有几个。
	gate     chan struct{}
	sent     atomic.Int64
	budget   int64
	failures atomic.Int64
	blocked  atomic.Int64
	// rate 是逐主机的限速只读计数, 见 ratelimit.go。
	rate rateCounters
	// dead 记着已被确认"域名不存在"的主机名, 见 deadhost.go。
	dead deadHosts
	// answered 是应答过的主机, authoritative 是扫描目标自己的主机:
	// 两者都永远不进 dead 名单, 见 markDeadIfConfirmed。
	// authoritative 在 New 之后还会被 MarkAuthoritative 追加 (通配符扫描探活出来的主机)。
	answered      hostSet
	authoritative hostSet
	// sleep 是重试之间退避等待的替身, 仅供测试注入; 为空则真等, 见 backoffWait。
	sleep func(ctx context.Context, d time.Duration) error
}

// New 构造客户端。
func New(cfg *config.Config) *Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// 内网测试环境普遍使用自签证书, 这里放行。
		// 扫描器只做检测不传敏感数据, 且目标限定在授权资产内。
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	c := &Client{cfg: cfg, budget: int64(cfg.MaxRequests)}
	c.authoritative.limit = maxAuthoritativeHosts
	c.markTargets(cfg.Targets)
	c.MarkAuthoritative(cfg.SeedURLs...)
	if n := cfg.Concurrency; n > 0 {
		c.gate = make(chan struct{}, n)
	}
	if cfg.RateLimit > 0 {
		burst := int(cfg.RateLimit)
		if burst < 1 {
			burst = 1
		}
		c.limiter = rate.NewLimiter(rate.Limit(cfg.RateLimit), burst)
	}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 8 {
				return errors.New("too many redirects")
			}
			// 重定向目标同样要在作用域内, 防止被 302 带出授权范围
			if !cfg.InScope(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return c
}

// Sent 返回已发出的请求数。
func (c *Client) Sent() int64 { return c.sent.Load() }

// Failures 返回累计失败次数。
func (c *Client) Failures() int64 { return c.failures.Load() }

// Blocked 返回被目标防护设备拦截的响应数。
//
// 这个数字必须暴露出去。被拦之后扫描器什么也发现不了, 如果报告里只写
// "未发现漏洞"而不提被拦了多少次, 这份报告就是在给人虚假的安全感。
func (c *Client) Blocked() int64 { return c.blocked.Load() }

// Remaining 返回剩余请求预算。
func (c *Client) Remaining() int64 {
	if c.budget <= 0 {
		return 1 << 30
	}
	if r := c.budget - c.sent.Load(); r > 0 {
		return r
	}
	return 0
}

// Do 执行一个 model.Request, 内部处理限速、预算、重试。
func (c *Client) Do(ctx context.Context, r *model.Request) (*Response, error) {
	if !c.cfg.InScope(r.URL) {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, r.URL)
	}
	if c.budget > 0 && c.sent.Load() >= c.budget {
		return nil, ErrBudgetExhausted
	}
	// 域名此前已确认不存在 (见 deadhost.go): 大多数请求不发任何流量、一次尝试就失败;
	// 每隔 deadHostProbeGap 有一个请求当探针 (probe 为真), 它的第一次尝试决定这条记忆的去留。
	deadHost, probe, err := c.admitDeadHost(r.URL)
	if err != nil {
		return nil, err
	}

	var lastErr error
	allNoSuchHost := true // 每一次尝试都是干净的 NXDOMAIN 才算"确认"
	deadName := ""
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if attempt > 0 {
			// 指数退避, 上限 2s, 避免把目标打挂
			backoff := time.Duration(1<<uint(attempt-1)) * 200 * time.Millisecond
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
			if err := c.backoffWait(ctx, backoff); err != nil {
				return nil, err
			}
		}

		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}
		if err := c.spend(); err != nil {
			return nil, err
		}

		resp, err := c.doGated(ctx, r)
		if err == nil {
			// 主机的"应答过"已在 once 里记下 (在忘记忆之前: 反过来的话, 中间的空档里别的请求
			// 正好三次都撞上 NXDOMAIN 时会把它重新记成死域名)
			if probe {
				c.dead.remove(deadHost) // 探针拿到了应答: 这个域名活着, 忘掉那条记忆
			}
			return resp, nil
		}
		lastErr = err
		// 上下文取消不重试
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		c.failures.Add(1)
		// 域名不存在 (DNS 答复 NXDOMAIN) 也照旧重试: 假 NXDOMAIN 并不罕见 (网络抖动、VPN 掉线),
		// 退避重试之间的这点时间正好能把它们吸收掉。三次都是 NXDOMAIN 才算确认, 见 markDeadIfConfirmed。
		name, isNX := noSuchHost(err)
		if isNX {
			deadName = name
		} else {
			allNoSuchHost = false
		}
		if probe {
			// 探针的第一次尝试出了结果。仍是同一个主机名的干净 NXDOMAIN: 记忆续期, 不再重试
			// (记忆本来就是三次确认出来的, 这里省掉退避的等待正是提速所在)。
			// 其余任何结果 (别的错误、DNS 名字对不上——比如跳转到了另一个死域名) 都不能证明它还是死的:
			// 忘掉记忆, 这个请求接着走完剩下的重试, 跟没有记忆时一样。
			probe = false
			if isNX && name == deadHost {
				c.dead.confirm(deadHost)
				return nil, err
			}
			c.dead.remove(deadHost)
		}
	}
	if allNoSuchHost && deadName != "" {
		c.markDeadIfConfirmed(deadName)
	} else if c.dead.sn.Load() > 0 {
		// 这个请求的结果不是"每次尝试都是干净的 NXDOMAIN" (拒绝连接、超时、DNS 出了别的错、或压根没给出名字):
		// 连续确认的证据断了, 嫌疑记录作废, 下一次确认重新计宽限期 (见 deadHostGrace)。
		// 只在确有嫌疑记录时才解析 URL, 常规扫描 (没有嫌疑记录) 不为此多花任何东西。
		//
		// DNS 超时、临时性 DNS 故障也算"证据断了", 这是有意为之 (R5G, 评审 R5F 证明过反例):
		// 曾试过把它们当成中性 (既不确认也不作废), 结果是"解析器丢包 + 持续数秒的假 NXDOMAIN 中断"
		// 在闭环排空下比 BASE、也比改动之前丢掉更多排队的请求 (中断 >= 约 3.2 秒时, 嫌疑被中断里夹着的干净
		// NXDOMAIN 串成一串、跨过宽限期而记上, 队列在微秒内被排空; 评审的 36 行网格里有 24 行低于 BASE)。
		// 真死主机和"丢包的解析器上的假中断"在中断结束之前长得一模一样, 局部信号分不开, 所以宁可不记。
		// 代价是明说的: 死主机躲在丢包的解析器后面时记不上, 每个请求照旧付满三次尝试, 花费等于改动之前
		// (不会更差), 拿不到提速 -- 这与加宽限期之后的 base_v8 一样, 但比还没有宽限期、一次确认就记上的
		// 已部署版本慢 (见 deadhost_lossy_test.go)。
		c.dead.forgetSuspect(requestHost(r.URL))
		c.dead.forgetSuspect(deadName)
	}
	return nil, lastErr
}

// backoffWait 等过重试之间的退避时间; 上下文先取消就返回它的错误。
//
// 测试可以注入 c.sleep, 让"时间"确定地流逝 (闭环排空的夹具要跑几百个请求、几秒的中断, 真等既慢又受机器负载影响)。
func (c *Client) backoffWait(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// spend 占一个预算单位; 预算已用尽时返回 ErrBudgetExhausted。
//
// 用比较并交换而不是"先加一再比较": 后者在预算用尽的那一刻, 每个并发的调用方都先把计数加上去、
// 再被拒绝, Sent() 于是超出预算最多"并发数"那么多 (评审实测预算 200、八个协程时报告 208~212,
// 真实的传输调用数始终正好是 200)。放行的集合不变 (恰好前 budget 个调用放行, 其余被拒),
// 只是被拒绝的调用不再留下计数, 报告里的"已发请求数"不会超过预算。
func (c *Client) spend() error {
	if c.budget > 0 {
		for {
			cur := c.sent.Load()
			if cur >= c.budget {
				return ErrBudgetExhausted
			}
			if c.sent.CompareAndSwap(cur, cur+1) {
				return nil
			}
		}
	}
	c.sent.Add(1)
	return nil
}

func (c *Client) once(ctx context.Context, r *model.Request) (*Response, error) {
	body, contentType, err := buildBody(r)
	if err != nil {
		return nil, err
	}

	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	targetURL := r.URL
	// 无请求体的请求, 把 Params 编码进查询串
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		targetURL, err = MergeQuery(r.URL, r.Params)
		if err != nil {
			return nil, err
		}
	}

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, rdr)
	if err != nil {
		return nil, err
	}
	if r.Headers != nil {
		req.Header = r.Headers.Clone()
	}
	c.cfg.ApplyAuth(req.Header)
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
	// 要求服务端不要返回缓存, 否则注入的 payload 可能读到旧响应
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")

	start := time.Now()
	// 每次请求换一份临时拷贝: 仍共用同一个 Transport (连接池不变), 只是让跳转链内
	// 能带上服务端沿途下发的 cookie。cookie 罐随这次请求一起丢, 见 withChainCookies。
	hc := *c.http
	if next := hc.CheckRedirect; next != nil {
		hc.CheckRedirect = withChainCookies(next)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// 拿到了 HTTP 响应就是应答过 (见 deadhost.go)。在这里记, 是因为 NewRequest 已经把 URL 解析好了,
	// 不必为记这一笔再解析一遍 (以前每个成功的 Do 都多一次 url.Parse 和 5 次分配)。
	c.noteAnswered(req.URL.Hostname())

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	out := &Response{
		Status:      resp.StatusCode,
		Header:      resp.Header,
		Body:        data,
		URL:         resp.Request.URL.String(),
		Elapsed:     time.Since(start),
		ContentType: resp.Header.Get("Content-Type"),
	}
	if block.LooksHTTP(out.Status, out.Text()) {
		out.Blocked = true
		c.blocked.Add(1)
	}
	// 限速只做标记和计数 (见 ratelimit.go), 不改变上面的 Blocked 判定, 也不影响任何请求。
	// 按落点主机计 (跳转之后真正答复的那一个), 与是谁在限速一致。
	out.RateLimited = block.RateLimited(out.Status, out.Header)
	if out.RateLimited {
		out.RetryAfter = block.RetryAfter(out.Header, time.Now())
	}
	c.rate.note(strings.ToLower(resp.Request.URL.Hostname()), out.RateLimited, out.RetryAfter)
	return out, nil
}

// buildBody 按 BodyKind 序列化请求体, 返回体字节与 Content-Type。
func buildBody(r *model.Request) ([]byte, string, error) {
	switch r.BodyKind {
	case model.BodyNone:
		return nil, "", nil
	case model.BodyForm:
		v := url.Values{}
		for k, vals := range r.Params {
			for _, s := range vals {
				v.Add(k, s)
			}
		}
		return []byte(v.Encode()), "application/x-www-form-urlencoded", nil
	case model.BodyJSON:
		// JSONBody 已是完整 JSON 文本, 由注入层直接改写。
		// 注入特殊字符后可能不再是合法 JSON, 这本身就是有价值的测试信号, 照发不误。
		return []byte(r.JSONBody), "application/json", nil
	case model.BodyMultipart:
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, vals := range r.Params {
			for _, s := range vals {
				if err := w.WriteField(k, s); err != nil {
					return nil, "", err
				}
			}
		}
		if err := w.Close(); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), w.FormDataContentType(), nil
	case model.BodyRaw:
		return r.RawBody, "application/octet-stream", nil
	}
	return nil, "", fmt.Errorf("unknown request body kind: %s", r.BodyKind)
}

// MergeQuery 把参数表合并进 URL 查询串, 覆盖同名参数。
func MergeQuery(raw string, params map[string][]string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, vals := range params {
		q.Del(k)
		for _, s := range vals {
			q.Add(k, s)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CURL 生成可直接粘贴复现的 curl 命令, 报告里给研发同学复现漏洞用。
func CURL(r *model.Request, cfg *config.Config) string {
	var b strings.Builder
	b.WriteString("curl -i -sk")
	if r.Method != "" && r.Method != http.MethodGet {
		fmt.Fprintf(&b, " -X %s", r.Method)
	}
	targetURL := r.URL
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		if m, err := MergeQuery(r.URL, r.Params); err == nil {
			targetURL = m
		}
	}
	hdr := http.Header{}
	if r.Headers != nil {
		hdr = r.Headers.Clone()
	}
	if cfg != nil {
		cfg.ApplyAuth(hdr)
	}
	for k, vals := range hdr {
		for _, v := range vals {
			fmt.Fprintf(&b, " -H %s", shellQuote(k+": "+v))
		}
	}
	switch r.BodyKind {
	case model.BodyForm:
		v := url.Values{}
		for k, vals := range r.Params {
			for _, s := range vals {
				v.Add(k, s)
			}
		}
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(v.Encode()))
	case model.BodyJSON:
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(r.JSONBody))
	case model.BodyMultipart:
		for k, vals := range r.Params {
			for _, s := range vals {
				fmt.Fprintf(&b, " -F %s", shellQuote(k+"="+s))
			}
		}
	}
	fmt.Fprintf(&b, " %s", shellQuote(targetURL))
	return b.String()
}

// shellQuote 用单引号包裹字符串, 内部单引号按 POSIX 规则转义。
func shellQuote(s string) string {
	q := "\x27"
	esc := "\x27\x5c\x27\x27" // 即 '\''
	return q + strings.ReplaceAll(s, q, esc) + q
}

// doGated 在全局在途上限内执行一次请求。
//
// 闸门只圈住真正发请求的那一段, 不包含重试之间的退避等待 ——
// 退避时连接已经释放, 占着槽位只会平白压低整体吞吐。
func (c *Client) doGated(ctx context.Context, r *model.Request) (*Response, error) {
	if c.gate == nil {
		return c.once(ctx, r)
	}
	select {
	case c.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-c.gate }()
	return c.once(ctx, r)
}
