// Package verify 用无头浏览器确认 payload 是否真的执行。
//
// 响应体里出现 payload 只能算线索, 不等于漏洞: 前端框架可能二次转义,
// CSP 可能拦截执行, payload 也可能落在实际不会渲染的位置。
// 真正让一条记录站得住脚的证据, 是浏览器里那段脚本确实跑起来了。
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// Hit 是浏览器中捕获到的一次事件。
type Hit struct {
	Kind  string `json:"kind"`  // exec:alert 或 sink:innerHTML 这类
	Value string `json:"value"` // 传入的实际内容
}

// IsExec 表示这是一次脚本执行, 而非仅仅数据流到了危险位置。
func (h Hit) IsExec() bool { return strings.HasPrefix(h.Kind, "exec:") }

// SinkName 返回 sink 名称, 非 sink 事件返回空串。
func (h Hit) SinkName() string {
	if strings.HasPrefix(h.Kind, "sink:") {
		return strings.TrimPrefix(h.Kind, "sink:")
	}
	return ""
}

// Browser 是一个受控的无头浏览器实例。
//
// 对外是一个浏览器, 里面按"代"管理进程 (见 browsergen.go): 跑得太久会换一个新的,
// 磁盘缓存和内存因此有封顶, 而不是随扫描时长一直涨。
type Browser struct {
	cfg  *config.Config
	pool *genPool
	sem  chan struct{} // 同时打开的标签页数量上限

	// lanes 限制带后台标记的访问 (并行 DOM) 同时占用的标签页数, 默认不限制, 见 background.go。
	lanes laneGate
	// prio 管并行 DOM 重叠期间的浏览器调度优先级, 见 lowprio_*.go。
	prio prioCtl

	// Log 接收浏览器回收这类过程信息, 为空则不输出。
	Log func(format string, args ...any)

	mu     sync.Mutex
	closed bool
}

// 浏览器缓存上限。
//
// Chrome 默认的磁盘缓存是动态大小, 实测单个扫描一个小时能涨 0.2 GB。
// 取 256 MB 与实测的常见用量相当 (两小时后 Default\Cache 约 227 MB), 所以正常规模的扫描
// 行为不变, 只是长时间运行时不再无限涨。
const (
	browserDiskCacheBytes  = 256 << 20
	browserMediaCacheBytes = 64 << 20
)

// extraBrowserFlags 是在 chromedp 默认选项之上额外给浏览器的参数。
// 单独成函数是为了能被测试钉住: 用户目录放在我们自己建的目录里, 才量得出它有多大。
func extraBrowserFlags(userDataDir string) map[string]any {
	return map[string]any{
		"user-data-dir":    userDataDir,
		"disk-cache-size":  strconv.Itoa(browserDiskCacheBytes),
		"media-cache-size": strconv.Itoa(browserMediaCacheBytes),
	}
}

// startGen 启动一代浏览器。
func startGen(ctx context.Context, cfg *config.Config) (*gen, error) {
	// 临时用户目录自己建, 名字沿用 chromedp 的前缀, 这样清扫逻辑 (sweep.go) 对新旧目录一视同仁。
	dir, err := os.MkdirTemp("", profilePrefix)
	if err != nil {
		return nil, fmt.Errorf("headless browser failed to start: %w", err)
	}

	opts := append([]chromedp.ExecAllocatorOption{},
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.Headless,
		chromedp.DisableGPU,
		chromedp.NoSandbox,
		// 扫描目标多为内网自签证书的测试环境
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-translate", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("hide-scrollbars", true),
		// 禁止弹出真实对话框, 钩子脚本已经接管了这些调用
		chromedp.Flag("disable-popup-blocking", false),
	)
	for name, value := range extraBrowserFlags(dir) {
		opts = append(opts, chromedp.Flag(name, value))
	}
	if cfg.BrowserPath != "" {
		opts = append(opts, chromedp.ExecPath(cfg.BrowserPath))
	}
	if cfg.UserAgent != "" {
		opts = append(opts, chromedp.UserAgent(cfg.UserAgent))
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	baseCtx, baseCancel := chromedp.NewContext(allocCtx)

	// 先跑一次空操作, 确认浏览器真的能起来。
	// 失败要立刻报出来, 不然后面每个验证请求都会超时, 整轮扫描被拖垮。
	//
	// 这里必须直接用 baseCtx, 不能套一层 WithTimeout。chromedp 会把浏览器进程的
	// 生命周期绑定到"第一次 Run 所用的那个 context"上, 如果传进去的是个短命的
	// 超时 context, 探测一结束浏览器进程就被杀掉了, 后续每次验证都会拿到
	// context canceled。超时改用 select 在外面控制。
	startErr := make(chan error, 1)
	go func() { startErr <- chromedp.Run(baseCtx) }()

	select {
	case err = <-startErr:
	case <-time.After(45 * time.Second):
		err = errors.New("startup timed out")
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		baseCancel()
		allocCancel()
		removeDirRetry(dir) // 同步删 (最多约 2 秒): 这条路径要保证返回之后不留东西
		return nil, fmt.Errorf("headless browser failed to start: %w", err)
	}

	pid := 0
	if c := chromedp.FromContext(baseCtx); c != nil && c.Browser != nil {
		if p := c.Browser.Process(); p != nil {
			pid = p.Pid
		}
	}
	if pid > 0 {
		// 让浏览器进程树随本进程一起死。失败只是少了这层兜底, 不影响扫描。
		_ = bindToKillJob(pid)
	}

	g := &gen{baseCtx: baseCtx, born: time.Now(), dir: dir, pid: pid}
	g.kill = func() {
		baseCancel()
		allocCancel()
	}
	g.cleanup = func() {
		// 进程退出之前删用户目录, 文件还被占着 (Windows) 删不掉。g.kill 里取消上下文时
		// chromedp 已经等过主进程退出了, 这里只是兜底等子进程收尾, 不用等太久。
		waitProcessExit(pid, 2*time.Second)
		removeDirRetry(dir)
	}
	return g, nil
}

// NewBrowser 启动无头浏览器。调用方负责 Close。
func NewBrowser(ctx context.Context, cfg *config.Config) (*Browser, error) {
	// 先把以前被强行结束的扫描留下的临时用户目录清掉 (只清没有浏览器占用的)。
	// 放在后台: 积压很多时清一轮要十几秒, 不能拦着扫描启动。刚建的目录有两分钟的保护期,
	// 所以和下面新起的浏览器不会打架。
	go SweepStaleProfiles()

	first, err := startGen(ctx, cfg)
	if err != nil {
		return nil, err
	}

	pool := cfg.BrowserPool
	if pool < 1 {
		pool = 1
	}
	b := &Browser{
		cfg: cfg,
		sem: make(chan struct{}, pool),
	}
	b.pool = newGenPool(ctx, first, func(c context.Context) (*gen, error) { return startGen(c, cfg) })
	b.pool.sizeOf = func(g *gen) int64 { return dirSize(g.dir) }
	b.pool.onNewGen = func(g *gen) { b.prio.onNewGen(g.pid) }
	b.pool.logf = func(format string, args ...any) {
		if b.Log != nil {
			b.Log(format, args...)
		}
	}
	return b, nil
}

// Close 关闭浏览器。
func (b *Browser) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	b.pool.close()
	b.prio.close()
}

// settleDelay 是页面加载后等待异步脚本执行的时间。
//
// 太短会漏掉 setTimeout 里触发的 payload、以及 postMessage 这类
// 需要等监听器装好再投递的数据流; 太长会拖垮整轮扫描。
const settleDelay = 900 * time.Millisecond

// pageState 是从页面里一次性读回的状态快照。
type pageState struct {
	Hits  []Hit  `json:"hits"`
	Title string `json:"title"`
	Len   int    `json:"len"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	// Framework 是检测到的前端模板框架, 为空表示没有。
	Framework string `json:"framework"`
	// Eval 是页面里出现的模板求值结果, 用于判断客户端模板注入。
	Eval bool `json:"eval"`
	// Polluted 表示 Object.prototype 上出现了我们的标记。
	//
	// 原型链污染本身不是 XSS, 而是一个原语: 一旦能往 Object.prototype
	// 上写东西, 后面任何读可选参数的代码都可能被带偏 ——
	// 库的 option 合并、模板引擎的默认值、脚本 src 的拼接都属于这一类。
	// 赏金平台对这条单独定级, 值得独立报出来。
	Polluted bool `json:"polluted"`
	// PollutedBy 是实际写入 Object.prototype 的那个脚本地址。
	//
	// 光报"被污染了"价值有限, 使用者还得自己去一兆的打包产物里找污染点。
	// 钩子在标记名上装了 setter, 写入时把调用栈记下来, 这里取的是
	// 栈里第一个属于页面自己的帧。实测 post.ch 上直接指到
	// www.post.ch/api/headerjs —— 一个共用脚本, 三百多个页面同一个根因。
	PollutedBy string `json:"pollutedBy"`
	// Libs 是页面实际加载的前端库及其版本。
	//
	// 版本必须从运行期取, 不能只看脚本文件名。文件名可以是
	// jquery.min.js、vendor.bundle.js, 甚至和实际版本对不上;
	// 而 jQuery.fn.jquery 这类属性是库自己写的, 一定准。
	Libs []LibVersion `json:"libs"`
}

// LibVersion 是页面上一个前端库的名字与版本。
type LibVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// pageStateJS 同时取回捕获到的事件和页面自身状态。
// 合成一次求值而不是分三次, 省掉两轮往返。
const pageStateJS = `(function () {
  var b = document.body;
  var fw = "";
  try {
    // 客户端模板框架会把 {{...}} 当成表达式求值。
    // 认出框架才谈得上测模板注入 —— 没有框架的页面, {{7*7}} 就只是七个字符。
    if (window.angular) { fw = "AngularJS"; }
    else if (window.Vue || document.querySelector("[v-cloak],[v-if],[v-for],[data-v-app]")) { fw = "Vue"; }
    else if (document.querySelector("[ng-app],[ng-controller],[ng-bind],[data-ng-app]")) { fw = "AngularJS"; }
    else if (window.Alpine || document.querySelector("[x-data]")) { fw = "Alpine"; }
  } catch (e) {}

  // 前端库的版本。
  //
  // 认出"用了 jQuery"没什么用, 认出"用的是 3.2.1"才有用 ——
  // 已知的可利用构造都是绑在具体版本区间上的。这些属性是库自己写的,
  // 比从脚本文件名猜可靠得多: 文件名可以叫 vendor.bundle.js, 也可以
  // 和实际版本对不上。
  // 原型链有没有被污染。
  //
  // 读的是一个普通空对象: 属性不在它自己身上, 能读到就只能是
  // 从 Object.prototype 继承来的, 那就是污染成立的证据。
  var polluted = false;
  try { polluted = ({})["__rscanPP__"] !== undefined; } catch (e) {}

  // 从调用栈里挑出污染源。
  //
  // 栈顶那几帧是钩子自己的 setter, 要跳过; 往下第一个带 http 地址的帧
  // 才是页面的代码。实测 post.ch 上这一步直接定位到
  // www.post.ch/api/headerjs 这个共用头部脚本 —— 一个库, 三百多个页面,
  // 报出根因和只报"被污染了"是两种东西。
  var pollutedBy = "";
  try {
    var frames = String(window.__rscanPPStack || "").split(String.fromCharCode(10));
    for (var fi = 0; fi < frames.length; fi++) {
      var fr = frames[fi];
      if (fr.indexOf("http") < 0) { continue; }
      if (fr.indexOf("<anonymous>") >= 0) { continue; }
      var m = fr.match(/(https?:[^ )]+)/);
      if (m) { pollutedBy = m[1]; break; }
    }
  } catch (e) {}

  var libs = [];
  function lib(n, v) { try { if (v) { libs.push({ name: n, version: String(v) }); } } catch (e) {} }
  try {
    var jq = window.jQuery || window.$;
    if (jq && jq.fn && jq.fn.jquery) { lib("jQuery", jq.fn.jquery); }
    if (window.angular && window.angular.version) { lib("AngularJS", window.angular.version.full); }
    if (window.Vue && window.Vue.version) { lib("Vue", window.Vue.version); }
    if (window.React && window.React.version) { lib("React", window.React.version); }
    if (window.DOMPurify && window.DOMPurify.version) { lib("DOMPurify", window.DOMPurify.version); }
    if (window._ && window._.VERSION) { lib("Underscore", window._.VERSION); }
    if (window.Handlebars && window.Handlebars.VERSION) { lib("Handlebars", window.Handlebars.VERSION); }
  } catch (e) {}
  var html = b ? b.innerHTML : "";
  return {
    hits: window.__rscanHits || [],
    title: document.title || "",
    len: html.length,
    body: html.slice(0, 1500),
    url: location.href,
    framework: fw,
    libs: libs,
    polluted: polluted,
    pollutedBy: pollutedBy,
    eval: html.indexOf("__RSCAN_EVAL_1764__") !== -1
  };
})()`

// visit 在一个新标签页中执行给定的导航动作, 返回页面状态与捕获到的事件。
func (b *Browser) visit(ctx context.Context, taint, targetURL string, src SourceTaints, nav chromedp.Tasks) (VisitResult, error) {
	var out VisitResult

	// 后台访问 (并行 DOM) 先过车道闸再抢标签页: 车道限制它们最多占多少份, 抓取渲染的份额因此有保障。
	// 没带标记的访问不经过这里。
	if isBackground(ctx) {
		releaseLane, err := b.lanes.acquire(ctx)
		if err != nil {
			return out, err
		}
		defer releaseLane()
	}

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-b.sem }()

	// 先把标签页真正建出来。ListenTarget 要求 context 上已经挂好了 target,
	// 在此之前调用会直接 panic。
	tabCtx, cancelTab, err := b.newTabFor(ctx, targetURL)
	if err != nil {
		return out, err
	}
	defer cancelTab()

	// 对话框兜底。钩子脚本正常情况下已经接管了 alert, 但页面可能用了
	// 别的方式弹窗; 不处理的话标签页会一直阻塞到超时。
	// 回调里必须另起 goroutine, 在监听器内部同步 Run 会死锁。
	// 原生对话框既要关掉也要记下来。
	//
	// 钩子脚本只接管了当前文档的 alert。载荷如果在子框架里执行
	// (srcdoc、动态 iframe 都会走到这一步), 调用的是那个框架自己的 alert,
	// 父页面的钩子完全抓不到。而对话框事件是浏览器级别的, 不分框架,
	// 用它兜底才能把跨框架的执行确认下来。
	var dialogMu sync.Mutex
	var dialogMsgs []string
	chromedp.ListenTarget(tabCtx, func(ev any) {
		e, ok := ev.(*page.EventJavascriptDialogOpening)
		if !ok {
			return
		}
		dialogMu.Lock()
		if len(dialogMsgs) < 32 {
			dialogMsgs = append(dialogMsgs, e.Message)
		}
		dialogMu.Unlock()
		go func() {
			_ = chromedp.Run(tabCtx, page.HandleJavaScriptDialog(true))
		}()
	})

	takeDialogs := func() []string {
		dialogMu.Lock()
		defer dialogMu.Unlock()
		return append([]string(nil), dialogMsgs...)
	}

	timeout := b.cfg.Timeout
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	var st pageState
	tasks := b.authTasks(targetURL)
	tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
		// 必须在页面任何脚本之前注入, 否则钩子装不上
		_, err := page.AddScriptToEvaluateOnNewDocument(buildHook(taint, src)).Do(c)
		return err
	}))
	tasks = append(tasks, nav...)
	tasks = append(tasks,
		chromedp.Sleep(settleDelay),
		chromedp.Evaluate(pageStateJS, &st),
	)

	if err := chromedp.Run(runCtx, tasks); err != nil {
		// 超时的情况下也可能已经抓到了事件, 按已有结果返回而不是直接丢弃
		if errors.Is(err, context.DeadlineExceeded) {
			return fromState(st, takeDialogs()), nil
		}
		return fromState(st, takeDialogs()), err
	}

	// 还没观察到执行时, 主动派发一轮交互事件再看一次。
	// onfocus 和 onmouseover 这类处理器在无头环境里不会自然触发,
	// 不补这一步, 明明注入成功的 payload 只能停留在 probable。
	if !hasAnyExec(st.Hits) && len(takeDialogs()) == 0 {
		var more pageState
		err := chromedp.Run(runCtx,
			chromedp.ActionFunc(func(c context.Context) error {
				_, exc, err := runtime.Evaluate(interactionJS).Do(c)
				if err != nil {
					return err
				}
				if exc != nil {
					return fmt.Errorf("interaction script failed: %s", exc.Text)
				}
				return nil
			}),
			chromedp.Sleep(interactDelay),
			chromedp.Evaluate(pageStateJS, &more),
		)
		if err == nil && len(more.Hits) > len(st.Hits) {
			st = more
		}
	}
	return fromState(st, takeDialogs()), nil
}

// fromState 合并页面内捕获的事件与浏览器级别的对话框记录。
func fromState(st pageState, dialogs []string) VisitResult {
	hits := st.Hits
	for _, m := range dialogs {
		hits = append(hits, Hit{Kind: "exec:dialog", Value: m})
	}
	return VisitResult{
		Framework:    st.Framework,
		Libs:         st.Libs,
		Polluted:     st.Polluted,
		PollutedBy:   st.PollutedBy,
		TemplateEval: st.Eval,
		Hits:         hits,
		Title:        st.Title,
		BodyLen:      st.Len,
		URL:          st.URL,
		Blocked:      LooksBlocked(st.Title, st.Body, st.Len),
	}
}

// interactDelay 是派发交互事件后等待处理器执行的时间。
const interactDelay = 350 * time.Millisecond

// hasAnyExec 判断是否已经观察到任何脚本执行。
func hasAnyExec(hits []Hit) bool {
	for _, h := range hits {
		if h.IsExec() {
			return true
		}
	}
	return false
}

// Visit 加载一个 URL。taint 非空时同时做 DOM 污点追踪。
func (b *Browser) Visit(ctx context.Context, rawURL, taint string) (VisitResult, error) {
	return b.visit(ctx, taint, rawURL, SourceTaints{}, chromedp.Tasks{chromedp.Navigate(rawURL)})
}

// VisitWithSources 在访问页面的同时布置非 URL 的输入源。
//
// window.name、document.referrer、postMessage、storage、cookie 都是页面可读的
// 可控数据, 但它们不在 URL 里, 必须在页面脚本跑起来之前先写好,
// 否则页面读到的是空值, 这几条数据流就永远测不出来。
func (b *Browser) VisitWithSources(ctx context.Context, rawURL, taint string, src SourceTaints) (VisitResult, error) {
	return b.visit(ctx, taint, rawURL, src, chromedp.Tasks{chromedp.Navigate(rawURL)})
}

// ConfirmURL 加载 URL 并判断令牌是否真的被执行。
func (b *Browser) ConfirmURL(ctx context.Context, rawURL, token string) (bool, error) {
	res, err := b.Visit(ctx, rawURL, "")
	if err != nil {
		return false, err
	}
	return hasExec(res.Hits, token), nil
}

// ConfirmRequest 在浏览器里重放一个请求, 判断令牌是否真的被执行。
func (b *Browser) ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error) {
	nav, err := navigationFor(r)
	if err != nil {
		return false, err
	}
	res, err := b.visit(ctx, "", r.URL, SourceTaints{}, nav)
	if err != nil {
		return false, err
	}
	return hasExec(res.Hits, token), nil
}

// hasExec 判断事件里是否包含目标令牌的执行记录。
// 必须比对令牌, 否则页面自己弹的对话框会被误认成 payload 生效。
func hasExec(hits []Hit, token string) bool {
	for _, h := range hits {
		if h.IsExec() && strings.Contains(h.Value, token) {
			return true
		}
	}
	return false
}

// Sinks 从事件里挑出污点到达的 sink。
func Sinks(hits []Hit) []Hit {
	var out []Hit
	for _, h := range hits {
		if h.SinkName() != "" {
			out = append(out, h)
		}
	}
	return out
}

// ErrNavigationUnsupported 表示该请求无法在浏览器里重放。
var ErrNavigationUnsupported = errors.New("this request body type cannot be replayed in the browser")

// authTasks 把配置里的 Cookie 和请求头同步给浏览器。
//
// 无头浏览器用的是全新的配置目录, 不带任何登录态。
// 不做这一步, 所有需要登录才能访问的页面都会被重定向到登录页,
// 验证阶段会全军覆没, 表现为"扫描器什么都确认不了"。
func (b *Browser) authTasks(targetURL string) chromedp.Tasks {
	tasks := chromedp.Tasks{network.Enable()}

	if len(b.cfg.Headers) > 0 {
		hdrs := network.Headers{}
		for k, v := range b.cfg.Headers {
			hdrs[k] = v
		}
		tasks = append(tasks, network.SetExtraHTTPHeaders(hdrs))
	}

	if b.cfg.Cookies != "" && targetURL != "" {
		if u, err := url.Parse(targetURL); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			secure := u.Scheme == "https"
			for _, kv := range parseCookiePairs(b.cfg.Cookies) {
				name, value := kv[0], kv[1]
				tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
					return network.SetCookie(name, value).
						WithDomain(host).
						WithPath("/").
						WithSecure(secure).
						Do(c)
				}))
			}
		}
	}
	return tasks
}

// parseCookiePairs 把 Cookie 头拆成名值对。
func parseCookiePairs(raw string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if name == "" {
			continue
		}
		out = append(out, [2]string{name, strings.TrimSpace(kv[1])})
	}
	return out
}

// navigationFor 把一个请求翻译成浏览器里的导航动作。
func navigationFor(r *model.Request) (chromedp.Tasks, error) {
	switch r.BodyKind {
	case model.BodyNone:
		target := r.URL
		if len(r.Params) > 0 {
			merged, err := httpx.MergeQuery(r.URL, r.Params)
			if err != nil {
				return nil, err
			}
			target = merged
		}
		return chromedp.Tasks{chromedp.Navigate(target)}, nil

	case model.BodyForm, model.BodyMultipart:
		// 带请求体的请求不能直接导航。这里先落到同源的根页面, 再用一个
		// 自动提交的表单把请求发出去。这样 Cookie、Referer 和同源策略
		// 都与真实浏览行为一致, 响应也会真正渲染成页面。
		origin, err := originOf(r.URL)
		if err != nil {
			return nil, err
		}
		js, err := autoSubmitFormJS(r)
		if err != nil {
			return nil, err
		}
		return chromedp.Tasks{
			chromedp.Navigate(origin),
			chromedp.ActionFunc(func(c context.Context) error {
				_, exc, err := runtime.Evaluate(js).Do(c)
				if err != nil {
					return err
				}
				if exc != nil {
					return fmt.Errorf("form submit script failed: %s", exc.Text)
				}
				return nil
			}),
			// 等待提交引发的导航完成
			chromedp.Sleep(500 * time.Millisecond),
		}, nil
	}

	// JSON 与裸请求体没有对应的浏览器导航方式。
	// 这类接口的响应通常也不是 text/html, 反射本身难以构成可利用的 XSS,
	// 保持诚实: 不做确认, 结果停留在 probable。
	return nil, ErrNavigationUnsupported
}

// originOf 返回 URL 的同源根地址。
func originOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("URL is missing scheme or host: %s", raw)
	}
	return u.Scheme + "://" + u.Host + "/", nil
}

// autoSubmitFormJS 生成一段构造并自动提交表单的脚本。
func autoSubmitFormJS(r *model.Request) (string, error) {
	params, err := json.Marshal(r.Params)
	if err != nil {
		return "", err
	}
	action, err := json.Marshal(r.URL)
	if err != nil {
		return "", err
	}
	enctype := "application/x-www-form-urlencoded"
	if r.BodyKind == model.BodyMultipart {
		enctype = "multipart/form-data"
	}
	enc, _ := json.Marshal(enctype)
	method, _ := json.Marshal(strings.ToUpper(r.Method))

	const tmpl = `(function(){
  var d = %s;
  var f = document.createElement('form');
  f.method = %s; f.action = %s; f.enctype = %s;
  for (var k in d) {
    for (var i = 0; i < d[k].length; i++) {
      var inp = document.createElement('input');
      inp.type = 'hidden'; inp.name = k; inp.value = d[k][i];
      f.appendChild(inp);
    }
  }
  (document.body || document.documentElement).appendChild(f);
  f.submit();
})();`
	return fmt.Sprintf(tmpl, params, method, action, enc), nil
}

// tabInitTimeout 是建标签页的超时。
//
// 没有这个超时会真的卡死: 浏览器偶尔会进入无响应状态, 这时 chromedp.Run
// 会一直等下去, 而 tabCtx 又是从整轮扫描的 baseCtx 派生的, 没有任何期限。
// 用户看到的就是进度停在某一行再也不动。
const tabInitTimeout = 25 * time.Second

// newTab 建一个新标签页, 带超时。
//
// 超时用 goroutine 加计时器实现, 而不是把 tabCtx 套一层 WithTimeout。
// chromedp 会把资源的生命周期绑到"第一次 Run 所用的那个 context"上,
// 套超时 context 的话, 超时一到标签页就被回收, 后面的操作全部失败。
func (b *Browser) newTab(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return b.newTabFor(ctx, "")
}

// newTabFor 同 newTab; pageURL 是将要访问的地址, 后台访问用它判断同步进独立上下文的 cookie 里哪些对它可见。
func (b *Browser) newTabFor(ctx context.Context, pageURL string) (context.Context, context.CancelFunc, error) {
	// 从"当前这一代"浏览器开标签页; 用完要归还, 旧一代靠这个知道什么时候可以关。
	g, release, err := b.pool.acquire()
	if err != nil {
		return nil, nil, err
	}
	var tabCtx context.Context
	var cancelTab context.CancelFunc
	if isBackground(ctx) {
		// 后台访问开在独立的浏览器上下文里, 不和抓取渲染共用 cookie / 存储 (见 bgcontext.go)。
		id, err := g.backgroundContextID()
		if err != nil {
			release()
			return nil, nil, err
		}
		// 把抓取渲染积攒的 cookie 复制进来 (单向增量, 节流), 并把后台上下文里这个地址可见的 cookie 名报给观察者。
		// 复制出错就让这次访问失败: 调用方 (提前阶段) 不会把这一步记成做完。
		names, err := g.syncCookiesToBackground(ctx, id, pageURL)
		if err != nil {
			release()
			return nil, nil, fmt.Errorf("sync cookies to isolated context: %w", err)
		}
		NoteBGCookies(ctx, names)
		tabCtx, cancelTab = chromedp.NewContext(g.baseCtx, chromedp.WithExistingBrowserContext(id))
	} else {
		tabCtx, cancelTab = chromedp.NewContext(g.baseCtx)
	}

	done := make(chan error, 1)
	go func() { done <- chromedp.Run(tabCtx) }()

	select {
	case err := <-done:
		if err != nil {
			cancelTab()
			release()
			return nil, nil, fmt.Errorf("create tab: %w", err)
		}
		var once sync.Once
		return tabCtx, func() {
			once.Do(func() {
				cancelTab()
				release()
			})
		}, nil
	case <-time.After(tabInitTimeout):
		cancelTab()
		release()
		return nil, nil, errors.New("tab creation timed out, browser may be unresponsive")
	case <-ctx.Done():
		cancelTab()
		release()
		return nil, nil, ctx.Err()
	}
}
