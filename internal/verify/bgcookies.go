package verify

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

// 后台上下文的 cookie 同步 (并行 DOM)。
//
// 后台访问开在独立的浏览器上下文里 (bgcontext.go), 默认流程里 DOM 检测发生在抓取之后、
// 和抓取渲染共用一个配置目录, 页面脚本读到的是抓取过程中积攒的 cookie (同意横幅、会话号……)。
// 独立上下文一开始是空的: 依赖这些 cookie 的页面会"冷着"被测, 得出和默认流程不同的结论。
// 所以每次后台访问前把默认上下文的 cookie 单向增量复制进来:
//   - 只复制变化量 (第一次全量, 之后只有新增 / 值变了的); 后台上下文自己从服务端拿到的 cookie 不会被旧值覆盖;
//   - 最多每 cookieSyncEvery 同步一次, 最多复制 cookieSyncMax 个, 都有界;
//   - 复制失败 (整批失败后再逐个重试仍失败的只是个别 cookie) 不会让访问凭空成功:
//     整次获取 / 写入出错就让这次访问失败, 调用方按"提前阶段失败"处理, 不记账;
//   - 访问时再读一遍后台上下文里这个地址可见的 cookie 名, 通过 BGObserver 报给调用方 ——
//     调用方据此在收尾阶段判断"当时的 cookie 状态和现在是否一致" (见 scanner/domincr.go)。
//
// 办不到的: localStorage / sessionStorage / IndexedDB 是按源存的, 没有廉价的跨上下文复制办法
// (得为每个源开一个标签页), 所以不复制 —— 抓取渲染页面里脚本写进存储的状态在后台上下文里是看不到的。
// 钩子往存储里种的污点本来就是要隔离的, 见 bgcontext.go。这是已知的覆盖差异来源之一。

const (
	cookieSyncEvery = 750 * time.Millisecond
	cookieSyncMax   = 2000
	cookieNamesMax  = 128
	cookieCallTO    = 12 * time.Second
)

// BGObserver 记下一批后台访问里第一次访问时, 后台上下文里这个地址可见的 cookie 名。
type BGObserver struct {
	mu    sync.Mutex
	names []string
	ok    bool
}

// NewBGObserver 造一个观察者。
func NewBGObserver() *BGObserver { return &BGObserver{} }

// Note 记录一次 (只有第一次生效)。真实浏览器在后台访问里调用; 测试里的假浏览器也可以调用。
func (o *BGObserver) Note(names []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ok {
		return
	}
	o.names, o.ok = append([]string(nil), names...), true
}

// Cookies 返回记下的 cookie 名 (升序、去重)。ok 为假表示没有任何后台访问报告过 (不知道当时的状态)。
func (o *BGObserver) Cookies() (names []string, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.names, o.ok
}

// NoteBGCookies 向 ctx 里的观察者报告一次后台访问手里的 cookie 名 (没有观察者时什么都不做)。
// 真浏览器内部用它; 测试里的假浏览器也用它模拟独立上下文。
func NoteBGCookies(ctx context.Context, names []string) {
	if o := bgObserverOf(ctx); o != nil {
		o.Note(names)
	}
}

type bgObsKey struct{}

// WithBGObserver 返回带观察者的 context, 由它派生的后台访问会向观察者报告 cookie 名。
func WithBGObserver(ctx context.Context, o *BGObserver) context.Context {
	return context.WithValue(ctx, bgObsKey{}, o)
}

func bgObserverOf(ctx context.Context) *BGObserver {
	o, _ := ctx.Value(bgObsKey{}).(*BGObserver)
	return o
}

// cookieSync 是一代浏览器的同步状态 (由 gen.ckMu 保护)。
type cookieSync struct {
	last time.Time
	sent map[string]uint64 // key -> 已经复制过的那一版的摘要
}

func cookieKey(c *network.Cookie) string { return c.Domain + "\x00" + c.Path + "\x00" + c.Name }

func cookieDigest(c *network.Cookie) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s\x00%v\x00%v\x00%v\x00%s", c.Value, c.Expires, c.Secure, c.HTTPOnly, c.SameSite)
	return h.Sum64()
}

// cookieParamFrom 把读到的 cookie 转成可写入的参数。host-only 的 cookie (Domain 不以点开头)
// 必须用 URL 写入才不会变成域 cookie。
func cookieParamFrom(c *network.Cookie) *network.CookieParam {
	p := &network.CookieParam{
		Name: c.Name, Value: c.Value, Path: c.Path,
		Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite, Priority: c.Priority,
	}
	if strings.HasPrefix(c.Domain, ".") {
		p.Domain = c.Domain
	} else {
		scheme := "http"
		if c.Secure {
			scheme = "https"
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		p.URL = scheme + "://" + c.Domain + path
	}
	if !c.Session && c.Expires > 0 {
		sec := int64(c.Expires)
		t := cdp.TimeSinceEpoch(time.Unix(sec, int64((c.Expires-float64(sec))*1e9)))
		p.Expires = &t
	}
	if c.PartitionKey != nil && !c.PartitionKeyOpaque {
		p.PartitionKey = c.PartitionKey
	}
	return p
}

// cookieApplies 判断一个 cookie 会不会随这个页面地址发送 / 对它的脚本可见 (不考虑 SameSite)。
func cookieApplies(c *network.Cookie, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	d := strings.ToLower(c.Domain)
	if strings.HasPrefix(d, ".") {
		if host != d[1:] && !strings.HasSuffix(host, d) {
			return false
		}
	} else if host != d {
		return false
	}
	if c.Secure && u.Scheme != "https" {
		return false
	}
	p := c.Path
	if p == "" {
		p = "/"
	}
	rp := u.EscapedPath()
	if rp == "" {
		rp = "/"
	}
	if rp == p {
		return true
	}
	if !strings.HasPrefix(rp, p) {
		return false
	}
	return strings.HasSuffix(p, "/") || rp[len(p)] == '/'
}

// cookieNamesFor 返回对这个页面地址有效的 cookie 名 (升序、去重、有上限)。
func cookieNamesFor(cookies []*network.Cookie, pageURL string) []string {
	u, err := url.Parse(pageURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	set := map[string]struct{}{}
	for _, c := range cookies {
		if cookieApplies(c, u) {
			set[c.Name] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > cookieNamesMax {
		out = out[:cookieNamesMax]
	}
	return out
}

func (g *gen) browserExec(ctx context.Context) (context.Context, context.CancelFunc, error) {
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		return nil, nil, fmt.Errorf("browser not ready")
	}
	cctx, cancel := context.WithTimeout(ctx, cookieCallTO)
	return cdp.WithExecutor(cctx, c.Browser), cancel, nil
}

// syncCookiesToBackground 把默认上下文里新增 / 变化的 cookie 复制进后台上下文 (节流), 返回
// 后台上下文里这个页面地址当前可见的 cookie 名。任何一步的 CDP 调用出错都返回错误。
func (g *gen) syncCookiesToBackground(ctx context.Context, bg cdp.BrowserContextID, pageURL string) ([]string, error) {
	g.ckMu.Lock()
	defer g.ckMu.Unlock()
	exec, cancel, err := g.browserExec(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()

	if g.ck.sent == nil || time.Since(g.ck.last) >= cookieSyncEvery {
		def, err := storage.GetCookies().Do(exec)
		if err != nil {
			return nil, fmt.Errorf("read cookies of default context: %w", err)
		}
		if len(def) > cookieSyncMax {
			def = def[:cookieSyncMax]
		}
		next := make(map[string]uint64, len(def))
		var delta []*network.CookieParam
		for _, c := range def {
			k := cookieKey(c)
			d := cookieDigest(c)
			next[k] = d
			if old, ok := g.ck.sent[k]; !ok || old != d {
				delta = append(delta, cookieParamFrom(c))
			}
		}
		if len(delta) > 0 {
			if err := storage.SetCookies(delta).WithBrowserContextID(bg).Do(exec); err != nil {
				// 整批失败: 逐个重试。个别 cookie 写不进 (格式不被接受) 不让整次同步失败,
				// 它们不会出现在下面读回的后台 cookie 名里, 调用方因此知道当时缺了它们。
				for _, p := range delta {
					if err1 := storage.SetCookies([]*network.CookieParam{p}).WithBrowserContextID(bg).Do(exec); err1 != nil && ctx.Err() != nil {
						return nil, ctx.Err()
					}
				}
			}
		}
		g.ck.sent = next
		g.ck.last = time.Now()
	}
	cur, err := storage.GetCookies().WithBrowserContextID(bg).Do(exec)
	if err != nil {
		return nil, fmt.Errorf("read cookies of background context: %w", err)
	}
	return cookieNamesFor(cur, pageURL), nil
}

// DefaultCookieNames 返回默认上下文 (抓取渲染所在的那个) 里对这个页面地址有效的 cookie 名。
// 并行 DOM 收尾阶段用它判断"提前检测时后台上下文拿到的 cookie 是否已经过时"。
func (b *Browser) DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error) {
	g, release, err := b.pool.acquire()
	if err != nil {
		return nil, err
	}
	defer release()
	g.ckMu.Lock()
	defer g.ckMu.Unlock()
	if g.ckDef == nil || time.Since(g.ckDefAt) >= cookieSyncEvery {
		exec, cancel, err := g.browserExec(ctx)
		if err != nil {
			return nil, err
		}
		defer cancel()
		def, err := storage.GetCookies().Do(exec)
		if err != nil {
			return nil, fmt.Errorf("read cookies of default context: %w", err)
		}
		if len(def) > cookieSyncMax {
			def = def[:cookieSyncMax]
		}
		g.ckDef, g.ckDefAt = def, time.Now()
	}
	return cookieNamesFor(g.ckDef, pageURL), nil
}
