package verify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// errNoBackgroundContext 表示拿不到后台访问专用的浏览器上下文。
var errNoBackgroundContext = errors.New("cannot create isolated browser context")

// ErrNoBackgroundContext 是 errNoBackgroundContext 的导出别名, 调用方用 errors.Is 判断
// (测试里的假浏览器也靠它模拟这类失败)。
var ErrNoBackgroundContext = errNoBackgroundContext

// IsNoBackgroundContext 让调用方 (并行 DOM) 能认出这类失败并整体停用提前检测。
func IsNoBackgroundContext(err error) bool { return errors.Is(err, errNoBackgroundContext) }

// 独立的浏览器上下文。
//
// 为什么需要: 浏览器钩子 (hook.go) 会往页面所在的配置目录里种东西 ——
// localStorage / sessionStorage 里的 redirect、returnUrl、next、lang、user、data、msg、theme、q,
// 以及 cookie lang、theme、ref、msg。默认流程里 DOM 检测发生在抓取之后, 种进去的东西
// 不会碰到抓取; 并行 DOM 时两者同时跑, 抓取渲染会读到这些污点, 页面行为和链接都可能被带偏。
// 所以后台访问的标签页开在另一个浏览器上下文里: 同一个浏览器进程 (不多起进程, 不多一份用户目录),
// 但 cookie 和存储完全隔离。
//
// 每一代浏览器只建一个, 所有后台访问共用它 (DOM 访问之间的状态共享方式和默认流程一致);
// 并行 DOM 结束时 (Browser.ReleaseBackgroundContext) 销毁。

const bgContextTimeout = 15 * time.Second

// backgroundContextID 返回这一代浏览器的后台上下文 id, 第一次调用时创建。
// 创建失败会记住错误, 不反复重试 (调用方据此整体停用提前检测)。
func (g *gen) backgroundContextID() (cdp.BrowserContextID, error) {
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	if g.bgClosed {
		return "", errNoBackgroundContext
	}
	if g.bgErr != nil {
		return "", g.bgErr
	}
	if g.bgID != "" {
		return g.bgID, nil
	}
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		g.bgErr = fmt.Errorf("%w: browser not ready", errNoBackgroundContext)
		return "", g.bgErr
	}
	ctx, cancel := context.WithTimeout(g.baseCtx, bgContextTimeout)
	defer cancel()
	exec := cdp.WithExecutor(ctx, c.Browser)
	id, err := target.CreateBrowserContext().Do(exec)
	if err != nil {
		g.bgErr = fmt.Errorf("%w: %v", errNoBackgroundContext, err)
		return "", g.bgErr
	}
	// 新建的上下文里还没有任何窗口, 直接在里面开标签页会报 "no browser is open"
	// (实测 Edge / 新版无头 Chrome 都是这样)。先开一个空白窗口当"锚点", 之后的标签页都开在它的窗口里;
	// 它随上下文一起销毁。
	if _, err := target.CreateTarget("about:blank").WithBrowserContextID(id).WithNewWindow(true).Do(exec); err != nil {
		_ = target.DisposeBrowserContext(id).Do(exec)
		g.bgErr = fmt.Errorf("%w: failed to open anchor window: %v", errNoBackgroundContext, err)
		return "", g.bgErr
	}
	g.bgID = id
	return id, nil
}

// releaseBackgroundContext 销毁这一代的后台上下文 (里面残留的标签页随之关闭), 之后不再允许新建。
func (g *gen) releaseBackgroundContext() {
	g.bgMu.Lock()
	id := g.bgID
	g.bgID = ""
	g.bgClosed = true
	g.bgMu.Unlock()
	if id == "" {
		return
	}
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		return
	}
	ctx, cancel := context.WithTimeout(g.baseCtx, 5*time.Second)
	defer cancel()
	// 失败也无妨: 浏览器退出时上下文随之销毁。
	_ = target.DisposeBrowserContext(id).Do(cdp.WithExecutor(ctx, c.Browser))
}

// hasBackgroundContext 报告这一代当前是否持有后台上下文 (测试用)。
func (g *gen) hasBackgroundContext() bool {
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	return g.bgID != ""
}

// ReleaseBackgroundContext 销毁所有代的后台上下文。并行 DOM 结束时调用; 之后再来的后台访问会失败
// (errNoBackgroundContext) —— 此时不该再有后台访问了。
func (b *Browser) ReleaseBackgroundContext() {
	for _, g := range b.pool.allGens() {
		g.releaseBackgroundContext()
	}
}
