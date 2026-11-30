package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
)

// 浏览器回收的触发条件。
//
// 一次大扫描能跑十几个小时, 这期间同一个浏览器进程一直活着: 它的磁盘缓存和代码缓存
// 只增不减 (实测每小时约涨 0.2 GB, 跑了 13 小时的一个扫描到过 1.95 GB 临时目录),
// 进程自身的内存也跟着涨。标签页是每次访问新开、用完即关的, 配置里的登录 Cookie 和请求头
// 每次访问时都重新设置 (见 authTasks), 所以换浏览器不影响它们。
// 会丢的是同一代浏览器里跨标签页留下的东西: 访问别的主机时由服务端设下的 Cookie (比如防护设备的)、
// 缓存和 localStorage —— 换代之后要到下次访问那个主机才重新有。阈值取得很宽就是为了让它只发生在
// 真正长时间运行的扫描里。
//
// 阈值取得很宽, 普通规模的扫描一次都不会触发, 只有真正长时间运行的才会换。
// 变量而不是常量: 测试要调小。
var (
	// recycleAfterTabs 是一代浏览器最多开多少个标签页。
	recycleAfterTabs int64 = 2500
	// recycleAfterAge 是一代浏览器最长活多久。
	recycleAfterAge = 3 * time.Hour
	// recycleProfileCap 是临时用户目录涨到多大就换。
	recycleProfileCap int64 = 768 << 20
	// profileCheckEvery 是每开多少个标签页量一次临时目录大小 (量目录要遍历文件, 不能太勤)。
	profileCheckEvery int64 = 250
	// recycleRetryAfter 是换浏览器失败 (比如系统内存吃紧起不来) 之后多久再试。
	recycleRetryAfter = 5 * time.Minute
)

var errBrowserClosed = errors.New("browser closed")

// gen 是浏览器的一"代": 一个浏览器进程树, 加它专属的临时用户目录。
//
// 回收时新开的标签页去新一代, 旧一代等在途的标签页都用完了再关 ——
// 不让任何一次正在进行的访问被中途掐断, 也不让新访问等旧浏览器收尾。
type gen struct {
	baseCtx context.Context
	born    time.Time
	dir     string // 临时用户目录, 量大小用; 空表示不量
	pid     int    // 浏览器主进程号; 0 表示未知

	tabs     atomic.Int64 // 这一代已经开过的标签页数
	oversize atomic.Bool  // 临时目录已经超过 recycleProfileCap

	// 以下两个字段由 genPool.mu 保护。
	inflight int
	retired  bool

	stopOnce sync.Once
	kill     func() // 取消上下文, 让浏览器进程退出
	cleanup  func() // 等进程退出并删掉临时目录

	// 后台访问专用的浏览器上下文 (并行 DOM 用, 见 bgcontext.go), 由 bgMu 保护。
	bgMu     sync.Mutex
	bgID     cdp.BrowserContextID
	bgErr    error
	bgClosed bool

	// 默认上下文 -> 后台上下文的 cookie 同步状态 (bgcookies.go), 由 ckMu 保护。
	ckMu    sync.Mutex
	ck      cookieSync
	ckDef   []*network.Cookie
	ckDefAt time.Time
}

// stop 结束这一代: 先杀浏览器再收拾临时目录。可重复调用。
func (g *gen) stop() {
	g.stopOnce.Do(func() {
		if g.kill != nil {
			g.kill()
		}
		if g.cleanup != nil {
			g.cleanup()
		}
	})
}

// genPool 管着"当前这一代"和"正在收尾的旧几代"。
type genPool struct {
	// ctx 是起新一代浏览器用的上下文: 关闭时取消, 在途的启动随之中止, 不用干等。
	ctx    context.Context
	cancel context.CancelFunc
	start  func(ctx context.Context) (*gen, error)
	sizeOf func(g *gen) int64 // 量临时目录大小; 为空则不按大小回收
	logf   func(format string, args ...any)
	now    func() time.Time
	// onNewGen 在回收出新一代、并把它设为当前代之后调用 (不持有 p.mu), 可为空。
	// 并行 DOM 的"降低浏览器优先级"靠它给新进程树补上限制。
	onNewGen func(g *gen)

	mu        sync.Mutex
	cur       *gen
	draining  map[*gen]struct{}
	closed    bool
	recycling bool
	retryAt   time.Time
	recycles  sync.WaitGroup // 在途的回收; close 要等它们收尾, 免得关闭之后还冒出一个新浏览器
	stops     sync.WaitGroup // 已经派出去、还没做完的后台停止; close 也要等, 免得返回时临时目录还没删完
}

func newGenPool(parent context.Context, first *gen, start func(context.Context) (*gen, error)) *genPool {
	ctx, cancel := context.WithCancel(parent)
	return &genPool{
		ctx:      ctx,
		cancel:   cancel,
		start:    start,
		cur:      first,
		draining: map[*gen]struct{}{},
		now:      time.Now,
		logf:     func(string, ...any) {},
	}
}

// acquire 取当前这一代来开一个标签页, 返回用完要调用的 release。
//
// 该换了就在后台换 (不阻塞这一次访问): 这一次照旧用旧的, 新的起来之后才切换。
func (p *genPool) acquire() (*gen, func(), error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errBrowserClosed
	}
	g := p.cur
	g.inflight++
	n := g.tabs.Add(1)
	spawn := false
	if !p.recycling && !p.now().Before(p.retryAt) && p.due(g, n) {
		p.recycling = true
		p.recycles.Add(1)
		spawn = true
	}
	p.mu.Unlock()

	if spawn {
		go p.recycle(g)
	}
	if p.sizeOf != nil && profileCheckEvery > 0 && n%profileCheckEvery == 0 {
		go func() {
			if p.sizeOf(g) >= recycleProfileCap {
				g.oversize.Store(true)
			}
		}()
	}
	// 归还只算一次: 重复调用 (比如两条收尾路径都调了) 不能把在途数减成负数、去停一个正忙的代。
	return g, sync.OnceFunc(func() { p.release(g) }), nil
}

// due 判断这一代是不是该换了。调用方须持有 p.mu。
func (p *genPool) due(g *gen, tabs int64) bool {
	return tabs >= recycleAfterTabs || g.oversize.Load() || p.now().Sub(g.born) >= recycleAfterAge
}

func (p *genPool) release(g *gen) {
	p.mu.Lock()
	g.inflight--
	stopNow := g.retired && g.inflight == 0
	if stopNow {
		delete(p.draining, g)
		if p.closed {
			stopNow = false // 关闭时已经统一停掉了
		} else {
			p.stops.Add(1)
		}
	}
	p.mu.Unlock()
	if stopNow {
		go func() {
			defer p.stops.Done()
			g.stop()
		}()
	}
}

// recycle 起一个新的浏览器顶替 old。失败就保留旧的继续用, 过一阵再试。
func (p *genPool) recycle(old *gen) {
	defer p.recycles.Done()
	ng, err := p.start(p.ctx)

	p.mu.Lock()
	p.recycling = false
	if err != nil || ng == nil {
		p.retryAt = p.now().Add(recycleRetryAfter)
		p.mu.Unlock()
		if err != nil && p.ctx.Err() == nil {
			p.logf("browser recycle failed, keeping the current one: %v", err)
		}
		return
	}
	if p.closed {
		p.mu.Unlock()
		ng.stop()
		return
	}
	if p.cur != old {
		// 已经被别处换过了 (不该发生, 留个兜底): 新起的这个没用。
		p.mu.Unlock()
		ng.stop()
		return
	}
	p.cur = ng
	old.retired = true
	stopOld := old.inflight == 0
	if stopOld {
		p.stops.Add(1)
	} else {
		p.draining[old] = struct{}{}
	}
	p.mu.Unlock()

	if cb := p.onNewGen; cb != nil {
		cb(ng)
	}
	p.logf("browser recycled: old one opened %d tabs and lived %s, started a new one", old.tabs.Load(), p.now().Sub(old.born).Round(time.Second))
	if stopOld {
		go func() {
			defer p.stops.Done()
			old.stop()
		}()
	}
}

// close 立刻结束所有代 (包括还在收尾的旧几代)。在途的访问会因上下文取消而失败,
// 和回收之前的 Close 行为一致。
func (p *genPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.cancel() // 在途的新浏览器启动随之中止
	all := make([]*gen, 0, 1+len(p.draining))
	all = append(all, p.cur)
	for g := range p.draining {
		all = append(all, g)
	}
	p.draining = map[*gen]struct{}{}
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, g := range all {
		wg.Add(1)
		go func(g *gen) {
			defer wg.Done()
			g.stop()
		}(g)
	}
	wg.Wait()
	// 等在途的回收收尾: 它发现已经关闭会自己把新起的那代停掉。不等的话,
	// close 返回之后还会冒出一个刚停掉的浏览器, 临时目录来不及清。
	p.recycles.Wait()
	// 再等后台已经派出去的停止: 最后一个在途标签页刚归还、旧一代的收尾还在进行时关闭,
	// 不等的话进程在删临时目录途中就退出了。
	p.stops.Wait()
}

// currentPID 返回当前这一代浏览器主进程的进程号 (0 表示未知或已关闭)。
func (p *genPool) currentPID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.cur == nil {
		return 0
	}
	return p.cur.pid
}

// allGens 返回当前代和还在收尾的旧几代 (拷贝, 可在锁外使用)。
func (p *genPool) allGens() []*gen {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	out := make([]*gen, 0, 1+len(p.draining))
	if p.cur != nil {
		out = append(out, p.cur)
	}
	for g := range p.draining {
		out = append(out, g)
	}
	return out
}
