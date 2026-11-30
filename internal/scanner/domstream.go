package scanner

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// 并行 DOM 模式 (--parallel-dom)。
//
// 目标: 抓取还在进行时就对"已经抓完的页面"做 DOM 检测, 让 DOM 发现早出来、中途停掉的扫描也有 DOM 结果;
// 但不能因此少测、不能明显多测、不能拖慢抓取和机器。
//
// 难点在于每个页面要测的参数名里有一部分取自"全站排名靠前的名字" (BuildDOMTargets),
// 那要爬完才稳定。做法 (依据见各常量和 domstream_sim_test.go 的重放数字):
//   - 名字不依赖全站排名的页面 (URL 自带 + 目标自带 + 脚本挖出的名字已凑满 12 个) 直接放行;
//   - 依赖排名的页面等排名相关前缀"结算" (连续 150 个完成页面成员没变) 才放行,
//     放行后只做第一轮, 片段尾部再附一份静态保留名单 (不多一次访问, 只多报发现, 不算覆盖),
//     查询串轮留到抓取结束之后; 最终名字里提前没精确探测过的, 收尾阶段补一次片段探针
//     (实测代价: 排名稳定的站点 +0.3% 浏览器访问, 抓取后期排名还在漂的站点 +2.7%);
//   - 悔恨闸: 提前测过的依赖页面里需要补测的比例太高, 就不再放行依赖页面;
//   - 抓取结束后提前检测继续 (名字已是最终的), 直到收尾的 DOM 阶段接手 ——
//     收尾阶段对每个页面按账补齐没做的, 账上证明做完了的才跳过。
//
// 覆盖面靠"构造"保证, 不靠预测: 收尾阶段用原样的 BuildDOMTargets 现算最终目标,
// 逐个 (位置, 名字) 核对账, 缺什么补什么; 没有账的页面走原样的 scanDOMTarget。
// 提前阶段做得再差, 也只会变成收尾阶段多几次访问。
//
// 抓取协程永远不会被这里卡住: 完成页面登记在爬虫里是只追加的日志, 这里按游标自己取。

// BrowserGovernor 是并行 DOM 对浏览器的三个旋钮 (verify.Browser 实现它, 测试里可以是假的)。
type BrowserGovernor interface {
	// SetBackgroundLanes 限制带后台标记的访问同时占几个标签页; n <= 0 取消限制。
	SetBackgroundLanes(n int)
	// SetOverlapLowPriority 开 / 关"重叠期降低浏览器调度优先级"。
	SetOverlapLowPriority(on bool)
	// ReleaseBackgroundContext 销毁后台访问专用的浏览器上下文。
	ReleaseBackgroundContext()
}

// 默认参数。
const (
	domStreamTick        = 250 * time.Millisecond
	domStreamQueueCap    = 4096
	domStreamMaxRecords  = 8192
	domDepCap            = 450
	domDepFrac           = 0.6
	domGovMin            = 30
	domGovTheta          = 0.2
	domGovEvery          = 2 * time.Second
	domEarlyFailHalt     = 5
	domStopWait          = 20 * time.Second
	domProgressEvery     = 60 * time.Second
	domWorkerIdleRecheck = 2 * time.Second
)

// DOMStreamOptions 是并行 DOM 的参数, 零值取上面的默认。
type DOMStreamOptions struct {
	// Pool 是浏览器标签页池大小 (cfg.BrowserPool), Concurrency 是抓取并发数 (决定让出几个车道)。
	Pool, Concurrency int
	// CrawlUsesBrowser 表示抓取阶段也用浏览器渲染页面; 否则抓取不占标签页, DOM 可以用满。
	CrawlUsesBrowser bool
	// Feed 取游标之后新增的注入点和完成页面, 一般就是 (*crawler.Crawler).DOMFeedSince。
	Feed func(pointCur, pageCur int) ([]*model.InjectionPoint, []crawler.DonePage, int, int)
	// Gov 可以为空 (测试)。生产里只在浏览器真的存在时才赋值 —— 不要把 nil 的 *verify.Browser 塞进来。
	Gov BrowserGovernor

	Logf, Verbosef func(format string, args ...any)

	Gate GateParams

	QueueCap, MaxRecords, DepCap, GovMin, EarlyFailHalt int
	// DepFrac 是重叠期里"名字依赖全站排名的页面"最多占已消化页面数的比例 (DepCap 之外的相对上限,
	// 保护页数不多的站点: 只有几百页的站点上绝对上限 450 会等于整站)。这类页面是提前检测里唯一可能
	// 在抓取结束后多花一次片段补缺访问的 (每页至多一次), 所以额外访问不超过已消化页面数的 DepFrac 倍。
	DepFrac        float64
	GovTheta       float64
	Tick, StopWait time.Duration
	Now            func() time.Time
}

func (o *DOMStreamOptions) fill() {
	if o.Gate.Warmup <= 0 && o.Gate.Stable <= 0 {
		o.Gate = DefaultGate
	}
	if o.QueueCap <= 0 {
		o.QueueCap = domStreamQueueCap
	}
	if o.MaxRecords <= 0 {
		o.MaxRecords = domStreamMaxRecords
	}
	if o.DepCap <= 0 {
		o.DepCap = domDepCap
	}
	if o.DepFrac <= 0 {
		o.DepFrac = domDepFrac
	}
	if o.GovMin <= 0 {
		o.GovMin = domGovMin
	}
	if o.GovTheta <= 0 {
		o.GovTheta = domGovTheta
	}
	if o.EarlyFailHalt <= 0 {
		o.EarlyFailHalt = domEarlyFailHalt
	}
	if o.Tick <= 0 {
		o.Tick = domStreamTick
	}
	if o.StopWait <= 0 {
		o.StopWait = domStopWait
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Verbosef == nil {
		o.Verbosef = func(string, ...any) {}
	}
}

// overlapLanes 算重叠期 DOM 最多占几个标签页: 抓取也用浏览器时让出少数几个 (并发数的 1/5,
// 不超过池的一半, 至少 1 个), 保证抓取渲染永远有 pool-K 个标签页的份额。默认 (并发 10, 池 4) 得 2。
// 抓取不用浏览器时 DOM 可以用满。
func overlapLanes(pool, conc int, crawlUsesBrowser bool) int {
	if !crawlUsesBrowser {
		return pool
	}
	k := conc / 5
	k = min(k, pool/2)
	return max(k, 1)
}

// DOMStreamStats 是并行 DOM 的过程统计。
type DOMStreamStats struct {
	Absorbed     int64 // 消化的完成页面数
	EarlyPages   int64 // 提前完成第一轮的页面
	EarlyIndep   int64 // 其中不依赖全站排名的
	EarlyDep     int64 // 其中依赖全站排名的
	EarlyDone    int64 // 提前阶段把被要求的都做完的页面 (收尾阶段多半直接跳过)
	EarlyLoads   int64 // 提前阶段发起的浏览器访问数 (第一轮 / 补缺 / 消息 / 查询串)
	EarlyBlocked int64 // 提前阶段被拦的访问 (不计入全局拦截统计)
	EarlyFailed  int64 // 提前阶段失败的访问 (出错或超时, 没读到页面状态)
	EarlyFinds   int64 // 提前阶段 (到 Stop 为止) 新登记的 DOM 发现数
	QueueDropped int64 // 队列满、直接留给收尾阶段的页面
	Unreleased   int64 // 停止时还在队列里没放行的
	RecordsCap   int64 // 账数量封顶后没能建账的页面 (留给收尾阶段)
	Panics       int64 // 工作协程 panic 次数 (对应页面的账作废)
	Queued       int   // 当前排队数
	Records      int   // 当前账数
	Latched      bool  // 悔恨闸是否已触发
	Halted       bool  // 提前阶段是否已被拦 / 失败阈值停用

	// 以下由收尾阶段填写
	FinalSkipped    int64 // 账上证明做完、整个跳过的页面
	FinalDelta      int64 // 只补缺口的页面
	FinalFresh      int64 // 没有账、照默认流程整页检测的页面
	FinalDeltaLoads int64 // 补缺口的浏览器访问次数
	FinalR1         int64 // 其中第一轮重做 (提前被拦 / 失败的)
	FinalFrag       int64 // 其中片段补缺
	FinalMsg        int64 // 其中消息形状
	FinalQuery      int64 // 其中查询串批次
	FinalStale      int64 // 提前拿到的 cookie 已过时、第一轮在默认上下文里重做的页面
	FinalStaleDiff  int64 // 其中重做后发现行为和提前那一轮不同、整页重测的
}

// earlyItem 是等待放行的页面。名字不放这里: 放行时按当时的索引现算。
type earlyItem struct {
	key      string
	handlers []crawler.MessageHandler
	hseq     uint64
}

// fifo 是按放入顺序取出的队列 (头下标 + 偶尔整理, 取出是 O(1))。
type fifo struct {
	items []*earlyItem
	head  int
}

func (q *fifo) push(it *earlyItem) { q.items = append(q.items, it) }

func (q *fifo) pop() *earlyItem {
	if q.head >= len(q.items) {
		return nil
	}
	it := q.items[q.head]
	q.items[q.head] = nil
	q.head++
	if q.head >= len(q.items) {
		q.items, q.head = nil, 0
	} else if q.head > 256 && q.head*2 > len(q.items) {
		q.items = append([]*earlyItem(nil), q.items[q.head:]...)
		q.head = 0
	}
	return it
}

func (q *fifo) len() int { return len(q.items) - q.head }

// DOMStream 是并行 DOM 的协调者。
type DOMStream struct {
	sc    *Scanner
	opt   DOMStreamOptions
	wctx  context.Context // 工作协程用: 扫描的 ctx + 后台标记, 永远不会被 Stop 取消
	lanes int

	absorbMu sync.Mutex // 串行化 absorb (协调协程与 CrawlEnded)
	pc, gc   int

	mu         sync.Mutex
	ix         *domIndex
	buckets    [domKeepN + 1]fifo
	queued     map[string]*earlyItem
	nQueued    int
	resumeQ    []resumeItem
	records    map[string]*domRecord
	depKeys    []string
	depCount   int
	latched    bool
	crawlEnded bool
	stopped    bool
	lastGov    int
	lastGovT   time.Time
	workers    int

	govMu   sync.Mutex
	lowered bool
	govDone bool

	// noWorkers 为真时 CrawlEnded 不补启工作协程: 重放测试自己同步地驱动 pick / runWork。
	noWorkers bool

	halted       atomic.Bool
	consecFail   atomic.Int32
	blockedTotal atomic.Int32

	wmu sync.Mutex
	wch chan struct{}

	stopCh      chan struct{}
	wg          sync.WaitGroup
	quiesceOnce sync.Once
	stopCalls   atomic.Int32
	allDone     chan struct{} // 所有协程退出 (Quiesce 之后才有)
	finished    chan struct{} // 全部退出且独立上下文已销毁

	startFinds int
	lastProg   time.Time

	absorbed, earlyPages, earlyIndep, earlyDep, earlyDone, earlyLoads atomic.Int64
	earlyBlocked, earlyFailed, earlyFinds, queueDropped, unreleased   atomic.Int64
	recordsCap, panics                                                atomic.Int64
	finalSkipped, finalDelta, finalFresh, finalDeltaLoads             atomic.Int64
	finalR1, finalFrag, finalMsg, finalQuery                          atomic.Int64
	finalStale, finalStaleDiff                                        atomic.Int64
}

type resumeItem struct {
	key string
	rec *domRecord
}

// StartDOMStream 启动并行 DOM。条件不满足时返回 nil (调用方按默认顺序走)。
func (s *Scanner) StartDOMStream(ctx context.Context, opt DOMStreamOptions) *DOMStream {
	if s.ver == nil || opt.Pool < 2 || opt.Feed == nil || ctx.Err() != nil {
		return nil
	}
	d := s.newDOMStream(ctx, opt)
	d.launch()
	return d
}

// newDOMStream 只造对象, 不启动任何协程 (重放测试自己一步一步驱动它)。
func (s *Scanner) newDOMStream(ctx context.Context, opt DOMStreamOptions) *DOMStream {
	opt.fill()
	d := &DOMStream{
		sc:       s,
		opt:      opt,
		wctx:     verify.WithBackground(ctx),
		lanes:    overlapLanes(opt.Pool, opt.Concurrency, opt.CrawlUsesBrowser),
		ix:       newDOMIndex(),
		queued:   map[string]*earlyItem{},
		records:  map[string]*domRecord{},
		wch:      make(chan struct{}),
		stopCh:   make(chan struct{}),
		finished: make(chan struct{}),
		lastProg: opt.Now(),
		lastGovT: opt.Now(),
	}
	d.startFinds = s.domFindingCount()
	return d
}

// launch 让车道上限生效并启动协调协程和重叠期的工作协程。
func (d *DOMStream) launch() {
	if d.opt.Gov != nil {
		d.opt.Gov.SetBackgroundLanes(d.lanes)
	}
	d.mu.Lock()
	d.wg.Add(1 + d.lanes)
	d.workers = d.lanes
	d.mu.Unlock()
	go d.coordinate()
	for i := 0; i < d.lanes; i++ {
		go d.worker()
	}
}

// Lanes 返回重叠期 DOM 最多占用的标签页数。
func (d *DOMStream) Lanes() int {
	if d == nil {
		return 0
	}
	return d.lanes
}

// domFindingCount 是目前登记的 DOM 型发现数 (只用于统计提前阶段的产出)。
func (s *Scanner) domFindingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, f := range s.findings {
		if f.Kind == model.KindDOM {
			n++
		}
	}
	return n
}

func (d *DOMStream) logf(format string, args ...any)     { d.opt.Logf(format, args...) }
func (d *DOMStream) verbosef(format string, args ...any) { d.opt.Verbosef(format, args...) }

// ---- 唤醒 ----

// wakeChan 返回当前的唤醒通道; 工作协程要在 pick 之前取, 避免丢唤醒。
func (d *DOMStream) wakeChan() <-chan struct{} {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	return d.wch
}

func (d *DOMStream) wakeAll() {
	d.wmu.Lock()
	close(d.wch)
	d.wch = make(chan struct{})
	d.wmu.Unlock()
}

// ---- 协调协程 ----

func (d *DOMStream) coordinate() {
	defer d.wg.Done()
	t := time.NewTicker(d.opt.Tick)
	defer t.Stop()
	for {
		select {
		case <-d.wctx.Done():
			return
		case <-d.stopCh:
			return
		case <-t.C:
		}
		d.mu.Lock()
		ended := d.crawlEnded
		d.mu.Unlock()
		if !ended {
			d.absorb()
		}
		d.progress()
	}
}

func (d *DOMStream) progress() {
	now := d.opt.Now()
	if now.Sub(d.lastProg) < domProgressEvery {
		return
	}
	d.lastProg = now
	st := d.Stats()
	d.verbosef("Parallel DOM progress: %d pages done early, %d queued, %d browser loads, %d findings in early phase, failed/blocked %d/%d",
		st.EarlyDone, st.Queued, st.EarlyLoads, d.sc.domFindingCount()-d.startFinds, st.EarlyFailed, st.EarlyBlocked)
}

// feed 取一批新事件; 爬虫那一侧出任何问题都不能拖垮扫描 (panic 视为停用提前检测)。
func (d *DOMStream) feed() (pts []*model.InjectionPoint, pages []crawler.DonePage, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			d.verbosef("Parallel DOM: error reading crawl events (%v), early checking disabled", r)
			d.halted.Store(true)
			pts, pages, ok = nil, nil, false
		}
	}()
	var np, ng int
	pts, pages, np, ng = d.opt.Feed(d.pc, d.gc)
	d.pc, d.gc = np, ng
	return pts, pages, true
}

// absorb 消化新增的注入点和完成页面, 让工作协程有活干。
func (d *DOMStream) absorb() {
	d.absorbMu.Lock()
	defer d.absorbMu.Unlock()
	d.absorbLocked()
}

// absorbLocked 要求调用方已持有 absorbMu。
func (d *DOMStream) absorbLocked() {
	pts, pages, ok := d.feed() // 读爬虫的锁在 d.mu 之外拿, 两把锁不嵌套
	if !ok || (len(pts) == 0 && len(pages) == 0) {
		return
	}
	d.mu.Lock()
	if d.ix == nil || d.stopped {
		d.mu.Unlock()
		return
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.verbosef("Parallel DOM: error processing crawl events (%v), early checking disabled", r)
				d.halted.Store(true)
			}
		}()
		for _, p := range pts {
			d.ix.AddPoint(p)
		}
		for _, p := range pages {
			d.ix.AddPage(p)
			d.absorbed.Add(1)
			key := stripFragment(p.URL)
			if it, ok := d.queued[key]; ok {
				// 已在排队: 只把更晚写入的消息处理器记上 (名字放行时现算)
				if len(p.Handlers) > 0 && p.Seq >= it.hseq {
					it.handlers, it.hseq = p.Handlers, p.Seq
				}
				continue
			}
			if _, ok := d.records[key]; ok {
				continue
			}
			if d.nQueued >= d.opt.QueueCap {
				d.queueDropped.Add(1) // 留给收尾阶段, 不丢
				continue
			}
			_, depth := d.ix.Plan(key, d.ix.MinedOf(key))
			it := &earlyItem{key: key, handlers: p.Handlers, hseq: p.Seq}
			d.buckets[depth].push(it)
			d.queued[key] = it
			d.nQueued++
		}
		d.ix.Rerank()
		d.governLocked()
	}()
	d.mu.Unlock()
	d.wakeAll()
}

// governLocked 是悔恨闸: 依赖全站排名的页面提前检测之后, 排名前缀又变了, 现算它们里有多少
// 要补测。比例超过阈值就不再放行依赖页面 (独立页面不受影响)。只在排名前缀真的动过、
// 且距上次检查满 2 秒时才算。调用方须持有 d.mu; 只读账的 view, 不拿账的锁。
func (d *DOMStream) governLocked() {
	if d.latched || d.crawlEnded || len(d.depKeys) < d.opt.GovMin {
		return
	}
	moved := false
	for k := 1; k <= domKeepN; k++ {
		if d.ix.lastChange[k] > d.lastGov {
			moved = true
			break
		}
	}
	now := d.opt.Now()
	if !moved || now.Sub(d.lastGovT) < domGovEvery {
		return
	}
	d.lastGov = d.ix.Pages()
	d.lastGovT = now
	owed := 0
	for _, k := range d.depKeys {
		rec := d.records[k]
		if rec == nil {
			continue
		}
		v := rec.snapshot()
		if !v.r1Done {
			continue
		}
		names, _ := d.ix.Plan(k, d.ix.MinedOf(k))
		for _, n := range names {
			if !fragCovered(v.frag, n) {
				owed++
				break
			}
		}
	}
	if float64(owed) > d.opt.GovTheta*float64(len(d.depKeys)) {
		d.latched = true
		d.logf("Parallel DOM: site-wide parameter name ranking is still changing (%d/%d early-checked pages need a re-check); no more early checks for pages that depend on the ranking, the rest is left to the DOM phase after the crawl", owed, len(d.depKeys))
	}
}

// ---- 取活 ----

type domWork struct {
	key    string
	target DOMTarget
	rec    *domRecord
	o1     bool // 取活时抓取还没结束
}

// targetFor 按当前索引为 key 造一个检测目标 (和 BuildDOMTargets 里同一批函数)。调用方须持有 d.mu。
func (d *DOMStream) targetFor(key string, handlers []crawler.MessageHandler) (DOMTarget, int, []string) {
	mined := d.ix.MinedOf(key)
	_, depth := d.ix.Plan(key, mined)
	t := DOMTarget{URL: key, Params: mergeDOMNames(d.ix.OwnNames(key), mined, d.ix.Top(), domTargetParamKeep)}
	if len(handlers) > 0 {
		t.MsgShapes = BuildMessageShapes(handlers, msgShapeTaintPlaceholder)
	}
	return t, depth, mined
}

// pick 挑下一件可以做的活。深度小的桶先走; 深度大于 0 的桶要排名前缀结算了才放行
// (抓取结束之后不再设闸)。
func (d *DOMStream) pick() (domWork, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.halted.Load() || d.ix == nil {
		return domWork{}, false
	}
	// 续测 (抓取结束后才有): 已有账的页面补做留着的查询串轮。不新建账, 不受账数量封顶限制。
	if len(d.resumeQ) > 0 {
		ri := d.resumeQ[0]
		d.resumeQ[0] = resumeItem{}
		d.resumeQ = d.resumeQ[1:]
		t, _, _ := d.targetFor(ri.key, ri.rec.handlers)
		return domWork{key: ri.key, target: t, rec: ri.rec}, true
	}
	if len(d.records) >= d.opt.MaxRecords {
		return domWork{}, false
	}
	for b := 0; b <= domKeepN; b++ {
		if b > 0 && !d.crawlEnded {
			if d.latched || d.depCount >= d.opt.DepCap ||
				float64(d.depCount) >= d.opt.DepFrac*float64(d.ix.Pages()) || !d.ix.Settled(d.opt.Gate, b) {
				continue
			}
		}
		q := &d.buckets[b]
		for {
			it := q.pop()
			if it == nil {
				break
			}
			if _, ok := d.records[it.key]; ok {
				delete(d.queued, it.key)
				d.nQueued--
				continue
			}
			t, depth, mined := d.targetFor(it.key, it.handlers)
			if depth != b {
				// 自带名字增长 / 排名变动让依赖深度变了: 放进新的桶, 之后再看
				d.buckets[depth].push(it)
				continue
			}
			delete(d.queued, it.key)
			d.nQueued--
			rec := &domRecord{dep: depth > 0, mined: mined, handlers: it.handlers}
			d.records[it.key] = rec
			if rec.dep {
				d.depKeys = append(d.depKeys, it.key)
				if !d.crawlEnded {
					d.depCount++
				}
			}
			return domWork{key: it.key, target: t, rec: rec, o1: !d.crawlEnded}, true
		}
	}
	return domWork{}, false
}

func (d *DOMStream) worker() {
	defer d.wg.Done()
	idle := time.NewTimer(domWorkerIdleRecheck)
	defer idle.Stop()
	for {
		if d.wctx.Err() != nil {
			return
		}
		select {
		case <-d.stopCh:
			return
		default:
		}
		wake := d.wakeChan()
		w, ok := d.pick()
		if ok {
			d.runWork(w)
			continue
		}
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(domWorkerIdleRecheck)
		select {
		case <-d.wctx.Done():
			return
		case <-d.stopCh:
			return
		case <-wake:
		case <-idle.C:
		}
	}
}

// lowerPriority 第一次有工作协程拿到活时降低浏览器优先级 (只一次, Stop 之后不再降)。
func (d *DOMStream) lowerPriority() {
	if d.opt.Gov == nil {
		return
	}
	d.govMu.Lock()
	defer d.govMu.Unlock()
	if d.lowered || d.govDone || d.halted.Load() {
		return
	}
	d.lowered = true
	d.opt.Gov.SetOverlapLowPriority(true)
}

func (d *DOMStream) restorePriority() {
	if d.opt.Gov == nil {
		return
	}
	d.govMu.Lock()
	defer d.govMu.Unlock()
	if d.lowered {
		d.lowered = false
		d.opt.Gov.SetOverlapLowPriority(false)
	}
}

func (d *DOMStream) runWork(w domWork) {
	d.lowerPriority()
	rec := w.rec
	rec.mu.Lock()
	defer rec.mu.Unlock()

	ph := domPhase{
		early:          true,
		stop:           d.stopCh,
		abort:          d.halted.Load,
		onEarlyBlocked: d.noteEarlyBlocked,
		onEarlyFailed:  d.noteEarlyFailed,
		onEarlyOK:      func() { d.consecFail.Store(0) },
		onLoad:         func(domLoadKind) { d.earlyLoads.Add(1) },
	}
	if rec.dep && w.o1 {
		// 名字依赖全站排名、抓取还在进行: 片段里多带一份保留名单, 查询串轮留到抓取结束之后
		ph.reserve = domReserveNames()
		ph.deferQuery = true
	}
	hadR1 := rec.r1Done
	complete := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.panics.Add(1)
				rec.poisoned = true
				rec.publishLocked()
				d.verbosef("Parallel DOM: error checking %s (%v); the page will be fully re-checked in the DOM phase after the crawl", w.key, r)
			}
		}()
		complete = d.sc.scanDOMIncremental(d.wctx, w.target, rec, ph)
	}()
	if rec.r1Done && !hadR1 {
		d.earlyPages.Add(1)
		if rec.dep {
			d.earlyDep.Add(1)
		} else {
			d.earlyIndep.Add(1)
		}
	}
	if complete && !rec.poisoned && !rec.deferred {
		d.earlyDone.Add(1)
	}
	// 抓取已经结束、这一页的查询串轮却被留下了: 补进续测队列
	if v := rec.snapshot(); v.deferred && v.r1Done && !v.abandoned && !v.poisoned && v.blockedEarly == 0 {
		d.mu.Lock()
		if d.crawlEnded && !d.stopped && d.ix != nil {
			d.resumeQ = append(d.resumeQ, resumeItem{key: w.key, rec: rec})
		}
		d.mu.Unlock()
		d.wakeAll()
	}
}

func (d *DOMStream) noteEarlyBlocked() {
	d.earlyBlocked.Add(1)
	if int(d.blockedTotal.Add(1)) >= blockedThreshold {
		d.halt("Parallel DOM: early checks blocked by WAF %d times; stopping early checks, the rest is left to the DOM phase after the crawl (which decides whether to give up as usual)", blockedThreshold)
	}
}

func (d *DOMStream) noteEarlyFailed(err error) {
	d.earlyFailed.Add(1)
	if err != nil && verify.IsNoBackgroundContext(err) {
		d.halt("Parallel DOM: cannot create a separate browser context (%v); no early checks, using the default flow (DOM checks after the crawl).", err)
		return
	}
	if n := int(d.consecFail.Add(1)); n >= d.opt.EarlyFailHalt {
		d.halt("Parallel DOM: early checks failed %d times in a row (browser busy or not responding); stopping early checks, the rest is left to the DOM phase after the crawl", n)
	}
}

// halt 停用提前检测 (只一次): 后面的页面都留给收尾阶段; 同时马上把浏览器优先级恢复,
// 没有提前检测在跑了, 没必要再拖慢抓取。
func (d *DOMStream) halt(format string, args ...any) {
	if !d.halted.CompareAndSwap(false, true) {
		return
	}
	d.logf(format, args...)
	d.restorePriority()
	d.wakeAll()
}

// ---- 抓取结束 ----

// CrawlEnded 通知抓取已结束 (幂等)。最后消化一次事件, 排名此刻即最终排名; 闸门 / 依赖上限 / 悔恨闸
// 全部撤掉, 排队的页面和只有注入点没有页面事件的目标全部放行, 车道上限撤掉并补足工作协程。
// 不等待任何东西 —— 提前检测在抓取结束后继续跑, 和反射型侦察的收尾同时进行。
func (d *DOMStream) CrawlEnded() {
	if d == nil {
		return
	}
	d.absorbMu.Lock()
	d.mu.Lock()
	if d.crawlEnded || d.stopped {
		d.mu.Unlock()
		d.absorbMu.Unlock()
		return
	}
	d.mu.Unlock()
	if !d.halted.Load() {
		d.absorbLocked()
	}
	d.mu.Lock()
	if d.stopped || d.ix == nil {
		d.mu.Unlock()
		d.absorbMu.Unlock()
		return
	}
	d.crawlEnded = true
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.verbosef("Parallel DOM: error sorting the queue at crawl end (%v), early checking disabled", r)
				d.halted.Store(true)
			}
		}()
		// 只有注入点、没有页面事件的目标 (表单提交地址之类): 最终目标里也有它们。
		var keys []string
		for key := range d.ix.own {
			if _, ok := d.records[key]; ok {
				continue
			}
			if _, ok := d.queued[key]; ok {
				continue
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if d.nQueued >= d.opt.QueueCap {
				d.queueDropped.Add(1)
				continue
			}
			_, depth := d.ix.Plan(key, d.ix.MinedOf(key))
			it := &earlyItem{key: key}
			d.buckets[depth].push(it)
			d.queued[key] = it
			d.nQueued++
		}
		// 提前阶段把查询串轮留下的页面: 名字现在是最终的了, 续测
		var resume []string
		for key, rec := range d.records {
			v := rec.snapshot()
			if v.deferred && v.r1Done && !v.abandoned && !v.poisoned && v.blockedEarly == 0 {
				resume = append(resume, key)
			}
		}
		sort.Strings(resume)
		for _, key := range resume {
			d.resumeQ = append(d.resumeQ, resumeItem{key: key, rec: d.records[key]})
		}
	}()
	extra := 0
	if d.opt.Pool > d.workers && !d.noWorkers {
		extra = d.opt.Pool - d.workers
		d.wg.Add(extra)
		d.workers += extra
	}
	earlyDone, dep := d.earlyDone.Load(), d.earlyDep.Load()
	d.mu.Unlock()
	d.absorbMu.Unlock()

	if d.opt.Gov != nil {
		d.opt.Gov.SetBackgroundLanes(0)
	}
	for i := 0; i < extra; i++ {
		go d.worker()
	}
	d.logf("Parallel DOM: crawl finished, %d pages checked early (%d of them depend on the site-wide parameter name ranking); lifting the tab limit and checking the remaining pages alongside the end of reflected recon.", earlyDone, dep)
	d.wakeAll()
}

// ---- 停止 ----

// Quiesce 叫停但不等待: 不再放行新页面, 工作协程做完手头这一步就退出 (不取消任何在途的访问 ——
// 取消会把一次确认到一半的访问当成失败, 记成较低的置信度); 马上恢复浏览器优先级、撤掉车道上限。
// 还在手头那一步上的协程持有页面账的锁, 收尾阶段拿账锁时会等它们, 所以收尾阶段可以立刻开始,
// 不必干等它们做完 (一个页面的"一步"可能含一串载荷确认, 长达十几秒, 干等会让其余标签页空转)。
// 独立的浏览器上下文等全部协程退出之后才销毁。幂等。
func (d *DOMStream) Quiesce() {
	if d == nil {
		return
	}
	d.quiesceOnce.Do(func() {
		d.mu.Lock()
		d.stopped = true
		close(d.stopCh)
		var left int64
		for i := range d.buckets {
			left += int64(d.buckets[i].len())
			d.buckets[i] = fifo{}
		}
		if len(d.records) >= d.opt.MaxRecords {
			d.recordsCap.Store(left) // 账数量封顶: 这些页面没能建账, 留给收尾阶段
		}
		left += int64(len(d.resumeQ))
		d.unreleased.Store(left)
		d.queued, d.nQueued, d.resumeQ = map[string]*earlyItem{}, 0, nil
		d.depKeys = nil
		d.mu.Unlock()
		d.wakeAll()

		d.allDone = make(chan struct{})
		go func() { d.wg.Wait(); close(d.allDone) }()

		d.earlyFinds.Store(int64(d.sc.domFindingCount() - d.startFinds))
		if d.opt.Gov != nil {
			d.opt.Gov.SetBackgroundLanes(0)
		}
		d.restorePriority()
		d.govMu.Lock()
		d.govDone = true
		d.govMu.Unlock()
		d.mu.Lock()
		d.ix = nil // 索引不再需要, 放掉
		d.mu.Unlock()

		go func() {
			<-d.allDone
			if d.opt.Gov != nil {
				d.opt.Gov.ReleaseBackgroundContext()
			}
			close(d.finished)
		}()
	})
}

// Stop 叫停并等协程退出。没有先调过 Quiesce 时, 第一次调用最多等 StopWait 就返回
// (没做完的协程继续把手头这一步做完, 收尾阶段会等它们); 先调过 Quiesce、或者第二次及以后的调用
// (出报告之前 / Run 返回时的兜底) 无条件等到全部退出。可在 ctx 取消之后安全调用。
func (d *DOMStream) Stop() DOMStreamStats {
	if d == nil {
		return DOMStreamStats{}
	}
	bounded := !d.quiesced() && d.stopCalls.Add(1) == 1
	d.Quiesce()
	if bounded {
		timer := time.NewTimer(d.opt.StopWait)
		select {
		case <-d.allDone:
			<-d.finished // 全部退出之后上下文马上销毁, 这里等它完成
		case <-timer.C:
		}
		timer.Stop()
	} else {
		<-d.finished
	}
	return d.Stats()
}

func (d *DOMStream) quiesced() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stopped
}

// Stats 返回当前统计快照 (运行中也可调用)。
func (d *DOMStream) Stats() DOMStreamStats {
	if d == nil {
		return DOMStreamStats{}
	}
	d.mu.Lock()
	queued, records, latched := d.nQueued, len(d.records), d.latched
	d.mu.Unlock()
	return DOMStreamStats{
		Absorbed:   d.absorbed.Load(),
		EarlyPages: d.earlyPages.Load(), EarlyIndep: d.earlyIndep.Load(), EarlyDep: d.earlyDep.Load(),
		EarlyDone: d.earlyDone.Load(), EarlyLoads: d.earlyLoads.Load(),
		EarlyBlocked: d.earlyBlocked.Load(), EarlyFailed: d.earlyFailed.Load(), EarlyFinds: d.earlyFinds.Load(),
		QueueDropped: d.queueDropped.Load(), Unreleased: d.unreleased.Load(),
		RecordsCap: d.recordsCap.Load(), Panics: d.panics.Load(),
		Queued: queued, Records: records, Latched: latched, Halted: d.halted.Load(),
		FinalSkipped: d.finalSkipped.Load(), FinalDelta: d.finalDelta.Load(), FinalFresh: d.finalFresh.Load(),
		FinalDeltaLoads: d.finalDeltaLoads.Load(), FinalR1: d.finalR1.Load(), FinalFrag: d.finalFrag.Load(),
		FinalMsg: d.finalMsg.Load(), FinalQuery: d.finalQuery.Load(),
		FinalStale: d.finalStale.Load(), FinalStaleDiff: d.finalStaleDiff.Load(),
	}
}

// recordFor 返回页面的账 (没有则 nil)。
func (d *DOMStream) recordFor(key string) *domRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.records[key]
}

// String 便于排查。
func (st DOMStreamStats) String() string {
	return fmt.Sprintf("early=%d(indep %d dep %d done %d) loads=%d blocked=%d failed=%d dropped=%d final skip=%d delta=%d fresh=%d",
		st.EarlyPages, st.EarlyIndep, st.EarlyDep, st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.QueueDropped, st.FinalSkipped, st.FinalDelta, st.FinalFresh)
}
