package scanner

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// ---- 测试台 ----

// fakeFeed 模拟爬虫的完成页面日志: 只增不减, 按游标读取。
type fakeFeed struct {
	mu    sync.Mutex
	pts   []*model.InjectionPoint
	pages []crawler.DonePage
	seq   uint64
}

func (f *fakeFeed) Feed(pc, gc int) ([]*model.InjectionPoint, []crawler.DonePage, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if pc < 0 || pc > len(f.pts) {
		pc = len(f.pts)
	}
	if gc < 0 || gc > len(f.pages) {
		gc = len(f.pages)
	}
	return append([]*model.InjectionPoint(nil), f.pts[pc:]...), append([]crawler.DonePage(nil), f.pages[gc:]...), len(f.pts), len(f.pages)
}

// page 登记一个完成页面 (mined 非空时领一个 Seq, 与爬虫一致)。
func (f *fakeFeed) page(u string, mined []string, h []crawler.MessageHandler) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var seq uint64
	if len(mined) > 0 || len(h) > 0 {
		f.seq++
		seq = f.seq
	}
	f.pages = append(f.pages, crawler.DonePage{URL: u, Mined: mined, Handlers: h, Seq: seq})
}

func (f *fakeFeed) point(u, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pts = append(f.pts, dnPoint(u, name))
}

// finalTargets 按抓取结束时的真相造最终目标 (原样的 BuildDOMTargets)。
func (f *fakeFeed) finalTargets() []DOMTarget {
	f.mu.Lock()
	defer f.mu.Unlock()
	var pages []string
	js := map[string][]string{}
	jsSeq := map[string]uint64{}
	hs := map[string][]crawler.MessageHandler{}
	hsSeq := map[string]uint64{}
	for _, p := range f.pages {
		pages = append(pages, p.URL)
		if len(p.Mined) > 0 && p.Seq >= jsSeq[p.URL] {
			js[p.URL], jsSeq[p.URL] = p.Mined, p.Seq
		}
		if len(p.Handlers) > 0 && p.Seq >= hsSeq[p.URL] {
			hs[p.URL], hsSeq[p.URL] = p.Handlers, p.Seq
		}
	}
	return BuildDOMTargets(pages, f.pts, js, hs)
}

type streamEnv struct {
	t    *testing.T
	f    *fakeDOM
	s    *Scanner
	feed *fakeFeed
	gov  *fakeGov
	opt  DOMStreamOptions
	d    *DOMStream
}

func newStreamEnv(t *testing.T) *streamEnv {
	t.Helper()
	f := newFakeDOM()
	s := newTestScanner(f)
	feed := &fakeFeed{}
	gov := &fakeGov{}
	return &streamEnv{t: t, f: f, s: s, feed: feed, gov: gov, opt: DOMStreamOptions{
		Pool: 4, Concurrency: 10, CrawlUsesBrowser: true,
		Feed: feed.Feed, Gov: gov,
		Tick:     5 * time.Millisecond,
		StopWait: 2 * time.Second,
		Gate:     GateParams{Warmup: 6, Stable: 12},
	}}
}

func (e *streamEnv) start(ctx context.Context) *DOMStream {
	e.t.Helper()
	e.d = e.s.StartDOMStream(ctx, e.opt)
	if e.d == nil {
		e.t.Fatal("StartDOMStream 返回了 nil")
	}
	e.t.Cleanup(func() {
		e.d.Stop()
		e.d.Stop()
	})
	return e.d
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等不到: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func names(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%02d", prefix, i)
	}
	return out
}

func domURL(i int) string { return fmt.Sprintf("http://dom.test/s/p%03d", i) }

// 凑满 12 个自有名字的页面不依赖全站排名, 提前检测; 收尾阶段账上证明做完, 一次访问都不再发。
func TestStreamIndependentPagesRunEarlyAndFinalSkips(t *testing.T) {
	e := newStreamEnv(t)
	d := e.start(context.Background())
	const n = 8
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("m%d_", i), 12), nil)
		// 每个页面用自己的 sink 名: 同一种 "来源 -> sink" 模式最多报 4 条, 共用 sink 会被折叠
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("m%d_03", i), fmt.Sprintf("sinkA%d", i)}, {"location.search:" + fmt.Sprintf("m%d_05", i), fmt.Sprintf("sinkB%d", i)}}
	}
	waitUntil(t, "独立页面提前做完", func() bool { return d.Stats().EarlyDone >= n })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyIndep != n || st.EarlyDep != 0 {
		t.Fatalf("应当全是独立页面: %+v", st)
	}
	if lanes, prio, rel := e.gov.snapshot(); len(lanes) < 2 || lanes[0] != 2 || lanes[len(lanes)-1] != 0 || len(prio) != 2 || !prio[0] || prio[1] || rel != 1 {
		// 车道: 开始 2 条 (并发 10 / 5), 抓取结束撤掉; 优先级先降后恢复; 上下文释放一次
		t.Fatalf("治理调用不对: lanes=%v prio=%v released=%d", lanes, prio, rel)
	}
	before := len(e.f.callLog())
	finds := len(e.s.Findings())
	if finds != 2*n {
		t.Fatalf("提前阶段应当发现 %d 条, 实际 %d (%q)", 2*n, finds, findingTuples(e.s.Findings()))
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != n || st.FinalDelta != 0 || st.FinalFresh != 0 {
		t.Fatalf("收尾阶段应当全部跳过: %+v", st)
	}
	if after := len(e.f.callLog()); after != before {
		t.Fatalf("收尾阶段不该再有访问: %d -> %d", before, after)
	}
	for _, c := range e.f.callLog() {
		if !c.BG && c.Kind != "confirm" {
			t.Fatalf("提前阶段的访问都应当带后台标记: %s", c)
		}
	}
}

// 依赖排名的页面: 排名没结算之前不放行; 结算之后只做第一轮 (片段带保留名单, 查询串留着),
// 抓取结束后续测查询串轮, 收尾阶段跳过。
func TestStreamDependentPagesWaitForGateThenDeferQuery(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.Gate = GateParams{Warmup: 10, Stable: 20}
	d := e.start(context.Background())

	// 5 个页面: 预热不足 (需要 10), 不放行
	for i := 0; i < 5; i++ {
		e.feed.page(domURL(i), []string{"alpha", "beta", "gamma"}, nil)
	}
	waitUntil(t, "消化 5 页", func() bool { return d.Stats().Absorbed >= 5 })
	time.Sleep(60 * time.Millisecond)
	if st := d.Stats(); st.EarlyPages != 0 || len(e.f.callLog()) != 0 {
		t.Fatalf("预热不足不该放行: %+v calls=%d", st, len(e.f.callLog()))
	}
	// 再来 40 个同样的页面: 排名前缀稳定够久, 依赖页面放行
	for i := 5; i < 45; i++ {
		e.feed.page(domURL(i), []string{"alpha", "beta", "gamma"}, nil)
	}
	waitUntil(t, "依赖页面提前做第一轮", func() bool { return d.Stats().EarlyDep >= 3 })
	for _, c := range e.f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			t.Fatalf("抓取还在进行时依赖页面不该做查询串轮: %s", c)
		}
		if c.Kind == "vws" && strings.Contains(c.URL, "#?") {
			// 第一轮的片段里带了保留名单: redirect 是保留名单里的名字
			if !strings.Contains(c.URL, "redirect=") {
				t.Fatalf("依赖页面第一轮的片段应当带保留名单: %s", c.URL)
			}
		}
	}
	d.CrawlEnded()
	// 抓取结束: 续测查询串轮 + 还没放行的页面全部放行
	waitUntil(t, "全部做完", func() bool {
		st := d.Stats()
		return st.EarlyDone >= 45 && st.Queued == 0
	})
	st := d.Stop()
	if st.Latched {
		t.Fatalf("排名稳定, 不该触发悔恨闸: %+v", st)
	}
	var sawQuery bool
	for _, c := range e.f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			sawQuery = true
		}
	}
	if !sawQuery {
		t.Fatal("抓取结束后应当续测查询串轮")
	}
	targets := e.feed.finalTargets()
	n0 := len(e.f.callLog())
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 45 || st.FinalDelta+st.FinalFresh != 0 {
		t.Fatalf("名字稳定时收尾阶段应当全部跳过: %+v", st)
	}
	if len(e.f.callLog()) != n0 {
		t.Fatalf("收尾阶段不该再有访问")
	}
}

// 队列满了: 溢出的页面直接留给收尾阶段 (整页照旧), 一个都不丢; 收尾阶段探测过的 (页面, 位置, 名字) 是默认流程的超集。
func TestStreamQueueOverflowIsDeferredNotDropped(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.QueueCap = 3
	e.opt.Pool = 2 // 一个工作协程, 处理得慢一点
	e.f.latency = 3 * time.Millisecond
	d := e.start(context.Background())
	const n = 20
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("o%d_", i), 12), nil)
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("o%d_01", i), fmt.Sprintf("sink%d", i)}}
	}
	// 一次性登记, 协调协程一次消化: 超出队列容量的直接记为溢出
	waitUntil(t, "消化", func() bool { return d.Stats().Absorbed >= n })
	d.CrawlEnded()
	st := d.Stop()
	if st.QueueDropped == 0 {
		t.Fatalf("应当有溢出: %+v", st)
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if got := st.FinalSkipped + st.FinalDelta + st.FinalFresh; got != n {
		t.Fatalf("收尾阶段应当覆盖全部 %d 个页面: %+v", n, st)
	}
	// 与默认流程对照
	g := newFakeDOM()
	for k, v := range e.f.vulns {
		g.vulns[k] = v
	}
	gs := newTestScanner(g)
	gs.ScanDOM(context.Background(), targets)
	if miss := diffKeys(g.probed(), e.f.probed()); len(miss) > 0 {
		t.Fatalf("探测过的 (页面, 位置, 名字) 应当是默认流程的超集, 缺: %v", miss)
	}
	if a, b := findingTuples(gs.Findings()), findingTuples(e.s.Findings()); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("发现不一致\n默认 %q\n并行 %q", a, b)
	}
}

// 提前阶段连续被拦 3 次就停用; 全程不碰全局拦截统计; 被拦的步骤收尾阶段按默认语义重做。
func TestStreamEarlyBlocksHaltAtThreshold(t *testing.T) {
	e := newStreamEnv(t)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG {
			return verifyRes{URL: "http://dom.test/blocked", Blocked: true}, nil, true
		}
		return verifyRes{}, nil, false
	}
	var logs []string
	var lmu sync.Mutex
	e.opt.Logf = func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	d := e.start(context.Background())
	const n = 10
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("b%d_", i), 12), nil)
	}
	waitUntil(t, "停用", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyBlocked < blockedThreshold {
		t.Fatalf("至少被拦 %d 次: %+v", blockedThreshold, st)
	}
	// 开关按主机记; 这个夹具喂进去的页面全在 domURL 的那个主机上。
	if e.s.Stats.Blocked.Load() != 0 || e.s.queryProbeDisabled(hostOf(domURL(0))) {
		t.Fatalf("提前阶段不该碰全局拦截统计 / 停用查询串: blocked=%d", e.s.Stats.Blocked.Load())
	}
	if _, prio, _ := e.gov.snapshot(); len(prio) != 2 || prio[1] {
		t.Fatalf("停用之后优先级应当恢复: %v", prio)
	}
	lmu.Lock()
	var halted bool
	for _, l := range logs {
		halted = halted || strings.Contains(l, "early checks blocked by WAF")
	}
	lmu.Unlock()
	if !halted {
		t.Fatalf("应当记一行停用日志: %q", logs)
	}
	// 收尾阶段: 所有页面按默认语义重做 (这时不带后台标记, 假浏览器不再拦)
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 0 || st.FinalDelta+st.FinalFresh != n {
		t.Fatalf("被拦的页面都应当重做: %+v", st)
	}
	for _, tg := range targets {
		if tg.URL == "" {
			t.Fatal("目标为空")
		}
	}
	if len(e.f.probed()) == 0 {
		t.Fatal("收尾阶段应当探测了名字")
	}
}

// 提前阶段连续失败 5 次停用; 失败的页面不记账; 之后某次成功会把连续计数清零 (这里不测),
// 收尾阶段重做, 发现与默认流程一致。
func TestStreamEarlyFailuresHaltAndFinalRedoes(t *testing.T) {
	e := newStreamEnv(t)
	failing := atomic.Bool{}
	failing.Store(true)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG && failing.Load() {
			if idx%2 == 0 {
				return verifyRes{}, fmt.Errorf("tab crashed"), true
			}
			return verifyRes{}, nil, true // 超时: 什么都没读到
		}
		return verifyRes{}, nil, false
	}
	d := e.start(context.Background())
	const n = 12
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("f%d_", i), 12), nil)
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("f%d_02", i), fmt.Sprintf("sink%d", i)}}
	}
	waitUntil(t, "停用", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyFailed < int64(domEarlyFailHalt) || st.EarlyPages != 0 {
		t.Fatalf("5 次连续失败后停用, 失败的页面不记账: %+v", st)
	}
	failing.Store(false)
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 0 {
		t.Fatalf("失败的页面不该被跳过: %+v", st)
	}
	g := newFakeDOM()
	for k, v := range e.f.vulns {
		g.vulns[k] = v
	}
	gs := newTestScanner(g)
	gs.ScanDOM(context.Background(), targets)
	if a, b := findingTuples(gs.Findings()), findingTuples(e.s.Findings()); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("发现不一致\n默认 %q\n并行 %q", a, b)
	}
	if miss := diffKeys(g.probed(), e.f.probed()); len(miss) > 0 {
		t.Fatalf("探测集合应当是默认流程的超集, 缺: %v", miss)
	}
}

// Stop 不取消在途的一步: 一次长的载荷确认被叫停时照常做完, 发现是已确认 (不是降级的"可能"),
// 恰好一条; 上下文等协程退出之后才销毁; 收尾阶段等账锁而不是抢着重做。
func TestStreamStopDoesNotCancelInflightConfirm(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.StopWait = 50 * time.Millisecond
	started := make(chan struct{})
	var once sync.Once
	var ctxErr atomic.Value
	e.f.confirm = func(ctx context.Context, rawURL, token string) (bool, error) {
		if !strings.Contains(rawURL, "/s/p000") {
			return false, nil
		}
		once.Do(func() { close(started) })
		select {
		case <-time.After(600 * time.Millisecond):
			return true, nil // 慢, 但最终确认了
		case <-ctx.Done():
			ctxErr.Store(ctx.Err())
			return false, ctx.Err()
		}
	}
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?c00", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("c", 12), nil)
	<-started

	t0 := time.Now()
	d.CrawlEnded()
	d.Stop()
	if el := time.Since(t0); el > 400*time.Millisecond {
		t.Fatalf("Stop 最多等 StopWait, 实际 %v", el)
	}
	if _, _, rel := e.gov.snapshot(); rel != 0 {
		t.Fatalf("协程还在做确认, 上下文不该已被销毁")
	}
	// 收尾阶段: 等账锁, 然后发现账已做完, 跳过
	targets := e.feed.finalTargets()
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	// 在途的第一轮 (含那次长确认) 做完并记了账; 被叫停后没轮到的污染 / 查询串由收尾阶段补上, 第一轮不重做
	if st.FinalDelta != 1 || st.FinalR1 != 0 || st.FinalSkipped != 0 {
		t.Fatalf("应当只补缺口、不重做第一轮: %+v", st)
	}
	d.Stop() // 第二次调用无条件等全部退出
	if _, _, rel := e.gov.snapshot(); rel != 1 {
		t.Fatalf("全部退出后上下文应当销毁一次: %d", rel)
	}
	if v := ctxErr.Load(); v != nil {
		t.Fatalf("Stop 不该取消在途的确认: %v", v)
	}
	fs := e.s.Findings()
	if len(fs) != 1 || fs[0].Confidence != model.ConfConfirmed {
		t.Fatalf("应当恰好一条已确认的发现: %q", findingTuples(fs))
	}
}

// ctx 取消: 工作协程都退出, goroutine 数回到基线附近, Stop 幂等。
func TestStreamCancelLeavesNoGoroutines(t *testing.T) {
	for _, phase := range []string{"O1", "O2"} {
		t.Run(phase, func(t *testing.T) {
			runtime.GC()
			base := runtime.NumGoroutine()
			e := newStreamEnv(t)
			e.f.latency = 2 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			d := e.s.StartDOMStream(ctx, e.opt)
			for i := 0; i < 30; i++ {
				e.feed.page(domURL(i), names(fmt.Sprintf("g%d_", i), 12), nil)
			}
			waitUntil(t, "开始干活", func() bool { return d.Stats().EarlyLoads > 0 })
			if phase == "O2" {
				d.CrawlEnded()
			}
			cancel()
			done := make(chan struct{})
			go func() { d.Stop(); d.Stop(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("取消之后 Stop 没有返回")
			}
			waitUntil(t, "goroutine 回到基线", func() bool {
				runtime.GC()
				return runtime.NumGoroutine() <= base+2
			})
		})
	}
}

// 并发上限: 重叠期后台访问不超过车道数; 抓取结束后不超过浏览器池。
func TestStreamConcurrencyBounds(t *testing.T) {
	e := newStreamEnv(t)
	e.f.latency = 4 * time.Millisecond
	d := e.start(context.Background())
	for i := 0; i < 40; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("k%d_", i), 12), nil)
	}
	waitUntil(t, "重叠期干过活", func() bool { return d.Stats().EarlyLoads >= 20 })
	if p := e.f.bgPeak.Load(); p > int32(d.Lanes()) {
		t.Fatalf("重叠期后台访问峰值 %d 超过车道数 %d", p, d.Lanes())
	}
	d.CrawlEnded()
	waitUntil(t, "做完", func() bool { return d.Stats().EarlyDone >= 40 })
	st := d.Stop()
	if p := e.f.peak.Load(); p > 4 {
		t.Fatalf("总并发 %d 超过浏览器池 4", p)
	}
	if d.Lanes() != 2 {
		t.Fatalf("默认并发 10 / 池 4 应当让出 2 个车道: %d", d.Lanes())
	}
	_ = st
}

func TestOverlapLanes(t *testing.T) {
	cases := []struct {
		pool, conc int
		browser    bool
		want       int
	}{
		{4, 10, true, 2}, {4, 4, true, 1}, {4, 1, true, 1}, {8, 40, true, 4}, {8, 10, true, 2},
		{2, 10, true, 1}, {2, 100, true, 1}, {4, 10, false, 4}, {6, 10, false, 6},
	}
	for _, c := range cases {
		if got := overlapLanes(c.pool, c.conc, c.browser); got != c.want {
			t.Errorf("overlapLanes(%d,%d,%v)=%d want %d", c.pool, c.conc, c.browser, got, c.want)
		}
	}
}

// 工作协程 panic: 账作废, 其余页面不受影响, 收尾阶段对作废的页面整页重来。
func TestStreamWorkerPanicPoisonsRecord(t *testing.T) {
	e := newStreamEnv(t)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG && strings.Contains(c.URL, "/s/p001") {
			panic("boom")
		}
		return verifyRes{}, nil, false
	}
	e.f.vulns[domURL(1)] = []fakeVuln{{"location.hash:?w01", "innerHTML"}}
	d := e.start(context.Background())
	for i := 0; i < 4; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("w%d_", i), 12), nil)
	}
	e.feed.page(domURL(1), names("w", 12), nil)
	waitUntil(t, "做完", func() bool { st := d.Stats(); return st.Panics >= 1 && st.EarlyDone >= 3 })
	d.CrawlEnded()
	st := d.Stop()
	if st.Panics != 1 {
		t.Fatalf("panic 一次: %+v", st)
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalFresh != 1 || st.FinalSkipped != 3 {
		t.Fatalf("作废的页面整页重来, 其余跳过: %+v", st)
	}
}

// 悔恨闸: 提前测过的依赖页面里, 排名后来变了需要补测的比例太高, 就不再放行依赖页面。
func TestStreamRegretGovernorLatches(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.Gate = GateParams{Warmup: 5, Stable: 8}
	e.opt.GovMin = 4
	var clock atomic.Int64
	e.opt.Now = func() time.Time { return time.Unix(1_000_000+clock.Load(), 0) }
	var logs []string
	var lmu sync.Mutex
	e.opt.Logf = func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	d := e.start(context.Background())

	// 先造一个稳定排名 (a1..a12), 让依赖页面放行
	for i := 0; i < 30; i++ {
		e.feed.page(domURL(i), names("a", 3), nil) // 只有 3 个脚本名字: 其余 9 个槽位取自全站排名
	}
	// 排名成形发生在上面这一批被消化的那一刻; 再来一批同样的页面, 让它"连续没变"够久
	waitUntil(t, "第一批消化", func() bool { return d.Stats().Absorbed >= 30 })
	for i := 30; i < 60; i++ {
		e.feed.page(domURL(i), names("a", 3), nil)
	}
	waitUntil(t, "依赖页面放行", func() bool { return d.Stats().EarlyDep >= 5 })
	// 之后的页面带来 20 个更高频的新名字 (每个出现在更多页面上), 排名前缀整体换血
	clock.Store(10)
	for i := 100; i < 220; i++ {
		e.feed.page(domURL(i), names("z", 12), nil)
		clock.Add(1)
		time.Sleep(time.Millisecond)
	}
	waitUntil(t, "悔恨闸触发", func() bool { return d.Stats().Latched })
	lmu.Lock()
	ok := false
	for _, l := range logs {
		ok = ok || strings.Contains(l, "parameter name ranking is still changing")
	}
	lmu.Unlock()
	if !ok {
		t.Fatalf("触发时应当记一行日志: %q", logs)
	}
	d.CrawlEnded()
	st := d.Stop()
	if !st.Latched {
		t.Fatalf("%+v", st)
	}
}

func TestStreamStartAndStopAreSafe(t *testing.T) {
	e := newStreamEnv(t)
	if s := e.s.StartDOMStream(context.Background(), DOMStreamOptions{Pool: 1, Feed: e.feed.Feed}); s != nil {
		t.Fatal("池只有 1 个标签页时不启用")
	}
	if s := e.s.StartDOMStream(context.Background(), DOMStreamOptions{Pool: 4}); s != nil {
		t.Fatal("没有 Feed 时不启用")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s := e.s.StartDOMStream(ctx, e.opt); s != nil {
		t.Fatal("ctx 已取消时不启用")
	}
	noVer := New(e.s.cfg, e.s.cli, nil)
	if s := noVer.StartDOMStream(context.Background(), e.opt); s != nil {
		t.Fatal("没有浏览器时不启用")
	}
	var nilStream *DOMStream
	nilStream.CrawlEnded()
	if st := nilStream.Stop(); st.EarlyDone != 0 {
		t.Fatal("nil 的 Stop 应当返回零值")
	}
	if st := nilStream.Stats(); st.Absorbed != 0 {
		t.Fatal("nil 的 Stats 应当返回零值")
	}

	d := e.start(context.Background())
	d.CrawlEnded()
	d.CrawlEnded() // 幂等
	d.Stop()
	d.Stop()
	d.CrawlEnded() // Stop 之后无害
	_ = d.Stats()
}

// 没有账的页面 (d 为 nil) 退化成原样的 ScanDOM。
func TestScanDOMResumeWithNilStreamEqualsScanDOM(t *testing.T) {
	targets := []DOMTarget{{URL: domURL(0), Params: []string{"q"}}, {URL: domURL(1), Params: []string{"id"}}}
	mk := func() (*fakeDOM, *Scanner) {
		f := newFakeDOM()
		f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?q", "innerHTML"}}
		return f, newTestScanner(f)
	}
	fa, sa := mk()
	fb, sb := mk()
	sa.ScanDOM(context.Background(), targets)
	sb.ScanDOMResume(context.Background(), targets, nil)
	if fmt.Sprint(len(fa.callLog())) != fmt.Sprint(len(fb.callLog())) ||
		strings.Join(findingTuples(sa.Findings()), "|") != strings.Join(findingTuples(sb.Findings()), "|") {
		t.Fatal("nil 流应当与 ScanDOM 等价")
	}
}

// 抓取结束后才出现的只有注入点的目标 (表单提交地址): 在尾段被放行并测完。
func TestStreamPointOnlyTargetsAreReleasedAtCrawlEnd(t *testing.T) {
	e := newStreamEnv(t)
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("p", 12), nil)
	for _, n := range names("po", 12) {
		e.feed.point("http://dom.test/form/submit", n)
	}
	waitUntil(t, "消化", func() bool { return d.Stats().Absorbed >= 1 })
	time.Sleep(30 * time.Millisecond)
	d.CrawlEnded()
	waitUntil(t, "点目标做完", func() bool { return d.Stats().EarlyDone >= 2 })
	d.Stop()
	targets := e.feed.finalTargets()
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	if len(targets) != 2 || st.FinalSkipped != 2 {
		t.Fatalf("两个目标都应当被跳过: targets=%d %+v", len(targets), st)
	}
}

// 页面事件之后目标多了自带名字 (后面的页面里才发现的表单): 收尾阶段只补缺口。
func TestStreamLateOwnNamesBecomeFinalDelta(t *testing.T) {
	e := newStreamEnv(t)
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?late", "innerHTML"}, {"location.search:late", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("q", 12), nil)
	waitUntil(t, "提前做完", func() bool { return d.Stats().EarlyDone >= 1 })
	// 抓取过程中又发现这个页面上的一个参数 (只想象成: 另一个页面里的表单指向它)
	e.feed.point(domURL(0), "late")
	waitUntil(t, "消化", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.ix != nil && len(d.ix.OwnNames(domURL(0))) == 1
	})
	d.CrawlEnded()
	d.Stop()
	targets := e.feed.finalTargets()
	// 12 个脚本名字 + late 自带: 自带优先, 挤掉最后一个脚本名字
	n0 := len(e.f.callLog())
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalDelta != 1 || st.FinalFrag != 1 || st.FinalQuery != 1 {
		t.Fatalf("应当一次片段补缺 + 一批查询串补缺: %+v", st)
	}
	fs := strings.Join(findingTuples(e.s.Findings()), "\n")
	if !strings.Contains(fs, "location.hash:?late") || !strings.Contains(fs, "location.search:late") {
		t.Fatalf("补测应当发现 late 上的数据流: %s", fs)
	}
	if got := len(nonConfirm(e.f.callLog()[n0:])); got != 2 {
		t.Fatalf("补缺口应当恰好两次访问: %d", got)
	}
}

// 防止回归: 抓取协程那一侧的 Feed 很慢 / 出 panic 都不能拖垮扫描。
func TestStreamFeedPanicHaltsButDoesNotCrash(t *testing.T) {
	e := newStreamEnv(t)
	var calls atomic.Int32
	e.opt.Feed = func(int, int) ([]*model.InjectionPoint, []crawler.DonePage, int, int) {
		if calls.Add(1) == 2 {
			panic("feed exploded")
		}
		return nil, nil, 0, 0
	}
	d := e.start(context.Background())
	waitUntil(t, "停用", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	d.Stop()
}

// Quiesce 不等待: 手头有一次长确认时马上返回, 收尾阶段可以立刻开始并等那一页的账锁;
// 之后的 Stop 无条件等全部退出, 独立上下文此时才销毁, 发现恰好一条已确认。
func TestStreamQuiesceDoesNotWaitAndStopWaitsForStragglers(t *testing.T) {
	e := newStreamEnv(t)
	started := make(chan struct{})
	var once sync.Once
	e.f.confirm = func(ctx context.Context, rawURL, token string) (bool, error) {
		if !strings.Contains(rawURL, "/s/p000") {
			return false, nil
		}
		once.Do(func() { close(started) })
		select {
		case <-time.After(500 * time.Millisecond):
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?c00", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("c", 12), nil)
	<-started

	t0 := time.Now()
	d.CrawlEnded()
	d.Quiesce()
	d.Quiesce() // 幂等
	if el := time.Since(t0); el > 200*time.Millisecond {
		t.Fatalf("Quiesce 不该等待: %v", el)
	}
	if lanes, prio, rel := e.gov.snapshot(); rel != 0 || len(prio) != 2 || prio[1] || lanes[len(lanes)-1] != 0 {
		t.Fatalf("Quiesce 应当马上恢复优先级和车道, 但上下文要等协程退出: lanes=%v prio=%v released=%d", lanes, prio, rel)
	}
	st := e.s.ScanDOMResume(context.Background(), e.feed.finalTargets(), d)
	if st.FinalDelta != 1 || st.FinalR1 != 0 {
		t.Fatalf("收尾阶段应当等账锁、只补缺口: %+v", st)
	}
	d.Stop()
	if _, _, rel := e.gov.snapshot(); rel != 1 {
		t.Fatalf("Stop 返回时全部协程已退出, 上下文应当已销毁一次: %d", rel)
	}
	if fs := e.s.Findings(); len(fs) != 1 || fs[0].Confidence != model.ConfConfirmed {
		t.Fatalf("应当恰好一条已确认的发现: %q", findingTuples(fs))
	}
}
