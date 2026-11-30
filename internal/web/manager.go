// Package web 提供 rscan 的本地 Web 界面。
//
// 扫描始终在使用者自己的机器上跑, 请求从他们自己的 IP 发出 ——
// 赏金项目常要求登记扫描来源 IP, 托管式扫描满足不了这个要求, 也会让
// 服务方为每一次扫描担责。这里只做界面, 不做代理。
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// State 是一次扫描的状态。
type State string

const (
	StateRunning State = "running"
	StateDone    State = "done"
	StateFailed  State = "failed"
	StateStopped State = "stopped"
)

// Event 是推给界面的一条实时消息。
type Event struct {
	Seq  int             `json:"seq"`
	Kind string          `json:"kind"` // log | crawl | probe | finding | state
	At   time.Time       `json:"at"`
	Text string          `json:"text,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// CrawlTick 是抓取进度。
type CrawlTick struct {
	Done   int    `json:"done"`
	Queued int    `json:"queued"`
	URL    string `json:"url"`
	Note   string `json:"note"`
}

// ProbeTick 是检测进度。
type ProbeTick struct {
	Stage  string `json:"stage"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Param  string `json:"param"`
	Result string `json:"result"`
}

// Scan 是一次扫描的全部记录。
type Scan struct {
	ID       string    `json:"id"`
	Target   string    `json:"target"`
	State    State     `json:"state"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	Error    string    `json:"error,omitempty"`

	// Findings 按发现顺序排列, 编号即下标加一。
	Findings []*model.Finding `json:"findings"`
	Summary  *report.Summary  `json:"summary,omitempty"`

	// Opts 留档这次扫描是怎么配的, 方便"照这个再跑一遍"。
	Opts ScanRequest `json:"opts"`

	// CapHits 是扫描进行中已经撞顶的上限种类 (engine.CapPages 等)。
	//
	// 控制台里的提示会被后面几万条进度冲走, 事件日志也只留最近几千条,
	// 翻回一个跑了几小时的扫描时就看不到那句话了。单独存一份, 界面随时能取。
	// 扫描结束后以 Summary.Coverage 为准。
	CapHits []string `json:"capHits,omitempty"`

	mu      sync.RWMutex
	events  []Event
	seq     int
	subs    map[chan Event]struct{}
	cancel  context.CancelFunc
	maxKeep int

	// pmu 串行化落盘, removed 标记记录已被删除 (都由 pmu 保护)。
	//
	// 落盘现在有两个写手 (定期存档和收尾), 不串行的话较早取的快照可能盖掉较新的;
	// 已经删掉的记录也不能被还在收尾的扫描再写回磁盘。
	pmu     sync.Mutex
	removed bool
}

// ScanRequest 是界面发起一次扫描时给的参数。
type ScanRequest struct {
	Target      string  `json:"target"`
	Depth       int     `json:"depth"`
	MaxPages    int     `json:"maxPages"`
	MaxRequests int     `json:"maxRequests"`
	Rate        float64 `json:"rate"`
	Concurrency int     `json:"concurrency"`
	// PagesPerHost 是通配符扫描下单个主机最多抓几页, 0 或缺省表示用默认值。
	PagesPerHost int    `json:"pagesPerHost"`
	Cookie       string `json:"cookie"`
	NoBrowser    bool   `json:"noBrowser"`
	NoPassive    bool   `json:"noPassive"`
	NoPath       bool   `json:"noPath"`
	NoCombo      bool   `json:"noCombo"`
	Sequential   bool   `json:"sequential"`
	Wildcard     bool   `json:"wildcard"`
	// ParallelDOM 为真时抓取期间就对已抓完的页面提前做 DOM 检测 (--parallel-dom)。
	// 老的历史记录里没有这一项, 读出来是 false, 即默认行为。
	ParallelDOM bool `json:"parallelDom"`

	// 五个可调的固定上限 (高级参数), 0 或缺省 = 默认, 含义与取值范围见 crawler.CapOptions。
	// 老版本留档的记录没有这几项, 读出来是 0, 按默认处理。
	DeepFetches      int `json:"deepFetches"`      // 深挖全局配额; 0 = 按请求预算自动推算
	DeepPerHost      int `json:"deepPerHost"`      // 深挖每主机份额; 0 = 默认
	SitemapEntries   int `json:"sitemapEntries"`   // 目标站点 robots/sitemap 采纳入口数; 0 = 默认
	HostEntries      int `json:"hostEntries"`      // 通配符发现的每个主机采纳入口数; 0 = 默认
	HostEntriesTotal int `json:"hostEntriesTotal"` // 通配符发现的主机合计采纳入口数; 0 = 默认
}

// 通配符扫描的固定闸门。
//
// 每主机页数以前是写死在 buildScanConfig 里的, 界面上既看不到也调不了,
// 而它撞顶时又不出声 —— 使用者只会觉得"页数怎么没到上限就停了"。
// 现在可以在界面上调, 默认值不变。最多主机数暂时不开放: 归档按主机单独查询那条路
// (passive.perHostMaxHosts) 也卡着同一个数, 只调这一头会造成半截生效。
const (
	DefaultPagesPerHost = 200
	defaultMaxHosts     = 40
)

// maxEventsKept 限制单次扫描在内存里留多少条事件。
//
// 一次大站点扫描能产出几万条进度, 全留着会把内存吃光, 界面也渲染不动。
// 发现本身不受这个限制 —— 那是结果, 一条都不能丢。
const maxEventsKept = 4000

// Manager 管理所有扫描。
type Manager struct {
	mu    sync.RWMutex
	scans map[string]*Scan
	order []string // 按开始时间倒序
	dir   string   // 历史落盘目录
}

// NewManager 构造管理器, dir 用于把历史扫描落盘。
func NewManager(dir string) *Manager {
	m := &Manager{scans: map[string]*Scan{}, dir: dir}
	m.loadHistory()
	return m
}

// Start 发起一次扫描, 立刻返回, 扫描在后台跑。
func (m *Manager) Start(req ScanRequest) (*Scan, error) {
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Scan{
		ID:      newID(),
		Target:  req.Target,
		State:   StateRunning,
		Started: time.Now(),
		Opts:    effectiveRequest(req, cfg, opts),
		subs:    map[chan Event]struct{}{},
		cancel:  cancel,
		maxKeep: maxEventsKept,
	}

	m.mu.Lock()
	m.scans[s.ID] = s
	m.order = append([]string{s.ID}, m.order...)
	m.trimEventsLocked()
	m.mu.Unlock()

	// 扫描一开始就存一份, 之后每隔一段时间存当前的发现 (见 checkpointLoop)。
	// 以前只在收尾时写盘, 服务进程中途没了, 这次扫描连"跑过"的痕迹都没有。
	m.persist(s)
	done := make(chan struct{})
	go m.checkpointLoop(s, done)

	go func() {
		defer cancel()
		sink := &scanSink{s: s}
		res, err := engine.Run(ctx, cfg, opts, sink)
		// 收尾前把合流缓冲里攒着的最后一条进度冲出去。
		//
		// 进度是按频率取样发出的, 最后一条多半还在缓冲里。不冲的话,
		// 界面上的计数会停在采样到的那一刻 —— 短扫描尤其明显,
		// 整轮只采到一两次, 数字看起来像是扫了个寂寞。
		sink.close()
		s.finish(res, err, ctx.Err() != nil)
		close(done)
		m.persist(s)
	}()
	return s, nil
}

// checkpointEvery 是扫描进行中把当前结果写盘的间隔 (变量: 测试要调小)。
var checkpointEvery = 15 * time.Second

// checkpointLoop 在扫描进行中定期把当前的发现存到磁盘。
//
// 服务进程可能在扫描中途消失 (被杀、机器内存吃紧、断电), 那时内存里的发现就全没了。
// 存档之后, 重启只会丢最后一个间隔内的发现, 记录也会以"已停止"留在历史里。
// 只有发现数或撞顶记录变了才写: 没变化的间隔什么都不做, 大扫描的开销就是几十秒一次的小文件写。
func (m *Manager) checkpointLoop(s *Scan, done <-chan struct{}) {
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	lastFindings, lastCaps := -1, -1
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.mu.RLock()
			running := s.State == StateRunning
			nf, nc := len(s.Findings), len(s.CapHits)
			s.mu.RUnlock()
			if !running || (nf == lastFindings && nc == lastCaps) {
				continue
			}
			// 写成功了才记"已存": 失败 (磁盘满、文件被占用) 下个间隔还要再试。
			if m.persist(s) {
				lastFindings, lastCaps = nf, nc
			}
		}
	}
}

// Get 取一次扫描。
func (m *Manager) Get(id string) (*Scan, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scans[id]
	return s, ok
}

// List 按开始时间倒序返回全部扫描。
func (m *Manager) List() []*Scan {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Scan, 0, len(m.order))
	for _, id := range m.order {
		if s, ok := m.scans[id]; ok {
			out = append(out, s)
		}
	}
	return out
}

// Stop 请求停止一次扫描。已经跑出来的结果会保留。
func (m *Manager) Stop(id string) bool {
	s, ok := m.Get(id)
	if !ok {
		return false
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

// Delete 删除一次扫描的记录。
func (m *Manager) Delete(id string) bool {
	m.mu.Lock()
	s, ok := m.scans[id]
	if ok {
		delete(m.scans, id)
		for i, v := range m.order {
			if v == id {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
	}
	m.mu.Unlock()
	if !ok {
		return false
	}
	if s.cancel != nil {
		s.cancel()
	}
	if m.dir != "" {
		s.pmu.Lock()
		s.removed = true // 还在收尾的扫描不能再把它写回磁盘
		_ = os.Remove(filepath.Join(m.dir, s.ID+".json"))
		s.pmu.Unlock()
	}
	return true
}

// ---- Scan 自身的事件收发 ----

// Subscribe 订阅实时事件, 返回已发生的事件与后续事件的通道。
//
// 先给历史再给增量, 中间不加锁间隙, 否则页面刷新时会漏掉正在发生的那几条。
func (s *Scan) Subscribe() ([]Event, chan Event, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	past := make([]Event, len(s.events))
	copy(past, s.events)

	ch := make(chan Event, 256)
	s.subs[ch] = struct{}{}
	cancel := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
	}
	return past, ch, cancel
}

// emit 记录并广播一条事件。
func (s *Scan) emit(kind, text string, data any) {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err == nil {
			raw = b
		}
	}
	s.mu.Lock()
	s.seq++
	ev := Event{Seq: s.seq, Kind: kind, At: time.Now(), Text: text, Data: raw}
	s.events = append(s.events, ev)
	if len(s.events) > s.maxKeep {
		// 丢最旧的。界面上翻到几万条之前的进度没有意义,
		// 真正要留的结果在 Findings 里, 不受影响。
		s.events = s.events[len(s.events)-s.maxKeep:]
	}
	s.broadcastLocked(ev)
	s.mu.Unlock()
}

// broadcastLocked 把事件推给所有订阅者, 调用时必须已持有 s.mu。
//
// 发送必须在锁里做: 订阅者取消和扫描收尾都是在同一把锁里 close(ch) 的,
// 如果先解锁再发, 就可能对一个刚被关掉的通道发送 —— 那是不可恢复的 panic,
// 会把整个服务进程 (连同正在跑的其他长扫描) 一起带走。
// 发送是非阻塞的, 订阅者跟不上就丢这一条, 不能让它把扫描拖住, 所以在锁里做没有死锁风险。
func (s *Scan) broadcastLocked(ev Event) {
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// emitRaw 发一条已经序列化好的事件。合流补发时用。
func (s *Scan) emitRaw(kind string, raw json.RawMessage) {
	s.mu.Lock()
	s.seq++
	ev := Event{Seq: s.seq, Kind: kind, At: time.Now(), Data: raw}
	s.events = append(s.events, ev)
	if len(s.events) > s.maxKeep {
		s.events = s.events[len(s.events)-s.maxKeep:]
	}
	s.broadcastLocked(ev)
	s.mu.Unlock()
}

// Events 返回当前已记录的事件副本。
func (s *Scan) Events() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Event, len(s.events))
	copy(out, s.events)
	return out
}

// Snapshot 返回一份可以直接序列化的快照。
func (s *Scan) Snapshot() *Scan {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := &Scan{
		ID: s.ID, Target: s.Target, State: s.State,
		Started: s.Started, Finished: s.Finished, Error: s.Error,
		Summary: s.Summary, Opts: s.Opts,
		CapHits: append([]string(nil), s.CapHits...),
	}
	c.Findings = make([]*model.Finding, len(s.Findings))
	copy(c.Findings, s.Findings)
	return c
}

func (s *Scan) finish(res *engine.Result, err error, canceled bool) {
	s.mu.Lock()
	s.Finished = time.Now()
	switch {
	case err != nil:
		s.State = StateFailed
		s.Error = err.Error()
	case canceled:
		s.State = StateStopped
	default:
		s.State = StateDone
	}
	if res != nil && res.Report != nil {
		sum := res.Report.Summary
		// 引擎在没有任何上限卡住时不写覆盖情况 (命令行的 JSON 报告保持原样)。
		// 网页版的历史记录要靠"有没有这一项"分辨"确实没被截断"和"加这个功能之前的老记录",
		// 所以这里补一个全零的。
		if sum.Coverage == nil {
			sum.Coverage = &report.Coverage{}
		}
		// 历史记录一律带上完整的抓取账目 (命令行 JSON 只在退化的扫描里才带): 界面要在没有任何
		// 上限撞顶时也能告诉使用者"发现的地址为什么没抓", 老记录没有这一项, 界面按没有处理。
		if res.Diagnostics != nil {
			sum.Diagnostics = res.Diagnostics
		}
		s.Summary = &sum
	}
	s.cancel = nil
	subs := make([]chan Event, 0, len(s.subs))
	for ch := range s.subs {
		subs = append(subs, ch)
	}
	state := s.State
	s.mu.Unlock()

	s.emit("state", string(state), map[string]any{"state": state})
	// 收尾时关掉所有订阅, 让 SSE 连接干净地结束而不是一直挂着。
	s.mu.Lock()
	for _, ch := range subs {
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
	}
	s.mu.Unlock()
}

// ---- 引擎回调 ----

// progressHz 是进度事件推给界面的最高频率。
//
// 扫描器每测完一个注入点就回调一次, 一次大扫描能推出几万条。浏览器要为
// 每条 SSE 消息单独调度一个任务, 量一大主线程就被这些任务填满 ——
// 表现出来就是页面卡、鼠标移动都发黏。
//
// 进度是"最新的那条说了算"的东西: 中间掉几条没有任何损失, 因为每条都带着
// 完整的 done/total。所以按固定频率取最新的一条推出去就够了,
// 一秒二十次已经远超人眼能分辨的更新速度。
const progressHz = 20

// 发现和日志不受这个限制。它们是结果不是进度, 一条都不能丢,
// 而且本来就稀疏, 不会造成压力。
type scanSink struct {
	s *Scan

	mu       sync.Mutex
	lastSent time.Time
	pending  *Event // 攒下的最新一条进度, 到点就发
	timer    *time.Timer
}

// throttle 按频率上限发出一条进度事件。
//
// 没到点就把它记下来覆盖掉上一条, 并安排一个定时器把最后这条补发出去 ——
// 否则扫描结束前的最后几条会永远卡在缓冲里, 界面上的数字停在半路。
func (k *scanSink) throttle(kind string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	const interval = time.Second / progressHz

	k.mu.Lock()
	if time.Since(k.lastSent) >= interval {
		k.lastSent = time.Now()
		k.mu.Unlock()
		k.s.emitRaw(kind, raw)
		return
	}
	// 还没到点: 覆盖掉上一条攒着的, 并安排补发。
	// 覆盖是对的 —— 每条进度都自带完整的 done/total, 旧的那条已经没有意义。
	k.pending = &Event{Kind: kind, Data: raw}
	if k.timer == nil {
		k.timer = time.AfterFunc(interval, k.flushPending)
	} else {
		k.timer.Reset(interval)
	}
	k.mu.Unlock()
}

// close 停掉定时器并立刻发出最后一条待发进度。
func (k *scanSink) close() {
	k.mu.Lock()
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	k.mu.Unlock()
	k.flushPending()
}

func (k *scanSink) flushPending() {
	k.mu.Lock()
	ev := k.pending
	k.pending = nil
	k.lastSent = time.Now()
	k.mu.Unlock()
	if ev != nil {
		k.s.emitRaw(ev.Kind, ev.Data)
	}
}

func (k *scanSink) Log(format string, args ...any) {
	k.s.emit("log", strings.TrimRight(fmt.Sprintf(format, args...), "\n"), nil)
}

// 编译期确认 scanSink 满足可选的 CapNotifier —— 方法名一旦改错, 类型断言会静默失败,
// 界面上就再也收不到撞顶通知。
var _ engine.CapNotifier = (*scanSink)(nil)

// CapHit 实现 engine.CapNotifier: 某道上限第一次撞顶时记一笔并推给界面。
func (k *scanSink) CapHit(kind string) {
	k.s.mu.Lock()
	for _, h := range k.s.CapHits {
		if h == kind {
			k.s.mu.Unlock()
			return
		}
	}
	k.s.CapHits = append(k.s.CapHits, kind)
	k.s.mu.Unlock()
	k.s.emit("cap", kind, nil)
}

// Verbose 不推给界面。详细日志的量太大, 而且对使用者没有意义 ——
// 需要排查时用命令行加 -v。
func (k *scanSink) Verbose(format string, args ...any) {}

func (k *scanSink) CrawlProgress(done, queued int, url, note string) {
	k.throttle("crawl", CrawlTick{Done: done, Queued: queued, URL: url, Note: note})
}

func (k *scanSink) ScanProgress(ev scanner.Event) {
	k.throttle("probe", ProbeTick{
		Stage: ev.Stage, Done: ev.Done, Total: ev.Total,
		Method: ev.Method, URL: ev.URL, Param: ev.Param, Result: ev.Result,
	})
}

func (k *scanSink) Finding(f *model.Finding, seq int) {
	k.s.mu.Lock()
	k.s.Findings = append(k.s.Findings, f)
	k.s.mu.Unlock()
	k.s.emit("finding", "", map[string]any{"seq": seq, "finding": f})
}

// ---- 配置转换 ----

// buildScanConfig 把界面发来的参数变成引擎需要的配置。
func buildScanConfig(req ScanRequest) (*config.Config, engine.Options, error) {
	var opts engine.Options
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, opts, fmt.Errorf("enter a scan target")
	}

	// 可调上限先校验: 负数、超过最大值的取值直接报错并写明最大值, 不悄悄夹小。
	caps := crawler.CapOptions{
		DeepFetches: req.DeepFetches, DeepPerHost: req.DeepPerHost, SitemapEntries: req.SitemapEntries,
		HostEntries: req.HostEntries, HostEntriesTotal: req.HostEntriesTotal,
	}
	if err := caps.Validate(); err != nil {
		return nil, opts, err
	}
	opts.Caps = caps

	cfg := config.Default()
	if req.Wildcard || strings.HasPrefix(target, "*.") {
		domain := strings.TrimPrefix(target, "*.")
		opts.Wildcards = []string{domain}
		cfg.AllowHosts = append(cfg.AllowHosts, "*."+domain, domain)
		target = "https://" + domain + "/"
	} else if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	cfg.Targets = []string{target}

	if req.Depth > 0 {
		cfg.MaxDepth = req.Depth
	}
	if req.MaxPages > 0 {
		cfg.MaxPages = req.MaxPages
	}
	if req.MaxRequests > 0 {
		cfg.MaxRequests = req.MaxRequests
	}
	if req.Rate >= 0 {
		cfg.RateLimit = req.Rate
	}
	if req.Concurrency > 0 {
		cfg.Concurrency = req.Concurrency
	}
	cfg.Cookies = req.Cookie
	cfg.TestPath = !req.NoPath
	cfg.TestCombo = !req.NoCombo
	// 界面上不提供"发送攻击载荷"和"存储型"两个开关。
	//
	// 前者会把扫描特征暴露给防护设备, 值不值得冒这个险只有人能判断,
	// 放在按钮后面太容易误点; 后者会往目标系统写数据。两件事都该在
	// 命令行上显式要求 (--confirm / --stored), 不该是界面上的一个勾。
	cfg.EnableStored = false
	// Same reasoning for POST forms: submitting them writes to the target.
	cfg.ReadOnly = true
	cfg.VerifyExec = !req.NoBrowser
	cfg.EnableDOM = !req.NoBrowser

	opts.NoPassive = req.NoPassive
	opts.Sequential = req.Sequential
	// 原样传给引擎, 不和 Sequential / NoBrowser 折叠: 同时勾选时引擎会在日志里说明为什么没生效。
	opts.ParallelDOM = req.ParallelDOM
	// 0 表示按请求预算自动推算。
	//
	// 原来这里写死 3000, 而命令行写死 800 —— 同一个工具两套覆盖面,
	// 谁都没说过为什么。现在两边都走同一套推算, 预算调大覆盖面就跟着涨。
	//
	// 统一本身是对的, 但第一版统一到了错误的基数上: 推算用的
	// requestsPerEndpoint 高估了二十多倍, 默认预算只推出 914 个端点,
	// 等于把网页版的归档覆盖面砍掉三分之二。example.com 上的后果是
	// 反射型发现从 8 条掉到 2 条, 丢的全是只存在于归档里的端点。
	// 基数重新标定之后默认推出三千二百个, 回到了原来那个经验值附近。
	// 教训: 把两个数统一成一个之前, 先确认新的那个不比旧的差。
	opts.PassiveMax = 0
	opts.PagesPerHost = DefaultPagesPerHost
	if req.PagesPerHost > 0 {
		opts.PagesPerHost = req.PagesPerHost
	}
	opts.MaxHosts = defaultMaxHosts

	if err := cfg.Compile(); err != nil {
		return nil, opts, err
	}
	return cfg, opts, nil
}

// effectiveRequest 把请求里的数值替换成引擎实际采用的值。
//
// 界面发来 0 或负数时引擎会悄悄改回默认值 (每秒请求数除外: API 传 0 表示不限速,
// 引擎照办), 留档如果照抄请求, 历史里就会写着"并发 -3"而实际跑的是 10 ——
// 事后没法靠留档还原这次扫描是怎么配的。
func effectiveRequest(req ScanRequest, cfg *config.Config, opts engine.Options) ScanRequest {
	// 目标写成 *.example.com 时不勾选项也是通配符模式 (buildScanConfig 里认的),
	// 留档要记生效的模式, 界面才知道该显示每主机页数、再扫时才会勾上。
	req.Wildcard = len(opts.Wildcards) > 0
	// ParallelDOM 是纯开关, 按请求里给的原样留档 ("再扫一次"会带上它)。
	req.Depth = cfg.MaxDepth
	req.MaxPages = cfg.MaxPages
	req.MaxRequests = cfg.MaxRequests
	req.Rate = cfg.RateLimit
	req.Concurrency = cfg.Concurrency
	req.PagesPerHost = opts.PagesPerHost
	// 五个可调上限原样留档: 进来时已经过 Validate (没有负数、没有超限), 缺省的 0 就是默认,
	// 老记录没有这几项读出来也是 0 —— 界面一律按"0 = 默认"显示, 所以不必在这里换成数字。
	return req
}

// ---- 历史落盘 ----

// persist 把一次扫描当前的记录写到磁盘, 返回是否写成功。
func (m *Manager) persist(s *Scan) bool {
	if m.dir == "" {
		return false
	}
	// 快照要在锁里取: 较晚拿到锁的写手一定取到较新的内容。
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.removed {
		return false
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return false
	}
	b, err := json.MarshalIndent(s.Snapshot(), "", "  ")
	if err != nil {
		return false
	}
	return writeFileSafely(filepath.Join(m.dir, s.ID+".json"), b)
}

// writeFileSafely 先写临时文件再改名: 写到一半进程没了, 旧的完整存档还在,
// 不会留下一个读不出来的半截文件 (读不出来的会在加载时被整条跳过)。
//
// Windows 上改名覆盖一个正被别的进程打开着的文件会失败 (杀毒软件、索引服务扫到它时常见),
// 所以改名重试几次; 仍不行就退回到直接覆盖写 —— 这是改动之前的做法, 至少不比以前差。
func writeFileSafely(path string, b []byte) bool {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		for i := 0; i < 5; i++ {
			if err := os.Rename(tmp, path); err == nil {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return os.WriteFile(path, b, 0o600) == nil
}

func (m *Manager) loadHistory() {
	if m.dir == "" {
		return
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	var loaded []*Scan
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.dir, e.Name()))
		if err != nil {
			continue
		}
		var s Scan
		if err := json.Unmarshal(b, &s); err != nil || s.ID == "" {
			continue
		}
		// 上次没跑完就退出的, 状态停在 running, 纠正成中断。
		// 结束时间取存档文件最后一次写入的时刻 (最后一次有进展的时间), 界面算耗时要用;
		// Error 里说明原因, 区别于使用者自己点的"停止"。
		if s.State == StateRunning {
			s.State = StateStopped
			if s.Error == "" {
				s.Error = "the server exited during the scan, findings are from the last checkpoint"
			}
			if s.Finished.IsZero() {
				if fi, err := e.Info(); err == nil {
					s.Finished = fi.ModTime()
				}
			}
		}
		s.subs = map[chan Event]struct{}{}
		s.maxKeep = maxEventsKept
		loaded = append(loaded, &s)
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].Started.After(loaded[j].Started) })
	for _, s := range loaded {
		m.scans[s.ID] = s
		m.order = append(m.order, s.ID)
	}
}

// maxScansWithEvents 限制内存里保留事件日志的扫描数。
//
// 事件是给"正在看"的界面用的实时进度, 每次扫描最多 maxEventsKept 条。
// 服务模式一开就是几天不关, 每跑一轮就多留一份, 只增不减 —— 这是这个
// map 上唯一没有上界的东西。
//
// 结束了的旧扫描不需要事件: 真正的结果在 Findings 和 Summary 里, 它们
// 一条不动; 而事件本来就不落盘 (见 Snapshot), 重启之后同样是空的。
// 所以过了这个数就把更旧的那些事件放掉, 内存占用从"随开机时长线性增长"
// 变成有上界。
const maxScansWithEvents = 20

// trimEventsLocked 释放较旧的已结束扫描的事件日志。调用方必须持有 m.mu。
func (m *Manager) trimEventsLocked() {
	if len(m.order) <= maxScansWithEvents {
		return
	}
	for _, id := range m.order[maxScansWithEvents:] {
		s, ok := m.scans[id]
		if !ok {
			continue
		}
		s.mu.Lock()
		// 还在跑的, 或还有界面连着看进度的, 都不能动 ——
		// 前者还在往里写, 后者刷新页面时要靠它补历史。
		if s.State != StateRunning && len(s.subs) == 0 {
			s.events = nil
		}
		s.mu.Unlock()
	}
}
