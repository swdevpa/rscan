// Package scanner 编排整个检测流程。
package scanner

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
	"github.com/r1s1226/rscan/internal/verify"
)

// 单个反射落点最多尝试的 payload 条数。
// 探针已经筛掉了不可能成立的模板, 剩下的前几条足够, 再多只是浪费预算。
const maxPayloadsPerPoint = 3

// Verifier 是无头浏览器验证器的抽象, 便于在测试中替换。
type Verifier interface {
	// ConfirmRequest 加载一个请求并判断 token 是否真的在浏览器里执行了。
	ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error)
	// ConfirmURL 加载一个 URL 并判断 token 是否真的执行了。
	ConfirmURL(ctx context.Context, rawURL, token string) (bool, error)
	// Visit 加载一个 URL, 返回页面状态与捕获到的事件, 用于 DOM 污点追踪。
	Visit(ctx context.Context, rawURL, taint string) (verify.VisitResult, error)
	// VisitWithSources 在访问页面的同时布置 window.name、referrer 这类非 URL 输入源。
	VisitWithSources(ctx context.Context, rawURL, taint string, src verify.SourceTaints) (verify.VisitResult, error)
}

// Stats 是一次扫描的过程统计。
type Stats struct {
	PointsTested   atomic.Int64 // 测试过的注入点
	PointsReflect  atomic.Int64 // 存在回显的注入点
	PointsProtect  atomic.Int64 // 有回显但因转义无法利用
	PayloadsSent   atomic.Int64 // 发出的 payload 请求数
	BrowserChecks  atomic.Int64 // 无头浏览器验证次数
	BrowserConfirm atomic.Int64 // 浏览器确认执行的次数
	Blocked        atomic.Int64 // 被目标防护设备拦截的次数
	Escalations    atomic.Int64 // 因被拦而升级到绕过层的次数
	ShortProbes    atomic.Int64 // 因探针被截断而补发短探针的次数
	SeqProbes      atomic.Int64 // 为确认多字符序列能否穿过而补发的惰性探针次数
	PointsPartial  atomic.Int64 // 有回显但探针未完整回显, 判不准的注入点
	// ProbesInconclusive 是因目标限速 (HTTP 429, 或带 Retry-After 的 503) 而无法判断的注入点数:
	// 它们既不是「无回显」也不是「防护有效」。AuxInconclusive 是辅助探测 (参数试探 / 组合 / 存储型 / 盲打)
	// 里同样因限速没有结论的次数, 单位不同, 单独计数。
	ProbesInconclusive atomic.Int64
	AuxInconclusive    atomic.Int64
}

// Scanner 是扫描编排器。
type Scanner struct {
	cfg *config.Config
	cli *httpx.Client
	ver Verifier
	Log func(format string, args ...any)
	// Verbose 是只在排查问题时才需要看的细节, 默认不输出。
	//
	// 打不通的回显走这条通道: 一次真实扫描能有几百处, 混进正常输出会把屏幕刷爆,
	// 但排查"为什么一个都没打通"时, 这些细节是唯一的依据。
	Verbose func(format string, args ...any)
	// Mode 决定是否在侦察之外继续发送攻击载荷。默认只侦察。
	Mode Mode
	// recon 保存逐参数侦察的结论, 键是注入点 ID。组合分析靠它拿到
	// 每个参数单独探测时的上下文和存活字符。
	recon map[string]*reconInfo
	// reconPoints 保存注入点本身, 键和 recon 一致。
	// 异常分析要拿它回溯地址和参数名, 光有结论不知道是哪儿的。
	reconPoints map[string]*model.InjectionPoint

	// guard 在目标持续拦截时止损, 按主机分别计数。
	guard *blockGuard
	// qp 是逐主机的查询串探测开关 (见 queryprobe.go), 自带锁。
	qp queryProbeState
	// rl 是逐主机的"因限速无法判断"计数 (见 ratelimit.go), 自带锁。
	rl rlTally

	// gadgetHits 是命中的已知可利用构造, gadgetSeen 用来去重。
	gadgetHits []MatchedGadget
	// libSightings 是观测到的库版本。
	//
	// 只记录不判定: 原型链污染系的构造要等污染探测跑完才知道成不成立,
	// 所以判定推迟到 Gadgets() 出报告时做。
	libSightings []libSighting
	gadgetSeen   map[string]bool

	// Progress 在每测完一个注入点时回调, 用于实时反馈扫描进度。
	Progress ProgressFunc
	// OnFinding 在每登记一条新结果时立刻回调, 用于即时输出与落档。
	// index 从 1 开始计数。
	OnFinding func(f *model.Finding, index int)

	Stats Stats

	mu       sync.Mutex
	findings []*model.Finding
	seen     map[string]bool
	// domPattern 统计每种"输入源 -> sink"模式已经报了几次
	domPattern map[string]int

	// 原型链污染按主机去重。
	//
	// 污染代码通常是站点级的共用脚本, 一个主机报一条就够。
	// 不去重的后果实测过: post.ch 上一个共用头部脚本, 三百零七个页面,
	// 报出三百零七条同一个根因的发现。
	ppMu    sync.Mutex
	ppHosts map[string]bool
}

// maxPerDOMPattern 是同一种数据流模式最多报告的次数。
//
// 站点的页面往往由同一套模板生成, 同一条数据流会在几十个页面上重复出现。
// 实测一个站点报出两百多条 DOM 结果, 去重后其实只有七八种不同的模式。
// 每种留几个实例就够定位问题了, 再多只是把报告淹掉。
const maxPerDOMPattern = 4

// takeDOMPattern 认领一次数据流模式, 返回是否还应当记录。
func (s *Scanner) takeDOMPattern(source, sink string) (bool, int) {
	// 归并时去掉参数名: location.search:a 和 location.search:b
	// 背后是同一段代码, 分开计数就失去了归并的意义。
	kind := source
	if i := strings.IndexByte(kind, 58); i > 0 {
		kind = kind[:i]
	}
	key := kind + " -> " + sink

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.domPattern == nil {
		s.domPattern = map[string]int{}
	}
	s.domPattern[key]++
	return s.domPattern[key] <= maxPerDOMPattern, s.domPattern[key]
}

// DOMPatternSummary 返回被折叠掉的数据流模式统计。
func (s *Scanner) DOMPatternSummary() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.domPattern {
		if v > maxPerDOMPattern {
			out[k] = v
		}
	}
	return out
}

// New 构造扫描器。ver 可以为 nil, 此时不做浏览器验证。
func New(cfg *config.Config, cli *httpx.Client, ver Verifier) *Scanner {
	return &Scanner{
		cfg:     cfg,
		cli:     cli,
		ver:     ver,
		Log:     func(string, ...any) {},
		Verbose: func(string, ...any) {},
		seen:    map[string]bool{},
		guard:   newBlockGuard(),
	}
}

// Findings 返回去重并排序后的全部漏洞。
func (s *Scanner) Findings() []*model.Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]*model.Finding(nil), s.findings...)
	model.SortFindings(out)
	return out
}

// record 登记一条漏洞, 按 FindingKey 去重。
func (s *Scanner) record(f *model.Finding) bool {
	key := f.FindingKey()

	s.mu.Lock()
	if s.seen[key] {
		s.mu.Unlock()
		return false
	}
	s.seen[key] = true
	f.ID = detect.RandToken(8)
	f.DetectedAt = time.Now()
	s.findings = append(s.findings, f)
	index := len(s.findings)
	cb := s.OnFinding
	s.mu.Unlock()

	// 回调必须在锁外执行。落档要写文件并 fsync, 拿着锁做这件事
	// 会把所有并发的检测协程一起卡住。
	if cb != nil {
		cb(f, index)
	}
	return true
}

// looksExecutable 判断 token 所处的位置是否真的会执行。
//
// 这一步是压低误报的关键。仅仅"响应里出现了 payload 文本"什么也说明不了,
// 必须确认它落在了事件处理器、裸 JS 代码块这类会被执行的位置上。
func looksExecutable(c model.Context) bool {
	switch c {
	case model.CtxEventHandler, model.CtxScriptBlock, model.CtxScriptTmpl, model.CtxURLAttr:
		return true
	}
	return false
}

// ScanReflected 并发测试全部注入点的反射型漏洞。
func (s *Scanner) ScanReflected(ctx context.Context, points []*model.InjectionPoint) {
	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup

	for _, p := range points {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanPoint(ctx, p)
		}(p)
	}
	wg.Wait()
}

// scanPoint 测试单个注入点。
//
// 流程是"先侦察后打击": 第一个请求发探针, 一次性问清楚落在哪、哪些字符活着;
// 之后只发理论上必定成立的 payload。多数注入点一到两个请求就能收工。
func (s *Scanner) scanPoint(ctx context.Context, p *model.InjectionPoint) {
	ctx, rl := withRLMark(ctx)
	if !s.scanPointCore(ctx, p, rl) && rl.seen() {
		// 这个注入点的探测里收到过限速响应, 又没有得出发现: 它没有被真正测过,
		// 不能让它悄悄变成"没有回显 / 防护有效"。发现照旧成为发现。
		s.noteInconclusive(p.Base.URL)
	}
}

// scanPointCore 是 scanPoint 的主体; 返回是否打出了发现。
func (s *Scanner) scanPointCore(ctx context.Context, p *model.InjectionPoint, rl *rlMark) bool {
	s.Stats.PointsTested.Add(1)

	pr := detect.NewProbe()
	resp, err := s.cli.Do(ctx, inject(p, pr.Value))
	if err != nil {
		return false
	}
	markRL(ctx, resp)
	if resp.Blocked {
		// 探针被防护设备拦下了。这个注入点实际上没有被测试过,
		// 必须记成"被拦", 不能因为响应里找不到探针就算成"没有回显"。
		s.noteBlocked(p.Base.URL)
		return false
	}
	if !resp.IsHTML() {
		return false
	}
	survs := pr.Inspect(resp.Text())
	if len(survs) == 0 {
		return false // 参数没有回显, 到此为止
	}
	s.Stats.PointsReflect.Add(1)

	exploitable := false
	for i := range survs {
		sv := &survs[i]
		if !sv.Complete {
			continue
		}
		cands := payload.SelectTier(sv.Context, sv.Quote, sv.TagName, sv, maxPayloadsPerPoint, payload.TierDirect)
		if len(cands) == 0 {
			continue // 有回显, 但所需字符已被转义, 打不穿
		}
		exploitable = true

		found, blocked := s.tryCandidates(ctx, p, sv, cands)
		if found {
			return true
		}

		// 直白写法被防护按特征拦下时, 升级到绕过层再试一轮。
		//
		// 被拦和被转义是两回事: 被转义说明输出编码做对了, 确实打不穿;
		// 被拦只说明载荷长得太像攻击, 注入点本身是通的。
		// 这种情况下放弃, 等于把一个真实漏洞记成了"安全"。
		if blocked > 0 {
			ev := payload.SelectTier(sv.Context, sv.Quote, sv.TagName, sv, maxPayloadsPerPoint, payload.TierEvasive)
			if len(ev) > 0 {
				s.Stats.Escalations.Add(1)
				if ok, _ := s.tryCandidates(ctx, p, sv, ev); ok {
					return true
				}
			}
		}
	}
	if !exploitable && !rl.seen() {
		// 参数会回显, 但输出编码做对了。这是正确的防护, 不应报成漏洞。
		// (收到过限速响应的注入点不在此列: 那样的回显出自限速的错误页, 说明不了应用的编码做得对不对。)
		s.Stats.PointsProtect.Add(1)
	}
	return false
}

// tryCandidates 依次尝试候选 payload, 命中一条即返回。
//
// 一共设了三道关, 每一道都用来挡住一类误报:
//  1. payload 必须原样出现在响应里。被改写过说明还有别的过滤在起作用。
//  2. 令牌必须落在会执行的语法位置上, 而不只是"出现在页面某处"。
//  3. 无头浏览器实际加载一次, 确认脚本真的跑了。
//
// 过了前两道记为 probable, 三道全过才是 confirmed。
// 返回值: 是否打通, 以及有多少条被防护拦下。
func (s *Scanner) tryCandidates(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival, cands []payload.Candidate) (bool, int) {
	blocked := 0
	for _, c := range cands {
		if ctx.Err() != nil {
			return false, blocked
		}
		req := inject(p, c.Value)
		s.Stats.PayloadsSent.Add(1)
		resp, err := s.cli.Do(ctx, req)
		if err != nil {
			continue
		}
		markRL(ctx, resp)
		if resp.Blocked {
			// 载荷被防护按特征拦下。注入点本身是通的, 换个写法可能就过去了。
			blocked++
			s.noteBlocked(req.URL)
			continue
		}
		body := resp.Text()

		if !strings.Contains(body, c.Value) {
			continue
		}

		execCtx, evidence := findExecutable(body, c.Locator)
		if execCtx == model.CtxUnknown {
			continue
		}

		conf := model.ConfProbable
		// 不再要求 payload 属于"自动触发"类型。验证器在页面静置后会主动派发
		// 一轮 focus 和 mouseover 事件, 并点击 javascript: 伪协议链接,
		// 所以需要交互才生效的 payload 同样能被确认。
		if s.ver != nil {
			s.Stats.BrowserChecks.Add(1)
			if ok, verr := s.ver.ConfirmRequest(ctx, req, c.Token); verr == nil && ok {
				conf = model.ConfConfirmed
				s.Stats.BrowserConfirm.Add(1)
			}
		}

		f := &model.Finding{
			Kind:        model.KindReflected,
			Severity:    severityFor(model.KindReflected, conf),
			Confidence:  conf,
			URL:         effectiveURL(req),
			Method:      req.Method,
			Location:    p.Location,
			Param:       p.Name,
			Payload:     c.Value,
			Context:     sv.Context,
			Evidence:    evidence,
			Bypassed:    c.Tier == payload.TierEvasive,
			CURL:        httpx.CURL(req, s.cfg),
			Remediation: remediationFor(sv.Context),
		}
		if f.Bypassed {
			f.Remediation += " Also: the plain payload was blocked by WAF and an encoded variant got through." +
				" The WAF is active but does not stop a slightly rewritten payload, so it is not a fix for this issue."
		}
		if s.record(f) {
			tag := ""
			if f.Bypassed {
				tag = " [WAF bypass]"
			}
			s.Log("[%s] Reflected XSS%s %s parameter %s (%s, %s)",
				strings.ToUpper(string(conf)), tag, f.URL, p.Name, sv.Context, c.Name)
		}
		return true, blocked
	}
	return false, blocked
}

// effectiveURL 返回请求实际访问的完整 URL, 报告里要能直接点开复现。
func effectiveURL(r *model.Request) string {
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		if u, err := httpx.MergeQuery(r.URL, r.Params); err == nil {
			return u
		}
	}
	return r.URL
}

// severityFor 结合漏洞类型与置信度给出严重级别。
func severityFor(kind model.XSSKind, conf model.Confidence) model.Severity {
	switch kind {
	case model.KindStored:
		// 存储型不需要诱导受害者点链接, 影响面天然更大
		if conf == model.ConfConfirmed {
			return model.SevCritical
		}
		return model.SevHigh
	case model.KindDOM, model.KindReflected:
		if conf == model.ConfConfirmed {
			return model.SevHigh
		}
		return model.SevMedium
	}
	return model.SevLow
}

// remediationFor 按反射上下文给出具体的修复建议。
// 泛泛地说"请做转义"没有用, 不同位置需要的编码方式完全不同。
func remediationFor(c model.Context) string {
	switch c {
	case model.CtxHTMLText, model.CtxRCDATA:
		return "HTML-entity-encode the output, covering at least < > &. Prefer the template engine's auto-escaping and do not build HTML by string concatenation."
	case model.CtxAttrDouble, model.CtxAttrSingle:
		return "HTML-entity-encode attribute values including quote characters, and always quote attribute values."
	case model.CtxAttrUnquoted:
		return "Attribute values must be quoted. In an unquoted attribute a single space is enough to inject a new attribute, and no encoding can fix that."
	case model.CtxAttrName, model.CtxTagName:
		return "Tag and attribute names must not be built from user input. Take them from a fixed allowlist instead."
	case model.CtxURLAttr:
		return "Check URL attributes against a scheme allowlist: allow only http and https and reject javascript: and data:."
	case model.CtxEventHandler:
		return "Event handler attributes must not contain any user data. Bind handlers with addEventListener and pass data through data-* attributes."
	case model.CtxScriptString, model.CtxScriptTmpl:
		return "Do not concatenate data into JS strings. Serialize it as JSON with HTML-safe escaping, or put it in a data-* attribute that the script reads. Escaping quotes alone is not enough: </script> can still close the script block early."
	case model.CtxScriptBlock:
		return "User input is executed as JavaScript code. Pass it as data instead; no filtering is reliable in this position."
	case model.CtxScriptComment:
		return "User data in a script comment can escape with a newline or a comment terminator. Do not write user input into comments."
	case model.CtxScriptData:
		return "Content of a data block is not executed, but </script> can still close it early and continue with HTML. HTML-escape the data written into the block, covering at least <; the reader should parse it as JSON, not rebuild it by string concatenation."
	case model.CtxScriptRegex:
		return "User input is concatenated into a regex literal. A single slash closes the regex and allows any statement after it, and injected metacharacters also change what it matches. Use new RegExp with escaped input, or keep user data out of the regex."
	case model.CtxStyleBlock:
		return "Do not concatenate user input into style blocks. Use CSS variables or predefined class names."
	case model.CtxHTMLComment:
		return "User data in an HTML comment can escape with -->. Escape comment content too, or do not output it."
	}
	return "Encode output for its context, and consider Content-Security-Policy as defense in depth."
}
