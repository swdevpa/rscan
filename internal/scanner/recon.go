package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// Mode 是扫描器的工作模式。
type Mode int

const (
	// ModeRecon 是默认模式: 只用无害探针确认注入点, 不发送任何攻击载荷。
	//
	// 探针由随机字母和一组特殊字符组成, 不含 alert、script、onerror 这类关键字,
	// 所以几乎不会触发 WAF 的特征规则。它能查清两件事: 参数回显在什么语法位置,
	// 以及哪些特殊字符原样活了下来。有了这两点, "能不能注入"就已经确定了。
	//
	// 真正的攻击载荷留给人。一旦扫描器主动打出带 alert 的请求, 特征立刻暴露,
	// 轻则这次被拦, 重则整个来源 IP 被收紧策略, 后续连侦察都做不了,
	// 手工调绕过的机会也一并丢掉。绕过高度依赖具体场景, 人比穷举变体有效率得多。
	ModeRecon Mode = iota

	// ModeConfirm 在侦察之外继续发送载荷并用浏览器验证执行。
	// 适合自有测试环境, 或已确认目标没有 WAF 的情况。
	ModeConfirm
)

// Event 是一次扫描进度事件。
type Event struct {
	Stage  string // 阶段名
	Done   int    // 已完成数
	Total  int    // 总数
	Method string
	URL    string
	Param  string
	Result string // 该项的结论摘要
}

// ProgressFunc 是进度回调。
type ProgressFunc func(Event)

// reconResult 是单个注入点的侦察结论。
type reconResult struct {
	reflected int
	feasible  bool
	blocked   bool
	// partial 表示探针没能完整回显, 有些字符至今没问出结论。
	//
	// 这和"防护做对了"必须分开记。混在一起的后果实测过: 五个赏金目标
	// 684 处回显全被归成"已正确转义", 报告给出 0 条发现,
	// 而其中相当一部分其实只是参数有长度限制, 探针被截断了。
	partial bool
	// rateLimited 表示这个注入点的探测里收到过限速响应 (HTTP 429, 或带 Retry-After 的 503),
	// 又没有得出"可注入": 结论是「无法判断」, 不是「无回显」也不是「防护有效」。
	// 它与 blocked 正交: 又短又没标题的 429 照旧会被判成 blocked (止损计数照旧喂), 这里只是改写结论的文字。
	rateLimited bool
}

// ScanRecon 对全部注入点做侦察。只发探针, 不发攻击载荷。
func (s *Scanner) ScanRecon(ctx context.Context, points []*model.InjectionPoint) {
	ch := make(chan *model.InjectionPoint, len(points))
	for _, p := range points {
		ch <- p
	}
	close(ch)
	s.scanReconChan(ctx, ch, len(points))
}

// ScanReconStream 边收边测: 从通道里持续取注入点, 来一个测一个。
//
// 抓取一个大站点要几分钟到几十分钟, 等全爬完再开始测, 这段时间里使用者
// 什么结果都拿不到。注入点一被发现就送进来, 漏洞出现得早得多,
// 中途按停也已经有东西落袋了。
//
// 对目标的压力没有变化: 速率、请求预算和在途并发都由同一个 HTTP 客户端
// 统一管着, 不会因为多了一个阶段在跑就翻倍。
//
// 总数在抓取结束前是未知的, 所以进度里的 Total 传 0, 由展示层显示成问号。
func (s *Scanner) ScanReconStream(ctx context.Context, in <-chan *model.InjectionPoint) {
	s.scanReconChan(ctx, in, 0)
}

// scanReconChan 是两种入口共用的实现。total 为 0 表示总数未知。
func (s *Scanner) scanReconChan(ctx context.Context, in <-chan *model.InjectionPoint, total int) {
	var done int
	var mu sync.Mutex

	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup

	for p := range in {
		if ctx.Err() != nil {
			// 被取消时也要把通道读空, 否则生产端会卡在写入上下不来。
			for range in {
			}
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-sem }()

			res := s.probePoint(ctx, p)

			mu.Lock()
			done++
			n := done
			mu.Unlock()

			if s.Progress != nil {
				s.Progress(Event{
					Stage: "recon", Done: n, Total: total,
					Method: p.Base.Method, URL: shortURL(p.Base.URL),
					Param: p.Label(), Result: describeRecon(res),
				})
			}
		}(p)
	}
	wg.Wait()
}

func describeRecon(r reconResult) string {
	switch {
	case r.rateLimited:
		return resultRateLimited
	case r.blocked:
		return "blocked by WAF"
	case r.reflected == 0:
		return "no reflection"
	case r.feasible:
		return fmt.Sprintf("injectable (reflections: %d)", r.reflected)
	case r.partial:
		return fmt.Sprintf("reflected, probe not fully reflected (reflections: %d)", r.reflected)
	default:
		return fmt.Sprintf("reflected but encoded (reflections: %d)", r.reflected)
	}
}

// shortURL 截短 URL 以适配终端单行显示。
func shortURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 58 {
		return u
	}
	return u[:30] + "..." + u[len(u)-25:]
}

// probePoint 用无害探针试探一个注入点。
//
// 全程只发一个请求, 内容是随机字母加一组特殊字符, 不含任何攻击特征。
// 回来之后同时得到两件事: 回显在什么语法位置, 以及哪些字符原样活着。
// 这两点一确定, "能不能注入"就已经有答案了, 不需要再打一发攻击载荷去证明。
func (s *Scanner) probePoint(ctx context.Context, p *model.InjectionPoint) reconResult {
	ctx, rl := withRLMark(ctx)
	out := s.probePointCore(ctx, p, rl)
	switch {
	case !rl.seen():
	case !out.feasible:
		// 探测里 (主探针、短探针补问或序列确认) 收到过限速响应, 又没有得出"可注入":
		// 这个点没有被真正测过, 记成无法判断, 不能变成「无回显」或「防护有效」。
		out.rateLimited = true
		s.noteInconclusive(p.Base.URL)
	default:
		// 已经得出"可注入"的点照旧是发现; 只交代一声, 它的某一步补问被限速了, 结论按已得到的信息给出。
		s.Verbose("  [rate limited] probing %s %s got a rate-limited response, but it was already found injectable; result unchanged", p.Base.Method, shortURL(effectiveURL(p.Base)))
	}
	return out
}

// probePointCore 是 probePoint 的主体, rl 记着探测过程中有没有收到过限速响应。
func (s *Scanner) probePointCore(ctx context.Context, p *model.InjectionPoint, rl *rlMark) reconResult {
	var out reconResult
	// 这台主机已经整体被拦下了, 再发就是空转。
	if s.guard != nil && s.guard.isDown(p.Base.URL) {
		out.blocked = true
		return out
	}
	s.Stats.PointsTested.Add(1)

	pr := detect.NewProbe()
	req := inject(p, pr.Value)
	resp, err := s.cli.Do(ctx, req)
	if err != nil {
		return out
	}
	markRL(ctx, resp)
	if resp.Blocked {
		// 连无害探针都被拦, 说明这个注入点根本没被测到。
		// 必须记成"被拦"而不是"没有回显", 否则报告会给出虚假的安全结论。
		out.blocked = true
		s.noteBlocked(req.URL)
		return out
	}
	if s.guard != nil {
		s.guard.ok(req.URL) // 正常返回, 连续被拦计数清零
	}
	if !resp.IsHTML() {
		return out
	}

	survs := pr.Inspect(resp.Text())
	out.reflected = len(survs)
	if len(survs) == 0 {
		return out
	}
	s.Stats.PointsReflect.Add(1)

	// 一个参数可能同时落在好几个位置。挑最容易利用的那个报告,
	// 而不是碰到的第一个 —— 同一个值既出现在 href 属性里又出现在脚本字符串里时,
	// 后者的利用难度低得多, 报前者会让人低估风险。
	best := bestSurvival(survs)
	if best == nil {
		// 全量探针没得出"可利用"的结论。先分清是哪一种:
		// 探针被截断 (我们没看清) 还是字符确实被转义了 (防护做对了)。
		// 前者用分组短探针把缺的字符补问一遍再判 —— 参数有长度限制在真实
		// 站点上太常见, 不补问就会把一大批本该报的注入点当成"防护有效"丢掉。
		if cand := mostPromising(survs); cand != nil && !cand.Complete {
			if s.fillWithShortProbes(ctx, p, cand) {
				s.Stats.ShortProbes.Add(1)
			}
			if payload.Feasible(cand.Context, cand.Quote, cand) {
				best = cand
			} else if len(unresolvedChars(cand)) > 0 {
				out.partial = true
			}
		}
	}
	if best != nil {
		// 判定要是整个架在某一串字符上, 先确认那串字符真能原样穿过。
		//
		// 逐字符探测看不见这件事: 探针在每个字符之间插了定界符, 那几个字符
		// 从来没有相邻出现过, 而防护完全可以只盯着相邻的那一串。
		// 实测 cafe.example.com 的 OpenerRedirect 就是这样 —— < > / 逐个都活着,
		// 但服务端专门拦 </script, 一出现就把 < 转成 &lt;。那时唯一的出路正是
		// </script>, 所以那条"高危"其实打不通。
		//
		// 各家的中和写法还完全不同: 同一个 </script, 某门户的社区站转成 &lt;/script,
		// 它搜索站的 sm 参数转成 </script, 同站的 dtm_source 转成 <\/script。
		// 最后那种尤其阴 —— < 和 / 单独探测都活着, 连起来才被插了反斜杠。
		// 标签名同理: 同一个站点拦 <img 却放行 <svg。所以只能一条条问。
		if seqs := needsSeqChecks(best); len(seqs) > 0 {
			s.confirmSeqs(ctx, p, best, seqs)
			if !payload.Feasible(best.Context, best.Quote, best) {
				// 序列没穿过, 出路断了。退回去按"有回显但打不通"处理。
				best = nil
			}
		}
	}
	if best != nil {
		out.feasible = true
		s.recordRecon(p, req, best, len(survs))
	} else if cand := mostPromising(survs); cand != nil {
		// 打不通的回显也要留下细节。
		//
		// 报告里只写"有回显但已正确转义"是不够的 —— 真实站点上一次扫描能有
		// 几百处这样的回显, 不知道它们各自落在什么上下文、每个字符被转成了什么,
		// 就没法判断到底是防护真的做对了, 还是我们缺了某条利用路径。
		// 走 Verbose 通道, 不打扰正常输出。
		blocked := ""
		if bs := cand.BlockedSeqs(); len(bs) > 0 {
			blocked = "  blocked sequences: " + strings.Join(bs, ", ")
		}
		s.Verbose("  [not exploitable] %s %s  context=%s  surviving=%q  filtered: %s%s",
			p.Base.Method, shortURL(effectiveURL(p.Base)), cand.Context,
			cand.KeptString(), cand.FilteredString(), blocked)
	}
	// 结论留档给后面的组合分析复用。
	//
	// 关键是"不可利用"的那些也要留: 参数 a 只剩 <、参数 b 只剩 >, 各自都打不通,
	// 恰恰是组合型漏洞的原料。这里还必须用"单独探测"得到的上下文 ——
	// 多个探针同时发的时候, 前一个探针里的 < 会把词法状态带歪,
	// 后一个参数就会被误判成落在标签里。
	if best == nil {
		for i := range survs {
			if survs[i].Complete {
				best = &survs[i]
				break
			}
		}
	}
	if best != nil {
		s.keepRecon(p, best, out.feasible)
	}
	switch {
	case out.feasible:
	case rl.seen():
		// 收到过限速响应: 这里的"没回全 / 字符被转义"出自限速的错误页或没问成的补问,
		// 说明不了防护做没做对, 既不计「防护有效」也不计「没回全」, 由 probePoint 记成无法判断。
	case out.partial:
		// 探针没回全, 有些字符至今没结论。这不是"防护有效",
		// 单独计数才能让报告说清楚"我们没看清多少个"。
		s.Stats.PointsPartial.Add(1)
	default:
		// 该问的都问到了, 所需字符确实被转义。这才是防护做对了。
		s.Stats.PointsProtect.Add(1)
	}
	return out
}

// contextRank 给上下文排优先级, 数字越小越容易利用。
//
// 排序依据是"从这里走到代码执行还差几步":
// 裸 JS 和事件处理器本身就是代码; 脚本字符串只差一个闭合引号;
// HTML 文本和属性需要引入新标签或新属性; URL 属性则受协议校验和
// 用户点击两道限制, 最难。
func contextRank(c model.Context) int {
	switch c {
	case model.CtxScriptBlock, model.CtxEventHandler:
		return 0
	case model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptComment,
		model.CtxScriptRegex:
		return 1
	case model.CtxHTMLText, model.CtxTagName, model.CtxAttrName:
		return 2
	case model.CtxAttrUnquoted:
		return 3
	case model.CtxAttrDouble, model.CtxAttrSingle:
		return 4
	case model.CtxRCDATA, model.CtxHTMLComment, model.CtxStyleBlock, model.CtxScriptData:
		// 数据块和其他原文区一样: 内容不执行, 得先闭合宿主标签才谈得上利用。
		return 5
	case model.CtxURLAttr:
		return 6
	}
	return 9
}

// bestSurvival 在多个落点里挑出最容易利用的一个。
func bestSurvival(survs []detect.Survival) *detect.Survival {
	var best *detect.Survival
	bestScore := 1 << 30

	for i := range survs {
		sv := &survs[i]
		// 不再因为"探针没回全"就跳过。
		//
		// Inspect 是逐个字符定位的, 找到下一个定界符才记结论, 所以截断点
		// 之前那几个字符的结论完全可信。而 Survival.Allows 对没问出结论的
		// 字符返回 false, 判定本身仍然是保守的 —— 不会凭空claim可利用。
		//
		// 原来这里用 !sv.Complete 一票否决, 把"我们没看清"和"防护做对了"
		// 混成了一件事。实测五个赏金目标 684 处回显全被归进后者, 产出 0 条。
		if !payload.Feasible(sv.Context, sv.Quote, sv) {
			continue
		}
		score := contextRank(sv.Context) * 10
		// 直白写法就能成立的, 比只能靠编码绕过的更值得报
		if !payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect) {
			score += 5
		}
		if score < bestScore {
			bestScore, best = score, sv
		}
	}
	return best
}

// recordRecon 记录一条侦察结论。
func (s *Scanner) recordRecon(p *model.InjectionPoint, req *model.Request, sv *detect.Survival, reflections int) {
	// 直白写法就能成立, 说明这里基本没有过滤; 只有绕过写法成立,
	// 说明存在过滤但不彻底。两者的严重程度和修复重点都不一样。
	direct := payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect)
	sev := model.SevMedium
	if direct {
		sev = model.SevHigh
	}

	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   sev,
		Confidence: model.ConfInjectable,
		// URL 用参数保持原值的干净地址, 探针地址单独放在 ProbeURL。
		// 探针串两百多个字符, 放在标题行里完全没法读。
		URL:         effectiveURL(p.Base),
		Method:      req.Method,
		Location:    p.Location,
		Param:       p.Label(),
		Context:     sv.Context,
		Evidence:    sv.Snippet,
		Kept:        sv.KeptString(),
		Filtered:    sv.FilteredString(),
		Reflections: reflections,
		Suggested:   payload.Suggest(sv.Context, sv.Quote, sv.TagName, sv, 4),
		ProbeURL:    effectiveURL(req),
		CURL:        httpx.CURL(req, s.cfg),
		Remediation: remediationFor(sv.Context),
	}
	if !direct {
		f.Remediation += " Note: the characters needed for the plain payload are filtered, but an encoded variant still gets through, so the filtering is incomplete."
	}

	// 这里不再打日志: 进度行已经逐条报告了结果, 再打一遍只会把终端刷爆,
	// 而且探针 URL 很长, 读起来更费劲。详情统一进报告。
	s.record(f)
}

// reconInfo 是逐参数侦察留下的结论, 供组合分析复用。
type reconInfo struct {
	sv       *detect.Survival
	feasible bool
}

// BlockedSeqs 返回这处落点上被拦下的结构片段及其实际写法。
//
// 报告要靠它把"为什么打不通"说清楚。只说打不通等于把人晾在那里 ——
// 知道对方把 </script 转成了 &lt;/script 还是 <\/script, 才知道下一步往哪试。
func (i *reconInfo) BlockedSeqs() []string {
	if i == nil || i.sv == nil {
		return nil
	}
	return i.sv.BlockedSeqs()
}

// keepRecon 记下一个注入点单独探测时的结论。
func (s *Scanner) keepRecon(p *model.InjectionPoint, sv *detect.Survival, feasible bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recon == nil {
		s.recon = map[string]*reconInfo{}
		s.reconPoints = map[string]*model.InjectionPoint{}
	}
	s.recon[p.ID()] = &reconInfo{sv: sv, feasible: feasible}
	s.reconPoints[p.ID()] = p
}

// reconFor 取回一个注入点的侦察结论, 没有则返回 nil。
func (s *Scanner) reconFor(p *model.InjectionPoint) *reconInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recon[p.ID()]
}
