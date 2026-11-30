package scanner

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// maxComboParams 限制一次组合探测同时塞多少个参数。
//
// 参数太多会把 URL 撑到几千字符, 不少服务端和 CDN 直接拒收, 而且真正能拼到
// 一起的回显几乎都来自同一段模板里相邻的那几个值。
const maxComboParams = 8

// maxComboGap 是两处回显之间允许隔开的最大字符数。
//
// 组合利用要求两段能拼成一条连续的载荷, 中间隔的原文越多越不现实。
// 定在两百是因为真实模板常在两个值中间插一小段固定文案。
const maxComboGap = 200

// ScanMultiParam 找出必须两个参数组合才能利用的注入点。
//
// 逐个参数测是看不见这类漏洞的: 参数 a 只留下了左尖括号, 参数 b 只留下了右尖括号,
// 单独看两个都会被判成"防护有效", 可只要两处回显挨在一起, 载荷就能劈成两半
// 分别送进去, 在页面上拼成完整的一条。同一段模板把好几个参数印在相邻位置
// 是很常见的写法, 而按参数逐个测的扫描器一个都发现不了。
//
// 这一轮只负责判断"两处回显是不是挨着"。上下文和字符存活情况一律复用逐参数
// 侦察的结论 —— 多个字符探针同时发的时候, 前一个探针里的左尖括号会把 HTML
// 词法状态带歪, 后一个参数会被误判成落在标签里。踩过一次。所以这里的探针
// 是纯字母数字的, 不含任何会影响解析的字符。
func (s *Scanner) ScanMultiParam(ctx context.Context, points []*model.InjectionPoint) {
	groups := s.groupForCombo(points)
	if len(groups) == 0 {
		return
	}
	s.Log("Checking multi-parameter combined injection on %d endpoints...", len(groups))

	var wg sync.WaitGroup
	sem := make(chan struct{}, s.cfg.Concurrency)
	var mu sync.Mutex
	done := 0

	for _, g := range groups {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(g []*model.InjectionPoint) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			found := s.probeCombo(ctx, g)

			mu.Lock()
			done++
			n := done
			mu.Unlock()

			if s.Progress != nil {
				result := "not adjacent"
				if found {
					result = "combinable injection point"
				}
				s.Progress(Event{
					Stage: "combo", Done: n, Total: len(groups),
					Method: g[0].Base.Method, URL: shortURL(g[0].Base.URL),
					Param: comboNames(g), Result: result,
				})
			}
		}(g)
	}
	wg.Wait()
}

// groupForCombo 把注入点按端点归拢, 只留下值得做组合分析的那些。
//
// 入选条件是"单独探测时有回显但打不通"。已经能单独打通的不必再组合,
// 逐参数那轮报过了; 完全没有回显的凑在一起也变不出回显。
func (s *Scanner) groupForCombo(points []*model.InjectionPoint) [][]*model.InjectionPoint {
	byKey := map[string][]*model.InjectionPoint{}
	var order []string
	for _, p := range points {
		// 只有能在同一个请求里同时赋值的位置才谈得上组合。
		// 路径段和请求头各自只有一处, 凑不成对。
		if p.Location != model.LocQuery && p.Location != model.LocForm {
			continue
		}
		info := s.reconFor(p)
		if info == nil || info.feasible {
			continue
		}
		key := p.Base.Method + " " + stripQueryString(p.Base.URL) + " " + string(p.Location)
		if _, ok := byKey[key]; !ok {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], p)
	}
	var out [][]*model.InjectionPoint
	for _, k := range order {
		g := byKey[k]
		if len(g) < 2 {
			continue
		}
		if len(g) > maxComboParams {
			g = g[:maxComboParams]
		}
		out = append(out, g)
	}
	return out
}

func stripQueryString(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func comboNames(g []*model.InjectionPoint) string {
	names := make([]string, 0, len(g))
	for _, p := range g {
		names = append(names, p.Name)
	}
	return strings.Join(names, "+")
}

// comboHit 是一个参数的定位结果: 它的无害标记落在响应的什么位置。
type comboHit struct {
	point  *model.InjectionPoint
	info   *reconInfo
	canary string
	offset int
}

// probeCombo 对一个端点做一次定位探测, 返回是否报出了组合注入点。
func (s *Scanner) probeCombo(ctx context.Context, g []*model.InjectionPoint) bool {
	req := g[0].Base.Clone()
	if req.Headers == nil {
		req.Headers = http.Header{}
	}
	if req.Params == nil {
		req.Params = map[string][]string{}
	}
	canaries := make([]string, len(g))
	for i, p := range g {
		// 只含小写字母和数字, 不会改变 HTML 的解析状态, 也不会被任何编码器改写。
		canaries[i] = detect.NewProbe().Canary()
		req.Params[p.Name] = []string{canaries[i]}
	}

	resp, err := s.cli.Do(ctx, req)
	if err != nil {
		return false
	}
	if resp.RateLimited {
		s.noteAuxInconclusive(req.URL) // 这个端点的组合定位没有结论, 不是"没有组合"
	}
	if resp.Blocked {
		s.noteBlocked(req.URL)
		return false
	}
	if !resp.IsHTML() {
		return false
	}
	body := resp.Text()

	var hits []comboHit
	for i, p := range g {
		at := detect.FindAll(body, canaries[i])
		if len(at) == 0 {
			continue
		}
		info := s.reconFor(p)
		if info == nil {
			continue
		}
		// 同一个参数回显多处时只取第一处: 组合利用只需要一个落点,
		// 全取会让相邻对的数量按乘积膨胀。
		hits = append(hits, comboHit{point: p, info: info, canary: canaries[i], offset: at[0]})
	}
	if len(hits) < 2 {
		return false
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].offset < hits[j].offset })
	return s.reportCombos(req, body, hits)
}

// reportCombos 在按位置排好序的落点里找出能拼到一起的相邻对。
func (s *Scanner) reportCombos(req *model.Request, body string, hits []comboHit) bool {
	for i := 0; i+1 < len(hits); i++ {
		a, b := hits[i], hits[i+1]
		if a.point.Name == b.point.Name {
			continue
		}
		// 上下文取自单独探测的结论, 两边必须落在同一种语法位置才拼得成一条载荷。
		if a.info.sv.Context != b.info.sv.Context || a.info.sv.Quote != b.info.sv.Quote {
			continue
		}
		union := unionCharSet{a.info.sv, b.info.sv}
		if !payload.Feasible(a.info.sv.Context, a.info.sv.Quote, union) {
			continue // 并起来依然打不通
		}
		gap := gapBetween(body, a, b)
		if len(gap) > maxComboGap || strings.ContainsAny(gap, "<>") {
			// 中间隔着标签的话, 两段处在不同的节点里, 拼不到一起
			continue
		}
		s.recordCombo(req, a, b, gap, union)
		return true // 一个端点报一条就够了, 同一段模板里相邻的对会大量重复
	}
	return false
}

// gapBetween 返回两个落点之间夹着的原文。
func gapBetween(body string, a, b comboHit) string {
	start := a.offset + len(a.canary)
	end := b.offset
	if start > len(body) || end < start || end > len(body) {
		return ""
	}
	return body[start:end]
}

// unionCharSet 把两处回显各自的存活字符并起来。
//
// 组合利用的判定就落在这里: 只要某一处能把这个字符原样送进去, 整条载荷就凑得齐,
// 因为载荷会按字符归属劈开, 分别从两个参数送入。
type unionCharSet []*detect.Survival

func (u unionCharSet) Allows(cs ...byte) bool {
	for _, c := range cs {
		ok := false
		for _, sv := range u {
			if sv.Kept[c] {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// recordCombo 记录一条组合型注入点。
func (s *Scanner) recordCombo(req *model.Request, a, b comboHit, gap string, union unionCharSet) {
	sv := a.info.sv
	cands := payload.Suggest(sv.Context, sv.Quote, sv.TagName, union, 3)
	split := splitSuggestions(cands, a.info.sv, b.info.sv, a.point.Name, b.point.Name)

	evidence := sv.Snippet
	if gap != "" {
		evidence += "   between the two reflections: " + gap
	}

	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   model.SevHigh,
		Confidence: model.ConfInjectable,
		URL:        effectiveURL(req),
		Method:     req.Method,
		Location:   a.point.Location,
		Param:      a.point.Name + " + " + b.point.Name + " (combined)",
		Context:    sv.Context,
		Evidence:   evidence,
		Kept: fmt.Sprintf("%s keeps %s; %s keeps %s",
			a.point.Name, a.info.sv.KeptString(), b.point.Name, b.info.sv.KeptString()),
		Reflections: 2,
		Suggested:   split,
		ProbeURL:    effectiveURL(req),
		CURL:        httpx.CURL(req, s.cfg),
		Remediation: remediationFor(sv.Context) +
			" Each of these parameters looks filtered on its own, but their reflections are adjacent: a payload can be split in two halves, sent through both and joined on the page. Fix both.",
	}
	s.record(f)
}

// splitSuggestions 把候选载荷按两处各自能送进的字符劈成两段。
//
// 给出"哪一半放哪个参数"才是可操作的结论。只说"这两个参数可以组合",
// 等于把最麻烦的一步丢回给人。
func splitSuggestions(cands []string, a, b *detect.Survival, nameA, nameB string) []string {
	var out []string
	for _, c := range cands {
		if i := splitPoint(c, a, b); i > 0 {
			out = append(out, fmt.Sprintf("%s=%s   and   %s=%s", nameA, c[:i], nameB, c[i:]))
		}
	}
	if len(out) == 0 && len(cands) > 0 {
		out = append(out, "reference payload "+cands[0]+" (split it yourself by the surviving characters of each parameter)")
	}
	return out
}

// splitPoint 找出能把载荷劈开的位置: 前半段的字符全由 a 送, 后半段全由 b 送。
func splitPoint(s string, a, b *detect.Survival) int {
	for i := 1; i < len(s); i++ {
		if carries(s[:i], a) && carries(s[i:], b) {
			return i
		}
	}
	return 0
}

// carries 判断一段文本里的特殊字符能否都从这处回显原样送达。
// 字母数字之类不在探测集里的字符一律视为能送。
func carries(part string, sv *detect.Survival) bool {
	for i := 0; i < len(part); i++ {
		c := part[i]
		if _, probed := sv.Raw[c]; !probed {
			continue
		}
		if !sv.Kept[c] {
			return false
		}
	}
	return true
}
