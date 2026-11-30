package scanner

import (
	"context"
	"net/url"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
	"github.com/r1s1226/rscan/internal/verify"
)

// 单个页面最多测试的参数名数量。浏览器访问是整轮扫描里最贵的操作,
// 但由于所有污点是一次性放进同一个 URL 的, 这个上限影响的是 URL 长度而非访问次数。
const maxDOMParamsPerPage = 12

// sinkPayloads 按 sink 类型给出对应的 payload。
//
// 不同 sink 需要的形态完全不同: innerHTML 收的是 HTML 片段,
// eval 收的是 JS 代码, location 收的是 URL。用同一条 payload 打所有 sink
// 只会到处打不中。
func sinkPayloads(sink, token string) []string {
	switch sink {
	case "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln":
		// innerHTML 不会执行 script 标签, 必须用带事件处理器的标签。
		// 末尾带闭合标签的写法对 jQuery 的 .html() 更稳。
		return []string{
			"<svg onload=alert(" + token + ")></svg>",
			"<img src=x onerror=alert(" + token + ")>",
			"\"><svg onload=alert(" + token + ")></svg>",
		}
	case "eval", "setTimeout", "setInterval", "Function",
		"jQuery.globalEval", "setAttribute:onerror":
		// 这几个接收的是 JS 代码。数据往往被拼进一个字符串字面量里,
		// 所以既要试裸代码, 也要试先闭合引号再执行。
		return []string{
			"alert(" + token + ")",
			";alert(" + token + ");//",
			"\x22;alert(" + token + ");//",
			"\x27;alert(" + token + ");//",
		}
	case "location.assign", "location.replace", "location.href",
		"window.open", "a.href", "script.src", "iframe.src",
		"form.action", "object.data", "setAttribute:href", "setAttribute:src",
		"setAttribute:action", "setAttribute:formaction":
		// 这几个接收的是 URL。伪协议是唯一的出路, 普通 HTML 片段在这里没有意义。
		return []string{
			"javascript:alert(" + token + ")",
			"data:text/html,<svg onload=alert(" + token + ")>",
		}
	}
	return []string{
		"<svg onload=alert(" + token + ")></svg>",
		"<img src=x onerror=alert(" + token + ")>",
		"alert(" + token + ")",
	}
}

// locationForSource 把前端输入源映射到参数位置。
func locationForSource(name string) model.ParamLocation {
	switch {
	case strings.HasPrefix(name, "location.search"):
		return model.LocQuery
	case strings.HasPrefix(name, "location.hash"):
		return model.LocFragment
	case name == "document.cookie":
		return model.LocCookie
	}
	// window.name / document.referrer / postMessage / localStorage:
	// 都不在 URL 上, 标成 fragment 是错的。
	return model.LocBrowser
}

// domRemediation 按 sink 类型给出修复建议。
func domRemediation(sink string) string {
	switch sink {
	case "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln":
		return "Assign via textContent instead. If you really need to insert HTML, sanitize it with a mature library such as DOMPurify; do not write your own filter rules."
	case "eval", "setTimeout", "setInterval":
		return "Do not execute user-controlled data as code. Pass functions, not strings, to setTimeout and setInterval, and remove eval."
	case "location.assign", "location.replace":
		return "Check the scheme of the target URL before redirecting, allow only http and https, and prefer an allowlist of same-site relative paths."
	case "img.src", "object.data":
		// 措辞必须说清楚它不是 XSS。按 XSS 写会让人拿去提报告, 然后被驳回,
		// 还会连累后面真发现的可信度。
		return "Note: this is not XSS - javascript: and data:text/html " +
			"do not execute in this sink, and this is a property assignment, not HTML parsing, so there is no syntax to break out of. " +
			"The real impact is that an attacker can make the victim's browser load any URL: internal network probing, Referer leaks, " +
			"tracking pixels. Fix: check the scheme and host of the URL and allow only your own image domains."
	}
	return "Do not pass user-controlled data to APIs that parse HTML or execute code."
}

// ScanDOM 用运行时污点追踪检测 DOM 型 XSS。
//
// 这类漏洞完全发生在浏览器里: 服务端返回的 HTML 是干净的, 是页面自己的脚本
// 把 location.hash 这类可控数据塞进了 innerHTML。只看服务端响应永远发现不了,
// 而 URL 片段根本不会发给服务端, 连抓包都看不到, 必须真的把页面跑起来。
func (s *Scanner) ScanDOM(ctx context.Context, targets []DOMTarget) {
	if s.ver == nil {
		return
	}
	sem := make(chan struct{}, s.cfg.BrowserPool)
	var wg sync.WaitGroup

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t DOMTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanDOMTarget(ctx, t)
		}(t)
	}
	wg.Wait()
}

func (s *Scanner) scanDOMTarget(ctx context.Context, t DOMTarget) {
	if ctx.Err() != nil {
		return
	}
	// 前缀既要够随机以免撞上页面自身内容, 又要作为整体传给浏览器钩子做匹配
	prefix := "xq" + detect.RandToken(8)
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	if len(slots) == 0 {
		return
	}
	done := map[string]bool{}
	// 开关按页面所在主机分别记: 别的主机被拦不该让这台主机丢掉查询串那一轮。
	pageHost := hostOf(t.URL)

	// 第一轮: 片段探测, 同时布置非 URL 的输入源。
	//
	// 这两类东西放在一次访问里是有道理的: 片段不参与 HTTP 请求,
	// window.name、referrer、postMessage、storage、cookie 也都不经过服务端。
	// 它们对目标侧完全不可见, 不触发防护, 所以可以一次全测了。
	fragSlots := FragmentSlots(slots)
	nonURL := NonURLSlots(slots)
	if len(fragSlots) > 0 || len(nonURL) > 0 {
		s.Stats.BrowserChecks.Add(1)
		src := SourceTaintsFor(nonURL)
		// 照着页面自己的处理器拼的消息, 用本次探测的污点填进去。
		//
		// 通用探针进不了"先校验结构再干活"那类处理器, 这几条才进得去。
		for _, sl := range nonURL {
			if sl.kind == slotPostMessage {
				src.MessageShapes = fillMessageShapes(t.MsgShapes, sl.probeValue())
				break
			}
		}
		res, err := s.ver.VisitWithSources(ctx,
			FragmentProbeURL(t.URL, fragSlots), prefix, src)
		if err == nil {
			if res.Blocked {
				s.noteBlocked(t.URL)
				// 片段访问就被拦, 这一页直接返回, 查询串那轮也就没做 (与以前一致)。
				// 若这次拦截让主机刚好停用, 如实记下它确实丢了一轮, 覆盖留档才有据可依。
				if len(QueryProbeURL(t.URL, QuerySlots(slots))) > 0 {
					s.queryRoundSkipped(pageHost)
				}
				return
			}
			// 顺手记下页面实际加载的库和版本。
			//
			// 这是"已知可利用构造"判断的前提 —— 认出用了 jQuery 没什么用,
			// 认出用的是 3.2.1 才有用, 已知打法都是绑在版本区间上的。
			s.noteLibs(t.URL, res.Libs)
			s.processSinks(ctx, t.URL, slots, res, done)

			// 原型链污染: 另一类完全不同的原语, 和字符回显无关。
			//
			// 只在片段上试 —— 发进查询串可能污染服务端的 Object.prototype,
			// 那是全站共用的, 会影响这个站点的其他用户。
			s.probePrototypePollution(ctx, t.URL)

			// 页面用了前端模板框架时, 额外试一次模板注入。
			// 这类问题不需要尖括号也不需要引号, 普通的字符存活检查看不出来。
			if res.Framework != "" {
				s.probeTemplateInjection(ctx, t.URL, slots, res.Framework)
			}
		}
	}

	// 第二轮: 查询串探测。这一轮会真的发给服务端, 可能被防护拦下,
	// 所以分成小批, 而且一旦确认被拦就整体停掉, 不再反复撞墙。
	//
	// 因停用而整轮跳过、或做到一半被截断时, 记入"被省掉了查询串轮"的名单 (覆盖留档只报这些主机):
	// 开关关了但根本没有页面受影响, 或者 DOM 阶段压根没跑, 都不算覆盖缺口。
	queryURLs := QueryProbeURL(t.URL, QuerySlots(slots))
	if len(queryURLs) == 0 {
		return
	}
	if s.queryProbeDisabled(pageHost) {
		s.queryRoundSkipped(pageHost)
		return
	}
	for _, u := range queryURLs {
		if ctx.Err() != nil {
			return
		}
		if s.queryProbeDisabled(pageHost) {
			s.queryRoundSkipped(pageHost)
			return
		}
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, u, prefix)
		if err != nil {
			continue
		}
		if res.Blocked {
			s.noteBlocked(u)
			continue
		}
		s.processSinks(ctx, t.URL, slots, res, done)
	}
}

// urlSinks 是接收 URL 的 sink。它们对污点的位置有额外要求。
var urlSinks = map[string]bool{
	"a.href": true, "script.src": true, "iframe.src": true, "img.src": true,
	"form.action": true, "object.data": true, "location.href": true,
	"location.assign": true, "location.replace": true, "window.open": true,
	"setAttribute:href": true, "setAttribute:src": true,
	"setAttribute:action": true, "setAttribute:formaction": true,
}

// controlsURLStart 判断污点是否占据了这个 URL 的开头。
//
// 这是 URL 类 sink 的成败分界。javascript: 伪协议必须占满整个 URL 才生效,
// 落在 /page?x=<污点> 中间就只是一段普通文本, 浏览器会把它当相对路径。
//
// 不做这个判断的后果实测过: 很多站点会把当前页面的 URL 拼回到某个链接里
// (语言切换、分享按钮、canonical), 于是往地址里加任何一个参数,
// 它都会出现在某个 a.href 里。扫描器会因此在几十个页面上报出成百条
// "任意参数流入 a.href", 全是噪声。
func controlsURLStart(value, taint string) bool {
	v := strings.TrimSpace(value)
	// 前导的控制字符会被浏览器忽略, 攻击者常用它们绕过前缀检查
	v = strings.TrimLeft(v, string([]byte{0x20, 0x09, 0x0a, 0x0d, 0x0c, 0x0b}))
	return strings.HasPrefix(v, taint)
}

// processSinks 把一次访问里捕获到的 sink 逐个归因并尝试确认。
func (s *Scanner) processSinks(ctx context.Context, pageURL string, slots []slot, res verify.VisitResult, done map[string]bool) {
	final := offSiteRedirect(pageURL, res.URL)
	for _, h := range res.Hits {
		sink := h.SinkName()
		if sink == "" {
			continue
		}
		sl, ok := attribute(slots, h.Value)
		if !ok {
			continue
		}
		// URL 类 sink: 污点没占住取值开头时, 必须实际确认执行才报。
		//
		// 探针是批量的, 一次往片段里放了很多污点, 所以"整段片段"这条位置上
		// 污点天然不在开头 —— 但真实载荷 #javascript:alert(1) 是在开头的。
		// 光看探针位置会把这类真漏洞误杀, 所以改成交给确认环节裁决:
		// 能打通就报, 打不通就是应用把自己的地址拼了回去, 不是注入点。
		requireConfirm := urlSinks[sink] && !controlsURLStart(h.Value, sl.taint)

		// 污点落在某段地址的查询值里时, 同样必须确认执行才报。
		//
		// 这个位置上的内容一定会被百分号编码 —— 不编码地址本身就散了 ——
		// 所以尖括号出不来, 打不通。第三方分析像素是这类误判的大户:
		// 页面把自己的地址和 referrer 塞进统计请求的查询串, 于是任何
		// 进了地址栏的东西都会"流入 innerHTML"。
		if taintInsideURLQuery(h.Value, sl.taint) {
			requireConfirm = true
		}

		key := sl.Label() + "|" + sink
		if done[key] {
			continue
		}
		done[key] = true

		// 尖括号没活下来的话, 靠标签注入的那类接收点就是打不通的。
		// 这时仍然交给确认环节裁决, 而不是直接报 —— 万一它真能执行,
		// 说明我们的判断错了, 那就该报。
		if needsAngle(sink) && !angleSurvived(h.Value, sl.taint) {
			requireConfirm = true
		}
		// 污点真的流到了接收点, 看看它是不是某条已知构造需要的那个。
		s.noteGadgetSink(pageURL, sink)
		s.confirmDOM(ctx, pageURL, final, sl, sink, h.Value, requireConfirm)
	}
}

// noteBlocked 记录一次被防护设备拦截的访问。
func (s *Scanner) noteBlocked(u string) {
	n := s.Stats.Blocked.Add(1)
	if n == 1 {
		s.Log("Warning: request blocked by the target's WAF (%s)", u)
	}
	// 连续被拦到一定程度就放弃这台主机。
	//
	// 不放弃的后果实测过: 扫 franceinfo 时被拦六千七百多次, 扫描器一直
	// 对着防火墙空转, 最后给出"未发现漏洞"。那句话在这种情况下毫无意义,
	// 而且持续撞墙可能让对方收紧策略, 连手工测的机会都搭进去。
	if s.guard != nil && s.guard.blocked(u) {
		s.Log("Gave up on %s: blocked %d times in a row; continuing is pointless and results would not be reliable.",
			hostOf(u), blockTripThreshold)
		s.Log("      Try: a lower rate (--rate 2), a valid login session (--cookie), or a different source IP.")
	}
	// 这台主机累计被拦到阈值, 说明查询串探测这条路在它身上走不通, 及时停掉,
	// 既省时间也避免把对方的防护策略进一步激怒。
	//
	// 按主机计数而不是用上面的全局 n: 通配符扫描里一个 CDN 主机的几次拦截
	// 不该让其余主机一起丢掉这一轮。Stats.Blocked 仍是全局累计, 只用于展示。
	// 单主机扫描里这两种算法等价 (所有拦截都落在同一台主机上)。
	s.noteQueryProbeBlock(u)
}

// blockedThreshold 是停止某台主机查询串探测的拦截次数阈值 (按主机累计)。
const blockedThreshold = 3

// attribute 判断一次 sink 命中来自哪个位置。
//
// 如果 sink 取值里同时出现多个污点, 说明脚本读的是整个片段而不是某个参数,
// 这时归到"整段片段"那个位置上, 否则会把同一个问题重复报成很多条。
func attribute(slots []slot, sinkValue string) (slot, bool) {
	var matched []slot
	for _, sl := range slots {
		if sl.taint != "" && strings.Contains(sinkValue, sl.taint) {
			matched = append(matched, sl)
		}
	}
	switch len(matched) {
	case 0:
		return slot{}, false
	case 1:
		return matched[0], true
	}
	for _, sl := range matched {
		if sl.kind == slotFragmentWhole {
			return sl, true
		}
	}
	return matched[0], true
}

// confirmDOM 对一条"污点已到达 sink"的线索做可利用性确认。
func (s *Scanner) confirmDOM(ctx context.Context, pageURL, finalURL string, sl slot, sink, evidence string, requireConfirm bool) bool {
	// 查询串里的载荷会真的发给服务端, 侦察模式下不打。
	// 片段则不同: 它根本不参与 HTTP 请求, 打了服务端也看不到,
	// 既不会暴露特征也不会触发防护, 所以照常确认。
	if s.Mode == ModeRecon && !sl.IsFragment() {
		if requireConfirm {
			// 查询串里的载荷会发给服务端, 侦察模式下不打, 也就无从确认。
			// 而这条数据流又是"必须确认才算数"的那一类, 只能放弃。
			return false
		}
		s.recordDOM(pageURL, finalURL, sl, sink, evidence, "",
			PayloadURL(pageURL, sl, "rscan-taint"), model.ConfInjectable)
		return false
	}

	token := payload.NewToken()

	for _, pv := range sinkPayloads(sink, token) {
		if ctx.Err() != nil {
			return false
		}
		target := PayloadURL(pageURL, sl, pv)
		s.Stats.BrowserChecks.Add(1)

		var ok bool
		var err error
		if sl.IsURL() {
			ok, err = s.ver.ConfirmURL(ctx, target, token)
		} else {
			// 非 URL 的源要把载荷写进 window.name 这类位置, 地址本身保持干净。
			target = pageURL
			var res verify.VisitResult
			res, err = s.ver.VisitWithSources(ctx, pageURL, "", SourceTaintsWithPayload(sl, pv))
			if err == nil {
				ok = hasExecToken(res, token)
			}
		}
		if err != nil || !ok {
			continue
		}
		s.Stats.BrowserConfirm.Add(1)
		s.recordDOM(pageURL, finalURL, sl, sink, evidence, pv, target, model.ConfConfirmed)
		return true
	}

	if requireConfirm {
		// URL 类 sink 且污点没占住开头, 载荷又确实打不通。
		// 这说明应用只是把自己的地址拼了回去, 不是注入点, 不报。
		return false
	}

	// 没能让它执行, 但用户可控数据确实流进了危险接口。
	// 这条线索值得记录: 可能只是当前 payload 没绕过净化, 换个角度仍可能可利用。
	s.recordDOM(pageURL, finalURL, sl, sink, evidence, "",
		PayloadURL(pageURL, sl, "rscan-taint"), model.ConfPossible)
	return false
}

func (s *Scanner) recordDOM(pageURL, finalURL string, sl slot, sink, evidence, pv, target string, conf model.Confidence) {
	// 同一种数据流模式在模板化的站点上会重复几十次, 留几个实例就够定位了。
	// 已确认执行的不受限: 那是确凿结论, 不该被折叠掉。
	if conf != model.ConfConfirmed {
		if keep, _ := s.takeDOMPattern(sl.Label(), sink); !keep {
			return
		}
	}

	sev := domSeverity(sl.kind, conf, sink)

	source := sl.Label()
	f := &model.Finding{
		Kind:        model.KindDOM,
		Severity:    sev,
		Confidence:  conf,
		URL:         target,
		Method:      "GET",
		Location:    locationForSource(source),
		Param:       source,
		Payload:     pv,
		Context:     model.CtxUnknown,
		Evidence:    trimEvidence(evidence),
		TriggerURL:  pageURL,
		FinalURL:    finalURL,
		DOMSink:     sink,
		DOMSource:   source,
		CURL:        "Open in browser: " + target,
		Remediation: domRemediation(sink),
	}
	f.Remediation += sourceNote(sl)
	if s.record(f) {
		s.Log("[%s] DOM-based XSS %s, %s flows into %s", strings.ToUpper(string(conf)), pageURL, source, sink)
	}
}

func trimEvidence(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}

// hasExecToken 判断一次访问里是否捕获到了目标令牌的执行。
func hasExecToken(res verify.VisitResult, token string) bool {
	for _, h := range res.Hits {
		if h.IsExec() && strings.Contains(h.Value, token) {
			return true
		}
	}
	return false
}

// templatePayloads 是客户端模板注入的探测载荷。
//
// 取值都是算式而不是 alert: 模板引擎会把 {{...}} 当表达式求值,
// 页面上出现算出来的结果就证明注入成立。这一步不需要执行任何脚本,
// 所以同样是无害的。
func templatePayloads() []string {
	const mark = "__RSCAN_EVAL_"
	return []string{
		"{{'" + mark + "'+42*42+'__'}}",
		"${'" + mark + "'+42*42+'__'}",
		// 标记的数字部分必须由表达式算出来, 不能写死。
		//
		// 判据是"页面 HTML 里搜得到 __RSCAN_EVAL_1764__"。载荷里一旦带着
		// 这串字面量, 任何把输入回显出来的页面都会命中 —— 哪怕它只是
		// textContent 赋值, 根本不是漏洞。真站上误报过一次。
		// 写成 42*42 之后, 标记出现在页面上就只可能是求值的结果。
		"{{constructor.constructor('return \"" + mark + "\"+42*42+\"__\"')()}}",
	}
}

// probeTemplateInjection 检测客户端模板注入。
//
// AngularJS、Vue 这类框架会把页面里的 {{...}} 当成表达式求值。
// 用户数据一旦落进模板区域, 攻击者写的表达式就会被执行 ——
// 在 AngularJS 1.6 之前这可以直接逃逸沙箱拿到任意代码执行,
// 之后的版本也足以读取作用域里的数据。
//
// 这类问题在普通的字符转义检查里完全看不出来: 模板注入不需要尖括号,
// 也不需要引号, 只要一对花括号。
func (s *Scanner) probeTemplateInjection(ctx context.Context, pageURL string, slots []slot, framework string) {
	// 只用片段位置。片段不发给服务端, 不触发防护。
	var fragSlot *slot
	for i := range slots {
		if slots[i].kind == slotFragmentWhole {
			fragSlot = &slots[i]
			break
		}
	}
	if fragSlot == nil {
		return
	}

	for _, pv := range templatePayloads() {
		if ctx.Err() != nil {
			return
		}
		target := PayloadURL(pageURL, *fragSlot, pv)
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if err != nil || !res.TemplateEval {
			continue
		}

		f := &model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevHigh,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "template expression",
			Payload:    pv,
			Context:    model.CtxUnknown,
			Evidence:   "the page rendered the result of the expression, so the template engine evaluated the injected expression",
			TriggerURL: pageURL,
			DOMSink:    framework + " template evaluation",
			DOMSource:  "location.hash",
			CURL:       "Open in browser: " + target,
			Remediation: "Do not concatenate user data into template strings. " +
				"In AngularJS bind data with ng-bind or {{::value}} instead of building templates; " +
				"in Vue use v-text instead of v-html and runtime template compilation. " +
				"Template injection needs no angle brackets or quotes, only a pair of braces, so normal character escaping does not stop it.",
		}
		s.record(f)
		return
	}
}

// taintInsideURLQuery 判断污点是不是落在一段地址的查询值里。
//
// 判据: 取出污点所在的那个"词" (以空白、引号、尖括号为界), 词里含有 ://
// 说明它是个地址; 污点又出现在问号之后, 说明它是某个查询参数的取值。
//
// 实测依据: 某保险站的五条 DOM 报告全出自同一个第三方像素,
// 送 < 进去出来是 %253C —— 双重编码, 文档里一处原始尖括号都没有。
func taintInsideURLQuery(value, taint string) bool {
	i := strings.Index(value, taint)
	if i < 0 {
		return false
	}
	// 取出污点所在的那一段"连续文本"。引号、尖括号和空白都是天然边界:
	// 真要逃逸出去, 靠的就是这几个字符, 它们一旦出现, 后面就不是同一个串了。
	start := strings.LastIndexAny(value[:i], "\t\n\r\"'<> ") + 1

	end := strings.IndexAny(value[i:], "\t\n\r\"'<> ")

	if end < 0 {
		end = len(value)
	} else {
		end += i
	}
	token := value[start:end]

	q := strings.IndexByte(token, '?')
	if q < 0 || i-start <= q {
		return false // 污点不在问号后面, 谈不上落在查询串里
	}
	// 问号前面那截要像个地址。
	//
	// 原来这里只认带 :// 的写法, 漏掉了两种在真实站点上很常见的形态:
	// 一是省掉协议的 hm.baidu.com/hm.gif?... , 二是把页面地址百分号编码之后
	// 塞进另一个地址的参数里 (u=https%3A%2F%2F...) —— 后者整串里根本没有 ://。
	// 实测 dongchedi.com 就是这样: 百度统计把当前页面地址编码进上报请求,
	// 于是任意查询参数都"流入 Function", 一个页面报出五条, 参数名各不相同。
	// 参数名换一个就换一条发现, 这个形状本身就说明问题不在参数上。
	head := token[:q]
	if strings.Contains(head, "://") {
		return true
	}
	// 没有协议时, 要求它至少长得像 主机/路径: 有点号或斜杠, 而且
	// 污点到问号之间出现过等号 —— 那才说明这是个真正的查询串,
	// 而不是一句恰好含问号的文本。
	if !strings.ContainsAny(head, "./") {
		return false
	}
	// 注意下标基准: q 是相对 token 的, i 是相对整个 value 的,
	// 要比就得把 i 换算回 token 内的位置。混用会切出一段毫不相干的文本,
	// 判定跟着乱来 —— 这里踩过一次, 是测试抓出来的。
	return strings.Contains(token[q:i-start], "=")
}

// offSiteRedirect 返回跟完重定向后的地址, 但只在它跳到了别的主机时才返回。
//
// 同主机的重定向 (加斜杠、换语言目录) 对使用者没有意义, 写进报告只是噪声。
// 跨主机就完全是另一回事: 报告上写的地址和实际出问题的地址不是一个站点,
// 照着提赏金会提错项目。实测 blogs.bing.com 的一篇文章 301 到了
// azure.microsoft.com, 而报告里只有前者。
func offSiteRedirect(requested, final string) string {
	if final == "" || final == requested {
		return ""
	}
	a, err1 := url.Parse(requested)
	b, err2 := url.Parse(final)
	if err1 != nil || err2 != nil {
		return ""
	}
	if strings.EqualFold(a.Hostname(), b.Hostname()) {
		return ""
	}
	return final
}

// sourceNote 按数据来源补一句针对性的说明。
//
// 原来这里只分"是不是查询串", 其余一律套 URL 片段那套说辞。可 cookie、
// 存储、window.name 根本不在 URL 里 —— 给一条 cookie 来源的发现写着
// "URL 片段不会发送给服务端", 报告一眼就露怯。实测截图里就是这么印的。
//
// 更要紧的是 cookie 和存储这两类的前提条件。攻击者站在自己的域名上
// 写不了受害者的 cookie 和 localStorage, 所以这类数据流单独拿出来不成立,
// 必须先有别的途径把数据放进去。不写清楚, 照着提赏金会被直接驳回。
func sourceNote(sl slot) string {
	switch sl.kind {
	case slotQuery:
		return ""
	case slotStorage, slotCookie:
		return " Precondition: an attacker cannot write to this storage of the victim cross-site, so this data flow is not exploitable on its own." +
			" To exploit it you first need a way to write the data there - for example a page on the site that stores a URL parameter, " +
			"or a controllable write on a sibling subdomain. Find that step before you report it."
	case slotWindowName, slotReferrer:
		return " The attacker controls this source directly: set the value on their own page and send the victim over; no precondition needed."
	case slotPostMessage:
		return " This handler does not check the message origin, so any web page can send data to it." +
			" The scanner sent it from a foreign origin (sandbox iframe, origin null) and observed the result; it did not message itself."
	default:
		return " Note: the URL fragment is not sent to the server, so WAF and server logs can neither block nor record this attack; the fix must be in the frontend."
	}
}

// domSeverity 给一条 DOM 型发现定级。
//
// 抽出来单独一个函数是为了能直接测 —— 定级规则里那条"存储类封顶"
// 是个容易被后来的人顺手删掉的判断, 得有测试钉着。
// nonExecutingDOMSinks 是"污点流进去也执行不了代码"的接收点。
//
// 这一条是拿一次误报换来的, 而且是同一个毛病的第二次:
// 反射型那边已经因为只看属性名、不看元素, 把 <img src> 报成了
// "可用 javascript: 伪协议"的高危 (见 detect 包的 urlAttrExec)。
// DOM 这边是另一套代码, 当时没一起改, 于是又栽了一次 ——
// 实测 cafe.example.com/common/storyphoto/viewer.html 上
// location.search:src -> img.src 被报成中危 DOM 型 XSS。
//
// 那个页面一共 669 字节, 干的事就是
//
//	document.getElementById("viewer").src = decodeURIComponent(srcName)
//
// javascript: 在 img.src 里任何现代浏览器都不执行, data:text/html 也不执行;
// 而且这是属性赋值不是 HTML 解析, 证据里的 <x> 根本没有地方可以突破。
//
// 不是丢掉而是降到低危: 能让受害者的浏览器去加载任意地址, 仍然是个问题
// (探测内网、泄露 Referer、当追踪像素), 只是它不是 XSS, 不该按 XSS 报。
//
// script.src 刻意不在这张表里: 给它赋一个地址会真的去加载并执行那段代码,
// 那是实打实的代码执行, 跟 img.src 完全是两回事。
var nonExecutingDOMSinks = map[string]bool{
	"img.src":     true,
	"object.data": true,
}

func domSeverity(kind slotKind, conf model.Confidence, sink string) model.Severity {
	sev := severityFor(model.KindDOM, conf)
	if conf == model.ConfPossible {
		sev = model.SevLow
	}
	// 接收点根本执行不了代码的, 一律低危。
	//
	// 这一步要在别的降级之前做: 它说的不是"这条链缺一环",
	// 而是"这个接收点压根不是 XSS 的出口"。
	if nonExecutingDOMSinks[sink] {
		return model.SevLow
	}
	// cookie 和存储类来源封顶到中危。
	//
	// 不是因为 sink 不危险, 而是这条链缺了一环: 攻击者站在自己的域名上
	// 写不了受害者的 cookie 和 localStorage。扫描器是自己把值写进去再观测的,
	// 这一步现实里没有对应的攻击手法, 必须先有别的途径把数据放进去。
	// 按高危报出去, 提交赏金会被驳回, 还会连累后面真发现的可信度。
	//
	// 不降到低危是有意的: 站内把 URL 参数存进 cookie 的写法很常见,
	// 补上那一环就是实打实的漏洞, 压太低会让人直接略过。
	if kind == slotStorage || kind == slotCookie {
		if sev == model.SevHigh || sev == model.SevCritical {
			sev = model.SevMedium
		}
	}
	return sev
}
