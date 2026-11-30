package scanner

import (
	"context"

	"github.com/r1s1226/rscan/internal/model"
)

// 提前阶段的原型链污染 / 模板注入探测。
//
// 默认流程里的 probePrototypePollution (protopollute.go) 和 probeTemplateInjection (dom.go) 对出错、
// 超时 (读不到页面状态) 的访问一律 continue, 调用方无从得知"这一步其实没做成"。提前阶段不能这样:
// 机器一忙、浏览器优先级被降低时，这些访问更容易失败，而账一旦记成"做完", 收尾阶段就不会再补。
//
// 这里是两个"报告成败"的变体: 步骤、URL、发现的内容与默认的完全一致 (domincr_test.go 里的
// TestEarlyProbesReportSameFindingsAsDefault 钉住), 区别只有: 每次访问都过 judgeVisit,
// 出错 / 读不到页面状态 / 被拦的访问返回 false (这一步不算做完, 计入提前阶段的失败 / 被拦统计),
// 只有每个向量都得到了真实的、非错误、非超时、非拦截页的结果才返回 true。
// 默认阶段不走这里, 照旧调用默认流程的函数。

// probePPEarly 是 probePrototypePollution 的提前阶段变体。返回 true 表示这一步确实做完了。
func (s *Scanner) probePPEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string) bool {
	if s.ver == nil {
		return true
	}
	clean := stripFragment(pageURL)
	for _, v := range ppVectors() {
		if ctx.Err() != nil {
			return false
		}
		target := clean + "#" + v
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.Polluted {
			continue
		}
		if !s.takePollutedHost(target) {
			return true
		}
		evidence := "Object.prototype." + ppMarker + " was written"
		if res.PollutedBy != "" {
			evidence += "; polluted by: " + res.PollutedBy
		}
		s.record(&model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevMedium,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "__proto__",
			Context:    model.CtxUnknown,
			Evidence:   evidence,
			DOMSource:  "location.hash",
			DOMSink:    "Object.prototype",
			TriggerURL: pageURL,
			CURL:       "Open in browser: " + target,
			Remediation: "Reject the keys __proto__, constructor and prototype when parsing user data, " +
				"or store parsed results in Object.create(null) / Map." +
				" Note: on its own this is not XSS - it is a primitive that needs a " +
				"gadget reading optional properties (library option merging, template defaults, script src building) to become code execution." +
				" Find that gadget too before you report it." +
				" This goes through the URL fragment, which is not sent to the server, so WAF and server logs can neither block nor record it.",
		})
		return true // 一个页面报一条就够
	}
	return true
}

// probeTemplateEarly 是 probeTemplateInjection 的提前阶段变体。返回 true 表示这一步确实做完了。
func (s *Scanner) probeTemplateEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string, slots []slot, framework string) bool {
	var fragSlot *slot
	for i := range slots {
		if slots[i].kind == slotFragmentWhole {
			fragSlot = &slots[i]
			break
		}
	}
	if fragSlot == nil {
		return true
	}
	for _, pv := range templatePayloads() {
		if ctx.Err() != nil {
			return false
		}
		target := PayloadURL(pageURL, *fragSlot, pv)
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.TemplateEval {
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
		return true
	}
	return true
}
