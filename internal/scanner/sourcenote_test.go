package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// 每种来源的说明必须对得上它自己, 不能套别人的说辞。
//
// 这条守的是一次实打实的出丑: 判据原来只分"是不是查询串", 其余一律套
// URL 片段那套话。于是一条 cookie 来源的发现被印上"注意 URL 片段不会
// 发送给服务端" —— cookie 根本不在 URL 里, 报告一眼就露怯。
func TestSourceNoteMatchesItsSource(t *testing.T) {
	cases := []struct {
		kind    slotKind
		mustNot string
		must    string
	}{
		{slotCookie, "URL fragment", "Precondition"},
		{slotStorage, "URL fragment", "Precondition"},
		{slotWindowName, "URL fragment", "controls this source directly"},
		{slotReferrer, "URL fragment", "controls this source directly"},
		{slotPostMessage, "URL fragment", "does not check the message origin"},
		{slotFragmentWhole, "Precondition", "URL fragment"},
	}
	for _, c := range cases {
		got := sourceNote(slot{kind: c.kind})
		if got == "" {
			t.Errorf("来源 %v 没有说明", c.kind)
			continue
		}
		if strings.Contains(got, c.mustNot) {
			t.Errorf("来源 %v 的说明里不该出现 %q: %s", c.kind, c.mustNot, got)
		}
		if !strings.Contains(got, c.must) {
			t.Errorf("来源 %v 的说明里应当出现 %q: %s", c.kind, c.must, got)
		}
	}
	// 查询串走服务端, 不需要额外说明
	if sourceNote(slot{kind: slotQuery}) != "" {
		t.Error("查询串来源不该有额外说明")
	}
}

// cookie 和存储类来源不能报成高危。
//
// 缺的那一环是真的: 攻击者站在自己的域名上写不了受害者的 cookie。
// 扫描器是自己写进去再观测的, 现实里没有对应的攻击手法。
// 按高危提交会被驳回, 还会连累后面真发现的可信度。
func TestStorageSourcesCappedAtMedium(t *testing.T) {
	for _, k := range []slotKind{slotStorage, slotCookie} {
		sev := domSeverity(k, model.ConfConfirmed, "innerHTML")
		if sev == model.SevHigh || sev == model.SevCritical {
			t.Errorf("来源 %v 不该报成 %s —— 缺了'数据怎么写进去'这一环", k, sev)
		}
		if sev == model.SevLow {
			t.Errorf("来源 %v 压到低危会让人直接略过, 补上那一环就是实打实的漏洞", k)
		}
	}
}

// 攻击者直接可控的来源不受这条封顶影响。
func TestControllableSourcesKeepTheirSeverity(t *testing.T) {
	for _, k := range []slotKind{slotFragmentWhole, slotWindowName, slotReferrer, slotPostMessage} {
		if sev := domSeverity(k, model.ConfConfirmed, "innerHTML"); sev != severityFor(model.KindDOM, model.ConfConfirmed) {
			t.Errorf("来源 %v 是攻击者直接可控的, 不该被降级, 实际 %s", k, sev)
		}
	}
}

// 执行不了代码的接收点一律低危, 而且措辞必须说清它不是 XSS。
//
// 这条是拿一次误报换来的, 而且是同一个毛病的第二次: 反射型那边已经因为
// 只看属性名、不看元素, 把 <img src> 报成"可用 javascript: 伪协议"的高危;
// DOM 这边是另一套代码, 当时没一起改, 于是又栽一次 ——
// 实测 cafe.example.com/common/storyphoto/viewer.html 上
// location.search:src -> img.src 被报成中危 DOM 型 XSS。
//
// 那个页面一共 669 字节, 干的事就是 viewer.src = decodeURIComponent(srcName)。
// javascript: 在 img.src 里不执行, 而且属性赋值没有可以突破的语法位置。
func TestNonExecutingDOMSinksAreLowSeverity(t *testing.T) {
	for _, sink := range []string{"img.src", "object.data"} {
		for _, conf := range []model.Confidence{
			model.ConfConfirmed, model.ConfInjectable, model.ConfProbable,
		} {
			if sev := domSeverity(slotQuery, conf, sink); sev != model.SevLow {
				t.Errorf("%s 执行不了代码, 应判低危, 置信度 %s 时实际 %s", sink, conf, sev)
			}
		}
		rem := domRemediation(sink)
		if !strings.Contains(rem, "not XSS") {
			t.Errorf("%s 的修复建议没说清它不是 XSS —— 按 XSS 写会让人提报告被驳回: %s", sink, rem)
		}
	}
}

// 真能执行的接收点不许被这条误伤。
//
// script.src 尤其要留意: 给它赋地址会真的去加载并执行那段代码,
// 跟 img.src 完全是两回事, 不能因为名字里都有 src 就一起降级。
func TestExecutingDOMSinksKeepTheirSeverity(t *testing.T) {
	for _, sink := range []string{
		"innerHTML", "outerHTML", "document.write", "eval", "Function",
		"setTimeout", "iframe.srcdoc", "iframe.src", "a.href",
		"form.action", "script.src", "location.href", "insertAdjacentHTML",
	} {
		want := severityFor(model.KindDOM, model.ConfConfirmed)
		if sev := domSeverity(slotQuery, model.ConfConfirmed, sink); sev != want {
			t.Errorf("%s 能执行代码, 不该被降级: 实际 %s, 期望 %s", sink, sev, want)
		}
	}
}
