package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func sample() []*model.Finding {
	return []*model.Finding{
		{
			ID: "aaa11111", Kind: model.KindReflected, Severity: model.SevHigh,
			Confidence: model.ConfConfirmed, URL: "https://t.example.com/s?q=1", Method: "GET",
			Location: model.LocQuery, Param: "q", Context: model.CtxHTMLText,
			Payload:     "<svg onload=alert(123456789)>",
			Evidence:    "<div>搜索: <svg onload=alert(123456789)></div>",
			CURL:        "curl -i -sk 'https://t.example.com/s?q=x'",
			Remediation: "做 HTML 实体编码。",
		},
		{
			ID: "bbb22222", Kind: model.KindStored, Severity: model.SevCritical,
			Confidence: model.ConfConfirmed, URL: "https://t.example.com/comment", Method: "POST",
			Location: model.LocForm, Param: "text", Context: model.CtxHTMLText,
			Payload:     "<img src=x onerror=alert(1)>",
			TriggerURL:  "https://t.example.com/comments",
			Remediation: "展示环节做编码。",
		},
		{
			ID: "ccc33333", Kind: model.KindDOM, Severity: model.SevMedium,
			Confidence: model.ConfProbable, URL: "https://t.example.com/p#x", Method: "GET",
			Location: model.LocFragment, Param: "location.hash", Context: model.CtxUnknown,
			DOMSink: "innerHTML", DOMSource: "location.hash",
			Remediation: "改用 textContent。",
		},
	}
}

// TestHTMLReportEscapesPayloads 是这一层最关键的一条。
// 报告要展示的内容恰恰是 XSS payload, 如果模板不做转义,
// 这份报告本身就会被它所报告的 payload 打穿。安全工具出这种问题很难看。
func TestHTMLReportEscapesPayloads(t *testing.T) {
	r := Build([]string{"https://t.example.com/"}, time.Now(), sample(), Summary{})
	path := filepath.Join(t.TempDir(), "report.html")
	if err := r.WriteHTML(path); err != nil {
		t.Fatalf("写 HTML 报告失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)

	for _, raw := range []string{"<svg onload=", "<img src=x onerror="} {
		if strings.Contains(html, raw) {
			t.Errorf("payload 未被转义, 报告自身可被注入: %q", raw)
		}
	}
	if !strings.Contains(html, "&lt;svg onload=") {
		t.Error("payload 应以实体编码形式出现在报告里")
	}
	// 转义之后内容依然要看得见
	for _, want := range []string{"aaa11111", "location.hash", "innerHTML", "做 HTML 实体编码。"} {
		if !strings.Contains(html, want) {
			t.Errorf("报告中缺少内容: %q", want)
		}
	}
}

func TestJSONReportRoundTrip(t *testing.T) {
	started := time.Now().Add(-90 * time.Second)
	r := Build([]string{"https://t.example.com/"}, started, sample(), Summary{
		Requests: 421, Pages: 18, Endpoints: 12, InjectionPoints: 25,
		ReflectedPoints: 9, ProtectedPoints: 4, PayloadsSent: 11, BrowserChecks: 7,
	})
	path := filepath.Join(t.TempDir(), "report.json")
	if err := r.WriteJSON(path); err != nil {
		t.Fatalf("写 JSON 报告失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var back Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("JSON 报告无法解析: %v", err)
	}
	if len(back.Findings) != 3 {
		t.Errorf("漏洞条数应为 3, 实际 %d", len(back.Findings))
	}
	if back.Summary.Requests != 421 {
		t.Errorf("统计数据丢失: %+v", back.Summary)
	}
	// payload 必须保持原文, 否则研发照着 JSON 复现不出来
	if !strings.Contains(string(data), "<svg onload=alert(123456789)>") {
		t.Error("JSON 中的 payload 不应被转义, 否则无法直接用于复现")
	}
	if back.Summary.BySeverity["critical"] != 1 || back.Summary.BySeverity["high"] != 1 {
		t.Errorf("严重级别统计不正确: %+v", back.Summary.BySeverity)
	}
}

// TestFindingsSortedBySeverity 验证最该先看的排在最前。
func TestFindingsSortedBySeverity(t *testing.T) {
	r := Build([]string{"x"}, time.Now(), sample(), Summary{})
	want := []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium}
	for i, w := range want {
		if r.Findings[i].Severity != w {
			t.Errorf("第 %d 条应为 %s, 实际 %s", i, w, r.Findings[i].Severity)
		}
	}
}

// TestHasBlocking 验证 CI 门禁判定。
func TestHasBlocking(t *testing.T) {
	r := Build([]string{"x"}, time.Now(), sample(), Summary{})
	if !r.HasBlocking(model.SevHigh) {
		t.Error("存在严重和高危漏洞, 高危门禁应当拦截")
	}
	if !r.HasBlocking(model.SevCritical) {
		t.Error("存在严重漏洞, 严重门禁应当拦截")
	}

	empty := Build([]string{"x"}, time.Now(), nil, Summary{})
	if empty.HasBlocking(model.SevLow) {
		t.Error("没有漏洞时不应拦截")
	}

	onlyLow := Build([]string{"x"}, time.Now(), []*model.Finding{
		{Severity: model.SevLow, Kind: model.KindDOM},
	}, Summary{})
	if onlyLow.HasBlocking(model.SevHigh) {
		t.Error("只有低危漏洞时, 高危门禁不应拦截")
	}
	if !onlyLow.HasBlocking(model.SevLow) {
		t.Error("低危门禁应当拦截低危漏洞")
	}
}

// TestEmptyReportDistinguishesCleanFromBlocked 区分两种"零漏洞":
// 一种是确实扫干净了, 一种是压根没扫成。把后者说成前者, 等于给出虚假的安全结论。
func TestEmptyReportDistinguishesCleanFromBlocked(t *testing.T) {
	cases := []struct {
		name        string
		summary     Summary
		trustworthy bool
		wantInHTML  string
	}{
		{
			name:        "扫干净了",
			summary:     Summary{Requests: 300, Pages: 20, Endpoints: 15, InjectionPoints: 40},
			trustworthy: true,
			wantInHTML:  "No vulnerabilities found",
		},
		{
			name:        "被防护拦死",
			summary:     Summary{Requests: 12, Pages: 0, Blocked: 12},
			trustworthy: false,
			wantInHTML:  "No usable results",
		},
		{
			name:        "抓到页面但没有参数",
			summary:     Summary{Requests: 40, Pages: 18, InjectionPoints: 0},
			trustworthy: false,
			wantInHTML:  "No usable results",
		},
		{
			name:        "部分被拦",
			summary:     Summary{Requests: 200, Pages: 10, InjectionPoints: 12, Blocked: 30},
			trustworthy: false,
			wantInHTML:  "blocked by WAF",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Build([]string{"https://t.example.com/"}, time.Now(), nil, c.summary)
			if got := r.Trustworthy(); got != c.trustworthy {
				t.Errorf("Trustworthy() = %v, 期望 %v", got, c.trustworthy)
			}
			if !c.trustworthy && r.Warning() == "" {
				t.Error("结果不可信时必须给出说明")
			}
			if c.trustworthy && r.Warning() != "" {
				t.Errorf("结果可信时不应有告警, 实际 %q", r.Warning())
			}

			path := filepath.Join(t.TempDir(), "r.html")
			if err := r.WriteHTML(path); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			if !strings.Contains(string(data), c.wantInHTML) {
				t.Errorf("HTML 报告中应包含 %q", c.wantInHTML)
			}

			var buf bytes.Buffer
			r.WriteText(&buf)
			if c.trustworthy && !strings.Contains(buf.String(), "No vulnerabilities found") {
				t.Error("可信的空结果应当明确说未发现漏洞")
			}
			if !c.trustworthy && strings.Contains(buf.String(), "No vulnerabilities found") {
				t.Errorf("不可信的结果不能说成未发现漏洞:\n%s", buf.String())
			}
		})
	}
}

// TestBlockedScanNeverClaimsSafe 是这一层的底线用例。
func TestBlockedScanNeverClaimsSafe(t *testing.T) {
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil,
		Summary{Requests: 9, Pages: 0, Blocked: 9})
	var buf bytes.Buffer
	r.WriteText(&buf)
	out := buf.String()
	if !strings.Contains(out, "blocked by WAF") {
		t.Errorf("必须说明是被拦截了:\n%s", out)
	}
	if !strings.Contains(out, "the scanner was not let in") {
		t.Errorf("必须说清这不等于目标安全:\n%s", out)
	}
}
