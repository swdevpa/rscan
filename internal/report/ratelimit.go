package report

import (
	"fmt"
	"strings"
)

// 目标限速 (HTTP 429, 或带 Retry-After 的 503) 在报告里的呈现 (RL1L)。
//
// 扫描器没有对限速做任何反应 (不等待、不重试、不降速 —— 发出的请求与没有这套呈现时完全一样),
// 所以被限速的请求拿不到应用自己的输出: 对应的页面没有引出链接和参数、对应的探测点没有得出结论。
// 这些既不是「没有漏洞」也不是「防护有效」, 结尾那句「未发现 XSS 漏洞」必须带上这个前提。

// 判定"限速不是偶发"的两条线 (任一成立): 某个主机被拒不少于 20 次, 或被拒不少于 5 次且占该主机应答的 5% 以上。
// 偶发的几个 429 什么都没丢, 不值得在报告里喊; 超过这两条线说明限速在持续, 使用者该知道并调整速率。
const (
	RateLimitSustainedPct    = 5
	RateLimitSustainedEvents = 20
	// RateLimitSustainedMinEvents: 按比例判断时至少要有这么多次被拒, 免得一次零星的 429 加十九个正常应答就算"持续限速"。
	RateLimitSustainedMinEvents = 5
	// rateLimitLargeSharePct: 无法判断的注入点占全部注入点、或被限速的页面占全部页面的比例达到它,
	// 文本 / HTML 报告就不能再印干巴巴的「未发现 XSS 漏洞」(Trustworthy 为假, Warning 点明原因)。
	rateLimitLargeSharePct = 20
)

// RateLimitHost 是一个被限速主机的汇总 (host 可能是 "*": 超出跟踪上限的其余主机合并计)。
type RateLimitHost struct {
	Host string `json:"host"`
	// Count 是被拒的应答数; Requests 是发往它并拿到应答的请求总数 (含被拒的), 给「占比」做分母。
	Count    int `json:"count"`
	Requests int `json:"requests,omitempty"`
	// Pages 是其中页面抓取被拒的次数; Inconclusive / Aux 是该主机上因限速无法判断的注入点 / 辅助探测数。
	Pages        int `json:"pages,omitempty"`
	Inconclusive int `json:"inconclusive,omitempty"`
	Aux          int `json:"aux,omitempty"`
	// RetryAfterSecs 是目标在限速响应里要求等待的最长秒数 (只是信息, 扫描器没有因此等待)。
	RetryAfterSecs int `json:"retry_after_s,omitempty"`
}

// Sustained 判断这个主机的限速是不是持续的 (见上)。
func (h RateLimitHost) Sustained() bool {
	if h.Count >= RateLimitSustainedEvents {
		return true
	}
	return h.Count >= RateLimitSustainedMinEvents && h.Requests > 0 && h.Count*100 >= h.Requests*RateLimitSustainedPct
}

// RateLimitNotable 判断限速是否值得在报告里说: 持续限速, 或有探测因此没有结论。
// 偶发的几个 429 (什么都没丢) 不算; 此时覆盖留档里也不带任何限速字段。
func (c *Coverage) RateLimitNotable() bool {
	return c != nil && (c.RateLimitSustained || c.ProbesInconclusive > 0 || c.AuxInconclusive > 0)
}

// rateLimitLarge: 因限速没看到的部分占比大 (见 rateLimitLargeSharePct)。
func (s Summary) rateLimitLarge() bool {
	c := s.Coverage
	if c == nil {
		return false
	}
	if c.ProbesInconclusive > 0 && s.InjectionPoints > 0 &&
		c.ProbesInconclusive*100 >= s.InjectionPoints*rateLimitLargeSharePct {
		return true
	}
	if c.RateLimitedPages > 0 && s.Pages > 0 &&
		c.RateLimitedPages*100 >= s.Pages*rateLimitLargeSharePct {
		return true
	}
	return false
}

// RateLimitText 返回覆盖留档里关于限速的一段说明 (中文), 没有可说的返回空串。
func (c *Coverage) RateLimitText() string {
	if !c.RateLimitNotable() {
		return ""
	}
	var b strings.Builder
	b.WriteString("Note: the target is rate limiting (HTTP 429)")
	if c.RateLimitedRequests > 0 {
		fmt.Fprintf(&b, ": %d requests rejected", c.RateLimitedRequests)
		if len(c.RateLimitedHosts) > 0 {
			if h := c.RateLimitedHosts[0]; h.Requests > 0 && h.Count > 0 {
				fmt.Fprintf(&b, " (%[2]s of requests to %[1]s)", cleanHost(h.Host), pctText(h.Count, h.Requests))
			}
		}
	}
	var lost []string
	if c.ProbesInconclusive > 0 {
		lost = append(lost, fmt.Sprintf("%d probe points could not be decided (this is not \"no reflection\")", c.ProbesInconclusive))
	}
	if c.AuxInconclusive > 0 {
		lost = append(lost, fmt.Sprintf("%d auxiliary probes (param fuzzing / combo / stored / blind) also gave no result", c.AuxInconclusive))
	}
	if c.RateLimitedPages > 0 {
		lost = append(lost, fmt.Sprintf("%d page fetches were rejected; they yielded no links or params but still counted against the page limit", c.RateLimitedPages))
	}
	if c.PassiveRateLimited > 0 {
		lost = append(lost, fmt.Sprintf("web archives queries rate limited %d times", c.PassiveRateLimited))
	}
	if len(lost) > 0 {
		b.WriteString("; " + strings.Join(lost, "; "))
	}
	b.WriteString(".\n  Rate limited responses contain none of the application's own output. Whatever was not fetched or not decided was not scanned, so do not assume it is safe.")
	if w := c.maxRetryAfter(); w > 0 {
		fmt.Fprintf(&b, "\n  The target asked to wait up to %d seconds (the scanner did not wait).", w)
	}
	b.WriteString("\n  For better coverage: lower the request rate to <= 3/s (e.g. --rate 3) and concurrency to 2-4, or ask the target owner to allow the scanner's source IP, then scan again.")
	return b.String()
}

// maxRetryAfter 是各主机里目标要求的最长等待秒数; 都没有返回 0。
func (c *Coverage) maxRetryAfter() int {
	m := 0
	for _, h := range c.RateLimitedHosts {
		if h.RetryAfterSecs > m {
			m = h.RetryAfterSecs
		}
	}
	return m
}

// pctText 把 n/total 写成百分数 (向下取整, 不足 1% 写「<1%」)。
func pctText(n, total int) string {
	if total <= 0 {
		return "?"
	}
	if p := n * 100 / total; p >= 1 {
		return fmt.Sprintf("%d%%", p)
	}
	return "<1%"
}

// cleanHost: 主机名来自目标, 写进终端前把控制字符换成空格。
func cleanHost(h string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, h)
}

// RateLimitNote 返回目标限速的说明 (中文), 没有可说的返回空串。
//
// 说明总要让使用者看到: Warning 已经把同一段话说了就不重复 (缺口大且没有更靠前的告警压住它时);
// 否则 (缺口不大; 或 Warning 被「一个页面都没抓到 / 被防护设备拦截」这类更靠前的告警占了) 单独成一段。
// 缺口不大时结论仍然可信, 但仍要如实交代, 免得使用者不知道这次扫描撞过限速 ——
// 单独成一段, 不改变「可信 => 没有告警」这条约定。
func (r *Report) RateLimitNote() string {
	txt := r.Summary.Coverage.RateLimitText()
	if txt == "" || strings.Contains(r.Warning(), txt) {
		return ""
	}
	return txt
}

// rateLimitDominates: 一个页面都没取到时, 限速是不是主因 (限速的应答不少于被拦总数的一半)。
// 又短又没标题的 429 同时也被判成了「被防护拦截」(Blocked), 所以被拦数里含有它们。
func (s Summary) rateLimitDominates() bool {
	c := s.Coverage
	return c != nil && c.RateLimitedRequests > 0 && int64(c.RateLimitedRequests)*2 >= s.Blocked
}
