package engine

import (
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// 目标限速 (HTTP 429, 或带 Retry-After 的 503) 的"看见"和"说出来" (RL1L)。
//
// 这一层只读各处本来就在记的计数, 不发请求, 不参与任何抓或不抓、发或不发的决定:
// 发出的请求序列与没有这一层时完全一样。它回答的是「这次的『未发现』到底有多可信」。

// maxRateHostsKept 是留档里最多记几个被限速的主机 (与"少抓得最多的主机"同一量级)。
const maxRateHostsKept = 8

// rateLimitInputs 是汇总限速情况所需的各处计数。
type rateLimitInputs struct {
	HTTP           httpx.RateSnapshot         // 客户端逐主机的应答 / 限速计数
	Probes, Aux    int64                      // 扫描器里因限速无法判断的注入点 / 辅助探测
	ScanHosts      []scanner.HostInconclusive // 其逐主机明细
	PagesLimited   int                        // 爬虫里被限速的页面抓取次数
	PageHosts      []report.HostCount         // 其逐主机明细
	PassiveLimited int64                      // 归档 / 被动情报源的查询被限速的应答数
	Pages          int                        // 抓到的页面数
}

// withRateLimit 把限速情况并进覆盖留档。
//
// 偶发的几个 429 (什么都没丢) 不值得说: 此时原样返回 cov, 命令行的 JSON 与没有这项功能时一字不差。
// 只有限速持续 (见 report.RateLimitHost.Sustained)、或有探测因此没有结论、或几乎没抓到页面 (不超过 1 页) 而入口页本身被限速时才带上,
// 并且这几项本身就让 Coverage.Any() 为真 (cov 为 nil 时新建)。
func withRateLimit(cov *report.Coverage, in rateLimitInputs) *report.Coverage {
	hosts := mergeRateHosts(in)
	sustained := in.PagesLimited > 0 && in.Pages <= 1
	for _, h := range sustainedCandidates(in.HTTP) {
		if h.Sustained() {
			sustained = true
		}
	}
	if !sustained && in.Probes == 0 && in.Aux == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.RateLimitedRequests = int(in.HTTP.RateLimited)
	cov.RateLimitedHosts = hosts
	cov.ProbesInconclusive = int(in.Probes)
	cov.AuxInconclusive = int(in.Aux)
	cov.RateLimitedPages = in.PagesLimited
	cov.PassiveRateLimited = int(in.PassiveLimited)
	cov.RateLimitSustained = sustained
	return cov
}

// sustainedCandidates 把客户端的逐主机计数换成报告里的主机条目, 供判断"持续限速"用 (不截断)。
func sustainedCandidates(s httpx.RateSnapshot) []report.RateLimitHost {
	out := make([]report.RateLimitHost, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		out = append(out, report.RateLimitHost{Host: h.Host, Count: int(h.RateLimited), Requests: int(h.Requests)})
	}
	return out
}

// mergeRateHosts 合并三处的逐主机明细 (应答计数、扫描器的无法判断、爬虫的被限速页面), 被拒最多的在前, 最多 maxRateHostsKept 个。
func mergeRateHosts(in rateLimitInputs) []report.RateLimitHost {
	by := map[string]*report.RateLimitHost{}
	get := func(host string) *report.RateLimitHost {
		h := by[host]
		if h == nil {
			h = &report.RateLimitHost{Host: host}
			by[host] = h
		}
		return h
	}
	for _, h := range in.HTTP.Hosts {
		e := get(h.Host)
		e.Count, e.Requests = int(h.RateLimited), int(h.Requests)
		// 向上取整到秒: 目标要 0.5 秒也算 1 秒, 不写成 0 (0 会被省略, 读起来像"没要求")。
		e.RetryAfterSecs = int((h.RetryAfterMax + 999_999_999) / 1_000_000_000)
	}
	for _, h := range in.ScanHosts {
		e := get(h.Host)
		e.Inconclusive, e.Aux = h.Probes, h.Aux
	}
	for _, h := range in.PageHosts {
		get(h.Host).Pages = h.Count
	}
	out := make([]report.RateLimitHost, 0, len(by))
	for _, h := range by {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if x, y := a.Inconclusive+a.Aux, b.Inconclusive+b.Aux; x != y {
			return x > y
		}
		if a.Pages != b.Pages {
			return a.Pages > b.Pages
		}
		return a.Host < b.Host
	})
	if len(out) > maxRateHostsKept {
		out = out[:maxRateHostsKept]
	}
	return out
}

// reportRateLimit 在扫描结束时说一声目标限速的情况。没有限速痕迹就什么都不说。
//
// 值得说 (见 withRateLimit) 时用覆盖留档里同一段话 (Chinese, 与文本报告、网页覆盖面板一致);
// 只是偶发的几个 429 时只提一行, 不喊。
func reportRateLimit(cov *report.Coverage, in rateLimitInputs, sink Sink) {
	if cov.RateLimitNotable() {
		lines := strings.Split(cov.RateLimitText(), "\n")
		sink.Log("")
		for i, ln := range lines {
			if i > 0 {
				ln = "      " + strings.TrimSpace(ln) // 续行缩进 (界面据此把它们归在同一条提醒下)
			}
			sink.Log("%s", ln)
		}
		return
	}
	if in.HTTP.RateLimited > 0 {
		sink.Log("")
		sink.Log("Hint: the target answered %d requests (of %d responses) with a rate limit response (HTTP 429). That is few, and no probe became inconclusive because of it.",
			in.HTTP.RateLimited, in.HTTP.Requests)
	}
	if in.PassiveLimited > 0 {
		sink.Log("")
		sink.Log("Hint: web archives / passive source queries were rate limited %d times, archive URLs may be incomplete (behavior unchanged, noted only).", in.PassiveLimited)
	}
}
