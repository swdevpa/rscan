package engine

import (
	"fmt"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/report"
)

// 可调上限 (见 crawler/capopts.go) 撞顶时的说明文字。
//
// 覆盖面板以前只会说"每个主机份额是固定的""上限 500", 可那几个数字根本调不了。
// 现在五个上限都有选项, 这里负责把"哪个选项卡住了、建议调到多少、调到多少会被什么压住"说成人话。
// 只读 CapAdvice 里已有的计数, 不发请求、不改变任何抓取结果。

// describeCaps 把使用者设置的上限写成一行, 只列非默认 (非 0) 的项。
func describeCaps(o crawler.CapOptions) string {
	var parts []string
	add := func(v int, label string) {
		if v > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", label, v))
		}
	}
	add(o.DeepFetches, "global deep-fetch quota --deep-fetches")
	add(o.DeepPerHost, "per-host deep-fetch share --deep-per-host")
	add(o.SitemapEntries, "site entries --sitemap-entries")
	add(o.HostEntries, "entries per discovered host --host-entries")
	add(o.HostEntriesTotal, "total entries for discovered hosts --host-entries-total")
	return strings.Join(parts, "; ")
}

// deepAdviceLines 是深挖配额撞顶时的建议行。
func deepAdviceLines(d *report.DeepAdvice) []string {
	if d == nil {
		return nil
	}
	var out []string
	if d.NeedGlobal > 0 {
		x := fmt.Sprintf("      To fetch more: the global quota is %d, raise --deep-fetches to >= %d", d.Limit, d.NeedGlobal)
		if d.OverGlobal == 0 {
			// 全局配额没有挡过人, 但已经刚好用满: 只调每主机份额会去吃全局名额, 排在后面的主机反而取不到。
			x += " (adjust together with --deep-per-host: raising only the per-host share uses up global slots and pushes out later hosts)"
		}
		if d.MaxEffectiveGlobal > 0 && d.NeedGlobal > d.MaxEffectiveGlobal {
			x += fmt.Sprintf(" (with the current request budget at most %d takes effect, a tenth of the budget; for more, also raise --max-requests)", d.MaxEffectiveGlobal)
		}
		out = append(out, x+".")
	}
	if d.OverHost > 0 {
		out = append(out, fmt.Sprintf("      To fetch more: the per-host share is %d, raise --deep-per-host to >= %d (max %d).",
			d.HostShare, d.NeedHost, crawler.MaxDeepPerHostOpt))
	}
	if d.OverBytes > 0 {
		out = append(out, fmt.Sprintf("      %d more were stopped by the total size limit (%d MB): this is a hard memory and traffic limit with no option to change it.",
			d.OverBytes, d.BytesCapMB))
	}
	if d.OverGlobal > 0 || d.OverHost > 0 {
		out = append(out, "      Each slot is one real request plus one script body in memory, so higher values are slower and use more memory.")
	}
	return out
}

// sitemapAdviceLine 是目标站点 robots/sitemap 入口撞顶时的建议。
func sitemapAdviceLine(s *report.SitemapAdvice) string {
	if s == nil {
		return ""
	}
	x := fmt.Sprintf("      To adopt more: raise --sitemap-entries to >= %d (now %d)", s.Need, s.Cap)
	if s.Need > s.MaxEffective {
		switch s.BoundBy {
		case "max_pages":
			x += fmt.Sprintf("; with current settings at most %d takes effect (half of --max-pages), for more also raise --max-pages", s.MaxEffective)
		case "max_requests":
			x += fmt.Sprintf("; with current settings at most %d takes effect (a twentieth of the request budget --max-requests), for more also raise --max-requests", s.MaxEffective)
		default:
			x += fmt.Sprintf("; max %d", s.MaxEffective)
		}
	}
	return x + "."
}

// hostAdviceLines 是通配符发现的主机的入口撞顶时的建议行。
func hostAdviceLines(h *report.HostEntriesAdvice) []string {
	if h == nil {
		return nil
	}
	var out []string
	if h.PerHostDropped > 0 {
		if h.PerHostBoundByPages {
			out = append(out, fmt.Sprintf("      Entries per host are held at %d by half of \"pages per host\". Changing --host-entries does not help, raise --pages-per-host first.", h.PerHost))
		} else {
			out = append(out, fmt.Sprintf("      To adopt more: per host is %d now, raise --host-entries to >= %d (max %d); they share the host's own page quota.",
				h.PerHost, h.NeedPerHost, crawler.MaxHostEntriesOpt))
			if h.MaxEffectivePerHost > 0 && h.NeedPerHost > h.MaxEffectivePerHost {
				// 每主机入口数最多占每主机页数的一半: 想要的比这个大, 单调 --host-entries 不会全部生效。
				out = append(out, fmt.Sprintf("      But entries per host can use at most half of \"pages per host\", with current settings at most %d takes effect; for more, also raise --pages-per-host.", h.MaxEffectivePerHost))
			}
		}
	}
	if h.NeedTotal > 0 {
		x := fmt.Sprintf("      To adopt more: the total is %d now, raise --host-entries-total to >= %d", h.Total, h.NeedTotal)
		if h.MaxEffectiveTotal > 0 && h.NeedTotal > h.MaxEffectiveTotal {
			x += fmt.Sprintf(" (with the current request budget at most %d takes effect, a fiftieth of the budget; for more, also raise --max-requests)", h.MaxEffectiveTotal)
		}
		out = append(out, x+".")
	}
	return out
}
