package engine

import (
	"context"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// 并行 DOM (--parallel-dom) 在引擎这一侧的两个小件: 能不能开, 以及收尾汇总。
// 放在单独的文件里, 默认流程的 Run 里只多几行接线。

// parallelDOMBlocker 返回并行 DOM 不能启用的原因 (空串表示可以)。
//
// 条件: 有浏览器且没关 DOM 检测; 不是"抓完再测"(顺序模式); 不是验证模式 (会发攻击载荷,
// 和抓取交织出了问题很难判断是哪一步惹的); 浏览器标签页池至少 2 个 (否则没有可让出的空位)。
func parallelDOMBlocker(opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser) string {
	switch {
	case !cfg.EnableDOM || ver == nil || browser == nil:
		return "no browser available or DOM testing is off"
	case opts.Sequential:
		return "test after crawl was chosen (sequential mode)"
	case opts.Confirm:
		return "confirm mode (--confirm) does not run in parallel"
	case cfg.BrowserPool < 2:
		return "only 1 browser tab, no free slot to share"
	}
	return ""
}

// startParallelDOM 按条件启动并行 DOM, 返回 nil 表示没有启用 (已经记过原因)。
// 不能启用时的行为与没带这个选项完全一样。
func startParallelDOM(ctx context.Context, opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser,
	sc *scanner.Scanner, cw interface {
		EnableDOMFeed()
	}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	if !opts.ParallelDOM || ctx.Err() != nil {
		return nil
	}
	if reason := parallelDOMBlocker(opts, cfg, ver, browser); reason != "" {
		sink.Log("Parallel DOM not enabled: %s, using the default flow (DOM testing after the crawl).", reason)
		return nil
	}
	// Gov 只在浏览器确实存在时才赋值: 把 nil 的 *verify.Browser 塞进接口会得到一个非 nil 的接口值, 调用时才 panic。
	feed.Gov = browser
	return launchParallelDOM(ctx, cfg, sc, cw, feed, sink)
}

// launchParallelDOM 是启动的后半段 (条件已经满足, feed.Gov 已就位): 启动协调者、打开爬虫的完成页面登记、说明开了什么。
// 单独成函数是为了引擎级测试能用假浏览器驱动同一段代码。
func launchParallelDOM(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, cw interface {
	EnableDOMFeed()
}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	dom := sc.StartDOMStream(ctx, feed)
	if dom == nil {
		return nil
	}
	cw.EnableDOMFeed() // 要在 Run 之前
	sink.Log("Parallel DOM enabled: crawled pages are tested during the crawl, so DOM results show up earlier (using at most %d/%d browser tabs at once, at lower browser priority, early tests run in a separate browser context); pages not tested in time are tested after the crawl. Coverage aims to match the default flow, but pages that depend on browser state (cookies, local storage) may get extra or missed reports; the crawl may be a little slower.",
		dom.Lanes(), cfg.BrowserPool)
	return dom
}

// scanDOMFinal 是并行 DOM 开启时的收尾 DOM 阶段 (引擎的 DOM 型一节里 dom != nil 的那个分支)。
func scanDOMFinal(ctx context.Context, sc *scanner.Scanner, dom *scanner.DOMStream, targets []scanner.DOMTarget, sink Sink) {
	skipped, delta, fresh := sc.ClassifyFinal(targets, dom)
	sink.Log("Testing for DOM-based XSS on %d pages (%d already tested early and skipped, %d only filling gaps, %d tested as usual)...",
		len(targets), skipped, delta, fresh)
	st := sc.ScanDOMResume(ctx, targets, dom)
	if ctx.Err() == nil {
		logParallelDOMSummary(sink, st)
	}
}

// logParallelDOMSummary 收尾阶段结束后交代并行 DOM 做了什么、补了什么。
func logParallelDOMSummary(sink Sink, st scanner.DOMStreamStats) {
	share := 0.0
	if all := st.EarlyLoads + st.FinalDeltaLoads; all > 0 {
		share = 100 * float64(st.FinalDeltaLoads) / float64(all)
	}
	sink.Log("Parallel DOM summary: %d pages tested early (%d browser visits, %d blocked, %d failed); %d pages gap-filled (%d visits: %d first pass, %d fragment, %d query), gap-fill visits are %.1f%% of all DOM visits in this scan (upper bound); %d pages overflowed the queue, %d pages hit the record cap.",
		st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.FinalDelta, st.FinalDeltaLoads, st.FinalR1, st.FinalFrag, st.FinalQuery, share,
		st.QueueDropped, st.RecordsCap)
	if st.FinalStale > 0 {
		sink.Log("Parallel DOM: %d pages had stale cookies in the separate early-test context and had their first pass redone in the default context; %d of them behaved differently and were fully retested.", st.FinalStale, st.FinalStaleDiff)
	}
}
