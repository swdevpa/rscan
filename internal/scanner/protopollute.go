package scanner

import (
	"context"
	"net/url"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// ppMarker 是往 Object.prototype 上写的标记名。
//
// 固定不变, 因为浏览器里那段检查代码要按名字去读它。
// 名字取得足够怪, 不会和页面自己的属性撞上。
const ppMarker = "__rscanPP__"

// ppVectors 是原型链污染的几种常见写法。
//
// 只放片段里。这一条是硬约束:
// __proto__[x]=1 发进查询串时, Node 那边凡是把查询参数合并进对象的写法
// 都可能被污染, 而服务端的 Object.prototype 是全站共用的 ——
// 那会影响到这个站点的其他用户, 属于破坏性操作, 不该由扫描器代做。
// 片段根本不会随请求发出去, 零服务端风险, 而客户端污染本来就是
// 通向 DOM XSS 的那条路, 该测的一点没少。
func ppVectors() []string {
	return []string{
		// 最常见: 把片段当查询串解析再合并进对象
		"?__proto__[" + ppMarker + "]=1",
		"?__proto__." + ppMarker + "=1",
		// 绕开只过滤 __proto__ 这个名字的写法
		"?constructor[prototype][" + ppMarker + "]=1",
		"?constructor.prototype." + ppMarker + "=1",
		// 整个片段直接就是键值对的写法
		"__proto__[" + ppMarker + "]=1",
		"constructor[prototype][" + ppMarker + "]=1",
	}
}

// probePrototypePollution 试探页面是否存在客户端原型链污染。
//
// 污染本身不是 XSS, 而是一个原语: 一旦能往 Object.prototype 上写东西,
// 后面任何"读可选参数"的代码都可能被带偏 —— 库的 option 合并、
// 模板引擎的默认值、脚本 src 的拼接都属于这一类。
// 赏金平台对这条单独定级, 所以独立报出来, 并在说明里讲清它需要配一个
// gadget 才能变成 XSS。
func (s *Scanner) probePrototypePollution(ctx context.Context, pageURL string) {
	if s.ver == nil {
		return
	}
	clean := stripFragment(pageURL)
	for _, v := range ppVectors() {
		if ctx.Err() != nil {
			return
		}
		target := clean + "#" + v
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if err != nil || !res.Polluted {
			continue
		}

		// 同一个主机只报一条。
		//
		// 这一条是拿三百零七条噪声换来的。实测 post.ch: 污染代码在
		// www.post.ch/api/headerjs 这个共用头部脚本里, 而每个加载这个头部的
		// 页面都会被判成"有污染", 于是一个库的问题报了三百零七次。
		//
		// 对使用者是灾难: 照着提三百零七份报告会被项目方直接封号,
		// 而真正要提的就一份 —— 一个停维护的库, 一处共用资产, 一个修复点。
		//
		// 按主机去重而不是按页面: 污染代码是站点级的资产, 不是页面级的。
		if !s.takePollutedHost(target) {
			return
		}

		evidence := "Object.prototype." + ppMarker + " was written"
		if res.PollutedBy != "" {
			// 把根因直接写进证据。只说"被污染了"的话, 使用者还得自己
			// 去一兆的打包产物里翻污染点; 钩子已经把调用栈抓下来了,
			// 没有理由不告诉他。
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
		return // 一个页面报一条就够, 几种写法只是同一个问题的不同入口
	}
}

// ppVectorLooksSafe 判断一条向量确实只作用在客户端。
//
// 单独拎出来是为了能直接测: 这个判断错了会把污染载荷发给服务端,
// 后果是别人的站点被污染, 不是我们自己的事。
func ppVectorLooksSafe(fragment string) bool {
	return !strings.ContainsAny(fragment, "?&") || strings.HasPrefix(fragment, "?")
}

// takePollutedHost 判断这个主机是不是第一次报原型链污染。
//
// 污染代码通常是站点级的共用脚本 (实测 post.ch 上是 api/headerjs),
// 一个主机报一条就够。返回 false 表示这个主机已经报过了。
func (s *Scanner) takePollutedHost(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true // 解析不出主机就不去重, 宁可多报也不要漏
	}
	host := strings.ToLower(u.Host)

	s.ppMu.Lock()
	defer s.ppMu.Unlock()
	if s.ppHosts == nil {
		s.ppHosts = map[string]bool{}
	}
	if s.ppHosts[host] {
		return false
	}
	s.ppHosts[host] = true
	return true
}

// pollutedHost 判断这个主机是不是已经被确认可以原型链污染。
//
// 供 gadget 判定用: 有一类构造 (读没有默认值的可选参数那种) 只有在
// 原型能被污染的前提下才成立, 光看库版本判不出来。
func (s *Scanner) pollutedHost(host string) bool {
	s.ppMu.Lock()
	defer s.ppMu.Unlock()
	return s.ppHosts[strings.ToLower(host)]
}

// PageHostPolluted 判断某个页面所在的主机是不是确认可以原型链污染。
//
// 供引擎筛选静态挖出来的 gadget 位置用: 污染不了的主机上,
// 那些位置只是普通的默认值处理, 报出来是噪声。
func (s *Scanner) PageHostPolluted(pageURL string) bool {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" {
		return false
	}
	return s.pollutedHost(u.Host)
}
