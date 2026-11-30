package crawler

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/fingerprint"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// noteTech 对一个响应做技术识别, 命中新产品时登记它已知的入口。
//
// 这一步必须对每个响应都做, 包括非 HTML 和 4xx 的响应。
// 恰恰是那些"没内容可爬"的响应最有价值: 一个只返回 JSON 错误的根路径,
// 页面上什么都没有, 但那段错误结构本身就写明了后端是什么产品。
// 认出产品, 就知道它会暴露哪些端点 —— 这是这类主机唯一的入口来源。
//
// "识别到了什么"按产品名记一份 (Techs 的报告口径不变), 而"该产品的已知入口
// 有没有登记过"按 产品+主机 记。原来两件事共用一本账: 通配符扫描下同一个产品
// 摆在几十个主机上, 入口只在第一个主机上登记, 其余主机上的 wp-login.php 之类
// 从来没人问过 —— 而每个主机是各自独立部署的一套。
//
// 代价: 每多一个命中的主机, 就多这个产品的全部已知入口 (一个入口抓一个页面),
// 其中带参数的入口另外登记查询注入点。按现在的入口表, 单个产品最多 8 页、19 个点
// (WSO2), WordPress 是 3 页 6 个点; 逐产品的数字见 TestKnownEntriesCostBounds 的日志,
// 那条测试只守一个宽松上限, 入口表加了产品不必回来改这里。签名松的产品
// (比如 WordPress 认的是任何引用了 /wp-content/ 的页面) 误判也会跟着扩散到更多主机,
// 但总量仍受页数上限和全局请求预算约束。
func (c *Crawler) noteTech(base *url.URL, resp *httpx.Response) []string {
	if resp == nil || resp.Blocked || c.NoFingerprint {
		return nil
	}
	hits := fingerprint.Detect(resp.Header, resp.Text())
	if len(hits) == 0 {
		return nil
	}

	host := ""
	if base != nil {
		host = strings.ToLower(base.Host)
	}

	var fresh []string            // 在这个主机上第一次见到的产品, 要登记入口
	announce := map[string]bool{} // 整个扫描里第一次见到的产品, 才打"识别到"日志
	c.mu.Lock()
	if c.techHosts == nil {
		c.techHosts = map[string]bool{}
	}
	for tech, why := range hits {
		if _, seen := c.techs[tech]; !seen {
			c.techs[tech] = why
			announce[tech] = true
		}
		key := tech + "|" + host
		if c.techHosts[key] {
			continue
		}
		c.techHosts[key] = true
		fresh = append(fresh, tech)
	}
	c.mu.Unlock()
	if len(fresh) == 0 {
		return nil
	}
	sort.Strings(fresh)

	var paths []string
	for _, tech := range fresh {
		entries := fingerprint.EntriesFor(tech)
		// 日志只在第一次认出这个产品时打一条。后面每个主机再打的话,
		// 一次通配符扫描能刷出几十行一模一样的"识别到 WordPress"。
		if announce[tech] {
			if len(entries) == 0 {
				c.Log("fingerprint: %s (%s)", tech, hits[tech])
			} else {
				c.Log("fingerprint: %s (%s), adding %d known entry points for it", tech, hits[tech], len(entries))
			}
		}
		for _, e := range entries {
			if u := c.registerEntry(base, e); u != "" {
				paths = append(paths, u)
			}
		}
	}
	return paths
}

// registerEntry 把一个已知入口登记成注入点, 并返回它的绝对地址。
func (c *Crawler) registerEntry(base *url.URL, e fingerprint.Entry) string {
	ref, err := url.Parse(e.Path)
	if err != nil {
		return ""
	}
	abs := normalizeURL(base.ResolveReference(ref).String())
	if !c.cfg.InScope(abs) || c.cfg.IsDangerous(abs) {
		return ""
	}

	if len(e.Params) > 0 {
		r := newRequest(http.MethodGet, abs)
		for _, name := range e.Params {
			if !c.cfg.SkipParam(name) {
				r.Params[name] = []string{""}
			}
		}
		if len(r.Params) > 0 {
			c.addPointsForRequest(r, model.LocQuery)
		}
	}
	return abs
}

// Techs 返回识别到的技术及其判定依据。
func (c *Crawler) Techs() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.techs))
	for k, v := range c.techs {
		out[k] = v
	}
	return out
}
