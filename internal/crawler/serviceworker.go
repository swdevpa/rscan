package crawler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
)

// service worker 的预缓存清单。
//
// 补的是单页应用上最大的一个盲点。
//
// 打包工具 (workbox、next-pwa、vue-cli 的 PWA 插件) 生成的 service worker
// 里带着一份预缓存清单, 里面是这个应用**每一个**页面和资源的地址 ——
// 几百条路由一次性写在一个文件里。没有比这更直接的入口清单了。
//
// 而它原先一个字节都读不到, 原因有两个, 缺一个都到不了:
//
//	一、sw.js 只出现在 navigator.serviceWorker.register('/sw.js') 里,
//	    不是 <script src>, 爬虫的脚本清单里根本没有它;
//	二、就算当成地址挖出来, hasStaticSuffix 会因为 .js 后缀把它当静态资源
//	    直接丢掉 —— 那条规则本身是对的, 它挡的是真静态资源。
//
// 注册调用又常常写在内联脚本里, 而内联脚本不走深挖那条路。
// 三道门各自都合理, 叠在一起就把这个文件封死了。

// swRegisterRe 匹配 service worker 的注册调用。
//
// 只认带引号的字面量地址。拼出来的 (register(base + '/sw.js')) 认不了,
// 但实测绝大多数应用就是写死的一个路径。
var swRegisterRe = regexp.MustCompile(`serviceWorker\s*\.\s*register\s*\(\s*["']([^"'\s]{1,300})["']`)

// maxServiceWorkers 是整轮扫描最多取几个 service worker。
//
// 一个应用通常就一个。留四个名额是给多主机扫描用的 —— 每个主机一份。
const maxServiceWorkers = 4

// MineServiceWorkers 从一段脚本里找出 service worker 的注册地址。
func MineServiceWorkers(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range swRegisterRe.FindAllStringSubmatch(js, 8) {
		p := m[1]
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// takeSW 申请一次 service worker 的请求配额。同一个地址只放行一次。
func (c *Crawler) takeSW(rawURL string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.swBudget <= 0 || c.swDone[rawURL] {
		return false
	}
	c.swDone[rawURL] = true
	c.swBudget--
	return true
}

// fetchServiceWorkers 取回注册的 service worker 并把里面的地址挖出来。
//
// 预缓存清单就是一串普通的地址字面量, 现成的几条规则全用得上。
func (c *Crawler) fetchServiceWorkers(ctx context.Context, base *url.URL, refs []string) deepMineResult {
	var out deepMineResult
	for _, ref := range refs {
		if ctx.Err() != nil {
			break
		}
		abs := resolve(base, ref)
		if abs == "" || !c.cfg.InScope(abs) || c.cfg.IsDangerous(abs) {
			continue
		}
		if !c.takeSW(abs) {
			continue
		}
		resp, err := c.cli.Do(ctx, newRequest(http.MethodGet, abs))
		if err != nil || resp.Blocked || resp.Status >= 400 || len(resp.Body) > maxScriptBytes {
			continue
		}
		body := resp.Text()
		paths := append(MinePaths(body), MineAbsURLs(body)...)
		eps := append(MineEndpoints(body), MineAbsEndpoints(body)...)
		out.Paths = append(out.Paths, paths...)
		out.Endpoints = append(out.Endpoints, eps...)
		out.Params = append(out.Params, MineParamNames(body)...)
		c.Log("service worker %s: precache manifest gave %d URLs, %d endpoints",
			shortenURL(abs), len(paths), len(eps))
	}
	return out
}
