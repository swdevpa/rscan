package crawler

import (
	"net/url"
	"strings"

	"github.com/r1s1226/rscan/internal/httpx"
)

// 非 HTML 响应的挖掘。
//
// 补的是一个自相矛盾的地方: 爬虫花力气把接口地址找出来、排进队列、发出请求,
// 拿回响应之后看一眼 Content-Type 不是 HTML, 整个响应体直接扔掉。
//
// 而渲染器抓到的运行期请求几乎全是 JSON 接口 —— 那是最值钱的一批地址,
// 拿回来的响应里写着下一页的地址、关联资源的地址、以及一整套只有后端
// 知道的 URL。请求已经发了, 钱已经花了, 只差读一下。

// maxNonHTMLMineBytes 是单个非 HTML 响应参与挖掘的字节数上限。
//
// 接口响应偶尔会是几兆的列表导出, 全文扫一遍不划算 —— 有用的地址
// 基本都在前面, 列表后半截是同一个模板的重复。
const maxNonHTMLMineBytes = 2 << 20

// minableBody 判断一个响应体值不值得当文本挖。
//
// 图片、字体、压缩包里不会有地址, 按文本扫只是白烧 CPU。
func minableBody(contentType string) bool {
	ct := strings.ToLower(contentType)
	for _, k := range []string{"json", "javascript", "ecmascript", "text/plain", "text/csv"} {
		if strings.Contains(ct, k) {
			return true
		}
	}
	return false
}

// 反斜杠。直接写在字面量里容易在多层编辑中被吞掉, 这个项目在注入脚本上
// 已经因为这个栽过一次 —— 转义丢了, 整段脚本静默失效, 一次真实扫描
// 从三百多条掉到零条, 全程没有一句报错。用字符码写死, 不依赖任何一层的转义。
var backslash = string(rune(92))

// jsonURLUnescaper 把 JSON 里转义过的地址还原成正常形态。
//
// 两种转义都得管:
//
//	\/     大量 JSON 序列化器会把 / 转义掉, "https:\/\/api.x.com\/v1"
//	& Go 的 encoding/json 默认把 & 转成这个, 于是 "?a=1&b=2"
//	       里的第二个参数根本匹配不到
//
// 不还原的话, 地址正则一条都对不上 —— 不是挖得少, 是整块看不见。
var jsonURLUnescaper = strings.NewReplacer(
	backslash+"/", "/",
	backslash+"u0026", "&",
	backslash+"u003d", "=",
	backslash+"u003f", "?",
	backslash+"u002f", "/",
)

// MineNonHTMLText 从一段非 HTML 文本里挖出地址与端点。
//
// 保持纯函数好测: 作用域判断和注入点登记都在爬虫那一层。
func MineNonHTMLText(text string) (paths []string, endpoints []MinedEndpoint) {
	if text == "" {
		return nil, nil
	}
	if len(text) > maxNonHTMLMineBytes {
		text = text[:maxNonHTMLMineBytes]
	}
	text = jsonURLUnescaper.Replace(text)

	paths = append(paths, MinePaths(text)...)
	paths = append(paths, MineAbsURLs(text)...)
	endpoints = append(endpoints, MineEndpoints(text)...)
	endpoints = append(endpoints, MineAbsEndpoints(text)...)
	return paths, dedupeEndpoints(endpoints)
}

// mineNonHTML 读一个非 HTML 响应, 返回其中值得继续跟的地址,
// 并把读出的"端点 + 参数"登记成注入点。
func (c *Crawler) mineNonHTML(base *url.URL, resp *httpx.Response) []string {
	if resp == nil || len(resp.Body) == 0 || !minableBody(resp.ContentType) {
		return nil
	}
	return c.mineBodyText(base, resp)
}

// looksLikeJSONBody 判断响应体去掉 BOM 和前导空白之后是不是以 { 或 [ 开头。
//
// 补的是"内容类型撒谎"这一类: 老后端、某些框架的默认配置会把 JSON 接口当
// text/html 发出来。resp.IsHTML() 只看 Content-Type, 于是这类响应走 HTML 解析 ——
// 整个 JSON 被当成一个文本节点, 里面的下一页地址、关联资源、参数名一条都看不见,
// 而 mineNonHTML 又因为"是 HTML"根本不会被调用。
//
// 只认第一个有效字符是 { 或 [, 不认别的形状: 真正的 HTML 页面以 < 开头
// (或者 doctype / 注释), 不会被这道判断碰到, 它们的解析结果一个字节都不变。
// 只看开头: 跳过最多 maxJSONSniffBytes (1024) 个前导空白字节, 碰到第一个有效字符就下结论,
// 不扫全文, 判断本身没有代价。
func looksLikeJSONBody(body []byte) bool {
	b := body
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b = b[3:] // UTF-8 BOM
	}
	for i := 0; i < len(b) && i < maxJSONSniffBytes; i++ {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		}
		return false
	}
	return false
}

// maxJSONSniffBytes 是判断"像不像 JSON"时最多跳过的前导空白字节数。
//
// 正常的 JSON 响应开头最多几个换行; 一千个空白之后才出现 { 的响应体
// 不会是接口输出, 不值得为它继续往后看。
const maxJSONSniffBytes = 1024

// mineBodyText 把响应体当文本挖, 返回其中值得继续跟的地址。
//
// 从 mineNonHTML 里拆出来, 让"内容类型是非 HTML"和"内容类型撒谎但形状是 JSON"
// 两条路径共用同一套挖掘, 不会各挖各的、越改越不一致。
func (c *Crawler) mineBodyText(base *url.URL, resp *httpx.Response) []string {
	paths, endpoints := MineNonHTMLText(resp.Text())
	for _, e := range endpoints {
		c.pointsFromMinedEndpoint(base, e)
	}

	var out []string
	seen := map[string]bool{}
	for _, p := range paths {
		abs := resolve(base, p)
		if abs == "" || seen[abs] {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
	}
	if len(out) > 0 || len(endpoints) > 0 {
		c.Log("API response %s: %d URLs, %d endpoints",
			shortenURL(resp.URL), len(out), len(endpoints))
	}
	return out
}

// unescapeIfJSON 只在内容确实是 JSON 时才还原转义。
//
// 现代框架把整个初始状态塞进页面里的 <script type="application/json">
// (Next.js 的 __NEXT_DATA__、Nuxt 的 __NUXT__ 等等), 里面是一整套
// 接口地址和路由 —— 而且是 JSON 转义过的, 地址正则一条都对不上。
//
// 只认 { 或 [ 开头的内容是必要的, 不能对所有内联脚本一律还原:
// 真正的 JS 里 /https:\/\// 这样的正则字面量遍地都是,
// 一律替换会把代码本身改坏。
func unescapeIfJSON(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return s
	}
	return jsonURLUnescaper.Replace(s)
}
