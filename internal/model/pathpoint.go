package model

import (
	"net/url"
	"path"
	"strconv"
	"strings"
)

const (
	// PathSegPrefix 是"替换第 i 段"这类路径注入点的名字前缀, 例如 seg2。
	PathSegPrefix = "seg"
	// PathAppendName 表示"在路径末尾追加一段"。
	//
	// 单独留这一种, 是因为它能覆盖两类现有段替换够不着的情况:
	// 一是 PATH_INFO 式路由, 多出来的一段会被应用当成参数读走;
	// 二是把未知路径原样印回页面的 404 页, 这是路径型反射最常见的出处。
	PathAppendName = "append"
)

// maxPathSegments 限制单个路径最多取几段做注入点。
//
// 深路径按段展开会迅速膨胀, 而真正可控的段几乎都在末尾: 越靠前越可能是
// 写死的模块名和目录名。所以超出上限时从后往前取。
const maxPathSegments = 5

// staticPathExts 是明显不会走应用逻辑的静态资源后缀, 整条路径直接跳过。
var staticPathExts = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".woff": true,
	".woff2": true, ".ttf": true, ".eot": true, ".map": true, ".mp4": true,
	".webm": true, ".pdf": true, ".zip": true, ".gz": true,
}

// PathPoints 为一个 URL 生成路径型注入点。
//
// 路径段和查询参数一样是使用者可控的输入, 一样会被回显到面包屑、404 页、
// canonical 链接和 og:url 这些地方, 但纯粹按参数找注入点的扫描器完全看不到它们。
// 这也是没有任何查询参数的站点依然可能存在反射型 XSS 的原因。
func PathPoints(base *Request) []*InjectionPoint {
	u, err := url.Parse(base.URL)
	if err != nil || u.Host == "" {
		return nil
	}
	if staticPathExts[strings.ToLower(path.Ext(u.Path))] {
		return nil
	}

	segs := SplitPathSegments(u.Path)

	// 末尾追加一段: 不依赖路径上已有的任何东西, 空路径也适用。
	out := []*InjectionPoint{{
		Base:     base,
		Location: LocPath,
		Name:     PathAppendName,
	}}

	start := 0
	if len(segs) > maxPathSegments {
		start = len(segs) - maxPathSegments
	}
	for i := start; i < len(segs); i++ {
		if segs[i] == "" {
			continue // 连续斜杠切出来的空段, 替换它只会改变路径形状
		}
		out = append(out, &InjectionPoint{
			Base:     base,
			Location: LocPath,
			Name:     PathSegPrefix + strconv.Itoa(i),
			Original: segs[i],
		})
	}
	return out
}

// Label 返回注入点在报告里的可读名字。
//
// 查询参数的名字本身就好读, 直接用; 路径段的内部名是 seg2 这种下标,
// 直接印出来没人看得懂它指的是路径的哪一截。
func (p *InjectionPoint) Label() string {
	if p.Location != LocPath {
		return p.Name
	}
	if p.Name == PathAppendName {
		return "appended path segment"
	}
	i := strings.TrimPrefix(p.Name, PathSegPrefix)
	if p.Original != "" {
		return "path segment " + i + " (was " + p.Original + ")"
	}
	return "path segment " + i
}

// SplitPathSegments 把 URL 路径切成段。
//
// 生成注入点和真正拼请求 URL 的地方必须共用这一个函数: 段下标是注入点的身份,
// 两边切法不一致的话, "第 2 段"指向的就不是同一截路径了。踩过一次。
//
// 末尾的空段要去掉。/a/b/ 直接切出来是 ["a","b",""], 带着它往后追加会得到
// /a/b//PROBE, 多出来的斜杠会被服务端规范化, 于是跳一次重定向 ——
// 而重定向时 URL 会被重新编码一遍, %3C 变成 %253C, 探针就废了。
func SplitPathSegments(p string) []string {
	clean := strings.TrimPrefix(p, "/")
	if clean == "" {
		return nil
	}
	segs := strings.Split(clean, "/")
	if n := len(segs); n > 0 && segs[n-1] == "" {
		segs = segs[:n-1]
	}
	return segs
}
