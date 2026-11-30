package testapp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// SPACases 是单页应用侦察用例涉及的入口地址。
//
// 这三条路径故意都不出现在任何 HTML 链接里, 只能分别通过
// 前端路由表、惰性分包、source map 还原才能发现。
// 扫描器报不出其中哪一条, 就说明对应的那条挖掘链路断了。
var SPACases = []string{
	"/spa/profile/1", // 只写在前端路由表里
	"/spa/hidden",    // 只写在惰性分包里
	"/spa/frommap",   // 只写在 source map 的原始源码里
}

// SPAEntry 是唯一挂在首页上的链接。
const SPAEntry = "/spa/"

// registerSPA 挂上一组模拟单页应用的端点。
func registerSPA(mux *http.ServeMux) {
	// 入口页: 除了一个脚本什么都没有, 跟真实单页应用一样。
	mux.HandleFunc(SPAEntry, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != SPAEntry {
			http.NotFound(w, r)
			return
		}
		writeHTML(w, page("Single-page app", `<div id=app></div><script src="/spa/static/app.js"></script>`))
	})

	// 入口脚本: 带路由表、一个分包引用、一份 source map 声明。
	mux.HandleFunc("/spa/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var routes=[`+
			`{path:"/spa/profile/:id",component:P},`+
			`{path:"/spa/settings",component:S},`+
			`{path:"/spa/*",component:NF}];`+
			`function load(n){return import("chunk-lazy.js")}`+"\n"+
			`//# sourceMappingURL=app.js.map`)
	})

	// 惰性分包: 首页不会加载它, 里面写着另一个入口和它的参数。
	mux.HandleFunc("/spa/static/chunk-lazy.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var routes=[{path:"/spa/hidden"}];`+
			`function q(){return fetch("/spa/hidden?q=" + encodeURIComponent(v))}`)
	})

	// source map: sourcesContent 里是打包前的原文。
	mux.HandleFunc("/spa/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		sm := map[string]any{
			"version": 3,
			"sources": []string{"webpack:///src/views/FromMap.vue"},
			"sourcesContent": []string{
				"export default {\n" +
					"  // minification renames all of these; only the original source shows them\n" +
					"  mounted() {\n" +
					"    const keyword = new URLSearchParams(location.search).get('kw')\n" +
					"    fetch('/spa/frommap?kw=' + keyword)\n" +
					"  },\n" +
					"  routes: [{ path: '/spa/frommap' }]\n" +
					"}\n",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sm)
	})

	// ---- 上面三条链路各自通向的真实反射点 ----

	// 路径段反射, 只有先从路由表发现 /spa/profile/:id 才测得到。
	mux.HandleFunc("/spa/profile/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/spa/profile/")
		writeHTML(w, page("Profile", "<div>User "+id+"</div>"))
	})

	// 查询参数反射, 只有先挖到惰性分包才知道有这个入口和这个参数。
	mux.HandleFunc("/spa/hidden", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("Hidden page", "<div>Search "+r.URL.Query().Get("q")+"</div>"))
	})

	// 查询参数反射, 只有还原 source map 才拿得到 kw 这个名字。
	mux.HandleFunc("/spa/frommap", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("From source map", "<div>Keyword "+r.URL.Query().Get("kw")+"</div>"))
	})

	// 转义正确的对照组。
	mux.HandleFunc("/spa/settings", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("Settings", "<div>Tab "+html.EscapeString(r.URL.Query().Get("tab"))+"</div>"))
	})
}
