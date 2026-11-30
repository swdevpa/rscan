package testapp

import "net/http"

// DOMCase 描述靶场里一个已知的 DOM 型漏洞。
type DOMCase struct {
	Path   string
	Source string // 数据来源
	Sink   string // 危险接收点
}

// DOMCases 返回全部已知的 DOM 型漏洞。
//
// 每一条都对应一种真实存在的写法。扫描器要能把它们全找出来 ——
// 这是"DOM 覆盖是否全面"唯一说得清的验证方式。
func DOMCases() []DOMCase {
	return []DOMCase{
		{"/dom", "location.hash", "innerHTML"},
		{"/dom/write", "location.hash", "document.write"},
		{"/dom/eval", "location.hash", "eval"},
		{"/dom/function", "location.hash", "Function"},
		{"/dom/timeout", "location.hash", "setTimeout"},
		{"/dom/insert", "location.hash", "insertAdjacentHTML"},
		{"/dom/outer", "location.hash", "outerHTML"},
		{"/dom/setattr", "location.hash", "setAttribute:onerror"},
		{"/dom/srcdoc", "location.hash", "iframe.srcdoc"},
		{"/dom/domparser", "location.hash", "DOMParser.parseFromString"},
		{"/dom/range", "location.hash", "createContextualFragment"},
		{"/dom/anchor", "location.hash", "a.href"},
		{"/dom/search", "location.search:q", "innerHTML"},
		{"/dom/name", "window.name", "innerHTML"},
		{"/dom/referrer", "document.referrer", "innerHTML"},
		{"/dom/message", "postMessage", "innerHTML"},
		{"/dom/message-guarded", "postMessage", "innerHTML"},
		{"/dom/storage", "localStorage", "innerHTML"},
	}
}

// ProtoPollutionCase 是客户端原型链污染的靶场用例。
//
// 形状照着真实写法来: 把片段当查询串解析, 用点号/方括号路径
// 一层层写进一个对象。这种 deep-merge 式的解析器在前端路由、
// 配置合并、状态恢复里到处都是, 而它们几乎都忘了挡 __proto__。
const ProtoPollutionCase = "/dom/protopollute"

// SafeProtoCase 是对照页: 同样解析片段, 但挡住了危险键名。
//
// 有它才说明检测判的是"能不能写进原型", 而不是"页面有没有解析片段"。
const SafeProtoCase = "/safe/proto-guarded"

// LibVersionCase 是"页面声明了一个有已知构造的库版本"的用例。
//
// 不真的加载 jQuery —— 靶场不该依赖外部文件, 而且 gadget 判定要的
// 只是版本号本身。这里伪造出 jQuery.fn.jquery 让运行期探测读得到,
// 正好也验证了"版本从运行期取, 不看脚本文件名"这个设计。
const LibVersionCase = "/dom/libversion"

// SafeMessageCase 是 postMessage 的误报诱饵页。
//
// 它和 /dom/message 只差一行: 在用数据之前先查 e.origin。
// 这一行决定了它不是漏洞 —— 外站发来的消息会被挡在门外。
//
// 留这个用例是因为踩过一次: 探针原来用 window.postMessage 发给页面自己,
// e.origin 就是页面自身的源, 任何白名单都会放行, 于是凡是"监听 message
// 再做危险操作"的页面全被报成漏洞。实测在 bns.example.com 上一页报出 4 条高危,
// 而那段代码 (milo.js) 的来源白名单写得是对的, 真实攻击者根本打不通。
const SafeMessageCase = "/safe/message-origin"

// TemplateCase 是客户端模板注入的靶场用例。
//
// 它不放进 DOMCases: 模板注入走的是另一条判定路径 ——
// 看的是表达式有没有被求值, 而不是污点有没有流进某个 sink。
const TemplateCase = "/dom/template"

// EchoCase 是模板注入的误报诱饵页: 只把片段当纯文本回显, 不是漏洞。
const EchoCase = "/dom/echohash"

// domPage 生成一个 DOM 测试页。
func domPage(title, script string) string {
	return page(title, `<div id="out">Loading</div><script>`+script+`</script>`)
}

// registerEchoBait 挂上模板注入的误报诱饵页。
//
// 这一页带着 Vue 的 data-v-app 标记, 所以框架检测会认为它用了前端模板框架,
// 但它并没有模板编译器 —— 片段只是被当成纯文本塞进 textContent。
// Vue 3 的生产构建正是这个样子: 运行时版本不带模板编译器, {{...}} 不会求值。
//
// 它专门卡住一种自证式的误判: 模板注入的判据是"页面里搜得到标记串",
// 载荷里一旦写死了那串字面量, 任何把输入回显出来的页面都会命中。
// vibe.example.com 就是这么被误报成"已确认执行"的, 换成弹窗载荷根本不弹。
func registerEchoBait(mux *http.ServeMux) {
	mux.HandleFunc(EchoCase, func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("Plain text echo", `<div data-v-app><div id="out">Loading</div></div>`+
			`<script>document.getElementById('out').textContent = `+
			`decodeURIComponent(location.hash.slice(1));</script>`))
	})
}

// registerDOM 挂上全部 DOM 测试页。
func registerDOM(mux *http.ServeMux) {
	registerEchoBait(mux)

	// 读取整个片段
	hash := `var h = decodeURIComponent(location.hash.slice(1));`
	// 从片段里解析查询串
	qs := `function gv(n){var m=new RegExp("[?&]"+n+"=([^&]*)").exec(location.hash+location.search);` +
		`return m?decodeURIComponent(m[1]):"";}`

	pages := map[string]string{
		"/dom":           hash + `document.getElementById('out').innerHTML = h;`,
		"/dom/write":     hash + `document.write("<div>"+h+"</div>");`,
		"/dom/eval":      hash + `try{eval("var t='"+h+"'");}catch(e){}`,
		"/dom/function":  hash + `try{Function("var t='"+h+"'")();}catch(e){}`,
		"/dom/timeout":   hash + `setTimeout("var t='"+h+"'", 10);`,
		"/dom/insert":    hash + `document.getElementById('out').insertAdjacentHTML('beforeend', h);`,
		"/dom/outer":     hash + `document.getElementById('out').outerHTML = "<div id=out>"+h+"</div>";`,
		"/dom/setattr":   hash + `var i=document.createElement('img');i.setAttribute('src','x');` + `i.setAttribute('onerror', h);document.getElementById('out').appendChild(i);`,
		"/dom/srcdoc":    hash + `var f=document.createElement('iframe');f.srcdoc=h;document.getElementById('out').appendChild(f);`,
		"/dom/domparser": hash + `try{var d=new DOMParser().parseFromString("<div>"+h+"</div>","text/html");` + `document.getElementById('out').appendChild(d.body.firstChild);}catch(e){}`,
		"/dom/range":     hash + `try{var r=document.createRange();r.selectNode(document.body);` + `document.getElementById('out').appendChild(r.createContextualFragment(h));}catch(e){}`,
		"/dom/anchor":    hash + `var a=document.createElement('a');a.href=h;a.textContent='go';` + `document.getElementById('out').appendChild(a);`,
		"/dom/search":    qs + `document.getElementById('out').innerHTML = gv("q");`,
		"/dom/name":      `document.getElementById('out').innerHTML = window.name;`,
		"/dom/referrer":  `document.getElementById('out').innerHTML = document.referrer;`,
		"/dom/message":   `window.addEventListener('message', function(e){` + `var d = (e.data && e.data.message) ? e.data.message : e.data;` + `document.getElementById('out').innerHTML = d;});`,
		"/dom/storage":   `document.getElementById('out').innerHTML = localStorage.getItem('redirect') || '';`,
		// 把片段当查询串, 按路径逐层写进对象 —— 忘了挡 __proto__
		ProtoPollutionCase: `(function(){` +
			`var q=location.hash.replace(/^#\??/,"").split("&");var o={};` +
			`for(var i=0;i<q.length;i++){var kv=q[i].split("=");if(kv.length<2)continue;` +
			`var path=kv[0].replace(/\]/g,"").split(/[\.\[]/);var cur=o;` +
			`for(var j=0;j<path.length-1;j++){if(!cur[path[j]])cur[path[j]]={};cur=cur[path[j]];}` +
			`cur[path[path.length-1]]=decodeURIComponent(kv[1]);}` +
			`document.getElementById('out').textContent='parsed';})();`,
		// 同一个解析器, 但挡住了三个危险键名
		SafeProtoCase: `(function(){` +
			`var bad={__proto__:1,constructor:1,prototype:1};` +
			`var q=location.hash.replace(/^#\??/,"").split("&");var o={};` +
			`for(var i=0;i<q.length;i++){var kv=q[i].split("=");if(kv.length<2)continue;` +
			`var path=kv[0].replace(/\]/g,"").split(/[\.\[]/);var cur=o;var skip=false;` +
			`for(var j=0;j<path.length;j++){if(bad[path[j]]){skip=true;break;}}` +
			`if(skip)continue;` +
			`for(var j=0;j<path.length-1;j++){if(!cur[path[j]])cur[path[j]]={};cur=cur[path[j]];}` +
			`cur[path[path.length-1]]=decodeURIComponent(kv[1]);}` +
			`document.getElementById('out').textContent='parsed';})();`,
		// 先校验消息结构再干活 —— 真实处理器的普遍写法。
		//
		// 通用探针发一个字符串或固定形状的对象过来, 连 if 那一关都过不了,
		// 数据流永远测不出来。只有照着脚本里读出的字段名和门槛值
		// (action 必须等于 render) 拼出来的消息才进得去。
		// 这一页就是用来验证那条通路的。
		"/dom/message-guarded": `window.addEventListener('message', function(e){` +
			`if(!e.data || e.data.action !== 'render') { return; }` +
			`document.getElementById('out').innerHTML = e.data.body;});`,
		// 同样是 postMessage -> innerHTML, 但先查来源。
		// 只接受自己这个源, 外站发来的一律丢弃, 所以这里不是漏洞。
		// 伪造一个 3.2.1, 它落在 CVE-2020-11022/11023 的影响范围内
		LibVersionCase: `window.jQuery = { fn: { jquery: "3.2.1" } };` +
			`document.getElementById('out').textContent = 'lib page';`,
		SafeMessageCase: `window.addEventListener('message', function(e){` +
			`if (e.origin !== window.location.origin) { return; }` +
			`var d = (e.data && e.data.message) ? e.data.message : e.data;` +
			`document.getElementById('out').innerHTML = d;});`,
		// 一个极简的客户端模板引擎: 把花括号里的内容当表达式求值再渲染。
		// AngularJS 和 Vue 做的是同一件事, 只是实现更完整。
		"/dom/template": `window.angular={version:"1.5.8"};` + hash +
			`var tpl = "<div>" + h + "</div>";` +
			`var parts = tpl.split("{{");` +
			`var out = parts[0];` +
			`for (var i = 1; i < parts.length; i++) {` +
			`  var j = parts[i].indexOf("}}");` +
			`  if (j < 0) { out += "{{" + parts[i]; continue; }` +
			`  var expr = parts[i].slice(0, j);` +
			`  try { out += String(eval(expr)); } catch (e) { out += "{{" + expr + "}}"; }` +
			`  out += parts[i].slice(j + 2);` +
			`}` +
			`document.getElementById("out").innerHTML = out;`,
	}

	for path, script := range pages {
		p, sc := path, script
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			writeHTML(w, domPage("DOM test "+p, sc))
		})
	}
}
