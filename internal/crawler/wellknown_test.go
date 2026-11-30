package crawler

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 这个文件里的测试只用 seedWellKnown 和公共的构造函数, 不引用任何新增符号,
// 所以能原封不动地放到改动之前的代码上跑 —— 那正是"改前失败"的证据。

// wktSite 是一个记下每个请求的测试站点。
type wktSite struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string
}

func (s *wktSite) origin() string { return s.srv.URL }

func (s *wktSite) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hits...)
}

func (s *wktSite) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits = nil
}

// count 数出请求里以 prefix 开头的个数。
func (s *wktSite) count(prefix string) int {
	n := 0
	for _, h := range s.requests() {
		if strings.HasPrefix(h, prefix) {
			n++
		}
	}
	return n
}

// wktNextIP 给每个测试站点分一个不同的回环地址。
//
// 单主机页数上限、按主机均摊都是按主机名算的 (不含端口), 而 httptest 起的站点
// 主机名全是 127.0.0.1 —— 不分开的话, 几十个"不同主机"在账上是同一个。
var wktNextIP atomic.Int32

func wktListener() net.Listener {
	n := int(wktNextIP.Add(1))
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.%d.%d:0", n/250, 2+n%250)); err == nil {
		return l
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	return l
}

// wktNeedsOwnHosts skips a test that needs each site on its own loopback address.
//
// Per-host caps are keyed by hostname without port. Linux and Windows route all
// of 127.0.0.0/8 to loopback; macOS only configures 127.0.0.1, so wktListener
// falls back to it and every "host" becomes the same one in the accounting.
// Tests that assert on per-host numbers cannot hold there.
func wktNeedsOwnHosts(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("needs one loopback address per test site (127.0.0.0/8); not available on this system")
	}
	l.Close()
}

// newWktSite 起一个站点。handler 拿到的 origin 是站点自己的地址, 方便在 sitemap 里写绝对地址。
func newWktSite(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, origin string)) *wktSite {
	t.Helper()
	s := &wktSite{}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.RequestURI())
		s.mu.Unlock()
		handler(w, r, "http://"+r.Host)
	}))
	s.srv.Listener.Close()
	s.srv.Listener = wktListener()
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

// wktCrawler 造一个不限速、不重试的爬虫。seeds 是喂入的 URL (通配符扫描里发现的主机就在这里)。
func wktCrawler(t *testing.T, targets, seeds []string, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.SeedURLs = seeds
	// 测试站点在不同的回环地址上, 目标的子域规则盖不住它们。
	// 真实的通配符扫描里由 --allow-host *.example.com 一条规则盖住所有发现的主机。
	for _, raw := range append(append([]string(nil), targets...), seeds...) {
		if u, err := url.Parse(raw); err == nil && strings.HasPrefix(u.Hostname(), "127.") {
			cfg.AllowHosts = append(cfg.AllowHosts, u.Hostname())
		}
	}
	cfg.RateLimit = 0
	cfg.Concurrency = 16
	cfg.Timeout = 5 * time.Second
	cfg.Retries = 0
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c.cli = httpx.New(cfg)
	c.NoFingerprint = true
	return c
}

// wktSeeds 跑一遍 seedWellKnown, 返回它交出的入口。
func wktSeeds(t *testing.T, c *Crawler) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.seedWellKnown(ctx)
}

func wktGz(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

func wktHas(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func wktURLSet(locs ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, l := range locs {
		fmt.Fprintf(&b, "<url><loc>%s</loc></url>", l)
	}
	b.WriteString("</urlset>")
	return b.String()
}

func wktIndex(locs ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, l := range locs {
		fmt.Fprintf(&b, "<sitemap><loc>%s</loc></sitemap>", l)
	}
	b.WriteString("</sitemapindex>")
	return b.String()
}

// gzip 压缩的 sitemap 要能读出来, 不多发请求。
//
// sitemap.xml.gz 是大站点的常态 (单个文件上限 50MB, 压缩后才几 MB)。
// 服务器通常把它标成 application/x-gzip, 传输层不会替它解压, 原先读到的
// 是一堆二进制, 里面一条地址也认不出来 —— 整个 sitemap 静默地等于没有。
func TestWellKnownGzipSitemapIsRead(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nSitemap: %s/sm-a.xml.gz\nSitemap: %s/sm-b.xml\n", origin, origin)
		case "/sm-a.xml.gz":
			w.Header().Set("Content-Type", "application/x-gzip")
			w.Write(wktGz(wktURLSet(origin+"/from-gz-a?g=1", origin+"/from-gz-b")))
		case "/sm-b.xml":
			// 文件名是 .xml, 内容却是压缩流: 只能认魔数
			w.Header().Set("Content-Type", "application/xml")
			w.Write(wktGz(wktURLSet(origin + "/from-disguised-gz")))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	for _, p := range []string{"/from-gz-a?g=1", "/from-gz-b", "/from-disguised-gz"} {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("gzip 压缩的 sitemap 里的 %s 没有读出来, 实际入口 %v", p, seeds)
		}
	}
	// 压缩包本身不是页面, 不能当入口
	for _, s := range seeds {
		if strings.Contains(s, "sm-a.xml.gz") {
			t.Errorf("压缩的 sitemap 文件自己不该成为入口: %s", s)
		}
	}
	// 解压是本地的事: 读这两个文件 + robots.txt 一共三个请求, 一个都不多
	if got := len(site.requests()); got != 3 {
		t.Errorf("robots.txt + 两个 sitemap 应当恰好 3 个请求, 实际 %d: %v", got, site.requests())
	}
}

// 索引里的子文件按内容认, 不按后缀认。
//
// 原先只有 .xml 结尾的 loc 才当 sitemap 读, 于是 sitemap.php?type=cats、
// sitemap.xml.gz 这类子文件被当成普通页面塞进入口, 而它们里面的几千条地址
// 一条也没读。这类写法在 WordPress 插件、各种 CMS 和自研系统里都很常见。
func TestWellKnownIndexChildrenAreReadByContent(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktIndex(origin+"/sitemap.php?type=cats", origin+"/child-two.xml.gz", origin+"/child-three.xml"))
		case "/sitemap.php":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(origin+"/cat/shoes", origin+"/cat/hats"))
		case "/child-two.xml.gz":
			w.Header().Set("Content-Type", "application/gzip")
			w.Write(wktGz(wktURLSet(origin + "/from-child-two")))
		case "/child-three.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(origin+"/from-child-three"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	for _, p := range []string{"/cat/shoes", "/cat/hats", "/from-child-two", "/from-child-three"} {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("索引子文件里的 %s 没有读出来, 实际入口 %v", p, seeds)
		}
	}
	for _, s := range seeds {
		if strings.Contains(s, "sitemap.php") || strings.Contains(s, ".xml") {
			t.Errorf("索引里的子 sitemap 不是页面, 不该成为入口: %s", s)
		}
	}
}

// 索引里新增的读法不能顺带打开一个通往破坏性操作的口子。
//
// sitemap.php?...、.xml.gz 这类子文件老代码从不去读, 现在要读, 就得过破坏性闸门 ——
// 读它是一次 GET, 而 /logout、/purge 这类地址 GET 一下就生效。
func TestWellKnownNewIndexShapesGoThroughDangerGate(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(origin+"/logout-map.php?t=1", origin+"/purge-cache.xml.gz", origin+"/ok-map.php?t=2"))
		case "/ok-map.php":
			fmt.Fprint(w, wktURLSet(origin+"/from-ok-map"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(seeds, []string{site.origin() + "/from-ok-map"}) {
		t.Errorf("入口应只有 /from-ok-map, 实际 %v", seeds)
	}
	for _, h := range site.requests() {
		if strings.Contains(h, "logout") || strings.Contains(h, "purge") {
			t.Errorf("破坏性地址不该被请求: %s (全部请求 %v)", h, site.requests())
		}
	}
}

// 读取上限之外的子文件既不读, 也不能当页面入口。
//
// 原先索引超出 12 个名额时, 剩下的 .xml 子文件落进 add() 成了页面入口:
// 每个白占一个入口名额、白抓一次, 抓回来的是一份 XML, 什么也长不出来。
func TestWellKnownUnreadIndexChildrenAreNotSeeds(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 30; i++ {
				locs = append(locs, fmt.Sprintf("%s/sm-sec%02d.xml", origin, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/sm-sec"):
			var n int
			fmt.Sscanf(r.URL.Path, "/sm-sec%d.xml", &n)
			fmt.Fprint(w, wktURLSet(fmt.Sprintf("%s/sec%02d/page", origin, n)))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if got := site.count("/sm-sec"); got != maxSitemapFetches-2 {
		t.Errorf("12 个名额里默认名占 2 个, 应当读 10 个子文件, 实际 %d", got)
	}
	for _, s := range seeds {
		if strings.Contains(s, "/sm-sec") {
			t.Errorf("没读的子 sitemap 不该被当成页面入口: %s", s)
		}
	}
	if len(seeds) != maxSitemapFetches-2 {
		t.Errorf("读了 10 个子文件、每个一条地址, 应当有 10 个入口, 实际 %d", len(seeds))
	}
}

// 对照: 不是索引的文件沿用老规则 —— urlset 里 .xml 结尾的 loc 仍然按 sitemap 读。
//
// 有些站点把子 sitemap 错误地写进 urlset。老行为是读它、不把它当页面入口,
// 这条不能被"按根元素分类"顺手改掉。
func TestWellKnownURLSetKeepsXMLSuffixRule(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktURLSet(origin+"/real-page", origin+"/misfiled-child.xml"))
		case "/misfiled-child.xml":
			fmt.Fprint(w, wktURLSet(origin+"/from-misfiled-child"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/real-page", site.origin() + "/from-misfiled-child"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("入口应为 %v, 实际 %v", want, seeds)
	}
	if site.count("/misfiled-child.xml") != 1 {
		t.Errorf("urlset 里的 .xml 应当被当 sitemap 读一次, 实际请求 %v", site.requests())
	}
}

// 纯文本 sitemap (一行一个地址) 也要读, 而 200 状态的 HTML 错误页不能被误读。
func TestWellKnownTextSitemap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/sitemap.txt\n", origin)
		case "/sitemap.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%[1]s/t-one\r\n%[1]s/t-two?q=1\r\nnot a url line\r\n  %[1]s/t-three  \n", origin)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/t-one", site.origin() + "/t-two?q=1", site.origin() + "/t-three"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("文本 sitemap 应读出 %v, 实际 %v", want, seeds)
	}
}

// 对照: 单页应用对任何路径都返回 200 的 HTML 外壳, 那不是 sitemap。
// 外壳里满是 http 开头的地址 (脚本、样式、canonical), 一条都不能当入口。
func TestWellKnownHTMLSoftErrorIsNotASitemap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><head><link rel="canonical" href="%[1]s/canon">
<script src="%[1]s/static/app.js"></script></head><body>
%[1]s/bare-url-in-text
<a href="%[1]s/link">x</a></body></html>`, origin)
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 0 {
		t.Errorf("HTML 外壳不是 sitemap, 不该读出入口, 实际 %v", seeds)
	}
}

// 超过采纳上限时, 按形状轮转挑选, 而不是取文档顺序的前 500 条。
//
// 这是实测过的形态: 一个 sitemap 里前 1500 条是同一个模板的文章,
// 后面才是 /search、/account/orders 这几种不同的入口。取前 500 条,
// 后面几种一个也轮不到 —— 请求数一样, 覆盖面差了一个数量级。
func TestWellKnownShapesBeatDocumentOrder(t *testing.T) {
	distinct := []string{"/search", "/account/orders", "/tools/convert?fmt=pdf", "/support/tickets", "/api/v1/status"}
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 1500; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", origin, 1000+i*7))
		}
		for _, p := range distinct {
			locs = append(locs, origin+p)
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 500 {
		t.Fatalf("采纳上限是 500 (不能放大也不能缩小), 实际 %d", len(seeds))
	}
	for _, p := range distinct {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("排在 1500 条同模板文章后面的 %s 被挤掉了", p)
		}
	}
	posts := 0
	for _, s := range seeds {
		if strings.Contains(s, "/blog/post-") {
			posts++
		}
	}
	if posts != 495 {
		t.Errorf("5 种不同入口各取一个, 其余名额给文章 (495), 实际 %d", posts)
	}
}

// 根目录下的单页 (/about-us、/pricing) 不能被饿死。
//
// 它们各自是一个形状。"每个形状只留 3 个、其余丢掉"的做法会把它们和
// 几百篇文章同等对待 —— 这里的轮转是每个形状轮流取一个, 直到凑满,
// 所以几百个各不相同的单页一个都不会少。
func TestWellKnownRootLevelPagesAreNotStarved(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 400; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", origin, 1000+i))
		}
		for i := 0; i < 300; i++ {
			locs = append(locs, fmt.Sprintf("%s/page-%c%c-name", origin, 'a'+i/26, 'a'+i%26))
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	slugs := 0
	for _, s := range seeds {
		if strings.Contains(s, "/page-") {
			slugs++
		}
	}
	if slugs != 300 {
		t.Errorf("300 个各不相同的根目录单页应当全部保留 (老行为只留了 100 个), 实际 %d", slugs)
	}
	if len(seeds) != 500 {
		t.Errorf("总数应恰好是 500, 实际 %d", len(seeds))
	}
}

// 挑选是确定的: 同一份输入两次结果一字不差, 顺序也一样。
func TestWellKnownSelectionIsDeterministic(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 900; i++ {
			switch i % 3 {
			case 0:
				locs = append(locs, fmt.Sprintf("%s/a/item-%d?x=1", origin, i))
			case 1:
				locs = append(locs, fmt.Sprintf("%s/b/item-%d.html", origin, i))
			default:
				locs = append(locs, fmt.Sprintf("%s/c%d/list", origin, i))
			}
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	first := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	second := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(first, second) {
		t.Error("同样的输入两次挑出了不同的入口或顺序")
	}
}

// wktLegacySeedWellKnown 是改动之前 seedWellKnown 的原样拷贝, 只改了名字。
// 它是"单目标扫描一切照旧"的对照基准: 新代码在不触及新能力的输入上,
// 交出的入口列表、顺序和发出的请求都必须与它一字不差。
func wktLegacySeedWellKnown(c *Crawler, ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] || len(out) >= maxWellKnownURLs {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		seen[u] = true
		out = append(out, u)
	}

	for _, origin := range c.targetOrigins() {
		if ctx.Err() != nil {
			break
		}
		var sitemaps []string

		if body, ok := c.fetchText(ctx, origin+"/robots.txt"); ok {
			paths := 0
			for _, m := range robotsPathRe.FindAllStringSubmatch(body, 300) {
				p := robotsPath(m[1])
				if p == "" {
					continue
				}
				if abs, err := url.Parse(origin); err == nil {
					if ref, err := url.Parse(p); err == nil {
						add(abs.ResolveReference(ref).String())
						paths++
					}
				}
			}
			for _, m := range robotsSitemapRe.FindAllStringSubmatch(body, 20) {
				sitemaps = append(sitemaps, m[1])
			}
			c.Log("robots.txt: %s 采纳 %d 条路径, 声明 %d 个 sitemap", origin, paths, len(sitemaps))
		}

		if len(sitemaps) == 0 {
			sitemaps = append(sitemaps, origin+"/sitemap.xml", origin+"/sitemap_index.xml")
		}

		fetched := 0
		for i := 0; i < len(sitemaps) && fetched < maxSitemapFetches; i++ {
			if ctx.Err() != nil {
				break
			}
			body, ok := c.fetchText(ctx, sitemaps[i])
			if !ok {
				continue
			}
			fetched++
			n := 0
			for _, m := range sitemapLocRe.FindAllStringSubmatch(body, 3000) {
				loc := strings.TrimSpace(m[1])
				// sitemap 索引文件里的 loc 指向的还是 sitemap
				if strings.HasSuffix(strings.ToLower(loc), ".xml") && len(sitemaps) < maxSitemapFetches {
					sitemaps = append(sitemaps, loc)
					continue
				}
				add(loc)
				n++
			}
			if n > 0 {
				c.Log("sitemap: %s 采纳 %d 条地址", shortenURL(sitemaps[i]), n)
			}
		}
	}
	return out
}

// wktParityFixtures 是几种常见的 robots.txt / sitemap 组合, 都是老代码能正确处理的形态。
// 站点里的绝对地址用 origin 拼, 两次运行之间只有端口相同才可比, 所以同一个站点跑两遍。
var wktParityFixtures = []struct {
	name    string
	handler func(w http.ResponseWriter, r *http.Request, origin string)
}{
	{"robots 与单个 sitemap", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nDisallow: /admin/\nDisallow: /export/*.csv\nAllow: /public\nDisallow: /*\nSitemap: %s/sm.xml\n", o)
		case "/sm.xml":
			fmt.Fprint(w, wktURLSet(o+"/p1", o+"/p2?id=5", o+"/admin/", o+"/p3#frag", "http://elsewhere.invalid/x"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"没有 robots.txt, 默认两个名字都存在", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/sm-a.xml", o+"/sm-b.xml"))
		case "/sitemap_index.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-index-name"))
		case "/sm-a.xml":
			fmt.Fprint(w, wktURLSet(o+"/a1", o+"/a2"))
		case "/sm-b.xml":
			fmt.Fprint(w, wktURLSet(o+"/b1"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"robots 声明多个 sitemap, 含重复地址之外的写法", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/one.xml\nSitemap: %s/two.xml\nSitemap: %s/missing.xml\n", o, o, o)
		case "/one.xml":
			fmt.Fprint(w, wktURLSet(o+"/one-a", o+"/one-b", o+"/logout", o+"/delete/9"))
		case "/two.xml":
			fmt.Fprint(w, wktURLSet(o+"/two-a"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"只有 robots.txt", func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *\nDisallow: /backup/\nDisallow: /cgi-bin/*\nDisallow: /tmp$\n")
			return
		}
		http.NotFound(w, r)
	}},
	{"什么都没有", func(w http.ResponseWriter, r *http.Request, o string) { http.NotFound(w, r) }},
	{"两级索引, 子文件都以 .xml 结尾", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/lvl2.xml"))
		case "/lvl2.xml":
			fmt.Fprint(w, wktIndex(o+"/lvl3.xml"))
		case "/lvl3.xml":
			fmt.Fprint(w, wktURLSet(o+"/deep-1", o+"/deep-2"))
		default:
			http.NotFound(w, r)
		}
	}},
	// 目标源上 .xml 结尾的 sitemap 老代码从不过破坏性闸门, 原样保留 (不改覆盖面);
	// 收紧只发生在老代码根本不会去读的新写法上, 见下面的专门测试。
	{"名字带危险关键字的 .xml 子文件: 老行为原样保留", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/sitemap-delete-log.xml", o+"/sitemap-ok.xml"))
		case "/sitemap-delete-log.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-delete-log"))
		case "/sitemap-ok.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-ok"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"接近上限但没超: 480 条", func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 480; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, i))
		}
		fmt.Fprint(w, wktURLSet(locs...))
	}},
	{"robots 路径加 sitemap 刚好 500 条", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			var b strings.Builder
			for i := 0; i < 100; i++ {
				fmt.Fprintf(&b, "Disallow: /d%03d/\n", i)
			}
			w.Write([]byte(b.String()))
		case "/sitemap.xml":
			var locs []string
			for i := 0; i < 400; i++ {
				locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		default:
			http.NotFound(w, r)
		}
	}},
}

// 单目标扫描: 入口列表、顺序和发出的请求, 与改动之前一字不差。
func TestWellKnownSingleTargetParityWithLegacy(t *testing.T) {
	for _, fx := range wktParityFixtures {
		fx := fx
		t.Run(fx.name, func(t *testing.T) {
			site := newWktSite(t, fx.handler)
			target := []string{site.origin() + "/"}

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			legacy := wktLegacySeedWellKnown(wktCrawler(t, target, nil, nil), ctx)
			legacyReqs := site.requests()
			site.reset()
			got := wktSeeds(t, wktCrawler(t, target, nil, nil))
			gotReqs := site.requests()

			if !reflect.DeepEqual(got, legacy) {
				t.Errorf("入口列表变了\n老: %v\n新: %v", legacy, got)
			}
			if !reflect.DeepEqual(gotReqs, legacyReqs) {
				t.Errorf("请求序列变了\n老: %v\n新: %v", legacyReqs, gotReqs)
			}
		})
	}
}

// 多个目标 (--url-file 的常见形态) 也一样: 候选不超上限时, 顺序是"逐个源: 先 robots 再 sitemap"。
func TestWellKnownMultiTargetParityWithLegacy(t *testing.T) {
	a := newWktSite(t, wktParityFixtures[0].handler)
	b := newWktSite(t, wktParityFixtures[1].handler)
	c := newWktSite(t, wktParityFixtures[3].handler)
	targets := []string{a.origin() + "/", b.origin() + "/x", c.origin() + "/"}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	legacy := wktLegacySeedWellKnown(wktCrawler(t, targets, nil, nil), ctx)
	got := wktSeeds(t, wktCrawler(t, targets, nil, nil))
	if !reflect.DeepEqual(got, legacy) {
		t.Errorf("多目标入口列表变了\n老: %v\n新: %v", legacy, got)
	}
	if len(got) == 0 {
		t.Error("对照夹具本身应当有入口")
	}
}

// 喂入的 URL 都在目标主机上时, 不是"已发现的主机", 不多发任何请求。
func TestWellKnownSeedURLsOnTargetHostChangeNothing(t *testing.T) {
	site := newWktSite(t, wktParityFixtures[0].handler)
	target := []string{site.origin() + "/"}
	seedURLs := []string{site.origin() + "/", site.origin() + "/some/page?x=1", site.origin() + "/other"}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	legacy := wktLegacySeedWellKnown(wktCrawler(t, target, nil, nil), ctx)
	legacyReqs := site.requests()
	site.reset()

	got := wktSeeds(t, wktCrawler(t, target, seedURLs, nil))
	if !reflect.DeepEqual(got, legacy) {
		t.Errorf("同主机的喂入 URL 不该改变入口\n老: %v\n新: %v", legacy, got)
	}
	if !reflect.DeepEqual(site.requests(), legacyReqs) {
		t.Errorf("同主机的喂入 URL 不该多发请求\n老: %v\n新: %v", legacyReqs, site.requests())
	}
}

// 同一个 sitemap 只读一次。
//
// robots.txt 按 User-agent 分组重复写同一条 Sitemap 很常见, 索引也可能把自己
// 再列一遍。老代码每出现一次读一次: 白花请求, 还白占 12 个读取名额。
func TestWellKnownDuplicateSitemapIsReadOnce(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: a\nSitemap: %[1]s/sm.xml\nUser-agent: b\nSitemap: %[1]s/sm.xml\n", origin)
		case "/sm.xml":
			// 索引把自己也列了一遍
			fmt.Fprint(w, wktIndex(origin+"/sm.xml", origin+"/child.xml"))
		case "/child.xml":
			fmt.Fprint(w, wktURLSet(origin+"/from-child"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(seeds, []string{site.origin() + "/from-child"}) {
		t.Errorf("入口应只有 /from-child, 实际 %v", seeds)
	}
	if got := site.count("/sm.xml"); got != 1 {
		t.Errorf("/sm.xml 应只读一次, 实际 %d 次: %v", got, site.requests())
	}
}

// 多个目标 (--url-file 的形态) 共用 500 的上限: 按形状轮转让每个主机都分到名额,
// 而不是文档顺序里排在前面的主机把它吃光。
//
// 实测过: 20 个主机各 40 条 Disallow, 老代码只采纳了前 12 个主机的路径,
// 后 8 个主机的 robots.txt 读了个寂寞。
func TestWellKnownMultiTargetCapSpreadsAcrossHosts(t *testing.T) {
	var targets []string
	for i := 0; i < 20; i++ {
		s := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			for j := 0; j < 40; j++ {
				fmt.Fprintf(w, "Disallow: /dir%02d/\n", j)
			}
		})
		targets = append(targets, s.origin()+"/")
	}
	seeds := wktSeeds(t, wktCrawler(t, targets, nil, nil))
	if len(seeds) != maxWellKnownURLs {
		t.Fatalf("800 条候选应被压到 %d, 实际 %d", maxWellKnownURLs, len(seeds))
	}
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	if len(per) != 20 {
		t.Errorf("20 个主机都该有入口, 实际只有 %d 个", len(per))
	}
}

// 端到端: 从 gzip sitemap 和索引子文件里读出的地址, 真的会被爬虫抓到。
func TestWellKnownGzipAndIndexSeedsAreCrawled(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/index.xml\n", origin)
		case "/index.xml":
			fmt.Fprint(w, wktIndex(origin+"/sitemap.php?type=cats", origin+"/more.xml.gz"))
		case "/sitemap.php":
			fmt.Fprint(w, wktURLSet(origin+"/only-in-php-sitemap?a=1"))
		case "/more.xml.gz":
			w.Header().Set("Content-Type", "application/x-gzip")
			w.Write(wktGz(wktURLSet(origin + "/only-in-gz-sitemap")))
		case "/only-in-php-sitemap", "/only-in-gz-sitemap":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>到了</body></html>")
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>home</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	seen := strings.Join(c.Pages(), "\n")
	for _, p := range []string{"/only-in-php-sitemap", "/only-in-gz-sitemap"} {
		if !strings.Contains(seen, p) {
			t.Errorf("sitemap 里的 %s 没有被抓到, 实际页面:\n%s", p, seen)
		}
	}
}
