package crawler

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

func runCrawler(t *testing.T) (*Crawler, *testapp.App, string) {
	t.Helper()
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0 // 本地靶场不限速, 让测试跑快点
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}

	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c, app, srv.URL
}

// TestCrawlerNeverTouchesDangerousEndpoints 是最重要的一条。
// 扫描器访问登出或删除接口, 在真实环境里就是生产事故。
func TestCrawlerNeverTouchesDangerousEndpoints(t *testing.T) {
	_, app, _ := runCrawler(t)
	if got := app.DangerousHits(); got != 0 {
		t.Fatalf("破坏性端点被访问了 %d 次, 必须为 0", got)
	}
}

func TestCrawlerFindsQueryParams(t *testing.T) {
	c, _, _ := runCrawler(t)
	want := map[string]bool{
		"/reflect/text":     false,
		"/reflect/attr":     false,
		"/reflect/js":       false,
		"/reflect/textarea": false,
		"/safe/escaped":     false,
	}
	for _, p := range c.Points() {
		for path := range want {
			if strings.Contains(p.Base.URL, path) && p.Name == "q" && p.Location == model.LocQuery {
				want[path] = true
			}
		}
	}
	for path, found := range want {
		if !found {
			t.Errorf("未发现 %s 上的查询参数 q", path)
		}
	}
}

func TestCrawlerFindsPostForm(t *testing.T) {
	c, _, _ := runCrawler(t)
	var text, author bool
	for _, p := range c.Points() {
		if !strings.HasSuffix(p.Base.URL, "/comment") || p.Base.Method != "POST" {
			continue
		}
		if p.Base.BodyKind != model.BodyForm {
			t.Errorf("POST 表单的请求体类型应为 form, 实际 %s", p.Base.BodyKind)
		}
		switch p.Name {
		case "text":
			text = true
			if p.Original != "Say something" {
				t.Errorf("textarea 的默认值应被保留, 实际 %q", p.Original)
			}
		case "author":
			author = true
			if p.Original != "guest" {
				t.Errorf("input 的默认值应被保留, 实际 %q", p.Original)
			}
		}
	}
	if !text || !author {
		t.Errorf("POST 表单字段未全部发现: text=%v author=%v", text, author)
	}
}

// TestEndpointDeduplication 验证同一段代码不会被反复扫描。
func TestEndpointDeduplication(t *testing.T) {
	sigs := map[string]bool{}
	for _, in := range []struct{ method, url string }{
		{"GET", "https://a.com/order/10086/detail?id=1"},
		{"GET", "https://a.com/order/10087/detail?id=2"},
		{"GET", "https://a.com/order/99999/detail?id=3"},
	} {
		sigs[endpointSignature(in.method, in.url, []string{"id"})] = true
	}
	if len(sigs) != 1 {
		t.Errorf("路径中的数字 ID 应归并为同一端点, 实际产生 %d 个签名", len(sigs))
	}

	a := endpointSignature("GET", "https://a.com/search", []string{"q", "page"})
	b := endpointSignature("GET", "https://a.com/search", []string{"page", "q"})
	if a != b {
		t.Error("参数顺序不同不应产生不同签名")
	}
	c := endpointSignature("POST", "https://a.com/search", []string{"q", "page"})
	if a == c {
		t.Error("请求方法不同应产生不同签名")
	}
}

func TestSkipParamsRespected(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.pointsFromURL("https://a.com/form?csrf_token=abc&q=1")

	query := 0
	path := 0
	for _, p := range c.Points() {
		if p.Name == "csrf_token" {
			t.Error("csrf_token 属于跳过参数, 不应生成注入点")
		}
		switch p.Location {
		case model.LocQuery:
			query++
		case model.LocPath:
			path++
		}
	}
	if query != 1 {
		t.Errorf("应只为 q 生成 1 个查询注入点, 实际 %d 个", query)
	}
	// 同一个 URL 还会产出路径型注入点, 它们跟跳过参数无关。
	if path == 0 {
		t.Error("同一个 URL 应当同时产出路径型注入点")
	}
}

func TestDangerousLinkDetection(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"https://a.com/logout", "https://a.com/account/delete?id=1",
		"https://a.com/user/reset-password", "https://a.com/items/remove/5",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s 应被识别为破坏性链接", u)
		}
	}
	for _, u := range []string{"https://a.com/search?q=1", "https://a.com/products"} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s 不应被识别为破坏性链接", u)
		}
	}
}

func TestOutOfScopeRejected(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://inside.com/"}
	cfg.AllowSubdoms = true
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	if !cfg.InScope("https://inside.com/a") {
		t.Error("目标域自身应在范围内")
	}
	if !cfg.InScope("https://api.inside.com/a") {
		t.Error("子域应在范围内")
	}
	if cfg.InScope("https://outside.com/a") {
		t.Error("外部域必须被拒绝")
	}
	if cfg.InScope("https://notinside.com/a") {
		t.Error("后缀相似的域名必须被拒绝")
	}
	if cfg.InScope("javascript:alert(1)") {
		t.Error("非 HTTP 协议必须被拒绝")
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("URL 解析失败 %q: %v", raw, err)
	}
	return u
}
