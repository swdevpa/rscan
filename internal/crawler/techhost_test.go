package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/fingerprint"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

const c2WPMarkup = `<html><head><link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>blog</body></html>`

// c2LogSink 收集爬虫打出的日志行。
type c2LogSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *c2LogSink) log(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *c2LogSink) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// c2QueryPoints 返回落在某个主机前缀下的查询注入点, 形如 "/wp-login.php redirect_to"。
func c2QueryPoints(c *Crawler, hostPrefix string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range c.Points() {
		if p.Location != model.LocQuery || !strings.HasPrefix(p.Base.URL, hostPrefix) {
			continue
		}
		k := strings.TrimPrefix(p.Base.URL, hostPrefix) + " " + p.Name
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func c2WPResponse() *httpx.Response {
	return &httpx.Response{
		Status:      200,
		Header:      http.Header{},
		Body:        []byte(c2WPMarkup),
		ContentType: "text/html",
	}
}

// 同一个产品摆在同一次扫描的三个主机上: 每个主机都该登记它的已知入口。
//
// 原来 noteTech 按产品名一次性去重, 入口只在第一个主机上登记 ——
// 而每个主机是各自独立部署的一套, 其余两个主机上的 wp-login.php 从来没人问过。
func TestTechEntriesRegisteredOnEveryHost(t *testing.T) {
	mk := func() *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, c2WPMarkup)
		}))
		t.Cleanup(s.Close)
		return s
	}
	a, b, c3 := mk(), mk(), mk()

	var sink c2LogSink
	cw := c2CrawlWith(t, []string{a.URL + "/"}, func(cfg *config.Config) {
		cfg.SeedURLs = []string{b.URL + "/", c3.URL + "/"}
		cfg.AllowHosts = []string{"127.0.0.1"}
	}, sink.log)

	want := []string{
		"/ s",
		"/wp-admin/admin-ajax.php action",
		"/wp-admin/admin-ajax.php s",
		"/wp-login.php action",
		"/wp-login.php loggedout",
		"/wp-login.php redirect_to",
	}
	for name, srv := range map[string]*httptest.Server{"A": a, "B": b, "C": c3} {
		got := c2QueryPoints(cw, srv.URL)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("主机 %s 上的入口注入点 = %v, 期望 %v", name, got, want)
		}
	}

	// Techs 是按产品名的报告, 口径不变: 三个主机也只有一条。
	techs := cw.Techs()
	if len(techs) != 1 || techs["WordPress"] == "" {
		t.Errorf("Techs() 应当只有 WordPress 一项, 实际 %v", techs)
	}
	// 日志只在第一次认出时打一条, 不随主机数重复。
	if n := sink.count("fingerprint: WordPress"); n != 1 {
		t.Errorf("\"识别到 WordPress\" 应当只打 1 次, 实际 %d 次: %v", n, sink.lines)
	}
}

// c2CrawlWith 和 c2Crawl 一样, 只是在跑之前接上日志。
func c2CrawlWith(t *testing.T, targets []string, tune func(*config.Config), logf func(string, ...any)) *Crawler {
	t.Helper()
	return c2CrawlHook(t, targets, tune, func(c *Crawler) { c.Log = logf })
}

// 单主机对照: 同一个主机上再多几个页面命中同一个产品, 不该重复登记, 也不该重复打日志。
func TestTechEntriesRegisteredOncePerHost(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var sink c2LogSink
	c.Log = sink.log

	base := mustURLC2(t, "https://a.example.com/blog/1")
	first := c.noteTech(base, c2WPResponse())
	if len(first) != len(fingerprint.EntriesFor("WordPress")) {
		t.Fatalf("第一次应当返回 WordPress 的全部 %d 个入口, 实际 %v", len(fingerprint.EntriesFor("WordPress")), first)
	}
	pointsAfterFirst := len(c.Points())
	if pointsAfterFirst == 0 {
		t.Fatal("带参数的入口应当登记成注入点")
	}

	// 同一主机的另一个页面 (路径不同, 主机相同) 再命中
	if again := c.noteTech(mustURLC2(t, "https://a.example.com/blog/2"), c2WPResponse()); len(again) != 0 {
		t.Errorf("同一主机上不该重复登记入口, 又返回了 %v", again)
	}
	if n := len(c.Points()); n != pointsAfterFirst {
		t.Errorf("同一主机上注入点数变了: %d -> %d", pointsAfterFirst, n)
	}
	if n := sink.count("fingerprint: WordPress"); n != 1 {
		t.Errorf("日志应当只打 1 次, 实际 %d 次", n)
	}
}

// 直接调用版: 不同主机各登记一次, 报告里仍只有一项, 日志仍只有一条。
func TestTechEntriesPerHostDirect(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var sink c2LogSink
	c.Log = sink.log

	entries := len(fingerprint.EntriesFor("WordPress"))
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		got := c.noteTech(mustURLC2(t, "https://"+h+"/"), c2WPResponse())
		if len(got) != entries {
			t.Errorf("%s: 应当返回 %d 个入口, 实际 %d", h, entries, len(got))
		}
		for _, u := range got {
			if !strings.HasPrefix(u, "https://"+h+"/") {
				t.Errorf("%s: 入口地址应当落在本主机上, 实际 %s", h, u)
			}
		}
		if pts := c2QueryPoints(c, "https://"+h); len(pts) != 6 {
			t.Errorf("%s: 应当有 6 个入口查询注入点, 实际 %v", h, pts)
		}
	}
	if techs := c.Techs(); len(techs) != 1 {
		t.Errorf("Techs() 应当只有 1 项, 实际 %v", techs)
	}
	if n := sink.count("fingerprint: "); n != 1 {
		t.Errorf("\"识别到\" 应当只打 1 条, 实际 %d 条: %v", n, sink.lines)
	}
	// 判定依据保留的是第一次见到时的那一条
	if !strings.Contains(c.Techs()["WordPress"], "wp-content") {
		t.Errorf("判定依据应当被保留, 实际 %q", c.Techs()["WordPress"])
	}
}

// 端口不同就是不同的服务, 各自登记。
func TestTechEntriesPerHostIncludesPort(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	entries := len(fingerprint.EntriesFor("WordPress"))
	if n := len(c.noteTech(mustURLC2(t, "https://a.example.com:8443/"), c2WPResponse())); n != entries {
		t.Errorf(":8443 应当登记 %d 个入口, 实际 %d", entries, n)
	}
	if n := len(c.noteTech(mustURLC2(t, "https://a.example.com/"), c2WPResponse())); n != entries {
		t.Errorf("默认端口的同名主机是另一个服务, 应当登记 %d 个入口, 实际 %d", entries, n)
	}
	// 主机名大小写不影响
	if n := len(c.noteTech(mustURLC2(t, "https://A.Example.com/"), c2WPResponse())); n != 0 {
		t.Errorf("主机名大小写不同不该算新主机, 却返回了 %d 个入口", n)
	}
}

// 同一主机上先后认出不同产品: 每个产品各自登记, 互不占用对方的名额。
func TestTechEntriesDistinctProductsOnSameHost(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	base := mustURLC2(t, "https://a.example.com/")

	wp := c.noteTech(base, c2WPResponse())
	drupal := c.noteTech(base, &httpx.Response{
		Status: 200,
		Header: http.Header{"X-Generator": []string{"Drupal 10"}},
		Body:   []byte("<html></html>"), ContentType: "text/html",
	})
	if len(wp) != len(fingerprint.EntriesFor("WordPress")) {
		t.Errorf("WordPress 入口数 %d", len(wp))
	}
	if len(drupal) != len(fingerprint.EntriesFor("Drupal")) {
		t.Errorf("Drupal 入口数 %d, 期望 %d", len(drupal), len(fingerprint.EntriesFor("Drupal")))
	}
	if techs := c.Techs(); len(techs) != 2 {
		t.Errorf("Techs() 应当有 2 项, 实际 %v", techs)
	}
}

// 对照: 被拦截的响应、关闭指纹的爬虫、没有命中的响应, 依然什么都不做。
func TestNoteTechStillNoOpWhenExpected(t *testing.T) {
	base := mustURLC2(t, "https://a.example.com/")

	blocked := c2WPResponse()
	blocked.Blocked = true
	c := c2NewCrawler(t, "https://example.com/")
	if got := c.noteTech(base, blocked); got != nil {
		t.Errorf("被拦截的响应不该做识别: %v", got)
	}

	c = c2NewCrawler(t, "https://example.com/")
	c.NoFingerprint = true
	if got := c.noteTech(base, c2WPResponse()); got != nil || len(c.Techs()) != 0 {
		t.Errorf("NoFingerprint 时不该做识别: %v %v", got, c.Techs())
	}

	c = c2NewCrawler(t, "https://example.com/")
	plain := &httpx.Response{Status: 200, Header: http.Header{}, Body: []byte("<html>hello</html>"), ContentType: "text/html"}
	if got := c.noteTech(base, plain); got != nil || len(c.Techs()) != 0 {
		t.Errorf("没有命中时不该有任何产出: %v %v", got, c.Techs())
	}
}

// 入口表里单个产品的代价上限。
//
// 这几个数是"宽松的上限", 不是入口表现状的拷贝: 现在最大的产品 (WSO2) 是 8 页 19 个点,
// 这里留了余量。以后往 fingerprint 表里加更大一点的产品不该让这条测试莫名其妙地红;
// 只有出现一个"每多一个命中主机就多抓十几页、注入几十个点"的产品时, 才值得停下来
// 想想通配符扫描下它会被乘以多少个主机。
const (
	sanePagesPerProduct  = 12 // 每个命中主机为一个产品多抓的页面数 (= 入口数)
	saneParamsPerEntry   = 8  // 单个入口上登记的参数个数
	sanePointsPerProduct = 30 // 每个命中主机为一个产品多登记的查询注入点数
)

// 每个产品在每个命中主机上的额外代价必须有界, 上限见上面的常量。
// 逐产品的实际数字打在日志里, noteTech 注释里引用的数字 (WSO2 最多) 以这张表为准。
func TestKnownEntriesCostBounds(t *testing.T) {
	var rows []string
	for _, tech := range fingerprint.KnownTechs() {
		es := fingerprint.EntriesFor(tech)
		params := 0
		for _, e := range es {
			params += len(e.Params)
			if len(e.Params) > saneParamsPerEntry {
				t.Errorf("%s 的入口 %s 有 %d 个参数, 超过上限 %d", tech, e.Path, len(e.Params), saneParamsPerEntry)
			}
		}
		if len(es) > sanePagesPerProduct {
			t.Errorf("%s 有 %d 个入口, 每多一个命中主机就多抓这么多页, 超过上限 %d", tech, len(es), sanePagesPerProduct)
		}
		if params > sanePointsPerProduct {
			t.Errorf("%s 合计 %d 个查询注入点, 超过上限 %d", tech, params, sanePointsPerProduct)
		}
		rows = append(rows, fmt.Sprintf("%s: %d 个入口 (每多一个命中主机多抓 %d 页), %d 个查询注入点", tech, len(es), len(es), params))
	}
	sort.Strings(rows)
	t.Logf("每个命中主机的额外代价:\n  %s", strings.Join(rows, "\n  "))
}

func mustURLC2(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
