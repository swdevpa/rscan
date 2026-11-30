package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 结尾汇总里 robots.txt / sitemap 的两行要分开说 (目标站点一行, 通配符发现的主机一行)。
//
// 两边的上限不同、使用者该做的事也不同: 目标站点是"上限 500、按形状轮转", 已发现主机是
// "每主机 15 个、合计 300 个、还按请求预算缩"。合成一句就说不清哪一边被截断了、数字是哪一边的。
// 这两行原来没有任何断言, 删掉其中一行、或者合并成一行, 整个测试集都不会变红。

// wkCapsSite 起一个站点: robots.txt 里有 robotsDirs 个互不相同的目录, sitemap.xml 里有 sitemapURLs 条同一模板的地址。
func wkCapsSite(t *testing.T, robotsDirs, sitemapURLs int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			var b strings.Builder
			for i := 0; i < robotsDirs; i++ {
				fmt.Fprintf(&b, "Disallow: /area%02d/\n", i)
			}
			fmt.Fprint(w, b.String())
		case "/sitemap.xml":
			if sitemapURLs == 0 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			var b strings.Builder
			b.WriteString(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
			for i := 0; i < sitemapURLs; i++ {
				fmt.Fprintf(&b, "<url><loc>%s/item/%d</loc></url>", srv.URL, 1000+i)
			}
			b.WriteString(`</urlset>`)
			fmt.Fprint(w, b.String())
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>home</body></html>")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>leaf</body></html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// wkCapsReport 跑一遍抓取 (目标 + 一个通配符发现的主机) 再取结尾汇总。
func wkCapsReport(t *testing.T, target, discovered *httptest.Server) string {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target.URL + "/"}
	cfg.SeedURLs = []string{discovered.URL + "/"}
	cfg.MaxDepth = 0
	cfg.MaxPages = 3 // 只为少抓几个页面: 读 robots.txt / sitemap 的账在抓取之前就记好了
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	return sink.joined()
}

var (
	wkTargetLine = regexp.MustCompile(`(?m)^.*in the target's robots\.txt / sitemap.*$`)
	wkHostLine   = regexp.MustCompile(`(?m)^.*robots\.txt / sitemap of wildcard-discovered hosts.*$`)
	wkCountRe    = regexp.MustCompile(`About (\d+) more entries`)
)

// wkLineCount 取出一行里"N 个入口"的 N; 找不到返回 -1。
func wkLineCount(line string) int {
	m := wkCountRe.FindStringSubmatch(line)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// 两边都被截断: 两行各说各的, 数字各是各的, 而且是两行。
func TestReportCapsSaysTargetAndDiscoveredWellKnownSeparately(t *testing.T) {
	target := wkCapsSite(t, 0, 620) // 620 条同一模板的地址, 采纳上限 500
	host := wkCapsSite(t, 22, 0)    // 22 个互不相同的目录, 每主机入口上限 15
	out := wkCapsReport(t, target, host)

	tl, hl := wkTargetLine.FindString(out), wkHostLine.FindString(out)
	if tl == "" {
		t.Fatalf("结尾汇总里缺目标站点的 robots.txt / sitemap 那一行:\n%s", out)
	}
	if hl == "" {
		t.Fatalf("结尾汇总里缺通配符发现的主机的 robots.txt / sitemap 那一行:\n%s", out)
	}
	if tl == hl {
		t.Errorf("两行应当分开说, 却是同一行: %q", tl)
	}
	if strings.Contains(tl, "wildcard") || strings.Contains(hl, "target's") {
		t.Errorf("每一行只该说自己那一边:\n  %q\n  %q", tl, hl)
	}
	// 每行带着自己的数字: 目标站点这边丢的 (620 - 500) 比已发现主机那边丢的 (22 - 15) 多, 不能串。
	nt, nh := wkLineCount(tl), wkLineCount(hl)
	if nt <= 0 || nh <= 0 {
		t.Fatalf("两行都要带着没采纳的入口数: 目标 %d, 主机 %d:\n%s", nt, nh, out)
	}
	if nt <= nh {
		t.Errorf("目标站点没采纳的入口 (约 %d) 应多于已发现主机的 (约 %d), 数字像是串了:\n%s", nt, nh, out)
	}
	if !strings.Contains(out, "cut off by a limit") {
		t.Errorf("robots / sitemap 因采纳上限没采纳, 抬头应是被上限截断:\n%s", out)
	}
}

// 只有目标站点被截断: 不该出现已发现主机那一行 (没有已发现主机丢东西时说它只会误导人)。
func TestReportCapsOnlyTargetWellKnownTruncated(t *testing.T) {
	target := wkCapsSite(t, 0, 620)
	host := wkCapsSite(t, 3, 0) // 3 个入口, 远没到每主机 15 个的上限
	out := wkCapsReport(t, target, host)
	if wkTargetLine.FindString(out) == "" {
		t.Errorf("目标站点被截断, 汇总里该有它那一行:\n%s", out)
	}
	if l := wkHostLine.FindString(out); l != "" {
		t.Errorf("已发现主机没有丢入口, 不该说它: %q", l)
	}
}

// 只有已发现主机被截断: 不该出现目标站点那一行。
func TestReportCapsOnlyDiscoveredWellKnownTruncated(t *testing.T) {
	target := wkCapsSite(t, 0, 10)
	host := wkCapsSite(t, 22, 0)
	out := wkCapsReport(t, target, host)
	if wkHostLine.FindString(out) == "" {
		t.Errorf("已发现主机被截断, 汇总里该有它那一行:\n%s", out)
	}
	if l := wkTargetLine.FindString(out); l != "" {
		t.Errorf("目标站点没有丢入口, 不该说它: %q", l)
	}
}

// 谁都没被截断: 结尾汇总一个字都不说。
func TestReportCapsSilentWhenWellKnownFitsEverywhere(t *testing.T) {
	target := wkCapsSite(t, 0, 10)
	host := wkCapsSite(t, 3, 0)
	out := wkCapsReport(t, target, host)
	if wkTargetLine.FindString(out) != "" || wkHostLine.FindString(out) != "" {
		t.Errorf("没有入口被丢, 不该说 robots / sitemap:\n%s", out)
	}
}
