package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// routeSite 是个取值路由站点: 首页链向 /idx?page=<处理器名> 二十个不同的取值
// (取值是字母串, 既不是数字翻页也不是动词, 属于"看页面"类的路由参数)。
func routeSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/" {
			for i := 0; i < 20; i++ {
				fmt.Fprintf(&b, `<a href="/idx?page=route%c%c">r</a>`, 'k'+i/5, 'k'+i%5)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawlRoutes(t *testing.T) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	srv := routeSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return cfg, cw, cli
}

// 取值路由里超出名额的取值是有意折叠, 不是截断: 要如实交代 (留档和日志), 但不能算进
// "被上限截断", 否则使用者会去加大一个根本没卡住的上限。
func TestRouteFoldIsReportedButIsNotATruncation(t *testing.T) {
	cfg, cw, cli := crawlRoutes(t)
	if cw.RouteCollapsed() == 0 {
		t.Fatalf("二十个取值超过了每路径的名额, 应当有折叠, 实际 0 (测试前提不成立)")
	}
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov != nil {
		t.Errorf("折叠不是截断, 没有别的上限撞顶时不该写覆盖留档 (命令行 JSON 要跟以前一样): %+v", cov)
	}

	sink := &memSink{}
	reportFolds(cw, sink)
	got := sink.joined()
	if !strings.Contains(got, "value routes") || !strings.Contains(got, "still tested") {
		t.Errorf("日志要交代折叠了多少、参数仍会检测: %s", got)
	}
	// 也不该出现在"被上限截断"的那一段里。
	sink2 := &memSink{}
	reportCaps(cfg, cw, 0, sink2)
	if strings.Contains(sink2.joined(), "value routes") {
		t.Errorf("折叠不该混进截断汇总: %s", sink2.joined())
	}
}

// 什么都没折叠时一句话都不说。
func TestNoFoldNoticeWhenNothingFolded(t *testing.T) {
	srv := farm(t, 3)
	_, cw, _ := crawled(t, srv, 500, 0)
	sink := &memSink{}
	reportFolds(cw, sink)
	if sink.count() != 0 {
		t.Errorf("没有折叠却说话了: %q", sink.joined())
	}
}
