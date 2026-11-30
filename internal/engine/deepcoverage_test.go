package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 深挖配额撞顶要说出来, 而且要进覆盖留档。
//
// 原来的 30 个深挖名额撞顶时一声不吭 —— 不在结尾汇总里, 也不在 JSON 的 coverage 里,
// 使用者只会看到"未发现漏洞", 不知道还有一批惰性分包和 source map 没读。

// deepChunkSite 起一个单页应用: 入口脚本 (声明 source map) 字面量引用 nChunks 个分包。
func deepChunkSite(t *testing.T, nChunks int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/static/app.js"></script></body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		var b strings.Builder
		for i := 0; i < nChunks; i++ {
			fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
		}
		b.WriteString("\n//# sourceMappingURL=app.js.map")
		fmt.Fprint(w, b.String())
	})
	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".map") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/x/y?z=1';"]}`)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var r=1;`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDeepOverQuotaReachesCoverageAndSummary(t *testing.T) {
	srv := deepChunkSite(t, 38) // 加 source map 共 39 个需求, 单主机份额 30
	cfg, cw, cli := crawled(t, srv, 500, 0)

	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.DeepOverQuota != 9 || !cov.Any() {
		t.Fatalf("深挖撞顶的 9 个没进覆盖留档: %+v", cov)
	}

	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	out := sink.joined()
	for _, want := range []string{"deep-fetch quota", "9 more", "upper bound", "--max-requests"} {
		if !strings.Contains(out, want) {
			t.Errorf("结尾汇总缺 %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "cut off by a limit") {
		t.Errorf("深挖撞的是配额, 抬头应是被上限截断:\n%s", out)
	}
}

// 控制用例: 名额够用时覆盖留档还是 nil (JSON 报告一字不差), 结尾汇总一个字都不说。
func TestDeepQuotaSilentWhenNotExhausted(t *testing.T) {
	srv := deepChunkSite(t, 10)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil {
		t.Errorf("没撞顶时应当返回 nil: %+v", cov)
	}
	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	if sink.count() != 0 {
		t.Errorf("没撞任何上限却说话了:\n%s", sink.joined())
	}
}

// 被丢掉的主机名单进覆盖留档: 数量以传入的计数为准, 名单最多留 100 个。
func TestCollectCoverageKeepsDroppedHostNames(t *testing.T) {
	srv := farm(t, 3)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	few := []string{"a.example.com", "b.example.com"}
	cov := collectCoverage(cfg, cw, cli, 2, few)
	if cov.HostsDropped != 2 || strings.Join(cov.HostsDroppedNames, ",") != "a.example.com,b.example.com" {
		t.Errorf("名单没进留档: %+v", cov)
	}

	var many []string
	for i := 0; i < 250; i++ {
		many = append(many, fmt.Sprintf("h%03d.example.com", i))
	}
	cov = collectCoverage(cfg, cw, cli, len(many), many)
	if cov.HostsDropped != 250 {
		t.Errorf("总数必须是真实的 250, 实际 %d", cov.HostsDropped)
	}
	if len(cov.HostsDroppedNames) != maxHostsDroppedKept ||
		cov.HostsDroppedNames[0] != "h000.example.com" || cov.HostsDroppedNames[99] != "h099.example.com" {
		t.Errorf("名单应留前 %d 个: 实际 %d 个", maxHostsDroppedKept, len(cov.HostsDroppedNames))
	}

	// 留档里的名单是拷贝: 改它不会动到调用方的切片
	cov.HostsDroppedNames[0] = "changed"
	if many[0] != "h000.example.com" {
		t.Error("留档的名单和调用方的切片共用了内存")
	}
	// 没丢主机时名单为空 (JSON 里不出现这个字段)
	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil && cov.HostsDroppedNames != nil {
		t.Errorf("没丢主机时不该有名单: %+v", cov)
	}
}
