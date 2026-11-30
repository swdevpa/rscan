package engine

// 仿某物流站的限速夹具 (RL1L): 前 200 个请求全部正常, 随后一大段 (到第 700 个) 全是 429, 之后恢复。
// 站点是合成的 (一个首页、40 个栏目、400 个带查询参数的详情页、少量真有漏洞的页面),
// 请求量够大, 429 窗口能同时落在抓取阶段和侦察阶段。
//
// 只用基线树里就有的接口, 所以这份文件也能在 base_v10a 里跑, 两边的数字并排比较:
// 请求数必须相等、页面数和抓到的垃圾页数必须相等, 变的只有「无回显」和「无法判断 (被限速)」的记账。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// rlLalaItems 是详情页个数。路径只用字母区分 (数字会被端点签名折叠成同一个形状, 只抓前几个)。
const rlLalaItems = 400

func rlLalaWord(prefix string, i int) string {
	return prefix + string(rune('a'+i/676%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}

// rlLalaSite 返回合成站点的处理器: 首页链到 400 个互不同形的详情页 (/pXXX?ref=top, 参数不回显)
// 和 4 个真有漏洞的页面 (/vXXX?q=hello, q 原样回显在 HTML 文本里)。
func rlLalaSite() http.Handler {
	mux := http.NewServeMux()
	page := func(title, body string) string {
		return "<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" + body + "</body></html>"
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/":
			var b strings.Builder
			for i := 0; i < rlLalaItems; i++ {
				fmt.Fprintf(&b, `<a href="/%s?ref=top">item</a> `, rlLalaWord("p", i))
			}
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&b, `<a href="/%s?q=hello">v</a> `, rlLalaWord("v", i))
			}
			_, _ = w.Write([]byte(page("home", b.String())))
		case strings.HasPrefix(r.URL.Path, "/v"):
			_, _ = w.Write([]byte(page("v", "<div>"+r.URL.Query().Get("q")+"</div>")))
		case strings.HasPrefix(r.URL.Path, "/p"):
			_, _ = w.Write([]byte(page("item", "<p>an item</p>")))
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

type rlLalaNumbers struct {
	Requests   int
	Pages      int
	Junk       int // 登记在册、但服务端答的是 429 的页面
	NoEcho     int // 进度里结论是「无回显」的探测
	Inconcl    int // 进度里结论是「无法判断 (被限速)」的探测
	Findings   int
	Limited    int // 服务端实际答 429 的请求数
	Result     *Result
	PagesList  []string
	LimitedSet map[string]bool
}

func rlLalaRun(t *testing.T, window rlDecider, kind string) rlLalaNumbers {
	t.Helper()
	site := rlLalaSite()
	var n atomic.Int64
	var limited atomic.Int64
	limitedPaths := map[string]bool{}
	var mu = make(chan struct{}, 1)
	rec := &rlRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1))
		rec.add(rlNormalize("A", r))
		if window(i, r) {
			limited.Add(1)
			mu <- struct{}{}
			limitedPaths[r.URL.Path] = true
			<-mu
			rlWrite(w, r, kind)
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, func(c *config.Config) {
		c.MaxPages = 5000
		c.MaxRequests = 60000
	})
	out := rlLalaNumbers{Requests: int(r.Requests), Pages: len(r.Pages), Findings: len(r.Findings),
		Limited: int(limited.Load()), Result: r.Res, LimitedSet: limitedPaths}
	for _, p := range r.Res.Pages {
		if i := strings.Index(p, "://"); i >= 0 {
			if j := strings.IndexByte(p[i+3:], '/'); j >= 0 {
				path := p[i+3+j:]
				if q := strings.IndexByte(path, '?'); q >= 0 {
					path = path[:q]
				}
				if limitedPaths[path] {
					out.Junk++
				}
			}
		}
	}
	for _, res := range r.Results {
		switch {
		case res == "no reflection":
			out.NoEcho++
		case strings.HasPrefix(res, "inconclusive"):
			out.Inconcl++
		}
	}
	return out
}

// TestRateLimitSustainedShape 在仿该物流站的夹具上记下数字 (RL_SHAPE_OUT=<文件> 时追加写出, 两棵树各跑一次并排比较)。
func TestRateLimitSustainedShape(t *testing.T) {
	kinds := []string{rlHTML, rlShort, rlJSON}
	for _, kind := range kinds {
		nb := rlLalaRun(t, rlWindow(200, 700), kind)
		line := fmt.Sprintf("kind=%s requests=%d pages=%d junk_pages=%d limited_responses=%d probes_no_echo=%d probes_inconclusive=%d findings=%d",
			kind, nb.Requests, nb.Pages, nb.Junk, nb.Limited, nb.NoEcho, nb.Inconcl, nb.Findings)
		t.Log(line)
		if path := os.Getenv("RL_SHAPE_OUT"); path != "" {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString(line + "\n")
			_ = f.Close()
		}
	}
}
