package scanner

// 限速 (HTTP 429, 或带 Retry-After 的 503) 的探测不能被记成「无回显」/「防护有效」(RL1L)。
//
// 这个文件只用基线树里就有的接口 (Progress 事件、Stats 里的老计数、Findings), 所以同一份文件也能放进
// base_v10a 里跑 —— 在那里「改前失败」是运行期的断言失败 (结论文字还是「无回显」), 不是编译不过。

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// rlLabelOf 是限速探测在进度里应有的结论文字。
const rlLabelOf = "inconclusive (rate limited)"

type rlHarness struct {
	sc      *Scanner
	srv     *httptest.Server
	hits    atomic.Int64
	mu      sync.Mutex
	results []string
}

func (h *rlHarness) Results() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.results...)
}

// newRLHarness 起一个服务端 (handler 收到的 n 是第几个请求, 从 1 数) 和一个接了进度回调的扫描器。
func newRLHarness(t *testing.T, handler func(n int, w http.ResponseWriter, r *http.Request)) *rlHarness {
	t.Helper()
	h := &rlHarness{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(int(h.hits.Add(1)), w, r)
	}))
	t.Cleanup(h.srv.Close)
	cfg := config.Default()
	cfg.Targets = []string{h.srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	h.sc = New(cfg, httpx.New(cfg), nil)
	h.sc.Progress = func(ev Event) {
		h.mu.Lock()
		h.results = append(h.results, ev.Result)
		h.mu.Unlock()
	}
	return h
}

func (h *rlHarness) point(path, name string) *model.InjectionPoint {
	return &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: h.srv.URL + path, Params: map[string][]string{name: {"x"}}},
		Location: model.LocQuery, Name: name,
	}
}

func (h *rlHarness) recon(t *testing.T, pts ...*model.InjectionPoint) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h.sc.ScanRecon(ctx, pts)
}

const rlPad = "padding padding padding padding padding padding padding padding padding padding "

// 各种限速响应的写法。
func rlResp429Long(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	fmt.Fprint(w, "<html><head><title>429 Too Many Requests</title></head><body>"+strings.Repeat(rlPad, 25)+"</body></html>")
}

func rlResp429Short(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	fmt.Fprint(w, "<html><body>Too Many Requests</body></html>")
}

func rlResp429JSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(429)
	fmt.Fprint(w, `{"error":"too many requests"}`)
}

func rlResp503RA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Retry-After", "30")
	w.WriteHeader(503)
	fmt.Fprint(w, "<html><head><title>503</title></head><body>"+strings.Repeat(rlPad, 25)+"</body></html>")
}

// 429 的错误页把参数 HTML 转义后回显 (例如「请求 /search?q=… 太频繁」): 以前被记成「有回显但已正确转义」。
func rlResp429Escaped(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(r.URL.Query().Get("q"))
	fmt.Fprint(w, "<html><head><title>429</title></head><body>too many requests for "+q+strings.Repeat(rlPad, 25)+"</body></html>")
}

// 正常的 200 页面, 参数不回显。
func rlResp200NoEcho(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<html><head><title>ok</title></head><body>nothing here</body></html>")
}

// 限速响应上的探测: 结论是「无法判断 (被限速)」, 不是「无回显」/「有回显但已正确转义」; 恰好一个请求; 没有发现。
func TestRateLimitedProbeIsLabelledInconclusiveNotNoEcho(t *testing.T) {
	cases := []struct {
		name    string
		resp    func(http.ResponseWriter, *http.Request)
		blocked int64 // 又短又没标题的 429 同时被判成「被拦」, 止损计数照旧要喂
	}{
		{"429 带标题的大页面", rlResp429Long, 0},
		{"429 又短又没标题 (同时是被拦)", rlResp429Short, 1},
		{"429 JSON", rlResp429JSON, 1},
		{"503 + Retry-After", rlResp503RA, 0},
		{"429 错误页里把参数转义后回显", rlResp429Escaped, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { c.resp(w, r) })
			h.recon(t, h.point("/search", "q"))
			got := h.Results()
			if len(got) != 1 || got[0] != rlLabelOf {
				t.Errorf("结论 = %q, 应为 %q", got, rlLabelOf)
			}
			if h.hits.Load() != 1 {
				t.Errorf("应恰好一个请求 (不重试、不补发), 实际 %d", h.hits.Load())
			}
			if n := len(h.sc.Findings()); n != 0 {
				t.Errorf("限速的探测不该产生发现, 实际 %d", n)
			}
			if h.sc.Stats.PointsProtect.Load() != 0 || h.sc.Stats.PointsPartial.Load() != 0 {
				t.Errorf("限速的探测不该计入「防护有效」(%d) 或「没回全」(%d)", h.sc.Stats.PointsProtect.Load(), h.sc.Stats.PointsPartial.Load())
			}
			if got := h.sc.Stats.Blocked.Load(); got != c.blocked {
				t.Errorf("被拦计数 = %d, 应为 %d (与基线相同)", got, c.blocked)
			}
		})
	}
}

// 对照: 没有限速的同类页面照旧记成「无回显」/「有回显但已正确转义」, 不会被误标成无法判断。
func TestNonLimitedProbesKeepTheirOldLabels(t *testing.T) {
	long := strings.Repeat(rlPad, 25)
	cases := []struct {
		name string
		resp func(http.ResponseWriter, *http.Request)
		want string
	}{
		{"200 不回显", rlResp200NoEcho, "no reflection"},
		{"200 带 Retry-After 头也不算限速", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "30")
			rlResp200NoEcho(w, r)
		}, "no reflection"},
		{"503 没有 Retry-After 是普通故障", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(503)
			fmt.Fprint(w, "<html><head><title>503</title></head><body>"+long+"</body></html>")
		}, "no reflection"},
		{"404 不回显", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			fmt.Fprint(w, "<html><head><title>nf</title></head><body>"+long+"</body></html>")
		}, "no reflection"},
		{"200 转义后回显", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;", "`", "&#96;", "(", "&#40;", ")", "&#41;",
				"{", "&#123;", "}", "&#125;", "/", "&#47;", "\\", "&#92;", "=", "&#61;", ";", "&#59;", ":", "&#58;", "&", "&amp;",
				"$", "&#36;", "*", "&#42;", "+", "&#43;", "-", "&#45;", ",", "&#44;", " ", "&#32;").Replace(r.URL.Query().Get("q"))
			fmt.Fprint(w, "<html><head><title>ok</title></head><body><div>"+q+"</div></body></html>")
		}, "reflected but encoded"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { c.resp(w, r) })
			h.recon(t, h.point("/search", "q"))
			got := h.Results()
			if len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
				t.Errorf("结论 = %q, 应以 %q 开头", got, c.want)
			}
		})
	}
}

// 本来会成为发现的探测照旧成为发现: 限速的错误页不带回显, 夹在中间的限速响应不改变其余请求的结果。
func TestRateLimitDoesNotChangeFindings(t *testing.T) {
	vuln := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>v</title></head><body><div>"+r.URL.Query().Get("q")+"</div></body></html>")
	}
	// 路径里的序号是奇数的页面被限速, 偶数的正常 (有漏洞的点除了探针还会补发确认请求, 按序号限速会乱掉):
	// 被限速的那些点没有结论, 其余照旧报。
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "1") || strings.HasSuffix(r.URL.Path, "3") || strings.HasSuffix(r.URL.Path, "5") {
			rlResp429Long(w, r)
			return
		}
		vuln(w, r)
	})
	var pts []*model.InjectionPoint
	for i := 0; i < 6; i++ {
		pts = append(pts, h.point(fmt.Sprintf("/v%d", i), "q"))
	}
	h.recon(t, pts...)
	res := h.Results()
	var inj, lim int
	for _, r := range res {
		switch {
		case strings.HasPrefix(r, "injectable"):
			inj++
		case r == rlLabelOf:
			lim++
		}
	}
	if inj != 3 || lim != 3 {
		t.Errorf("六个点里三个被限速、三个正常: 应是 3 个可注入 + 3 个无法判断, 实际 %d + %d (%q)", inj, lim, res)
	}
	if n := len(h.sc.Findings()); n != 3 {
		t.Errorf("发现数 = %d, 应为 3 (只有没被限速的三个)", n)
	}

	// 429 的错误页本身就原样回显了参数 (以前就会出发现): 照旧是发现, 不会被改写成无法判断。
	h2 := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		fmt.Fprint(w, "<html><head><title>429</title></head><body><div>"+r.URL.Query().Get("q")+"</div>"+strings.Repeat(rlPad, 25)+"</body></html>")
	})
	h2.recon(t, h2.point("/echo429", "q"))
	if got := h2.Results(); len(got) != 1 || !strings.HasPrefix(got[0], "injectable") {
		t.Errorf("限速页上已经得出可注入的点照旧报: %q", got)
	}
	if n := len(h2.sc.Findings()); n != 1 {
		t.Errorf("发现数 = %d, 应为 1", n)
	}
}

// 止损照旧: 又短又没标题的 429 同时被判成「被拦」, 连续 25 次后放弃这台主机, 请求数与基线相同;
// 放弃之后的点是「被防护拦截」(与基线相同), 放弃之前收到限速响应的点是无法判断。
func TestBlockGuardStillTripsOnShort429(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Short(w, r) })
	var pts []*model.InjectionPoint
	for i := 0; i < 60; i++ {
		pts = append(pts, h.point(fmt.Sprintf("/p%d", i), "q"))
	}
	h.recon(t, pts...)
	if got := h.hits.Load(); got != blockTripThreshold {
		t.Errorf("止损应在连续 %d 次被拦后触发, 实际发了 %d 个请求", blockTripThreshold, got)
	}
	var lim, blocked int
	for _, r := range h.Results() {
		switch r {
		case rlLabelOf:
			lim++
		case "blocked by WAF":
			blocked++
		}
	}
	if lim != blockTripThreshold || blocked != 60-blockTripThreshold {
		t.Errorf("前 %d 个点收到限速响应 (无法判断), 其余 %d 个被止损拦下 (被防护拦截); 实际 %d / %d", blockTripThreshold, 60-blockTripThreshold, lim, blocked)
	}
	if len(h.sc.BlockedHosts()) != 1 {
		t.Errorf("被放弃的主机应记下来: %v", h.sc.BlockedHosts())
	}
}
