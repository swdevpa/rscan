package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

// 计数: 每个因限速无法判断的注入点恰好记一次, 逐主机; 没有限速时全是零。
func TestInconclusiveCountersPerPoint(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/lim") {
			rlResp429Long(w, r)
			return
		}
		rlResp200NoEcho(w, r)
	})
	h.recon(t, h.point("/lim1", "q"), h.point("/lim2", "q"), h.point("/fine", "q"))
	if got := h.sc.Stats.ProbesInconclusive.Load(); got != 2 {
		t.Errorf("ProbesInconclusive = %d, 应为 2", got)
	}
	if got := h.sc.Stats.AuxInconclusive.Load(); got != 0 {
		t.Errorf("AuxInconclusive = %d, 应为 0", got)
	}
	probes, aux, hosts := h.sc.RateLimitStats()
	if probes != 2 || aux != 0 || len(hosts) != 1 || hosts[0].Host != "127.0.0.1" || hosts[0].Probes != 2 {
		t.Errorf("逐主机明细不对: %d %d %+v", probes, aux, hosts)
	}

	// 对照: 完全没有限速。
	h2 := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp200NoEcho(w, r) })
	h2.recon(t, h2.point("/a", "q"), h2.point("/b", "q"))
	probes, aux, hosts = h2.sc.RateLimitStats()
	if probes != 0 || aux != 0 || len(hosts) != 0 {
		t.Errorf("没有限速时计数应全空: %d %d %+v", probes, aux, hosts)
	}
}

// 逐主机计数有界: 超过 1024 个主机后并进「其余主机」桶, 总数准确。
func TestInconclusiveTallyBounded(t *testing.T) {
	s := &Scanner{}
	const n = 4000
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < n; i += 8 {
				s.noteInconclusive(fmt.Sprintf("http://H%d.Example.com/x", i)) // 大写主机名要折成小写
				s.noteAuxInconclusive(fmt.Sprintf("http://h%d.example.com/y", i))
			}
		}(g)
	}
	s.noteInconclusive("not a url \x7f") // 取不出主机名的并进其余主机桶
	wg.Wait()
	probes, aux, hosts := s.RateLimitStats()
	if probes != n+1 || aux != n {
		t.Fatalf("总数必须准确: %d %d", probes, aux)
	}
	if len(hosts) > maxRLHosts {
		t.Errorf("主机条目 %d 超过上限 %d", len(hosts), maxRLHosts)
	}
	var sp, sa int
	var overflow bool
	for _, h := range hosts {
		sp += h.Probes
		sa += h.Aux
		if h.Host == rlOverflowKey {
			overflow = true
		}
		if h.Host != strings.ToLower(h.Host) {
			t.Errorf("主机名应折成小写: %q", h.Host)
		}
	}
	if sp != n+1 || sa != n || !overflow {
		t.Errorf("各主机条目之和应等于总数且有其余主机桶: %d %d %v", sp, sa, overflow)
	}
}

// 短探针补问被限速: 这个点没有被问清, 是「无法判断」, 不是「没回全」(PointsPartial) 或「防护有效」。
// (基线里这样的点计入 PointsPartial; 对照: 补问没被限速时仍是「没回全」。)
func TestShortProbeFillRateLimited(t *testing.T) {
	run := func(limitFollowUps bool) (*rlHarness, reconResult) {
		// 全量探针被截断到 12 个字符 (只够问出 <), 之后的短探针补问要么被限速、要么照常回显 (同样被截断)。
		h := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
			if n > 1 && limitFollowUps {
				rlResp429Long(w, r)
				return
			}
			q := r.URL.Query().Get("q")
			if len(q) > 12 {
				q = q[:12]
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "<html><head><title>t</title></head><body><div>%s</div></body></html>", q)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return h, h.sc.probePoint(ctx, h.point("/trunc", "q"))
	}

	h, res := run(true)
	if res.feasible || !res.rateLimited || describeRecon(res) != resultRateLimited {
		t.Errorf("补问被限速的点应是无法判断: feasible=%v rateLimited=%v %q", res.feasible, res.rateLimited, describeRecon(res))
	}
	if h.sc.Stats.PointsPartial.Load() != 0 || h.sc.Stats.PointsProtect.Load() != 0 {
		t.Errorf("不该计入「没回全」(%d) 或「防护有效」(%d)", h.sc.Stats.PointsPartial.Load(), h.sc.Stats.PointsProtect.Load())
	}
	if h.sc.Stats.ProbesInconclusive.Load() != 1 || h.hits.Load() < 2 {
		t.Errorf("ProbesInconclusive=%d hits=%d: 应记 1 次, 且补问请求照发", h.sc.Stats.ProbesInconclusive.Load(), h.hits.Load())
	}

	// 对照: 补问没被限速, 同一个点仍是「没回全」, 没有无法判断。
	h2, res2 := run(false)
	if res2.rateLimited || !res2.partial || h2.sc.Stats.ProbesInconclusive.Load() != 0 || h2.sc.Stats.PointsPartial.Load() != 1 {
		t.Errorf("没限速时应保持「没回全」: rateLimited=%v partial=%v inconclusive=%d partialStat=%d",
			res2.rateLimited, res2.partial, h2.sc.Stats.ProbesInconclusive.Load(), h2.sc.Stats.PointsPartial.Load())
	}
	// 两种情形发出的请求数相同 (限速不改变请求序列)。
	if h.hits.Load() != h2.hits.Load() {
		t.Errorf("请求数应相同: 限速 %d, 对照 %d", h.hits.Load(), h2.hits.Load())
	}
}

// 序列确认被限速: 点已经得出可注入, 照旧是发现 (基线行为), 不记成无法判断; 请求序列与基线相同。
func TestSeqConfirmRateLimitedKeepsFinding(t *testing.T) {
	app := testapp.New()
	var seqProbes int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "zzq") { // 序列确认的惰性探针
			mu.Lock()
			seqProbes++
			mu.Unlock()
			rlResp429Long(w, r)
			return
		}
		app.ServeHTTP(w, r)
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)
	var results, verbose []string
	sc.Progress = func(ev Event) { results = append(results, ev.Result) }
	sc.Verbose = func(f string, a ...any) { verbose = append(verbose, fmt.Sprintf(f, a...)) }
	p := &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: srv.URL + "/reflect/js", Params: map[string][]string{"q": {"x"}}},
		Location: model.LocQuery, Name: "q",
	}
	sc.ScanRecon(context.Background(), []*model.InjectionPoint{p})
	mu.Lock()
	n := seqProbes
	mu.Unlock()
	if n == 0 {
		t.Skip("这个靶场端点这次没触发序列确认, 夹具失效")
	}
	if len(results) != 1 || !strings.HasPrefix(results[0], "injectable") {
		t.Errorf("序列确认被限速时点照旧可注入 (与基线相同): %q", results)
	}
	if len(sc.Findings()) != 1 || sc.Stats.ProbesInconclusive.Load() != 0 {
		t.Errorf("发现应保留, 且不记无法判断: findings=%d inconclusive=%d", len(sc.Findings()), sc.Stats.ProbesInconclusive.Load())
	}
	if len(verbose) != 1 || !strings.Contains(verbose[0], "[rate limited]") || !strings.Contains(verbose[0], "result unchanged") {
		t.Errorf("序列确认被限速时应在详细日志里交代一声: %q", verbose)
	}
}

// 确认模式 (scanPoint): 限速的探测既不是「防护有效」也不是发现, 记成无法判断; 对照里转义的页面照旧是「防护有效」。
func TestScanPointRateLimited(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Escaped(w, r) })
	h.sc.Mode = ModeConfirm
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h.sc.ScanReflected(ctx, []*model.InjectionPoint{h.point("/s", "q")})
	if h.sc.Stats.ProbesInconclusive.Load() != 1 || h.sc.Stats.PointsProtect.Load() != 0 {
		t.Errorf("限速的页面: inconclusive=%d protect=%d, 应为 1 和 0", h.sc.Stats.ProbesInconclusive.Load(), h.sc.Stats.PointsProtect.Load())
	}
	if h.hits.Load() != 1 {
		t.Errorf("请求数 = %d, 应为 1", h.hits.Load())
	}

	// 对照: 同样转义回显但没有限速 (200) → 防护有效, 不是无法判断。
	h2 := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;", "`", "&#96;").Replace(r.URL.Query().Get("q"))
		fmt.Fprint(w, "<html><head><title>t</title></head><body><div>"+q+"</div></body></html>")
	})
	h2.sc.Mode = ModeConfirm
	h2.sc.ScanReflected(ctx, []*model.InjectionPoint{h2.point("/s", "q")})
	if h2.sc.Stats.ProbesInconclusive.Load() != 0 {
		t.Errorf("没有限速却记了无法判断")
	}

	// 探针过了、载荷被限速: 找不到发现, 记无法判断 (载荷没有真正测到)。
	h3 := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n > 1 {
			rlResp429Long(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>t</title></head><body><div>"+r.URL.Query().Get("q")+"</div></body></html>")
	})
	h3.sc.Mode = ModeConfirm
	h3.sc.ScanReflected(ctx, []*model.InjectionPoint{h3.point("/s", "q")})
	if len(h3.sc.Findings()) != 0 || h3.sc.Stats.ProbesInconclusive.Load() != 1 {
		t.Errorf("载荷被限速: findings=%d inconclusive=%d, 应为 0 和 1", len(h3.sc.Findings()), h3.sc.Stats.ProbesInconclusive.Load())
	}
}

// 辅助探测 (组合 / 参数试探 / 存储型 / 盲打) 被限速: 单独计数 (单位不同), 行为与基线相同。
func TestAuxProbesRateLimited(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	always := func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Long(w, r) }

	t.Run("组合定位", func(t *testing.T) {
		h := newRLHarness(t, always)
		g := []*model.InjectionPoint{h.point("/c", "a"), h.point("/c", "b")}
		if h.sc.probeCombo(ctx, g) {
			t.Error("限速的页面不该报出组合注入点")
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 || h.sc.Stats.ProbesInconclusive.Load() != 0 || h.hits.Load() != 1 {
			t.Errorf("aux=%d probes=%d hits=%d", h.sc.Stats.AuxInconclusive.Load(), h.sc.Stats.ProbesInconclusive.Load(), h.hits.Load())
		}
	})

	t.Run("参数试探", func(t *testing.T) {
		h := newRLHarness(t, always)
		var cands []string
		for i := 0; i < paramBatchSize*2+1; i++ {
			cands = append(cands, fmt.Sprintf("name%c%c", 'a'+i%26, 'a'+i/26))
		}
		ep := &model.Request{Method: "GET", URL: h.srv.URL + "/e", Params: map[string][]string{}}
		if got := h.sc.discoverOne(ctx, ep, cands); len(got) != 0 {
			t.Errorf("限速的页面不该发现参数: %v", got)
		}
		if h.hits.Load() != 3 || h.sc.Stats.AuxInconclusive.Load() != 3 {
			t.Errorf("三批候选 = 三个请求、三次无法判断: hits=%d aux=%d", h.hits.Load(), h.sc.Stats.AuxInconclusive.Load())
		}
	})

	t.Run("存储型播种与回查", func(t *testing.T) {
		h := newRLHarness(t, always)
		post := &model.InjectionPoint{
			Base:     &model.Request{Method: "POST", URL: h.srv.URL + "/w", BodyKind: model.BodyForm, Params: map[string][]string{"text": {"x"}}},
			Location: model.LocForm, Name: "text",
		}
		seeds := h.sc.plantSeeds(ctx, []*model.InjectionPoint{post})
		if len(seeds) != 1 { // 与基线相同: 请求发出去了就算播过种
			t.Errorf("播种登记应与基线一致: %d", len(seeds))
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 {
			t.Errorf("播种被限速应记一次: %d", h.sc.Stats.AuxInconclusive.Load())
		}
		hits := h.sc.huntSeeds(ctx, seeds, []string{h.srv.URL + "/p1", h.srv.URL + "/p2"})
		if len(hits) != 0 || h.sc.Stats.AuxInconclusive.Load() != 3 {
			t.Errorf("回查两页被限速应再记两次: hits=%d aux=%d", len(hits), h.sc.Stats.AuxInconclusive.Load())
		}
	})

	t.Run("盲打", func(t *testing.T) {
		h := newRLHarness(t, always)
		plants := h.sc.ScanBlind(ctx, []*model.InjectionPoint{h.point("/b", "q")}, "http://cb.example/")
		if len(plants) != 1 { // 投放表与基线一致 (请求发出去了就登记)
			t.Errorf("投放表应与基线一致: %d", len(plants))
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 {
			t.Errorf("盲打被限速应记一次: %d", h.sc.Stats.AuxInconclusive.Load())
		}
		var res []string
		h.mu.Lock()
		res = append(res, h.results...)
		h.mu.Unlock()
		if len(res) != 1 || !strings.Contains(res[0], "target rate limited") {
			t.Errorf("进度里应如实标注: %q", res)
		}
	})
}

// 两个主机, 一个限速一个正常: 逐主机明细只列限速的那个。
func TestInconclusiveIsPerHost(t *testing.T) {
	lim := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Long(w, r) })
	fine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rlResp200NoEcho(w, r) }))
	defer fine.Close()
	cfg := config.Default()
	cfg.Targets = []string{lim.srv.URL + "/", fine.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)
	mk := func(base, path string) *model.InjectionPoint {
		return &model.InjectionPoint{Base: &model.Request{Method: "GET", URL: base + path, Params: map[string][]string{"q": {"x"}}}, Location: model.LocQuery, Name: "q"}
	}
	sc.ScanRecon(context.Background(), []*model.InjectionPoint{mk(lim.srv.URL, "/a"), mk(fine.URL, "/a"), mk(lim.srv.URL, "/b")})
	_, _, hosts := sc.RateLimitStats()
	if sc.Stats.ProbesInconclusive.Load() != 2 || len(hosts) != 1 || hosts[0].Probes != 2 {
		t.Errorf("只有限速的主机该有条目: %d %+v", sc.Stats.ProbesInconclusive.Load(), hosts)
	}
}
