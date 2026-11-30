package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// newTestClient 造一个指向 target 的客户端: 限速关掉, 默认不重试, 需要时由 mut 调整。
func newTestClient(t *testing.T, target string, mut func(*config.Config)) *Client {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	cfg.Retries = 0
	cfg.Timeout = 10 * time.Second
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg)
}

// hitLog 记录服务端每一次收到的请求, 供断言"到底发出了几个真实请求"。
type hitLog struct {
	mu    sync.Mutex
	lines []string
}

func (h *hitLog) add(s string) {
	h.mu.Lock()
	h.lines = append(h.lines, s)
	h.mu.Unlock()
}

func (h *hitLog) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.lines...)
}

func (h *hitLog) count() int { return len(h.all()) }

func (h *hitLog) reset() {
	h.mu.Lock()
	h.lines = nil
	h.mu.Unlock()
}

// strBox 是带锁的字符串槽: 服务端处理协程写、测试协程读, 不依赖网络往返来"碰巧"同步。
type strBox struct {
	mu sync.Mutex
	s  string
}

func (b *strBox) set(s string) {
	b.mu.Lock()
	b.s = s
	b.mu.Unlock()
}

func (b *strBox) get() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.s
}

// cookieItems 把 Cookie 头拆成一项一项, 便于按"出现几次"断言。
func cookieItems(hdr string) []string {
	var out []string
	for _, p := range strings.Split(hdr, ";") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func countItem(hdr, item string) int {
	n := 0
	for _, it := range cookieItems(hdr) {
		if it == item {
			n++
		}
	}
	return n
}

// 先种 cookie、再 302 回同一个地址、直到带上 cookie 才放行的站点, 必须能抓下来。
//
// 客户端没有 cookie 罐时, 这类站点永远收不到 cookie: 8 跳上限一到整体失败,
// 一次抓取白白打出 8 个真实请求而预算里只记 1 个, Retries=2 时是 24 个,
// 页面数却是 0 —— 这条路上的站点整个被漏掉了。
func TestCookieLoopSiteIsFetched(t *testing.T) {
	var hits hitLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := r.Cookie("sid")
		hits.add(fmt.Sprintf("%s cookie=%v", r.URL.RequestURI(), err == nil))
		if err != nil {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
			http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) { cfg.Retries = 2 })
	resp, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/app?x=1"})
	if err != nil {
		t.Fatalf("cookie 跳转站点抓取失败 (服务端共收到 %d 个请求): %v", hits.count(), err)
	}
	if resp.Status != 200 || resp.Text() != "<html>ok</html>" {
		t.Fatalf("应当拿到放行后的页面, 实际 %d %q", resp.Status, resp.Text())
	}
	if got := hits.all(); len(got) != 2 || got[0] != "/app?x=1 cookie=false" || got[1] != "/app?x=1 cookie=true" {
		t.Errorf("应当恰好两跳 (种下 cookie, 带着它回来), 实际 %v", got)
	}
	// 预算口径不变: 一次尝试记一个单位
	if c.Sent() != 1 || c.Failures() != 0 {
		t.Errorf("预算记账应为 sent=1 failures=0, 实际 sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// 跳转层数上限、预算记账都不能因为有了 cookie 而变: 服务端每跳都下发新 cookie
// 却永远不放行时, 仍然在第 8 跳截断, 一次尝试仍然只记一个预算单位。
func TestRedirectLimitAndBudgetUnchangedByCookies(t *testing.T) {
	var hits hitLog
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.Path)
		http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("c%d", seq.Add(1)), Value: "v", Path: "/"})
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) { cfg.Retries = 1 })
	_, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/loop"})
	if err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("永不放行的跳转链应在层数上限处失败, 实际 err=%v", err)
	}
	// 2 次尝试 (Retries=1) × 每次 8 跳
	if got := hits.count(); got != 16 {
		t.Errorf("跳转上限应保持 8 跳/次, 2 次尝试共应 16 个请求, 实际 %d", got)
	}
	if c.Sent() != 2 || c.Failures() != 2 {
		t.Errorf("预算仍应按尝试记账 sent=2 failures=2, 实际 sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// 任何状态都不能跨请求: 前一次请求下发的 cookie 不许出现在后一次请求上。
//
// 共享 cookie 罐会让并发的检测请求互相带上对方的会话, 反射行为随之改变,
// 还会和 cookie 注入点、cfg.Cookies 打架 —— 所以罐子只能活在一条跳转链里。
func TestChainCookiesDoNotCrossRequests(t *testing.T) {
	var hits hitLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(fmt.Sprintf("%s Cookie=%q", r.URL.Path, r.Header.Get("Cookie")))
		switch r.URL.Path {
		case "/plain":
			// 200 直接下发 cookie, 不跳转
			http.SetCookie(w, &http.Cookie{Name: "track", Value: "1", Path: "/"})
		case "/set":
			if _, err := r.Cookie("sid"); err != nil {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
				http.Redirect(w, r, "/set", http.StatusFound)
			}
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	do := func(path string) {
		t.Helper()
		if _, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + path}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}

	do("/plain")
	do("/plain")
	want := []string{`/plain Cookie=""`, `/plain Cookie=""`}
	if got := hits.all(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("不跳转的响应下发的 cookie 不该带到下一次请求, 实际 %v", got)
	}

	// 跳转链: 每一次 Do 的第一跳都必须是干净的
	hits.reset()
	do("/set")
	do("/set")
	want = []string{`/set Cookie=""`, `/set Cookie="sid=abc"`, `/set Cookie=""`, `/set Cookie="sid=abc"`}
	if got := hits.all(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("两次调用应各自从空 cookie 起步, 实际 %v", got)
	}

	// 并发: 每条链只看得到自己的 cookie, 第一跳一律不带 cookie
	hits.reset()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do("/set")
		}()
	}
	wg.Wait()
	clean, carried := 0, 0
	for _, h := range hits.all() {
		switch h {
		case `/set Cookie=""`:
			clean++
		case `/set Cookie="sid=abc"`:
			carried++
		default:
			t.Errorf("出现了不该有的请求形态: %s", h)
		}
	}
	if clean != 8 || carried != 8 {
		t.Errorf("并发 8 条链应各是 1 个干净请求 + 1 个带 cookie 的请求, 实际 clean=%d carried=%d", clean, carried)
	}
}

// 显式 Cookie 头 (cfg.Cookies / 请求头里的 cookie 注入点) 在整条跳转链上必须原样保留,
// 既不能丢, 也不能重复; 服务端沿途下发的 cookie 只补上请求上还没有的名字。
//
// 这条守的是一个实测过的坑: 直接给 http.Client 挂 Jar 时, 服务端只要在跳转里重设了
// 请求头里已有的某个 cookie, 标准库就用"解析成功的 cookie 表"重建 Cookie 头 ——
// 值里带引号的注入载荷解析不过被丢掉, 同名项还被服务端的值顶替。
// cookie 注入点会在跳转链的后半段悄悄失效, 这是负优化, 不允许。
func TestExplicitCookieHeaderSurvivesRedirectChain(t *testing.T) {
	const payload = `theme=<img src=x onerror="alert(1)">`

	cases := []struct {
		name     string
		explicit string   // 显式 Cookie 头
		setOnHop []string // /start 的响应里下发的 Set-Cookie
		// /next 上应当看到的 Cookie 头里, 显式头之后追加的项 (顺序无关)
		wantExtra []string
		// /next 上绝不该出现的项
		wantAbsent []string
	}{
		{
			name:      "服务端下发不同名 cookie: 显式项全在, 新的补在后面",
			explicit:  "a=1; sid=old",
			setOnHop:  []string{"b=2; Path=/"},
			wantExtra: []string{"b=2"},
		},
		{
			name:       "服务端重设同名 cookie: 显式项原样保留不被顶替, 也不重复",
			explicit:   "a=1; sid=old",
			setOnHop:   []string{"sid=new; Path=/", "b=2; Path=/"},
			wantExtra:  []string{"b=2"},
			wantAbsent: []string{"sid=new"},
		},
		{
			name:       "载荷带引号的 cookie 注入点 + 服务端重设了另一个显式 cookie: 载荷不能丢",
			explicit:   "sid=old; " + payload,
			setOnHop:   []string{"sid=new; Path=/"},
			wantAbsent: []string{"sid=new"},
		},
		{
			name:     "服务端什么 cookie 都不下发: 与改动前一致, 逐字节相同",
			explicit: "a=1; " + payload,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var first, second strBox
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/start":
					first.set(r.Header.Get("Cookie"))
					for _, sc := range tc.setOnHop {
						w.Header().Add("Set-Cookie", sc)
					}
					http.Redirect(w, r, "/next", http.StatusFound)
				case "/next":
					second.set(r.Header.Get("Cookie"))
				}
			}))
			defer srv.Close()

			// 两条通道都要验: cfg.Cookies (ApplyAuth) 与请求自带的 Cookie 头 (注入点)
			for _, via := range []string{"cfg.Cookies", "请求头"} {
				first.set("")
				second.set("")
				c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) {
					if via == "cfg.Cookies" {
						cfg.Cookies = tc.explicit
					}
				})
				req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/start"}
				if via == "请求头" {
					req.Headers = http.Header{"Cookie": []string{tc.explicit}}
				}
				if _, err := c.Do(t.Context(), req); err != nil {
					t.Fatalf("[%s] %v", via, err)
				}
				got1, got2 := first.get(), second.get()
				if got1 != tc.explicit {
					t.Errorf("[%s] 第一跳的 Cookie 头必须与显式值逐字节一致\n  want %q\n  got  %q", via, tc.explicit, got1)
				}
				if !strings.HasPrefix(got2, tc.explicit) {
					t.Errorf("[%s] 后续跳转上显式 Cookie 头必须原样在最前面\n  want prefix %q\n  got         %q", via, tc.explicit, got2)
				}
				rest := strings.TrimPrefix(got2, tc.explicit)
				extra := cookieItems(rest)
				if len(extra) != len(tc.wantExtra) {
					t.Errorf("[%s] 追加项应为 %v, 实际 %v", via, tc.wantExtra, extra)
				}
				for _, w := range tc.wantExtra {
					if countItem(rest, w) != 1 {
						t.Errorf("[%s] 追加项 %q 应恰好出现一次: %q", via, w, got2)
					}
				}
				for _, a := range tc.wantAbsent {
					if strings.Contains(got2, a) {
						t.Errorf("[%s] 不该出现 %q: %q", via, a, got2)
					}
				}
			}
		})
	}
}

// 多跳累积: 第 1 跳下发的 cookie 到第 3 跳仍在, 且每个只出现一次。
func TestChainCookiesAccumulateAcrossHops(t *testing.T) {
	var last strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.SetCookie(w, &http.Cookie{Name: "x", Value: "1", Path: "/"})
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.SetCookie(w, &http.Cookie{Name: "y", Value: "2", Path: "/"})
			http.Redirect(w, r, "/c", http.StatusFound)
		case "/c":
			last.set(r.Header.Get("Cookie"))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/a", Headers: http.Header{"Cookie": []string{"k=v"}}}
	if _, err := c.Do(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	for _, it := range []string{"k=v", "x=1", "y=2"} {
		if countItem(last.get(), it) != 1 {
			t.Errorf("第 3 跳应带着 %q 恰好一次, 实际 Cookie=%q", it, last.get())
		}
	}
}

// 罐子按 cookie 自己的作用域规则放行, 不是把收到的全塞给后面每一跳:
// Path 不匹配的不该被带出去, 已过期的 (服务端用 Max-Age<0 删掉的) 也不该再带。
func TestChainCookiesRespectPathAndExpiry(t *testing.T) {
	var atOther, atApp strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.SetCookie(w, &http.Cookie{Name: "p", Value: "1", Path: "/app"})
			http.SetCookie(w, &http.Cookie{Name: "gone", Value: "1", Path: "/", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "ok", Value: "1", Path: "/"})
			http.Redirect(w, r, "/other", http.StatusFound)
		case "/other":
			atOther.set(r.Header.Get("Cookie"))
			http.Redirect(w, r, "/app/x", http.StatusFound)
		case "/app/x":
			atApp.set(r.Header.Get("Cookie"))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/start"}); err != nil {
		t.Fatal(err)
	}
	if got := atOther.get(); got != "ok=1" {
		t.Errorf("/other 只该带 Path=/ 且未过期的 ok=1, 实际 %q", got)
	}
	if got := atApp.get(); countItem(got, "p=1") != 1 || countItem(got, "ok=1") != 1 || strings.Contains(got, "gone=") {
		t.Errorf("/app/x 应带 p=1 与 ok=1 各一次, 不带已过期的 gone, 实际 %q", got)
	}
}

// 跳出授权范围的跳转照旧被拦下, 而且沿途的 cookie 不会跟着出去。
func TestOutOfScopeRedirectStillStopsWithCookies(t *testing.T) {
	var outHits atomic.Int64
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outHits.Add(1)
	}))
	defer out.Close()
	ou, _ := url.Parse(out.URL)
	// 授权的是 127.0.0.1, "localhost" 不在范围内, 但指向同一台本机服务
	outside := "http://localhost:" + ou.Port() + "/steal"

	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "secret", Path: "/"})
		http.Redirect(w, r, outside, http.StatusFound)
	}))
	defer in.Close()

	c := newTestClient(t, in.URL+"/", func(cfg *config.Config) { cfg.AllowSubdoms = false })
	resp, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: in.URL + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound {
		t.Errorf("范围外的跳转应停在 302 响应上, 实际 %d", resp.Status)
	}
	if outHits.Load() != 0 {
		t.Errorf("范围外的主机不该收到任何请求, 实际 %d 个", outHits.Load())
	}
}
