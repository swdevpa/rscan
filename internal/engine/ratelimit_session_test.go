package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/scanner"
)

// 登录凭据检查: 限速的错误页上看不出登录态, 不能得出「凭据没生效」的假结论。
// 两次请求照旧都发 (第一次限速也不跳过第二次), 只是结论改成没有结论。
func TestCheckSessionRateLimitedIsInconclusive(t *testing.T) {
	run := func(handler func(n int, w http.ResponseWriter, r *http.Request)) (scanner.SessionState, int64, []string) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler(int(hits.Add(1)), w, r)
		}))
		defer srv.Close()
		cfg := config.Default()
		cfg.Targets = []string{srv.URL + "/"}
		cfg.Cookies = "sid=abc"
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		var logs []string
		st := checkSession(t.Context(), cfg, httpx.New(cfg), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
		return st, hits.Load(), logs
	}
	limited := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		fmt.Fprint(w, "<html><head><title>429</title></head><body>"+strings.Repeat("slow down. ", 160)+"</body></html>")
	}
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.Header.Get("Cookie"), "sid=abc") {
			fmt.Fprint(w, `<html><body><a href="/logout">logout</a> 我的账户</body></html>`)
		} else {
			fmt.Fprint(w, "<html><body>请登录 sign in</body></html>")
		}
	}

	// 第一次限速: 仍发第二次 (请求序列不变), 结论是没有结论, 日志说明原因。
	st, hits, logs := run(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			limited(w)
			return
		}
		page(w, r)
	})
	if st != scanner.SessionNone || hits != 2 || !strings.Contains(strings.Join(logs, "\n"), "Cannot verify the login credentials: the target is rate limiting (HTTP 429)") {
		t.Errorf("第一次限速: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// 第二次限速。
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 2 {
			limited(w)
			return
		}
		page(w, r)
	})
	if st != scanner.SessionNone || hits != 2 || len(logs) != 1 {
		t.Errorf("第二次限速: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// 两次都限速: 只说一次。
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) { limited(w) })
	if st != scanner.SessionNone || hits != 2 || len(logs) != 1 {
		t.Errorf("两次都限速: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// 对照: 没有限速, 凭据生效, 与以前一样。
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) { page(w, r) })
	if st != scanner.SessionActive || hits != 2 || strings.Contains(strings.Join(logs, "\n"), "rate limit") {
		t.Errorf("没有限速: state=%v hits=%d logs=%q", st, hits, logs)
	}
}
