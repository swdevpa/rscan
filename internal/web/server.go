package web

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/pprof"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/report"
)

//go:embed ui
var uiFS embed.FS

// Server 是本地 Web 界面的 HTTP 服务。
type Server struct {
	mgr *Manager
	mux *http.ServeMux
	// token 用来挡住同机其他程序的请求。
	//
	// 服务只监听回环地址, 但本机上任何程序都能访问回环 —— 包括浏览器里
	// 随便一个页面发起的跨站请求。扫描器能对任意目标发请求,
	// 被别的页面驱动起来就成了代理, 所以必须要有一道凭据。
	token string
}

// NewServer 构造服务。dataDir 用来存历史扫描记录。
func NewServer(dataDir string) *Server {
	s := &Server{
		mgr:   NewManager(dataDir),
		mux:   http.NewServeMux(),
		token: randomToken(),
	}
	s.routes()
	return s
}

// Token 返回本次会话的访问凭据。
func (s *Server) Token() string { return s.token }

func (s *Server) routes() {
	sub, _ := fs.Sub(uiFS, "ui")
	fileServer := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("/api/scans", s.guard(s.handleScans))
	s.mux.HandleFunc("/api/scans/", s.guard(s.handleScanItem))
	s.mux.HandleFunc("/api/meta", s.guard(s.handleMeta))

	// pprof 挂在同一道凭据后面。
	//
	// 扫描器是长跑进程, 内存涨上去之后如果没有现场可看就只能靠猜 ——
	// 这正是以前排查不下去的原因。有了这几个端点, "堆里到底攒了什么"
	// 变成一条命令就能回答:
	//
	//   go tool pprof http://127.0.0.1:7317/debug/pprof/heap?token=<凭据>
	//   go tool pprof http://127.0.0.1:7317/debug/pprof/goroutine?token=<凭据>
	//
	// 必须走 guard: 进程内存快照里有扫描过的响应内容和 Cookie,
	// 不能让本机上随便哪个页面就能取走。
	s.mux.HandleFunc("/debug/pprof/", s.guard(pprof.Index))
	s.mux.HandleFunc("/debug/pprof/cmdline", s.guard(pprof.Cmdline))
	s.mux.HandleFunc("/debug/pprof/profile", s.guard(pprof.Profile))
	s.mux.HandleFunc("/debug/pprof/symbol", s.guard(pprof.Symbol))
	s.mux.HandleFunc("/debug/pprof/trace", s.guard(pprof.Trace))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// 单页应用: 未知路径一律回首页, 由前端路由接管。
		if r.URL.Path != "/" && !strings.Contains(r.URL.Path, ".") {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) Handler() http.Handler { return s.mux }

// guard 校验访问凭据。
//
// 浏览器打开界面时地址里带着凭据, 前端把它存下来再放进请求头。
// 这样本机上别的页面即便知道端口也驱动不了扫描器。
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Rscan-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if got != s.token {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials, open the UI again from the URL printed at startup"})
			return
		}
		// 界面和服务在同一个进程里, 没有跨站使用的场景, 一律不允许跨站读取。
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": report.Version,
	})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := s.mgr.List()
		out := make([]map[string]any, 0, len(list))
		for _, sc := range list {
			snap := sc.Snapshot()
			out = append(out, map[string]any{
				"id": snap.ID, "target": snap.Target, "state": snap.State,
				"started": snap.Started, "finished": snap.Finished,
				"findings": len(snap.Findings), "summary": listSummary(snap.Summary),
				"severity": countSeverity(snap),
			})
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost:
		var req ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed request: " + err.Error()})
			return
		}
		sc, err := s.mgr.Start(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": sc.ID})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleScanItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	id, action, _ := strings.Cut(rest, "/")
	sc, ok := s.mgr.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		return
	}

	switch action {
	case "":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, sc.Snapshot())
		case http.MethodDelete:
			s.mgr.Delete(id)
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case "stream":
		s.streamScan(w, r, sc)
	case "stop":
		s.mgr.Stop(id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "report.json":
		writeJSON(w, http.StatusOK, sc.Snapshot())
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
	}
}

// streamScan 用 SSE 把实时进度推给界面。
func (s *Server) streamScan(w http.ResponseWriter, r *http.Request, sc *Scan) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming is not supported in this environment"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	past, ch, cancel := sc.Subscribe()
	defer cancel()

	send := func(ev Event) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, ev := range past {
		if !send(ev) {
			return
		}
	}

	// 扫描已经结束时, 历史事件发完就收线, 不必挂着。
	snap := sc.Snapshot()
	if snap.State != StateRunning {
		_ = send(Event{Kind: "state", At: time.Now(), Text: string(snap.State)})
		return
	}

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case ev, open := <-ch:
			if !open {
				return
			}
			if !send(ev) {
				return
			}
		case <-ping.C:
			// 心跳: 中间有代理时, 长时间没有数据的连接会被掐掉。
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func countSeverity(s *Scan) map[string]int {
	out := map[string]int{}
	for _, f := range s.Findings {
		out[string(f.Severity)]++
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Listen 在回环地址上监听。
//
// 只绑回环: 扫描器能对任意目标发请求, 把它暴露到局域网上等于给同网段的人
// 一个开放代理。要远程用应当自己套 SSH 隧道, 而不是把端口敞开。
func Listen(port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

// listSummary 是列表接口里的摘要: 去掉抓取账目 (Diagnostics)。
//
// 账目有几 KB, 历史记录几十上百条一起返回会让每次打开列表都多传几百 KB;
// 列表只用页数、注入点这几个数, 账目在单个扫描的详情接口里取。
func listSummary(s *report.Summary) *report.Summary {
	if s == nil || s.Diagnostics == nil {
		return s
	}
	c := *s
	c.Diagnostics = nil
	return &c
}
