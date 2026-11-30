package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// 没有主机被停用时原样返回 (nil 仍是 nil), 命令行 JSON 在没被截断时跟以前一字不差。
func TestWithQueryProbeOffNoHostsIsIdentity(t *testing.T) {
	if got := withQueryProbeOff(nil, nil, 0); got != nil {
		t.Errorf("nil 留档不该被凭空创建: %+v", got)
	}
	cov := &report.Coverage{PagesCapped: 2}
	if got := withQueryProbeOff(cov, nil, 0); got != cov || got.QueryProbeOffCount != 0 || got.QueryProbeOffHosts != nil {
		t.Errorf("没有停用主机时留档必须原样: %+v", got)
	}
}

// 没有别的截断时也要新建留档 (这是真实的覆盖缺口), 并复制名单。
func TestWithQueryProbeOffCreatesAndCopies(t *testing.T) {
	names := []string{"a.example.com", "b.example.com"}
	cov := withQueryProbeOff(nil, names, 250)
	if cov == nil || !cov.Any() {
		t.Fatalf("应新建留档且算截断: %+v", cov)
	}
	if cov.QueryProbeOffCount != 250 || len(cov.QueryProbeOffHosts) != 2 {
		t.Errorf("总数应是真实的 250: %+v", cov)
	}
	names[0] = "changed"
	if cov.QueryProbeOffHosts[0] != "a.example.com" {
		t.Error("名单必须是副本")
	}
	// 总数小于名单长度 (不应发生) 时以名单长度为下限
	if c := withQueryProbeOff(nil, names, 1); c.QueryProbeOffCount != 2 {
		t.Errorf("总数不得小于名单: %d", c.QueryProbeOffCount)
	}
	// 与已有的截断并存
	both := withQueryProbeOff(&report.Coverage{PagesCapped: 5}, names, 2)
	if both.PagesCapped != 5 || both.QueryProbeOffCount != 2 {
		t.Errorf("应与已有截断并存: %+v", both)
	}
}

// fakeQPReporter 是 queryProbeReporter 的替身: 固定返回一份名单。
type fakeQPReporter struct{ names []string }

func (f fakeQPReporter) QueryProbeOffHosts() ([]string, int) { return f.names, len(f.names) }

// DOM 阶段没跑过 (--no-dom、浏览器起不来、扫描在 DOM 阶段之前被中断) 时, 留档原样: nil 仍是 nil,
// 已有的留档也不被改动。第一版无条件并入, 会凭空多出一个 coverage 键并谎称片段探测照常进行。
func TestQueryProbeCoverageNeedsDOMStage(t *testing.T) {
	r := fakeQPReporter{names: []string{"noisy.example.com"}}
	if got := queryProbeCoverage(nil, false, r); got != nil {
		t.Errorf("DOM 阶段没跑, nil 留档必须仍是 nil: %+v", got)
	}
	cov := &report.Coverage{PagesCapped: 2}
	if got := queryProbeCoverage(cov, false, r); got != cov || got.QueryProbeOffCount != 0 || got.QueryProbeOffHosts != nil {
		t.Errorf("DOM 阶段没跑, 已有留档必须原样: %+v", got)
	}
	// 跑过时才并入
	got := queryProbeCoverage(nil, true, r)
	if got == nil || got.QueryProbeOffCount != 1 || len(got.QueryProbeOffHosts) != 1 {
		t.Errorf("DOM 阶段跑过且有主机被省掉一轮, 应并入: %+v", got)
	}
	// 跑过但没有任何主机被省掉一轮: 原样
	if got := queryProbeCoverage(nil, true, fakeQPReporter{}); got != nil {
		t.Errorf("没有被省掉的主机, 留档必须原样: %+v", got)
	}
	if got := queryProbeCoverage(nil, true, nil); got != nil {
		t.Errorf("没有扫描器视图时原样返回: %+v", got)
	}
}

// 端到端: 不开 DOM 阶段, 目标反复回 429 (无标题的短页面被判为拦截), 逐主机的计数照样会到阈值,
// 但 coverage 里不能出现查询串探测被停掉的字段。第一版在这里报出 QueryProbeOffHosts=[127.0.0.1]。
// (RL1L 之后: 这个夹具每第 3 个请求被限速, 是持续限速, 覆盖留档里会带上限速信息 —— 所以不再要求 coverage 整个为 nil,
// 只要求查询串探测的两个字段仍为空; 没有任何限速的 DOM 阶段没跑的扫描, coverage 仍是 nil, 见 TestNoRateLimitNoNewKeys。)
func TestRunWithoutDOMStageNeverReportsQueryProbeOff(t *testing.T) {
	app := testapp.New()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%3 == 0 { // 每第 3 个请求被限流
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		app.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	res, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxRequests = 400 }, Options{})
	if res.Report.Summary.Blocked == 0 {
		t.Fatal("前提不成立: 没有请求被判为拦截")
	}
	// 前提: 逐主机计数确实到了阈值 (日志里有"已停用"那一行), 否则这个测试什么也没证明
	if !strings.Contains(sink.joined(), "Stopped query-string probing") {
		t.Fatalf("前提不成立: 该主机的拦截计数应已到阈值: %s", sink.joined())
	}
	c := res.Report.Summary.Coverage
	if c == nil || !c.RateLimitSustained {
		t.Fatalf("每第 3 个请求被限速是持续限速, 覆盖留档里应有限速信息: %+v", c)
	}
	if c.QueryProbeOffCount != 0 || len(c.QueryProbeOffHosts) != 0 {
		t.Errorf("DOM 阶段没跑, 不能报查询串探测被停掉: %+v", c)
	}
}
