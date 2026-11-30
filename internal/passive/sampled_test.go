package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 全部取页都失败时必须报错, 绝不能安静地返回空。
//
// 这是这个代码库反复踩到的同一类坑: 空结果和"目标确实没有东西"长得一样。
// 被限流时二十四页全军覆没, 如果只返回空切片, 上层会把它当成"归档里没有记录",
// 扫描照常跑完并给出"未发现漏洞" —— 一个没有任何迹象提示它不可信的假结论。
// 实测见过: 取页并发调到八之后 Wayback 整源归零, 而报告看不出任何异常。
func TestSampledReportsFailureWhenEveryPageFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	restoreDelays, restoreBase := retryDelays, cdxBaseOverride
	retryDelays = []time.Duration{time.Millisecond}
	cdxBaseOverride = srv.URL
	defer func() { retryDelays, cdxBaseOverride = restoreDelays, restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 500)
	if err == nil {
		t.Fatal("每一页都失败时必须报错, 不能安静地返回空")
	}
	if len(out) != 0 {
		t.Errorf("失败时不该返回数据, 实际 %d 条", len(out))
	}
	if !strings.Contains(err.Error(), "sampled pages failed") {
		t.Errorf("报错信息要说清是取页全败, 实际: %v", err)
	}
}

// 只挂掉一部分页时不该放弃已经拿到的数据。
//
// 归档服务偶发超时太常见了, 为一两页丢掉其余二十几页的成果是明显的负优化。
func TestSampledKeepsPartialResults(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 每隔一个请求失败一次
		if atomic.AddInt32(&n, 1)%2 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("https://a.com/p?q=1\nhttps://a.com/p2?q=2"))
	}))
	defer srv.Close()

	restoreDelays, restoreBase := retryDelays, cdxBaseOverride
	retryDelays = nil // 不重试, 让一半干脆地失败
	cdxBaseOverride = srv.URL
	defer func() { retryDelays, cdxBaseOverride = restoreDelays, restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 500)
	if err != nil {
		t.Fatalf("部分页成功时不该整体失败: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("应当保留成功那些页的结果")
	}
}

// 行数上限要按页摊开, 不能被前几页吃光。
//
// 吃光的后果是后面那些页白抽 —— 抽样又退回只看键空间的前半段,
// 而那正是这次改动要解决的问题。
func TestSampledSpreadsRowBudgetAcrossPages(t *testing.T) {
	var pagesSeen sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pagesSeen.Store(r.URL.Query().Get("page"), true)
		// 每页都想吐出远超配额的行数
		var b strings.Builder
		for i := 0; i < waybackRowsPerPage*3; i++ {
			b.WriteString("https://a.com/p")
			b.WriteString(itoa(i))
			b.WriteString("?q=1")
			b.WriteByte('\n')
		}
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	restoreBase := cdxBaseOverride
	cdxBaseOverride = srv.URL
	defer func() { cdxBaseOverride = restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 5000)
	if err != nil {
		t.Fatalf("不该失败: %v", err)
	}
	if len(out) > maxPerSource {
		t.Errorf("总行数 %d 超过了单源上限 %d", len(out), maxPerSource)
	}

	count := 0
	pagesSeen.Range(func(_, _ any) bool { count++; return true })
	// 配额若被前几页吃光, 请求过的页数会明显少于抽样页数
	if count < waybackPageSamples/2 {
		t.Errorf("只请求了 %d 页, 抽样本该覆盖 %d 页 —— 行数预算被前几页吃光了",
			count, waybackPageSamples)
	}
}
