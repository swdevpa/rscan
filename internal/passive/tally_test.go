package passive

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// fakeSource 是一个可以按要求成功或失败的源。
type fakeSource struct {
	name string
	urls []string
	err  error
}

func (f fakeSource) Name() string { return f.name }

func (f fakeSource) Fetch(context.Context, *http.Client, string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.urls, nil
}

func collectWith(t *testing.T, urlSrc []Source, subSrc []Source) Result {
	t.Helper()
	c := New()
	c.URLSources = urlSrc
	c.SubSources = subSrc
	return c.Collect(context.Background(), Query{
		URLScope: "example.com", Domain: "example.com",
		Subdomains: len(subSrc) > 0,
	})
}

// 全部地址源失败时, 必须能跟"查到了但是空的"区分开。
//
// 这条界线是有代价才立起来的: 分不清的时候, 调用方会对着一次
// 四源全灭的扫描说"该域名在各大归档里没有留下足迹" —— 使用者据此
// 判定这个资产没得挖, 就此收手, 而真相只是本机连不上归档服务。
func TestAllURLSourcesFailedIsNotEmptyArchive(t *testing.T) {
	boom := errors.New("连接被重置")
	res := collectWith(t, []Source{
		fakeSource{name: "A", err: boom},
		fakeSource{name: "B", err: boom},
	}, nil)

	if len(res.URLs) != 0 {
		t.Fatalf("全失败却拿到了 %d 条地址", len(res.URLs))
	}
	if !res.URL.AllFailed() {
		t.Errorf("两个源全失败, AllFailed 应该为真 (Tried=%d Failed=%d)",
			res.URL.Tried, res.URL.Failed)
	}
	if res.URL.Degraded() {
		t.Error("全失败不该同时算作降级, 两者的提示语完全不同")
	}
	if got := len(res.URL.Reasons()); got != 2 {
		t.Errorf("失败原因应有 2 条, 实际 %d 条", got)
	}
	for _, r := range res.URL.Reasons() {
		if !strings.Contains(r, "连接被重置") {
			t.Errorf("原因里没带上真实错误: %s", r)
		}
	}
}

// 源确实查成了、只是没有数据, 这时才轮到"归档里没有足迹"那句话。
func TestSourcesSucceedButEmptyIsNotAFailure(t *testing.T) {
	res := collectWith(t, []Source{
		fakeSource{name: "A"},
		fakeSource{name: "B"},
	}, nil)

	if res.URL.AllFailed() {
		t.Error("源都成功了, 不该报全军覆没")
	}
	if res.URL.Degraded() {
		t.Error("源都成功了, 不该报降级")
	}
	if len(res.URLs) != 0 {
		t.Errorf("本来就没数据, 却拿到 %d 条", len(res.URLs))
	}
}

// 一部分源掉队 = 覆盖面打折。数据还在, 但必须说出来。
func TestPartialFailureIsReportedAsDegraded(t *testing.T) {
	res := collectWith(t, []Source{
		fakeSource{name: "好的", urls: []string{"https://example.com/a"}},
		fakeSource{name: "坏的", err: errors.New("status code 503")},
	}, nil)

	if res.URL.AllFailed() {
		t.Error("还有源活着, 不该报全军覆没")
	}
	if !res.URL.Degraded() {
		t.Errorf("一个源掉队应报降级 (Tried=%d Failed=%d)", res.URL.Tried, res.URL.Failed)
	}
	if len(res.URLs) != 1 {
		t.Errorf("活着的源那条数据应该留下, 实际 %d 条", len(res.URLs))
	}
}

// 子域源单独统计, 不跟地址源混在一起。
//
// 混在一起的话, 地址源全好、子域源全挂, 会被算成"部分降级",
// 于是"子域一个都没发现"这件事就被一句轻描淡写盖过去了。
func TestURLAndSubTalliesAreSeparate(t *testing.T) {
	res := collectWith(t,
		[]Source{fakeSource{name: "地址源", urls: []string{"https://example.com/a"}}},
		[]Source{fakeSource{name: "子域源", err: errors.New("status code 502")}},
	)

	if res.URL.Failed != 0 {
		t.Errorf("地址源没失败, Failed 却是 %d", res.URL.Failed)
	}
	if !res.Sub.AllFailed() {
		t.Errorf("子域源全挂, Sub.AllFailed 应为真 (Tried=%d Failed=%d)",
			res.Sub.Tried, res.Sub.Failed)
	}
}

// 没开子域查询时, Sub 是"没查", 不是"查失败了"。
func TestNotQueryingSubdomainsIsNotFailure(t *testing.T) {
	res := collectWith(t, []Source{fakeSource{name: "地址源"}}, nil)
	if res.Sub.AllFailed() || res.Sub.Degraded() {
		t.Errorf("压根没查子域, 不该报失败 (Tried=%d Failed=%d)",
			res.Sub.Tried, res.Sub.Failed)
	}
}
