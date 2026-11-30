package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/report"
)

// 合并后的交叉测试 (V10a): 引擎把两个补丁的覆盖信息按固定顺序并进同一份 Coverage ——
//
//	collectCoverage (含 RL3F 的 CapAdvice) -> queryProbeCoverage (RL2F)
//
// 任何一步把前一步的字段弄丢、或者在"没有可说的"时凭空多出一个 coverage 键, 这里都会失败。

// 真实抓取得到的留档 (带 RL3F 的分账) 再并入 RL2F 的名单: 两边的字段都在, 顺序互换结果一样。
func TestMergedCoverageCompositionKeepsEveryPatchsFields(t *testing.T) {
	srv, _ := capRecSite(t, 40)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{})
	base := res.Report.Summary.Coverage
	if base == nil || base.DeepOverQuota != 11 || base.CapAdvice == nil || base.CapAdvice.Deep == nil || base.CapAdvice.Deep.OverHost != 11 {
		t.Fatalf("前提: 默认上限下深挖配额撞顶, 留档带分账: %+v", base)
	}
	adv := base.CapAdvice
	qp := fakeQPReporter{names: []string{"noisy.example.com", "quiet.example.com"}}

	clone := func() *report.Coverage { c := *base; return &c }
	cov := queryProbeCoverage(clone(), true, qp)
	if cov == nil || !cov.Any() {
		t.Fatalf("两个补丁的信息一起并入后应算截断: %+v", cov)
	}
	if cov.CapAdvice != adv || cov.DeepOverQuota != 11 {
		t.Errorf("RL3F 的分账 / 计数丢了: %+v", cov)
	}
	if cov.QueryProbeOffCount != 2 || !reflect.DeepEqual(cov.QueryProbeOffHosts, qp.names) {
		t.Errorf("RL2F 的字段丢了或不对: %+v", cov)
	}
	b, _ := json.Marshal(cov)
	for _, k := range []string{`"cap_advice":{`, `"over_host":11`, `"query_probe_off_count":2`,
		`"query_probe_off_hosts":["noisy.example.com","quiet.example.com"]`, `"deep_over_quota":11`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("JSON 缺 %s:\n%s", k, b)
		}
	}
	// DOM 阶段没跑: 留档原样 (RL3F 的分账不受影响, RL2F 的字段不凭空出现)。
	same := queryProbeCoverage(clone(), false, qp)
	if same.QueryProbeOffCount != 0 || len(same.QueryProbeOffHosts) != 0 || same.CapAdvice != adv {
		t.Errorf("DOM 阶段没跑时留档必须原样: %+v", same)
	}
}

// "没有可说的"时一个键也不多: 两个补丁各自的门槛合在一起仍然成立。
func TestMergedCoverageCompositionAddsNothingWhenNothingToSay(t *testing.T) {
	var cov *report.Coverage
	cov = queryProbeCoverage(cov, true, fakeQPReporter{})
	cov = queryProbeCoverage(cov, false, fakeQPReporter{names: []string{"x.example.com"}})
	if cov != nil {
		t.Fatalf("没有任何可说的缺口时 coverage 必须保持 nil: %+v", cov)
	}
	// 只有 RL2F 有话说: 新建一份, 不带分账。
	cov = queryProbeCoverage(cov, true, fakeQPReporter{names: []string{"x.example.com"}})
	if cov == nil || cov.QueryProbeOffCount != 1 || cov.CapAdvice != nil || !cov.Any() {
		t.Fatalf("只有 RL2F 的缺口时只该有它自己的字段: %+v", cov)
	}
	b, _ := json.Marshal(cov)
	if strings.Contains(string(b), "cap_advice") {
		t.Errorf("没有撞顶时 JSON 里不该有 cap_advice: %s", b)
	}
}

// RL3F 调大上限后没有撞顶: 留档里没有分账, 也没有凭空的 RL2F 字段 (DOM 阶段没跑); 默认仍取回 29 个分包。
func TestMergedDefaultsAndRaisedCapsEndToEnd(t *testing.T) {
	srv, hits := capRecSite(t, 40)
	res, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{})
	if n := chunkHits(hits()); n != 29 {
		t.Errorf("默认应取回 29 个分包, 实际 %d", n)
	}
	cov := res.Report.Summary.Coverage
	if cov == nil || cov.DeepOverQuota != 11 {
		t.Fatalf("默认的账: 40 个分包 + source map 里 11 个轮不到: %+v", cov)
	}
	if cov.QueryProbeOffCount != 0 || len(cov.QueryProbeOffHosts) != 0 {
		t.Errorf("DOM 阶段没跑, RL2F 的字段必须全零: %+v", cov)
	}
	if cov.CapAdvice == nil || cov.CapAdvice.Deep == nil || cov.CapAdvice.Deep.OverHost != 11 {
		t.Errorf("RL3F 的分账: 默认撞顶时应有深挖建议: %+v", cov.CapAdvice)
	}
	if !strings.Contains(sink.joined(), "deep-fetch quota") {
		t.Errorf("默认撞顶的日志里应点名深挖配额:\n%s", sink.joined())
	}

	// 调大: 全部取回, 没有分账。
	srv2, hits2 := capRecSite(t, 40)
	res2, _ := diagRun(t, srv2.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{Caps: crawler.CapOptions{DeepPerHost: 60}})
	if n := chunkHits(hits2()); n != 40 {
		t.Errorf("每主机 60 应取回全部 40 个分包, 实际 %d", n)
	}
	if c := res2.Report.Summary.Coverage; c != nil && (c.DeepOverQuota != 0 || c.CapAdvice != nil || c.QueryProbeOffCount != 0) {
		t.Errorf("调大之后不该有深挖账: %+v", c)
	}
}
