package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// 查询串探测的停用开关按主机记 (2026-10-01 某物流站通配符扫描教出来的):
// 旧写法用全局累计的拦截数, 任何主机累计被拦 3 次就关掉整个扫描的 DOM 查询串探测,
// 一个吵闹的 CDN 主机就能让其余几十个主机丢掉这一轮。

// qpFakeVer 是只看"哪个主机被发了查询串探测"的假浏览器: 片段那轮一律正常返回,
// 查询串那轮 (Visit 带污点前缀) 对 blockHosts 里的主机返回拦截页。
type qpFakeVer struct {
	mu         sync.Mutex
	blockHosts map[string]bool
	fragBlock  map[string]bool // 片段那一轮 (VisitWithSources) 就被拦的主机
	queryCalls map[string]int  // 主机 -> 收到的查询串探测次数
}

func newQPFakeVer(block ...string) *qpFakeVer {
	v := &qpFakeVer{blockHosts: map[string]bool{}, fragBlock: map[string]bool{}, queryCalls: map[string]int{}}
	for _, h := range block {
		v.blockHosts[h] = true
	}
	return v
}

func (v *qpFakeVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (v *qpFakeVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }

func (v *qpFakeVer) Visit(_ context.Context, raw, taint string) (verify.VisitResult, error) {
	if taint == "" { // 原型链污染等其它探测: 与本测试无关
		return verify.VisitResult{}, nil
	}
	host := hostOf(raw)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.queryCalls[host]++
	return verify.VisitResult{Blocked: v.blockHosts[host]}, nil
}

func (v *qpFakeVer) VisitWithSources(_ context.Context, raw, _ string, _ verify.SourceTaints) (verify.VisitResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return verify.VisitResult{Blocked: v.fragBlock[hostOf(raw)]}, nil
}

func (v *qpFakeVer) calls(host string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.queryCalls[host]
}

func qpScanner(t *testing.T, ver Verifier) (*Scanner, *[]string) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://noisy.example.test/"} // 这些测试不发真实请求, 只为过配置校验
	cfg.BrowserPool = 1                                  // 串行, 让"先 A 后 B"的顺序确定
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), ver)
	var mu sync.Mutex
	var logs []string
	sc.Log = func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	return sc, &logs
}

// qpBatches 是一个页面的查询串探测会发几批 (和 scanDOMTarget 用同样的切法)。
func qpBatches(page string) int {
	tg := DOMTarget{URL: page}
	return len(QueryProbeURL(page, QuerySlots(buildSlots(tg, "xqtest", maxDOMParamsPerPage))))
}

// 一个主机被拦不能让别的主机丢掉查询串探测。旧写法下 A 的前 3 批被拦就把 B 也关了, B 一次都没探。
func TestQueryProbeBlocksOnOneHostDoNotDisableOthers(t *testing.T) {
	const a, b = "noisy.example.test", "quiet.example.test"
	ver := newQPFakeVer(a)
	sc, logs := qpScanner(t, ver)

	a1, a2 := "http://"+a+"/one", "http://"+a+"/two"
	b1, b2 := "http://"+b+"/one", "http://"+b+"/two"
	// A 先扫: 它的第一页就把 3 批全撞墙, 第二页必须一批都不发
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: a1}, {URL: a2}, {URL: b1}, {URL: b2}})

	if got := ver.calls(a); got != blockedThreshold {
		t.Errorf("A 主机应在第 %d 次被拦后停掉查询串探测 (第二页不再发), 实际发了 %d 批", blockedThreshold, got)
	}
	if want := qpBatches(b1) + qpBatches(b2); ver.calls(b) != want {
		t.Errorf("B 主机没被拦, 两页的查询串探测必须发满 %d 批, 实际 %d (被 A 的拦截连累了)", want, ver.calls(b))
	}
	if !sc.queryProbeDisabled(a) || sc.queryProbeDisabled(b) {
		t.Errorf("开关状态不对: A 应停用=%v, B 应保持=%v", sc.queryProbeDisabled(a), !sc.queryProbeDisabled(b))
	}
	// 日志要点名主机
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "Stopped query-string probing") && strings.Contains(l, a) {
			found = true
		}
		if strings.Contains(l, "Stopped query-string probing") && strings.Contains(l, b) {
			t.Errorf("日志不该说停用了 B: %q", l)
		}
	}
	if !found {
		t.Errorf("日志里应点名被停用的主机 %s: %v", a, *logs)
	}
	// Stats.Blocked 仍是全局累计 (只用于展示)
	if got := sc.Stats.Blocked.Load(); got != blockedThreshold {
		t.Errorf("Stats.Blocked 应是全局累计 %d, 实际 %d", blockedThreshold, got)
	}
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != a {
		t.Errorf("覆盖名单应只含 A: %v (总数 %d)", names, total)
	}
}

// 对照: 单主机扫描行为不变, 同一主机累计 3 次被拦就停, 之后一批都不再发。
func TestQueryProbeSingleHostUnchanged(t *testing.T) {
	const h = "only.example.test"
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{
		{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}, {URL: "http://" + h + "/3"},
	})
	if got := ver.calls(h); got != blockedThreshold {
		t.Errorf("单主机: 3 次被拦后必须停, 实际发了 %d 批", got)
	}
	if !sc.queryProbeDisabled(h) {
		t.Error("单主机: 3 次被拦后应已停用")
	}
}

// 对照: 没有任何拦截时开关一次都不动, 名单为空 (覆盖留档里不会多出东西)。
func TestQueryProbeNoBlocksNoChange(t *testing.T) {
	ver := newQPFakeVer()
	sc, logs := qpScanner(t, ver)
	pages := []string{"http://a.example.test/1", "http://b.example.test/1"}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: pages[0]}, {URL: pages[1]}})
	for _, p := range pages {
		if got, want := ver.calls(hostOf(p)), qpBatches(p); got != want {
			t.Errorf("%s: 无拦截时应发满 %d 批, 实际 %d", p, want, got)
		}
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("无拦截不该有停用名单: %v %d", names, total)
	}
	if len(*logs) != 0 {
		t.Errorf("无拦截不该有日志: %v", *logs)
	}
}

// 其它阶段 (侦察、多参数、模糊、盲打、存储型) 的拦截也记到各自主机上, 语义与旧写法在同一主机上一致:
// 同一主机跨阶段累计 3 次就停; 别的主机的拦截不算在这台头上。
func TestNoteBlockedCountsPerHostAcrossStages(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	sc.noteBlocked("http://a.example.test/recon?x=1") // 侦察阶段
	sc.noteBlocked("http://b.example.test/recon?x=1") // 另一台主机
	sc.noteBlocked("http://a.example.test/multi?y=1") // 多参数阶段
	sc.noteBlocked("http://B.EXAMPLE.test/other")     // 主机名大小写不同, 仍是 B
	if sc.queryProbeDisabled("a.example.test") || sc.queryProbeDisabled("b.example.test") {
		t.Fatal("A、B 各被拦 2 次, 都不该停用 (旧写法在这里已经把整个扫描关了)")
	}
	sc.noteBlocked("http://a.example.test/stored")
	if !sc.queryProbeDisabled("a.example.test") {
		t.Error("A 跨阶段累计 3 次, 应停用")
	}
	if sc.queryProbeDisabled("b.example.test") {
		t.Error("B 只被拦 2 次, 不该因 A 停用")
	}
	if sc.queryProbeDisabled("c.example.test") {
		t.Error("没被拦过的主机不该停用")
	}
	if !sc.queryProbeDisabled("A.Example.TEST") {
		t.Error("查询时主机名大小写不应影响结果")
	}
	if got := sc.Stats.Blocked.Load(); got != 5 {
		t.Errorf("Stats.Blocked 应是全局累计 5, 实际 %d", got)
	}
	// 再被拦一次 B (含不同大小写) 到 3 次
	sc.noteBlocked("http://b.example.test/x")
	if !sc.queryProbeDisabled("b.example.test") {
		t.Error("B 累计 3 次应停用")
	}
}

// 取不到主机名的地址 (解析失败) 共用一个计数, 不会 panic, 行为退回旧写法。
func TestQueryProbeUnparseableURLSharesOneBucket(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold; i++ {
		sc.noteBlocked("http://%zz")
	}
	if !sc.queryProbeDisabled("") {
		t.Error("无主机名的地址累计 3 次应停用 (空串桶)")
	}
	if sc.queryProbeDisabled("ok.example.test") {
		t.Error("不该连累有名字的主机")
	}
}

// 计数表必须有上界: 无穷多个不同主机名不能让 map 无界增长; 超出的主机合并成一个"其余主机"桶,
// 只在这个角落里保持旧行为 (合计 3 次就一起关), 绝不比旧写法多探。
func TestQueryProbeTrackingIsBounded(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	n := maxQueryProbeTracked + 500
	for i := 0; i < n; i++ {
		sc.noteBlocked(fmt.Sprintf("http://h%05d.example.test/", i))
	}
	sc.qp.mu.Lock()
	tracked, offN := len(sc.qp.blocked), len(sc.qp.off)
	sc.qp.mu.Unlock()
	if tracked > maxQueryProbeTracked {
		t.Fatalf("计数表超过上界: %d > %d", tracked, maxQueryProbeTracked)
	}
	if offN > maxQueryProbeTracked {
		t.Fatalf("停用集合超过上界: %d", offN)
	}
	// 满额之后的新主机合计被拦远不止 3 次: 其余主机桶已停用, 未跟踪的主机视为停用
	late := fmt.Sprintf("h%05d.example.test", n-1)
	if !sc.queryProbeDisabled(late) {
		t.Error("超出跟踪上限的主机并入其余主机桶, 该桶已累计过阈值, 应视为停用")
	}
	// 早期被单独跟踪、只被拦 1 次的主机不受影响
	if sc.queryProbeDisabled("h00000.example.test") {
		t.Error("单独跟踪、只被拦 1 次的主机不该停用")
	}
	// 只有 DOM 阶段确实因停用而跳过了这一轮的主机才进名单: 未跟踪的 late 并入其余主机桶
	sc.queryRoundSkipped(late)
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != queryProbeOverflowKey {
		t.Errorf("只有其余主机桶停用: 名单应是 [%s], 实际 %v 总数 %d", queryProbeOverflowKey, names, total)
	}
	// 继续往里灌 (含新主机) 表也不再增长
	for i := 0; i < 2000; i++ {
		sc.noteBlocked(fmt.Sprintf("http://x%05d.example.test/", i))
	}
	sc.qp.mu.Lock()
	tracked = len(sc.qp.blocked)
	sc.qp.mu.Unlock()
	if tracked > maxQueryProbeTracked {
		t.Errorf("继续灌入后计数表增长到 %d", tracked)
	}
}

// 满额之前停用的主机在满额之后仍保持停用 (已跟踪的主机不会被挤成"其余主机")。
func TestQueryProbeTrackedHostStaysOffAfterTableFills(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold; i++ {
		sc.noteBlocked("http://early.example.test/")
	}
	for i := 0; i < maxQueryProbeTracked+10; i++ {
		sc.noteBlocked(fmt.Sprintf("http://f%05d.example.test/", i))
	}
	if !sc.queryProbeDisabled("early.example.test") {
		t.Error("早期已停用的主机满额后仍应停用")
	}
	// 满额后再被拦一次的已跟踪主机照样按自己计数
	if sc.queryProbeDisabled("f00001.example.test") {
		t.Error("已跟踪的 f00001 只被拦 1 次, 不该因其余主机桶停用")
	}
}

// 留档名单封顶并排序, 总数是真实的。
func TestQueryProbeOffHostsCappedSortedWithRealTotal(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	total := maxQueryProbeOffKept + 40
	for i := total - 1; i >= 0; i-- { // 倒序灌入, 验证输出已排序
		for j := 0; j < blockedThreshold; j++ {
			sc.noteBlocked(fmt.Sprintf("http://g%04d.example.test/", i))
		}
	}
	for i := 0; i < total; i++ { // 每个主机的 DOM 查询串轮都因停用而被跳过
		sc.queryRoundSkipped(fmt.Sprintf("g%04d.example.test", i))
	}
	names, tot := sc.QueryProbeOffHosts()
	if tot != total {
		t.Errorf("总数应是真实的 %d, 实际 %d", total, tot)
	}
	if len(names) != maxQueryProbeOffKept {
		t.Fatalf("名单应封顶 %d, 实际 %d", maxQueryProbeOffKept, len(names))
	}
	if names[0] != "g0000.example.test" || names[len(names)-1] != fmt.Sprintf("g%04d.example.test", maxQueryProbeOffKept-1) {
		t.Errorf("名单应是排序后的前 %d 个: 首 %s 尾 %s", maxQueryProbeOffKept, names[0], names[len(names)-1])
	}
	// 返回的是副本: 改它不影响内部状态
	names[0] = "changed"
	if n2, _ := sc.QueryProbeOffHosts(); n2[0] == "changed" {
		t.Error("名单必须是副本")
	}
}

// blockGuard (连续 25 次放弃整台主机) 没被改动: 仍按主机、连续计数, 与查询串开关互相独立。
func TestQueryProbeIndependentOfBlockGuard(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockTripThreshold-1; i++ {
		sc.noteBlocked("http://z.example.test/")
	}
	if got := sc.BlockedHosts(); len(got) != 0 {
		t.Fatalf("连续 %d 次还没到放弃线: %v", blockTripThreshold-1, got)
	}
	sc.noteBlocked("http://z.example.test/")
	if got := sc.BlockedHosts(); len(got) != 1 || got[0] != "z.example.test" {
		t.Errorf("连续 %d 次应放弃该主机: %v", blockTripThreshold, got)
	}
	if !sc.queryProbeDisabled("z.example.test") {
		t.Error("同一主机查询串开关也应已停用")
	}
}

// 只是被拦够了次数、DOM 阶段却没跑 (--no-dom、浏览器起不来、扫描被中断; 侦察和抓取阶段的
// 429/403 就能把计数推到阈值) 的主机, 并没有"查询串探测被停掉": 不能进覆盖名单。
// 实测教训: 第一版把它们也报了, 还附带"片段探测照常进行"的保证, 而 DOM 阶段根本没跑过。
func TestQueryProbeOffHostsEmptyWhenDOMNeverRan(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold+2; i++ {
		sc.noteBlocked("http://crawl-blocked.example.test/page")
	}
	if !sc.queryProbeDisabled("crawl-blocked.example.test") {
		t.Fatal("前提: 计数已到阈值, 开关应已关")
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("DOM 阶段没跑, 不该有任何'被停掉'的主机: %v %d", names, total)
	}
}

// 恰好在最后一批把主机拦停的页面, 没有任何一批因此被省掉: 不算覆盖缺口。
// 一个页面的查询串轮是 3 批, 3 批全被拦, 第 3 批之后循环自然结束。
func TestQueryProbeOffHostsNotReportedWhenNothingSkipped(t *testing.T) {
	const h = "lastbatch.example.test"
	if qpBatches("http://"+h+"/only") != blockedThreshold {
		t.Skip("前提: 一个页面恰好 3 批")
	}
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/only"}})
	if !sc.queryProbeDisabled(h) {
		t.Fatal("前提: 3 批全被拦, 主机应已停用")
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("没有任何一批被省掉, 不该报: %v %d", names, total)
	}
}

// 一个页面做到一半被截断 (别的页面把这台主机拦停了) 也算: 名单里应有这台主机。
// 池大小 1 时顺序确定: 页面 1 的 3 批把主机拦停, 页面 2 整轮被跳过。
func TestQueryProbeOffHostsReportedWhenRoundSkipped(t *testing.T) {
	const h = "skipped.example.test"
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("第二页整轮因停用被跳过, 该主机应在名单里: %v %d", names, total)
	}
}

// 做到一半被截断: 池大于 1 时另一个页面在本页两批之间把主机拦停。
// 用脚本化的假浏览器确定地复现: 页面 X 的第 1 批返回时, 主机已被累计拦到阈值。
func TestQueryProbeOffHostsReportedWhenRoundCutShort(t *testing.T) {
	const h = "cut.example.test"
	sc, _ := qpScanner(t, nil)
	sc.ver = &qpCutVer{onFirst: func() {
		for i := 0; i < blockedThreshold; i++ { // 同主机的别的阶段/页面把它拦停
			sc.noteBlocked("http://" + h + "/elsewhere")
		}
	}}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/x"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("第 1 批之后被停用, 剩下的批被省掉, 应报: %v %d", names, total)
	}
}

// qpCutVer 在第一次查询串探测时执行 onFirst, 其余一律正常返回。
type qpCutVer struct {
	once    sync.Once
	onFirst func()
}

func (v *qpCutVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (v *qpCutVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }
func (v *qpCutVer) Visit(_ context.Context, _, taint string) (verify.VisitResult, error) {
	if taint != "" {
		v.once.Do(v.onFirst)
	}
	return verify.VisitResult{}, nil
}
func (v *qpCutVer) VisitWithSources(context.Context, string, string, verify.SourceTaints) (verify.VisitResult, error) {
	return verify.VisitResult{}, nil
}

// 片段那一轮就被拦的页面直接返回, 查询串轮同样没做。主机在这一过程中被累计拦停时应报。
// 前两页被拦时还没到阈值 (不报), 第 3 页被拦后主机停用, 该页的查询串轮没做 -> 报。
func TestQueryProbeOffHostsReportedWhenFragmentBlockedHost(t *testing.T) {
	const h = "fragblocked.example.test"
	ver := newQPFakeVer()
	ver.fragBlock[h] = true
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}})
	if names, _ := sc.QueryProbeOffHosts(); len(names) != 0 {
		t.Fatalf("2 次拦截还没到阈值, 不该报: %v", names)
	}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/3"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("第 3 次拦截后主机停用且该页查询串轮没做, 应报: %v %d", names, total)
	}
	if got := ver.calls(h); got != 0 {
		t.Errorf("片段轮被拦的页面不发查询串探测 (与以前一致), 实际 %d", got)
	}
}
