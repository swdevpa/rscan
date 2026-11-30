package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// 五个可调的固定上限 (crawler.CapOptions) 在网页版的接线:
// 请求字段 -> 校验 -> 引擎选项 -> 留档 -> 界面输入框与覆盖面板。

// 不传 / 传 0 / 传默认值: 引擎拿到的都是"没改任何上限", 默认扫描一字不差。
func TestCapOptionsDefaultRequestChangesNothing(t *testing.T) {
	for name, req := range map[string]ScanRequest{
		"缺省":   {Target: "*.example.com"},
		"全 0":  {Target: "*.example.com", DeepFetches: 0, DeepPerHost: 0, SitemapEntries: 0, HostEntries: 0, HostEntriesTotal: 0},
		"填默认值": {Target: "*.example.com", DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300},
	} {
		_, opts, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !opts.Caps.IsZero() {
			t.Errorf("%s: 不该改动任何上限: %+v", name, opts.Caps)
		}
	}
}

// 填了值就原样交给引擎。
func TestCapOptionsReachTheEngine(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "*.example.com",
		DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 800, HostEntries: 30, HostEntriesTotal: 600})
	if err != nil {
		t.Fatal(err)
	}
	want := crawler.CapOptions{DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 800, HostEntries: 30, HostEntriesTotal: 600}
	if opts.Caps != want {
		t.Errorf("引擎拿到的上限不对: %+v, 期望 %+v", opts.Caps, want)
	}
	// 其余选项不受影响。
	if opts.PagesPerHost != DefaultPagesPerHost || opts.MaxHosts != defaultMaxHosts {
		t.Errorf("别的选项被连带改动: %+v", opts)
	}
}

// 校验: 超过最大值、负数都拒绝, 错误写明是哪一项和最大值; 恰好等于最大值通过。
func TestCapOptionsValidationInWeb(t *testing.T) {
	cases := []struct {
		name string
		req  ScanRequest
		want []string
	}{
		{"深挖全局", ScanRequest{Target: "example.com", DeepFetches: 5001}, []string{"deepFetches", "5000"}},
		{"深挖每主机", ScanRequest{Target: "example.com", DeepPerHost: 501}, []string{"deepPerHost", "500"}},
		{"站点入口", ScanRequest{Target: "example.com", SitemapEntries: 50001}, []string{"sitemapEntries", "50000"}},
		{"每主机入口", ScanRequest{Target: "example.com", HostEntries: 201}, []string{"hostEntries", "200"}},
		{"合计入口", ScanRequest{Target: "example.com", HostEntriesTotal: 5001}, []string{"hostEntriesTotal", "5000"}},
		{"负数", ScanRequest{Target: "example.com", DeepPerHost: -1}, []string{"negative"}},
	}
	for _, c := range cases {
		_, _, err := buildScanConfig(c.req)
		if err == nil {
			t.Errorf("%s: 应当报错", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: 错误里缺 %q: %v", c.name, w, err)
			}
		}
	}
	atMax := ScanRequest{Target: "example.com", DeepFetches: 5000, DeepPerHost: 500, SitemapEntries: 50000, HostEntries: 200, HostEntriesTotal: 5000}
	if _, _, err := buildScanConfig(atMax); err != nil {
		t.Errorf("恰好等于最大值应当通过: %v", err)
	}
	// Manager.Start 把这个错误带给调用方, 不会悄悄夹小后照样开扫。
	m := NewManager("")
	if s, err := m.Start(ScanRequest{Target: "example.com", DeepFetches: 99999}); err == nil || s != nil {
		t.Errorf("Start 应当拒绝超限的请求: %v", err)
	}
}

// 留档: 填的值原样记下 ("再扫一次"才带得对), 没填的仍是 0。
func TestCapOptionsAreRecordedInOpts(t *testing.T) {
	req := ScanRequest{Target: "example.com", DeepFetches: 400, HostEntries: 30}
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	got := effectiveRequest(req, cfg, opts)
	if got.DeepFetches != 400 || got.HostEntries != 30 || got.DeepPerHost != 0 || got.SitemapEntries != 0 || got.HostEntriesTotal != 0 {
		t.Errorf("留档不对: %+v", got)
	}
	// 经 JSON 往返 (历史落盘) 仍在。
	b, _ := json.Marshal(got)
	var back ScanRequest
	if err := json.Unmarshal(b, &back); err != nil || back != got {
		t.Errorf("JSON 往返丢了字段: %v\n%+v\n%+v", err, got, back)
	}
	if !strings.Contains(string(b), `"deepFetches":400`) || !strings.Contains(string(b), `"hostEntries":30`) {
		t.Errorf("JSON 字段名不对: %s", b)
	}
}

// 老历史文件里没有这几项, 读进来不出错, 值是 0 (= 默认)。
func TestOldHistoryWithoutCapFieldsLoads(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,"rate":20,"concurrency":10,
	  "pagesPerHost":200,"cookie":"","wildcard":true}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("老记录读不进来: %v", err)
	}
	o := s.Opts
	if o.DeepFetches != 0 || o.DeepPerHost != 0 || o.SitemapEntries != 0 || o.HostEntries != 0 || o.HostEntriesTotal != 0 {
		t.Errorf("老记录里没有的字段应当是零值: %+v", o)
	}
	// 再扫一次: 零值照样能过校验, 且不改任何上限。
	if _, opts, err := buildScanConfig(o); err != nil || !opts.Caps.IsZero() {
		t.Errorf("老记录的配置再跑应当等同默认: err=%v caps=%+v", err, opts.Caps)
	}
}

func readUI(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("ui", name))
	if err != nil {
		t.Fatalf("读 ui/%s 失败: %v", name, err)
	}
	return string(b)
}

// 界面里显示的默认值和最大值来自 Go 这一份: 钉在一起, 漂移当场报出来。
func TestWebUICapDefaultsAndMaximaMatchGo(t *testing.T) {
	src := readUI(t, "app.js")
	def := map[string]int{
		"deepFetches": 0, // 默认是"按请求预算自动", 输入框留空
		"deepPerHost": crawler.DefaultDeepPerHost, "sitemapEntries": crawler.DefaultSitemapEntries,
		"hostEntries": crawler.DefaultHostEntries, "hostEntriesTotal": crawler.DefaultHostEntriesTotal,
	}
	max := map[string]int{
		"deepFetches": crawler.MaxDeepFetchesOpt, "deepPerHost": crawler.MaxDeepPerHostOpt,
		"sitemapEntries": crawler.MaxSitemapEntriesOpt, "hostEntries": crawler.MaxHostEntriesOpt,
		"hostEntriesTotal": crawler.MaxHostEntriesTotalOpt,
	}
	grab := func(block, key string) (int, bool) {
		m := regexp.MustCompile(`\b` + key + `\s*:\s*(\d+)`).FindStringSubmatch(block)
		if m == nil {
			return 0, false
		}
		n, _ := strconv.Atoi(m[1])
		return n, true
	}
	dStart := strings.Index(src, "const DEFAULTS =")
	dEnd := strings.Index(src, "const CAP_MAX =")
	mEnd := strings.Index(src, "const CAP_KEYS")
	if dStart < 0 || dEnd < dStart || mEnd < dEnd {
		t.Fatal("app.js 里找不到 DEFAULTS / CAP_MAX 定义")
	}
	for k, want := range def {
		if got, ok := grab(src[dStart:dEnd], k); !ok || got != want {
			t.Errorf("DEFAULTS.%s: 网页版 %d (找到=%v), Go 这边 %d", k, got, ok, want)
		}
	}
	for k, want := range max {
		if got, ok := grab(src[dEnd:mEnd], k); !ok || got != want {
			t.Errorf("CAP_MAX.%s: 网页版 %d (找到=%v), Go 这边 %d", k, got, ok, want)
		}
	}
	// 每个键都登记进 ADV_KEYS / ADV_LABEL, 输入框才会画、才会被读、才会被"恢复默认"。
	for k := range def {
		if !regexp.MustCompile(`\b` + k + `: 'f_`).MatchString(src) {
			t.Errorf("ADV_LABEL 里缺 %s", k)
		}
	}
	if !strings.Contains(src, "...CAP_KEYS]") {
		t.Error("ADV_KEYS 要包含 CAP_KEYS")
	}
}

const capUIHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('找不到 esc');
const slice = (from, to) => {
  const a = app.indexOf(from), b = app.indexOf(to, a);
  if (a < 0 || b < a) throw new Error('找不到 ' + from + ' .. ' + to);
  return app.slice(a, b);
};
const defs = slice('const DEFAULTS =', 'const FLAG_KEYS');
const sug = slice('const SUG_MAX =', '// ---------- 抓取账目');
const adv = slice('const MAX_PARAM', '// loadRecent 在新建页下面');
const flags = slice('const FLAG_KEYS', '// 表单草稿');
const chipsFn = slice('function optsChips', '// coverageOf');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'zh-CN' },
  document: { documentElement: {} }, out: {}, toasts: [], els: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + escMatch[0] + '\n' + defs + '\n' + flags + '\n' + chipsFn + '\n' + sug + '\n' + adv + '\n' + ` + "`" + `
const $ = (sel) => (sel.startsWith('#') ? els[sel.slice(1)] : null);
const toast = (m) => toasts.push(m);
const fresh = (vals) => {
  for (const k of ADV_KEYS) els[k] = { value: vals[k] === undefined ? '' : String(vals[k]), validity: {}, focus() {}, classList: {} };
};

// ---- 建议值: 来自引擎留档的分账 ----
const deepCov = { deep_over_quota: 11, cap_advice: { deep: { limit: 120, host_share: 30, over_host: 11, need_host: 41, bytes_cap_mb: 256 } } };
const globalCov = { deep_over_quota: 30, cap_advice: { deep: { limit: 120, host_share: 500, over_global: 30, need_global: 3000, max_effective_global: 2000, bytes_cap_mb: 256 } } };
const wkCov = { well_known_dropped: 300, cap_advice: {
  sitemap: { cap: 500, need: 3000, max_effective: 2500, bound_by: 'max_pages' },
  host_entries: { per_host: 15, total: 300, per_host_dropped: 30, total_dropped: 150, need_per_host: 40, need_total: 1500, max_effective_total: 1200 } } };
const pagesBound = { well_known_dropped: 10, cap_advice: { host_entries: { per_host: 20, total: 300, per_host_dropped: 20, need_per_host: 40, per_host_bound_by_pages: true } } };
const o = { maxRequests: 60000, maxPages: 5000 };
// 全局配额刚好用满、只有每主机份额挡了人: 引擎照样给 need_global, 建议里两项一起出现 (单调每主机会挤掉后面的主机)。
const tightCov = { deep_over_quota: 30, cap_advice: { deep: { limit: 120, host_share: 30, over_host: 30, need_host: 60, need_global: 150, max_effective_global: 5000, bytes_cap_mb: 256 } } };
// 每主机调大后合计会撞顶 (默认并没有被合计挡过): need_total 照样给; 想要的每主机数 (40) 超过页数一半 (25) 时只建议 25。
const futureCov = { well_known_dropped: 450, cap_advice: { host_entries: { per_host: 15, total: 300, per_host_dropped: 450, need_per_host: 40, max_effective_per_host: 25, need_total: 500, max_effective_total: 1200 } } };
out.sug_deep = suggest(deepCov, o, null);
out.sug_global = suggest(globalCov, o, null);
out.sug_wk = suggest(wkCov, o, null);
out.sug_pages_bound = suggest(pagesBound, o, null);
out.sug_tight = suggest(tightCov, o, null);
out.sug_future = suggest(futureCov, o, null);
out.sug_old = suggest({ deep_over_quota: 5, well_known_dropped: 5 }, o, null);
out.sug_already = suggest(deepCov, { ...o, deepPerHost: 50 }, null);
for (const lang of ['zh', 'en']) {
  setLang(lang);
  out['deep_' + lang] = t('cv_deep_adv', deepCov.cap_advice.deep);
  out['global_' + lang] = t('cv_deep_adv', globalCov.cap_advice.deep);
  out['sitemap_' + lang] = t('cv_wk_adv', wkCov.cap_advice.sitemap);
  out['hosts_' + lang] = t('cv_wkh_adv', wkCov.cap_advice.host_entries);
  out['pagesbound_' + lang] = t('cv_wkh_adv', pagesBound.cap_advice.host_entries);
  out['tight_' + lang] = t('cv_deep_adv', tightCov.cap_advice.deep);
  out['future_' + lang] = t('cv_wkh_adv', futureCov.cap_advice.host_entries);
  out['old_' + lang] = t('cv_cap_old');
  out['bad_cap_' + lang] = t('bad_cap', t('f_deepp'), '500');
}
setLang('zh');

// ---- 读输入框 ----
const run = (vals) => { toasts.length = 0; fresh(vals); const r = readAdvanced(); return { r, toasts: toasts.slice() }; };
out.blank = run({});
out.deep0 = run({ deepFetches: '0' });
out.deepNeg = run({ deepFetches: '-1' });
out.perHost0 = run({ deepPerHost: '0' });
out.ok_max = run({ deepFetches: '5000', deepPerHost: '500', sitemapEntries: '50000', hostEntries: '200', hostEntriesTotal: '5000' });
out.over = {};
for (const [k, v] of [['deepFetches', 5001], ['deepPerHost', 501], ['sitemapEntries', 50001], ['hostEntries', 201], ['hostEntriesTotal', 5001]]) {
  out.over[k] = run({ [k]: String(v) });
}
out.frac = run({ hostEntries: '2.5' });
out.defaults = DEFAULTS;

// ---- 历史记录标题下的参数小标签: 五个上限只列改过的 ----
const chipText = (o) => optsChips(o).replace(/<[^>]*>/g, ' ').replace(/ +/g, ' ').trim();
out.chips_default = chipText({ depth: 3, deepFetches: 0, deepPerHost: 30, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 300 });
out.chips_changed = chipText({ depth: 3, deepFetches: 0, deepPerHost: 60, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 450 });
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`

func runCapUIHarness(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面渲染测试")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(capUIHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harness)
	uiDir, _ := filepath.Abs("ui")
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	res := map[string]json.RawMessage{}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("harness 输出不是 JSON: %v\n%s", err, out)
	}
	return res
}

func capStr(t *testing.T, res map[string]json.RawMessage, key string) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(res[key], &s); err != nil {
		t.Fatalf("%s 不是字符串: %s", key, res[key])
	}
	return s
}

// 覆盖面板的建议值取自引擎分账; 受预算 / 页数压住的取"当前能生效的最大值"; 老记录不乱建议。
func TestCapSuggestionsFollowEngineAdvice(t *testing.T) {
	res := runCapUIHarness(t)
	num := func(key, field string) float64 {
		var m map[string]float64
		if err := json.Unmarshal(res[key], &m); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return m[field]
	}
	has := func(key, field string) bool {
		var m map[string]float64
		_ = json.Unmarshal(res[key], &m)
		_, ok := m[field]
		return ok
	}
	if num("sug_deep", "deepPerHost") != 41 || has("sug_deep", "deepFetches") {
		t.Errorf("只有每主机份额撞顶: 只建议 deepPerHost=41: %s", res["sug_deep"])
	}
	// 全局需要 3000 但这个预算下最多生效 2000: 建议 2000 (填更大的数也不会多生效)。
	if num("sug_global", "deepFetches") != 2000 {
		t.Errorf("全局建议应取当前能生效的最大值 2000: %s", res["sug_global"])
	}
	if num("sug_wk", "sitemapEntries") != 2500 || num("sug_wk", "hostEntries") != 40 || num("sug_wk", "hostEntriesTotal") != 1200 {
		t.Errorf("站点 / 主机入口建议不对: %s", res["sug_wk"])
	}
	// 每主机入口数被每主机页数压着: 调它没用, 不建议。
	if has("sug_pages_bound", "hostEntries") {
		t.Errorf("被每主机页数压住时不该建议 hostEntries: %s", res["sug_pages_bound"])
	}
	// 全局配额刚好用满: 两项一起建议 (只调每主机份额会把排在后面的主机挤掉)。
	if num("sug_tight", "deepPerHost") != 60 || num("sug_tight", "deepFetches") != 150 {
		t.Errorf("全局刚好用满时应同时建议 deepPerHost=60 和 deepFetches=150: %s", res["sug_tight"])
	}
	// 合计需求按调大每主机之后重算, 每主机建议夹在页数一半以内: 两项成套, 单看哪一项都不会反过来挤掉默认采纳的。
	if num("sug_future", "hostEntries") != 25 || num("sug_future", "hostEntriesTotal") != 500 {
		t.Errorf("应建议 hostEntries=25 (页数一半) 和 hostEntriesTotal=500: %s", res["sug_future"])
	}
	// 老记录没有分账: 不建议这几项 (文字里指路)。
	for _, k := range []string{"deepFetches", "deepPerHost", "sitemapEntries", "hostEntries", "hostEntriesTotal"} {
		if has("sug_old", k) {
			t.Errorf("老记录不该建议 %s: %s", k, res["sug_old"])
		}
	}
	// 已经调到 50 的不再建议更小的 41。
	if has("sug_already", "deepPerHost") {
		t.Errorf("当前值已不小于建议值就不该再建议: %s", res["sug_already"])
	}

	for _, lang := range []string{"zh", "en"} {
		deep, global := capStr(t, res, "deep_"+lang), capStr(t, res, "global_"+lang)
		for _, s := range []string{"30", "41"} {
			if !strings.Contains(deep, s) {
				t.Errorf("deep_%s 缺 %q: %s", lang, s, deep)
			}
		}
		for _, s := range []string{"120", "3,000", "2,000"} {
			if !strings.Contains(global, s) {
				t.Errorf("global_%s 缺 %q: %s", lang, s, global)
			}
		}
		if sm := capStr(t, res, "sitemap_"+lang); !strings.Contains(sm, "3,000") || !strings.Contains(sm, "2,500") {
			t.Errorf("sitemap_%s 缺建议值和最大生效值: %s", lang, sm)
		}
		if h := capStr(t, res, "hosts_"+lang); !strings.Contains(h, "40") || !strings.Contains(h, "1,500") || !strings.Contains(h, "1,200") {
			t.Errorf("hosts_%s 缺数字: %s", lang, h)
		}
		if pb := capStr(t, res, "pagesbound_"+lang); strings.Contains(pb, "40") || !strings.Contains(pb, "20") {
			t.Errorf("pagesbound_%s 应说被压在 20、不建议 40: %s", lang, pb)
		}
		if tight := capStr(t, res, "tight_"+lang); !strings.Contains(tight, "150") || !strings.Contains(tight, "60") {
			t.Errorf("tight_%s 缺全局建议 150 或每主机建议 60: %s", lang, tight)
		}
		if fut := capStr(t, res, "future_"+lang); !strings.Contains(fut, "500") || !strings.Contains(fut, "25") || !strings.Contains(fut, "40") {
			t.Errorf("future_%s 缺合计 500 / 页数一半 25 / 每主机 40: %s", lang, fut)
		}
		for _, k := range []string{"old_", "bad_cap_"} {
			if s := capStr(t, res, k+lang); s == "" || strings.HasPrefix(s, "cv_") || strings.HasPrefix(s, "bad_") {
				t.Errorf("%s%s 没有文案: %q", k, lang, s)
			}
		}
	}
}

// 读输入框: 留空 = 默认 (深挖全局为 0 = 自动); 明写 0 只有深挖全局允许; 超过最大值当场报错并写明最大值。
func TestCapInputsAreValidatedInTheBrowser(t *testing.T) {
	res := runCapUIHarness(t)
	type run struct {
		R      map[string]float64 `json:"r"`
		Toasts []string           `json:"toasts"`
	}
	get := func(key string) run {
		var r run
		if err := json.Unmarshal(res[key], &r); err != nil {
			t.Fatalf("%s: %v (%s)", key, err, res[key])
		}
		return r
	}
	blank := get("blank")
	if blank.R == nil || blank.R["deepFetches"] != 0 || blank.R["deepPerHost"] != 30 || blank.R["sitemapEntries"] != 500 ||
		blank.R["hostEntries"] != 15 || blank.R["hostEntriesTotal"] != 300 {
		t.Errorf("全部留空应当得到默认值: %+v", blank)
	}
	if d := get("deep0"); d.R == nil || d.R["deepFetches"] != 0 {
		t.Errorf("深挖全局明写 0 (= 自动) 应当允许: %+v", d)
	}
	if d := get("deepNeg"); d.R != nil || len(d.Toasts) == 0 {
		t.Errorf("负数应当报错: %+v", d)
	}
	if d := get("perHost0"); d.R != nil || len(d.Toasts) == 0 {
		t.Errorf("深挖每主机填 0 应当报错 (只有深挖全局允许 0): %+v", d)
	}
	if m := get("ok_max"); m.R == nil || m.R["deepFetches"] != 5000 || m.R["hostEntriesTotal"] != 5000 {
		t.Errorf("恰好等于最大值应当通过: %+v", m)
	}
	var over map[string]run
	if err := json.Unmarshal(res["over"], &over); err != nil {
		t.Fatal(err)
	}
	max := map[string]string{"deepFetches": "5,000", "deepPerHost": "500", "sitemapEntries": "50,000", "hostEntries": "200", "hostEntriesTotal": "5,000"}
	for k, m := range max {
		r := over[k]
		if r.R != nil || len(r.Toasts) != 1 || !strings.Contains(r.Toasts[0], m) {
			t.Errorf("%s 超过最大值应当报错并写明最大 %s: %+v", k, m, r)
		}
	}
	if f := get("frac"); f.R != nil || len(f.Toasts) == 0 {
		t.Errorf("小数应当报错: %+v", f)
	}
}

// 历史记录标题下的小标签只列改过的上限: 填的正好是默认数字的 (网页版总会发来) 不占地方。
func TestCapChipsListOnlyChangedValues(t *testing.T) {
	res := runCapUIHarness(t)
	def := capStr(t, res, "chips_default")
	for _, bad := range []string{"30", "500", "15", "300"} {
		if strings.Contains(def, bad) {
			t.Errorf("上限都是默认值时不该出现小标签 %q: %q", bad, def)
		}
	}
	changed := capStr(t, res, "chips_changed")
	if !strings.Contains(changed, "60") || !strings.Contains(changed, "450") {
		t.Errorf("改过的上限 (60 / 450) 应当列出来: %q", changed)
	}
	if strings.Contains(changed, "500") || strings.Contains(changed, " 15") {
		t.Errorf("没改的上限 (500 / 15) 不该列出来: %q", changed)
	}
}

// 新增的文案两种语言都有, 键一一对应。
func TestCapI18nKeysHaveParity(t *testing.T) {
	src := readUI(t, "i18n.js")
	zhStart, enStart := strings.Index(src, "\n  zh: {"), strings.Index(src, "\n  en: {")
	if zhStart < 0 || enStart < zhStart {
		t.Fatal("i18n.js 里找不到 zh / en 两块")
	}
	zh, en := src[zhStart:enStart], src[enStart:]
	for _, k := range []string{"cap_intro", "f_auto", "f_deepf", "f_deepf_hint", "f_deepp", "f_deepp_hint", "f_smap", "f_smap_hint",
		"f_hostn", "f_hostn_hint", "f_hostt", "f_hostt_hint", "bad_cap", "cv_cap_old", "cv_deep_adv", "cv_wk_adv", "cv_wkh_adv"} {
		re := regexp.MustCompile(`\b` + k + `:`)
		if !re.MatchString(zh) {
			t.Errorf("中文缺 %s", k)
		}
		if !re.MatchString(en) {
			t.Errorf("英文缺 %s", k)
		}
	}
	// 输入框的提示要写明代价 (请求 / 内存 / 页数): 用户调大之前得知道花什么。
	for _, k := range []string{"f_deepf_hint", "f_deepp_hint", "f_smap_hint"} {
		m := regexp.MustCompile(k+`: '([^']*)'`).FindAllStringSubmatch(src, -1)
		if len(m) != 2 {
			t.Fatalf("%s 应在中英文各出现一次: %d", k, len(m))
		}
		if !strings.Contains(m[0][1], "请求") || !strings.Contains(strings.ToLower(m[1][1]), "request") {
			t.Errorf("%s 的提示要写明代价(请求): zh=%q en=%q", k, m[0][1], m[1][1])
		}
	}
}
