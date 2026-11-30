package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// sv 造一个只保留指定字符的落点, 用来模拟"被部分过滤"的回显。
func sv(ctx model.Context, keep string) *detect.Survival {
	s := &detect.Survival{
		Context:  ctx,
		Complete: true,
		Kept:     map[byte]bool{},
		Raw:      map[byte]string{},
	}
	for _, c := range detect.SpecialChars() {
		s.Raw[c] = ""
		s.Kept[c] = strings.IndexByte(keep, c) >= 0
	}
	return s
}

// 并集的意义: 单独看都缺字符, 合起来才凑得齐。
func TestUnionCharSetJoinsSurvivors(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=")
	b := sv(model.CtxHTMLText, ">(){};=")

	if a.Allows('>') || b.Allows('<') {
		t.Fatal("构造有误: 两处应当各缺一个尖括号")
	}
	u := unionCharSet{a, b}
	if !u.Allows('<', '>') {
		t.Error("并集应当同时允许左右尖括号")
	}
	if u.Allows('~') {
		t.Error("两处都没有的字符不该被并集放行")
	}
}

// 拆分点必须让前半段的字符全部由 a 送、后半段全部由 b 送。
func TestSplitPointRespectsEachSideFilter(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=:-+&$* ,") // a 丢掉了 >
	b := sv(model.CtxHTMLText, ">(){};=:-+&$* ,") // b 丢掉了 <
	const p = "<svg onload=alert(1)>"

	i := splitPoint(p, a, b)
	if i <= 0 {
		t.Fatalf("应当能拆分 %q", p)
	}
	if !carries(p[:i], a) {
		t.Errorf("前半段 %q 的字符不是都能从 a 送达", p[:i])
	}
	if !carries(p[i:], b) {
		t.Errorf("后半段 %q 的字符不是都能从 b 送达", p[i:])
	}
	// 左尖括号只有 a 能送, 右尖括号只有 b 能送, 所以拆点必须落在两者之间
	if strings.Contains(p[i:], "<") || strings.Contains(p[:i], ">") {
		t.Errorf("拆点 %d 把字符分错了边: %q | %q", i, p[:i], p[i:])
	}
}

// 两边都送不出的字符, 整条载荷就拆不开, 不能硬报一个拆法。
func TestSplitPointGivesUpWhenImpossible(t *testing.T) {
	a := sv(model.CtxHTMLText, "(){};=")
	b := sv(model.CtxHTMLText, "(){};=")
	if i := splitPoint("<svg onload=alert(1)>", a, b); i != 0 {
		t.Errorf("两边都没有尖括号时不该给出拆分点, 得到 %d", i)
	}
}

// 拆不开时要老实说, 而不是给一条打不通的载荷。
func TestSplitSuggestionsFallsBackHonestly(t *testing.T) {
	a := sv(model.CtxHTMLText, "(){};=")
	b := sv(model.CtxHTMLText, "(){};=")
	out := splitSuggestions([]string{"<svg onload=alert(1)>"}, a, b, "x", "y")
	if len(out) != 1 || !strings.Contains(out[0], "split it yourself") {
		t.Errorf("拆不开时应当给出说明, 得到 %v", out)
	}
}

func TestSplitSuggestionsNamesBothSides(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=:-+&$* ,")
	b := sv(model.CtxHTMLText, ">(){};=:-+&$* ,")
	out := splitSuggestions([]string{"<svg onload=alert(1)>"}, a, b, "kw", "cat")
	if len(out) == 0 {
		t.Fatal("应当给出可用的拆分建议")
	}
	if !strings.Contains(out[0], "kw=") || !strings.Contains(out[0], "cat=") {
		t.Errorf("建议里应当点名两个参数各放什么, 得到 %q", out[0])
	}
}

// 中间夹着标签的两处回显处在不同节点里, 拼不成一条载荷, 必须排除。
func TestGapBetweenMeasuresRawText(t *testing.T) {
	body := "<div>AAAA中间</div><hr>BBBB</div>"
	a := comboHit{canary: "AAAA", offset: strings.Index(body, "AAAA")}
	b := comboHit{canary: "BBBB", offset: strings.Index(body, "BBBB")}

	gap := gapBetween(body, a, b)
	if gap != "中间</div><hr>" {
		t.Fatalf("夹着的原文是 %q", gap)
	}
	if !strings.ContainsAny(gap, "<>") {
		t.Error("这段原文里有标签, 判定应当据此排除该组合")
	}
}

func TestGapBetweenHandlesBadOffsets(t *testing.T) {
	body := "hello"
	// b 在 a 前面, 或偏移越界时不能 panic
	a := comboHit{canary: "xx", offset: 4}
	b := comboHit{canary: "yy", offset: 0}
	if got := gapBetween(body, a, b); got != "" {
		t.Errorf("次序颠倒时应当返回空串, 得到 %q", got)
	}
	a = comboHit{canary: "xx", offset: 99}
	b = comboHit{canary: "yy", offset: 120}
	if got := gapBetween(body, a, b); got != "" {
		t.Errorf("偏移越界时应当返回空串, 得到 %q", got)
	}
}

// 只有能在同一个请求里同时赋值的位置才谈得上组合;
// 已经能单独打通的也不该再进组合轮, 否则会和逐参数那轮重复报。
func TestGroupForComboFiltersCandidates(t *testing.T) {
	base := &model.Request{Method: "GET", URL: "https://a.com/s"}
	mk := func(loc model.ParamLocation, name string) *model.InjectionPoint {
		return &model.InjectionPoint{Base: base, Location: loc, Name: name}
	}
	pa, pb := mk(model.LocQuery, "a"), mk(model.LocQuery, "b")
	feasible := mk(model.LocQuery, "c")
	pathPt := mk(model.LocPath, "seg0")
	noRecon := mk(model.LocQuery, "d")

	s := &Scanner{recon: map[string]*reconInfo{}}
	s.recon[pa.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<"), feasible: false}
	s.recon[pb.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, ">"), feasible: false}
	s.recon[feasible.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<>"), feasible: true}
	s.recon[pathPt.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<"), feasible: false}

	groups := s.groupForCombo([]*model.InjectionPoint{pa, pb, feasible, pathPt, noRecon})
	if len(groups) != 1 {
		t.Fatalf("应当只归出 1 组, 得到 %d 组", len(groups))
	}
	if len(groups[0]) != 2 {
		t.Fatalf("组里应当只有 a 和 b 两个参数, 得到 %d 个", len(groups[0]))
	}
	for _, p := range groups[0] {
		if p.Name != "a" && p.Name != "b" {
			t.Errorf("不该入选的参数进了组: %s", p.Name)
		}
	}
}

// 单个参数凑不成组合。
func TestGroupForComboNeedsTwo(t *testing.T) {
	base := &model.Request{Method: "GET", URL: "https://a.com/s"}
	p := &model.InjectionPoint{Base: base, Location: model.LocQuery, Name: "only"}
	s := &Scanner{recon: map[string]*reconInfo{
		p.ID(): {sv: sv(model.CtxHTMLText, "<"), feasible: false},
	}}
	if got := s.groupForCombo([]*model.InjectionPoint{p}); len(got) != 0 {
		t.Errorf("只有一个参数时不该归出组, 得到 %d 组", len(got))
	}
}
