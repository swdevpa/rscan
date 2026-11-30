package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// allContexts 是 model 里定义的全部上下文。
//
// 手写这份列表是故意的: 加了新上下文就得到这里来加一行, 而这一趟正好会撞上
// 下面两条检查, 提醒你顺手把中文名和界面词条补齐。
var allContexts = []model.Context{
	model.CtxHTMLText, model.CtxHTMLComment,
	model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
	model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
	model.CtxEventHandler,
	model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
	model.CtxScriptBlock, model.CtxScriptComment,
	model.CtxStyleBlock, model.CtxRCDATA,
}

// 每个上下文都要有中文名, 不能把原始枚举值漏给用户。
//
// 漏了不会报错, 只会在报告里出现 script_regex 这种东西 ——
// 对着赏金平台的评审念这个, 显得工具没做完。
func TestEveryContextHasChineseName(t *testing.T) {
	for _, c := range allContexts {
		got := contextLabel(c)
		if got == "" || got == string(c) {
			t.Errorf("上下文 %s 没有中文名, 拿到 %q", c, got)
		}
	}
}

// 界面的中英文词条表也要跟上, 两边都要有。
//
// 这张表在 i18n.js 里, Go 的测试碰不到它, 所以这里直接读文件找字符串。
// 做法笨但有效: 之前 tag_name、script_template、script_comment 三个词条
// 就是这样悄悄漏了很久, 英文界面上直接显示原始枚举值。
func TestUIHasLabelForEveryContext(t *testing.T) {
	path := filepath.Join("..", "web", "ui", "i18n.js")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("读不到界面词条文件, 跳过: %v", err)
	}
	src := string(b)

	// 先定位到 CTX_NAMES 这张表。文件里别处也有 zh:/en: 的语言表,
	// 不先framing住就会切错区间, 测试跟着给出莫名其妙的结论。
	tbl := strings.Index(src, "CTX_NAMES")
	if tbl < 0 {
		t.Fatal("i18n.js 里找不到 CTX_NAMES")
	}
	rest := src[tbl:]
	zhStart := strings.Index(rest, "zh: {")
	enStart := strings.Index(rest, "en: {")
	if zhStart < 0 || enStart < 0 || enStart < zhStart {
		t.Fatal("CTX_NAMES 里找不到中英文两张表")
	}
	zh := rest[zhStart:enStart]
	en := rest[enStart:]
	if end := strings.Index(en, "};"); end > 0 {
		en = en[:end]
	}

	for _, c := range allContexts {
		key := string(c) + ":"
		if !strings.Contains(zh, key) {
			t.Errorf("界面中文词条缺少 %s", c)
		}
		if !strings.Contains(en, key) {
			t.Errorf("界面英文词条缺少 %s", c)
		}
	}
}

// allLocations 是 model 里定义的全部参数位置。
var allLocations = []model.ParamLocation{
	model.LocQuery, model.LocForm, model.LocJSON, model.LocMulti,
	model.LocHeader, model.LocCookie, model.LocPath, model.LocFragment,
	model.LocBrowser,
}

// 每个位置都要有中文名。
//
// 漏了会直接把枚举值打进报告。之前所有非 URL 的 DOM 源都被标成 fragment,
// 报告里写着"参数 localStorage (fragment)" —— 位置本身就是错的,
// 再加上没翻译, 一条发现里两处让人起疑。
func TestEveryLocationHasChineseName(t *testing.T) {
	for _, l := range allLocations {
		got := locationLabel(l)
		// The English labels for cookie and path are the enum values themselves.
		if got == "" || (got == string(l) && l != model.LocCookie && l != model.LocPath) {
			t.Errorf("位置 %s 没有中文名, 拿到 %q", l, got)
		}
	}
}

// 非 URL 的浏览器端输入源不能再被标成 URL 片段。
func TestBrowserSourceIsNotLabelledAsFragment(t *testing.T) {
	if locationLabel(model.LocBrowser) == locationLabel(model.LocFragment) {
		t.Error("浏览器端输入源和 URL 片段必须是两个不同的说法")
	}
}

// 界面的位置词条表也要两种语言都齐。
func TestUIHasLabelForEveryLocation(t *testing.T) {
	path := filepath.Join("..", "web", "ui", "i18n.js")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("读不到界面词条文件, 跳过: %v", err)
	}
	src := string(b)

	tbl := strings.Index(src, "LOC_NAMES")
	if tbl < 0 {
		t.Fatal("i18n.js 里找不到 LOC_NAMES")
	}
	rest := src[tbl:]
	zhStart := strings.Index(rest, "zh: {")
	enStart := strings.Index(rest, "en: {")
	if zhStart < 0 || enStart < 0 || enStart < zhStart {
		t.Fatal("LOC_NAMES 里找不到中英文两张表")
	}
	zh := rest[zhStart:enStart]
	en := rest[enStart:]
	if end := strings.Index(en, "};"); end > 0 {
		en = en[:end]
	}

	for _, l := range allLocations {
		key := string(l) + ":"
		if !strings.Contains(zh, key) {
			t.Errorf("界面中文词条缺少位置 %s", l)
		}
		if !strings.Contains(en, key) {
			t.Errorf("界面英文词条缺少位置 %s", l)
		}
	}
}
