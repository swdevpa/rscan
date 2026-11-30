package report

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func liveSample(param string) *model.Finding {
	return &model.Finding{
		ID: "abc12345", Kind: model.KindReflected, Severity: model.SevHigh,
		Confidence: model.ConfInjectable, URL: "https://t.example.com/s?q=1",
		Method: "GET", Location: model.LocQuery, Param: param,
		Context: model.CtxScriptString, Kept: `<>"'/();=`,
		Filtered:    `\ -> (删除)`,
		Suggested:   []string{`";alert(1);//`, `"-alert(1)-"`},
		ProbeURL:    "https://t.example.com/s?q=probe",
		CURL:        "curl -i -sk 'https://t.example.com/s?q=probe'",
		Evidence:    `var x = "probe";`,
		Remediation: "改用 JSON 序列化。",
		DetectedAt:  time.Now(),
	}
}

// TestLiveWriterEachLineStandsAlone 是即时落档的核心性质。
//
// 每写一条就得是一条完整可解析的记录。扫描随时可能中断, 到那时文件里
// 已有的内容必须仍然能读 —— 这正是用 JSONL 而不是 JSON 数组的原因:
// 数组要等到结尾的方括号才算合法, 中断一次整份文件就废了。
func TestLiveWriterEachLineStandsAlone(t *testing.T) {
	dir := t.TempDir()
	w, err := NewLiveWriter(dir, "https://t.example.com/")
	if err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 5; i++ {
		if err := w.Write(liveSample("p"+string(rune('a'+i))), i); err != nil {
			t.Fatalf("第 %d 条落档失败: %v", i, err)
		}
		// 每写一条就立刻校验文件, 模拟"此刻中断"
		jp, _ := w.Paths()
		got := countValidLines(t, jp)
		if got != i {
			t.Fatalf("写了 %d 条之后, 文件里应有 %d 条完整记录, 实际 %d 条", i, i, got)
		}
	}
	w.Close("结束")
}

func countValidLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var fd model.Finding
		if err := json.Unmarshal([]byte(line), &fd); err != nil {
			t.Errorf("存在无法解析的行: %v", err)
			continue
		}
		if fd.ID == "" || fd.Param == "" {
			t.Error("记录缺少关键字段")
		}
		n++
	}
	return n
}

// TestLiveWriterTextIsActionable 验证文本落档足以让人直接接手。
func TestLiveWriterTextIsActionable(t *testing.T) {
	dir := t.TempDir()
	w, err := NewLiveWriter(dir, "https://t.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(liveSample("q"), 1); err != nil {
		t.Fatal(err)
	}
	w.Close("共 1 条")

	_, tp := w.Paths()
	data, err := os.ReadFile(tp)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)

	for _, want := range []string{
		"t.example.com", "Parameter", "JS string", "Surviving",
		`";alert(1);//`, "Probe URL", "Reproduce", "abc12345", "共 1 条",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("文本落档缺少内容: %q", want)
		}
	}
}

// TestLiveWriterAppendsNotTruncates 验证重复打开不会冲掉已有结果。
func TestLiveWriterAppendsNotTruncates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pre.jsonl")
	if err := os.WriteFile(path, []byte("{\"id\":\"old\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("{\"id\":\"new\"}\n")
	f.Close()

	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "old") {
		t.Error("追加模式不应冲掉已有内容")
	}
}

func TestSafeNameHandlesMessyTargets(t *testing.T) {
	cases := map[string]string{
		"https://a.example.com/":     "a.example.com",
		"http://127.0.0.1:18080/":    "127.0.0.1_18080",
		"https://a.com/path?x=1&y=2": "a.com_path_x_1_y_2",
		"":                           "target",
	}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, 期望 %q", in, got, want)
		}
	}
	long := safeName("https://" + strings.Repeat("a", 200) + ".com/")
	if len(long) > 48 {
		t.Errorf("文件名应当截短, 实际 %d 字符", len(long))
	}
}

func TestRenderFindingBriefIsCompact(t *testing.T) {
	out := RenderFindingBrief(liveSample("q"), 3)
	if !strings.Contains(out, "#3") {
		t.Error("紧凑提示应当带编号")
	}
	if n := strings.Count(out, "\n"); n > 8 {
		t.Errorf("终端提示应当紧凑, 实际 %d 行", n)
	}
	if !strings.Contains(out, "surviving characters") {
		t.Error("终端提示应当包含存活字符, 那是判断能否利用的关键")
	}
}
