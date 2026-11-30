package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

// LiveWriter 把每条结果即时落档。
//
// 为什么不等扫描结束再一次性写: 一次完整扫描动辄几十分钟, 中途被 Ctrl+C、
// 被目标封禁、或者机器断电, 已经查到的东西就全没了。
// 而且人往往想边扫边验 —— 前面发现的注入点可以立刻拿去手工调, 不必干等。
//
// 每条写完立刻 fsync。慢一点, 但换来的是"文件里有的就一定还在"。
type LiveWriter struct {
	mu       sync.Mutex
	jsonl    *os.File
	text     *os.File
	jsonPath string
	textPath string
	count    int
	closed   bool
}

// NewLiveWriter 在指定目录下按目标与时间建立落档文件。
func NewLiveWriter(dir, target string) (*LiveWriter, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	base := fmt.Sprintf("rscan-%s-%s", safeName(target), time.Now().Format("20060102-150405"))
	jp := filepath.Join(dir, base+".jsonl")
	tp := filepath.Join(dir, base+".txt")

	// 追加模式打开。即便同名文件已存在也只会往后写, 不会把已有结果冲掉。
	jf, err := os.OpenFile(jp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create live output file: %w", err)
	}
	tf, err := os.OpenFile(tp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		jf.Close()
		return nil, fmt.Errorf("create live output file: %w", err)
	}

	w := &LiveWriter{jsonl: jf, text: tf, jsonPath: jp, textPath: tp}
	fmt.Fprintf(tf, "rscan v%s  target %s  started %s\n",
		Version, target, time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(tf, "%s\n", strings.Repeat("=", 78))
	_ = tf.Sync()
	return w, nil
}

// Write 落档一条结果。
func (w *LiveWriter) Write(f *model.Finding, index int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.count = index

	// JSONL: 一行一条, 追加写。
	// 这个格式对中途中断最友好 —— 前面的行始终是完整且可解析的,
	// 不像 JSON 数组那样必须等结尾的方括号才算合法。
	enc := json.NewEncoder(w.jsonl)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		return err
	}
	if err := w.jsonl.Sync(); err != nil {
		return err
	}

	fmt.Fprint(w.text, renderFindingText(f, index))
	return w.text.Sync()
}

// Close 收尾并写入统计。
func (w *LiveWriter) Close(summary string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	fmt.Fprintf(w.text, "\n%s\n%s\n", strings.Repeat("=", 78), summary)
	_ = w.text.Sync()
	_ = w.text.Close()
	_ = w.jsonl.Close()
}

// Paths 返回两个落档文件的路径。
func (w *LiveWriter) Paths() (string, string) { return w.jsonPath, w.textPath }

// Count 返回已落档的条数。
func (w *LiveWriter) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count
}

// safeName 把目标转成可用作文件名的形式。
func safeName(target string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	s = strings.TrimSuffix(s, "/")
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}

// renderFindingText 渲染一条结果的完整文本, 写进落档文件。
//
// 内容要足够人接手: 复现地址、上下文、哪些字符活着、建议怎么打。
// 看这一段就能直接开始手工验证, 不必再回去翻 JSON 或重扫一遍。
func renderFindingText(f *model.Finding, index int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n[%d] %s / %s / %s\n", index,
		severityLabel(f.Severity), kindLabel(f.Kind), confidenceLabel(f.Confidence))
	fmt.Fprintf(&b, "    Time          %s\n", f.DetectedAt.Format("15:04:05"))
	fmt.Fprintf(&b, "    URL           %s %s\n", f.Method, f.URL)
	fmt.Fprintf(&b, "    Parameter     %s (%s)\n", f.Param, locationLabel(f.Location))

	if f.DOMSink != "" {
		fmt.Fprintf(&b, "    Data flow     %s -> %s\n", f.DOMSource, f.DOMSink)
	} else {
		fmt.Fprintf(&b, "    Context       %s\n", contextLabel(f.Context))
	}
	if f.TriggerURL != "" && f.TriggerURL != f.URL {
		fmt.Fprintf(&b, "    Trigger page  %s\n", f.TriggerURL)
	}
	if f.Kept != "" {
		fmt.Fprintf(&b, "    Surviving     %s\n", f.Kept)
	}
	if f.Filtered != "" {
		fmt.Fprintf(&b, "    Filtered      %s\n", f.Filtered)
	}
	if f.Payload != "" {
		fmt.Fprintf(&b, "    Verified      %s\n", f.Payload)
	}
	if len(f.Suggested) > 0 {
		b.WriteString("    Suggestion    (not sent by the scanner)\n")
		for _, s := range f.Suggested {
			fmt.Fprintf(&b, "                  %s\n", s)
		}
	}
	if f.ProbeURL != "" {
		fmt.Fprintf(&b, "    Probe URL     %s\n", f.ProbeURL)
	}
	if f.CURL != "" {
		fmt.Fprintf(&b, "    Reproduce     %s\n", f.CURL)
	}
	if f.Evidence != "" {
		fmt.Fprintf(&b, "    Evidence      %s\n", truncate(f.Evidence, 200))
	}
	fmt.Fprintf(&b, "    ID            %s\n", f.ID)
	return b.String()
}

// RenderFindingBrief 渲染一条结果的紧凑提示, 用于终端即时输出。
//
// 扫描过程中每个注入点都会刷一行进度, 发现结果的那一刻必须能从这些行里跳出来,
// 否则翻半天日志也找不到。所以这里用独立的多行块而不是又一行进度。
func RenderFindingBrief(f *model.Finding, index int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  >>> finding #%d  [%s / %s]\n", index, severityLabel(f.Severity), kindLabel(f.Kind))
	fmt.Fprintf(&b, "      %s %s\n", f.Method, truncate(f.URL, 110))
	if f.DOMSink != "" {
		fmt.Fprintf(&b, "      parameter %s   data flow %s -> %s\n", f.Param, f.DOMSource, f.DOMSink)
	} else {
		fmt.Fprintf(&b, "      parameter %s   context %s\n", f.Param, contextLabel(f.Context))
	}
	if f.Kept != "" {
		fmt.Fprintf(&b, "      surviving characters %s\n", f.Kept)
	}
	if len(f.Suggested) > 0 {
		fmt.Fprintf(&b, "      suggestion %s\n", truncate(f.Suggested[0], 100))
	}
	if f.Payload != "" {
		fmt.Fprintf(&b, "      verified payload %s\n", truncate(f.Payload, 100))
	}
	return b.String()
}

// WriteNote 往文本落档里追加一段说明。
//
// 盲打的对照表就走这里。它不是一条漏洞记录, 但必须和结果存在同一个文件里 ——
// 回调可能几天后才到, 那时候手边只剩这份文件。
func (w *LiveWriter) WriteNote(note string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	if _, err := fmt.Fprintf(w.text, "\n%s\n%s\n", strings.Repeat("-", 78), note); err != nil {
		return err
	}
	return w.text.Sync()
}
