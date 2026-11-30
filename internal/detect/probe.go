package detect

import (
	"crypto/rand"
	"encoding/binary"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// specials 是决定 payload 可行性的关键字符集。
// 顺序固定, 探针的定界符按下标一一对应。
var specials = []byte{
	'<', '>', '"', '\'', '`', '/', 0x5c, '(', ')', '{', '}', ';', '=', ':', '-', '+', '&',
	'$', '*', ' ', ',',
}

// SpecialChars 返回被探测的字符集副本。
func SpecialChars() []byte { return append([]byte(nil), specials...) }

// Probe 是一次"字符存活探测"。
//
// 思路: 直接把一堆特殊字符拼在一起发过去, 回来只能看到一个整体结果,
// 分不清到底是哪个字符被过滤了。所以这里在每个字符前后各插一个唯一定界符,
// 回显时按定界符切片, 就能逐个字符判断它是原样保留、被实体编码, 还是被直接删掉。
// 一个请求同时拿到两份关键信息: 反射上下文, 以及每个字符的命运。
type Probe struct {
	Base    string   // 随机基串
	Markers []string // len(chars)+1 个定界符
	Value   string   // 实际注入的探针字符串
	chars   []byte   // 这一支探针负责测哪些字符
}

// Chars 返回这支探针测的字符集。
func (p *Probe) Chars() []byte { return append([]byte(nil), p.chars...) }

// NewProbe 生成一个全新的探针。基串随机, 保证不同注入点之间互不干扰。
func NewProbe() *Probe { return NewProbeFor(specials) }

// NewProbeFor 生成一支只测指定字符的探针。
//
// 全量探针有两百多个字符。真实站点上参数常有长度限制, 探针被截断之后
// 后半截的字符就问不出结论了。这时改用只含关键字符的短探针重测一次,
// 就能在同样的长度限制下把该问的问清楚。
func NewProbeFor(chars []byte) *Probe {
	base := randToken(6)
	p := &Probe{Base: base, chars: append([]byte(nil), chars...)}
	var b strings.Builder
	for i := 0; i <= len(p.chars); i++ {
		m := base + string(rune('a'+i))
		p.Markers = append(p.Markers, m)
		b.WriteString(m)
		if i < len(p.chars) {
			b.WriteByte(p.chars[i])
		}
	}
	p.Value = b.String()
	return p
}

// Canary 返回可用于定位的首个定界符。它只含小写字母数字,
// 不会被任何编码器改写, 所以"找不到它"就等于"这个参数没有反射"。
func (p *Probe) Canary() string { return p.Markers[0] }

// Survival 描述探针在响应中一处落点的完整分析结果。
type Survival struct {
	Offset   int
	Context  model.Context
	TagName  string
	AttrName string
	Quote    byte // 所处属性的引号类型, 决定逃逸时该用哪种引号闭合
	Snippet  string

	Kept     map[byte]bool   // 原样活下来的字符
	Raw      map[byte]string // 每个字符实际回显成了什么, 如 < -> &lt;
	Complete bool            // 所有定界符都找到了, 结果可信

	// SeqRaw 记录每个被问过的序列实际回显成了什么。
	//
	// 只记"活没活"是不够的。同一个 </script, 实测三家给出三种写法:
	// 某门户的社区站转成 &lt;/script, 它搜索站的 sm 参数转成 </script,
	// 同站的 dtm_source 转成 <\/script。这三者背后是三套不同的处理逻辑,
	// 对着手工找绕过的人来说, 知道"被改成什么"比知道"没打通"有用得多。
	SeqRaw map[string]string

	// Seqs 记录多字符序列的存活情况, 键是序列本身。
	//
	// 单独一份是因为字符探针问不出这件事: 它在每个字符之间插了定界符,
	// 那几个字符从来没有相邻出现过, 而防护完全可以只盯着相邻的那一串。
	// 没问过的序列不在表里, 这时按"允许"处理, 判定维持原样。
	Seqs map[string]bool
}

// AllowsSeq 判断某个多字符序列能否原样穿过。
//
// 没问过就返回 true: 这里的语气和 Allows 相反, 是刻意的。
// Allows 面对"没问出结论"的字符返回 false (保守, 不凭空 claim 可利用);
// 而序列默认是不问的, 如果一律返回 false, 所有依赖序列的判定会被连坐掉,
// 那不是保守, 是把一整类真漏洞判没了。问过才作数。
func (s *Survival) AllowsSeq(seq string) bool {
	if s.Seqs == nil {
		return true
	}
	v, asked := s.Seqs[seq]
	if !asked {
		return true
	}
	return v
}

// NoteSeq 记下一次序列探测的结果, got 是它实际回显成的样子。
func (s *Survival) NoteSeq(seq string, kept bool, got string) {
	if s.Seqs == nil {
		s.Seqs = map[string]bool{}
	}
	s.Seqs[seq] = kept
	if kept {
		return
	}
	if s.SeqRaw == nil {
		s.SeqRaw = map[string]string{}
	}
	if len(got) > 60 {
		got = got[:60]
	}
	s.SeqRaw[seq] = strings.Clone(got) // got 多半是响应正文的子串, 复制后才不会钉住整页
}

// BlockedSeqs 返回被拦下的序列及其实际写法, 供报告说明防护现状。
//
// 顺序固定, 保证同一次结论每次输出一致。
func (s *Survival) BlockedSeqs() []string {
	if len(s.SeqRaw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.SeqRaw))
	for k := range s.SeqRaw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		got := s.SeqRaw[k]
		if got == "" {
			got = "(removed)"
		}
		out = append(out, k+" -> "+got)
	}
	return out
}

// Allows 判断给定的字符全部原样保留。payload 选型直接依赖它。
func (s *Survival) Allows(chars ...byte) bool {
	for _, c := range chars {
		if !s.Kept[c] {
			return false
		}
	}
	return true
}

// KeptString 返回保留下来的字符串形式, 用于报告展示。
func (s *Survival) KeptString() string {
	var b strings.Builder
	for _, c := range specials {
		if s.Kept[c] {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// FilteredString 返回被过滤或编码的字符及其结果, 用于说明防护现状。
func (s *Survival) FilteredString() string {
	var parts []string
	for _, c := range specials {
		if s.Kept[c] {
			continue
		}
		got := s.Raw[c]
		if got == "" {
			got = "(removed)"
		}
		parts = append(parts, string(c)+" -> "+got)
	}
	return strings.Join(parts, ", ")
}

// 单个字符回显后的最大长度。实体编码最长形如 &#x27; 也就几个字节,
// 设一个上界可以避免探针被截断时跨整篇文档乱找。
const maxEchoLen = 96

// Inspect 在响应体中定位探针的所有落点, 并逐字符判定存活情况。
func (p *Probe) Inspect(body string) []Survival {
	starts := FindAll(body, p.Markers[0])
	if len(starts) == 0 {
		return nil
	}
	refs := Analyze(body, starts)

	out := make([]Survival, 0, len(starts))
	for i, st := range starts {
		s := Survival{
			Offset: st,
			Kept:   make(map[byte]bool, len(p.chars)),
			Raw:    make(map[byte]string, len(p.chars)),
		}
		if i < len(refs) {
			// 这些字符串都是响应正文的子串或与正文共用内存的串。侦察结论会一直留到后面的阶段
			// (keepRecon), 子串不复制的话,只要还有一个几十字节的片段被引用,整页响应 (最大 8 MB)
			// 就释放不了 —— 实测一个通配符扫描的服务进程因此多占了 2 GB 以上。复制只有几十到几百字节。
			s.Context = refs[i].Context
			s.TagName = strings.Clone(refs[i].TagName)
			s.AttrName = strings.Clone(refs[i].AttrName)
			s.Quote = refs[i].Quote
			s.Snippet = strings.Clone(refs[i].Snippet)
		}

		cur := st + len(p.Markers[0])
		complete := true
		for k, c := range p.chars {
			next := p.Markers[k+1]
			hi := cur + maxEchoLen + len(next)
			if hi > len(body) {
				hi = len(body)
			}
			if cur > hi {
				complete = false
				break
			}
			rel := strings.Index(body[cur:hi], next)
			if rel < 0 {
				complete = false
				break
			}
			seg := body[cur : cur+rel]
			s.Raw[c] = strings.Clone(seg) // 复制: 不让一小段回显钉住整页正文, 见上
			s.Kept[c] = len(seg) == 1 && seg[0] == c
			cur = cur + rel + len(next)
		}
		s.Complete = complete
		out = append(out, s)
	}
	return out
}

// randToken 生成指定长度的小写字母数字随机串。
// 刻意不含特殊字符, 这样它一定能穿过任何编码器活着回来。
func randToken(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var buf [8]byte
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			// crypto/rand 在正常系统上不会失败; 真失败了也要给出可用的串
			b[i] = alphabet[i%len(alphabet)]
			continue
		}
		v := binary.LittleEndian.Uint64(buf[:])
		b[i] = alphabet[v%uint64(len(alphabet))]
	}
	// 首字符固定为字母, 避免纯数字开头在某些场景被当作数值处理
	if b[0] >= '0' && b[0] <= '9' {
		b[0] = 'x'
	}
	return string(b)
}

// RandToken 对外暴露随机串生成, 存储型检测的关联令牌会用到。
func RandToken(n int) string { return randToken(n) }
