package scanner

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/httpx"
)

// 限速 (HTTP 429, 或带 Retry-After 的 503) 在探测结论里的记法 (RL1L)。
//
// 目标限速时, 响应里没有应用自己的输出。把这样的探测记成「无回显」或「防护有效」,
// 就是给出一个虚假的"干净"结论 (2026-10-01 某物流站通配符扫描: 2342 个探测被记成
// 了「无回显」, 其实是 429)。这里只改"怎么分类和记账":
//   - 每个解读响应的地方, 遇到限速响应, 就把这个注入点 (或这批试探) 记成"无法判断";
//   - 发什么请求、发几个、什么顺序、花多少预算、止损计数怎么喂, 与没有这层记账时一模一样
//     (不等待、不重试、不补发、不跳过, 也不改 Blocked / blockGuard / noteBlocked 的任何一处);
//   - 本来会成为发现的探测照旧成为发现。

// resultRateLimited 是进度里这类探测的结论文字 (界面的英文映射表里有同一句, 改动要同步)。
const resultRateLimited = "inconclusive (rate limited)"

// rlMark 记着一个注入点的探测过程中有没有收到过限速响应。
//
// 用上下文携带而不是改一路上函数的签名: 主探针、短探针补问、序列确认都是同一个注入点的子步骤,
// 它们各自看到的限速响应要汇到同一个结论上, 而这些函数的签名和返回值不该因此变动。
type rlMark struct{ hit atomic.Bool }

type rlMarkKey struct{}

// withRLMark 派生一个带标记的上下文。取消、截止时间等一概继承, 对 HTTP 客户端没有任何影响。
func withRLMark(ctx context.Context) (context.Context, *rlMark) {
	m := &rlMark{}
	return context.WithValue(ctx, rlMarkKey{}, m), m
}

// markRL 在响应是限速时给上下文里的标记打上记号 (没有标记就什么都不做)。返回响应是否限速。
func markRL(ctx context.Context, resp *httpx.Response) bool {
	if resp == nil || !resp.RateLimited {
		return false
	}
	if m, ok := ctx.Value(rlMarkKey{}).(*rlMark); ok {
		m.hit.Store(true)
	}
	return true
}

func (m *rlMark) seen() bool { return m != nil && m.hit.Load() }

// maxRLHosts 是最多逐个跟踪几个主机的"无法判断"计数, 超出的合并到其余主机桶 (与 httpx / 查询串探测同一个上界)。
const maxRLHosts = 1024

// rlOverflowKey 是其余主机桶的键。它不是合法的主机名。
const rlOverflowKey = "*"

// rlTally 是逐主机的"无法判断"计数, 零值可用, 自带叶子锁。注入点和辅助探测共用同一张表 (同一组主机键),
// 所以整张表 (含其余主机桶) 不超过 maxRLHosts 项。
type rlTally struct {
	mu    sync.Mutex
	hosts map[string]*HostInconclusive
}

func (t *rlTally) add(aux bool, host string) {
	if host == "" {
		host = rlOverflowKey // 取不出主机名的地址并进其余主机桶
	}
	k := strings.ToLower(host)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts == nil {
		t.hosts = map[string]*HostInconclusive{}
	}
	e := t.hosts[k]
	if e == nil {
		// 留一格给其余主机桶, 整张表不会超过 maxRLHosts。
		if len(t.hosts) >= maxRLHosts-1 && k != rlOverflowKey {
			k = rlOverflowKey
			e = t.hosts[k]
		}
		if e == nil {
			e = &HostInconclusive{Host: strings.Clone(k)}
			t.hosts[k] = e
		}
	}
	if aux {
		e.Aux++
	} else {
		e.Probes++
	}
}

// noteInconclusive 记一个注入点因限速而无法判断。每个注入点至多记一次 (调用方在结论处调用)。
func (s *Scanner) noteInconclusive(rawURL string) {
	s.Stats.ProbesInconclusive.Add(1)
	s.rl.add(false, hostOf(rawURL))
}

// noteAuxInconclusive 记一次辅助探测 (一批参数试探、一次组合定位、一次存储型播种或回查、一次盲打投放)
// 因限速而没有得出结论。它们不是注入点, 单位不同, 单独计数。
func (s *Scanner) noteAuxInconclusive(rawURL string) {
	s.Stats.AuxInconclusive.Add(1)
	s.rl.add(true, hostOf(rawURL))
}

// HostInconclusive 是一个主机上无法判断的探测数。
type HostInconclusive struct {
	Host   string
	Probes int // 注入点
	Aux    int // 辅助探测
}

// RateLimitStats 返回因限速而无法判断的探测: 总数 (注入点 / 辅助探测) 和逐主机明细 (多的在前, 同数按主机名)。
// 其余主机桶若有记录, 以 "*" 列在其中。只读。
func (s *Scanner) RateLimitStats() (probes, aux int64, hosts []HostInconclusive) {
	probes, aux = s.Stats.ProbesInconclusive.Load(), s.Stats.AuxInconclusive.Load()
	s.rl.mu.Lock()
	defer s.rl.mu.Unlock()
	for _, e := range s.rl.hosts {
		hosts = append(hosts, *e)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, b := hosts[i].Probes+hosts[i].Aux, hosts[j].Probes+hosts[j].Aux
		if a != b {
			return a > b
		}
		return hosts[i].Host < hosts[j].Host
	})
	return probes, aux, hosts
}
