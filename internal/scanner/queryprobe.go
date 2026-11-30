package scanner

import (
	"sort"
	"strings"
	"sync"
)

// 查询串探测的开关按主机分别记, 不再是整个扫描一个全局开关。
//
// 实测过的问题 (2026-10-01 某物流站通配符扫描): 旧写法用全局累计的拦截数,
// 任何主机、任何阶段累计被拦 3 次就把整个扫描的 DOM 查询串探测关掉。通配符扫描里
// 一个吵闹的 CDN 主机被拦几次, 其余几十个主机就全部丢掉了这一轮。
// 逐主机的 blockGuard (连续 25 次) 才是对的粒度, 这里的开关也对齐到主机。

// maxQueryProbeTracked 是最多逐个跟踪几个主机的拦截计数。
//
// 通配符扫描的主机数由 --max-hosts 限定 (默认 40), 跟踪几百个绰绰有余;
// 定在 1024 只为给 map 一个确定的上界, 防止异常输入 (无穷多个主机名) 让它无界增长。
// 超出的主机合并到同一个"其余主机"桶里, 行为退回旧写法 (它们合计被拦 3 次就一起关),
// 即只在这个几乎不可能到达的角落里保持旧行为, 绝不比旧写法多探。
const maxQueryProbeTracked = 1024

// queryProbeOverflowKey 是"其余主机"桶的键。它不是合法的主机名, 不会和真实主机撞上。
const queryProbeOverflowKey = "*"

// maxQueryProbeOffKept 是留档里最多记几个"查询串探测被停掉"的主机名。
// 和 maxHostsDroppedKept 取同一量级: 足够使用者看出是哪一类主机, 总数另有计数。
const maxQueryProbeOffKept = 100

// queryProbeState 保存逐主机的拦截计数和已停用的主机集合。零值可用。
//
// 用自己的锁而不是 Scanner.mu: noteBlocked 在每次被拦时都会调用, 多个阶段并发,
// 不该和登记发现、模式计数抢同一把锁。
type queryProbeState struct {
	mu      sync.Mutex
	blocked map[string]int  // 键: 小写主机名 (或 queryProbeOverflowKey)
	off     map[string]bool // 已停用查询串探测的键; 键集合 ⊆ blocked 的键集合, 同样有界
	// skipped 是"已停用, 并且确实有页面的查询串那一轮因此没做 (整轮跳过或做到一半被截断)"的键。
	// 键集合 ⊆ off 的键集合, 同样有界。覆盖留档只报这个集合: 仅仅被拦够了次数、
	// 但 DOM 阶段根本没跑 (--no-dom、浏览器起不来、扫描被中断) 或没有页面受影响的主机, 不算覆盖缺口。
	skipped map[string]bool
}

// queryProbeKey 把主机名规整成计数用的键 (小写, 与 blockGuard 一样不含端口)。
func queryProbeKey(host string) string { return strings.ToLower(host) }

// slot 找出 host 对应的桶; 调用方须持有 q.mu。
// 已经在跟踪的主机直接返回; 还没满额的新主机登记为自己的桶; 满额之后的新主机落进"其余主机"桶。
func (q *queryProbeState) slot(host string) string {
	k := queryProbeKey(host)
	if _, ok := q.blocked[k]; ok {
		return k
	}
	// 留一格给"其余主机"桶, 这样整张表 (含它) 不会超过 maxQueryProbeTracked。
	if len(q.blocked) < maxQueryProbeTracked-1 {
		return k
	}
	return queryProbeOverflowKey
}

// note 记这个主机被拦一次。返回这次是否刚好达到阈值而被停用, 以及停用的桶键。
func (q *queryProbeState) note(host string) (justOff bool, key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.blocked == nil {
		q.blocked = map[string]int{}
		q.off = map[string]bool{}
		q.skipped = map[string]bool{}
	}
	key = q.slot(host)
	q.blocked[key]++
	if q.blocked[key] >= blockedThreshold && !q.off[key] {
		q.off[key] = true
		return true, key
	}
	return false, key
}

// disabled 判断这个主机的查询串探测是否已被停用。
func (q *queryProbeState) disabled(host string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.off) == 0 {
		return false
	}
	return q.off[q.slot(host)]
}

// skip 记下这个主机的查询串那一轮确实因停用而没做完 (或没做)。
// 只记已停用的主机: 没停用就谈不上"因停用而跳过"。调用方是 DOM 阶段。
func (q *queryProbeState) skip(host string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	k := q.slot(host)
	if q.off[k] {
		q.skipped[k] = true
	}
}

// offHosts 返回"查询串探测已停用且确实有页面的这一轮因此没做完"的主机
// (排序, 最多 maxQueryProbeOffKept 个) 和总数。
// "其余主机"桶如果也在其中, 以 queryProbeOverflowKey 排在最后, 计入总数。
func (q *queryProbeState) offHosts() (names []string, total int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	overflow := false
	for k := range q.skipped {
		if k == queryProbeOverflowKey {
			overflow = true
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	total = len(names)
	if len(names) > maxQueryProbeOffKept {
		names = names[:maxQueryProbeOffKept]
	}
	if overflow {
		total++
		if len(names) >= maxQueryProbeOffKept {
			names = names[:maxQueryProbeOffKept-1]
		}
		names = append(names, queryProbeOverflowKey)
	}
	return names, total
}

// noteQueryProbeBlock 记一次拦截, 并在该主机达到阈值时停用它的查询串探测。
func (s *Scanner) noteQueryProbeBlock(u string) {
	host := hostOf(u)
	if justOff, key := s.qp.note(host); justOff {
		if key == queryProbeOverflowKey {
			s.Log("Stopped query-string probing on the remaining hosts: together they keep getting blocked. Fragment probing is not affected because it does not reach the server.")
			return
		}
		s.Log("Stopped query-string probing on %s: the host's WAF keeps blocking it. Fragment probing is not affected because it does not reach the server; other hosts are not affected.", key)
	}
}

// queryProbeDisabled 判断某个主机的查询串探测是否已停用 (host 取页面的主机名)。
func (s *Scanner) queryProbeDisabled(host string) bool { return s.qp.disabled(host) }

// queryRoundSkipped 在 DOM 阶段发现某个主机的查询串那一轮因停用而没做 (或没做完) 时调用。
func (s *Scanner) queryRoundSkipped(host string) { s.qp.skip(host) }

// QueryProbeOffHosts 返回"查询串探测因累计被拦而停用, 并且确实有页面的这一轮因此没做完"的主机
// 和总数, 供报告交代清楚。DOM 阶段没跑过 (--no-dom、浏览器起不来、扫描被中断) 时恒为空:
// 那种情况下并没有什么查询串探测被"停掉", 不能说成覆盖缺口。
func (s *Scanner) QueryProbeOffHosts() (names []string, total int) {
	return s.qp.offHosts()
}
