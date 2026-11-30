package httpx

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrHostUnresolvable 表示这个主机名此前已被确认"不存在" (DNS 权威答复 NXDOMAIN),
// 本次没有发出任何请求就直接失败了。它包着一个 IsNotFound 的 *net.DNSError,
// 想按 DNS 错误处理的调用方照样取得到。
var ErrHostUnresolvable = errors.New("domain already confirmed not to exist, not retrying")

// 死域名记忆的整体做法 (宽限期 + 半开探测):
//
//  1. NXDOMAIN 也照旧重试 (跟改动之前一样): 三次都是干净的 NXDOMAIN 才算一次"确认",
//     一次确认付满三次尝试和两次退避 (默认约 0.6 秒), 这是对"假 NXDOMAIN"的第一道防线。
//  2. 宽限期: 一次确认只是把主机记成"嫌疑"。只要这一串连续的确认从第一次到现在还没跨过 deadHostGrace,
//     对它的每个请求仍完全按改动之前的口径走 (付满三次尝试、照常退避, 不快速失败)。
//     这一条专门对付"队列被一个工作协程连续排空"的用法 (爬虫就是): 记住之后请求在微秒内失败,
//     一次持续几秒的假 NXDOMAIN (网络抖动、VPN 掉线) 会让整条队列在网络恢复之前就被排空, 而改动之前
//     每个失败的请求要阻塞约 0.6 秒, 只会损失中断期间恰好到达的那几个。宽限期内不记, 短中断就与改动之前一样。
//  3. 跨过宽限期仍是连续的确认, 才把主机记为"已确认不存在": 之后对它的请求大多直接失败
//     (只记账, 不发流量) —— 这是提速的来源。持续时间超过宽限期的假 NXDOMAIN 在闭环排空的用法下
//     仍会丢掉排队的请求 (残余风险, 见 deadHostGrace)。
//  4. 但记忆不是判决: 每隔 deadHostProbeGap, 放一个请求出去当"探针"。探针只发一次尝试、
//     不做退避 (NXDOMAIN 是即时答复, 几毫秒的事), 结果决定记忆的去留:
//     应答了 -> 忘掉并记为"应答过的主机"; 仍是干净的 NXDOMAIN -> 刷新记忆; 其他错误 -> 忘掉,
//     该请求接着走完剩余的重试。所以假 NXDOMAIN 恢复之后, 按固定节奏来的请求最多再晚一个探测间隔就能用了,
//     而不是被丢掉整整一分钟。
//
// 探针永远不会比改动之前更贵: 它是一次普通请求的第一次尝试, 改动之前同一个请求要付三次。
// 宽限期内的请求与改动之前一样贵 —— 但这一段只对同一个死域名持续被请求的那几秒有效, 之后才享受提速。

// deadHostGrace 是"嫌疑"变成"已确认不存在"所需的确认跨度: 同一个主机名的第一次确认和现在这一次确认
// (都是每次尝试都是干净 NXDOMAIN 的完整请求) 相隔不到它, 就还不记, 请求照改动之前的口径走。
//
// 为什么是 2 秒: 记忆一旦建立, 队列里余下的请求会在微秒内失败, 所以宽限期要盖住"值得等网络恢复"的中断。
// 一次确认的完成时刻是它最后一次尝试失败的时刻, 而第一次确认自己已经花了约 0.6 秒, 所以要把主机记成不存在,
// 中断至少要持续 deadHostGrace 加约 0.6 秒: 取 2 秒时, 从第一次接触算起 2.6 秒以内的中断在闭环排空下
// 与改动之前完全一样 (评审的 1 秒、2 秒中断和 1.5 秒的 爬虫夹具都在这个范围内)。再长就要为真死域名的每个
// 工作协程多付几个 0.6 秒的完整请求 (取 2 秒时一个持续被请求的死域名约多付 5 轮), 提速被吃掉得更多。
// 中断超过这个界的闭环排空是残余风险: 改动之前也会在中断期间失败, 但每个失败的请求阻塞约 0.6 秒,
// 队列排空得慢, 网络一恢复就能用; 已记住的主机靠探针在恢复后最多晚一个探测间隔捡回来, 但那时队列已经空了。
// 这条残余风险在解析器丢包时只是变小、没有消失: 中断期间的尝试以概率 p 得到干净的 NXDOMAIN, 其余是 DNS 超时,
// 超时会作废嫌疑记录 (见 forgetSuspect), 所以只有恰好连续凑出跨过宽限期的整串干净确认才会记上 -- 单个工作协程
// 闭环排空时 p 高 (0.9 一类) 仍会丢整条队列, 八个工作协程时别的协程的超时几乎总会打断这一串 (deadhost_lossy_test.go
// 把这张网格逐行记了下来)。曾试过把 DNS 超时当中性, 反而让所有这些行都变差, 已撤回。
const deadHostGrace = 2 * time.Second

// DeadHostGrace 把宽限期暴露给别的包的测试: 它们要在真实时钟下跨过宽限期, 不该把这个数字抄一份
// (抄了之后改常量, 那些测试会悄悄失去意义)。
const DeadHostGrace = deadHostGrace

// suspectTTL 是嫌疑记录的有效期, 从最近一次确认起算: 相邻两次确认相隔超过它, 嫌疑记录作废,
// 下一次确认重新开始计宽限期。它同时是嫌疑记录的内存界 (过期的记录随时被清掉)。
//
// 取 10 分钟, 而不是"闭环排空时相邻确认只隔约 0.6 秒"那样的几秒: 归档种子、通配符发现的主机是成批喂进来的,
// 同一个死域名的请求往往一次来两三个 (各付一次完整确认), 然后要等其余所有主机各轮一遍才轮到它
// (实测 10 个死主机约隔 18 秒, 40 个约隔 70 秒)。TTL 若只有十几秒, 每一批都被当成"重新开始",
// 主机永远撑不过宽限期, 死主机的提速就整个丢了: 实测 40 个死主机的归档种子, TTL 10 秒时
// 1071 个请求 / 196 秒 / 2000 次 DNS 查询 (改动之前 1226 / 246 秒 / 2400), TTL 10 分钟时 751 / 99 秒 / 1040。
// TTL 长的代价是两次相隔很久的独立中断会被拼起来: 这只可能发生在一个从没应答过的主机上,
// 两次都是完整三次尝试的干净 NXDOMAIN、相隔不到 10 分钟, 而且第二次中断恰好赶上一个排着长队的闭环排空 ——
// 这时的损失和 V4 / BASE 一样 (仍不比它们差), 只是没有宽限期的保护。
const suspectTTL = 10 * time.Minute

// maxSuspectHosts 是嫌疑记录的容量上限, 与已确认不存在的名单同量级。
//
// 满了之后先清掉已过期的; 清完仍是满的, 新的主机就不再被追踪 —— 认不出它是否"连续"时宁可退回原来的行为
// (每个请求照旧付满三次尝试, 跟改动之前一样), 内存无论如何有界。记住的主机会把自己的嫌疑记录换成名单里的条目。
const maxSuspectHosts = 2000

// deadHostProbeGap 是同一个死域名两次探针之间的最短间隔。
//
// 它同时决定两件事: 假 NXDOMAIN 恢复之后最多多丢多久的请求 (越小越好), 以及真死域名每秒最多
// 多发几次 DNS 查询 (越大越省)。取 100 毫秒: 对一个真死域名最多每秒 10 次单次尝试
// (改动之前一个工作协程对它每秒就有约 5 次尝试, 还要外加退避的等待), 而恢复的延迟只有一个请求间隔的量级。
// 探针不占用额外的预算: 它顶替的是本来就要被快速失败的那个请求, 同样记 1 个单位。
const deadHostProbeGap = 100 * time.Millisecond

// maxDeadHosts 是"已确认不存在的域名"集合的容量上限。
//
// 归档种子里已下线的子域名一般是几十到几百个, 2000 留足余量。
// 满了之后先清掉已过期的; 清完仍是满的就不再登记新的, 也不挤掉未过期的:
// 超出的域名只是失去"后续请求直接失败"这一层加速 (每个请求照旧付满三次尝试, 跟改动之前一样),
// 而内存无论如何都有界。
const maxDeadHosts = 2000

// maxAnsweredHosts 是"应答过的主机"集合的容量上限。
//
// 应答过的主机 (以及扫描目标本身) 永远不进"已确认不存在"的名单: 一次假 NXDOMAIN
// 不该让一个一直在应答的主机被整个丢掉。集合满了之后就不再登记新的死域名 ——
// 认不出"谁应答过"的时候宁可退回原来的行为 (每个请求照常重试), 也不冒误杀存活主机的险。
// 一次扫描碰到的主机数一般是几十到几百, 4096 留足余量。
const maxAnsweredHosts = 4096

// maxAuthoritativeHosts 是"扫描目标自己的主机"集合的容量上限。
//
// 起始目标一般是一个到几十个; 种子 (--url-file、通配符扫描发现的主机) 也就几十到几百个主机。
// 这个集合以前不设界, 一百万条种子 URL 就白占 53 MiB (每个 URL 一个主机名)。
// 与应答名单取同样的 4096。满了之后就认不出"谁是目标", 所以 markDeadIfConfirmed 干脆整个停止登记死域名
// (与应答名单满了同口径): 此后所有主机退回改动之前的行为 (每个请求照旧付满三次尝试), 失去的只是提速,
// 目标不会被误记; 已经在名单里的记忆照旧有探针兜底。内存无论如何有界。
const maxAuthoritativeHosts = 4096

// deadHostTTL 是"域名不存在"这条记忆不被任何探针刷新时的有效期。
//
// 它现在只是内存和陈旧性的界, 不再是假 NXDOMAIN 的恢复窗口 (那由 deadHostProbeGap 管):
// 记忆的主机一直有请求过来时, 每个 NXDOMAIN 探针都会把它续期; 没有任何请求碰它超过一个有效期,
// 这条记忆就作废, 下一个请求重新付满三次尝试 (退避重试照旧) 来确认。
// 取一分钟: 归档种子是成批喂进来的, 一分钟足够覆盖同一波里对同一个死域名的重复请求;
// 又短到一个不再有人问起的名字不会一直占着名额。
const deadHostTTL = time.Minute

// hostSet 是有界的、并发安全的主机名集合, 只增不减。零值可用 (容量默认 maxAnsweredHosts)。
type hostSet struct {
	mu   sync.RWMutex
	m    map[string]struct{}
	full atomic.Bool
	// limit 是容量上限; 零表示 maxAnsweredHosts。
	limit int
}

func (h *hostSet) capacity() int {
	if h.limit > 0 {
		return h.limit
	}
	return maxAnsweredHosts
}

func (h *hostSet) has(host string) bool {
	h.mu.RLock()
	_, ok := h.m[host]
	h.mu.RUnlock()
	return ok
}

// add 登记一个主机名; 集合满了返回 false (并且之后 full 一直为真)。
func (h *hostSet) add(host string) bool {
	if host == "" {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.m[host]; ok {
		return true
	}
	if len(h.m) >= h.capacity() {
		h.full.Store(true)
		return false
	}
	if h.m == nil {
		h.m = make(map[string]struct{})
	}
	h.m[host] = struct{}{}
	return true
}

func (h *hostSet) size() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.m)
}

// deadEntry 是一个已确认不存在的域名的记忆。
type deadEntry struct {
	// until 是记忆的到期时间; 到期之前没被 NXDOMAIN 探针刷新就作废。
	until time.Time
	// nextProbe 是下一个探针最早能发出的时间: 没到点的请求直接失败,
	// 到点之后的第一个请求当探针 (发出去的同时把它推后 deadHostProbeGap, 并发的请求于是不会都变成探针)。
	nextProbe time.Time
}

// deadVerdict 是对一个请求的处置。
type deadVerdict int

const (
	hostNotDead  deadVerdict = iota // 没有记忆 (或已到期): 走完整的重试流程
	hostFailFast                    // 记忆有效且不到探测时间: 直接失败
	hostProbe                       // 记忆有效且到了探测时间: 这个请求当探针
)

// suspectEntry 是一个"嫌疑"主机的记录: 一串连续的完整确认 (每次尝试都是干净的 NXDOMAIN) 的起止时刻。
type suspectEntry struct {
	first time.Time // 这一串确认里第一次确认的时刻
	last  time.Time // 最近一次确认的时刻
}

// deadHosts 是有界的、并发安全的"已确认不存在的域名"集合, 条目到期作废。零值可用。
// 它同时管着还没跨过宽限期的"嫌疑"记录 (sm), 两者共用一把锁和同一个时钟。
type deadHosts struct {
	// n 是集合大小的镜像: 绝大多数扫描里这个集合永远是空的,
	// 靠它让"空集合"的查询既不抢锁也不解析 URL。
	n  atomic.Int32
	mu sync.Mutex
	m  map[string]deadEntry
	// sn 是嫌疑记录数的镜像, 作用同 n: 没有嫌疑记录时 (绝大多数扫描) 成功的请求不抢锁。
	sn atomic.Int32
	// sm 是嫌疑记录: 主机名 -> 一串连续确认的起止时刻。见 deadHostGrace。
	sm map[string]suspectEntry
	// sweepAt 是下一次批量清理过期嫌疑记录的时间, 让清理均摊成 O(1)。
	sweepAt time.Time
	// now 供测试注入时钟, 为空则用 time.Now。
	now func() time.Time
}

func (d *deadHosts) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// has 报告 host 是否有一条未到期的记忆 (只读, 不改变探测状态)。
func (d *deadHosts) has(host string) bool {
	if host == "" || d.n.Load() == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[host]
	if !ok {
		return false
	}
	if !d.clock().Before(e.until) {
		delete(d.m, host)
		d.n.Store(int32(len(d.m)))
		return false
	}
	return true
}

// admit 决定对 host 的一个请求怎么处置。有记忆且到了探测时间时, 这一次调用同时
// 占下探针名额 (把下一个探测时间推后一个间隔), 所以任意多个并发请求里至多一个是探针。
func (d *deadHosts) admit(host string) deadVerdict {
	if host == "" || d.n.Load() == 0 {
		return hostNotDead
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[host]
	if !ok {
		return hostNotDead
	}
	now := d.clock()
	if !now.Before(e.until) {
		delete(d.m, host)
		d.n.Store(int32(len(d.m)))
		return hostNotDead
	}
	if now.Before(e.nextProbe) {
		return hostFailFast
	}
	e.nextProbe = now.Add(deadHostProbeGap)
	d.m[host] = e
	return hostProbe
}

// add 记住一个主机名 (第一次确认, 或到期后重新确认), 有效期从现在起算。
// 新记下的名字立刻允许发一个探针: 确认本身用了几百毫秒的退避重试,
// 紧接着的第一个请求再问一次, 能把"恰好在确认之后恢复"的域名马上捡回来, 只多一次尝试。
func (d *deadHosts) add(host string) {
	if host == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addLocked(host, d.clock())
}

// addLocked 是 add 的本体 (调用方持有 d.mu); 名单满了 (清掉过期的之后仍是满的) 返回 false。
func (d *deadHosts) addLocked(host string, now time.Time) bool {
	if _, ok := d.m[host]; !ok && len(d.m) >= maxDeadHosts {
		for h, e := range d.m {
			if !now.Before(e.until) {
				delete(d.m, h)
			}
		}
		if len(d.m) >= maxDeadHosts {
			d.n.Store(int32(len(d.m)))
			return false
		}
	}
	if d.m == nil {
		d.m = make(map[string]deadEntry)
	}
	d.m[host] = deadEntry{until: now.Add(deadHostTTL), nextProbe: now}
	d.n.Store(int32(len(d.m)))
	return true
}

// confirmed 记下一次对 host 的完整确认 (一个请求的每次尝试都是干净的 NXDOMAIN), 返回是否已把它登记进名单。
//
// 只有这一串连续的确认 (相邻两次不超过 suspectTTL) 从第一次到现在已跨过 deadHostGrace, 才登记 (返回 true);
// 否则只是记下或续上这条嫌疑记录 (返回 false), 调用方的后续请求继续按改动之前的口径付满三次尝试。
// 已在名单里的 (被别的协程抢先登记了) 不再建嫌疑记录。嫌疑记录满了且清不出空位, 就不追踪这个主机。
func (d *deadHosts) confirmed(host string) bool {
	if host == "" {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock()
	if e, ok := d.m[host]; ok && now.Before(e.until) {
		return false
	}
	e, ok := d.sm[host]
	if ok && now.Sub(e.last) > suspectTTL {
		ok = false // 断档了: 不是连续的证据, 从这次起重新计宽限期
	}
	if !ok {
		if _, had := d.sm[host]; !had && len(d.sm) >= maxSuspectHosts {
			d.sweepLocked(now)
			if len(d.sm) >= maxSuspectHosts {
				return false
			}
		}
		if d.sm == nil {
			d.sm = make(map[string]suspectEntry)
		}
		d.sm[host] = suspectEntry{first: now, last: now}
		d.sn.Store(int32(len(d.sm)))
		return false
	}
	e.last = now
	if now.Sub(e.first) < deadHostGrace || !d.addLocked(host, now) {
		d.sm[host] = e
		return false
	}
	delete(d.sm, host)
	d.sn.Store(int32(len(d.sm)))
	return true
}

// forgetSuspect 作废 host 的嫌疑记录: 它应答了, 或这个请求的结果不是"每次尝试都是干净的 NXDOMAIN"
// (拒绝连接、TLS 失败、DNS 超时、临时性 DNS 故障……一律如此, 不分"名字有没有解析出来")。
//
// DNS 超时 / 临时故障也作废是有意的 (R5G): 解析器丢包的真死主机因此记不上 (每个请求仍付满三次尝试, 与改动之前一样,
// 不会更差, 只是没有提速); 反过来把它们当中性, 解析器丢包的假 NXDOMAIN 中断会被中断里夹着的干净 NXDOMAIN 串成一串、
// 跨过宽限期而记上, 闭环排空的队列在微秒内丢光, 比改动之前更差 (评审 R5F 证明过)。真死主机和这种假中断在中断结束之前
// 长得一模一样, 宁可不记。
// 没有嫌疑记录时 (绝大多数扫描) 一次原子读就返回, 不抢锁。顺带按 suspectTTL 批量清掉过期的记录。
func (d *deadHosts) forgetSuspect(host string) {
	if host == "" || d.sn.Load() == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if now := d.clock(); !now.Before(d.sweepAt) {
		d.sweepLocked(now)
	}
	delete(d.sm, host)
	d.sn.Store(int32(len(d.sm)))
}

// sweepLocked 清掉最近一次确认已超过 suspectTTL 的嫌疑记录 (调用方持有 d.mu)。
func (d *deadHosts) sweepLocked(now time.Time) {
	for h, e := range d.sm {
		if now.Sub(e.last) > suspectTTL {
			delete(d.sm, h)
		}
	}
	d.sn.Store(int32(len(d.sm)))
	d.sweepAt = now.Add(suspectTTL)
}

// suspectSize 返回嫌疑记录数 (测试用)。
func (d *deadHosts) suspectSize() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sm)
}

// confirm 在探针再次得到干净的 NXDOMAIN 之后续期; 记忆已经没了 (被别的探针成功后忘掉了) 就不复活它。
func (d *deadHosts) confirm(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.m[host]; ok {
		e.until = d.clock().Add(deadHostTTL)
		d.m[host] = e
	}
}

// remove 忘掉一个主机名 (探针拿到了应答, 或得到了不是干净 NXDOMAIN 的结果)。
func (d *deadHosts) remove(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, host)
	d.n.Store(int32(len(d.m)))
}

func (d *deadHosts) size() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.m)
}

// normHost 把主机名规范成 DNS 的比较口径: 不分大小写, 末尾的点不算。
func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// requestHost 取请求地址的规范化主机名; 地址解析不了就返回空, 走原来的路径。
func requestHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return normHost(u.Hostname())
}

// MarkAuthoritative 把这些 URL 的主机登记为"扫描目标自己的主机": 它们永远不进"已确认不存在"的名单 ——
// 目标不可达该是使用者看得见的失败, 而不是被静默地记住。
//
// New 时已经登记了起始目标和 cfg.SeedURLs; 之后才加进来的种子 (通配符扫描探活发现的主机是在 New 之后
// 才写进 cfg.SeedURLs 的) 要靠这个方法补登记。只登记作用域内的地址 (作用域外的请求在传输层之前就被拒了,
// 登记也没有意义), 登记数封顶 maxAuthoritativeHosts, 满了之后多出来的主机只是不受保护, 不报错。
// 并发安全。
func (c *Client) MarkAuthoritative(urls ...string) {
	for _, raw := range urls {
		if c.authoritative.full.Load() {
			return // 满了: 不必再解析剩下的 (种子表可能有几十万条)
		}
		if !c.cfg.InScope(raw) {
			continue
		}
		c.authoritative.add(requestHost(raw))
	}
}

// markTargets 登记起始目标的主机。目标一定在允许范围内 (Compile 保证), 不再过一遍作用域正则:
// 使用者用 --include 把目标的根路径排除在外时, 这个主机仍然是目标。
func (c *Client) markTargets(targets []string) {
	for _, raw := range targets {
		c.authoritative.add(requestHost(raw))
	}
}

// noSuchHost 判断 err 是不是"域名确定不存在"的定论, 是则一并给出被查的主机名。
//
// 只认干净的 DNS 定论: *net.DNSError 且 IsNotFound, 并且不带 IsTimeout / IsTemporary。
// 其余一律不是 —— 超时、临时性 DNS 故障、拒绝连接、连接被重置、TLS 失败都照旧重试。
// 也不靠错误文字猜: "no such host" 几个字出现在别处的错误里说明不了任何事。
func noSuchHost(err error) (name string, ok bool) {
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || de.IsTimeout || de.IsTemporary {
		return "", false
	}
	return normHost(de.Name), true
}

// markDeadIfConfirmed 在一次 Do 的全部尝试都以"域名不存在"收场之后, 决定要不要记住这个主机名。
//
// 只有同时满足这些才记: 每一次尝试都是干净的 NXDOMAIN (两次退避重试之间共隔了约 0.6 秒:
// 默认两次重试是 0.2 秒加 0.4 秒, 一次瞬时抖动撑不过这么久); 这个主机从没应答过;
// 它不是扫描目标自己; 应答名单和目标名单都没满 (满了就认不出"谁是目标、谁应答过", 与其冒误杀存活主机
// 的险, 不如退回改动之前的行为); 并且这样的确认已经连续跨过了宽限期 deadHostGrace (见 deadHosts.confirmed)。
// 不满足就退回原来的行为 —— 每个请求照常重试, 什么都不记 (宽限期内只记一条嫌疑记录)。
// 这样假 NXDOMAIN (Windows 上网络抖动、VPN 掉线时 Go 常常拿到 "no such host") 撑不过一次完整的
// 重试就伤不到存活主机, 撑不过宽限期的也与改动之前一样; 撑过了的, 靠探针在恢复后最多晚一个探测间隔捡回来;
// 而真正下线的子域名在持续被请求的那几秒之后就只付一个单位。
func (c *Client) markDeadIfConfirmed(name string) {
	if c.answered.full.Load() || c.authoritative.full.Load() || c.answered.has(name) {
		return
	}
	if c.authoritative.has(name) {
		return
	}
	c.dead.confirmed(name)
}

// noteAnswered 记下一个主机应答过 (拿到了任何 HTTP 响应)。host 是请求 URL 的主机名 (不必已规范化)。
//
// 应答过的主机同时作废它的嫌疑记录 (先登记应答再作废: 反过来的话, 中间的空档里别的请求
// 正好又确认一次, 会把它重新记成嫌疑)。
func (c *Client) noteAnswered(host string) {
	if host = normHost(host); host != "" {
		if !c.answered.has(host) {
			c.answered.add(host)
		}
		c.dead.forgetSuspect(host)
	}
}

// admitDeadHost 对已确认不存在的域名做处置, 返回该请求的主机名和处置结果:
//   - 没有记忆: 返回 (host, false, nil), 请求走完整的重试流程;
//   - 记忆有效且不到探测时间: 直接失败, 返回 ErrHostUnresolvable;
//   - 记忆有效且到了探测时间: 返回 (host, true, nil), 调用方把这个请求的第一次尝试当探针。
//
// 直接失败仍按"一次尝试、一次失败"记账, 与别的传输错误口径一致: 预算是对 Do 调用次数的硬上限,
// 不能因为没发流量就让它失效。但不占限速令牌和并发闸门 —— 没有任何东西发出去。
// 这里只按主机名查表, 绝不据"连续失败多少次"做推断: 会重置连接的 WAF 之类
// 会让存活主机连续失败, 那样熔断会把它们静默地整个丢掉。
func (c *Client) admitDeadHost(rawURL string) (host string, probe bool, err error) {
	if c.dead.n.Load() == 0 {
		return "", false, nil
	}
	host = requestHost(rawURL)
	switch c.dead.admit(host) {
	case hostProbe:
		return host, true, nil
	case hostFailFast:
		if err := c.spend(); err != nil {
			return host, false, err
		}
		c.failures.Add(1)
		return host, false, fmt.Errorf("%w: %w", ErrHostUnresolvable, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true})
	}
	return host, false, nil
}
