//go:build windows

package verify

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 并行 DOM 重叠期间降低浏览器优先级 (Windows)。
//
// 只做"纯降低": 逐个进程调 SetPriorityClass, 且只动当前优先级高于"低于正常"的进程。
// Chrome 自己会把一半左右的进程 (后台渲染进程) 放在 IDLE, 那些进程比我们要的更低,
// 绝不能被抬到"低于正常" —— 所以不用作业对象的优先级类上限 (它对成员一律生效, 会把 IDLE 的抬上来,
// 之前的实现就是这样, 实测过)。
//
// 做法:
//   - 从浏览器主进程出发, 按"父进程号"枚举它的后代 (每一代浏览器一个根); 为防进程号复用,
//     根进程记下创建时间, 每次都核对; 子进程的创建时间不能早于它的父进程。
//   - 每秒复查一次, 重叠期里新生的渲染进程也会被降下来 (它们是按需创建的)。
//   - 每个被降的进程记下 (进程号, 创建时间, 原优先级类)。恢复时核对创建时间没变, 并且当前仍是
//     我们设的"低于正常" (别人改过就不碰) 才设回记录的原值 —— 原来是什么就还原成什么,
//     后来新生的进程也一样 (它们创建时是什么就记什么, 不会被一律设成 NORMAL)。
//   - 失败一律静默 (只记一行过程信息): 优先级只是锦上添花。
//
// 不再使用任何作业对象: 兜底用的那个"连坐"作业 (killjob_windows.go) 与本文件无关。

// prioPollEvery 是重叠期里复查新生进程的间隔 (变量: 测试里调小)。
var prioPollEvery = time.Second

// prioMaxTree 是一次最多枚举的后代进程数 (浏览器进程树通常十几个, 防止异常情况下无界)。
const prioMaxTree = 512

type prioRec struct {
	created uint64 // 进程创建时间 (FILETIME), 用来识别进程号被复用
	orig    uint32 // 我们动它之前的优先级类
}

type prioRoot struct {
	created uint64
}

type prioCtl struct {
	mu    sync.Mutex
	on    bool
	gen   int // 每次开启加一, 轮询协程据此判断自己是否过期
	roots map[uint32]prioRoot
	recs  map[uint32]prioRec
	logf  func(string, ...any)
	stop  chan struct{}

	// 测试里可以替换。
	listProcs func() map[uint32]uint32 // 进程号 -> 父进程号
}

func (c *prioCtl) vlog(format string, args ...any) {
	if c.logf != nil {
		c.logf(format, args...)
	}
}

// prioRank 给优先级类排个序 (Windows 的常量值本身不是有序的)。
func prioRank(cls uint32) int {
	switch cls {
	case windows.IDLE_PRIORITY_CLASS:
		return 0
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return 1
	case windows.NORMAL_PRIORITY_CLASS:
		return 2
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return 3
	case windows.HIGH_PRIORITY_CLASS:
		return 4
	case windows.REALTIME_PRIORITY_CLASS:
		return 5
	}
	return 2 // 不认识的: 当作普通
}

// processTable 取全系统的 (进程号 -> 父进程号)。
func processTable() map[uint32]uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return nil
	}
	out := make(map[uint32]uint32, 512)
	for {
		out[e.ProcessID] = e.ParentProcessID
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out
}

func (c *prioCtl) table() map[uint32]uint32 {
	if c.listProcs != nil {
		return c.listProcs()
	}
	return processTable()
}

func createdOf(h windows.Handle) (uint64, bool) {
	var cr, ex, kr, us windows.Filetime
	if err := windows.GetProcessTimes(h, &cr, &ex, &kr, &us); err != nil {
		return 0, false
	}
	return uint64(cr.HighDateTime)<<32 | uint64(cr.LowDateTime), true
}

// set 打开或关闭降优先级。pid 是当前这一代浏览器主进程号 (0 表示未知, 此时只记状态)。
func (c *prioCtl) set(pid int, on bool, logf func(string, ...any)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if logf != nil {
		c.logf = logf
	}
	if on == c.on {
		return
	}
	if !on {
		c.restoreLocked()
		return
	}
	c.on = true
	c.gen++
	c.roots = map[uint32]prioRoot{}
	c.recs = map[uint32]prioRec{}
	c.stop = make(chan struct{})
	if pid > 0 {
		c.addRootLocked(uint32(pid))
	}
	c.scanLocked()
	go c.poll(c.gen, c.stop)
}

// onNewGen 浏览器回收出新一代之后把新主进程也纳入。
func (c *prioCtl) onNewGen(pid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on || pid <= 0 {
		return
	}
	c.addRootLocked(uint32(pid))
	c.scanLocked()
}

func (c *prioCtl) addRootLocked(pid uint32) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		c.vlog("parallel DOM: cannot open browser process %d, not lowering priority: %v", pid, err)
		return
	}
	defer windows.CloseHandle(h)
	cr, ok := createdOf(h)
	if !ok {
		return
	}
	c.roots[pid] = prioRoot{created: cr}
}

func (c *prioCtl) poll(gen int, stop <-chan struct{}) {
	t := time.NewTicker(prioPollEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		c.mu.Lock()
		if !c.on || c.gen != gen {
			c.mu.Unlock()
			return
		}
		c.scanLocked()
		c.mu.Unlock()
	}
}

// scanLocked 枚举所有根的后代, 把高于"低于正常"的降到"低于正常"; 从不抬高任何进程。
func (c *prioCtl) scanLocked() {
	if len(c.roots) == 0 {
		return
	}
	table := c.table()
	if table == nil {
		return
	}
	children := make(map[uint32][]uint32, len(table))
	for pid, ppid := range table {
		children[ppid] = append(children[ppid], pid)
	}
	for rpid, root := range c.roots {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, rpid)
		if err != nil {
			delete(c.roots, rpid) // 根进程没了
			continue
		}
		cr, ok := createdOf(h)
		windows.CloseHandle(h)
		if !ok || cr != root.created {
			delete(c.roots, rpid) // 进程号被别的进程拿去了
			continue
		}
		// 广度优先走后代; 子进程创建时间不得早于父进程。
		type node struct {
			pid     uint32
			created uint64
		}
		queue := []node{{rpid, root.created}}
		seen := map[uint32]bool{rpid: true}
		c.lowerOneLocked(rpid, root.created)
		for len(queue) > 0 && len(seen) < prioMaxTree {
			cur := queue[0]
			queue = queue[1:]
			for _, kid := range children[cur.pid] {
				if seen[kid] {
					continue
				}
				seen[kid] = true
				kc, ok := c.createdOfPID(kid)
				if !ok || kc < cur.created {
					continue
				}
				c.lowerOneLocked(kid, kc)
				queue = append(queue, node{kid, kc})
			}
		}
	}
}

func (c *prioCtl) createdOfPID(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	return createdOf(h)
}

// lowerOneLocked 把一个进程降到"低于正常" (只在它当前更高时), 记下原优先级类。
func (c *prioCtl) lowerOneLocked(pid uint32, created uint64) {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if cr, ok := createdOf(h); !ok || cr != created {
		return
	}
	cls, err := windows.GetPriorityClass(h)
	if err != nil || prioRank(cls) <= prioRank(windows.BELOW_NORMAL_PRIORITY_CLASS) {
		return // 已经不高于"低于正常" (包括 Chrome 自己放在 IDLE 的): 不动
	}
	if err := windows.SetPriorityClass(h, windows.BELOW_NORMAL_PRIORITY_CLASS); err != nil {
		c.vlog("parallel DOM: failed to set priority of process %d: %v", pid, err)
		return
	}
	if old, ok := c.recs[pid]; ok && old.created == created {
		return // 同一个进程被浏览器自己调回去又被我们再降: 保留最初的原值
	}
	c.recs[pid] = prioRec{created: created, orig: cls}
}

// restoreLocked 停轮询, 把我们降过的进程设回记录的原优先级类。
// 只在 "还是同一个进程 (创建时间没变)" 且 "当前仍是我们设的低于正常" 时才改;
// 浏览器自己后来又调过的 (比如放进 IDLE) 保持它的选择。
func (c *prioCtl) restoreLocked() {
	c.on = false
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	recs := c.recs
	c.recs, c.roots = nil, nil
	for pid, r := range recs {
		h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		if cr, ok := createdOf(h); ok && cr == r.created {
			if cls, err := windows.GetPriorityClass(h); err == nil && cls == windows.BELOW_NORMAL_PRIORITY_CLASS {
				_ = windows.SetPriorityClass(h, r.orig)
			}
		}
		windows.CloseHandle(h)
	}
}

// close 在浏览器关闭时停轮询 (不改任何进程的优先级, 进程反正要被终止)。
func (c *prioCtl) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	c.on = false
	c.recs, c.roots = nil, nil
}
