//go:build windows

package verify

import (
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 浏览器进程树的"连坐"作业。
//
// Windows 上子进程不会随父进程一起死: 扫描进程被强行结束 (杀进程、测试超时、崩溃) 时,
// 它拉起的无头浏览器整棵树都留在后台, 占着几百 MB 内存和整个临时用户目录 ——
// 这正是用户机器上攒了九组孤儿浏览器、内存和 C 盘一起见底的原因。
//
// 作业对象 (Job Object) 加 KILL_ON_JOB_CLOSE 标志可以解决: 作业里的进程全部随"作业句柄关闭"
// 而终止, 而作业句柄由我们这个进程持有, 我们死了 (不论怎么死的) 系统会替我们关掉它。
// 只把浏览器放进去, 不碰 rscan 自己和别的子进程。
type killJob struct {
	h windows.Handle
}

func newKillJob() (*killJob, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	// BREAKAWAY_OK: 浏览器的子进程若用 CREATE_BREAKAWAY_FROM_JOB 创建也不会失败 (没有这个标志, 那种创建会被拒绝)。
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &killJob{h: h}, nil
}

// assignTree 把浏览器主进程放进作业。
//
// 只放主进程, 不去枚举它此刻已有的子进程: 进程的"父进程号"只是创建它的那个进程的号码,
// 那个进程死后号码会被系统复用, 按父进程号找"后代"可能把毫不相干的进程 (别人的程序、
// 另一个 rscan) 当成子进程一并放进"随作业关闭而终止"的作业 —— 那是静默地误杀。
// 放进作业之后主进程新生的子进程自动留在作业里; 启动那一刻已有的几个子进程 (网络、GPU 等)
// 不在作业里, 但浏览器的子进程在主进程消失后会自己退出 (它们靠和主进程的通道判断父进程是否还在),
// 所以主进程随作业被终止就足够了。
func (j *killJob) assignTree(pid int) error {
	return j.assign(uint32(pid))
}

func (j *killJob) assign(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(j.h, h)
}

// close 关闭作业句柄: 作业里所有进程随之终止。
func (j *killJob) close() {
	if j.h != 0 {
		windows.CloseHandle(j.h)
		j.h = 0
	}
}

var errNoKillJob = errors.New("create job object failed")

// 整个进程共用一个作业: 多个扫描、多代浏览器都放进同一个。
var procKillJob struct {
	once sync.Once
	job  *killJob
}

// bindToKillJob 让浏览器进程树随本进程一起死。失败不影响扫描 (只是少了这层兜底)。
func bindToKillJob(pid int) error {
	procKillJob.once.Do(func() {
		if j, err := newKillJob(); err == nil {
			procKillJob.job = j
		}
	})
	if procKillJob.job == nil {
		return errNoKillJob
	}
	return procKillJob.job.assignTree(pid)
}
