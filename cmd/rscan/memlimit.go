package main

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// defaultMemLimit 是进程内存的默认软上限。
//
// Go 默认的回收策略 (GOGC=100) 是"堆涨到存活对象的两倍才回收", 而回收下来的
// 内存又是惰性归还给操作系统的。扫大站点时存活集到几 GB 很正常, 翻倍再叠上
// 归还延迟, 进程的提交内存能冲到几十 GB。
//
// 在 Windows 上这笔账最后是记在硬盘上的: 提交内存超出物理内存的部分由页面
// 文件兜底, 而页面文件只涨不缩。一次失控的长扫描就能永久占掉几十 GB 磁盘,
// 同时把整机拖进换页颠簸 —— 症状正是"扫得越久越卡", 且不重启不会恢复。
//
// 软上限让 GC 在逼近这条线时主动加大回收力度, 用一点 CPU 换住不再失控的内存。
// 8 GiB 对本扫描器是宽裕的: 单个响应上限 8 MB, 正常扫描的存活集在百 MB 量级。
const defaultMemLimit = 8 << 30 // 8 GiB

// applyMemLimit 设置进程内存软上限, 返回实际生效的字节数, 0 表示不限。
//
// 优先级: --mem-limit > 环境变量 GOMEMLIMIT > 默认值。GOMEMLIMIT 已经由
// runtime 自己解析生效了, 使用者显式设过就不该被默认值悄悄覆盖掉。
func applyMemLimit(flagValue string) (int64, error) {
	if v := strings.TrimSpace(flagValue); v != "" {
		n, err := parseSize(v)
		if err != nil {
			return 0, fmt.Errorf("--mem-limit %q: %w", v, err)
		}
		return setMemLimit(n), nil
	}
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		// runtime 已按环境变量设好了, 读回当前值原样报告即可。
		if cur := debug.SetMemoryLimit(-1); cur != math.MaxInt64 {
			return cur, nil
		}
		return 0, nil
	}
	return setMemLimit(defaultMemLimit), nil
}

// setMemLimit 落实上限, n <= 0 表示不限。
func setMemLimit(n int64) int64 {
	if n <= 0 {
		debug.SetMemoryLimit(math.MaxInt64)
		return 0
	}
	debug.SetMemoryLimit(n)
	return n
}

// parseSize 解析 "8GiB" / "8GB" / "8g" / "512m" / "0" / 纯字节数这几种写法。
func parseSize(s string) (int64, error) {
	up := strings.ToUpper(strings.TrimSpace(s))
	if up == "" {
		return 0, fmt.Errorf("must not be empty")
	}
	up = strings.TrimSuffix(up, "IB")
	up = strings.TrimSuffix(up, "B")
	mult := int64(1)
	switch {
	case strings.HasSuffix(up, "T"):
		mult, up = 1<<40, strings.TrimSuffix(up, "T")
	case strings.HasSuffix(up, "G"):
		mult, up = 1<<30, strings.TrimSuffix(up, "G")
	case strings.HasSuffix(up, "M"):
		mult, up = 1<<20, strings.TrimSuffix(up, "M")
	case strings.HasSuffix(up, "K"):
		mult, up = 1<<10, strings.TrimSuffix(up, "K")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(up), 64)
	if err != nil {
		return 0, fmt.Errorf("unrecognized size, use e.g. 8GiB / 512m / 0")
	}
	if n < 0 {
		return 0, fmt.Errorf("must not be negative")
	}
	return int64(n * float64(mult)), nil
}

// formatSize 把字节数写成便于阅读的形式。
func formatSize(n int64) string {
	switch {
	case n <= 0:
		return "unlimited"
	case n >= 1<<30:
		return fmt.Sprintf("%g GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%g MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d B", n)
}

// memWarnRatio 是触发提醒的占用比例。
const memWarnRatio = 0.85

// memWarnInterval 是两次提醒之间的最小间隔, 免得刷屏盖住扫描输出。
const memWarnInterval = 5 * time.Minute

// watchMemLimit 在存活堆逼近内存软上限时提醒使用者。
//
// 软上限不会让扫描出错: 它不会让分配失败, 不会中断扫描, 更不会丢发现 ——
// 只是让 GC 更卖力。但堆长期贴着上限时 GC 会占掉可观的 CPU, 表现出来就是
// "扫描莫名变慢", 而使用者根本不会想到去关联一个自己从没设过的默认值。
//
// 静默的性能劣化比直接报错更难查。与其让它悄悄发生, 不如说出来,
// 并且把下一步直接写在提示里。
func watchMemLimit(limit int64) {
	if limit <= 0 {
		return // 不限就没什么可提醒的
	}
	threshold := int64(float64(limit) * memWarnRatio)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		var last time.Time
		for range t.C {
			used := memoryInUse()
			if used < threshold || time.Since(last) < memWarnInterval {
				continue
			}
			last = time.Now()
			fmt.Fprintf(os.Stderr,
				"\nHint: memory use %s is close to the limit %s.\n"+
					"      The scan will not fail or miss findings, but GC runs more often and the scan may slow down.\n"+
					"      If this target really needs more memory, raise it with --mem-limit, e.g. --mem-limit 16GiB.\n\n",
				formatSize(used), formatSize(limit))
		}
	}()
}

// memoryInUse 返回 runtime 当前占着、尚未归还给操作系统的内存字节数。
//
// 这是 GOMEMLIMIT 实际核算的口径: 映射的全部内存减去已归还的部分。
// 不能用 /gc/heap/live:bytes —— 那只是上一轮 GC 标记的存活堆, 既漏掉了
// 栈和 runtime 自身的开销, 又在第一次 GC 发生前恒为 0, 看门狗会静默失效。
func memoryInUse() int64 {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	used := int64(s[0].Value.Uint64()) - int64(s[1].Value.Uint64())
	if used < 0 {
		return 0
	}
	return used
}
