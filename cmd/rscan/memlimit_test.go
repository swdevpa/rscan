package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"1024", 1024},
		{"512B", 512},
		{"8K", 8 << 10},
		{"512m", 512 << 20},
		{"512MiB", 512 << 20},
		{"512MB", 512 << 20},
		{"8G", 8 << 30},
		{"8g", 8 << 30},
		{"8GiB", 8 << 30},
		{"8GB", 8 << 30},
		{" 8GiB ", 8 << 30},
		{"1T", 1 << 40},
		// 小数写法在磁盘和内存单位里很常见, 不该因为不是整数就被拒掉。
		{"1.5G", 1536 << 20},
	}
	for _, c := range cases {
		got, err := parseSize(c.in)
		if err != nil {
			t.Errorf("parseSize(%q) 报错: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseSize(%q) = %d, 期望 %d", c.in, got, c.want)
		}
	}
}

func TestParseSizeRejects(t *testing.T) {
	// 看不懂的写法必须报错而不是默默当成 0 ——
	// 当成 0 就等于"不限", 和使用者想表达的意思正好相反。
	for _, in := range []string{"", "  ", "abc", "8X", "-1", "-1G", "G"} {
		if got, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) 该报错却返回了 %d", in, got)
		}
	}
}

func TestApplyMemLimitFlagWins(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	got, err := applyMemLimit("512m")
	if err != nil {
		t.Fatalf("applyMemLimit 报错: %v", err)
	}
	if got != 512<<20 {
		t.Errorf("生效值 = %d, 期望 %d", got, int64(512<<20))
	}
	if cur := debug.SetMemoryLimit(-1); cur != 512<<20 {
		t.Errorf("runtime 上限 = %d, 期望 %d", cur, int64(512<<20))
	}
}

func TestApplyMemLimitZeroMeansUnlimited(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	got, err := applyMemLimit("0")
	if err != nil {
		t.Fatalf("applyMemLimit 报错: %v", err)
	}
	if got != 0 {
		t.Errorf("生效值 = %d, 期望 0 (不限)", got)
	}
	if cur := debug.SetMemoryLimit(-1); cur != math.MaxInt64 {
		t.Errorf("runtime 上限 = %d, 期望 MaxInt64", cur)
	}
}

func TestApplyMemLimitDefault(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })
	t.Setenv("GOMEMLIMIT", "")

	got, err := applyMemLimit("")
	if err != nil {
		t.Fatalf("applyMemLimit 报错: %v", err)
	}
	if got != defaultMemLimit {
		t.Errorf("生效值 = %d, 期望默认值 %d", got, int64(defaultMemLimit))
	}
}

func TestFormatSize(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "unlimited"},
		{-1, "unlimited"},
		{8 << 30, "8 GiB"},
		{512 << 20, "512 MiB"},
		{512, "512 B"},
	}
	for _, c := range cases {
		if got := formatSize(c.in); got != c.want {
			t.Errorf("formatSize(%d) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}

func TestMemoryInUse(t *testing.T) {
	// 读不到占用就等于看门狗永远不报警, 属于静默失效 ——
	// 正是这个指标存在意义的反面, 所以要守住。
	// 这条测试抓到过一次真问题: 最早用的 /gc/heap/live:bytes 在第一次 GC
	// 之前恒为 0, 单元测试里跑不出 GC, 看门狗等于从来没装上。
	if got := memoryInUse(); got <= 0 {
		t.Fatalf("memoryInUse() = %d, 期望正数", got)
	}
}

func TestWatchMemLimitIgnoresUnlimited(t *testing.T) {
	// 不限时不该起看门狗协程: 没有上限就没有"逼近上限"可言。
	before := runtime.NumGoroutine()
	watchMemLimit(0)
	watchMemLimit(-1)
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("不限时不该起协程, 之前 %d 个, 之后 %d 个", before, after)
	}
}
