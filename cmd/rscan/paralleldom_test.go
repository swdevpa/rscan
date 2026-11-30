package main

import (
	"strings"
	"testing"
)

// --parallel-dom 默认关闭, 能解析, 帮助文字里把"不生效"的组合讲清楚。
func TestParallelDOMFlag(t *testing.T) {
	cmd := newRootCmd()
	fl := cmd.Flags().Lookup("parallel-dom")
	if fl == nil {
		t.Fatal("没有 --parallel-dom")
	}
	if fl.DefValue != "false" {
		t.Fatalf("默认必须关闭: %q", fl.DefValue)
	}
	for _, want := range []string{"--sequential", "--confirm", "--no-dom", "--no-browser"} {
		if !strings.Contains(fl.Usage, want) {
			t.Errorf("帮助文字应当说明与 %s 同用不生效", want)
		}
	}
	// 帮助文字一行讲完, 不许无条件承诺覆盖不变, 要如实说可能有差异
	if len([]rune(fl.Usage)) > 300 {
		t.Errorf("帮助文字太长: %d 字", len([]rune(fl.Usage)))
	}
	for _, bad := range []string{"coverage is unchanged", "same coverage as the default", "superset"} {
		if strings.Contains(fl.Usage, bad) {
			t.Errorf("帮助文字不该无条件承诺: %q", bad)
		}
	}
	for _, must := range []string{"Aims for", "may differ slightly", "checked afterwards", "slower"} {
		if !strings.Contains(fl.Usage, must) {
			t.Errorf("帮助文字应当如实说明: %s", must)
		}
	}
	if err := cmd.ParseFlags([]string{"--parallel-dom", "http://example.test/"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	got, err := cmd.Flags().GetBool("parallel-dom")
	if err != nil || !got {
		t.Fatalf("解析之后应当为真: %v %v", got, err)
	}

	cmd2 := newRootCmd()
	if err := cmd2.ParseFlags([]string{"http://example.test/"}); err != nil {
		t.Fatal(err)
	}
	if on, _ := cmd2.Flags().GetBool("parallel-dom"); on {
		t.Fatal("不带参数时必须是关")
	}

	// 开关必须真的透传到引擎选项里。
	//
	// 这一条原来没人钉: engineOptions 是后来重构出来的, 漏掉这个字段的话
	// `rscan --parallel-dom` 能正常解析、提示没有、扫描照默认流程跑完,
	// 使用者以为开了、其实没开 —— 命令行和引擎两边的测试都还是全绿。
	if !engineOptions(&flags{parallelDOM: true}).ParallelDOM {
		t.Error("--parallel-dom 没有传给引擎")
	}
	if engineOptions(&flags{}).ParallelDOM {
		t.Error("不勾选时不该传真")
	}
}
