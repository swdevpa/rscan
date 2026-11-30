package main

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// 五个可调的固定上限 (crawler.CapOptions) 的命令行接线:
// 选项存在、缺省 0、取值按名字落到对应字段、超限当场报错、说明里写明默认值和最大值。

func TestCapFlagsAreRegisteredWithZeroDefaults(t *testing.T) {
	fs := newRootCmd().Flags()
	for _, c := range []struct {
		name string
		want []string // 帮助文字里必须出现的内容: 默认值 / 最大值
	}{
		{"deep-fetches", []string{"0 derives it from --max-requests", "5000"}},
		{"deep-per-host", []string{"the default 30", "500"}},
		{"sitemap-entries", []string{"the default 500", "50000"}},
		{"host-entries", []string{"the default 15", "200"}},
		{"host-entries-total", []string{"the default 300", "5000"}},
	} {
		fl := fs.Lookup(c.name)
		if fl == nil {
			t.Errorf("缺命令行选项 --%s", c.name)
			continue
		}
		if fl.DefValue != "0" {
			t.Errorf("--%s 的缺省必须是 0 (= 默认, 行为与加这个选项之前一字不差), 实际 %q", c.name, fl.DefValue)
		}
		for _, w := range c.want {
			if !strings.Contains(fl.Usage, w) {
				t.Errorf("--%s 的说明缺 %q: %s", c.name, w, fl.Usage)
			}
		}
	}
}

// 命令行上写的值落到对应的字段, 不串。
func TestCapFlagsParseIntoTheRightFields(t *testing.T) {
	cmd := newRootCmd()
	if err := cmd.Flags().Parse([]string{
		"--deep-fetches", "401", "--deep-per-host", "62", "--sitemap-entries", "803",
		"--host-entries", "34", "--host-entries-total", "605",
	}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"deep-fetches": "401", "deep-per-host": "62", "sitemap-entries": "803",
		"host-entries": "34", "host-entries-total": "605",
	} {
		if got := cmd.Flags().Lookup(name).Value.String(); got != want {
			t.Errorf("--%s 解析成 %s, 期望 %s", name, got, want)
		}
	}
	f := &flags{deepFetches: 401, deepPerHost: 62, sitemapEntries: 803, hostEntries: 34, hostEntriesTotal: 605}
	want := crawler.CapOptions{DeepFetches: 401, DeepPerHost: 62, SitemapEntries: 803, HostEntries: 34, HostEntriesTotal: 605}
	if got := f.capOptions(); got != want {
		t.Errorf("capOptions 把字段串了: %+v, 期望 %+v", got, want)
	}
	// 引擎选项里真的带上了这组上限 (runScan 用的就是 engineOptions)。
	if got := engineOptions(f).Caps; got != want {
		t.Errorf("engineOptions 没有把上限带给引擎: %+v, 期望 %+v", got, want)
	}
	if got := (&flags{}).capOptions(); !got.IsZero() {
		t.Errorf("不给选项应当等同没改任何上限: %+v", got)
	}
}

// 超限、负数当场报错 (在发任何请求之前), 错误写明选项名和最大值; 缺省与恰好等于最大值通过。
func TestCapFlagsAreValidatedBeforeScanning(t *testing.T) {
	for _, c := range []struct {
		name string
		f    flags
		want []string
	}{
		{"深挖全局", flags{deepFetches: 5001}, []string{"--deep-fetches", "5000"}},
		{"深挖每主机", flags{deepPerHost: 501}, []string{"--deep-per-host", "500"}},
		{"站点入口", flags{sitemapEntries: 50001}, []string{"--sitemap-entries", "50000"}},
		{"每主机入口", flags{hostEntries: 201}, []string{"--host-entries", "200"}},
		{"合计入口", flags{hostEntriesTotal: 5001}, []string{"--host-entries-total", "5000"}},
		{"负数", flags{deepPerHost: -3}, []string{"must not be negative"}},
	} {
		f := c.f
		_, err := buildConfig([]string{"https://a.example/"}, &f)
		if err == nil {
			t.Errorf("%s: 应当报错", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: 错误里缺 %q: %v", c.name, w, err)
			}
		}
	}
	for name, f := range map[string]flags{
		"缺省":  {},
		"最大值": {deepFetches: 5000, deepPerHost: 500, sitemapEntries: 50000, hostEntries: 200, hostEntriesTotal: 5000},
	} {
		f := f
		if _, err := buildConfig([]string{"https://a.example/"}, &f); err != nil {
			t.Errorf("%s: 应当通过校验: %v", name, err)
		}
	}
}
