package hosts

import (
	"net"
	"testing"
)

// TestDedupeByContentMergesIdenticalHosts 是这一层最有价值的一条。
//
// 几十个子域共用一个停放页、或者一起跳到 www, 是非常常见的情况。
// 每个都完整扫一遍纯属浪费 —— 它们背后是同一套代码。
// 实测一个真实域名: 93 个子域里有 29 个是内容重复的。
func TestDedupeByContentMergesIdenticalHosts(t *testing.T) {
	same := fingerprint(200, "停放页", "nginx", 1200)
	other := fingerprint(200, "业务系统", "nginx", 48000)

	in := []Host{
		{Name: "b.example.com", Alive: true, Fingerprint: same},
		{Name: "a.example.com", Alive: true, Fingerprint: same},
		{Name: "c.example.com", Alive: true, Fingerprint: same},
		{Name: "app.example.com", Alive: true, Fingerprint: other},
	}
	out := dedupeByContent(in)

	merged := 0
	var rep string
	for _, h := range out {
		if h.Fingerprint != same {
			continue
		}
		if h.SameAs == "" {
			rep = h.Name
		} else {
			merged++
		}
	}
	if rep != "a.example.com" {
		t.Errorf("代表应当按名字排序取第一个, 保证结果可复现, 实际 %q", rep)
	}
	if merged != 2 {
		t.Errorf("三个内容相同的主机应当归并掉两个, 实际 %d", merged)
	}

	scannable := Scannable(out)
	if len(scannable) != 2 {
		t.Errorf("应当只剩 2 个值得扫的主机, 实际 %d", len(scannable))
	}
}

// TestFingerprintToleratesSmallDifferences 验证体积的微小差异不影响归并。
//
// 同一个停放页在不同主机上往往只差几个字节: 域名回显、时间戳。
// 精确比对会把它们当成不同内容, 归并就失效了。
func TestFingerprintToleratesSmallDifferences(t *testing.T) {
	a := fingerprint(200, "停放页", "nginx", 1234)
	b := fingerprint(200, "停放页", "nginx", 1289)
	if a != b {
		t.Error("几十字节的差异不应产生不同指纹")
	}
	c := fingerprint(200, "停放页", "nginx", 5600)
	if a == c {
		t.Error("体积差一个数量级时应当是不同指纹")
	}
	d := fingerprint(200, "业务系统", "nginx", 1234)
	if a == d {
		t.Error("标题不同应当是不同指纹")
	}
	e := fingerprint(404, "停放页", "nginx", 1234)
	if a == e {
		t.Error("状态码不同应当是不同指纹")
	}
}

// TestPrivateAddressDetection 验证内网地址会被识别出来。
//
// 从公网侧扫描时, 解析到内网地址的主机根本够不着, 对它发请求
// 只会一路超时。实测一个真实域名, 子域里就有指向 10.253.x.x 的。
func TestPrivateAddressDetection(t *testing.T) {
	private := []string{
		"10.253.146.98", "192.168.1.1", "172.16.0.1",
		"127.0.0.1", "169.254.1.1", "::1", "fd00::1",
	}
	for _, s := range private {
		if !isPrivate(net.ParseIP(s)) {
			t.Errorf("%s 应当识别为内网地址", s)
		}
	}
	public := []string{"158.191.150.167", "8.8.8.8", "2001:4860:4860::8888"}
	for _, s := range public {
		if isPrivate(net.ParseIP(s)) {
			t.Errorf("%s 是公网地址, 不应被跳过", s)
		}
	}
}

// TestScannableExcludesUnusable 验证只有真正能扫的主机被交出去。
func TestScannableExcludesUnusable(t *testing.T) {
	in := []Host{
		{Name: "ok.example.com", Alive: true},
		{Name: "dup.example.com", Alive: true, SameAs: "ok.example.com"},
		{Name: "waf.example.com", Alive: true, Blocked: true},
		{Name: "dead.example.com", Alive: false, Reason: "connection timed out"},
		{Name: "priv.example.com", Alive: false, Private: true},
	}
	got := Scannable(in)
	if len(got) != 1 || got[0].Name != "ok.example.com" {
		t.Errorf("只有一个主机值得扫, 实际 %+v", got)
	}

	alive, dup, dead, private, blocked := Summary(in)
	if alive != 1 || dup != 1 || blocked != 1 || private != 1 || dead != 1 {
		t.Errorf("统计不正确: 可扫=%d 重复=%d 被拦=%d 内网=%d 不可达=%d",
			alive, dup, blocked, private, dead)
	}
}

func TestShortErrIsReadable(t *testing.T) {
	cases := map[string]string{
		"dial tcp: i/o timeout":               "connection timed out",
		"connect: connection refused":         "connection refused",
		"lookup x.example.com: no such host":  "domain does not resolve",
		"x509: certificate signed by unknown": "certificate error",
	}
	for in, want := range cases {
		if got := shortErr(&testErr{in}); got != want {
			t.Errorf("shortErr(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }
