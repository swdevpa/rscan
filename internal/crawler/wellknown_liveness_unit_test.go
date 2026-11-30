package crawler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 已发现主机死活判断的单元测试。走 Run 的行为测试在 wellknown_liveness_test.go 里。

func TestOriginKeyNormalisesDefaultPortsAndCase(t *testing.T) {
	// normalizeURL 会把 :80 / :443 去掉, 而 cfg.SeedURLs 里的写法可能带着: 两边必须落在同一个键上,
	// 否则第 0 层里的抓取结果对不上已登记的源, 死主机就认不出来。
	same := [][2]string{
		{"http://Host.Example:80/x?y=1", "http://host.example/"},
		{"https://host.example:443", "https://host.example/a/b"},
		{"http://[::1]:8080/", "http://[::1]:8080/deep"},
	}
	for _, p := range same {
		if a, b := originKey(p[0]), originKey(p[1]); a == "" || a != b {
			t.Errorf("%q 与 %q 应是同一个源, 键 %q / %q", p[0], p[1], a, b)
		}
	}
	differ := [][2]string{
		{"http://h/", "https://h/"},     // 协议不同是两个源
		{"http://h:8080/", "http://h/"}, // 端口不同是两个源
		{"http://h1.test/", "http://h2.test/"},
	}
	for _, p := range differ {
		if a, b := originKey(p[0]), originKey(p[1]); a == b {
			t.Errorf("%q 与 %q 不该是同一个源, 键都是 %q", p[0], p[1], a)
		}
	}
	for _, bad := range []string{"", "not a url", "/relative/path", "://x"} {
		if k := originKey(bad); k != "" {
			t.Errorf("%q 解析不出源, 应返回空串, 实际 %q", bad, k)
		}
	}
}

// "连不上"的判定要窄: 只有域名不存在和拨号失败 (被拒、不可达、拨号超时) 才算死。连上之后的失败 (读响应超时、被重置)、
// 重定向层数过多、TLS 失败、DNS 超时和临时故障都说明不了主机死活 ——
// 活着却抓不下来的主机 (cookie 门户把请求绕进重定向圈) 不能因此被当成死主机放弃读取。
func TestOriginUnreachableIsNarrow(t *testing.T) {
	dnsErr := func(mut func(*net.DNSError)) error {
		e := &net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true}
		if mut != nil {
			mut(e)
		}
		return &url.Error{Op: "Get", URL: "http://dead.test/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: e}}
	}
	refused := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "dial", Net: "tcp",
		Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}
	dialTimeout := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}}
	readErr := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}}
	redirectLoop := &url.Error{Op: "Get", URL: "http://h/", Err: errors.New("重定向层数过多")}
	// 传输层对已确认死域名的快速失败: 错误链里同样带着干净的 NXDOMAIN
	failFast := fmt.Errorf("%w: %w", errors.New("域名此前已确认不存在, 不再尝试"),
		&net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true})

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"干净的 NXDOMAIN", dnsErr(nil), true},
		{"快速失败也带着 NXDOMAIN", failFast, true},
		{"拨号被拒", refused, true},
		{"DNS 超时", dnsErr(func(e *net.DNSError) { e.IsTimeout = true }), false},
		{"DNS 临时故障", dnsErr(func(e *net.DNSError) { e.IsTemporary = true }), false},
		{"DNS 出错但不是 NotFound", dnsErr(func(e *net.DNSError) { e.IsNotFound = false }), false},
		{"拨号超时 (防火墙丢包的死主机)", dialTimeout, true},
		{"读到一半被重置", readErr, false},
		{"响应读到一半超时", errTimeout, false},
		{"重定向层数过多", redirectLoop, false},
		{"上下文取消", context.Canceled, false},
		{"没有错误", nil, false},
	} {
		if got := originUnreachable(tc.err); got != tc.want {
			t.Errorf("%s: originUnreachable = %v, 应为 %v", tc.name, got, tc.want)
		}
	}
	// cleanNoSuchHost 比它更窄: 只认 NXDOMAIN, 拨号被拒不算 (sitemap 是否存在是另一回事)。
	if !cleanNoSuchHost(dnsErr(nil)) || cleanNoSuchHost(refused) || cleanNoSuchHost(nil) {
		t.Error("cleanNoSuchHost 只该认干净的 NXDOMAIN")
	}
}

func newTestLiveness(origins ...string) *originLiveness {
	l := &originLiveness{m: map[string]*originOutcome{}}
	for _, o := range origins {
		l.m[originKey(o)] = &originOutcome{}
	}
	return l
}

var (
	errNX      = &net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true}
	errRefused = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	errTimeout = &url.Error{Op: "Get", URL: "http://h/", Err: os.ErrDeadlineExceeded}
)

// 死活线索: 只有"抓过、一次都没应答、失败全是连不上"才算死; 应答过就是活的, 别的一律没有线索。
func TestOriginLivenessVerdict(t *testing.T) {
	const o = "http://h.test:8080"
	for _, tc := range []struct {
		name         string
		errs         []error // nil 表示这次抓取拿到了响应
		wantAnswered bool
		wantDead     bool
	}{
		{"没抓过", nil, false, false},
		{"一次应答", []error{nil}, true, false},
		{"应答过又失败 (假 NXDOMAIN)", []error{errNX, nil, errNX}, true, false},
		{"两个种子都是 NXDOMAIN", []error{errNX, errNX}, false, true},
		{"拨号被拒", []error{errRefused}, false, true},
		{"NXDOMAIN 加拨号被拒", []error{errNX, errRefused}, false, true},
		{"只有超时: 说明不了死活", []error{errTimeout}, false, false},
		{"NXDOMAIN 加超时: 说明不了死活", []error{errNX, errTimeout}, false, false},
	} {
		l := newTestLiveness(o)
		for _, e := range tc.errs {
			l.note(o+"/p", e)
		}
		a, dead := l.verdict(o)
		if a != tc.wantAnswered || dead != tc.wantDead {
			t.Errorf("%s: answered=%v dead=%v, 应为 %v / %v", tc.name, a, dead, tc.wantAnswered, tc.wantDead)
		}
	}
}

// 只记已登记的源: 其余地址的抓取结果一律忽略, 所以内存不随抓取的地址数增长。
func TestOriginLivenessOnlyTracksRegisteredOrigins(t *testing.T) {
	l := newTestLiveness("http://a.test")
	for i := 0; i < 1000; i++ {
		l.note(fmt.Sprintf("http://other%d.test/x", i), errNX)
	}
	l.note("not a url", errNX)
	if len(l.m) != 1 {
		t.Errorf("没登记的源不该被记下来, 表里有 %d 项", len(l.m))
	}
	// 默认端口写法不同也认得出
	l.note("http://a.test:80/p", nil)
	if a, _ := l.verdict("http://a.test"); !a {
		t.Error(":80 的写法应记到同一个源上")
	}
	// 没在记的槽: 一切照常、什么都不发生
	var s liveSlot
	if s.answered("http://a.test") {
		t.Error("空槽不该说任何源应答过")
	}
}

// 去掉死主机: 个数对、顺序不变; 没在记时原样返回。
func TestDropUnreachableOriginsKeepsTheOrder(t *testing.T) {
	c := New(config.Default(), nil)
	origins := []string{"http://a.test", "http://b.test", "http://c.test", "http://d.test", "http://e.test"}
	if got, n := c.dropUnreachableOrigins(append([]string(nil), origins...)); n != 0 || !reflect.DeepEqual(got, origins) {
		t.Fatalf("没在记时应原样返回, 实际 %v (去掉 %d)", got, n)
	}
	l := newTestLiveness(origins...)
	l.note("http://b.test/x", errNX)      // 死
	l.note("http://c.test/x", nil)        // 活
	l.note("http://d.test/x", errTimeout) // 没线索
	l.note("http://e.test/x", errRefused) // 死
	l.note("http://e.test/y", nil)        // 但后来又应答了 -> 活
	c.wkLive.p.Store(l)
	got, n := c.dropUnreachableOrigins(append([]string(nil), origins...))
	want := []string{"http://a.test", "http://c.test", "http://d.test", "http://e.test"}
	if n != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("只该去掉 b: 剩 %v (去掉 %d), 应为 %v (去掉 1)", got, n, want)
	}
}

// 登记: 没有已发现主机 (单目标扫描) 时什么都不做, Run 走的还是原来的路径; 有的话只登记这些源。
func TestTrackDiscoveredOriginsOnlyWhenThereAreOrigins(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, nil, nil)

	c := wktCrawler(t, wktRoots(apex), nil, nil)
	c.trackDiscoveredOrigins()
	if c.wkLive.p.Load() != nil {
		t.Error("单目标扫描不该开始记")
	}

	c = wktCrawler(t, wktRoots(apex), []string{apex.origin() + "/other", h.origin() + "/", h.origin() + "/p"}, nil)
	c.trackDiscoveredOrigins()
	l := c.wkLive.p.Load()
	if l == nil || len(l.m) != 1 {
		t.Fatalf("应只登记一个已发现主机 (目标自己不算), 实际 %+v", l)
	}
	if _, ok := l.m[originKey(h.origin())]; !ok {
		t.Errorf("登记的不是 %s: %v", h.origin(), l.m)
	}
}

// 第 0 层里已证明连不上的主机不读; 账目和日志要交代 (不能悄悄少读)。
func TestSeedDiscoveredSkipsHostsProvenUnreachable(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	dead := wktHostSite(t, func(o string) string { return "Disallow: /dead-dir/\n" }, nil)
	live := wktHostSite(t, func(o string) string { return "Disallow: /live-dir/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(dead, live), nil)
	var logged []string
	c.Log = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	l := newTestLiveness(dead.origin(), live.origin())
	l.note(dead.origin()+"/", errNX)
	l.note(live.origin()+"/", nil)
	c.wkLive.p.Store(l)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seeds := c.seedDiscovered(ctx, nil)

	if !wktHas(seeds, live.origin()+"/live-dir/") || wktHas(seeds, dead.origin()+"/dead-dir/") {
		t.Errorf("应只采纳存活主机的入口, 实际 %v", seeds)
	}
	if n := len(dead.requests()); n != 0 {
		t.Errorf("已证明连不上的主机不该收到任何请求, 实际 %v", dead.requests())
	}
	st := c.WellKnownStats()
	if st.HostUnreachable != 1 || st.Hosts != 1 {
		t.Errorf("账目应是 1 个连不上、读了 1 个: %+v", st)
	}
	found := false
	for _, s := range logged {
		if strings.Contains(s, "1 hosts") && strings.Contains(s, "not reading") {
			found = true
		}
	}
	if !found {
		t.Errorf("跳过死主机要有日志交代: %q", logged)
	}
}

// 全都连不上时读取整个跳过, 但账目照样记下有几个: 不能让"什么都没读"看起来像"没有已发现主机"。
func TestSeedDiscoveredAllUnreachableStillReportsThem(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	d1, d2 := wktHostSite(t, nil, nil), wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(d1, d2), nil)
	l := newTestLiveness(d1.origin(), d2.origin())
	l.note(d1.origin()+"/", errRefused)
	l.note(d2.origin()+"/", errNX)
	c.wkLive.p.Store(l)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if seeds := c.seedDiscovered(ctx, nil); len(seeds) != 0 {
		t.Errorf("没有可读的主机, 入口应为空: %v", seeds)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != 2 {
		t.Errorf("应记下 2 个连不上的主机: %+v", st)
	}
}

// 没有任何应答记录的主机: robots.txt 一得到 NXDOMAIN 就不再试 sitemap (名字都不存在, 一个 Do 就够);
// 应答过的主机上出现的 NXDOMAIN 是假的, 后面的请求照样再试。
//
// 这是第二道保险, 给第 0 层里没有抓过的主机 (种子被作用域 / 破坏性闸门挡掉、页数上限没轮到) 用。
func TestNoSuchHostStopsTheSitemapProbeOnlyWithoutEvidenceOfLife(t *testing.T) {
	const origin = "http://dead1.test:9"
	run := func(t *testing.T, answered bool) (attempts int64) {
		wkStartFakeDNS(t)
		apex := wktHostSite(t, nil, nil)
		c := wktCrawler(t, wktRoots(apex), []string{origin + "/"}, func(cfg *config.Config, _ *Crawler) {
			cfg.Retries = 2
			cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		})
		if answered {
			l := newTestLiveness(origin)
			l.note(origin+"/", nil)
			c.wkLive.p.Store(l)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		before := c.cli.Sent()
		c.seedDiscovered(ctx, nil)
		return c.cli.Sent() - before
	}
	// 没有线索: robots.txt 一个 Do (三次尝试), 随后不再试 sitemap.xml
	if got := run(t, false); got != 3 {
		t.Errorf("没有应答记录的死域名应只花一个 Do (3 次尝试), 实际 %d 次", got)
	}
	// 应答过: robots.txt 与 sitemap.xml 各一个 Do (各三次尝试)
	if got := run(t, true); got != 6 {
		t.Errorf("应答过的主机上的 NXDOMAIN 不能当真: robots.txt 与 sitemap.xml 都该试 (6 次尝试), 实际 %d 次", got)
	}
}

// 拨号被拒不是"域名不存在": robots.txt 连不上不等于 sitemap 不存在, 这一道只认 NXDOMAIN。
func TestConnectionRefusedDoesNotStopTheSitemapProbe(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	closed := wktHostSite(t, nil, nil)
	closedURL := closed.origin() + "/"
	closed.srv.Close()
	c := wktCrawler(t, wktRoots(apex), []string{closedURL}, nil) // Retries = 0: 一个 Do 一次尝试
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	before := c.cli.Sent()
	c.seedDiscovered(ctx, nil)
	if got := c.cli.Sent() - before; got != 2 {
		t.Errorf("拨号被拒时 robots.txt 与 sitemap.xml 都该试 (各一次尝试), 实际 %d 次", got)
	}
}

// 读取阶段的整体时限钉死在 10 秒。
//
// 变异: 把它改回 30 秒 (或者整个去掉)。别的测试为了不真等, 都把这个变量临时改小再测"时限生效",
// 没有一个盯着它的缺省值 —— 改回去了也没人发现。10 秒的来历: 存活主机一两百毫秒就答完,
// 时限只兜个别把 robots.txt 挂着不回的主机, 而它现在不再挡在第一个目标请求前面, 只挡第 1 层的开始;
// 单个请求超时是 15 秒, 几十个主机排队挂起就是几分钟。要改得有意识地连测试一起改。
func TestDiscoveredPhaseTimeoutIsPinned(t *testing.T) {
	if discoveredPhaseTimeout != 10*time.Second {
		t.Errorf("discoveredPhaseTimeout 应为 10s, 实际 %v", discoveredPhaseTimeout)
	}
}

// 记死活只在第 0 层里: Run 抓完第 0 层就把槽清空, 之后的每个抓取都不再多做一次解析和加锁。
func TestTrackingEndsAfterTheFirstLevel(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /d/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if c.wkLive.p.Load() != nil {
		t.Error("第 0 层抓完之后不该还在记已发现主机的抓取结果")
	}
}

// 第 0 层什么都没有 (没有起始地址、没有已发现主机的入口、没有途中到达的种子) 时, ran 为假,
// Run 据此像老代码一样收工, 不把深度多记一层。
func TestFirstLevelReportsNothingToCrawl(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if next, ran := c.crawlFirstLevel(ctx, nil, nil); ran || len(next) != 0 {
		t.Errorf("什么都没有时应返回 (空, 假), 实际 %v, %v", next, ran)
	}
}

// 真实的拨号被拒 (服务器已关) 也要认得出来: 错误链的形状因系统而异 (Windows 上是 connectex),
// 合成的错误只能证明判定函数本身, 真走一遍网络才知道 fetchOne 记下的结果对不对。
func TestRefusedSeedHostIsNotReadByTheDiscoveredPhase(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	closed := wktHostSite(t, nil, nil)
	closedURL := closed.origin() + "/"
	closed.srv.Close()
	c := wktCrawler(t, wktRoots(apex), []string{closedURL}, nil) // Retries = 0: 一个 Do 一次尝试

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != 1 || st.Hosts != 0 {
		t.Errorf("被拒的种子主机应记为连不上、不读: %+v", st)
	}
	// 目标源 robots.txt + sitemap.xml + sitemap_index.xml (3) + 目标首页 (1) + 被拒的种子 (1) = 5 次尝试;
	// 再去读被拒主机的 robots.txt 和 sitemap.xml 就是 7。
	if got := c.cli.Sent(); got != 5 {
		t.Errorf("客户端尝试数应为 5, 实际 %d", got)
	}
}
