package crawler

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 主机名带 drop/exit/remove/delete/purge 的目标 (dropzone.example.com): 起始地址不该因为主机名
// 就被当成破坏性链接跳过 —— 那会让整轮扫描一个页面也抓不到。
//
// 用一个已经取消的 context 跑 Run: 只走"起始地址准入"这一段, 不发任何请求。
func TestRunAdmitsStartURLWhoseHostContainsKeyword(t *testing.T) {
	for _, target := range []string{
		"https://www.dropzone.example.com/",
		"https://exit.example.org/",
		"http://purgecss.com:8080/docs",
	} {
		cfg := config.Default()
		cfg.Targets = []string{target}
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		c := New(cfg, httpx.New(cfg))
		var sink c2LogSink
		c.Log = sink.log
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = c.Run(ctx)

		if n := sink.count("fed URLs skipped"); n != 0 {
			t.Errorf("%s: 起始地址被当成越界/破坏性跳过了: %v", target, sink.lines)
		}
		if !c.seenURL[normalizeURL(target)] {
			t.Errorf("%s: 起始地址没有进入抓取队列", target)
		}
	}

	// 对照: 路径上真有破坏性关键字的起始地址照旧被跳过。
	for _, target := range []string{
		"https://www.dropzone.example.com/logout",
		"https://www.dropzone.example.com/account/delete",
	} {
		cfg := config.Default()
		cfg.Targets = []string{target}
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		c := New(cfg, httpx.New(cfg))
		var sink c2LogSink
		c.Log = sink.log
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = c.Run(ctx)
		if sink.count("fed URLs skipped") != 1 || c.seenURL[normalizeURL(target)] {
			t.Errorf("%s: 路径上有破坏性关键字, 必须被跳过: %v", target, sink.lines)
		}
	}
}

// 抓取链路上所有的破坏性闸门, 对这类主机同样只看路径和查询串。
func TestCrawlerGatesIgnoreKeywordInHost(t *testing.T) {
	c := c2NewCrawler(t, "https://www.dropzone.example.com/")

	// 种子准入
	got := c.admitSeeds([]string{
		"https://www.dropzone.example.com/home",
		"https://www.dropzone.example.com/logout",
		"https://www.dropzone.example.com/x?action=delete",
		"https://www.dropzone.example.com/search?q=1",
	})
	if strings.Join(got, ",") != "https://www.dropzone.example.com/home,https://www.dropzone.example.com/search?q=1" {
		t.Errorf("admitSeeds = %v", got)
	}

	// 链接过滤
	next := c.collect([]string{
		"https://www.dropzone.example.com/about",
		"https://www.dropzone.example.com/account/delete",
		"https://www.dropzone.example.com/help?redirect=/logout",
	})
	if len(next) != 1 || next[0] != "https://www.dropzone.example.com/about" {
		t.Errorf("collect = %v", next)
	}

	// 注入点登记
	c.pointsFromURL("https://www.dropzone.example.com/find?q=1")
	if len(c.Points()) == 0 {
		t.Error("dropzone.example.com 上的带参数地址应当登记注入点")
	}
	before := len(c.Points())
	c.pointsFromURL("https://www.dropzone.example.com/find2?action=drop")
	if len(c.Points()) != before {
		t.Error("查询串里有 drop 的地址不该登记注入点")
	}

	// 归档吸收
	_, st := c.AbsorbPassive([]string{
		"https://www.dropzone.example.com/a?x=1",
		"https://www.dropzone.example.com/b?x=1",
		"https://www.dropzone.example.com/delete?x=1",
		fmt.Sprintf("https://www.dropzone.example.com/%s", "logout"),
	})
	if st.Dangerous != 2 {
		t.Errorf("归档里只有 /delete 和 /logout 两条是破坏性的, 实际 %d 条", st.Dangerous)
	}
	if st.Distinct != 2 {
		t.Errorf("其余两条应当各成一个端点, 实际 %d", st.Distinct)
	}
}
