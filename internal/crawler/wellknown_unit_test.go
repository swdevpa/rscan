package crawler

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// 新增辅助函数的单元测试。走 seedWellKnown 的行为测试在 wellknown_test.go 里。

func TestGunzipSitemapByMagicBytes(t *testing.T) {
	plain := []byte(wktURLSet("http://a.example.com/x"))

	// 不是 gzip 的原样返回, 不动一个字节
	if got, ok := gunzipSitemap(plain); !ok || !bytes.Equal(got, plain) {
		t.Errorf("明文应原样返回, ok=%v", ok)
	}
	if got, ok := gunzipSitemap([]byte{0x1f}); !ok || len(got) != 1 {
		t.Errorf("只有一个字节不是 gzip, 应原样返回")
	}

	got, ok := gunzipSitemap(wktGz(string(plain)))
	if !ok || !bytes.Equal(got, plain) {
		t.Errorf("gzip 应解出原文, ok=%v got=%q", ok, got)
	}

	// 魔数对、内容是垃圾: 不能 panic, 不能把垃圾当明文
	if _, ok := gunzipSitemap([]byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef}); ok {
		t.Error("损坏的 gzip 应当返回 false")
	}
	// 合法的 gzip、内容为空
	if _, ok := gunzipSitemap(wktGz("")); ok {
		t.Error("解出来是空的应当返回 false")
	}
}

// 压缩炸弹: 一个几十 KB 的压缩包能撑成几十上百 MB (真实的炸弹是几个 GB)。
// 解压必须按字节数封顶, 而不是把它全解出来再说。
func TestGunzipSitemapBombIsCapped(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 96; i++ { // 96MB 的零
		zw.Write(chunk)
	}
	zw.Close()
	if buf.Len() > 1<<20 {
		t.Fatalf("测试前提: 压缩包应当很小, 实际 %d 字节", buf.Len())
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, ok := gunzipSitemap(buf.Bytes())
	runtime.ReadMemStats(&after)

	if !ok || len(got) != maxSitemapBytes {
		t.Errorf("解压结果应恰好封在 %d 字节, 实际 ok=%v len=%d", maxSitemapBytes, ok, len(got))
	}
	// 分配量是封顶的: 读 8MB 只会有 ReadAll 的几次扩容, 远小于 96MB
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Errorf("解压分配了 %d MB, 说明没有按上限截断", alloc>>20)
	}
}

// 压缩流被截断 (下载到 8MB 上限就断了) 时, 保留已解出的部分。
func TestGunzipSitemapTruncatedKeepsPartial(t *testing.T) {
	var locs []string
	for i := 0; i < 2000; i++ {
		locs = append(locs, fmt.Sprintf("http://a.example.com/p/%d", i))
	}
	full := wktGz(wktURLSet(locs...))
	cut := full[:len(full)*6/10]

	data, ok := gunzipSitemap(cut)
	if !ok || len(data) == 0 {
		t.Fatalf("截断的压缩流应解出前半段, ok=%v len=%d", ok, len(data))
	}
	doc := parseSitemap(data)
	if len(doc.locs) == 0 || len(doc.locs) >= 2000 {
		t.Fatalf("应读出一部分地址 (不是 0, 也不是全部), 实际 %d", len(doc.locs))
	}
	for i, l := range doc.locs {
		if want := fmt.Sprintf("http://a.example.com/p/%d", i); l != want {
			t.Fatalf("第 %d 条被截断处的残尾污染了: %q", i, l)
		}
	}
}

func TestSitemapRootName(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"urlset", `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`, "urlset"},
		{"sitemapindex", `<?xml version="1.0"?><sitemapindex xmlns="x">`, "sitemapindex"},
		{"BOM 加声明加样式表加注释", "\xef\xbb\xbf<?xml version=\"1.0\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"s.xsl\"?>\n<!-- generated <urlset> by x -->\n<sitemapindex>", "sitemapindex"},
		{"命名空间前缀", `<sm:sitemapindex xmlns:sm="x">`, "sitemapindex"},
		{"大写", `<URLSET>`, "urlset"},
		{"根元素后直接换行", "<urlset\nxmlns=\"x\">", "urlset"},
		{"自闭合", `<urlset/>`, "urlset"},
		{"订阅源", `<?xml version="1.0"?><rss version="2.0">`, "rss"},
		{"HTML 错误页", `<!DOCTYPE html><html><head>`, "html"},
		{"带内部子集的 DOCTYPE 放弃", `<!DOCTYPE urlset [<!ENTITY x "y">]><urlset>`, ""},
		{"注释没有结束", `<!-- <urlset>`, ""},
		{"声明没有结束", `<?xml version="1.0"`, ""},
		{"纯文本", "http://a.example.com/x\nhttp://a.example.com/y\n", ""},
		{"空", "", ""},
	} {
		if got := sitemapRootName([]byte(tc.in)); got != tc.want {
			t.Errorf("%s: sitemapRootName = %q, 期望 %q", tc.name, got, tc.want)
		}
	}
	// 只看开头一小段: 远处才出现的元素不该被当成根
	far := strings.Repeat("x", 20<<10) + "<urlset>"
	if got := sitemapRootName([]byte(far)); got != "" {
		t.Errorf("根元素不在开头一段里, 不该认出来, 实际 %q", got)
	}
}

func TestParseSitemap(t *testing.T) {
	idx := parseSitemap([]byte(wktIndex("http://a/x.xml", "http://a/y.php?t=1")))
	if !idx.index || len(idx.locs) != 2 {
		t.Errorf("索引应标记为 index 并读出 2 条, 实际 %+v", idx)
	}

	set := parseSitemap([]byte("<urlset><url><loc>\n  http://a/p1  \n</loc></url><url><loc>http://a/p2</loc></url></urlset>"))
	if set.index || !reflect.DeepEqual(set.locs, []string{"http://a/p1", "http://a/p2"}) {
		t.Errorf("urlset 应读出去掉空白的 2 条, 实际 %+v", set)
	}

	text := parseSitemap([]byte("\xef\xbb\xbfhttp://a/t1\r\nhttp://a/t2\nnot a url\n   https://a/t3?q=1   \n"))
	if text.index || !reflect.DeepEqual(text.locs, []string{"http://a/t1", "http://a/t2", "https://a/t3?q=1"}) {
		t.Errorf("文本 sitemap 读出的地址不对: %+v", text)
	}

	// 订阅源、HTML 不是 sitemap 也不是文本: 沿用 <loc> 正则, 没有就是没有
	for _, in := range []string{`<rss><channel><item><link>http://a/x</link></item></channel></rss>`, `<html><a href="http://a/x">x</a></html>`} {
		if d := parseSitemap([]byte(in)); len(d.locs) != 0 || d.index {
			t.Errorf("%q 不该读出地址: %+v", in, d)
		}
	}

	// 单个文件最多读 3000 条 (老上限)
	var b strings.Builder
	b.WriteString("<urlset>")
	for i := 0; i < 3500; i++ {
		fmt.Fprintf(&b, "<url><loc>http://a/%d</loc></url>", i)
	}
	b.WriteString("</urlset>")
	if d := parseSitemap([]byte(b.String())); len(d.locs) != 3000 {
		t.Errorf("单个文件应最多读 3000 条, 实际 %d", len(d.locs))
	}
}

func TestPickRoundRobin(t *testing.T) {
	key := func(s string) string { return s[:1] } // 首字母分组
	urls := []string{"a1", "a2", "a3", "b1", "c1", "c2"}

	// 不超过上限: 原样返回, 顺序不变
	if got := pickRoundRobin(urls, 6, key); !reflect.DeepEqual(got, urls) {
		t.Errorf("不超上限应原样返回, 实际 %v", got)
	}
	if got := pickRoundRobin(urls, 100, key); !reflect.DeepEqual(got, urls) {
		t.Errorf("不超上限应原样返回, 实际 %v", got)
	}
	// 超过上限: 每组轮流取一个, 组按首次出现排, 组内按文档顺序
	if got, want := pickRoundRobin(urls, 5, key), []string{"a1", "b1", "c1", "a2", "c2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("轮转结果 %v, 期望 %v", got, want)
	}
	if got, want := pickRoundRobin(urls, 3, key), []string{"a1", "b1", "c1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("轮转结果 %v, 期望 %v", got, want)
	}
	if got := pickRoundRobin(urls, 0, key); got != nil {
		t.Errorf("上限为 0 应返回 nil, 实际 %v", got)
	}
}

// 组数不超过上限时, 没有任何一个组会被整个丢掉。这是"不饿死"的核心保证。
func TestPickRoundRobinNeverDropsAGroup(t *testing.T) {
	var urls []string
	for i := 0; i < 400; i++ {
		urls = append(urls, fmt.Sprintf("big-%d", i))
	}
	for g := 0; g < 99; g++ {
		urls = append(urls, fmt.Sprintf("small%02d-0", g), fmt.Sprintf("small%02d-1", g))
	}
	key := func(s string) string { return strings.SplitN(s, "-", 2)[0] }
	// 一个 400 个成员的大组 + 99 个各 2 个成员的小组。上限 200 恰好够每组取两轮
	got := pickRoundRobin(urls, 200, key)
	if len(got) != 200 {
		t.Fatalf("应恰好挑 200 个, 实际 %d", len(got))
	}
	groups := map[string]int{}
	seen := map[string]bool{}
	for _, u := range got {
		groups[key(u)]++
		if seen[u] {
			t.Fatalf("重复挑了 %s", u)
		}
		seen[u] = true
	}
	if len(groups) != 100 {
		t.Errorf("100 个组一个都不该少, 实际 %d 个", len(groups))
	}
	for g := 0; g < 99; g++ {
		if groups[fmt.Sprintf("small%02d", g)] != 2 {
			t.Errorf("小组 %02d 的两个成员都应保留 (总共才 2 个), 实际 %d", g, groups[fmt.Sprintf("small%02d", g)])
		}
	}
}

func TestShapeKey(t *testing.T) {
	same := [][2]string{
		{"http://h/blog/post-1000", "http://h/blog/post-1007"},
		{"http://h/p/123?a=1&b=2", "http://h/p/456?b=9&a=8"},
		{"http://h/a/b/c/d", "http://h/a/b/x/y"}, // 只看前两段
		{"http://h/item/12345", "http://h/item/9999999"},
		{"http://h/x/a3f9c1e07b", "http://h/x/00ff00ff00"}, // 十六进制串
		{"http://H/Blog/Post-1", "http://h/blog/post-1"},
		{"http://h/news/2023-05-12-title", "http://h/news/2024-01-02-title"},
	}
	for _, p := range same {
		if a, b := shapeKey(p[0]), shapeKey(p[1]); a != b {
			t.Errorf("应同形状:\n %s -> %s\n %s -> %s", p[0], a, p[1], b)
		}
	}
	diff := [][2]string{
		{"http://h/search", "http://h/account"},
		{"http://h/x.php", "http://h/x.html"},
		{"http://h/s?q=1", "http://h/s?q=1&page=2"},
		{"http://h/s", "http://h/s?q=1"},
		{"http://a/x", "http://b/x"},
		{"http://h/api/v1/a", "http://h/api/v2/a"}, // 单个数字不折叠: 版本不同
		{"http://h/blog/post-1", "http://h/blog/tag-1"},
		{"http://h/about-us", "http://h/pricing"}, // 根目录单页各自一个形状
		{"http://h/", "http://h/about-us"},
	}
	for _, p := range diff {
		if a, b := shapeKey(p[0]), shapeKey(p[1]); a == b {
			t.Errorf("应不同形状: %s 与 %s 都是 %s", p[0], p[1], a)
		}
	}
}

func TestFoldShapeSegment(t *testing.T) {
	for in, want := range map[string]string{
		"12345":                                "{id}",
		"deadbeefcafe":                         "{id}",
		"123e4567-e89b-12d3-a456-426614174000": "{id}",
		"Ab3dEf9GhIjK":                         "{id}",
		"post-1000":                            "post-#",
		"2023-05-12-title":                     "#-#-#-title",
		"v2":                                   "v2",
		"page-7":                               "page-7",
		"About-Us":                             "about-us",
		"":                                     "",
	} {
		if got := foldShapeSegment(in); got != want {
			t.Errorf("foldShapeSegment(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 第一段路径归组: 已发现主机只采纳十几个入口, 要分散在不同的顶层目录上。
func TestFirstSegmentKey(t *testing.T) {
	if firstSegmentKey("http://h/blog/a") != firstSegmentKey("http://h/blog/b/c?q=1") {
		t.Error("同一个顶层目录应同组")
	}
	if firstSegmentKey("http://h/blog/a") == firstSegmentKey("http://h/shop/a") {
		t.Error("不同顶层目录应不同组")
	}
	if firstSegmentKey("http://a/blog") == firstSegmentKey("http://b/blog") {
		t.Error("不同主机应不同组")
	}
	if firstSegmentKey("http://h/") != firstSegmentKey("http://h/?p=1") {
		t.Error("根路径应同组")
	}
	if firstSegmentKey("http://h/123/x") != firstSegmentKey("http://h/456/y") {
		t.Error("纯数字的顶层段应折叠成同一组")
	}
}

// 读取账目: 超过采纳上限、候选池撑满、索引子文件没读完, 都要如实记下来。
func TestWellKnownStatsCountOverflowHonestly(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/big-a.xml\nSitemap: %s/big-b.xml\nSitemap: %s/idx.xml\n", o, o, o)
		case "/big-a.xml":
			var locs []string
			for i := 0; i < 3000; i++ {
				locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, 1000+i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		case "/big-b.xml":
			locs := []string{o + "/search", o + "/account/orders", o + "/tools/convert", o + "/support/tickets", o + "/api/v1/status"}
			for i := 0; i < 2995; i++ {
				locs = append(locs, fmt.Sprintf("%s/news/item-%d", o, 1000+i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		case "/idx.xml":
			var locs []string
			for i := 0; i < 30; i++ {
				locs = append(locs, fmt.Sprintf("%s/child%02d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	var logs []string
	c.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	seeds := wktSeeds(t, c)

	st := c.WellKnownStats()
	if st.Candidates != maxWellKnownPool || st.PoolDropped != 6000-maxWellKnownPool {
		// 6000 条有效候选, 池子 4000, 丢 2000
		t.Errorf("候选 %d 应为 %d, 池满后丢弃 %d 应为 %d", st.Candidates, maxWellKnownPool, st.PoolDropped, 6000-maxWellKnownPool)
	}
	if st.Adopted != maxWellKnownURLs || len(seeds) != maxWellKnownURLs {
		t.Errorf("采纳数应为 %d, 实际 %d (入口 %d)", maxWellKnownURLs, st.Adopted, len(seeds))
	}
	// 12 个名额: 3 个声明的 + 9 个子文件; idx.xml 有 30 个子文件, 只读 9 个, 21 个没读
	if st.UnreadSitemaps != 21 {
		t.Errorf("索引里 30 个子文件读了 9 个, 应记 21 个没读, 实际 %d", st.UnreadSitemaps)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "above the limit 500") || !strings.Contains(joined, "over the read limit") {
		t.Errorf("被截掉的部分应当有日志说明:\n%s", joined)
	}
}

// 轮转挑选的"组"覆盖面永远不低于文档顺序的前 max 条: 后者碰到的每一个"组"前者都碰得到。
//
// 只保证"组" (shapeKey 归的组) 的覆盖, 不保证别的口径: 引擎按端点签名去重之后的不同签名个数,
// 复核实测过在个别窗口里比文档顺序更低 (组的粒度比签名粗, 同一组里的成员可能是不同签名)。
// 所以这里和别处的注释都不说"签名数不低于"。
//
// 组覆盖的证明很短 —— 文档顺序前 max 条里出现的组, 它们在"按首次出现排的组序"里
// 必然排在前 max 位, 而第一轮轮转恰好每组取一个、取满 max 个为止。
// 这里用一批随机生成的形状分布把它当性质测一遍。
func TestPickRoundRobinCoversEveryGroupThatDocumentOrderCovers(t *testing.T) {
	rng := rand.New(rand.NewSource(20260930))
	for round := 0; round < 200; round++ {
		nGroups := 1 + rng.Intn(900)
		n := 500 + rng.Intn(3500)
		var urls []string
		seen := map[string]bool{}
		for len(urls) < n {
			// 幂律: 少数大组 + 大量小组
			g := int(float64(nGroups) * rng.Float64() * rng.Float64() * rng.Float64())
			u := fmt.Sprintf("http://h/g%d/item-%d", g, len(urls))
			if !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
		docOrder := map[string]bool{}
		for _, u := range urls[:500] {
			docOrder[shapeKey(u)] = true
		}
		picked := pickRoundRobin(urls, 500, shapeKey)
		if len(picked) != 500 {
			t.Fatalf("第 %d 组数据: 应挑 500 个, 实际 %d", round, len(picked))
		}
		got := map[string]bool{}
		for _, u := range picked {
			got[shapeKey(u)] = true
		}
		for k := range docOrder {
			if !got[k] {
				t.Fatalf("第 %d 组数据: 文档顺序前 500 条覆盖的形状 %q 被轮转挑选丢掉了", round, k)
			}
		}
		if len(got) < len(docOrder) {
			t.Fatalf("第 %d 组数据: 覆盖的形状数 %d 少于文档顺序的 %d", round, len(got), len(docOrder))
		}
	}
}
