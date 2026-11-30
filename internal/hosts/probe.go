// Package hosts 探测一批主机名的存活情况, 为通配符扫描筛出真正值得扫的目标。
//
// 子域发现能一次交出成百上千个名字, 但其中能用的往往只有一小部分:
// 有的根本不解析, 有的指向内网地址从外面够不着, 更多的是几十个域名
// 共用同一个停放页或者一起跳到 www。不筛就直接开扫, 预算会全花在
// 重复和无效的目标上, 真正有内容的那几个反而轮不到。
package hosts

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/block"
)

// Host 是一个主机的探测结果。
type Host struct {
	Name    string // 主机名
	BaseURL string // 可用的基地址, https 优先
	Status  int
	Title   string
	Server  string
	Size    int
	IP      string
	Alive   bool
	Reason  string // 不可用时说明原因
	Private bool   // 解析到内网地址
	Blocked bool   // 被防护设备拦下
	// Fingerprint 用来归并内容相同的主机。
	Fingerprint string
	// SameAs 非空时表示这台主机与该主机内容一致, 已被归并。
	SameAs string
}

// Prober 并发探测主机存活。
type Prober struct {
	Timeout     time.Duration
	Concurrency int
	UserAgent   string
	Headers     map[string]string
	// AllowPrivate 为真时, 解析到内网地址的主机也照常探测。
	// 在企业内网里扫描时需要打开。
	AllowPrivate bool
	Log          func(format string, args ...any)
}

const maxProbeBody = 256 << 10

// New 构造探测器。
func New() *Prober {
	return &Prober{
		Timeout:     12 * time.Second,
		Concurrency: 20,
		Log:         func(string, ...any) {},
	}
}

// Probe 并发探测一批主机名。
func (p *Prober) Probe(ctx context.Context, names []string) []Host {
	conc := p.Concurrency
	if conc < 1 {
		conc = 1
	}
	client := p.newClient()

	out := make([]Host, len(names))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var done int64
	var mu sync.Mutex

	for i, name := range names {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, host string) {
			defer wg.Done()
			defer func() { <-sem }()

			h := p.probeOne(ctx, client, host)
			out[idx] = h

			mu.Lock()
			done++
			n := done
			mu.Unlock()
			if n%25 == 0 {
				p.Log("  probed %d/%d", n, len(names))
			}
		}(i, name)
	}
	wg.Wait()

	return dedupeByContent(out)
}

func (p *Prober) newClient() *http.Client {
	return &http.Client{
		Timeout: p.Timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 6 * time.Second}).DialContext,
			TLSHandshakeTimeout: 6 * time.Second,
			// 子域常用自签或过期证书, 探测阶段不因此放弃
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 2,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// probeOne 探测单个主机: 先看能不能解析, 再试 https 和 http。
func (p *Prober) probeOne(ctx context.Context, client *http.Client, name string) Host {
	h := Host{Name: name}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil || len(ips) == 0 {
		h.Reason = "domain does not resolve"
		return h
	}
	h.IP = ips[0].IP.String()
	h.Private = isPrivate(ips[0].IP)
	if h.Private && !p.AllowPrivate {
		// 内网地址从外部网络够不着。扫描器在公网侧跑时, 对它发请求
		// 只会一路超时, 白白消耗时间。
		h.Reason = fmt.Sprintf("resolves to private address %s", h.IP)
		return h
	}

	for _, scheme := range []string{"https", "http"} {
		if ctx.Err() != nil {
			break
		}
		base := scheme + "://" + name + "/"
		st, title, server, size, body, err := p.fetch(ctx, client, base)
		if err != nil {
			h.Reason = shortErr(err)
			continue
		}
		h.BaseURL = base
		h.Status, h.Title, h.Server, h.Size = st, title, server, size
		h.Alive = true
		h.Reason = ""
		if block.LooksHTTP(st, body) {
			h.Blocked = true
			h.Reason = "blocked by WAF"
		}
		h.Fingerprint = fingerprint(st, title, server, size)
		return h
	}
	return h
}

func (p *Prober) fetch(ctx context.Context, client *http.Client, base string) (int, string, string, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return 0, "", "", 0, "", err
	}
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	body := string(b)
	return resp.StatusCode, block.ExtractTitle(body), resp.Header.Get("Server"), len(b), body, nil
}

// fingerprint 生成用于归并的内容指纹。
//
// 体积取百字节粒度: 同一个停放页在不同主机上往往只差几个字节
// (域名回显、时间戳), 精确比对会把它们当成不同内容。
func fingerprint(status int, title, server string, size int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%d", status, title, server, size/100)))
	return hex.EncodeToString(sum[:8])
}

// dedupeByContent 把内容一致的主机归并, 只保留一个代表。
//
// 几十个子域共用一个停放页、或者一起跳到 www, 是很常见的情况。
// 每个都完整扫一遍纯属浪费 —— 它们背后是同一套代码。
func dedupeByContent(in []Host) []Host {
	rep := map[string]string{}
	// 按名字排序后再定代表, 保证同一批输入每次得到相同结果
	idx := make([]int, len(in))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return in[idx[a]].Name < in[idx[b]].Name })

	for _, i := range idx {
		h := &in[i]
		if !h.Alive || h.Fingerprint == "" {
			continue
		}
		if first, ok := rep[h.Fingerprint]; ok && first != h.Name {
			h.SameAs = first
			continue
		}
		rep[h.Fingerprint] = h.Name
	}
	return in
}

// Scannable 从探测结果里挑出值得扫描的主机。
func Scannable(in []Host) []Host {
	var out []Host
	for _, h := range in {
		if h.Alive && h.SameAs == "" && !h.Blocked {
			out = append(out, h)
		}
	}
	return out
}

// Summary 统计探测结果, 用于向使用者交代。
func Summary(in []Host) (alive, dup, dead, private, blocked int) {
	for _, h := range in {
		switch {
		case h.Private:
			private++
		case !h.Alive:
			dead++
		case h.Blocked:
			blocked++
		case h.SameAs != "":
			dup++
		default:
			alive++
		}
	}
	return
}

func isPrivate(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || ip.IsLinkLocalMulticast()
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "connection timed out"
	case strings.Contains(s, "refused"):
		return "connection refused"
	case strings.Contains(s, "no such host"):
		return "domain does not resolve"
	case strings.Contains(s, "certificate"):
		return "certificate error"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
