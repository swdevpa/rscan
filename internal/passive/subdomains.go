package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DefaultSubdomainSources 返回默认的子域来源。全部免费且无需 API key。
//
// 子域发现能大幅扩大资产面。实测一个金融站点, 证书透明度里查出了
// 预发布环境和内部接口域名 —— 这类资产往往防护更弱, 也更少被人扫过。
func DefaultSubdomainSources() []Source {
	return []Source{
		crtsh{},
		certSpotter{},
		hackerTarget{},
	}
}

// ---------- 证书透明度: crt.sh ----------

type crtsh struct{}

func (crtsh) Name() string { return "crt.sh" }

func (crtsh) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	var recs []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal([]byte(body), &recs); err != nil {
		return nil, err
	}

	var out []string
	for _, r := range recs {
		// name_value 一条记录里可能含多个域名, 以换行分隔
		for _, n := range strings.Split(r.NameValue, "\n") {
			if h := cleanHost(n, domain); h != "" {
				out = append(out, h)
			}
		}
		if h := cleanHost(r.CommonName, domain); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

// ---------- 证书透明度: CertSpotter ----------

type certSpotter struct{}

func (certSpotter) Name() string { return "CertSpotter" }

func (certSpotter) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	var recs []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal([]byte(body), &recs); err != nil {
		return nil, err
	}

	var out []string
	for _, r := range recs {
		for _, n := range r.DNSNames {
			if h := cleanHost(n, domain); h != "" {
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// ---------- 被动 DNS: HackerTarget ----------

type hackerTarget struct{}

func (hackerTarget) Name() string { return "HackerTarget" }

func (hackerTarget) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	// 免费额度用尽时返回的是一句提示而不是数据
	if strings.Contains(body, "API count exceeded") || strings.Contains(body, "error") {
		return nil, fmt.Errorf("free quota used up")
	}

	var out []string
	for _, line := range strings.Split(body, "\n") {
		host := line
		if i := strings.IndexByte(line, ','); i > 0 {
			host = line[:i]
		}
		if h := cleanHost(host, domain); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

// cleanHost 规整并校验一个主机名, 只保留属于目标域的。
//
// 通配证书里的 *.example.com 要去掉星号; 证书上还常带着完全无关的域名
// (同一张证书覆盖多个站点), 那些必须丢掉, 否则扫描会打到别人的资产上。
func cleanHost(h, domain string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	// 主机名里出现空白、斜杠、反斜杠或 @ 都说明这不是一个干净的域名
	if h == "" || strings.ContainsAny(h, " \t/@") || strings.ContainsRune(h, 0x5c) {
		return ""
	}
	if !sameSite(h, domain) {
		return ""
	}
	return h
}
