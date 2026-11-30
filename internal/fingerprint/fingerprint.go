// Package fingerprint 从响应特征识别目标使用的技术, 并给出该技术已知会暴露的入口。
//
// 这和盲目爆破路径是两回事。有些主机根本没有可爬的内容: 根路径返回一个 JSON 错误,
// 没有任何链接、表单或脚本, 爬虫走到这里就断了。但那段错误响应本身就是证据 ——
// 它是某个产品的标准输出格式。认出产品之后, 去看它已知会暴露哪些端点,
// 是有依据的推断, 不是穷举。
//
// 判据是产品文档和公开资料里写明的路径, 每个产品只有十来条, 而不是几万条字典。
package fingerprint

import (
	"net/http"
	"regexp"
	"strings"
)

// Entry 是一个已知入口: 路径加上该路径常见的参数。
type Entry struct {
	Path   string
	Params []string
}

// Signature 是识别某个产品的一条证据。
type Signature struct {
	Tech string
	// Header 非空时按响应头匹配。
	Header   string
	HeaderRe *regexp.Regexp
	// BodyRe 非空时按响应正文匹配。
	BodyRe *regexp.Regexp
	// Cookie 非空时按 Set-Cookie 里的名字匹配。
	Cookie string
	// Why 说明这条证据是什么, 会打印给使用者看。
	Why string
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// signatures 是识别规则。
//
// 每条规则都要足够特异。用 "nginx" 这种到处都有的特征去推断入口毫无意义,
// 只会凭空造出一堆不存在的路径, 反而把请求预算浪费掉。
var signatures = []Signature{
	{
		Tech:   "WSO2",
		BodyRe: mustRe(`"fault"\s*:\s*\{\s*"code"|<am:fault|wso2carbon|WSO2 Carbon`),
		Why:    "response body is the standard WSO2 fault structure",
	},
	{Tech: "WSO2", Header: "Server", HeaderRe: mustRe(`(?i)wso2`), Why: "Server header says WSO2"},

	{
		Tech:   "SpringBoot",
		BodyRe: mustRe(`Whitelabel Error Page|"timestamp"\s*:\s*"[^"]+","status"\s*:\s*\d+,"error"`),
		Why:    "response body is the Spring Boot default error page or error JSON",
	},
	{Tech: "Tomcat", Header: "Server", HeaderRe: mustRe(`(?i)apache-coyote|tomcat`), Why: "Server header says Tomcat"},
	{Tech: "Tomcat", BodyRe: mustRe(`Apache Tomcat/\d|<h3>Apache Tomcat`), Why: "error page has the Tomcat default style"},

	{Tech: "WordPress", BodyRe: mustRe(`/wp-content/|/wp-includes/|wp-json`), Why: "page references wp-content or wp-json"},
	{Tech: "Drupal", Header: "X-Generator", HeaderRe: mustRe(`(?i)drupal`), Why: "X-Generator header says Drupal"},
	{Tech: "Drupal", BodyRe: mustRe(`Drupal\.settings|/sites/default/files/|drupal-data-`), Why: "page has Drupal-specific markers"},

	{Tech: "Jenkins", Header: "X-Jenkins", HeaderRe: mustRe(`.`), Why: "X-Jenkins header present"},
	{Tech: "Keycloak", BodyRe: mustRe(`kc-form|/auth/realms/|keycloak\.js`), Why: "page has Keycloak-specific markers"},
	{Tech: "Liferay", Header: "Liferay-Portal", HeaderRe: mustRe(`.`), Why: "Liferay-Portal header present"},
	{Tech: "Grafana", BodyRe: mustRe(`grafana-app|grafanaBootData`), Why: "page has Grafana boot data"},

	{Tech: "ASPNET", Header: "X-AspNet-Version", HeaderRe: mustRe(`.`), Why: "X-AspNet-Version header present"},
	{Tech: "ASPNET", Header: "X-Powered-By", HeaderRe: mustRe(`(?i)asp\.net`), Why: "X-Powered-By header says ASP.NET"},
	{Tech: "ASPNET", Cookie: "ASP.NET_SessionId", Why: "ASP.NET session cookie present"},

	{Tech: "Django", Cookie: "csrftoken", Why: "Django csrftoken cookie present"},
	{Tech: "Django", BodyRe: mustRe(`csrfmiddlewaretoken|DisallowedHost`), Why: "page has Django-specific markers"},
	{Tech: "Rails", Header: "X-Runtime", HeaderRe: mustRe(`.`), Why: "X-Runtime header present"},
	{Tech: "Rails", BodyRe: mustRe(`csrf-param|authenticity_token`), Why: "page has Rails CSRF markers"},

	{Tech: "Struts", BodyRe: mustRe(`struts|\.action["'\s>]`), Why: "page references Struts action URLs"},
	{Tech: "Joomla", BodyRe: mustRe(`/media/jui/|Joomla!`), Why: "page has Joomla-specific markers"},
}

// Detect 从一个响应里识别技术, 返回技术名与判定依据。
func Detect(headers http.Header, body string) map[string]string {
	out := map[string]string{}
	// 正文只看前面一段。特征都在头部区域, 全文扫描既慢又容易误命中。
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}

	for _, sig := range signatures {
		if _, done := out[sig.Tech]; done {
			continue
		}
		switch {
		case sig.Header != "" && sig.HeaderRe != nil:
			if v := headers.Get(sig.Header); v != "" && sig.HeaderRe.MatchString(v) {
				out[sig.Tech] = sig.Why
			}
		case sig.Cookie != "":
			for _, c := range headers.Values("Set-Cookie") {
				if strings.HasPrefix(c, sig.Cookie+"=") {
					out[sig.Tech] = sig.Why
					break
				}
			}
		case sig.BodyRe != nil:
			if sig.BodyRe.MatchString(body) {
				out[sig.Tech] = sig.Why
			}
		}
	}
	return out
}
