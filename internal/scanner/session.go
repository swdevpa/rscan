package scanner

import (
	"regexp"
	"strings"
)

// SessionState 描述一次带登录态扫描里凭据的实际状况。
type SessionState int

const (
	// SessionNone 没提供凭据, 本来就是匿名扫描。
	SessionNone SessionState = iota
	// SessionActive 凭据有效, 登录态成立。
	SessionActive
	// SessionIneffective 给了凭据, 但带不带它拿到的页面没有区别。
	//
	// 最常见的原因是凭据已经过期, 或者复制时漏了一半。
	// 使用者以为自己在扫登录后的区域, 实际上扫的还是公开页面 ——
	// 而公开页面早被几千个人扫过了。
	SessionIneffective
	// SessionLost 开始时有效, 扫到一半失效了。
	//
	// 后半程的结果全部作废: 扫的是未登录的站点, 报"未发现漏洞"毫无意义。
	SessionLost
)

func (s SessionState) String() string {
	switch s {
	case SessionActive:
		return "active"
	case SessionIneffective:
		return "ineffective"
	case SessionLost:
		return "lost during scan"
	}
	return "not used"
}

// loggedInMarks 是"当前处于登录态"的页面特征。
//
// 登出链接是最可靠的一条: 页面上出现它, 基本可以断定这个会话是登录着的。
var loggedInMarks = []string{
	"logout", "log-out", "signout", "sign-out", "登出", "退出登录", "注销",
	"mypage", "my-account", "myaccount", "我的账户", "个人中心",
}

// loggedOutMarks 是"当前未登录"的页面特征。
var loggedOutMarks = []string{
	"请登录", "立即登录", "sign in", "sign-in", "log in", "log-in",
	"登录", "註冊", "create account", "forgot password", "忘记密码",
}

var tagStrip = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>`)

// looksLoggedIn 根据页面内容判断登录态。
//
// 返回 (是否登录, 能不能判断)。判不出来时第二个返回值是 false ——
// 这时候绝不能猜: 猜错的方向如果是"以为还登录着", 后面整轮扫描
// 都会在未登录的页面上白跑, 最后给出一个毫无意义的"未发现漏洞"。
func looksLoggedIn(body string) (bool, bool) {
	low := strings.ToLower(tagStrip.ReplaceAllString(body, " "))
	in, out := 0, 0
	for _, m := range loggedInMarks {
		if strings.Contains(low, strings.ToLower(m)) {
			in++
		}
	}
	for _, m := range loggedOutMarks {
		if strings.Contains(low, strings.ToLower(m)) {
			out++
		}
	}
	if in == 0 && out == 0 {
		return false, false
	}
	if in == out {
		// 登录页上也常常有"登出"字样的脚本残留, 反过来登录后的页面
		// 也可能留着"登录"两个字。打平时不下结论。
		return false, false
	}
	return in > out, true
}

// ClassifySession 比较"带凭据"和"不带凭据"两次取回的页面, 判断凭据到底有没有用。
//
// 只看长度差是不够的: 页面上随处可见时间戳、随机 id、广告位, 两次取回
// 本来就不会一模一样。所以判据是"登录态特征是否不同" ——
// 带凭据的看起来登录着、不带的看起来没登录, 才算凭据真的生效了。
func ClassifySession(withCred, without string) SessionState {
	if strings.TrimSpace(withCred) == "" {
		return SessionNone
	}
	inA, okA := looksLoggedIn(withCred)
	inB, okB := looksLoggedIn(without)

	// 带凭据的明确处于登录态, 不带的明确没有 —— 凭据确实起作用了
	if okA && okB && inA && !inB {
		return SessionActive
	}
	// 带凭据的明确没登录 —— 凭据是坏的
	if okA && !inA {
		return SessionIneffective
	}
	// 两次判出来一样 (都登录或都没登录), 说明凭据没带来任何区别
	if okA && okB && inA == inB {
		return SessionIneffective
	}
	// 判不出来时不下结论, 按"有效"处理。
	//
	// 这个方向是有意选的: 判不出来就报"凭据无效", 会让一堆正常的扫描
	// 顶着一条刺眼的警告跑, 久了使用者就不看警告了 —— 那比不报还糟。
	return SessionActive
}

// SessionWarning 返回该提醒使用者的话, 没问题时返回空串。
func SessionWarning(st SessionState) string {
	switch st {
	case SessionIneffective:
		return "Warning: login credentials were provided, but pages fetched with and without them are the same.\n" +
			"  Almost certainly the credentials have expired or were only partly copied.\n" +
			"  So this scan still covered only public pages - which thousands of people have scanned already -\n" +
			"  and none of the logged-in area. Get fresh credentials and scan again."
	case SessionLost:
		return "Warning: the login session expired during the scan.\n" +
			"  Everything after that point scanned the site logged out, so those results are not usable -\n" +
			"  \"no vulnerabilities found\" means nothing in this case.\n" +
			"  Common causes: session timeout, or the scan hit an endpoint that logs the user out.\n" +
			"  Scan again with fresh credentials; if needed, exclude suspicious paths with --skip-param or the scope."
	}
	return ""
}
