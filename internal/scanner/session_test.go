package scanner

import (
	"strings"
	"testing"
)

const loggedInPage = `<html><body><a href="/logout">登出</a>
<a href="/mypage">个人中心</a><div>欢迎回来</div></body></html>`

const loggedOutPage = `<html><body><a href="/login">登录</a>
<form action="/signin"><input name=u></form><a href="/forgot">忘记密码</a></body></html>`

// 凭据过期是带登录态扫描里最常见、也最容易被忽略的失败。
//
// 使用者以为自己在扫登录后的区域, 实际扫的还是公开页面 ——
// 而公开页面早被几千个人扫过了。不点破的话, 一次"未发现漏洞"
// 会被当成"这个站点很干净", 那是假的。
func TestExpiredCredentialIsCaught(t *testing.T) {
	// 带凭据取回的还是登录页 = 凭据是坏的
	if got := ClassifySession(loggedOutPage, loggedOutPage); got != SessionIneffective {
		t.Errorf("凭据过期时应当判成未生效, 实际 %s", got)
	}
	if SessionWarning(SessionIneffective) == "" {
		t.Error("凭据未生效必须给出提醒")
	}
}

// 凭据有效时不该报警 —— 误报警告比不报还糟。
//
// 正常扫描顶着一条刺眼的警告跑, 久了使用者就不看警告了,
// 真出问题那次也会被略过。
func TestValidCredentialIsQuiet(t *testing.T) {
	if got := ClassifySession(loggedInPage, loggedOutPage); got != SessionActive {
		t.Errorf("凭据有效时应当判成有效, 实际 %s", got)
	}
	if SessionWarning(SessionActive) != "" {
		t.Error("凭据有效时不该给出提醒")
	}
}

// 没给凭据就是匿名扫描, 不该被当成异常。
func TestNoCredentialIsNotAProblem(t *testing.T) {
	if got := ClassifySession("", loggedOutPage); got != SessionNone {
		t.Errorf("没给凭据时应当判成未使用, 实际 %s", got)
	}
	if SessionWarning(SessionNone) != "" {
		t.Error("匿名扫描不该给出提醒")
	}
}

// 带不带凭据都显示登录态时, 说明凭据没带来任何区别。
//
// 这种情况多半是站点本来就不需要登录, 或者凭据其实来自别的会话。
func TestNoDifferenceMeansIneffective(t *testing.T) {
	if got := ClassifySession(loggedInPage, loggedInPage); got != SessionIneffective {
		t.Errorf("两边都登录着说明凭据没起作用, 实际 %s", got)
	}
}

// 判不出来时不能乱报警。
//
// 页面上既没有登录特征也没有登出特征的情况很常见 (接口返回、空白页、
// 纯图片页)。这时候硬判会让正常扫描顶着假警告跑。
func TestUndecidablePagesDoNotWarn(t *testing.T) {
	blank := `<html><body><div>hello world</div></body></html>`
	if got := ClassifySession(blank, blank); got != SessionActive {
		t.Errorf("判不出来时应当按有效处理, 实际 %s", got)
	}
	if SessionWarning(ClassifySession(blank, blank)) != "" {
		t.Error("判不出来时不该给出提醒")
	}
}

// 脚本和样式里的字样不该影响判断。
//
// 页面的 JS 里几乎一定会出现 "login"/"logout" 这些词 (事件名、路由表、
// 埋点字段), 不剥掉的话每个页面都会被判成登录态。
func TestScriptContentIsIgnored(t *testing.T) {
	page := `<html><body><a href="/login">登录</a>
<script>var routes={logout:"/logout",mypage:"/mypage"};</script>
<style>.logout{display:none}</style></body></html>`
	in, ok := looksLoggedIn(page)
	if !ok {
		t.Fatal("这个页面有明确的登录特征, 应当判得出来")
	}
	if in {
		t.Error("正文里只有『登录』, 脚本里的 logout 不该让它被判成登录态")
	}
}

// 失效的提醒必须说清"后面那段结果不能用"。
//
// 光说"会话失效了"没用 —— 使用者会以为只是少扫了几页,
// 而实际上失效之后的『未发现漏洞』是彻底无意义的。
func TestLostSessionWarningExplainsTheConsequence(t *testing.T) {
	w := SessionWarning(SessionLost)
	if w == "" {
		t.Fatal("会话中途失效必须给出提醒")
	}
	if !strings.Contains(w, "not usable") && !strings.Contains(w, "means nothing") {
		t.Errorf("提醒要说清后面那段结果作废, 实际: %s", w)
	}
}
