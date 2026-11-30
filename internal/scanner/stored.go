package scanner

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// seedTag 是播种数据的可识别前缀。
// 存储型检测必然会往目标系统里写数据, 留一个固定前缀, 客户事后能搜出来清理干净。
const seedTag = "rscan"

// 会改变服务端状态的方法。只有这些方法才可能产生存储型漏洞,
// 对 GET 播种既污染数据又浪费预算。
var mutatingMethods = map[string]bool{
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: false, // 明确排除: 不往删除接口写东西
}

// seed 是一次播种记录。
type seed struct {
	point *model.InjectionPoint
	probe *detect.Probe
}

// storedHit 表示某个种子在某个页面上被找到了。
type storedHit struct {
	seed    *seed
	pageURL string
	surv    detect.Survival
}

// ScanStored 做存储型 XSS 的两阶段检测。
//
// 第一阶段往每个写入型参数里播一颗带唯一标记的种子, 第二阶段重新遍历站点,
// 看哪颗种子在别的页面上冒了出来。注入点和触发点分离, 正是存储型区别于
// 反射型的地方, 也是单请求检测发现不了它的原因。
func (s *Scanner) ScanStored(ctx context.Context, points []*model.InjectionPoint, pages []string) {
	seeds := s.plantSeeds(ctx, points)
	if len(seeds) == 0 {
		return
	}
	s.Log("Stored: seeded %d write parameters, checking %d pages", len(seeds), len(pages))

	hits := s.huntSeeds(ctx, seeds, pages)
	if len(hits) == 0 {
		s.Log("Stored: no cross-page reflection found")
		return
	}
	s.Log("Stored: found %d cross-page reflections, confirming exploitability", len(hits))

	for i := range hits {
		if ctx.Err() != nil {
			return
		}
		s.confirmStored(ctx, &hits[i])
	}
}

// plantSeeds 向所有写入型参数播种。
func (s *Scanner) plantSeeds(ctx context.Context, points []*model.InjectionPoint) []*seed {
	var (
		mu    sync.Mutex
		out   []*seed
		wg    sync.WaitGroup
		semCh = make(chan struct{}, s.cfg.Concurrency)
	)

	for _, p := range points {
		if !mutatingMethods[strings.ToUpper(p.Base.Method)] {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		semCh <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-semCh }()

			pr := detect.NewProbe()
			value := seedTag + "-" + pr.Value
			req := inject(p, value)
			resp, err := s.cli.Do(ctx, req)
			if err != nil {
				return
			}
			if resp.RateLimited {
				s.noteAuxInconclusive(req.URL) // 播种被限速, 种子多半没写进去
			}
			mu.Lock()
			out = append(out, &seed{point: p, probe: pr})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	return out
}

// huntSeeds 重新遍历页面, 找出哪些种子在哪些页面上露头了。
func (s *Scanner) huntSeeds(ctx context.Context, seeds []*seed, pages []string) []storedHit {
	var (
		mu    sync.Mutex
		hits  []storedHit
		wg    sync.WaitGroup
		semCh = make(chan struct{}, s.cfg.Concurrency)
	)

	for _, pg := range pages {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		semCh <- struct{}{}
		go func(pageURL string) {
			defer wg.Done()
			defer func() { <-semCh }()

			resp, err := s.cli.Do(ctx, &model.Request{
				Method:   http.MethodGet,
				URL:      pageURL,
				Headers:  http.Header{},
				BodyKind: model.BodyNone,
			})
			if err == nil && resp.RateLimited {
				s.noteAuxInconclusive(pageURL) // 这一页没回查成, 不是"页面上没有种子"
			}
			if err != nil || !resp.IsHTML() {
				return
			}
			if resp.Blocked {
				s.noteBlocked(pageURL)
				return
			}
			body := resp.Text()
			// 先用一次廉价的子串判断整页有没有播种痕迹, 没有就跳过全部种子比对
			if !strings.Contains(body, seedTag) {
				return
			}
			for _, sd := range seeds {
				for _, sv := range sd.probe.Inspect(body) {
					if !sv.Complete {
						continue
					}
					mu.Lock()
					hits = append(hits, storedHit{seed: sd, pageURL: resp.URL, surv: sv})
					mu.Unlock()
					break // 同一页面同一种子记一次就够
				}
			}
		}(pg)
	}
	wg.Wait()
	return hits
}

// confirmStored 对一处跨页面回显做可利用性确认。
func (s *Scanner) confirmStored(ctx context.Context, h *storedHit) {
	if !payload.Feasible(h.surv.Context, h.surv.Quote, &h.surv) {
		// 内容确实被存下来了, 但展示页面做了正确的输出编码。
		// 这是防护到位, 不是漏洞。
		s.Stats.PointsProtect.Add(1)
		return
	}

	// 侦察模式下到此为止: 播下的探针已经证明数据被存住并且会在别的页面上
	// 原样渲染出来, 存储型的成立条件已经齐了, 不必再打一发攻击载荷。
	if s.Mode == ModeRecon {
		s.recordStoredRecon(h)
		return
	}

	cands := payload.Select(h.surv.Context, h.surv.Quote, h.surv.TagName, &h.surv, maxPayloadsPerPoint)
	if len(cands) == 0 {
		s.Stats.PointsProtect.Add(1)
		return
	}

	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}

		// 用真实 payload 覆盖之前播下的探针
		writeReq := inject(h.seed.point, c.Value)
		s.Stats.PayloadsSent.Add(1)
		wresp, err := s.cli.Do(ctx, writeReq)
		if err != nil {
			continue
		}
		if wresp.RateLimited {
			s.noteAuxInconclusive(writeReq.URL)
		}

		resp, err := s.cli.Do(ctx, &model.Request{
			Method:   http.MethodGet,
			URL:      h.pageURL,
			Headers:  http.Header{},
			BodyKind: model.BodyNone,
		})
		if err != nil {
			continue
		}
		if resp.RateLimited {
			s.noteAuxInconclusive(h.pageURL)
		}
		body := resp.Text()
		if !strings.Contains(body, c.Value) {
			continue
		}
		execCtx, evidence := findExecutable(body, c.Locator)
		if execCtx == model.CtxUnknown {
			continue
		}

		conf := model.ConfProbable
		// 不再要求 payload 属于"自动触发"类型。验证器在页面静置后会主动派发
		// 一轮 focus 和 mouseover 事件, 并点击 javascript: 伪协议链接,
		// 所以需要交互才生效的 payload 同样能被确认。
		if s.ver != nil {
			s.Stats.BrowserChecks.Add(1)
			if ok, verr := s.ver.ConfirmURL(ctx, h.pageURL, c.Token); verr == nil && ok {
				conf = model.ConfConfirmed
				s.Stats.BrowserConfirm.Add(1)
			}
		}

		p := h.seed.point
		f := &model.Finding{
			Kind:        model.KindStored,
			Severity:    severityFor(model.KindStored, conf),
			Confidence:  conf,
			URL:         effectiveURL(writeReq),
			Method:      writeReq.Method,
			Location:    p.Location,
			Param:       p.Name,
			Payload:     c.Value,
			Context:     h.surv.Context,
			Evidence:    evidence,
			TriggerURL:  h.pageURL,
			CURL:        httpx.CURL(writeReq, s.cfg),
			Remediation: remediationFor(h.surv.Context) + " For stored XSS the output encoding must happen where the data is displayed; filtering only on write does not cover existing data.",
		}
		if s.record(f) {
			s.Log("[%s] Stored XSS written via %s parameter %s, triggers on %s",
				strings.ToUpper(string(conf)), f.URL, p.Name, h.pageURL)
		}
		return
	}
}

// findExecutable 在响应中定位令牌, 返回第一个会执行的上下文及取证片段。
func findExecutable(body, token string) (model.Context, string) {
	for _, r := range detect.Analyze(body, detect.FindAll(body, token)) {
		if looksExecutable(r.Context) {
			return r.Context, r.Snippet
		}
	}
	return model.CtxUnknown, ""
}

// recordStoredRecon 记录一条存储型的侦察结论, 不发送任何攻击载荷。
func (s *Scanner) recordStoredRecon(h *storedHit) {
	p := h.seed.point
	sv := &h.surv
	direct := payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect)

	// 存储型不需要诱导受害者点链接, 任何访问展示页面的人都会中招,
	// 所以即使只是"确认可注入", 级别也要比反射型高一档。
	sev := model.SevHigh
	if !direct {
		sev = model.SevMedium
	}

	f := &model.Finding{
		Kind:        model.KindStored,
		Severity:    sev,
		Confidence:  model.ConfInjectable,
		URL:         effectiveURL(p.Base),
		Method:      p.Base.Method,
		Location:    p.Location,
		Param:       p.Name,
		Context:     sv.Context,
		Evidence:    sv.Snippet,
		Kept:        sv.KeptString(),
		Filtered:    sv.FilteredString(),
		Reflections: 1,
		Suggested:   payload.Suggest(sv.Context, sv.Quote, sv.TagName, sv, 4),
		TriggerURL:  h.pageURL,
		CURL:        httpx.CURL(inject(p, "PAYLOAD_HERE"), s.cfg),
		Remediation: remediationFor(sv.Context) + " For stored XSS the output encoding must happen where the data is displayed; filtering only on write does not cover existing data.",
	}
	s.record(f)
}
