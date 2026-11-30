package report

// htmlTemplate 是自包含的报告模板, 不依赖任何外部资源, 单文件即可分发。
const htmlTemplate = htmlHead + htmlBody

const htmlHead = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XSS scan report - {{.Tool}}</title>
<style>
  :root {
    --bg: #f6f7f9; --card: #ffffff; --ink: #1d2129; --muted: #6b7280;
    --line: #e5e7eb; --critical: #b3261e; --high: #d1531a; --medium: #b8860b;
    --low: #2563eb; --info: #6b7280; --ok: #15803d;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 32px 20px; background: var(--bg); color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    line-height: 1.6; font-size: 14px;
  }
  .wrap { max-width: 1040px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .meta { color: var(--muted); font-size: 13px; margin-bottom: 24px; }
  .meta code { background: var(--card); padding: 1px 6px; border-radius: 4px; border: 1px solid var(--line); }
  .cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
  .card {
    background: var(--card); border: 1px solid var(--line); border-radius: 8px;
    padding: 14px 18px; min-width: 110px;
  }
  .card .n { font-size: 24px; font-weight: 600; line-height: 1.2; }
  .card .l { color: var(--muted); font-size: 12px; margin-top: 2px; }
  .card.critical .n { color: var(--critical); }
  .card.high .n { color: var(--high); }
  .card.medium .n { color: var(--medium); }
  .card.low .n { color: var(--low); }
  .stats {
    background: var(--card); border: 1px solid var(--line); border-radius: 8px;
    padding: 14px 18px; margin-bottom: 24px; color: var(--muted); font-size: 13px;
  }
  .stats b { color: var(--ink); font-weight: 600; }
  .empty {
    background: var(--card); border: 1px solid var(--line); border-radius: 8px;
    padding: 40px; text-align: center; color: var(--ok); font-size: 15px;
  }
  .empty.bad { color: var(--high); }
  .warn {
    background: #fff7ed; border: 1px solid #fed7aa; border-left: 4px solid var(--high);
    border-radius: 8px; padding: 14px 18px; margin-bottom: 20px;
    color: #7c2d12; font-size: 13px; white-space: pre-wrap; line-height: 1.7;
  }
  details {
    background: var(--card); border: 1px solid var(--line); border-left-width: 4px;
    border-radius: 8px; margin-bottom: 10px; overflow: hidden;
  }
  details.critical { border-left-color: var(--critical); }
  details.high { border-left-color: var(--high); }
  details.medium { border-left-color: var(--medium); }
  details.low { border-left-color: var(--low); }
  details.info { border-left-color: var(--info); }
  summary { padding: 12px 16px; cursor: pointer; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  summary:hover { background: #fafbfc; }
  .row { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
  .tag {
    font-size: 11px; padding: 2px 8px; border-radius: 10px; font-weight: 600;
    white-space: nowrap; color: #fff;
  }
  .tag.critical { background: var(--critical); }
  .tag.high { background: var(--high); }
  .tag.medium { background: var(--medium); }
  .tag.low { background: var(--low); }
  .tag.info { background: var(--info); }
  .tag.kind { background: #374151; }
  .tag.conf { background: #fff; color: var(--muted); border: 1px solid var(--line); }
  .target { font-family: ui-monospace, Consolas, monospace; font-size: 13px; word-break: break-all; }
  .body { padding: 4px 16px 16px; border-top: 1px solid var(--line); }
  dl { display: grid; grid-template-columns: 96px 1fr; gap: 6px 14px; margin: 14px 0; }
  dt { color: var(--muted); font-size: 13px; }
  dd { margin: 0; font-size: 13px; word-break: break-all; }
  pre {
    background: #f3f4f6; border: 1px solid var(--line); border-radius: 6px;
    padding: 10px 12px; overflow-x: auto; font-size: 12px; margin: 6px 0 0;
    font-family: ui-monospace, Consolas, monospace; white-space: pre-wrap; word-break: break-all;
  }
  .fix {
    background: #f0f7ff; border: 1px solid #cfe3fb; border-radius: 6px;
    padding: 10px 12px; font-size: 13px; margin-top: 12px;
  }
  .fix b { display: block; margin-bottom: 3px; }
  .sub { font-size: 13px; font-weight: 600; }
  footer { color: var(--muted); font-size: 12px; margin-top: 28px; text-align: center; }
</style>
</head>
`

const htmlBody = `<body>
<div class="wrap">
  <h1>XSS scan report</h1>
  <div class="meta">
    Targets {{range .Targets}}<code>{{.}}</code> {{end}}
    &nbsp;|&nbsp; Started {{.StartedAt.Format "2006-01-02 15:04:05"}}
    &nbsp;|&nbsp; Duration {{.Duration}}
    &nbsp;|&nbsp; {{.Tool}} v{{.Version}}
  </div>

  <div class="cards">
    <div class="card"><div class="n">{{len .Findings}}</div><div class="l">Total findings</div></div>
    {{with index .Summary.BySeverity "critical"}}<div class="card critical"><div class="n">{{.}}</div><div class="l">Critical</div></div>{{end}}
    {{with index .Summary.BySeverity "high"}}<div class="card high"><div class="n">{{.}}</div><div class="l">High</div></div>{{end}}
    {{with index .Summary.BySeverity "medium"}}<div class="card medium"><div class="n">{{.}}</div><div class="l">Medium</div></div>{{end}}
    {{with index .Summary.BySeverity "low"}}<div class="card low"><div class="n">{{.}}</div><div class="l">Low</div></div>{{end}}
  </div>

  <div class="stats">
    Requests <b>{{.Summary.Requests}}</b> &nbsp;·&nbsp;
    Pages crawled <b>{{.Summary.Pages}}</b> &nbsp;·&nbsp;
    Endpoints <b>{{.Summary.Endpoints}}</b> &nbsp;·&nbsp;
    Injection points <b>{{.Summary.InjectionPoints}}</b><br>
    {{if .Techs}}Fingerprint: {{range $t, $why := .Techs}}<b>{{$t}}</b> <span style="opacity:.7">({{$why}})</span>&nbsp; {{end}}<br>{{end}}
    Reflected <b>{{.Summary.ReflectedPoints}}</b>, of which <b>{{.Summary.ProtectedPoints}}</b> are correctly encoded and not exploitable &nbsp;·&nbsp;
    Payloads sent <b>{{.Summary.PayloadsSent}}</b> &nbsp;·&nbsp;
    Browser checks <b>{{.Summary.BrowserChecks}}</b>{{if .Summary.Blocked}} &nbsp;·&nbsp;
    <b style="color:#d1531a">blocked by WAF {{.Summary.Blocked}} times</b>{{end}}
  </div>

  {{with .Warning}}<div class="warn">{{.}}</div>{{end}}{{with .RateLimitNote}}
  <div class="warn">{{.}}</div>{{end}}

  {{if not .Findings}}
    {{if .Trustworthy}}
      <div class="empty">No vulnerabilities found{{if .RateLimitNote}} (except for the rate limited parts that could not be checked, see the note above){{end}}.</div>
    {{else}}
      <div class="empty bad">No usable results. Until the problem above is fixed, this scan proves nothing.</div>
    {{end}}
  {{else}}
    {{range .Findings}}
    <details class="{{sevClass .Severity}}">
      <summary>
        <div class="row">
          <span class="tag {{sevClass .Severity}}">{{sev .Severity}}</span>
          <span class="tag kind">{{kind .Kind}}</span>
          <span class="tag conf">{{conf .Confidence}}</span>
          <span class="target">{{.Method}} {{.URL}}</span>
        </div>
      </summary>
      <div class="body">
        <dl>
          <dt>Parameter</dt><dd>{{.Param}} ({{.Location}})</dd>
          {{if .DOMSink}}
          <dt>Data flow</dt><dd>{{.DOMSource}} &rarr; {{.DOMSink}}</dd>
          {{else}}
          <dt>Context</dt><dd>{{ctx .Context}}</dd>
          {{end}}
          {{if .TriggerURL}}<dt>Trigger page</dt><dd>{{.TriggerURL}}</dd>{{end}}
          <dt>ID</dt><dd>{{.ID}}</dd>
        </dl>
        {{if .Payload}}<div><span class="sub">Payload used</span><pre>{{.Payload}}</pre></div>{{end}}
        {{if .Evidence}}<div style="margin-top:12px"><span class="sub">Evidence from the response</span><pre>{{.Evidence}}</pre></div>{{end}}
        {{if .CURL}}<div style="margin-top:12px"><span class="sub">Reproduction command</span><pre>{{.CURL}}</pre></div>{{end}}
        <div class="fix"><b>Fix</b>{{.Remediation}}</div>
      </div>
    </details>
    {{end}}
  {{end}}

  <footer>
    Generated by {{.Tool}} v{{.Version}}. Use only against assets you are authorized to test.
  </footer>
</div>
</body>
</html>
`
