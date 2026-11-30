# rscan

An XSS scanner for reflected and DOM-based cross-site scripting.

This repository is a fork of [r1s1226/rscan](https://github.com/r1s1226/rscan).
The original Chinese README is kept as [README.zh-CN.md](README.zh-CN.md).
The measurements quoted below ("measured on a real target") are the upstream
author's, taken from that document; they have not been re-measured here.

The upstream author states that the scanner earned them tens of thousands of
dollars in XSS bounties on Microsoft's MSRC program and on YesWeHack, and
provides these screenshots:

![Part of the MSRC bounty payment history](docs/bounty-msrc.png)

![XSS reports submitted on YesWeHack](docs/bounty-ywh.png)

## What this fork changes

- **Read-only by default.** Upstream turns POST forms into injection points
  and submits them with a probe. The probe is harmless, but the form is still
  sent: a comment is stored, a contact request goes out. This fork tests only
  GET and HEAD requests unless you pass `--test-post` (or `--stored`, which
  implies it). The report says how many write requests were skipped. The web
  UI is always read-only.
- **Pinned headers are never probed.** Upstream uses `User-Agent`, `Referer`
  and `X-Forwarded-For` as injection points, which replaces their value with
  the probe string. A header you set with `--user-agent` or `-H` is now never
  used as an injection point, so a header that a bug bounty program requires
  is on every request, including those from the headless browser.
- **Tests run on macOS.** Thirteen crawler tests need one loopback address
  per test site (`127.0.0.0/8`). macOS only configures `127.0.0.1`; those
  tests are skipped there instead of failing.
- **English output.** CLI messages, flag help, progress lines, end-of-scan
  notes and all reports are English. The web UI starts in English; its
  language switch still offers Chinese for the interface itself. Chinese is
  left only where it is detection data matched against target pages (WAF
  block-page markers, words for delete and logout buttons, login markers)
  and in code comments.

---

## No attack payloads by default

Most scanners send `alert(1)`, `<script>`, `onerror=` and similar payloads to
every parameter and see which one gets through. Those requests are easy to
recognise: a protected site blocks them at once and may tighten its policy for
the whole source IP. After that even normal reconnaissance fails, and the
chance to tune a bypass by hand is gone.

rscan sends a harmless probe by default. The probe is made of random letters
and a set of special characters. It contains none of the keywords `alert`,
`script` or `onerror`. One request answers two questions:

- Where in the HTML syntax is the parameter reflected (text node, attribute
  value, script string, comment, ...)?
- What happens to each special character (kept as is, entity-encoded, or
  removed)?

With those two answers the question "can this be injected?" is already
settled; no payload is needed to prove it. The report gives the context, the
surviving characters and a few suggested payloads for that context, **but the
scanner does not send them**. The last step is left to a person, because a
bypass depends on the specific case and a person is far more efficient than
enumerating variants.

To have execution verified automatically, add `--confirm`. The scanner then
sends payloads after reconnaissance and confirms execution in a headless
browser. This mode is meant for your own test environments.

One exception to "no payloads": DOM checks do run real payloads, but only in
the local headless browser, in places that are not sent to the server (the URL
fragment, `window.name`, `localStorage`, `postMessage`).

---

## XSS types covered

| Type | Notes |
| --- | --- |
| Reflected | Query parameters, path segments, cookies and request headers; form fields and JSON fields with `--test-post` |
| DOM-based | Runtime taint tracking, 6 source classes × 24 sinks |
| Client-side template injection | `{{}}` expression evaluation in AngularJS and Vue |

**Sources** are more than the URL. Besides the fragment (read three ways: the
whole fragment, `#?a=b`, and `#a=b`) and the query string, rscan covers
`window.name`, `document.referrer`, `postMessage`, `localStorage` and
`document.cookie`. None of these are in the URL. They have to be set up before
the page's scripts run; otherwise the page reads an empty value and these data
flows can never be tested.

**Sinks** covered:

```
innerHTML  outerHTML  shadowRoot.innerHTML  insertAdjacentHTML  setHTML
document.write  document.writeln  DOMParser.parseFromString
Range.createContextualFragment  iframe.srcdoc
eval  Function  setTimeout  setInterval
setAttribute (on* / href / src / srcdoc / action / formaction)
a.href  script.src  iframe.src  img.src  form.action  object.data
location.href  location.assign  location.replace  window.open
jQuery: html append prepend before after replaceWith wrap parseHTML globalEval
```

Each sink gets a payload of the matching shape: `innerHTML` takes an HTML
fragment, `eval` and `Function` take JavaScript code, and `a.href` and
`location` take a URL, where only a pseudo-protocol works. One payload for all
sinks does not hit.

The bundled test app has 17 DOM cases, each modelled on a real coding pattern.
`TestDOMCoverage` requires all of them to be detected. The upstream README
reports 17 of 17 detected, 16 of them confirmed by execution in the browser.

**URL sinks have an extra rule.** `a.href`, `img.src` and `location.href`
receive a URL, and the `javascript:` pseudo-protocol only works when it fills
the whole URL. In the middle of `/page?x=<taint>` it is just text.

Without this rule the result is noise: many sites write the current page URL
back into some link (language switch, share button, canonical). Any parameter
added to the address then shows up in some `a.href`. One site produced more
than two hundred "arbitrary parameter flows into a.href" findings this way.

The rule is: report when the taint sits at the start of the value; otherwise
report only after execution is confirmed. Looking at the probe position alone
is not enough. The batch probe puts many taints into the fragment, so for the
"whole fragment" reading the taint is never at the start, yet the real payload
`#javascript:alert(1)` is. Judging by position would discard real
vulnerabilities.

**At most four findings per data flow.** When a site's pages come from one
template, the same data flow repeats on dozens of pages. A few instances are
enough to locate it; the rest are folded into one summary line.

**Execution across frames is caught.** When a payload runs inside `srcdoc` or
a dynamic iframe, it calls that frame's own `alert`, which the parent page's
hook does not see. Two measures cover this: the hook writes each event to the
top window as well, and the scanner listens for the browser's native dialog
events as a fallback.

---

## Asset collection: from a domain to injection points

How many vulnerabilities a scanner can report is limited less by its detection
logic than by **how many inputs it sees**. A parameter that was never found
cannot be analysed. Given only a bare domain, most of the work is in the first
half:

```
A domain or wildcard
   │
   ├─ 1. Subdomain discovery   certificate transparency, passive DNS
   │                           (crt.sh, CertSpotter, HackerTarget)
   │
   ├─ 2. Host filtering        liveness probe · private-address filter ·
   │                           merging duplicate sites by response fingerprint
   │
   ├─ 3. URL collection        archives: Wayback, Common Crawl, OTX, URLScan
   │                           (no requests to the target)
   │                           page rendering · runtime network capture ·
   │                           endpoints and parameters in bundled scripts
   │                           robots / sitemap · forms and links ·
   │                           known entry points of fingerprinted products
   │
   ├─ 4. Endpoint merging      de-duplicate by signature; spend the budget on
   │                           endpoints with parameters first
   │
   └─ 5. Injection points      each parameter on a path is tested once
```

Every step removes something, because the budget is limited. Tens of thousands
of archived URLs put straight into the queue would spend all requests on
repeated combinations of the same parameters. Upstream measurements: on one
real domain, 93 subdomains were reduced to 24 hosts worth scanning in 16
seconds; on another site, more than nine tenths of 5,199 "injection points"
from archived URLs were duplicates once merged by endpoint signature.

Two sources give results that nothing else gives:

**Archives are queried without sending a request to the target.** The target
sees nothing, yet the archives list old interfaces that were taken offline but
still answer on the server, and the real parameter names each URL was used
with. Parameter names are what an active crawler finds hardest to collect.

**Runtime network capture** is the most reliable source. The page itself sends
its real endpoints with their real parameters; the scanner only records them,
so there is nothing to guess wrong.

This whole stage reads public records and what the application exposes. It
does not guess and does not brute-force directories. To try candidate
parameter names on known endpoints, turn on `--param-fuzz` explicitly. It
sends many requests and easily triggers protection, so it is off by default.

Note that querying the archives tells those third-party services which domain
you are looking at. Use `--no-passive` to turn this off.

The next two sections expand on this chain: [Wildcard scans](#wildcard-scans)
covers steps 1 and 2, and [Reconnaissance](#reconnaissance) covers steps 3
and 4.

---

## Wildcard scans

The target can be a wildcard. The scanner finds the hosts under the domain and
scans each one:

```bash
./rscan "*.example.com" --max-hosts 40 --pages-per-host 40
```

The steps, each of which removes something:

**Collect.** Subdomains are gathered from crt.sh, CertSpotter and
HackerTarget.

**Probe.** Each one is resolved and requested. Hosts that do not resolve are
dropped. Hosts that resolve to a private address are dropped: they cannot be
reached from the public side, and requests would only time out. Hosts blocked
by a protection layer are marked.

**De-duplicate injection points by parameter.** The same parameter on the same
path is tested once. This matters a great deal: an endpoint signature contains
all parameter names, so `?a=1` and `?a=1&b=2` count as two endpoints and
parameter `a` would be tested twice. In archive data one path often has dozens
of parameter combinations. Path normalisation also merges hex strings of eight
or more characters, UUIDs and random token segments. One image service used
25-character upper-case hex IDs; without normalisation every image would be a
separate endpoint.

**Merge.** Hosts with identical content are merged by response fingerprint.
Dozens of subdomains sharing one parking page, or all redirecting to `www`,
are common; scanning each is waste because the same code is behind them. The
fingerprint uses the status code, the title, the `Server` header and the body
size in steps of a hundred bytes, which tolerates small differences such as an
echoed hostname or a timestamp.

Upstream measurement on a real domain:

| Stage | Count |
| --- | --- |
| Subdomains found | 93 |
| Duplicate content (merged) | 29 |
| Unreachable | 27 |
| Blocked by protection | 10 |
| Resolve to a private address | 3 |
| **Worth scanning** | **24** |

**Each host has its own limit.** `--pages-per-host` is necessary: when dozens
of hosts share one global page budget, a single content site can use all of
it, and the other hosts do not even get their home page fetched.

When scanning inside a corporate network, add `--allow-private`; otherwise
hosts that resolve to private addresses are skipped as unreachable.

**Scope warning.** The scope is the target host and all its subdomains. A
wildcard scan discovers subdomains by itself. If a program's scope is narrower
than that (single hosts, single paths), do not use a wildcard; use
`--url-file` together with `--include` and `--exclude`.

---

## Reconnaissance

The scanner's ceiling is set by how many entry points it finds. Given only a
bare domain, paths and parameters have to be dug out. rscan uses several
independent sources that cover for one another.

**Archives.** Before scanning, rscan asks the Wayback Machine, Common Crawl,
AlienVault OTX and URLScan.io for the URLs archived for the domain. No request
goes to the target.

The value is twofold: archives often hold old interfaces that are offline but
still reachable on the server, and each historical URL carries parameter names
that were really used. On one financial site the upstream author got back
27,218 URLs, including authentication parameters such as `sessionDataKey`,
`commonAuthCallerPath`, `relyingParty` and `tenantDomain`, and business
parameters such as `q6`, `x1` and `esl-k` that are in no wordlist.

Tens of thousands of URLs cannot go straight into the scan queue. Merged by
endpoint signature they became 7,972 distinct endpoints. These are sorted with
parameterised endpoints first and cut to the quota, which follows
`--max-requests`. The sorting matters: when the archive holds more than the
budget allows, something must be dropped, and dropping by arrival order is
random sampling, while endpoints with parameters are where injection happens.

But sorting alone must not decide everything. Across all the author's real
reports, 10 of 12 reflected findings (83%) came from the tier of "parameter
names nobody recognises": names such as `centerLatitude`, `dtm_source`, `idx`
and `sm` that the site made up. Developers see `q`, `search` and `page` every
day and defend them; the parameters nobody remembers are the ones nobody
escapes. With pure sorting, once the high-scoring endpoints exceed the quota
the low-scoring tier gets nothing. So the low-scoring tier has a guaranteed
50% share.

**Common Crawl is read from the index files, not through its query API.**
`index.commoncrawl.org` was unavailable for long stretches in the author's
tests, while the index data on the `data.commoncrawl.org` CDN connected in
about 700 ms.

The index layout makes it possible to fetch only what is needed.
`cluster.idx` is a block index sorted by SURT key, and each `cdx-000NN.gz` is
one of three hundred shards whose segments are compressed independently. rscan
does a binary search on `cluster.idx` with HTTP Range requests and then fetches
only the segments for the target domain: tens of megabytes at most.

Upstream comparison on the same large portal site:

| | Wayback | Common Crawl (index read directly) |
| --- | --- | --- |
| URLs | 52,555 | **61,345** |
| Distinct endpoints | not given | **32,520** |
| Time | 2 min 12 s | **18 s** |
| Share with parameters | low | **60%** |

The difference comes from what the two indexes hold. Wayback records every
snapshot anyone ever saved, so millions of user blog posts flood the key
space. Common Crawl records the pages it fetched in that crawl, which is much
denser and keeps URLs with query strings.

Two settings were arrived at by trial:

- **Fetch everything when possible; do not sample.** Taking the first N blocks
  truncates in SURT alphabetical order. Uniform sampling of 8 out of 158
  blocks is still a 5% sample, a lottery for any given endpoint.
- **Take three crawls spread over the years, not the three latest.** The
  amount crawled for one domain differs by an order of magnitude between
  crawls: one portal filled 158 blocks in a 2024 crawl and 17 in a 2026 crawl.
  Old crawls hold the retired-but-still-reachable interfaces that pay off
  most.

**Each host is queried separately so that small hosts are complete.** The
archive index is sorted by reversed hostname plus path, and hosts occupy
ranges that differ by a factor of thousands. On one large portal with 40,472
index pages, the three largest hosts took 97% of the key space. A sampled
domain-wide query lands almost only inside those large hosts, and small hosts
have no chance of being sampled. Small hosts are the valuable ones: admin
back-ends and API hosts such as `admin.pay` or `api-guestbook` are less
protected and less often scanned.

So after the domain-level query each host is queried on its own. Hosts with up
to 32 index pages are fetched completely; larger ones are left to domain-level
sampling, since their archives are mostly content pages.

Private targets skip this step. The archives hold nothing about them, and the
query itself would tell a third party which domain is being scanned.

**Certificate transparency and passive DNS.** `--passive-subdomains` also
queries crt.sh, CertSpotter and HackerTarget for the target's subdomains. The
subdomains found are then used to query the archives host by host. One site
yielded 182 subdomains, including pre-production and internal environments
with prefixes such as `rct-`, `int-` and `www-pp`. Discovered subdomains still
have to pass the scope gate: being in an archive does not mean you are allowed
to scan it.

**Page rendering.** Each page is run in a headless browser, and links are
extracted from the rendered DOM. A modern front end ships an empty shell: the
server's HTML holds a mount point and a bundle reference, and a crawler that
only parses the raw HTML finds no links at all.

**Runtime network capture.** While the page runs, it sends its real endpoints
with their real parameters, and the scanner records them. On one
client-rendered site this raised the endpoint count from 16 to 40.

**Endpoints and parameters in scripts.** The application's own code states
which parameters each endpoint accepts. A real example:

```js
"/in/imageReader.xhtml?id=" ... .concat(a ? "&ark=/ark:/".concat(a) : "")
```

The path and the parameter names are written in the same URL concatenation, 63
characters apart. Associating them by proximity gives `/in/imageReader.xhtml`
with the parameters `id`, `ark` and `highlight`. `ark` is in no link and no
form; it exists only in this bundled code.

**Response headers.** Headers of responses already received are mined at no
extra cost. The most useful is the Content Security Policy: to let its own
front end run, a site has to list every host it calls in `connect-src`,
`script-src` and `frame-src`. `Link`, `Refresh` and `X-Pingback` are read as
well. Hosts found this way still have to pass the scope gate.

**robots.txt and sitemaps.** A handful of requests give paths that a crawl
does not normally reach. `Disallow` entries are especially useful: the places
a site asks crawlers to stay away from are often back-ends, export interfaces
and debug pages.

**Forms and links.** The traditional source. A form's `action` has to be added
to the crawl queue separately: many search pages are only pointed to by a
form, not by any `a` tag.

**Product fingerprints and known entry points.** Some hosts have nothing to
crawl. The root of an API gateway may return only:

```json
{"fault":{"code":404,"type":"Status report","message":"Not Found"}}
```

The page has no links, no forms and no scripts, so every source above fails.
But the error structure is evidence: it is WSO2's standard output. Once the
product is recognised, its exposed endpoints are known:
`/authenticationendpoint/error.do` accepts `status` and `statusMsg`, and the
latter is rendered into the HTML.

An entry is included when it meets three conditions: the path is in the
product's documentation or other public material, it is reachable without
authentication, and a parameter value ends up in the page. The upstream README
counts 14 products and 34 entries. This is different from a directory wordlist
with tens of thousands of lines: only **recognised** products are probed, with
about ten entries each.

---

## Quick start

You need Go 1.26 or later and a local Chrome or Edge.

Build this fork from source:

```bash
git clone https://github.com/swdevpa/rscan
```

```bash
cd rscan && go build -o rscan ./cmd/rscan
```

The Go module path is still `github.com/r1s1226/rscan`, so
`go install github.com/r1s1226/rscan/cmd/rscan@latest` installs **upstream**,
without the changes of this fork. Prebuilt binaries are published by
[upstream](https://github.com/r1s1226/rscan/releases) only; this fork has no
releases.

Without a browser the scanner still runs, but degraded: DOM detection is
unavailable, confidence stops at "probable", and client-rendered sites cannot
be crawled. If the browser is installed in an unusual place, point to it with
`--browser-path`.

First verify the tool against the bundled test app:

```bash
go build -o rscan-testapp ./cmd/rscan-testapp && ./rscan-testapp -addr 127.0.0.1:18080
```

In another terminal:

```bash
./rscan http://127.0.0.1:18080/ --rate 0 --html report.html
```

The test app has real vulnerabilities and correctly protected endpoints. Both
have to hold: the former must all be found, and none of the latter may be
reported.

Scan a real site:

```bash
./rscan https://target.example.com/ --html report.html --json report.json
```

Scan a system that needs a login:

```bash
./rscan https://app.example.com/ --cookie "session=abc123" -H "X-Tenant-Id: 88"
```

For scans inside a bug bounty program, see
[Using rscan in bug bounty programs](#using-rscan-in-bug-bounty-programs).

---

## Using rscan in bug bounty programs

This section is about YesWeHack, HackerOne and Intigriti. The three platforms
do not set the testing rules themselves: **each program does**, on its program
page. Rules differ between two programs on the same platform more than between
the platforms. Read the program page first and translate each rule into a
flag. Where the program page and this section disagree, the program page wins.

### Before the first request

Check these on the program page. If one of them cannot be met, do not run the
scanner against that program.

1. **Is automated scanning allowed at all?** Some programs forbid scanners or
   automated tools outright. rscan is one.
2. **Is the host in scope?** Compare with the scope list, including the
   out-of-scope list. A wildcard scan is only correct when the program lists a
   wildcard such as `*.example.com`.
3. **Is XSS a qualifying class?** Some programs exclude reflected XSS, or pay
   only with a demonstrated impact.
4. **Which identification is required?** A User-Agent, a custom header, or
   both.
5. **Which rate limit applies?** Per second or per minute.
6. **Are there further conditions?** A VPN or fixed source IP, test accounts
   created with the platform's email alias, a maximum number of accounts,
   hours during which testing is allowed.

### From program rule to flag

| Program rule | Flag | What to know |
| --- | --- | --- |
| Identifying User-Agent | `--user-agent "<value>"` | Sent on every request, including the browser's. Never replaced by a probe in this fork |
| Identifying header | `-H "<Name>: <value>"` | Same. Repeatable |
| Rate limit of N requests per second | `--rate <below N> --no-browser` | See "Rate limits" below |
| Rate limit per minute | `--rate <N/60, rounded down>` | Fractions work: 45 per minute is `--rate 0.7` |
| Only listed hosts in scope | pass each host as a target, no wildcard | The scope is the target host **and all its subdomains** |
| Only some paths in scope | `--url-file` with `--include '<regex>'` | There is no path allow-list; `--include` is the tool for it |
| Hosts or paths out of scope | `--exclude '<regex>'` | Repeatable |
| No data may be written | the default | Do not add `--test-post`, `--stored` or `--blind-url` |
| No attack payloads or no "aggressive" testing | the default | Do not add `--confirm` or `--param-fuzz` |
| Do not disclose the target to third parties | `--no-passive` | Otherwise the domain is sent to Wayback, Common Crawl, OTX and URLScan |
| Testing with a login | `--cookie "<session>"` | Use an account you created for this program |
| Fixed source IP or VPN | none | Connect the VPN on the machine before starting. There is no proxy flag: the HTTP client honours the `HTTP_PROXY` and `HTTPS_PROXY` environment variables, but rscan passes no proxy setting to the headless browser, so combine a proxy with `--no-browser` |

How the identification usually looks, as examples only. The exact name and
value are on the program page:

| Platform | Typical form of the rule | Email alias for test accounts |
| --- | --- | --- |
| YesWeHack | A User-Agent or header that contains your YesWeHack username | `<username>@yeswehack.ninja` |
| HackerOne | A header such as `X-HackerOne-Research: <username>` | `<username>@wearehackerone.com` |
| Intigriti | A User-Agent or header that contains your Intigriti username | `<username>@intigriti.me` |

### Rate limits

Four properties of the limiter matter for a program rule. The numbers were
measured on the bundled test app with this fork.

- **`--rate` is one global limit**, not one per host. A wildcard scan over
  forty hosts shares it.
- **It allows a short burst.** With `--rate 2` the average was 2.04 requests
  per second and the busiest second had 3. Set the value below the program's
  limit, not at it.
- **Requests made by the headless browser are not limited** and do not count
  against `--max-requests`. With `--rate 2` and the browser on, the average
  was 2.49 per second and the busiest second had 5. Under a strict limit, use
  `--no-browser`. That also turns off DOM detection and rendering.
- **The scanner does not slow down on HTTP 429.** It counts rate-limited
  responses and names them in the report, but keeps its pace. If the report
  shows 429 responses, stop and lower `--rate`.

### Three ways to run it

**Strict program.** A required User-Agent and header, a low rate limit, no
third parties, no browser:

```bash
./rscan https://app.example.com/ --user-agent "<required-ua>" -H "<Required-Header>: <value>" --rate 1.5 -c 2 --no-browser --no-passive --no-headers
```

**Path-based scope.** Only some paths of a host are in scope. Put the known
in-scope URLs into a file and restrict the scan to the path:

```bash
./rscan --url-file inscope-urls.txt --include '^https://app\.example\.com/portal/' --user-agent "<required-ua>" --rate 1.5 -c 2 --no-browser --no-passive --no-headers
```

**Permissive program.** Wildcard scope, no strict rate limit, scanners
allowed. The browser is on, so DOM XSS is covered:

```bash
./rscan "*.example.com" --user-agent "<required-ua>" --rate 5 -c 5 --browser-tabs 5 --max-hosts 20 --pages-per-host 40 --no-headers
```

`--no-headers` is in all three on purpose. A value reflected from `Referer`,
`User-Agent` or `X-Forwarded-For` is rarely exploitable, because an attacker
cannot set these headers in a victim's browser. Such a finding needs a second
step, for example a cache that stores the response, before it is worth a
report.

### From a finding to a report

rscan's default output is a lead, not a report. The confidence
"injectable, no payload sent" means that the context and the surviving
characters make an injection possible. It does not mean that code ran. All
three platforms expect a proof of concept that a triager can replay.

1. **Open the probe URL** from the report and look at the reflection in the
   page source.
2. **Build the payload by hand** from the suggested ones and the surviving
   characters. This is the step rscan leaves to you.
3. **Show execution in a current browser**, with a harmless payload such as
   `alert(document.domain)`, on your own account or session.
4. **Check that the origin matters.** XSS on a sandbox domain or a domain
   without sessions has little impact.
5. **Check the exclusions of the program** again: self-XSS, XSS that needs an
   outdated browser, or XSS behind an unlikely user interaction are commonly
   excluded.

Findings that are not reportable as they are:

| Finding | What is missing |
| --- | --- |
| "injectable", no payload sent | Execution in a browser |
| DOM flow from `localStorage` or `document.cookie` | A way for an attacker to write that value in the victim's browser |
| DOM flow from `postMessage`, confidence "possible" | A page of another origin that can send the message, and a check that the handler does not verify the origin |
| Prototype pollution | A gadget that turns the polluted property into script execution |
| Reflection in a request header | A way to set that header for a victim, such as cache poisoning |
| Client-side template injection without execution | A working expression for the framework version in use |

Using `--confirm` to get the proof is the tool's shortcut for step 3. It sends
attack payloads to the target and exposes the scan to a WAF. Use it on a
program only when the program allows automated exploitation attempts; doing
step 3 by hand on the single finding is the safer default.

---

## Web UI

Besides the command line there is a local graphical interface, suited to
watching a scan run or going back through earlier ones:

![The local web UI of rscan: live statistics, per-line progress, findings listed as they appear](docs/ui.png)

```bash
./rscan serve
```

It prints an address with a credential and opens it in the default browser:

```
rscan UI started

  http://127.0.0.1:7317/?token=ccc48ecde71da9487dc4425f739894e1

Data directory: /home/you/.config/rscan
Memory limit: 8 GiB (change with --mem-limit)
Press Ctrl+C to stop.
```

Three pages:

| Page | Content |
| --- | --- |
| New scan | Target, seven switches, advanced parameters; the defaults are the same as on the command line |
| Running | Live statistics, per-line progress, each finding as it appears; can be stopped at any time |
| History | All scan records, stored on this machine; each finding expands to its full evidence |

The UI follows the system's light or dark setting. It starts in English; the
switch in the sidebar changes the interface to Chinese.

Scans always run on this machine and requests leave from your own
IP. Bounty programs often ask you to register the source IP of scans, which a
hosted scanner cannot offer.

**The `token=` in the address is required.** It is a local credential against
cross-site requests. The service listens only on the loopback address, but any
page in a local browser can send requests to loopback. Without the credential,
a website you happen to open could drive this scanner against a target of its
choice, from your IP. Typing `127.0.0.1:7317` by hand shows only an
explanation page, because the page skeleton is static files that need no
credential, while every API endpoint does. The credential changes on every
start.

To use it from another machine, put it behind an SSH tunnel; do not open the
port. The scanner can send requests to any target, so exposing it amounts to
running an open proxy.

The UI does **not** offer `--confirm` (sending real attack payloads), stored
XSS detection, or `--test-post`. The first exposes scan signatures to
protection devices, and whether that risk is worth taking is for a person to
decide; the other two write data to the target. All three should be asked for
explicitly on the command line, not be a checkbox that is easy to tick by
mistake.

`rscan serve` has its own flags: `--port` (default 7317, 0 picks a free one),
`--data-dir` and `--no-open`.

---

## Scan flow

```
robots/sitemap          ┐
page rendering          ├→ entry discovery → harmless probe → context and character analysis → report
runtime network capture │                                                  ↓
endpoints from scripts  │                              (--confirm) payload + browser confirmation
forms and links         ┘
```

While scanning, the terminal shows each URL and parameter being tested
(taken from a scan of the bundled test app):

```
  [   2/   ?] GET  127.0.0.1:18080/reflect/text     path segment 1 (was text)  no reflection
  [   7/   ?] GET  127.0.0.1:18080/reflect/text     appended path segment      no reflection
  [  15/   ?] GET  127.0.0.1:18080/reflect/text     q                          injectable (reflections: 1)
```

Each result in the report looks like this:

```
9. [High / Reflected] http://127.0.0.1:18080/reflect/js?q=hello
   parameter: q (query parameter)   context: JS string   confidence: injectable (no payload sent)
   surviving characters: <>`/(){};=:-+&$* ,
   filtered: " -> \", ' -> \', \ -> \\
   Suggested for manual verification (not sent by the scanner):
     </script><svg onload=alert(1)>
   probe URL: http://127.0.0.1:18080/reflect/js?q=xn3pwxa%3Cxn3pwxb%3Exn3pwxc%22...
   fix: Do not concatenate data into JS strings. Serialize it as JSON with HTML-safe
        escaping, or put it in a data-* attribute that the script reads. Escaping quotes
        alone is not enough: </script> can still close the script block early.
```

---

## Live output and files

A finding is reported and written to a file the moment it is found, not at the
end of the scan. In the terminal it looks like this:

```
  >>> finding #1  [High / Reflected]
      GET http://127.0.0.1:18080/reflect/attr?q=hello
      parameter q   context double-quoted attribute
      surviving characters <>"'`/\(){};=:-+&$* ,
      suggestion "><svg onload=alert(1)>
```
 Every parameter prints a progress line, so a finding is
printed as a separate multi-line block that stands out from them.

Two files are written, by default in the current directory, named after the
target and the time:

- `rscan-<target>-<time>.jsonl` for programs, one record per line
- `rscan-<target>-<time>.txt` for people, each entry with the reproduction
  URL, surviving characters, suggested payloads and a curl command

**Why JSONL and not a JSON array.** A full scan often takes tens of minutes.
If it is interrupted by Ctrl+C, by a ban from the target or by a machine
problem, what was found so far should not be lost. Each JSONL line is a
complete record that can be parsed; a JSON array is only valid once the
closing bracket is written. Each record is also synced to disk right after it
is written.

**It does not slow the scan.** The upstream author measured the same target
at 13.7 seconds with the files on and off. The callback runs outside the
scanner's lock, so concurrent detection goroutines do not queue for the disk.

You can verify by hand while the scan runs. Change the output location with
`--out-dir`; turn the files off with `--no-live`.

---

## Safety controls and design decisions

**Scope restriction.** Only the target host and its subdomains are allowed.
The check is made in three places: the crawler, injection-point generation and
the HTTP transport. Redirect targets pass the same check, so a 302 cannot lead
the scanner out of the authorised range. `--scope` adds further hosts.

**Read-only by default (this fork).** Only GET and HEAD requests become
injection points. POST forms and JSON APIs seen at runtime are counted and
named in the report but not tested. `--test-post` turns them on.

**Destructive links are filtered.** Links containing keywords such as logout,
delete or reset-password are not visited. A scanner that logs itself out, or
triggers a real deletion, causes an incident in production.

**Browser-like request headers.** The default User-Agent is a real Chrome one,
with the full set of `Sec-Fetch-*` and `Sec-Ch-Ua-*` headers. Changing only
the User-Agent is not enough: in the author's test the same target still
answered 403 with only the User-Agent changed and let the request through with
the full set, because the CDN checks that the headers are consistent. The
headless browser is changed too, since by default it announces itself as
`HeadlessChrome`.

If a program requires its own User-Agent, set it with `--user-agent`. This
fork then never replaces it with a probe.

**Taint that lands in a URL's query value is not an injection point.**
Third-party analytics pixels put the page address, title and referrer into the
query string of their tracking request, so anything in the address bar "flows
into innerHTML". Content in that position is always percent-encoded, so angle
brackets do not come out. When this rule applies, the finding is reported only
after execution is confirmed.

**A limit that cut the scan short is always stated.** If the page limit, the
depth limit or the request budget stopped the crawl, the end of the output
says how much was cut and which parameter to raise. Without that, "no
vulnerabilities found" would be read as "the site is clean" when only part of
it was looked at.

URLs that were not fetched because of a limit **still have their parameters
registered as injection points and tested**. Only the page itself is not
fetched and no further links are followed from it. The limits restrict
discovery, not detection.

**"Probe not fully reflected" is not "protection works".** The full probe has
more than two hundred characters. On real sites parameters often have a length
limit or format validation, so an incomplete reflection is normal. Classifying
it as "protection works" silently drops injection points that should be
reported: on five bounty targets the author saw all 684 reflections put into
that class, with zero findings.

The fix has three layers. Conclusions about characters before the truncation
point stay valid. When the reflection is incomplete, short grouped probes ask
again; the first group tests only the four most important characters in about
thirty characters. The verdict has three values, "injectable", "correctly
escaped" and "probe not fully reflected", and the last two are counted and
reported separately.

**Repeated blocking ends the scan of that host.** Consecutive blocks are
counted per host. At a threshold the host is abandoned and named in the
report. The count is consecutive, not total: a protection device that
considers a source suspicious blocks everything, and one normal response
resets the count. In one scan without this cut-off the author saw more than
6,700 blocked requests and a final result of "no vulnerabilities found".

**Being blocked is always stated.** After a block nothing can be found, and
"no vulnerabilities found" would be a false statement about security. The
scanner counts blocks and refuses to say that sentence when the result cannot
be trusted.

**Path segments are input, like parameters.** Breadcrumbs, 404 pages,
canonical links and `og:url` print the path back into the page, and a scanner
that looks only at parameters does not see this class. For each path the
existing segments are tested and one segment is appended; the latter covers
`PATH_INFO`-style routing and 404 pages that print the unknown path. On by
default; `--no-path` turns it off.

In the probe, `/`, `\`, `?`, `#`, `%` and the space must be percent-encoded
because they have structural meaning in a path. The other special characters
have to arrive unchanged; otherwise their fate in a path context cannot be
tested.

**Some XSS needs two parameters together.** Parameter `a` keeps only the left
angle bracket and parameter `b` only the right one. Tested one at a time, both
look protected. If the two reflections are adjacent, the payload can be split
in two and joined on the page. The report gives the split directly: `a=<` and
`b=svg onload=alert(1)>`. On by default; `--no-combo` turns it off.

This round only decides whether two reflections are adjacent. Context and
character survival come from the per-parameter reconnaissance. The probes used
here are purely alphanumeric, because a left angle bracket from one probe
would shift the HTML lexer state and the next parameter would be misread as
being inside a tag.

**Path injection points are folded by shape, not by path.** `/blog/post-a`
and `/blog/post-b` have the same handler behind them. The normalisation
recognises numeric IDs, UUIDs and hashes but not a slug such as
`recession-proof-retirement-tips`. A blog with more than five hundred posts
produced more than 1,700 path injection points, all for the same code.

The rule: when more than four different values have been seen at the same
position under the same parent path, that position is treated as a route
placeholder and folded from then on. Position 0 is not folded: top-level
segments separate independent applications (`/blog`, `/admin`, `/api`).

**Crawling and reconnaissance run in parallel.** Crawling a large site takes
minutes to tens of minutes. Injection points are passed to the reconnaissance
goroutines as soon as they are found.

**Running in parallel does not increase the load on the target.** The rate,
the request budget and the number of connections in flight are all managed by
one HTTP client: the rate limit is a global token bucket, and concurrency in
flight has a global gate. The guarding test is
`TestClientCapsInFlightRequests`.

The cost: the request budget is shared, so reconnaissance competes with
crawling, and on very large sites fewer pages may be crawled than in
sequential mode. `--sequential` restores the old behaviour. `--confirm` does
not run in parallel.

**Bundles are mined at three levels.** The entry page of a single-page
application often has one `<div id=app>` and one script, and not a single
link.

1. **Front-end route tables.** Configuration such as `path: "/user/:id"` is
   written in the bundle. React, Vue and Angular all end up with `path:`;
   JSX `<Route path=>` is handled separately. Placeholders are filled with `1`
   rather than a random string, because a numeric ID is more likely to exist.
2. **Lazy chunks.** The home page loads only the entry chunk; the other routes
   and API calls are in chunks that were not loaded. Their file names are in
   the entry script. Relative paths are resolved against the **script's own
   directory**, not the page address.
3. **Source maps.** `sourcesContent` holds the source before bundling and
   minification, with parameter names, route definitions and API constants as
   a person wrote them.

The three levels share a global request budget (`--deep-fetches`,
`--deep-per-host`), because chunks reference one another and without a bound
the scanner would walk the whole dependency graph.

**The command line and the UI run the same `internal/engine`.** Two
implementations would drift apart.

**No path or directory brute-forcing.** The cost is clear: a pure API host
whose root returns nothing and that has no inbound links cannot be discovered.
For such a target the scanner says which case it is, instead of suggesting a
greater depth. The right approach is to feed known URLs with `--url-file`,
which can be used on its own without a scan target.

**Archive queries follow the scope.** Archive APIs return sorted, truncated
results. Querying the registered domain for a subdomain target lets the
busiest sibling subdomain use up the quota, and everything returned is then
rejected by the scope gate. So URL sources are queried by scope, and only
subdomain sources by registered domain.

**Stored and blind XSS are opt-in.** Stored XSS detection has to put content
into the target and needs an extra round of seeding and a re-crawl of the
whole site. It is enabled with `--stored`, which prints a notice before the
scan and prefixes everything it writes with `rscan` so that it can be cleaned
up. Blind payloads are sent only when `--blind-url` is given.

**Interrupt protection.** On Ctrl+C the scanner stops taking new tasks, writes
what it has found into the report, and then exits.

---

## Command-line options

Run `./rscan --help` for the authoritative list.

### Target and scope

| Option | Default | Description |
| --- | --- | --- |
| `--scope, -s` | none | Additional hosts that may be reached; supports `*.example.com`; repeatable |
| `--include` | none | Scan only URLs matching this regular expression; repeatable |
| `--exclude` | none | Skip URLs matching this regular expression; repeatable |
| `--url-file` | none | Read known URLs from a file, one per line; can be used alone, target and scope are then derived from the list |
| `--allow-private` | off | Allow hosts that resolve to private addresses |
| `--max-hosts` | 40 | Wildcard scan: maximum number of hosts |
| `--pages-per-host` | 40 | Wildcard scan: maximum pages per host; 0 means unlimited |
| `--host-entries` | 0 (= 15) | Wildcard scan: robots/sitemap entries adopted per discovered host |
| `--host-entries-total` | 0 (= 300) | Wildcard scan: robots/sitemap entries adopted over all discovered hosts |

### Requests

| Option | Default | Description |
| --- | --- | --- |
| `--rate` | 20 | Requests per second; 0 means unlimited |
| `--concurrency, -c` | 10 | Concurrent requests; with rendering it also sets how many pages render at once |
| `--timeout` | 15s | Timeout per request |
| `--max-requests` | 60000 | Global request budget; the archive and script quotas are derived from it |
| `--max-pages` | 5000 | Maximum pages crawled |
| `--depth, -d` | 3 | Crawl depth |
| `--header, -H` | none | Extra request header; repeatable; never used as an injection point |
| `--user-agent` | Chrome | Custom User-Agent; when set, never used as an injection point |
| `--cookie` | none | Cookie header; also given to the headless browser |

### What is tested

| Option | Default | Description |
| --- | --- | --- |
| `--confirm` | off | Send attack payloads after reconnaissance and verify execution in the browser. Exposes scan signatures |
| `--test-post` | off | Also test POST forms and JSON APIs. Submits data to the target |
| `--stored` | off | Stored XSS detection. Writes data to the target; implies `--test-post` |
| `--blind-url` | none | Callback URL for blind payloads with unique IDs; prints an ID table. Sends attack payloads |
| `--param-fuzz` | off | Try candidate parameter names on known endpoints. Many requests |
| `--no-headers` | off | Do not use `Referer`, `User-Agent` and `X-Forwarded-For` as injection points |
| `--no-path` | off | Do not use URL path segments as injection points |
| `--no-combo` | off | Do not test multi-parameter combinations |
| `--no-dom` | off | Turn off DOM detection |
| `--skip-param` | none | Parameter names that are never injected; repeatable |

### Discovery

| Option | Default | Description |
| --- | --- | --- |
| `--no-passive` | off | Do not query Wayback, Common Crawl, OTX and URLScan |
| `--passive-endpoints` | 0 (auto) | Maximum endpoints adopted from the archives; 0 derives it from `--max-requests` |
| `--passive-subdomains` | off | Also collect subdomains from certificate transparency and passive DNS |
| `--no-fingerprint` | off | Turn off product detection and known entry points |
| `--sitemap-entries` | 0 (= 500) | Maximum robots/sitemap entries adopted for the target site |
| `--deep-fetches` | 0 (auto) | Global quota for lazy chunks and source maps |
| `--deep-per-host` | 0 (= 30) | Per-host quota for lazy chunks and source maps |

### Browser

| Option | Default | Description |
| --- | --- | --- |
| `--no-browser` | off | Never start the browser; also disables DOM detection and rendering |
| `--no-render` | off | Do not render pages while crawling. About three times faster, but client-rendered sites lose many entries |
| `--browser-path` | auto | Path to Chrome or Edge |
| `--browser-tabs` | 4 | Concurrent tabs of the headless browser |
| `--parallel-dom` | off | Start DOM checks while crawling, so results appear earlier |
| `--sequential` | off | Start detection only after crawling has finished |

### Output

| Option | Default | Description |
| --- | --- | --- |
| `--json` / `--html` | none | Path of the full report written at the end |
| `--out-dir` | `.` | Directory for the live output files |
| `--no-live` | off | Turn off the live output files |
| `--verbose-json` | off | Always include diagnostics in the JSON report |
| `--fail-on` | none | Exit with code 1 when a finding of this level exists: critical, high, medium or low |
| `--verbose, -v` / `--quiet, -q` | off | Detailed progress / no progress |
| `--mem-limit` | 8GiB | Soft memory limit of the process; 0 means unlimited; `GOMEMLIMIT` also works |

Exit codes: `0` normal, `1` the `--fail-on` gate was hit, `2` runtime error.

---

## Choosing parameters

Coverage is decided by two gates, `--max-requests` and `--max-pages`. **On
most sites the former is hit first.** `--depth` is rarely the bottleneck.

On one research site at depth 3 the author measured 5,491 requests for 89
pages, about 62 per page: most requests go into probing injection points, not
into fetching pages. `--max-pages` defaults to 5,000 so that the request
budget is the only control in all realistic cases; it only stops bottomless
crawls such as calendar pagination.

The budget defaults to 60,000 and was set from the largest scan measured. One
wildcard scan of a large portal crawled 1,502 pages, 4,355 endpoints and
20,584 injection points, and then had 8,522 pages to check for DOM XSS. With
the earlier budget of 20,000 the per-parameter reconnaissance used all of it
and **the DOM round did not send a single request**: the DOM result in that
report was empty, which is not the same as "no problem".

**To scan more completely, raise `--max-requests`.** When the budget runs out
the scan stops part-way and the report says so.

The cost is time. At the default rate of 20 requests per second, 60,000
requests take fifty minutes for the requests alone; with rendering and browser
verification a large target may take two or three hours. Small targets are not
affected: the budget is an upper limit, not a quota.

Upstream measurement for the case where the page limit is hit first (the same
client-rendered site, rendering on):

| depth | max-pages | Pages crawled | Endpoints | Injection points | Time |
| --- | --- | --- | --- | --- | --- |
| 2 | 10 | 10 | 34 | 59 | 34 s |
| 2 | 30 | 31 | 43 | 79 | 54 s |
| 3 | 60 | 61 | 65 | 147 | 2 min 11 s |

A combination like `--depth 5 --max-pages 25` makes depth meaningless: the
page budget is spent on the first two levels.

**The page limit removes discovery, not parameters.** Links beyond the limit
are still registered as injection points, and all injection points from
archived URLs are kept. What is lost on those pages is rendering, script
mining, runtime network capture and product detection, which are the sources
of new endpoints.

**Is rendering worth it?** At depth 2 and 30 pages:

| | Endpoints | Injection points | Time |
| --- | --- | --- | --- |
| `--no-render` | 29 | 47 | 19 s |
| Default (rendering) | 43 | 79 | 59 s |

Three times the time for 68% more injection points. It is necessary for
client-rendered sites and can be turned off for traditional server-rendered
ones.

**With rendering on, `--concurrency` controls throughput**, not
`--browser-tabs`. Rendering happens in the crawl goroutines. The number of
tabs should be **no lower** than the concurrency, or it becomes a second
bottleneck.

**`--rate` governs reconnaissance, not crawling.** While crawling, most time
is spent waiting for pages to render. Reconnaissance sends one request per
injection point: 4,076 injection points take 17 minutes at `--rate 4` and 3
minutes at `--rate 20`.

Three configurations that can be used as they are. The first is the default
case, balancing coverage and speed:

```bash
./rscan https://target.com/ --depth 3 --max-pages 200 -c 10 --browser-tabs 10
```

The second slows the pace, for targets with protection or where you do not
want to draw attention:

```bash
./rscan https://target.com/ --depth 2 --max-pages 60 -c 6 --browser-tabs 6 --rate 8
```

The third turns rendering off for speed, for server-rendered sites:

```bash
./rscan https://target.com/ --no-render --depth 4 --max-pages 400 -c 15 --rate 25
```

---

## Code structure

```
cmd/rscan/            command-line entry point
cmd/rscan-testapp/    bundled test app server
internal/
  config/      scan configuration, scope gate, browser header fingerprint
  model/       data structures passed between the layers
  block/       recognises WAF and CDN block pages
  httpx/       HTTP client bound by rate limit and request budget
  crawler/     crawling, form parsing, script mining, robots and sitemap
  fingerprint/ recognises products from responses and lists their known entry points
  passive/     archives and passive sources: Wayback, Common Crawl, OTX, URLScan, certificate transparency
  hosts/       host discovery for wildcard scans: liveness, private-address filter, merging by content
  detect/      reflection location, context state machine, character-survival probe
  payload/     selects or suggests payloads by context and surviving characters
  verify/      headless browser: rendering, runtime network capture, execution confirmation, DOM taint tracking
  scanner/     orchestration of the reconnaissance and confirmation modes
  engine/      the scan pipeline shared by the CLI and the web UI
  report/      JSON, HTML and terminal reports
  web/         server and front end of the local web UI (rscan serve)
  testapp/     bundled test app with known vulnerabilities and correctly protected endpoints
```

### Context detection

`internal/detect/context.go` is an HTML lexer state machine that gives the
syntactic position of every reflection in one pass. It covers 15 contexts. A
few points are easy to get wrong and decide the outcome:

- `</script>` ends the script block even inside a JavaScript string. A back
  end that only escapes quotes and does not filter the closing script tag is
  broken here.
- A closing tag must not re-enter the raw-text state, or everything after
  `</script>` would be treated as script.
- `<!-- -->` and `<!DOCTYPE>` end under different conditions; mixing them up
  makes every later judgement on the page wrong.
- Single-quoted, double-quoted and template strings are tracked separately;
  an escape with the wrong quote does not work.

When a parameter is reflected in several places, the report picks the one that
is easiest to exploit: bare JavaScript and event handlers are code already, a
script string needs one closing quote, and a URL attribute is limited by
protocol validation and a user click.

### Adding a payload template

Add an entry to `templates` in `internal/payload/payload.go`:

```go
{
    Name:     "html-marquee-onstart",
    Contexts: []model.Context{model.CtxHTMLText},
    Requires: []byte{chLT, chGT, chEq, chLP, chRP, chSp},
    Body:     "<marquee onstart=alert(" + phToken + ")>",
    Auto:     true,
    Note:     "alternative tag when svg and img are both blocked",
},
```

`Requires` lists the characters that must survive unchanged; the probe result
decides from it whether the entry is usable. The order of the list is the
priority. Placeholders: `{{T}}` token, `{{Q}}` the quote of the current
attribute, `{{TAG}}` the raw-text tag name, `{{IMP}}` a dynamic import of a
base64 payload.

Templates have two tiers. `TierDirect` is the plain form, short and readable.
`TierEvasive` base64-encodes the whole code so that no keyword is visible in
the request, against WAFs that block by signature. In reconnaissance mode both
tiers appear in the suggestions; in `--confirm` mode the plain form is tried
first and the evasive one only after a block.

---

## Limitations

- **WAF bypass still needs a person.** The evasion tier has one encoding
  variant. Stricter rules need mixed case, split injection or protocol-level
  tricks by hand.
- **Blind XSS cannot prove itself.** The callback arrives at your own server.
  The scanner only records where each payload was placed, so that it can be
  looked up by ID.
- **CSP is not analysed.** Under a strict CSP many payloads do not run. Policy
  strength is not parsed or reported.
- **Clicks on front-end routes are not covered.** Rendered links and runtime
  requests are captured, but asynchronous calls that need a button click are
  not.
- **JSON endpoints cannot be verified in the browser.** A JSON request body
  cannot be replayed as a form, so in `--confirm` mode such results stay at
  "probable".
- **The rate limit does not cover the browser, and there is no back-off.**
  Requests made by the headless browser bypass `--rate`, and the scanner does
  not slow down on HTTP 429.
- **No proxy flag.** The HTTP client honours `HTTP_PROXY` and `HTTPS_PROXY`;
  the headless browser gets no proxy setting from rscan.
- **Scope is host-based.** There is no allow-list for single paths; use
  `--include`, `--exclude` and `--url-file`.


---

## Development

```bash
go test ./... -timeout 40m
```

`-timeout` cannot be omitted. The `internal/scanner` package takes about
twenty minutes (many end-to-end cases start a real Chrome), and the default
timeout of `go test` is 10 minutes. A plain `go test ./...` is cut off
part-way and prints goroutine stacks and FAIL, which looks like failing tests
but is only a lack of time.

For a quick run use short mode, which skips the cases that need Chrome and
finishes in a minute or two:

```bash
go test ./... -short
```

On macOS, thirteen crawler tests are skipped in either mode because they need
more loopback addresses than `127.0.0.1`. They run on Linux and Windows.

Some cases are skipped unless turned on explicitly:

- `RSCAN_LIVE=1` connects to the archive services to check that the Wayback
  path works (about two and a half minutes, needs internet access)
- `RSCAN_REAL_JS=<path>` checks message-handler mining against a real script

Some of the key tests:

- `TestReconSendsNoAttackPayload`: reconnaissance mode sends no request with
  an attack signature
- `TestScannerNeverTouchesDangerousEndpoints`: logout and delete endpoints are
  never touched
- `TestReadOnlyDropsWritePoints`: a read-only scan keeps no POST injection
  point and counts what it skipped
- `TestPinnedHeadersAreNotInjectionPoints`: a header set by the user is never
  replaced by a probe
- `TestNoFalsePositivesOnSafePages`: correctly protected pages are not
  reported
- `TestMineEndpointsAssociatesParams`: endpoints and parameters are read from
  real URL-concatenation code
- `TestDetectsWSO2FromFaultJSON`: a product is recognised from a JSON error
  response and its vulnerable endpoint located
- `TestIsPublicDomainProtectsInternalAssets`: private targets are not sent to
  third-party archives
- `TestSameSiteRejectsLookalikes`: look-alike domains in archive results are
  rejected
- `TestLiveWriterEachLineStandsAlone`: every record written to the live file
  can be parsed on its own
- `TestURLSinkRequiresTaintAtStart`: taint in the middle of a URL is not an
  injection point
- `TestDOMCoverage`: all 17 DOM cases of the test app must be detected
- `TestBlockedScanNeverClaimsSafe`: a blocked scan never says "no
  vulnerabilities found"
- `TestHTMLReportEscapesPayloads`: the report itself cannot be broken by a
  payload

---

## Licence

[AGPL-3.0](LICENSE), as upstream.

You may use, modify and distribute it freely. One point to note: if you change
the code and offer the changed version to others as a network service, the
AGPL requires you to publish the complete modified source. Using it on your
own machine or internally does not trigger this.
