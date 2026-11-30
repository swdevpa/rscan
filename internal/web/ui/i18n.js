'use strict';

// 界面文案。
//
// 推特受众以海外为主, 所以英文是第一等公民而不是附属翻译 ——
// 两份文案都按各自语言的习惯写, 不做逐字对译。
// 默认跟随浏览器语言, 手动切过之后记住选择。
const DICT = {
  zh: {
    nav_new: '新建扫描', nav_live: '进行中', nav_history: '历史',

    new_title: '新建扫描',
    new_sub: '扫描在这台机器上运行，请求从你自己的 IP 发出',
    new_target: '目标',
    new_placeholder: 'example.com  或  https://example.com/path  或  *.example.com',
    new_start: '开始扫描', new_starting: '正在启动…',
    opt_wildcard: '通配符展开子域', opt_nobrowser: '不启动浏览器',
    opt_nopassive: '跳过历史归档', opt_nopath: '不测路径段',
    opt_nocombo: '不测多参数组合', opt_sequential: '抓完再测（不并行）',
    opt_pdom: 'DOM 与反射同扫（抢跑）',
    opt_pdom_tip: '抓取的同时就对已抓完的页面做 DOM 检测，让 DOM 结果更早出现；没来得及测的页面抓完后补测。' +
      '默认并发下提前量不大（页数多的站点才明显），会分走一部分浏览器标签页，抓取阶段可能略慢；' +
      'Windows 上会降低浏览器进程优先级；提前检测在独立的浏览器上下文里进行。' +
      '目标是覆盖与默认流程一致，但不保证完全一致：依赖浏览器状态（cookie、本地存储）的页面可能多报或漏报；' +
      '浏览器访问总数通常多 0%～3%。与「抓完再测」「不启动浏览器」同时勾选时不生效。',
    adv: '高级参数',
    f_depth: '抓取深度', f_maxpages: '最多页数', f_maxreq: '请求预算',
    f_rate: '每秒请求数', f_conc: '并发', f_cookie: 'Cookie（需要登录态时填）',
    f_pph: '每主机页数', f_pph_hint: '仅通配符扫描生效',
    adv_hint: '这些参数在点「开始扫描」的那一刻读取，扫描开始后无法修改。调大能覆盖更多页面，但耗时更长、占用内存更多。',
    adv_reset: '恢复默认',
    bad_num: (f, isRate) => isRate
      ? `「${f}」要填大于 0 的数字（留空表示用默认值）`
      : `「${f}」要填大于 0 的整数（留空表示用默认值）`,
    bad_big: (f) => `「${f}」数值太大了`,
    cookie_cleared: '目标变了，已清空 Cookie（登录态只对原来的目标有效）',
    rerun_filled: '已按上一次扫描的配置和建议值填好，检查一下再点「开始扫描」。',

    cv_title: '覆盖面提示：这次扫描被上限截断了',
    cv_title_live: '扫描还在进行，但已经撞到上限',
    cv_title_unread: '有内容没能取到',
    cv_sub: '「无发现」只对已经扫到的部分成立，不代表整个站点没有问题。',
    cv_sub_live: '已经撞到上限的那部分不会再扩大覆盖。想换参数只能停止后重新扫描（扫描不能续跑）。',
    cv_pages: (max, n) => `最多页数 ${max} 已触顶：` +
      (n > 0 ? `还有 ${Number(n).toLocaleString()} 个已发现的地址没抓取` : '之后新发现的地址不会再抓取') +
      '。这类地址 URL 上的参数仍会检测，但页面里的链接、表单、脚本不会再展开。',
    cv_pages_room: (used, total) => `请求预算只用了 ${used} / ${total}，卡住的是页数，不是预算。`,
    cv_depth: (d, n) => `抓取深度 ${d} 已触顶：${Number(n).toLocaleString()} 个地址没有继续展开。`,
    cv_host: (max, n, names) => `每主机页数 ${max} 已触顶` +
      (n > 0 ? `：${Number(n).toLocaleString()} 个地址没抓取${names ? `，主要在 ${names}` : ''}` : '') +
      '。这一道和「最多页数」是两回事，调大「最多页数」对它没有作用。',
    cv_hosts: (n, names) => `通配符展开后有 ${Number(n).toLocaleString()} 个可扫主机因主机数上限整个没扫` + (names ? `（${names}）` : '') +
      '。这个上限网页版暂时不可调，想扫剩下的请把它们作为具体子域单独扫描。',
    cv_budget: (b) => `请求预算 ${b} 已用尽：之后的注入点侦察发不出请求，进度里的「无回显」不代表没有反射，那部分没有扫过。`,
    cv_passive: (n) => `历史归档里另有 ${Number(n).toLocaleString()} 个端点因配额被整个丢弃，连注入点都没登记，比上面几条更重。配额按请求预算推算，调大「请求预算」可以放宽。`,
    cv_scripts: (n) => `${Number(n).toLocaleString()} 个站内脚本因配额没轮到读取（接口常藏在脚本里）。调大「请求预算」可以放宽。`,
    cv_deep: (n) => `另有约 ${Number(n).toLocaleString()} 个惰性分包或 source map 因深挖配额没有取回（路由和接口多半在分包里）。`,
    cv_late: (n) => `抓取主体结束后才到的 ${Number(n).toLocaleString()} 个归档种子因后到种子的页数预算（最多页数的四分之一）没有抓取，调大「最多页数」可以放宽。它们上的参数仍会检测。`,
    cv_wk: (n) => `robots.txt / sitemap 里约有 ${Number(n).toLocaleString()} 个入口没有采纳（已按形状轮转选取）。`,
    cv_wk_unread: (u) => `sitemap 索引里有 ${Number(u).toLocaleString()} 个子 sitemap 因读取上限没有读取。`,
    cv_folds: (f, r) => `另外，为了不把页数花在同一个模板的参数排列组合上，分面导航折叠了 ${Number(f).toLocaleString()} 个地址、取值路由折叠了 ${Number(r).toLocaleString()} 个地址；它们的参数照常检测。`,
    cv_unread: (n) => `${Number(n).toLocaleString()} 个站内脚本重试后仍读不下来（超时、被拦或体积超限）。这跟上限无关，调参数没用。`,
    cv_qp_off: (n, names) => `${Number(n).toLocaleString()} 个主机累计被防护设备或限流拦截多次，停掉了 DOM 的查询串探测` + (names ? `（${names}）` : '') +
      '。这些主机上片段、window.name 等不经服务端的输入源照常检测，只是“往查询串放污点”这一轮有页面没做完；其它主机不受影响。可降低速率或补充登录态后单独重扫这些主机。',
    cv_rl: (n, host, pct, inc, aux, pages, passive, wait) => `目标在限速（HTTP 429）：${Number(n).toLocaleString()} 个请求被拒` +
      (host && pct ? `（占 ${host} 请求的 ${pct}）` : '') +
      [inc ? `${Number(inc).toLocaleString()} 个探测点因此无法判断（不是「没有回显」）` : '',
        aux ? `${Number(aux).toLocaleString()} 次辅助探测（参数试探 / 组合 / 存储型 / 盲打）同样没有结论` : '',
        pages ? `${Number(pages).toLocaleString()} 个页面抓取被拒，没有引出链接和参数，却照常占用了页数额度` : '',
        passive ? `历史归档查询被限速 ${Number(passive).toLocaleString()} 次` : ''].filter(Boolean).map((x) => '；' + x).join('') +
      '。限速的响应里没有应用自己的输出，没取到、没判断的部分等于没有扫描，不能据此认为它们没有问题。' +
      (wait ? `目标在响应里要求最长等待 ${Number(wait).toLocaleString()} 秒（扫描器没有因此等待）。` : '') +
      '想更全：把每秒请求数降到 3 以内、并发降到 2~4，或请目标方放行扫描来源 IP，然后重扫。',
    cv_title_rl: '目标在限速（HTTP 429）',
    cv_sub_rl: (pages) => '没有探测点因此无法判断。' + (pages ? '但被拒的页面抓取没有取到真实内容，它们的链接和参数没被发现。' : '') +
      '「无发现」只对已经取到的部分成立。',
    cv_inferred: '这次扫描是在加入覆盖统计之前跑的，以上是根据页数和请求数推断的。',

    dg_title: '抓取账目：发现的地址去了哪里',
    dg_entry_t: '扫描没能进入站点，「无发现」说明不了任何事',
    dg_entry_redirect: (st, host, url) => `入口 ${st} → ${host}（超出作用域），扫描没有进入站点，只看到一个跳转页，站点里的页面一个都没扫过。` +
      `如果 ${host} 在授权范围内，把它作为目标单独扫描（网页版没有额外作用域选项）；单点登录还需要提供登录态 Cookie。（入口：${url}）`,
    dg_entry_status: (st, url) => `入口返回 HTTP ${st}，没有可抓取的内容，扫描只看到了这一页错误页。确认入口地址写对了，或换一个能正常打开的页面作为起点。（入口：${url}）`,
    dg_entry_3xx: (st, url) => `入口返回 ${st} 跳转，没有跟进去，扫描只看到了一个跳转页。确认入口地址写对了，或直接用跳转后的地址作为起点。（入口：${url}）`,
    dg_entry_auth: (st, url) => `入口返回 HTTP ${st}（拒绝访问），没有可抓取的内容，扫描只看到了这一页。常见原因：需要登录，请提供有效的登录态 Cookie；或被机器人防护 / WAF 按来源挡了，可降低速率、换被允许的来源 IP；也可能入口地址写错了。（入口：${url}）`,
    dg_entry_stopped: (n) => `扫描在入口页之后就被中断了，还有 ${n} 个已发现的地址排在队列里没来得及抓取，结论只覆盖了入口这一页。这不是「站点没有问题」，让扫描跑完再看。`,
    dg_entry_budget: '请求预算已用尽，扫描很可能是在入口页附近被它截断的，结论只覆盖了入口这一页。这不是「站点没有问题」，调大请求预算后重新扫描。',
    dg_unusable: (n) => `抓到的 ${n} 个页面里没有一个是站点的正常页面（全是跳转到站外、被拦截或失败），扫描没有真正进入站点，站点里的页面一个都没扫过。这不是「站点没有问题」。`,
    dg_unusable_host: (st, host, url) => `入口 ${st} → ${host}（超出作用域）。如果 ${host} 在授权范围内，把它作为目标单独扫描；单点登录还需要提供登录态 Cookie。（入口：${url}）`,
    dg_entry_only: '只抓到入口页，没有引出任何带参数的端点。可能是纯接口主机（根目录不返回内容），也可能入口被拦；加大深度没有用。「无发现」不代表站点干净。',
    dg_zero: '一个页面都没抓到。',
    dg_zero_why: (cls, n, ex) => `一个页面都没抓到。主要原因：${cls}，共 ${n} 次` + (ex ? `；例如：${ex}` : '') + '。',
    dg_c_dns: '域名解析失败', dg_c_refused: '连接被拒绝', dg_c_reset: '连接被对方重置',
    dg_c_timeout: '连接或响应超时', dg_c_tls: 'TLS 握手失败', dg_c_budget: '请求预算已用尽',
    dg_c_skipped_scope: '入口地址不在作用域内，所以一个请求都没发。',
    dg_c_skipped_dangerous: '入口地址命中了破坏性操作关键字（登出、删除一类），按只读约定不会访问，所以一个请求都没发。',
    dg_c_other: '其他网络错误',
    dg_fetch: (a, f, errs) => `页面抓取 ${a} 次，其中 ${f} 次没有拿到响应` + (errs ? `：${errs}` : '') + '。',
    dg_status: (st) => `拿到响应的抓取按状态分：${st}。`,
    dg_fold: (n, fam, tops, ovf) => `同模板折叠：${n} 个地址属于已经抓满 3 个实例的端点形状（共 ${fam} 类），没有重复抓取，它们 URL 上的参数照常检测。` +
      (ovf && ovf !== '0' ? `形状表已满，另有 ${ovf} 个折叠没能归类，类数和榜单是下限。` : '') +
      (tops ? `最多的：${tops}` : ''),
    dg_oos: (n, hosts) => `站点链接到 ${n} 个授权范围外的地址，没有访问。最多的主机：${hosts}`,
    dg_sib: (hosts) => `其中与目标同属一个域名的兄弟主机：${hosts}。如果它们也在授权范围内，想一并扫描请把它们作为目标单独扫描，或用 *.主域 通配符扫描（这只是提示，作用域不会自动放宽）。`,
    dg_excl: (n) => `${n} 个地址的主机在范围内，但被排除 / 包含规则挡下，没有访问。`,
    dg_danger: (n, ex) => `${n} 个地址命中破坏性关键字（登出、删除一类），按只读约定没有访问` + (ex ? `，例如：${ex}` : '') + '。',
    dg_left: (n, seeds) => `扫描被中断时，还有 ${n} 个已发现的地址排在队列里没来得及抓取` +
      (seeds !== '0' ? `（另有 ${seeds} 个后到的种子没来得及处理）` : '') + '。',
    dg_render: (n, f, to, br) => `浏览器渲染了 ${n} 个页面（失败 ${f}，超时 ${to}）；渲染期间浏览器自己发出 ${br} 个请求，这些请求不经过限速，也不计入请求预算。`,
    dg_stub: (n) => `${n} 个跳转到站外的 3xx 页面被送进了浏览器渲染，浏览器会一路跟到站外。`,
    cv_sug: '建议调整：',
    cv_sug_cost: '调得越大，耗时和内存占用越多。',
    cv_sug_cost_rl: '降得越低，扫描越慢，但被目标拒绝的请求越少。',
    cv_btn: '按建议填好参数，重新扫描', cv_btn_live: '按建议填好参数（不会停止当前扫描）',

    new_note: '默认只发无害探针：一个请求问清参数回显在什么语法位置、哪些特殊字符活着，' +
      '据此判断能不能注入并给出建议载荷，但<b>不发送</b>它们。' +
      '攻击载荷留给你手工打 —— 这样不会把扫描特征暴露给防护设备，也不浪费调绕过的机会。',
    recent: '最近扫描', see_all: '全部记录 →', no_findings: '无发现',

    st_pages: '页面', st_points: '注入点', st_findings: '发现',
    st_high: '高危', st_med: '中危', st_low: '低危',
    stop: '停止', stop_asked: '已请求停止',
    state_running: '进行中', state_done: '已完成', state_stopped: '已停止', state_failed: '失败',
    findings: '发现', count_n: (n) => `共 ${n} 条`,
    waiting: '正在扫描，还没有发现',
    no_console: '这次扫描的实时进度没有保留（一次扫描能产生几万条，不落盘）。<br>下面是完整的发现结果。',
    live_empty_t: '还没有正在进行的扫描', live_empty_s: '从左边「新建扫描」开始',

    h_title: '历史', h_sub: '全部记录保存在本机',
    h_target: '目标', h_state: '状态', h_found: '发现', h_started: '开始时间',
    h_delete: '删除', h_confirm: '删除这条扫描记录？',
    h_empty_t: '还没有扫描记录', h_empty_s: '跑完第一个目标后会出现在这里',

    l_copy: '复制', l_copied: '已复制',

    lk_title: '需要从启动时打印的地址进入',
    lk_sub: '这不是授权, 是一道防跨站的本机凭据',
    lk_how: '回到启动 rscan 的那个终端, 把带 token= 的完整地址复制出来重新打开。服务只听回环地址, 但本机浏览器里任何一个页面都能往回环发请求 —— 没有这道凭据, 你随手打开的某个网站就能驱动这台扫描器去扫任意目标, 用的还是你自己的 IP。',

    need_target: '请填写扫描目标',
    copy_fail: '复制失败，请手动选中',
    found_toast: (n, sev, param) => `发现 #${n}  ${sev}  ${param}`,

    sev_critical: '严重', sev_high: '高危', sev_medium: '中危', sev_low: '低危', sev_info: '提示',
    kind_reflected: '反射型', kind_dom: 'DOM 型', kind_stored: '存储型', kind_blind: '盲打型',
    d_url: '地址', d_param: '参数', d_context: '上下文', d_kept: '存活字符',
    d_filtered: '被过滤', d_flow: '数据流',
    d_payloads: '建议手工验证（扫描器并未发送）',
    d_probe: '探针地址', d_curl: '复现命令', d_evidence: '证据',
    tag_crawl: '抓取', tag_probe: '探测',

    // 可调的固定上限（高级参数）。默认值与以前完全一样；调大只会按你的要求多发有界的请求、多占内存。
    cap_intro: '下面五项是固定上限，覆盖面提示撞到它们时会点名。留空或保持默认与以前完全一样；调大只会多发有界的请求、多占内存。',
    f_auto: '自动',
    f_deepf: '深挖配额·全局', f_deepf_hint: '惰性分包 / source map 的全局名额。留空 = 按请求预算自动（千分之二，30~300）。每个名额是一次请求外加内存里的一份脚本正文；最多填 5000，实际不超过请求预算的十分之一。',
    f_deepp: '深挖配额·每主机', f_deepp_hint: '单个主机的深挖名额，默认 30，最多填 500。仍受全局名额限制；每个名额是一次请求外加内存。',
    f_smap: '站点入口数', f_smap_hint: '目标站点 robots.txt / sitemap 最多采纳的入口数，默认 500，最多填 50000。每个入口是排进第一层的一个页面，也占页数和请求预算；实际不超过「最多页数」的一半、请求预算的二十分之一。',
    f_hostn: '主机入口数·每主机', f_hostn_hint: '仅通配符扫描生效。每个已发现主机最多采纳的入口数，默认 15，最多填 200；与该主机自己的页数配额分同一份，不超过「每主机页数」的一半。',
    f_hostt: '主机入口数·合计', f_hostt_hint: '仅通配符扫描生效。所有已发现主机合计采纳的入口数，默认 300，最多填 5000；调大后实际不超过请求预算的五十分之一。',
    bad_cap: (f, max) => `「${f}」最大只能填 ${max}`,
    cv_cap_old: '可以在「高级参数」里调大对应的上限（深挖配额 / 站点入口数 / 主机入口数）。',
    cv_deep_adv: (d) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (d.need_global > 0) {
        p.push(`全局配额现为 ${n(d.limit)}，把「${t('f_deepf')}」加大到 ≥ ${n(d.need_global)}` +
          (!(d.over_global > 0) ? `（和「${t('f_deepp')}」一起调：单调每主机份额会占用全局名额，排在后面的主机会被挤掉）` : '') +
          (d.max_effective_global && d.need_global > d.max_effective_global
            ? `（当前请求预算下最多生效 ${n(d.max_effective_global)}，要更多请同时加大「请求预算」）` : ''));
      }
      if (d.over_host > 0) p.push(`每主机份额现为 ${n(d.host_share)}，把「${t('f_deepp')}」加大到 ≥ ${n(d.need_host)}`);
      if (d.over_bytes > 0) p.push(`另有 ${n(d.over_bytes)} 个被累计体积上限（${d.bytes_cap_mb} MB）挡下，这一道是内存与流量的底线，没有选项`);
      return p.join('；') + '。每个名额是一次请求外加内存，调得越大越慢、越占内存。';
    },
    cv_wk_adv: (s) => {
      const n = (x) => Number(x).toLocaleString();
      return `目标站点：采纳上限现为 ${n(s.cap)}，把「${t('f_smap')}」加大到 ≥ ${n(s.need)}` +
        (s.max_effective && s.need > s.max_effective
          ? `（当前设置下最多生效 ${n(s.max_effective)}，受${s.bound_by === 'max_requests' ? '「请求预算」的二十分之一' : '「最多页数」的一半'}限制，要更多请同时加大它）` : '') + '。';
    },
    cv_wkh_adv: (h) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (h.per_host_dropped > 0) {
        p.push(h.per_host_bound_by_pages
          ? `每主机入口数被「每主机页数」的一半压在 ${n(h.per_host)}，要先加大「每主机页数」`
          : `每主机现为 ${n(h.per_host)}，把「${t('f_hostn')}」加大到 ≥ ${n(h.need_per_host)}` +
            (h.max_effective_per_host && h.need_per_host > h.max_effective_per_host
              ? `（受「每主机页数」的一半限制，当前最多生效 ${n(h.max_effective_per_host)}，要更多请同时加大「每主机页数」）` : ''));
      }
      if (h.need_total > 0) {
        p.push(`合计现为 ${n(h.total)}，把「${t('f_hostt')}」加大到 ≥ ${n(h.need_total)}` +
          (h.max_effective_total && h.need_total > h.max_effective_total
            ? `（当前请求预算下最多生效 ${n(h.max_effective_total)}，要更多请同时加大「请求预算」）` : ''));
      }
      return '已发现的主机：' + p.join('；') + '。';
    },
  },

  en: {
    nav_new: 'New scan', nav_live: 'Live', nav_history: 'History',

    new_title: 'New scan',
    new_sub: 'Scans run on this machine. Traffic comes from your own IP.',
    new_target: 'Target',
    new_placeholder: 'example.com   https://example.com/path   *.example.com',
    new_start: 'Start scan', new_starting: 'Starting…',
    opt_wildcard: 'Expand subdomains', opt_nobrowser: 'No headless browser',
    opt_nopassive: 'Skip web archives', opt_nopath: 'Skip path segments',
    opt_nocombo: 'Skip multi-param combos', opt_sequential: 'Crawl first, then scan',
    opt_pdom: 'Scan DOM alongside crawl (early start)',
    opt_pdom_tip: 'Runs DOM checks on already-crawled pages while the crawl is still running so DOM results appear ' +
      'earlier; pages not tested in time are completed after the crawl. At default concurrency the head start is small ' +
      '(noticeable mainly on sites with many pages). It takes a share of the browser tabs, so the crawl may be a little slower; ' +
      'it lowers browser process priority on Windows and runs the early checks in a separate browser context. ' +
      'The aim is the same coverage as the default mode, but it is not guaranteed to be identical: pages whose behaviour depends on ' +
      'browser state (cookies, local storage) may produce extra or missing findings. Browser page loads usually rise by 0-3%. ' +
      'Ignored together with "Crawl first, then scan" or "No headless browser".',
    adv: 'Advanced',
    f_depth: 'Crawl depth', f_maxpages: 'Max pages', f_maxreq: 'Request budget',
    f_rate: 'Requests / sec', f_conc: 'Concurrency', f_cookie: 'Cookie (for authenticated scans)',
    f_pph: 'Pages per host', f_pph_hint: 'Wildcard scans only',
    adv_hint: 'These values are read once, when you press Start, and cannot be changed while the scan runs. ' +
      'Larger values cover more pages but take longer and use more memory.',
    adv_reset: 'Reset to defaults',
    bad_num: (f, isRate) => isRate
      ? `“${f}” must be a number greater than 0 (leave empty for the default)`
      : `“${f}” must be a whole number greater than 0 (leave empty for the default)`,
    bad_big: (f) => `“${f}” is too large`,
    cookie_cleared: 'Target changed — cookie cleared (a session only applies to the target it was entered for)',
    rerun_filled: 'Filled in from the previous scan plus the suggested values. Check them, then press Start.',

    cv_title: 'Coverage notice: this scan hit a limit',
    cv_title_live: 'The scan is still running, but it has hit a limit',
    cv_title_unread: 'Some content could not be fetched',
    cv_sub: '“No findings” only holds for what was actually scanned — it does not mean the whole site is clean.',
    cv_sub_live: 'Whatever hit a limit will not grow any further. To change a limit, stop and start a new scan (scans cannot be resumed).',
    cv_pages: (max, n) => `Max pages (${max}) reached: ` +
      (n > 0 ? `${Number(n).toLocaleString()} discovered URLs were not fetched` : 'newly discovered URLs will no longer be fetched') +
      '. Parameters on such URLs are still tested, but their links, forms and scripts are no longer followed.',
    cv_pages_room: (used, total) => `Only ${used} of ${total} requests were used — the page limit was the bottleneck, not the budget.`,
    cv_depth: (d, n) => `Crawl depth (${d}) reached: ${Number(n).toLocaleString()} URLs were not expanded.`,
    cv_host: (max, n, names) => `Pages per host (${max}) reached` +
      (n > 0 ? `: ${Number(n).toLocaleString()} URLs skipped${names ? `, mostly on ${names}` : ''}` : '') +
      '. This is separate from “Max pages” — raising “Max pages” does not help here.',
    cv_hosts: (n, names) => `${Number(n).toLocaleString()} scannable hosts were skipped entirely because of the host-count limit` + (names ? ` (${names})` : '') +
      '. It is not adjustable in the web UI yet; scan those subdomains individually instead.',
    cv_budget: (b) => `Request budget (${b}) exhausted: later parameter probing could not send requests, so “no reflection” in the progress log does not mean nothing reflects — that part was never scanned.`,
    cv_passive: (n) => `${Number(n).toLocaleString()} more archive endpoints were dropped by the quota and never registered as injection points — heavier than the items above. The quota scales with the request budget; raise it to relax this.`,
    cv_scripts: (n) => `${Number(n).toLocaleString()} in-site scripts were not read because of the script quota (endpoints often hide in scripts). Raising the request budget relaxes it.`,
    cv_deep: (n) => `About ${Number(n).toLocaleString()} lazy chunks or source maps were not fetched because of the deep-mining quota (routes and endpoints mostly live in chunks).`,
    cv_late: (n) => `${Number(n).toLocaleString()} archive seeds that arrived after the main crawl were not fetched because of their page budget (a quarter of Max pages); raising Max pages relaxes it. Their parameters are still tested.`,
    cv_wk: (n) => `About ${Number(n).toLocaleString()} robots.txt / sitemap entries were not adopted (chosen round-robin by shape).`,
    cv_wk_unread: (u) => `${Number(u).toLocaleString()} child sitemaps in a sitemap index were not read because of the read limit.`,
    cv_folds: (f, r) => `Also, to avoid spending pages on parameter permutations of one template, faceted navigation folded ${Number(f).toLocaleString()} URLs and value-routed pages folded ${Number(r).toLocaleString()}; their parameters are still tested.`,
    cv_unread: (n) => `${Number(n).toLocaleString()} in-site scripts still could not be read after retries (timeouts, blocks or size). This is unrelated to any limit; adjusting parameters will not help.`,
    cv_qp_off: (n, names) => `${Number(n).toLocaleString()} hosts blocked or rate-limited us repeatedly, so the DOM query-string probe was switched off for them and part of it was skipped` + (names ? ` (${names})` : '') +
      '. Fragment, window.name and other inputs that never reach the server are still tested on those hosts; only the "taint in the query string" round was not completed on some pages. Other hosts are unaffected. Lower the rate or add a session and rescan those hosts on their own.',
    cv_rl: (n, host, pct, inc, aux, pages, passive, wait) => `The target is rate limiting (HTTP 429): ${Number(n).toLocaleString()} requests were refused` +
      (host && pct ? ` (${pct} of the requests to ${host})` : '') +
      [inc ? `${Number(inc).toLocaleString()} probe points are inconclusive because of it (this is not "no reflection")` : '',
        aux ? `${Number(aux).toLocaleString()} auxiliary probes (param discovery / combo / stored / blind) were inconclusive too` : '',
        pages ? `${Number(pages).toLocaleString()} page fetches were refused, so they yielded no links or parameters but still used up page quota` : '',
        passive ? `archive queries were rate limited ${Number(passive).toLocaleString()} times` : ''].filter(Boolean).map((x) => '; ' + x).join('') +
      '. A rate-limited response carries none of the application\'s own output, so whatever was not fetched or judged was effectively not scanned and must not be read as clean. ' +
      (wait ? `The target asked for waits of up to ${Number(wait).toLocaleString()} s (the scanner did not wait). ` : '') +
      'For fuller coverage: lower requests/sec to 3 or less, lower concurrency to 2-4, or ask the owner to allow-list the scan source IP, then rescan.',
    cv_title_rl: 'The target is rate limiting (HTTP 429)',
    cv_sub_rl: (pages) => 'No probe point was left inconclusive. ' + (pages ? 'Refused page fetches returned no real content, so their links and parameters were not discovered. ' : '') +
      '“No findings” only holds for what was actually fetched.',
    cv_inferred: 'This scan ran before coverage tracking existed; the above is inferred from page and request counts.',

    dg_title: 'Crawl ledger: where discovered URLs went',
    dg_entry_t: 'The scan never got inside the site — “no findings” means nothing here',
    dg_entry_redirect: (st, host, url) => `The entry answered ${st} → ${host} (out of scope), so the scan did not enter the site; it only saw a redirect stub and scanned none of the site's pages. ` +
      `If ${host} is within your authorisation, scan it as its own target (the web UI has no extra-scope option); for single sign-on you also need a session cookie. (Entry: ${url})`,
    dg_entry_status: (st, url) => `The entry returned HTTP ${st} with nothing to crawl, so the scan only saw this one error page. Check the entry URL, or start from a page that opens normally. (Entry: ${url})`,
    dg_entry_3xx: (st, url) => `The entry returned a ${st} redirect that was not followed, so the scan only saw the redirect stub. Check the entry URL, or start from the redirect target. (Entry: ${url})`,
    dg_entry_auth: (st, url) => `The entry returned HTTP ${st} (access denied) with nothing to crawl, so the scan only saw this one page. Usual causes: login required — supply a valid session cookie; or bot protection / a WAF blocked the source — lower the rate or use an allowed source IP; or the entry URL is wrong. (Entry: ${url})`,
    dg_entry_stopped: (n) => `The scan was stopped right after the entry page with ${n} discovered URLs still queued and never fetched, so the result only covers the entry page. This does not mean the site is fine — let the scan run to the end.`,
    dg_entry_budget: 'The request budget ran out, so the scan was most likely cut short near the entry page and the result only covers that one page. This does not mean the site is fine — raise the request budget and rescan.',
    dg_unusable: (n) => `Of the ${n} pages fetched, none was a normal page of the site (all were redirects to an outside host, blocked, or failed), so the scan never got inside the site and scanned none of its pages. This does not mean the site is fine.`,
    dg_unusable_host: (st, host, url) => `The entry answered ${st} → ${host} (out of scope). If ${host} is within your authorisation, scan it as a separate target; for single sign-on, also supply a session cookie. (Entry: ${url})`,
    dg_entry_only: 'Only the entry page was fetched and it linked to no parameterised endpoint. It may be an API-only host (empty root), or the entry may be blocked; a larger depth will not help. “No findings” does not mean the site is clean.',
    dg_zero: 'Not a single page was fetched.',
    dg_zero_why: (cls, n, ex) => `Not a single page was fetched. Main cause: ${cls}, ${n} times` + (ex ? `; for example: ${ex}` : '') + '.',
    dg_c_dns: 'DNS lookup failed', dg_c_refused: 'connection refused', dg_c_reset: 'connection reset by peer',
    dg_c_timeout: 'connect / response timeout', dg_c_tls: 'TLS handshake failed', dg_c_budget: 'request budget exhausted',
    dg_c_skipped_scope: 'The entry URL is outside the scope, so no request was sent.',
    dg_c_skipped_dangerous: 'The entry URL contains a destructive-action keyword (logout, delete…) and is never visited under the read-only rule, so no request was sent.',
    dg_c_other: 'other network error',
    dg_fetch: (a, f, errs) => `${a} page fetches, ${f} of them got no response` + (errs ? `: ${errs}` : '') + '.',
    dg_status: (st) => `Fetches that did get a response, by status: ${st}.`,
    dg_fold: (n, fam, tops, ovf) => `Folded by template: ${n} URLs belong to endpoint shapes that already had 3 instances fetched (${fam} shapes) and were not fetched again; parameters on them are still tested.` +
      (ovf && ovf !== '0' ? ` The shape table is full: ${ovf} more folds could not be classified, so the shape count and the ranking are lower bounds.` : '') +
      (tops ? ` Largest: ${tops}` : ''),
    dg_oos: (n, hosts) => `The site links to ${n} URLs outside the authorised scope; none were visited. Top hosts: ${hosts}`,
    dg_sib: (hosts) => `Sibling hosts under the same domain as the target: ${hosts}. If they are also within your authorisation, scan them as separate targets or use a *.domain wildcard (a hint only — the scope is never widened automatically).`,
    dg_excl: (n) => `${n} URLs are on an in-scope host but were blocked by exclude / include rules and not visited.`,
    dg_danger: (n, ex) => `${n} URLs matched a destructive-action keyword (logout, delete…) and were not visited under the read-only rule` + (ex ? `, e.g. ${ex}` : '') + '.',
    dg_left: (n, seeds) => `When the scan was stopped, ${n} discovered URLs were still queued and never fetched` +
      (seeds !== '0' ? ` (plus ${seeds} late seeds not yet processed)` : '') + '.',
    dg_render: (n, f, to, br) => `The browser rendered ${n} pages (${f} failed, ${to} timed out); during rendering it sent ${br} requests of its own, which bypass the rate limit and are not counted against the request budget.`,
    dg_stub: (n) => `${n} redirects to an outside host were sent to the browser for rendering; the browser follows them off-site.`,
    cv_sug: 'Suggested: ',
    cv_sug_cost: 'Larger values take longer and use more memory.',
    cv_sug_cost_rl: 'Lower values make the scan slower, but fewer requests get refused.',
    cv_btn: 'Fill in suggested values and rescan', cv_btn_live: 'Fill in suggested values (does not stop this scan)',

    new_note: 'By default only a harmless probe is sent. One request reveals where a parameter ' +
      'is reflected and which special characters survive — enough to judge injectability and ' +
      'suggest payloads, <b>without sending them</b>. Firing the actual payload is left to you, ' +
      'so you never burn the target\'s WAF on a signature, or lose the chance to craft a bypass.',
    recent: 'Recent scans', see_all: 'View all →', no_findings: 'No findings',

    st_pages: 'Pages', st_points: 'Inj. points', st_findings: 'Findings',
    st_high: 'High', st_med: 'Medium', st_low: 'Low',
    stop: 'Stop', stop_asked: 'Stop requested',
    state_running: 'Running', state_done: 'Completed', state_stopped: 'Stopped', state_failed: 'Failed',
    findings: 'Findings', count_n: (n) => `${n} total`,
    waiting: 'Scanning — nothing found yet',
    no_console: 'Live progress is not kept for finished scans (a single scan emits tens of thousands of lines).<br>The full findings are below.',
    live_empty_t: 'No scan running', live_empty_s: 'Start one from “New scan”',

    h_title: 'History', h_sub: 'Everything is stored on this machine',
    h_target: 'Target', h_state: 'Status', h_found: 'Findings', h_started: 'Started',
    h_delete: 'Delete', h_confirm: 'Delete this scan?',
    h_empty_t: 'No scans yet', h_empty_s: 'Your first scan will show up here',

    l_copy: 'Copy', l_copied: 'Copied',

    lk_title: 'Open the address printed at startup',
    lk_sub: 'Not a licence — a local anti-CSRF credential',
    lk_how: 'Go back to the terminal where you started rscan and reopen the full address, the one carrying token=. The server only listens on loopback, but any page in your browser can reach loopback too: without this credential, any site you happen to visit could drive this scanner at targets of its choosing, from your own IP.',

    need_target: 'Enter a target',
    copy_fail: 'Copy failed — select the text manually',
    found_toast: (n, sev, param) => `Finding #${n}  ${sev}  ${param}`,

    sev_critical: 'Critical', sev_high: 'High', sev_medium: 'Medium', sev_low: 'Low', sev_info: 'Info',
    kind_reflected: 'Reflected', kind_dom: 'DOM', kind_stored: 'Stored', kind_blind: 'Blind',
    d_url: 'URL', d_param: 'Parameter', d_context: 'Context', d_kept: 'Chars kept',
    d_filtered: 'Filtered', d_flow: 'Data flow',
    d_payloads: 'Verify by hand (the scanner did not send these)',
    d_probe: 'Probe URL', d_curl: 'Reproduce', d_evidence: 'Evidence',
    tag_crawl: 'crawl', tag_probe: 'probe',

    // Adjustable fixed caps (advanced). Defaults are exactly as before; raising one only adds bounded requests and memory.
    cap_intro: 'The five fields below are fixed caps; the coverage notice names them when they bind. Leaving them empty or at the default behaves exactly as before; raising one only adds bounded requests and memory use.',
    f_auto: 'auto',
    f_deepf: 'Deep-mining quota · global', f_deepf_hint: 'Global number of lazy chunks / source maps fetched. Empty = automatic from the request budget (0.2%, 30–300). Each one is a request plus a script body in memory; max 5000, and never more than a tenth of the request budget.',
    f_deepp: 'Deep-mining quota · per host', f_deepp_hint: 'Per-host share of the deep-mining quota. Default 30, max 500. Still limited by the global quota; each one is a request plus memory.',
    f_smap: 'Site entries (robots/sitemap)', f_smap_hint: 'Entries adopted from the target site robots.txt / sitemap. Default 500, max 50,000. Each entry is a page queued on the first level and also costs page and request budget; never more than half of Max pages or a twentieth of the request budget.',
    f_hostn: 'Host entries · per host', f_hostn_hint: 'Wildcard scans only. Entries adopted per discovered host. Default 15, max 200; shares the host page quota and is capped at half of Pages per host.',
    f_hostt: 'Host entries · total', f_hostt_hint: 'Wildcard scans only. Entries adopted across all discovered hosts. Default 300, max 5,000; once raised, never more than a fiftieth of the request budget.',
    bad_cap: (f, max) => `“${f}” can be at most ${max}`,
    cv_cap_old: 'You can raise the matching cap under Advanced (deep-mining quota / site entries / host entries).',
    cv_deep_adv: (d) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (d.need_global > 0) {
        p.push(`global quota is ${n(d.limit)}: raise “${t('f_deepf')}” to ≥ ${n(d.need_global)}` +
          (!(d.over_global > 0) ? ` (raise it together with “${t('f_deepp')}”: raising only the per-host share eats the global quota and squeezes out later hosts)` : '') +
          (d.max_effective_global && d.need_global > d.max_effective_global
            ? ` (at most ${n(d.max_effective_global)} takes effect under this request budget; raise the budget too for more)` : ''));
      }
      if (d.over_host > 0) p.push(`per-host share is ${n(d.host_share)}: raise “${t('f_deepp')}” to ≥ ${n(d.need_host)}`);
      if (d.over_bytes > 0) p.push(`${n(d.over_bytes)} more were stopped by the cumulative size cap (${d.bytes_cap_mb} MB), a memory/traffic floor with no option`);
      return p.join('; ') + '. Each one is a request plus memory: larger is slower and heavier.';
    },
    cv_wk_adv: (s) => {
      const n = (x) => Number(x).toLocaleString();
      return `Target site: the adoption cap is ${n(s.cap)}; raise “${t('f_smap')}” to ≥ ${n(s.need)}` +
        (s.max_effective && s.need > s.max_effective
          ? ` (at most ${n(s.max_effective)} takes effect now, limited by ${s.bound_by === 'max_requests' ? 'a twentieth of the request budget' : 'half of Max pages'}; raise that too for more)` : '') + '.';
    },
    cv_wkh_adv: (h) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (h.per_host_dropped > 0) {
        p.push(h.per_host_bound_by_pages
          ? `per-host entries are held at ${n(h.per_host)} by half of Pages per host; raise Pages per host first`
          : `per-host cap is ${n(h.per_host)}: raise “${t('f_hostn')}” to ≥ ${n(h.need_per_host)}` +
            (h.max_effective_per_host && h.need_per_host > h.max_effective_per_host
              ? ` (limited by half of Pages per host: at most ${n(h.max_effective_per_host)} takes effect now; raise Pages per host too for more)` : ''));
      }
      if (h.need_total > 0) {
        p.push(`total cap is ${n(h.total)}: raise “${t('f_hostt')}” to ≥ ${n(h.need_total)}` +
          (h.max_effective_total && h.need_total > h.max_effective_total
            ? ` (at most ${n(h.max_effective_total)} takes effect under this request budget; raise the budget too for more)` : ''));
      }
      return 'Discovered hosts: ' + p.join('; ') + '.';
    },
  },
};

// 参数位置也来自后端的枚举值, 同样两种语言都要能翻。
//
// 以前是原样打印, 界面上会出现"postMessage (fragment)"这种自相矛盾的写法 ——
// postMessage 根本不在 URL 上。位置判定已经修过, 这里把翻译补齐。
const LOC_NAMES = {
  zh: {
    query: '查询参数', form: '表单字段', json: 'JSON 字段', multipart: 'multipart 字段',
    header: '请求头', cookie: 'Cookie', path: '路径',
    fragment: 'URL 片段', browser: '浏览器端输入源',
  },
  en: {
    query: 'Query parameter', form: 'Form field', json: 'JSON field', multipart: 'Multipart field',
    header: 'Request header', cookie: 'Cookie', path: 'Path',
    fragment: 'URL fragment', browser: 'Browser-side source',
  },
};

// 上下文名称单独列: 它们来自后端的枚举值, 两种语言都要能翻。
const CTX_NAMES = {
  zh: {
    html_text: 'HTML 文本', html_comment: 'HTML 注释', attr_double: '双引号属性',
    attr_single: '单引号属性', attr_unquoted: '无引号属性', attr_name: '属性名',
    tag_name: '标签名', url_attr: 'URL 属性',
    script_string: '脚本字符串', script_template: '模板字符串',
    script_regex: '正则字面量', script_block: '脚本块', script_comment: '脚本注释',
    script_data: '脚本数据块 (不执行)',
    event_handler: '事件处理器', rcdata: '原文区', style_block: '样式',
    unknown: '前端渲染',
  },
  en: {
    html_text: 'HTML text', html_comment: 'HTML comment', attr_double: 'Double-quoted attribute',
    attr_single: 'Single-quoted attribute', attr_unquoted: 'Unquoted attribute', attr_name: 'Attribute name',
    tag_name: 'Tag name', url_attr: 'URL attribute',
    script_string: 'JS string', script_template: 'Template literal',
    script_regex: 'Regex literal', script_block: 'Script block', script_comment: 'Script comment',
    script_data: 'Script data block (not executed)',
    event_handler: 'Event handler', rcdata: 'RCDATA', style_block: 'Style',
    unknown: 'Client-side render',
  },
};

// 后端推来的进度结果是中文的。英文界面下按原文映射, 映射不到就原样显示 ——
// 宁可露出一句中文, 也好过把结果吞掉。
const RESULT_MAP = {
  '无回显': 'no reflection',
  '无法判断 (被限速)': 'inconclusive (rate limited)',
  ' (目标限速, 可能未送达)': ' (target rate limited, may not have arrived)',
  '目标在限速 (HTTP': 'target rate limiting (HTTP',
  ', 被拒': ', refused',
  ' (目标在限速, 这页没取到真实内容)': ' (target rate limiting, no real content)',
  '有回显但已正确转义': 'reflected but encoded',
  '可注入': 'injectable',
  '被拦截': 'blocked',
  '两处回显拼不到一起': 'not adjacent',
  '发现组合注入点': 'combinable injection point',
  '被防护设备拦截': 'blocked by WAF',
  '状态': 'status',
  '条链接': 'links',
  '个参数': 'params',
  '非 HTML 或错误页': 'not HTML or error page',
};

function pickLang() {
  const saved = localStorage.getItem('rscan_lang');
  if (saved === 'zh' || saved === 'en') return saved;
  // This fork defaults to English; the switch in the sidebar still offers Chinese.
  return 'en';
}

let LANG = pickLang();

function t(key, ...args) {
  const v = (DICT[LANG] || DICT.en)[key];
  if (v === undefined) return key;
  return typeof v === 'function' ? v(...args) : v;
}

function setLang(l) {
  LANG = l;
  localStorage.setItem('rscan_lang', l);
  document.documentElement.lang = l === 'zh' ? 'zh-CN' : 'en';
}

// tResult 翻译后端推来的进度短语。
function tResult(s) {
  if (LANG === 'zh' || !s) return s;
  let out = s;
  for (const [zh, en] of Object.entries(RESULT_MAP)) out = out.split(zh).join(en);
  return out;
}
