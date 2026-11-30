'use strict';

// 凭据从地址栏取一次就存起来, 随后从地址栏抹掉 ——
// 留在那里的话, 截图分享和浏览器历史都会把它带出去。
const TOKEN = (() => {
  const u = new URL(location.href);
  const t = u.searchParams.get('token');
  if (t) {
    sessionStorage.setItem('rscan_token', t);
    u.searchParams.delete('token');
    history.replaceState(null, '', u.pathname + u.search + u.hash);
    return t;
  }
  return sessionStorage.getItem('rscan_token') || '';
})();

const $ = (s, r = document) => r.querySelector(s);
const main = $('#main');
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    headers: { 'X-Rscan-Token': TOKEN, 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const ct = r.headers.get('content-type') || '';
  const body = ct.includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw new Error((body && body.error) || ('HTTP ' + r.status));
  return body;
}

// 发现成批到达时会连着弹很多次提示。提示本身是 fixed 定位的元素,
// 每次改 class 都要重新合成一层, 连着弹几十次一样会拖累渲染。
// 半秒内最多弹一次, 漏掉的那几条反正下面的列表里都有。
let lastToast = 0;
let toastTimer;
function toast(msg, isErr) {
  const now = Date.now();
  if (!isErr && now - lastToast < 500) return;
  lastToast = now;
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = 'toast'), 2800);
}

const state = { view: 'new', scanId: null, es: null, meta: null };

// ---------- 导航与语言 ----------
function paintChrome() {
  document.querySelectorAll('nav button').forEach((b) => {
    const lbl = b.querySelector('.lbl');
    if (lbl) lbl.textContent = t('nav_' + b.dataset.v);
    b.classList.toggle('on', b.dataset.v === state.view);
  });
  const sw = $('#langSwitch');
  if (sw) sw.querySelectorAll('button').forEach((b) =>
    b.classList.toggle('on', b.dataset.lang === LANG));
}

function go(view, id) {
  if (state.es) { state.es.close(); state.es = null; }
  conBuf = []; conEl = null; statsDirty = null; fdBuf = [];
  state.view = view;
  if (id !== undefined) state.scanId = id;
  paintChrome();
  render();
}

function render() {
  if (state.locked) return viewLocked();
  if (state.view === 'new') return viewNew();
  if (state.view === 'live') return viewLive();
  if (state.view === 'history') return viewHistory();
}

// ---------- 新建扫描 ----------
const DEFAULTS = { depth: 3, maxPages: 5000, maxRequests: 60000, rate: 20, concurrency: 10, pagesPerHost: 200,
  // 五个可调的固定上限 (默认值与 Go 端 crawler.Default* 同一份, 由 defaults_test 钉住);
  // deepFetches 的默认是 0 = 按请求预算自动推算, 输入框里留空显示。
  deepFetches: 0, deepPerHost: 30, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 300 };
// 这五个上限允许填的最大值 (与 Go 端 crawler.Max*Opt 同一份, 后端也会校验)。
const CAP_MAX = { deepFetches: 5000, deepPerHost: 500, sitemapEntries: 50000, hostEntries: 200, hostEntriesTotal: 5000 };
const CAP_KEYS = Object.keys(CAP_MAX);
const ADV_KEYS = ['depth', 'maxPages', 'maxRequests', 'rate', 'concurrency', 'pagesPerHost', ...CAP_KEYS];
const ADV_LABEL = {
  depth: 'f_depth', maxPages: 'f_maxpages', maxRequests: 'f_maxreq',
  rate: 'f_rate', concurrency: 'f_conc', pagesPerHost: 'f_pph',
  deepFetches: 'f_deepf', deepPerHost: 'f_deepp', sitemapEntries: 'f_smap',
  hostEntries: 'f_hostn', hostEntriesTotal: 'f_hostt',
};
const FLAG_KEYS = ['wildcard', 'noBrowser', 'noPassive', 'noPath', 'noCombo', 'sequential', 'parallelDom'];
const FLAG_LABEL = {
  wildcard: 'opt_wildcard', noBrowser: 'opt_nobrowser', noPassive: 'opt_nopassive',
  noPath: 'opt_nopath', noCombo: 'opt_nocombo', sequential: 'opt_sequential',
  parallelDom: 'opt_pdom',
};
// 需要多说两句的开关: 鼠标悬停时显示。
const FLAG_TIP = { parallelDom: 'opt_pdom_tip' };

// 表单草稿: 切到别的页面再回来、切换语言之后, 填过的内容还在。
//
// 只放内存, 刷新页面就回到默认值 —— 不落盘是有意的: 参数一旦被手滑输错
// (历史里有过 31、311 这种在预填的 3 后面追加数字的记录), 存下来会一直带到
// 以后每一次扫描, 比丢掉草稿糟得多。
//
// 开始扫描成功后整份草稿清空, 跟原来"每次都是一张白表"一致: 通配符、不启动浏览器
// 这类会改变扫描范围和覆盖面的开关, 不能悄悄带到下一次扫描里。
//
// cookie 是登录态, 只对填它时的那个目标有效。目标一改就清掉它 (cookieFor 记着它属于谁),
// 否则"再扫一次"之后把目标改成别的站, A 站的会话就被原样发给了 B 站。
const draft = { target: '', cookie: '', cookieFor: '', adv: {}, flags: {}, notice: false };
const resetDraft = () => {
  draft.target = ''; draft.cookie = ''; draft.cookieFor = '';
  draft.adv = {}; draft.flags = {}; draft.notice = false;
};

function viewNew() {
  const cur = (k) => (draft.adv[k] !== undefined ? draft.adv[k] : DEFAULTS[k]);
  // 留空 (清掉了输入框) 等于默认, 不算改动过。
  const anyMod = ADV_KEYS.some((k) => String(cur(k)).trim() !== '' && String(cur(k)) !== String(DEFAULTS[k]));
  main.innerHTML = `
  <div class="head"><div>
    <h1>${esc(t('new_title'))}</h1>
    <div class="sub">${esc(t('new_sub'))}</div>
  </div></div>

  ${draft.notice ? `<div class="note" style="margin:0 0 16px">${esc(t('rerun_filled'))}</div>` : ''}
  <div class="card">
    <label for="target">${esc(t('new_target'))}</label>
    <div class="target-row">
      <input id="target" type="text" placeholder="${esc(t('new_placeholder'))}" value="${esc(draft.target)}" autofocus>
      <button class="btn" id="go">${esc(t('new_start'))}</button>
    </div>

    <div class="checks">
      ${FLAG_KEYS.map((k) => chk(k, t(FLAG_LABEL[k]))).join('')}
    </div>

    <details class="adv"${anyMod || draft.notice || draft.cookie ? ' open' : ''}>
      <summary>${esc(t('adv'))}</summary>
      <div class="advbar">
        <span class="muted">${esc(t('adv_hint'))}</span>
        <a href="#" id="advReset" style="display:none">${esc(t('adv_reset'))}</a>
      </div>
      <div class="grid">
        ${num('depth', t('f_depth'), cur('depth'))}
        ${num('maxPages', t('f_maxpages'), cur('maxPages'))}
        ${num('maxRequests', t('f_maxreq'), cur('maxRequests'))}
        ${num('rate', t('f_rate'), cur('rate'))}
        ${num('concurrency', t('f_conc'), cur('concurrency'))}
        ${num('pagesPerHost', t('f_pph'), cur('pagesPerHost'), t('f_pph_hint'))}
      </div>
      <div class="advbar"><span class="muted">${esc(t('cap_intro'))}</span></div>
      <div class="grid">
        ${CAP_KEYS.map((k) => num(k, t(ADV_LABEL[k]), cur(k), t(ADV_LABEL[k] + '_hint'))).join('')}
      </div>
      <div style="margin-top:14px">
        <label for="cookie">${esc(t('f_cookie'))}</label>
        <input id="cookie" type="text" placeholder="name=value; other=value" value="${esc(draft.cookie)}">
      </div>
    </details>
  </div>

  <div class="note" style="margin-top:18px">${t('new_note')}</div>
  <div id="recent"></div>`;
  draft.notice = false;

  $('#go').addEventListener('click', startScan);
  $('#target').addEventListener('keydown', (e) => { if (e.key === 'Enter') startScan(); });
  $('#target').addEventListener('input', (e) => {
    draft.target = e.target.value;
    // 目标换了, 登录态就不再适用: 清掉并说一声, 别让它悄悄跟着去了别的站。
    if (draft.cookie && draft.cookieFor && draft.target.trim() !== draft.cookieFor) {
      draft.cookie = ''; draft.cookieFor = '';
      $('#cookie').value = '';
      toast(t('cookie_cleared'), true);
    }
  });
  $('#cookie').addEventListener('input', (e) => {
    draft.cookie = e.target.value;
    draft.cookieFor = draft.target.trim();
  });
  document.querySelectorAll('.chk').forEach((l) => {
    const i = l.querySelector('input');
    const sync = () => l.classList.toggle('on', i.checked);
    i.addEventListener('change', () => { sync(); draft.flags[i.id] = i.checked; });
    sync();
  });

  const paintAdv = () => {
    const mod = ADV_KEYS.filter((k) => {
      const el = $('#' + k);
      const changed = !!el && el.value.trim() !== '' && el.value.trim() !== el.dataset.def;
      if (el) el.classList.toggle('mod', changed);
      return changed;
    });
    $('#advReset').style.display = mod.length ? '' : 'none';
  };
  document.querySelectorAll('.adv input[type=number]').forEach((el) => {
    el.addEventListener('input', () => { draft.adv[el.id] = el.value; paintAdv(); });
    // 点进去就整段选中: 输入框里预填的是默认值, 不选中的话直接打字会追加在后面,
    // 3 就变成 31 —— 历史里已经有过好几次。
    let fresh = false;
    el.addEventListener('focus', () => { fresh = true; el.select(); });
    el.addEventListener('mouseup', (e) => { if (fresh) { e.preventDefault(); fresh = false; } });
  });
  $('#advReset').addEventListener('click', (e) => {
    e.preventDefault();
    draft.adv = {};
    // 深挖全局配额的默认是"自动": 输入框回到留空, 不写一个 0。
    ADV_KEYS.forEach((k) => { const el = $('#' + k); if (el) el.value = k === 'deepFetches' ? '' : DEFAULTS[k]; });
    paintAdv();
  });
  paintAdv();
  loadRecent();
}

const chk = (id, label) =>
  `<label class="chk"${FLAG_TIP[id] ? ` title="${esc(t(FLAG_TIP[id]))}"` : ''}>` +
  `<input type="checkbox" id="${id}"${draft.flags[id] ? ' checked' : ''}>` +
  `<span>${esc(label)}</span></label>`;
// rate 允许小数 (每秒 0.5 个也合理), 其余都是正整数。
const num = (id, label, cur, hint) => {
  const isRate = id === 'rate';
  // 深挖全局配额的默认是"自动" (0): 输入框留空并写上占位提示, 不把一个 0 摆在那里。
  const auto = id === 'deepFetches' && Number(cur) === 0;
  const cap = CAP_MAX[id] ? ` max="${CAP_MAX[id]}"` : '';
  return `<div><label for="${id}">${esc(label)}</label>
    <input id="${id}" type="number" min="${isRate ? '0.1' : '1'}"${cap} step="${isRate ? 'any' : '1'}"
      inputmode="${isRate ? 'decimal' : 'numeric'}" value="${auto ? '' : esc(cur)}"${auto ? ` placeholder="${esc(t('f_auto'))}"` : ''} data-def="${DEFAULTS[id]}">
    ${hint ? `<div class="hint">${esc(hint)}</div>` : ''}</div>`;
};

// 参数上限: 后端是 32 位以上的整数, 再大的数经 JSON 传过去会变成
// "1e+21" 这种 Go 解析不了的写法, 报一句谁也看不懂的错。21 亿远超任何合理取值。
const MAX_PARAM = 2147483647;

// readAdvanced 读高级参数, 不合法就当场报错并停在那个输入框上, 返回 null。
//
// 原来是 Number(v) || 默认值: 填 0 悄悄变成默认、填小数被后端 400 打回一句
// 看不懂的话、填负数被后端悄悄忽略 —— 使用者以为设了, 实际没设。
// 留空仍然表示"用默认值", 这一条保留。
function readAdvanced() {
  const out = {};
  for (const k of ADV_KEYS) {
    const el = $('#' + k);
    if (!el) continue;
    const raw = String(el.value).trim();
    // <input type=number> 里填了 1e、+5 这类不成形的东西时, value 会变成空串,
    // 但输入框里明明还显示着它 —— 这不是"留空", 得当成非法输入报出来。
    const junk = el.validity && el.validity.badInput;
    if (raw === '' && !junk) { out[k] = DEFAULTS[k]; continue; }
    const n = Number(raw);
    const isRate = k === 'rate';
    // 深挖全局配额允许明写 0 (= 自动), 其余都要大于 0。
    const zeroOk = k === 'deepFetches' && n === 0;
    const bad = junk || !Number.isFinite(n) || (n <= 0 && !zeroOk) || (!isRate && !Number.isInteger(n)) ||
      (isRate && n < 0.1);
    const tooBig = !bad && n > MAX_PARAM;
    // 五个固定上限各有自己的最大值 (再大没有意义, 后端同样会拒绝)。
    const overCap = !bad && !tooBig && CAP_MAX[k] !== undefined && n > CAP_MAX[k];
    if (bad || tooBig || overCap) {
      const det = $('details.adv');
      if (det) det.open = true;
      toast(overCap ? t('bad_cap', t(ADV_LABEL[k]), Number(CAP_MAX[k]).toLocaleString())
        : tooBig ? t('bad_big', t(ADV_LABEL[k])) : t('bad_num', t(ADV_LABEL[k]), isRate), true);
      el.focus();
      return null;
    }
    out[k] = n;
  }
  return out;
}

// loadRecent 在新建页下面列出最近几次扫描。
//
// 既是常用入口 —— 同一个目标往往要反复扫 —— 也免得这一页下半截空着,
// 一个只有输入框的页面看着像没做完。
async function loadRecent() {
  try {
    const list = (await api('/api/scans')).slice(0, 5);
    const box = $('#recent');
    if (!list.length || !box) return;
    box.innerHTML = `
      <div class="head" style="margin:30px 0 12px">
        <h1 style="font-size:15px">${esc(t('recent'))}</h1>
        <a href="#" id="allScans" class="muted">${esc(t('see_all'))}</a>
      </div>
      <table><tbody>${list.map((s) => `
        <tr class="click" data-id="${esc(s.id)}">
          <td style="font-family:var(--mono);font-size:12.5px;color:var(--fg)">${esc(s.target)}</td>
          <td style="width:104px">${statePill(s.state)}</td>
          <td style="width:116px">${sevBadges(s.severity)}</td>
          <td style="width:146px" class="muted">${new Date(s.started).toLocaleString()}</td>
        </tr>`).join('')}</tbody></table>`;
    box.querySelectorAll('tr.click').forEach((tr) =>
      tr.addEventListener('click', () => go('live', tr.dataset.id)));
    $('#allScans').addEventListener('click', (e) => { e.preventDefault(); go('history'); });
  } catch { /* 首次启动没有历史, 这一块不出现就好 */ }
}

const statePill = (st) =>
  `<span class="pill ${st}"><span class="dot"></span>${esc(t('state_' + st) || st)}</span>`;

function sevBadges(sev) {
  const bits = ['critical', 'high', 'medium', 'low']
    .filter((k) => sev && sev[k]).map((k) => `<span class="sev ${k}">${sev[k]}</span>`);
  return bits.join(' ') || `<span class="muted">${esc(t('no_findings'))}</span>`;
}

async function startScan() {
  const btn = $('#go');
  // 回车不经过按钮的 disabled, 按键连发或连按两下会各发一次请求, 白耗免费版的每日次数。
  if (!btn || btn.disabled) return;
  const target = $('#target').value.trim();
  if (!target) { toast(t('need_target'), true); return; }
  // 参数不合法就在这里停住, 按钮保持可点 —— 先禁用再校验的话, 报完错按钮就死了。
  const adv = readAdvanced();
  if (!adv) return;
  const body = { target, cookie: ($('#cookie') || {}).value || '', ...adv };
  FLAG_KEYS.forEach((k) => { const el = $('#' + k); if (el) body[k] = el.checked; });
  // 校验和禁用之间没有 await, 连点两下也只会发出一次请求。
  btn.disabled = true; btn.textContent = t('new_starting');
  try {
    const r = await api('/api/scans', { method: 'POST', body: JSON.stringify(body) });
    resetDraft();
    await loadMeta();
    go('live', r.id);
  } catch (e) {
    toast(e.message, true);
    btn.disabled = false; btn.textContent = t('new_start');
  }
}

// ---------- 实时视图 ----------
function viewLive() {
  if (!state.scanId) {
    main.innerHTML = emptyBox(t('live_empty_t'), t('live_empty_s'));
    return;
  }
  main.innerHTML = `
  <div class="head">
    <div><h1 id="lvTarget">…</h1><div class="sub" id="lvSub"></div><div class="chips" id="lvOpts"></div></div>
    <div style="display:flex;gap:8px;align-items:center">
      <span id="lvState"></span>
      <button class="btn ghost" id="lvStop">${esc(t('stop'))}</button>
    </div>
  </div>
  <div id="lvCover"></div>
  <div class="stats" id="lvStats"></div>
  <div class="console" id="lvConsole"></div>
  <div class="head" style="margin:24px 0 12px">
    <h1 style="font-size:15px">${esc(t('findings'))}</h1>
    <span class="muted" id="lvCount"></span>
  </div>
  <div id="lvFindings"></div>`;

  $('#lvStop').addEventListener('click', async () => {
    try { await api(`/api/scans/${state.scanId}/stop`, { method: 'POST' }); toast(t('stop_asked')); }
    catch (e) { toast(e.message, true); }
  });

  const live = {
    counts: { crit: 0, high: 0, med: 0, low: 0 }, findings: 0,
    pages: 0, probes: 0,
    // 同一条发现会从两条路来: 详情接口给的历史, 以及 SSE 重放的历史事件。
    // 按编号去重, 否则页面上每条都会出现两遍。
    seen: new Set(),
    // 统计卡片的数字节点, 第一次画完就缓存下来。
    cells: null,
    // 详情接口给的整份记录 (含这次扫描实际用的参数), 以及进行中已撞顶的上限。
    scan: null,
    caps: new Set(),
  };
  const con = $('#lvConsole');
  let pinned = true;
  let warnRun = false; // 正处在一段引擎提醒里
  con.addEventListener('scroll', () => {
    pinned = con.scrollTop + con.clientHeight >= con.scrollHeight - 30;
  });
  drawStats(live);
  showWaiting();

  // 详情是异步取的: 取的过程中使用者可能已经切去看别的扫描了。
  // 不认这个就会把 A 的标题、参数和覆盖面提示写到 B 的页面上。
  const scanId = state.scanId;
  const stale = () => state.scanId !== scanId || state.view !== 'live';

  api('/api/scans/' + scanId).then((s) => {
    if (stale()) return;
    $('#lvTarget').textContent = s.target;
    $('#lvSub').textContent = new Date(s.started).toLocaleString();
    live.scan = s;
    (s.capHits || []).forEach((k) => live.caps.add(k));
    // 参数和覆盖面提示是附加信息: 它们出任何问题都不能连累下面发现列表的绘制。
    try {
      $('#lvOpts').innerHTML = optsChips(s.opts);
      renderCover(live);
    } catch (e) { console.error(e); }
    setState(s.state);
    // 进度事件不落盘 (一次大扫描几万条), 所以看历史扫描时实时计数是空的。
    // 用留档的摘要补上, 否则会显示成"页面 0 注入点 0", 像是什么都没做。
    if (s.summary) {
      live.pages = s.summary.pages || 0;
      live.probes = s.summary.injection_points || 0;
    }
    (s.findings || []).forEach((f, i) => addFinding(f, i + 1, live));
    drawStats(live);
    settleConsole(s.state);
  }).catch((e) => toast(e.message, true));

  const es = new EventSource(`/api/scans/${scanId}/stream?token=${encodeURIComponent(TOKEN)}`);
  state.es = es;
  es.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    const d = ev.data || {};
    if (ev.kind === 'log') {
      // 提示/警告/注意开头的是引擎的上限提醒, 用醒目的颜色: 满屏进度里它很容易被滚走。
      // 提醒都是"抬头一行 + 缩进的几行说明", 说明行跟着抬头一起变色。
      const txt = ev.text || '';
      if (/^(提示|警告|注意|Hint|Warning|Note)[:：]/.test(txt)) warnRun = true;
      else if (!(warnRun && /^\s{4,}\S/.test(txt))) warnRun = false;
      if (txt) line(con, 'log ' + (warnRun ? 'warn' : ''), '', txt, '', pinned);
    } else if (ev.kind === 'cap') {
      // 上限撞顶了: 控制台里那句会被冲走, 这里在页面顶部留一块不会滚走的提示。
      live.caps.add(ev.text);
      try { renderCover(live); } catch (e) { console.error(e); }
    } else if (ev.kind === 'crawl') {
      live.pages = d.done;
      line(con, '', t('tag_crawl'), `${d.done}/${d.queued}  ${d.url}`, tResult(d.note), pinned);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'probe') {
      // 取最大值而不是直接赋值: 检测分好几个阶段 (逐参数侦察、多参数组合、DOM),
      // 每个阶段的计数都从一重新数。直接赋值的话, 扫到最后会显示成
      // 最后那个阶段的两三个, 看起来像是白扫了一场。
      if (d.done > live.probes) live.probes = d.done;
      const hit = /可注入|发现|已确认|injectable|combinable|confirmed/i.test(d.result || '');
      line(con, '', d.stage || t('tag_probe'),
        `${d.done}/${d.total || '?'}  ${d.url}  ${d.param || ''}`, tResult(d.result), pinned, hit);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'finding') {
      addFinding(d.finding, d.seq, live, true);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'state') {
      setState(ev.text);
      if (ev.text !== 'running') {
        es.close(); state.es = null; settleConsole(ev.text);
        // 结束时引擎才汇总出完整的覆盖情况 (哪道上限截断了多少), 重取一次记录来画。
        // 打开时就已经是结束状态的历史扫描不用再取: 详情里本来就有, 白白多传一份全部发现。
        if (!live.scan || live.scan.state === 'running') {
          api('/api/scans/' + scanId).then((s) => {
            if (stale()) return;
            live.scan = s;
            try { renderCover(live); } catch (e) { console.error(e); }
          }).catch(() => { /* 取不到就保留进行中那份提示 */ });
        }
      }
    }
  };
  es.onerror = () => { es.close(); state.es = null; };

  function showWaiting() {
    const box = $('#lvFindings');
    if (box && !box.children.length) {
      box.innerHTML = `<div class="waiting" id="lvWait">
        <span class="spin"></span>${esc(t('waiting'))}</div>`;
    }
  }
  // settleConsole 处理"扫描已结束但控制台是空的"。
  //
  // 进度事件不落盘, 翻看历史扫描时控制台什么都没有。留着一个高框看着像界面坏了,
  // 说清楚为什么空比空着强。同时把等待占位换成"没有发现"。
  function settleConsole(st) {
    if (st === 'running') return;
    if (!con.querySelector('.ln')) {
      con.classList.add('settled');
      con.innerHTML = `<div class="muted" style="padding:20px;text-align:center">${t('no_console')}</div>`;
    }
    // 这个函数会被调两次: 详情接口判定"已结束"一次, SSE 的状态事件再一次。
    // 所以必须可重入 —— 直接写 textContent 就够了, 它会把转圈那个元素一并清掉。
    const w = $('#lvWait');
    if (w) w.textContent = t('no_findings');
  }
  function setState(st) {
    $('#lvState').innerHTML = statePill(st);
    $('#lvStop').style.display = st === 'running' ? '' : 'none';
  }
  // 统计只在第一次建结构, 之后逐个改数字。
  //
  // 原来每帧重建一次 innerHTML, 实测 1.76 毫秒 —— 扫描期间每帧都跑,
  // 白白吃掉整帧预算的十分之一, 而六个数字里通常只有一两个变了。
  //
  // 缓存挂在 live 上而不是用局部 let: 函数声明会提升, 但 let 不会,
  // 而 drawStats 在声明这一行之前就被调用了 —— 那样会抛"初始化前无法访问"。
  function drawStats(l) {
    const box = $('#lvStats');
    if (!box) return;
    const vals = [l.pages, l.probes, l.findings,
      l.counts.high + l.counts.crit, l.counts.med, l.counts.low];
    if (!l.cells || !box.children.length) {
      box.innerHTML =
        stat(t('st_pages'), 0) + stat(t('st_points'), 0) + stat(t('st_findings'), 0) +
        stat(t('st_high'), 0, 'high') + stat(t('st_med'), 0, 'med') + stat(t('st_low'), 0);
      l.cells = [...box.querySelectorAll('.v')];
    }
    for (let i = 0; i < l.cells.length; i++) {
      const v = String(vals[i] || 0);
      if (l.cells[i].textContent !== v) l.cells[i].textContent = v;
    }
    const c = $('#lvCount');
    const txt = l.findings ? t('count_n', l.findings) : '';
    if (c && c.textContent !== txt) c.textContent = txt;
  }
  // 发现也攒到同一帧再插。
  //
  // 一条一条 insertAdjacentHTML 会让整个列表重新布局, 实测每次 3.5 毫秒;
  // 发现成批到达时 (比如批量探测完一个端点) 就是连续几十次重排。
  function addFinding(f, seq, l, isNew) {
    if (!f || l.seen.has(seq)) return;
    l.seen.add(seq);
    l.findings++;
    const s = f.severity || 'low';
    if (s === 'critical') l.counts.crit++;
    else if (s === 'high') l.counts.high++;
    else if (s === 'medium') l.counts.med++;
    else l.counts.low++;
    pendFinding(findingHTML(f, seq));
    if (isNew) toast(t('found_toast', seq, t('sev_' + s), f.param || ''));
  }
}

const stat = (k, v, cls) =>
  `<div class="stat ${cls || ''}"><div class="k">${esc(k)}</div><div class="v">${v || 0}</div></div>`;

// ---------- 这次扫描用的参数 / 覆盖面提示 ----------

// optsChips 把这次扫描实际用的参数列在标题下面。
//
// 参数只在点开始的那一刻读一次, 之后没法改; 要是界面上不显示, 使用者就没法
// 确认"我改的那个数到底有没有带进去"。后端留档的是引擎实际采用的值。
function optsChips(o) {
  if (!o) return '';
  const chip = (k, v) => `<span class="chip">${k ? `<i>${esc(k)}</i>` : ''}${esc(v)}</span>`;
  const fmt = (n) => Number(n).toLocaleString();
  const bits = [];
  if (o.depth > 0) bits.push(chip(t('f_depth'), o.depth));
  if (o.maxPages > 0) bits.push(chip(t('f_maxpages'), fmt(o.maxPages)));
  if (o.maxRequests > 0) bits.push(chip(t('f_maxreq'), fmt(o.maxRequests)));
  if (o.rate > 0) bits.push(chip(t('f_rate'), o.rate));
  if (o.concurrency > 0) bits.push(chip(t('f_conc'), o.concurrency));
  if (o.wildcard && o.pagesPerHost > 0) bits.push(chip(t('f_pph'), o.pagesPerHost));
  // 五个固定上限只列改过的 (默认值不占地方); 留档里的是使用者填的值。
  CAP_KEYS.forEach((k) => {
    if (o[k] > 0 && o[k] !== DEFAULTS[k]) bits.push(chip(t(ADV_LABEL[k]), fmt(o[k])));
  });
  FLAG_KEYS.filter((k) => o[k]).forEach((k) => bits.push(chip('', t(FLAG_LABEL[k]))));
  return bits.join('');
}

// coverageOf 取出这次扫描被哪些上限截断了, 没有就返回 null。
//
// 三种来源, 可信度依次递减: 结束后引擎留档的确切统计; 老记录 (加这个统计之前跑的)
// 只能凭页数和请求数粗推; 进行中只有引擎实时报过的"撞顶了"。
function coverageOf(s, caps) {
  const sm = s.summary;
  const o = s.opts || {};
  let c;
  if (sm && sm.coverage) {
    c = { ...sm.coverage };
  } else if (sm) {
    c = { inferred: true };
    if (o.maxPages > 0 && sm.pages >= o.maxPages) c.pages_capped = -1;
    if (o.maxRequests > 0 && sm.requests >= o.maxRequests) c.budget_exhausted = true;
  } else {
    c = { live: s.state === 'running' };
    if (caps.has('pages')) c.pages_capped = -1;
    if (caps.has('host')) c.host_pages_capped = -1;
    if (caps.has('budget')) c.budget_exhausted = true;
  }
  const any = c.pages_capped || c.depth_capped || c.host_pages_capped || c.hosts_dropped ||
    c.passive_dropped || c.scripts_over_quota || c.scripts_unread || c.budget_exhausted ||
    c.deep_over_quota || c.late_seeds_capped || c.well_known_dropped || c.sitemaps_unread ||
    c.query_probe_off_count || c.probes_inconclusive || c.aux_inconclusive || c.rate_limit_sustained;
  return any ? c : null;
}

// suggest 给出建议调整的参数。只是建议, 填进表单之后由使用者决定点不点开始。
//
// 页数撞顶时, 请求预算是探测和抓取共用的一池: 放开页数会让抓取多花预算,
// 已经用掉一半以上的话得一起调大, 否则页数放开了, 预算先见底, 反而把后面的侦察饿死。
// 建议值的天花板。一路点"按建议调大重扫"会每次都乘 4 乘 3, 几轮下来就是几十万页、
// 上百万请求 —— 而页面和请求越多, 一次扫描占的内存越大 (这个项目出过单进程提交
// 48 GB 的事故)。到了天花板就不再建议更大的, 真要更大使用者自己在表单里填。
const SUG_MAX = { maxPages: 50000, maxRequests: 300000, pagesPerHost: 2000, depth: 10, ...CAP_MAX };

function suggest(cov, o, sm) {
  const cur = (k) => (o[k] > 0 ? o[k] : DEFAULTS[k]);
  const nice = (n) => Number(Number(n).toPrecision(2));
  const s = {};
  let needBudget = false;
  // 后到的归档种子的页数预算是最多页数的四分之一, 调大最多页数会一起放宽它。
  if (cov.pages_capped || cov.late_seeds_capped) {
    s.maxPages = nice(cur('maxPages') * 4);
    if (sm && sm.requests > cur('maxRequests') * 0.5) needBudget = true;
  }
  if (cov.depth_capped) s.depth = cur('depth') + 2;
  if (cov.host_pages_capped) s.pagesPerHost = nice(cur('pagesPerHost') * 4);
  if (cov.budget_exhausted || cov.passive_dropped || cov.scripts_over_quota ||
      cov.deep_over_quota || needBudget) {
    s.maxRequests = nice(cur('maxRequests') * 3);
  }
  // 可调的固定上限: 引擎留档的撞顶分账 (cap_advice) 里有"想全部采纳需要多大", 直接建议那个数。
  // 受请求预算 / 页数压着的取"当前设置下最多生效的值" —— 填更大的数也不会多生效, 那时面板文字
  // 会另外说明要同时加大预算或页数。老记录没有分账就不建议这几项, 只在文字里指路。
  const adv = (cov && cov.cap_advice) || {};
  if (adv.deep) {
    // need_global 只在"全局配额挡了人"或"调大每主机份额会吃光全局名额"时才有 (引擎算好的):
    // 后一种情形要和每主机份额一起建议, 否则单调每主机份额会把排在后面的主机挤掉。
    if (adv.deep.need_global > 0) {
      s.deepFetches = Math.min(adv.deep.need_global, adv.deep.max_effective_global || adv.deep.need_global);
    }
    if (adv.deep.over_host > 0 && adv.deep.need_host > 0) s.deepPerHost = adv.deep.need_host;
  }
  if (adv.sitemap && adv.sitemap.need > 0) {
    s.sitemapEntries = Math.min(adv.sitemap.need, adv.sitemap.max_effective || adv.sitemap.need);
  }
  if (adv.host_entries) {
    const h = adv.host_entries;
    // 受「每主机页数」一半压着的取"当前设置下最多生效的值": 填更大的也不会多生效 (面板文字另外说明要同时加大每主机页数)。
    if (h.per_host_dropped > 0 && !h.per_host_bound_by_pages && h.need_per_host > 0) {
      s.hostEntries = Math.min(h.need_per_host, h.max_effective_per_host || h.need_per_host);
    }
    // need_total 是按"每主机调到建议值之后"重算的合计需求; 合计比现在大才建议 (每主机上限调大会让合计撞顶时也算)。
    if (h.need_total > 0 && h.need_total > h.total) {
      s.hostEntriesTotal = Math.min(h.need_total, h.max_effective_total || h.need_total);
    }
  }
  // 超过天花板的压到天花板; 已经不比现在大的就不建议了。
  for (const k of Object.keys(s)) {
    s[k] = Math.min(s[k], SUG_MAX[k]);
    if (s[k] <= cur(k)) delete s[k];
  }
  // 目标在限速时是反方向的建议 (调小速率和并发), 不能走上面那道"只许调大"的筛子。
  Object.assign(s, rateLimitSuggest(cov, cur));
  return s;
}

// ---------- 限速提示 (RL1L) ----------
//
// 目标限速 (HTTP 429, 或带 Retry-After 的 503) 时, 扫描器没有等待、重试或降速, 发出的请求与以前一样;
// 被拒的页面没有引出链接和参数, 被拒的探测点既不是"没有回显"也不是"防护有效", 都不能被读成"干净"。
// 主机名来自目标站点, 是不可信输入; 这里只拼文字, 渲染时由调用方统一过 esc()。

const rlNum = (x) => { const n = Number(x); return Number.isFinite(n) && n > 0 ? n : 0; };

// rateLimitInfo 从覆盖留档里取出限速的摘要; 没有值得说的限速 (偶发的不会被留档) 返回 null。
function rateLimitInfo(cov) {
  const inc = rlNum(cov.probes_inconclusive);
  const aux = rlNum(cov.aux_inconclusive);
  if (!(inc || aux || cov.rate_limit_sustained)) return null;
  const hosts = Array.isArray(cov.rate_limited_hosts) ? cov.rate_limited_hosts.filter((h) => h && typeof h === 'object') : [];
  const top = hosts[0];
  const cnt = top ? rlNum(top.count) : 0;
  const reqs = top ? rlNum(top.requests) : 0;
  let pct = '';
  if (cnt > 0 && reqs > 0) { const p = Math.floor(cnt * 100 / reqs); pct = p >= 1 ? p + '%' : '<1%'; }
  let wait = 0;
  for (const h of hosts) wait = Math.max(wait, rlNum(h.retry_after_s));
  return {
    n: rlNum(cov.rate_limited_requests),
    host: top && top.host != null ? String(top.host) : '',
    pct, inc, aux, pages: rlNum(cov.rate_limited_pages), passive: rlNum(cov.passive_rate_limited), wait,
  };
}

function rateLimitItem(cov) {
  const i = rateLimitInfo(cov);
  return i ? t('cv_rl', i.n, i.host, i.pct, i.inc, i.aux, i.pages, i.passive, i.wait) : '';
}

// rateLimitSuggest: 每秒请求数降到 3、并发降到 3; 已经不比它大的不建议。没有值得说的限速时什么都不建议。
function rateLimitSuggest(cov, cur) {
  if (!rateLimitInfo(cov)) return {};
  const s = {};
  if (cur('rate') > 3) s.rate = 3;
  if (cur('concurrency') > 3) s.concurrency = 3;
  return s;
}

// ---------- 抓取账目 (summary.diagnostics) ----------
//
// 它回答"没看到的东西为什么没看到": 入口有没有进站点、发现的地址为什么没抓、抓取健不健康、
// 浏览器渲染花了多少。和上面的覆盖提示是两回事 —— 折叠、站外链接这类计数几乎每次扫描都非零,
// 不是"被上限截断", 所以单独成块, 没有任何上限撞顶时也照样显示。
// 老记录没有这一项: 一律按没有处理, 什么都不画。
//
// 这几个函数都是纯函数 (只返回字符串, 不碰 DOM); 文案由 t() 拼好, 最后统一过 esc(),
// 站点上来的主机名、地址、错误文本都当不可信输入对待。

const DG_CLASSES = ['dns', 'refused', 'reset', 'timeout', 'tls', 'budget', 'skipped_scope', 'skipped_dangerous'];
const dgArr = (x) => (Array.isArray(x) ? x : []);
const dgNum = (x) => Number(x) || 0;
const dgStr = (x) => (x == null ? '' : String(x));
const dgClass = (c) => t('dg_c_' + (DG_CLASSES.includes(c) ? c : 'other'));

// dgNoUsable 与 Go 端 Diagnostics.NoUsablePage 同一个判据: 抓取有过结果, 但拿到的响应全是跳到站外的
// 3xx 存根或被拦的 (其余是失败), 一个正常页面都没有。这时页数、端点数多少都不能说明扫描进过站点
// (入口带查询串 302 到单点登录也会登记一个端点; 一批页面全是同一个站外的存根时页数也不止 1)。
function dgNoUsable(d) {
  const f = d && d.fetch && typeof d.fetch === 'object' ? d.fetch : null;
  if (!f) return false;
  const st = dgArr(f.status).filter((x) => x && dgNum(x.count) > 0);
  if (st.some((x) => x.bucket !== '3xx_outscope' && x.bucket !== 'blocked')) return false;
  return st.length > 0 || dgNum(f.failures) > 0;
}

// dgStopped: 扫描是被中断 / 被请求预算截断的 (账目里有排队中的地址, 或预算用尽) 时返回说明, 否则空串。
// 这时再说"纯接口主机、加大深度没有用"就是错的 (与 Go 端 Summary.stoppedCause 同一个判据)。
function dgStopped(d, sm) {
  const c = d.crawl && typeof d.crawl === 'object' ? d.crawl : null;
  const parts = [];
  if (c && (dgNum(c.leftover_at_stop) > 0 || dgNum(c.leftover_seeds) > 0)) {
    parts.push(t('dg_entry_stopped', dgNum(c.leftover_at_stop)));
  }
  if (sm.coverage && typeof sm.coverage === 'object' && sm.coverage.budget_exhausted) parts.push(t('dg_entry_budget'));
  return parts.join(' ');
}

// diagEntry 返回"扫描没能进入站点"的整段说明, 入口正常 (或抓到了不止一页) 时返回空串。
function diagEntry(d, sm) {
  const pages = dgNum(sm.pages);
  const pageOnly = pages <= 1 && dgNum(sm.endpoints) === 0;
  const unusable = dgNoUsable(d);
  if (!pageOnly && !unusable) return '';
  const entries = dgArr(d.entry).filter((e) => e && typeof e === 'object');
  if (pages === 0) {
    // 只有所有入口都被挡在门外才说"一个请求都没发"; 有入口真的发过请求时看抓取失败的主要原因。
    const isSkip = (e) => e.error_class === 'skipped_scope' || e.error_class === 'skipped_dangerous';
    const skipped = entries.find(isSkip);
    if (skipped && !entries.some((e) => !isSkip(e))) return t('dg_zero') + ' ' + dgClass(skipped.error_class);
    const top = d.fetch && dgArr(d.fetch.errors)[0];
    if (top) return t('dg_zero_why', dgClass(top.class), dgNum(top.count), dgStr(top.example));
    return t('dg_zero');
  }
  const off = entries.find((e) => e.redirect_host);
  if (!pageOnly) {
    // 抓到了页面 (甚至登记了端点), 但一个正常页面都没有。
    const stopped = dgStopped(d, sm);
    return t('dg_unusable', pages) + (off ? ' ' + t('dg_unusable_host', dgNum(off.status), dgStr(off.redirect_host), dgStr(off.url)) : '') +
      (stopped ? ' ' + stopped : '');
  }
  if (off) return t('dg_entry_redirect', dgNum(off.status), dgStr(off.redirect_host), dgStr(off.url));
  const auth = entries.find((e) => (dgNum(e.status) === 401 || dgNum(e.status) === 403) && !e.blocked);
  if (auth) return t('dg_entry_auth', dgNum(auth.status), dgStr(auth.url));
  const bad = entries.find((e) => dgNum(e.status) >= 400 && !e.blocked);
  if (bad) return t('dg_entry_status', dgNum(bad.status), dgStr(bad.url));
  const jump = entries.find((e) => dgNum(e.status) >= 300 && dgNum(e.status) < 400);
  if (jump) return t('dg_entry_3xx', dgNum(jump.status), dgStr(jump.url));
  // 被中断 / 被预算截断的扫描不是"纯接口主机" (与 Go 端同序: 先看入口自己的落点, 再看这个)。
  const stopped = dgStopped(d, sm);
  if (stopped) return stopped;
  return t('dg_entry_only');
}

// diagLines 把账目拆成界面上的几行说明, 没有可说的就是空数组。
function diagLines(d, sm) {
  const out = [];
  const fmt = (n) => Number(n).toLocaleString();
  const c = d.crawl && typeof d.crawl === 'object' ? d.crawl : null;
  const f = d.fetch && typeof d.fetch === 'object' ? d.fetch : null;
  const r = d.render && typeof d.render === 'object' ? d.render : null;

  // 抓取健康度: 有失败, 或只抓到入口页时才说 (正常扫描里每次都说一遍只是噪声)。
  if (f && (dgNum(f.failures) > 0 || dgNum(sm.pages) <= 1 || dgNoUsable(d))) {
    const errs = dgArr(f.errors).map((e) => `${dgClass(e && e.class)} ${fmt(dgNum(e && e.count))}`).join(', ');
    out.push(t('dg_fetch', fmt(dgNum(f.attempts)), fmt(dgNum(f.failures)), errs));
    const st = dgArr(f.status).map((x) => `${dgStr(x && x.bucket)} ${fmt(dgNum(x && x.count))}`).join(', ');
    if (st) out.push(t('dg_status', st));
  }
  if (c) {
    if (dgNum(c.sig_folded) > 0) {
      const tops = dgArr(c.top_folds).slice(0, 3).map((x) =>
        `${dgStr(x && x.shape)} ×${fmt(dgNum(x && x.count))} (${dgStr(x && x.example)})`).join('; ');
      out.push(t('dg_fold', fmt(dgNum(c.sig_folded)), fmt(dgNum(c.sig_families)), tops, fmt(dgNum(c.fold_overflow))));
    }
    if (dgNum(c.out_of_scope) > 0) {
      const hosts = dgArr(c.top_hosts).slice(0, 5).map((h) => `${dgStr(h && h.host)} (${fmt(dgNum(h && h.count))})`).join(', ');
      out.push(t('dg_oos', fmt(dgNum(c.out_of_scope)), hosts));
      const sib = dgArr(c.sibling_hosts).slice(0, 5).map((h) => `${dgStr(h && h.host)} (${fmt(dgNum(h && h.count))})`).join(', ');
      if (sib) out.push(t('dg_sib', sib));
    }
    if (dgNum(c.excluded) > 0) out.push(t('dg_excl', fmt(dgNum(c.excluded))));
    if (dgNum(c.dangerous) > 0) {
      const ex = dgArr(c.danger_samples).slice(0, 3).map((x) => `${dgStr(x && x.url)} [${dgStr(x && x.keyword)}]`).join('; ');
      out.push(t('dg_danger', fmt(dgNum(c.dangerous)), ex));
    }
    if (dgNum(c.leftover_at_stop) > 0 || dgNum(c.leftover_seeds) > 0) {
      out.push(t('dg_left', fmt(dgNum(c.leftover_at_stop)), fmt(dgNum(c.leftover_seeds))));
    }
  }
  if (r) {
    if (dgNum(r.pages_rendered) > 0) {
      out.push(t('dg_render', fmt(dgNum(r.pages_rendered)), fmt(dgNum(r.render_failed)),
        fmt(dgNum(r.render_timeouts)), fmt(dgNum(r.browser_requests_seen))));
    }
    if (dgNum(r.offsite_stub_renders) > 0) out.push(t('dg_stub', fmt(dgNum(r.offsite_stub_renders))));
  }
  return out;
}

// diagHtml 画抓取账目: 入口没进站点时是一条始终展开的醒目提示, 其余折叠成一个可展开的小块。
function diagHtml(sm) {
  const d = sm && sm.diagnostics;
  if (!d || typeof d !== 'object') return '';
  const head = diagEntry(d, sm);
  const lines = diagLines(d, sm);
  if (!head && !lines.length) return '';
  return `<div class="diagbox">
    ${head ? `<div class="dg-warn"><b>${esc(t('dg_entry_t'))}</b><div>${esc(head)}</div></div>` : ''}
    ${lines.length ? `<details class="dg"${head ? ' open' : ''}><summary>${esc(t('dg_title'))}</summary>
      <ul>${lines.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>` : ''}
  </div>`;
}

function renderCover(live) {
  const box = $('#lvCover');
  const s = live.scan;
  if (!box || !s) return;
  const cov = coverageOf(s, live.caps);
  // 账目与覆盖提示互不依赖: 没有任何上限撞顶时也要能看到"地址为什么没抓"。
  const diag = diagHtml(s.summary);
  if (!cov) { box.innerHTML = diag; return; }

  const o = s.opts || {};
  const sm = s.summary || null;
  const fmt = (n) => Number(n).toLocaleString();
  const cur = (k) => (o[k] > 0 ? o[k] : DEFAULTS[k]);
  const items = [];
  if (cov.pages_capped) {
    let x = t('cv_pages', fmt(cur('maxPages')), cov.pages_capped);
    // 预算还剩多少直接说出来, 使用者才知道该调页数还是预算。
    if (sm && o.maxRequests > 0 && sm.requests < o.maxRequests * 0.9) {
      x += ' ' + t('cv_pages_room', fmt(sm.requests), fmt(o.maxRequests));
    }
    items.push(x);
  }
  if (cov.depth_capped) items.push(t('cv_depth', cur('depth'), cov.depth_capped));
  if (cov.host_pages_capped) {
    const names = (cov.host_caps || []).filter((h) => h && h.host).slice(0, 3).map((h) => h.host).join(', ');
    items.push(t('cv_host', cur('pagesPerHost'), cov.host_pages_capped, names));
  }
  if (cov.hosts_dropped) {
    // 具体是哪些主机没扫: 列前几个, 使用者可以把它们当具体子域单独扫。
    const dn = (cov.hosts_dropped_names || []).filter((h) => typeof h === 'string' && h);
    const shown = dn.slice(0, 10).join(', ') + (cov.hosts_dropped > 10 && dn.length ? ' …' : '');
    items.push(t('cv_hosts', cov.hosts_dropped, shown));
  }
  if (cov.budget_exhausted) items.push(t('cv_budget', fmt(cur('maxRequests'))));
  if (cov.passive_dropped) items.push(t('cv_passive', cov.passive_dropped));
  if (cov.scripts_over_quota) items.push(t('cv_scripts', cov.scripts_over_quota));
  if (cov.deep_over_quota) {
    // 点名该调哪个选项、建议多大 (cap_advice); 老记录没有分账, 只指路到高级参数。
    const d = cov.cap_advice && cov.cap_advice.deep;
    items.push(t('cv_deep', cov.deep_over_quota) + ' ' + (d ? t('cv_deep_adv', d) : t('cv_cap_old')));
  }
  if (cov.late_seeds_capped) items.push(t('cv_late', cov.late_seeds_capped));
  // 两半分开说: 只有一半非零时不要把另一半印成"0 个"。
  if (cov.well_known_dropped) {
    const a = cov.cap_advice || {};
    const extra = [];
    if (a.sitemap) extra.push(t('cv_wk_adv', a.sitemap));
    if (a.host_entries) extra.push(t('cv_wkh_adv', a.host_entries));
    items.push(t('cv_wk', cov.well_known_dropped) + ' ' + (extra.length ? extra.join(' ') : t('cv_cap_old')));
  }
  if (cov.sitemaps_unread) items.push(t('cv_wk_unread', cov.sitemaps_unread));
  if (cov.scripts_unread) items.push(t('cv_unread', cov.scripts_unread));
  const rlItem = rateLimitItem(cov);
  if (rlItem) items.push(rlItem);
  if (cov.query_probe_off_count) {
    // 按主机停掉的 DOM 查询串探测: 列前几个主机名, 其余只给总数。
    const qn = (cov.query_probe_off_hosts || []).filter((h) => typeof h === 'string' && h);
    const qshown = qn.slice(0, 10).join(', ') + (cov.query_probe_off_count > 10 && qn.length ? ' …' : '');
    items.push(t('cv_qp_off', cov.query_probe_off_count, qshown));
  }

  const sug = suggest(cov, o, sm);
  // 深挖全局配额的默认是"自动", 当前生效值引擎留档在分账里; 没有就写"自动"。
  const curShown = (k) => {
    if (k === 'deepFetches' && !(o[k] > 0)) {
      const lim = cov.cap_advice && cov.cap_advice.deep && cov.cap_advice.deep.limit;
      return lim > 0 ? fmt(lim) : t('f_auto');
    }
    return fmt(cur(k));
  };
  const sugKeys = ADV_KEYS.filter((k) => sug[k] !== undefined);
  const capped = cov.pages_capped || cov.depth_capped || cov.host_pages_capped || cov.hosts_dropped ||
    cov.budget_exhausted || cov.passive_dropped || cov.scripts_over_quota || cov.deep_over_quota ||
    cov.late_seeds_capped || cov.well_known_dropped || cov.sitemaps_unread || cov.query_probe_off_count;
  const running = !!cov.live;
  // 建议里只有「降速率 / 降并发」(限速的反方向建议) 时, 代价的说法不同: 越低越慢, 但被拒的请求越少。
  const onlyLowering = !!rateLimitInfo(cov) && sugKeys.length > 0 && sugKeys.every((k) => k === 'rate' || k === 'concurrency');
  // 只有限速、而且没有任何探测因此无法判断时, 没有丢东西: 用中性的标题和副标题, 不声称"有内容没能取到"。
  const rl = rateLimitInfo(cov);
  const rlOnly = !!rl && !capped && !running && !rl.inc && !rl.aux && !cov.scripts_unread && !cov.scripts_over_quota;
  const title = rlOnly ? t('cv_title_rl') : t(!capped ? 'cv_title_unread' : running ? 'cv_title_live' : 'cv_title');
  const subtitle = rlOnly ? t('cv_sub_rl', rl.pages) : t(running ? 'cv_sub_live' : 'cv_sub');

  box.innerHTML = `<div class="cover">
    <div class="ct">${esc(title)}</div>
    <div class="cs">${esc(subtitle)}</div>
    <ul>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    ${(cov.facet_skipped || cov.route_collapsed) ? `<div class="cs">${esc(t('cv_folds', cov.facet_skipped || 0, cov.route_collapsed || 0))}</div>` : ''}
    ${cov.inferred ? `<div class="cs">${esc(t('cv_inferred'))}</div>` : ''}
    ${sugKeys.length ? `<div class="sug">
      <span>${esc(t('cv_sug'))}${sugKeys.map((k) =>
        `<b>${esc(t(ADV_LABEL[k]))}</b> ${esc(curShown(k))} → <b>${esc(fmt(sug[k]))}</b>`).join('；')}</span>
      <span class="muted">${esc(t(onlyLowering ? 'cv_sug_cost_rl' : 'cv_sug_cost'))}</span>
      <button class="btn" id="cvGo">${esc(t(running ? 'cv_btn_live' : 'cv_btn'))}</button>
    </div>` : ''}
  </div>${diag}`;
  const b = $('#cvGo');
  if (b) b.addEventListener('click', () => rerunWith(s, sug));
}

// rerunWith 把上一次的配置连同建议值填进新建表单, 由使用者确认后再开始。
//
// 不自动开扫: 调大意味着更久、更多内存和更多请求打到目标上, 这个决定得由人来做。
function rerunWith(s, sug) {
  const o = s.opts || {};
  draft.target = s.target;
  draft.cookie = o.cookie || '';
  draft.cookieFor = draft.cookie ? String(s.target).trim() : '';
  draft.flags = {};
  FLAG_KEYS.forEach((k) => { if (o[k]) draft.flags[k] = true; });
  draft.adv = {};
  ADV_KEYS.forEach((k) => {
    const v = sug[k] !== undefined ? sug[k] : (o[k] > 0 ? o[k] : undefined);
    if (v !== undefined && v !== DEFAULTS[k]) draft.adv[k] = String(v);
  });
  draft.notice = true;
  go('new');
}

// ---------- 控制台: 按帧批量写入 ----------
//
// 实测过一版"来一条插一行"的写法: 单行要 3.3 毫秒, 2000 行要 6.6 秒。
// 瓶颈不在创建节点, 在每行末尾那句 `con.scrollTop = con.scrollHeight` ——
// 读 scrollHeight 会强制浏览器立刻重排一次。一次大扫描每秒几百条事件,
// 光这一项就能把主线程占满, 页面点什么都没反应。
//
// 改成把待写的行攒起来, 下一帧一次性插进去: 重排从"每条一次"变成"每帧一次"。
const CONSOLE_MAX = 600;
let conBuf = [];
let conEl = null;
let framePending = false;
let statsDirty = null;
let fdBuf = [];

function line(con, cls, tag, text, right, pinned, hit) {
  conEl = con;
  conBuf.push({ cls, tag, text, right, hit, pinned });
  // 缓冲本身也要封顶。标签页切到后台时 requestAnimationFrame 不会触发,
  // 扫描却还在推进度 —— 不封顶的话几十分钟下来就是几十万条堆在内存里。
  // 反正超出上限的行最终也会被裁掉, 早丢晚丢一样。
  if (conBuf.length > CONSOLE_MAX * 2) conBuf = conBuf.slice(-CONSOLE_MAX);
  schedule();
}

// markStats 记下统计需要重画, 同样攒到下一帧。
// 每条进度都重画一次统计卡片是另一处无谓的重排。
function markStats(fn) {
  statsDirty = fn;
  schedule();
}

function schedule() {
  if (framePending) return;
  framePending = true;
  // rAF 负责平滑, 定时器负责兜底。
  //
  // 只用 rAF 是错的: 窗口被遮挡、最小化, 或者处在不绘制的环境里时它可能
  // 一直不触发 —— 那样界面会永远空着, 一条发现都看不到。实测过一次
  // document.hidden 是 false、rAF 却始终不来, 十八条发现全卡在缓冲里。
  // 渲染的正确性不能押在"浏览器一定会绘制"这个前提上。
  let ran = false;
  const run = () => { if (ran) return; ran = true; flush(); };
  requestAnimationFrame(run);
  setTimeout(run, 120);
}

function flush() {
  framePending = false;

  if (conBuf.length && conEl) {
    const con = conEl;
    // 详情接口可能先判定"已结束"把控制台收成一句说明, 而 SSE 随后才重放历史。
    // 这时要把说明撤掉、高度收回去, 否则 height:auto 会被几百行撑到几千像素。
    if (con.classList.contains('settled')) {
      con.classList.remove('settled');
      con.innerHTML = '';
    }
    // 超过上限的部分连 DOM 都不用建。翻到很久以前的进度没有意义,
    // 真正要留的结果在下面的发现列表里。
    if (conBuf.length > CONSOLE_MAX) conBuf = conBuf.slice(-CONSOLE_MAX);

    const frag = document.createDocumentFragment();
    let pinned = true;
    for (const b of conBuf) {
      pinned = b.pinned;
      const el = document.createElement('div');
      el.className = 'ln ' + b.cls;
      el.innerHTML = `<span class="tag">${esc(b.tag)}</span><span class="u">${esc(b.text)}</span>` +
        (b.right ? `<span class="r ${b.hit ? 'hit' : ''}">${esc(b.right)}</span>` : '');
      frag.appendChild(el);
    }
    conBuf = [];
    con.appendChild(frag);
    // 裁剪和滚动各做一次, 不是每行一次。
    let over = con.children.length - CONSOLE_MAX;
    while (over-- > 0) con.removeChild(con.firstChild);
    if (pinned) con.scrollTop = con.scrollHeight;
  }

  if (fdBuf.length) {
    const box = document.querySelector('#lvFindings');
    if (box) {
      const w = document.querySelector('#lvWait');
      if (w) w.remove();
      // 新的排在前面, 所以缓冲要倒过来拼再整体插到最前。
      box.insertAdjacentHTML('afterbegin', fdBuf.reverse().join(''));
    }
    fdBuf = [];
  }

  if (statsDirty) { const fn = statsDirty; statsDirty = null; fn(); }
}

// pendFinding 把一张卡片排进本帧的待插队列。
function pendFinding(html) {
  fdBuf.push(html);
  schedule();
}

// ---------- 发现卡片 ----------
//
// 折叠状态下只建标题行, 详情等展开时再建。
//
// 一张完整卡片有几十个节点 (键值表、载荷列表、证据、修复建议), 几百条发现
// 就是上万个节点常驻 DOM —— 而绝大多数根本不会被展开。惰性建之后,
// 列表长度对页面流畅度几乎没有影响。
const FINDINGS = new Map();

function findingHTML(f, seq) {
  const sev = f.severity || 'low';
  const id = 'fd' + seq;
  FINDINGS.set(id, f);
  const ctx = ctxName(f.context);
  return `
  <div class="finding ${sev}" data-fd="${id}">
    <div class="top">
      <span class="muted" style="width:26px">#${seq}</span>
      <span class="sev ${sev}">${esc(t('sev_' + sev))}</span>
      <span class="t">${esc(f.param || '')} <span class="muted">·</span> ${esc(shortUrl(f.url))}</span>
      <span class="meta">${esc(t('kind_' + f.kind) || f.kind || '')} · ${esc(ctx)}</span>
    </div>
    <div class="body"></div>
  </div>`;
}

const ctxName = (c) => (CTX_NAMES[LANG] || CTX_NAMES.en)[c] || c || '';
const locName = (l) => (LOC_NAMES[LANG] || LOC_NAMES.en)[l] || l || '';

// findingBody 生成详情。只在第一次展开时调用一次, 之后复用。
function findingBody(f) {
  const ctx = ctxName(f.context);
  const row = (k, v) => v ? `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>` : '';
  const block = (title, val) => val ? `<div class="sect"><h4>${esc(title)}</h4>
      <div class="pay"><code>${esc(val)}</code>
      <button class="cp" data-cp="${esc(val)}">${esc(t('l_copy'))}</button></div></div>` : '';
  const payloads = (f.suggested_payloads || []).map((p) =>
    `<div class="pay"><code>${esc(p)}</code>
       <button class="cp" data-cp="${esc(p)}">${esc(t('l_copy'))}</button></div>`).join('');

  return `
    <dl class="kv">
      ${row(t('d_url'), f.url)}
      ${row(t('d_param'), `${f.param || ''} (${locName(f.location)})`)}
      ${row(t('d_context'), ctx)}
      ${row(t('d_kept'), f.kept_chars)}
      ${row(t('d_filtered'), f.filtered_chars)}
      ${f.dom_source ? row(t('d_flow'), `${f.dom_source} -> ${f.dom_sink || ''}`) : ''}
    </dl>
    ${payloads ? `<div class="sect"><h4>${esc(t('d_payloads'))}</h4>${payloads}</div>` : ''}
    ${block(t('d_probe'), f.probe_url)}
    ${block(t('d_curl'), f.curl)}
    ${f.evidence ? `<div class="sect"><h4>${esc(t('d_evidence'))}</h4>
      <div class="code">${esc(f.evidence)}</div></div>` : ''}
    ${f.remediation ? `<div class="note">${esc(f.remediation)}</div>` : ''}`;
}

// 展开与折叠走事件委托, 顺便负责惰性建详情。
document.addEventListener('click', (e) => {
  const top = e.target.closest('.finding > .top');
  if (!top) return;
  const card = top.parentNode;
  const body = card.querySelector('.body');
  if (body && !body.innerHTML) {
    const f = FINDINGS.get(card.dataset.fd);
    if (f) body.innerHTML = findingBody(f);
  }
  card.classList.toggle('open');
});

function shortUrl(u) {
  try {
    const x = new URL(u);
    const s = x.host + x.pathname + (x.search || '');
    return s.length > 78 ? s.slice(0, 75) + '…' : s;
  } catch { return (u || '').slice(0, 78); }
}

document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-cp]');
  if (!b) return;
  e.stopPropagation();
  navigator.clipboard.writeText(b.dataset.cp).then(() => {
    const old = b.textContent;
    b.textContent = t('l_copied'); b.classList.add('ok');
    setTimeout(() => { b.textContent = old; b.classList.remove('ok'); }, 1400);
  }).catch(() => toast(t('copy_fail'), true));
});

// ---------- 历史 ----------
async function viewHistory() {
  main.innerHTML = `<div class="head"><div><h1>${esc(t('h_title'))}</h1>
    <div class="sub">${esc(t('h_sub'))}</div></div></div><div id="hist"></div>`;
  try {
    const list = await api('/api/scans');
    if (!list.length) {
      $('#hist').innerHTML = emptyBox(t('h_empty_t'), t('h_empty_s'));
      return;
    }
    $('#hist').innerHTML = `<table><thead><tr>
      <th>${esc(t('h_target'))}</th><th style="width:104px">${esc(t('h_state'))}</th>
      <th style="width:116px">${esc(t('h_found'))}</th>
      <th style="width:150px">${esc(t('h_started'))}</th><th style="width:74px"></th>
    </tr></thead><tbody>${list.map((s) => `
      <tr class="click" data-id="${esc(s.id)}">
        <td style="font-family:var(--mono);font-size:12.5px;color:var(--fg)">${esc(s.target)}</td>
        <td>${statePill(s.state)}</td>
        <td>${sevBadges(s.severity)}</td>
        <td class="muted">${new Date(s.started).toLocaleString()}</td>
        <td><button class="cp" data-del="${esc(s.id)}">${esc(t('h_delete'))}</button></td>
      </tr>`).join('')}</tbody></table>`;
    document.querySelectorAll('tr.click').forEach((tr) =>
      tr.addEventListener('click', () => go('live', tr.dataset.id)));
    document.querySelectorAll('[data-del]').forEach((b) =>
      b.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (!confirm(t('h_confirm'))) return;
        await api('/api/scans/' + b.dataset.del, { method: 'DELETE' });
        viewHistory();
      }));
  } catch (e) { toast(e.message, true); }
}

const emptyBox = (a, b) =>
  `<div class="empty"><div class="big">◌</div><div>${esc(a)}</div>
   <div class="muted" style="margin-top:6px">${esc(b)}</div></div>`;

// ---------- 启动 ----------
async function loadMeta() {
  try {
    state.meta = await api('/api/meta');
    $('#ver').textContent = 'v' + (state.meta.version || '');
    state.locked = null;
  } catch (e) {
    // 几乎只有一种原因: 地址里没带 token。界面壳子是静态文件, 不走凭据,
    // 所以这时候页面能打开但每个接口都是 401 —— 必须明说, 否则就是个点什么都没反应的空壳。
    state.locked = e.message;
  }
}

// viewLocked 是凭据不对时的落地页。
//
// 这道凭据不是授权, 是防跨站: 服务只听回环地址, 但本机浏览器里任何一个页面
// 都能往回环发请求。没有凭据的话, 你随手打开的某个网站就能驱动这台扫描器
// 去扫任意目标, 而且用的是你自己的 IP。
function viewLocked() {
  main.innerHTML = `
  <div class="head"><div><h1>${esc(t('lk_title'))}</h1>
    <div class="sub">${esc(t('lk_sub'))}</div></div></div>
  <div class="card"><div class="muted">${esc(t('lk_how'))}</div></div>`;
}

(function wireChrome() {
  document.querySelectorAll('nav button').forEach((b) =>
    b.addEventListener('click', () => go(b.dataset.v)));
  $('#langSwitch').querySelectorAll('button').forEach((b) =>
    b.addEventListener('click', () => {
      if (b.dataset.lang === LANG) return;
      setLang(b.dataset.lang);
      loadMeta();
      // 走 go() 而不是直接 render(): 实时页每次渲染都会新开一条推送连接,
      // 不先关掉旧的, 旧连接的回调还在往同一块页面里写 —— 切一次语言,
      // 别的扫描的发现就可能出现在当前页面上。
      go(state.view);
    }));
})();

(async function init() {
  setLang(LANG);
  paintChrome();
  await loadMeta();
  try {
    const running = (await api('/api/scans')).find((s) => s.state === 'running');
    if (running) { go('live', running.id); return; }
  } catch { /* 首次启动没有历史, 忽略 */ }
  render();
})();
