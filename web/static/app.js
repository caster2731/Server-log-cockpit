'use strict';

// ===========================================================================
// i18n
// ===========================================================================
const translations = {
    en: {
        pv: 'Total Requests', uu: 'Unique Visitors', transfer: 'Data Transfer',
        error: 'Error Rate (4xx/5xx)', security: 'Security Threats', threats: 'Detected Threats',
        threatDist: 'Threat Distribution', journey: 'User Journey', safe: 'Safe', threatCount: ' Threats!',
        traffic: 'Traffic', viewTimeline: 'Timeline', viewHod: 'By hour of day', status: 'Status',
        ips: 'Top Clients (IPs)', paths: 'Top Requests', uas: 'Top User Agents', refs: 'Top Referers',
        analyze: 'ANALYZE', resolve: 'Resolve All', resolving: 'Resolving...', excludeBots: 'Exclude Bots',
        processing: 'Processing Logs...', requests: 'Requests', errors: 'Errors (4xx/5xx)',
        waiting: 'Waiting for new logs...', time: 'Time', ip: 'IP', type: 'Type', risk: 'Risk',
        evidence: 'Evidence', method: 'Request', refUa: 'Referer / UA', reqs: 'Reqs', info: 'Info (DNS/Geo)',
        path: 'Path', size: 'Size', rawLogs: 'Log Lines', newestFirst: '(newest first)', more: 'Load more',
        searchPh: 'Search requests (substring)…', filterThis: 'Filter dashboard', clickErrors: 'Click to show errors only',
        welcome: 'Enter a log path (globs like access.log* and .gz files work) and press ANALYZE.',
        metaRows: 'lines', metaSkipped: 'skipped', metaLoad: 'load', metaQuery: 'query', metaFiles: 'files',
        noRows: 'No matching lines.', noHistory: 'No history found.', truncated: 'Showing the latest 2,000 requests.',
        direct: '(Direct)', clickFilter: 'Click to filter', errDialog: 'Could not open the file dialog',
        f_ip: 'IP', f_path: 'Path', f_ua: 'UA', f_referer: 'Referer', f_status: 'Status', f_q: 'Search',
        blockTitle: 'Block List', onlyRec: 'Recommended only', selectRec: 'Select recommended', selectNone: 'Clear',
        allowPh: 'Never block (space separated, prefix match e.g. 60.73.)', score: 'Score', kinds: 'Kinds',
        hits: 'Attacks / 4xx / Total', lastSeen: 'Last seen', reason: 'Reason', fmtPlain: 'IP list',
        cidr: 'Merge 3+ IPs in the same /24', copy: 'Copy', copied: 'Copied!', download: 'Download',
        blockSummary: (n, r) => `${n} suspects, ${r} recommended`, blockCount: (n) => `${n} entries`,
        r_high_risk: 'High-risk attack', r_repeated: 'Repeated attacks', r_error_scan: 'Mostly 4xx (scan)',
        r_probing: 'Many exploit probes', allowed: 'excluded',
    },
    jp: {
        pv: '総リクエスト (PV)', uu: 'ユニーク訪問者 (UU)', transfer: '転送量合計',
        error: 'エラー率 (4xx/5xx)', security: 'セキュリティ脅威', threats: '検知された脅威',
        threatDist: '脅威の内訳', journey: 'ユーザー行動履歴', safe: '安全', threatCount: '件の脅威！',
        traffic: 'アクセス推移', viewTimeline: '時系列', viewHod: '時間帯別', status: 'ステータス',
        ips: 'クライアント (IP) Top', paths: 'リクエストパス Top', uas: 'ユーザーエージェント (UA)', refs: 'リファラー (流入元)',
        analyze: '解析開始', resolve: '一括解決 (DNS/Geo)', resolving: '解決中...', excludeBots: 'ボットを除外',
        processing: 'ログを解析中...', requests: 'リクエスト', errors: 'エラー (4xx/5xx)',
        waiting: '新しいログを待機中...', time: '時刻', ip: 'IPアドレス', type: '種類', risk: '危険度',
        evidence: '証拠/ペイロード', method: 'リクエスト', refUa: 'リファラー / UA', reqs: '件数', info: '情報 (DNS/Geo)',
        path: 'パス', size: 'サイズ', rawLogs: 'ログ一覧', newestFirst: '(新しい順)', more: 'さらに読み込む',
        searchPh: 'リクエストを検索 (部分一致)…', filterThis: 'このIPで絞り込む', clickErrors: 'クリックでエラーのみ表示',
        welcome: 'ログのパスを入力して「解析開始」を押してください（access.log* のようなワイルドカードや .gz も読めます）。',
        metaRows: '行', metaSkipped: 'スキップ', metaLoad: '読込', metaQuery: '集計', metaFiles: 'ファイル',
        noRows: '該当する行はありません。', noHistory: '履歴はありません。', truncated: '最新 2,000 件を表示しています。',
        direct: '(直接アクセス)', clickFilter: 'クリックで絞り込み', errDialog: 'ファイルダイアログを開けませんでした',
        f_ip: 'IP', f_path: 'パス', f_ua: 'UA', f_referer: 'リファラー', f_status: 'ステータス', f_q: '検索',
        blockTitle: 'ブロック候補', onlyRec: '推奨のみ表示', selectRec: '推奨を選択', selectNone: '選択解除',
        allowPh: 'ブロックしないIP (スペース区切り・前方一致 例: 60.73.)', score: 'スコア', kinds: '種類',
        hits: '攻撃 / 4xx / 全体', lastSeen: '最終アクセス', reason: '理由', fmtPlain: 'IPリスト',
        cidr: '同じ /24 の3件以上を範囲にまとめる', copy: 'コピー', copied: 'コピーしました', download: 'ダウンロード',
        blockSummary: (n, r) => `候補 ${n} 件 / 推奨 ${r} 件`, blockCount: (n) => `${n} 行`,
        r_high_risk: '高リスク攻撃', r_repeated: '攻撃の繰り返し', r_error_scan: '4xxが大半 (スキャン)',
        r_probing: '脆弱性探りが多数', allowed: '除外中',
    },
};

const state = {
    lang: 'jp',
    theme: 'dark',
    filters: { ip: '', path: '', ua: '', referer: '', status: '' },
    view: 'timeline',
    data: null,
    nextCursor: -1,
    loaded: false,
    es: null,
    journeyIP: '',
    suspects: [],
    blockOverride: new Map(), // ip -> selected, when the user changed it by hand
};

const $ = (sel) => document.querySelector(sel);
const t = (k) => translations[state.lang][k] ?? k;

function storeGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function storeSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }

// el builds DOM nodes without innerHTML, so log contents can never inject markup.
function el(tag, props = {}, ...children) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
        if (v == null) continue;
        if (k === 'class') n.className = v;
        else if (k === 'dataset') Object.assign(n.dataset, v);
        else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
        else if (k === 'text') n.textContent = v;
        else n.setAttribute(k, v);
    }
    for (const c of children.flat()) {
        if (c == null || c === false) continue;
        n.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return n;
}

const icon = (cls) => el('i', { class: cls });
const short = (s, n = 60) => (s.length > n ? s.slice(0, n) + '…' : s);
const fmtNum = (n) => Number(n).toLocaleString();

function fmtBytes(b) {
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i === 0 ? b : b.toFixed(2)) + ' ' + u[i];
}

function statusClass(s) {
    if (s >= 500) return 'status-5xx';
    if (s >= 400) return 'status-4xx';
    if (s >= 300) return 'status-3xx';
    if (s >= 200) return 'status-2xx';
    return '';
}

function applyLanguage() {
    document.documentElement.lang = state.lang === 'jp' ? 'ja' : 'en';
    $('#current-lang').textContent = state.lang.toUpperCase();
    document.querySelectorAll('[data-i18n]').forEach((n) => { n.textContent = t(n.dataset.i18n); });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((n) => { n.placeholder = t(n.dataset.i18nPlaceholder); });
    document.querySelectorAll('[data-i18n-title]').forEach((n) => { n.title = t(n.dataset.i18nTitle); });
    if (state.data) render(state.data);
    renderBlocklist();
    renderChips();
}

// ===========================================================================
// Theme
// ===========================================================================
function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    $('#theme-icon').className = state.theme === 'light' ? 'fa-solid fa-moon' : 'fa-solid fa-sun';
    if (state.data) renderCharts(state.data);
}

function chartColors() {
    const dark = state.theme === 'dark';
    return { grid: dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.06)', text: dark ? '#e6edf3' : '#24292f' };
}

// ===========================================================================
// API
// ===========================================================================
async function api(url, body) {
    const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body ?? {}),
    });
    let data = {};
    try { data = await res.json(); } catch { /* empty */ }
    if (!res.ok) {
        const err = new Error(data.error || `HTTP ${res.status}`);
        err.status = res.status;
        throw err;
    }
    return data;
}

function logPath() { return $('#logPath').value.trim(); }

function requestBody(extra = {}) {
    return {
        filepath: logPath(),
        filter_bots: $('#botFilter').checked,
        start_date: $('#dateStart').value,
        end_date: $('#dateEnd').value,
        q: $('#searchQ').value.trim(),
        ...state.filters,
        ...extra,
    };
}

// ===========================================================================
// Analysis
// ===========================================================================
let analyzeSeq = 0;

async function analyze({ silent = false } = {}) {
    if (!logPath()) { $('#logPath').focus(); return; }
    const seq = ++analyzeSeq;
    if (!silent) {
        $('#welcome').classList.add('hidden');
        if (!state.loaded) {
            $('#dashboard').classList.add('hidden');
            $('#loader').classList.remove('hidden');
        } else {
            $('#dashboard').classList.add('busy');
        }
    }
    try {
        const data = await api('/api/analyze', requestBody());
        if (seq !== analyzeSeq) return; // a newer query superseded this one
        state.data = data;
        state.loaded = true;
        render(data);
        $('#loader').classList.add('hidden');
        $('#dashboard').classList.remove('hidden');
        await Promise.all([loadLogs(true), loadBlocklist()]);
    } catch (e) {
        if (seq !== analyzeSeq) return;
        $('#loader').classList.add('hidden');
        if (!silent) alert('Error: ' + e.message);
        else console.error(e);
        if (!state.loaded) $('#welcome').classList.remove('hidden');
    } finally {
        if (seq === analyzeSeq) $('#dashboard').classList.remove('busy');
    }
}

function render(data) {
    $('#val-pv').textContent = fmtNum(data.total_requests);
    $('#val-uu').textContent = fmtNum(data.unique_users);
    $('#val-bytes').textContent = fmtBytes(data.total_bytes);

    let errors = 0;
    for (const [code, n] of Object.entries(data.status_codes)) if (+code >= 400) errors += n;
    $('#val-error').textContent = (data.total_requests ? (errors / data.total_requests * 100).toFixed(2) : '0.00') + '%';

    renderSecurity(data.security);
    renderMeta(data);

    renderTopTable('#ipTable', data.top_ips, 'ip');
    renderTopTable('#pathTable', data.top_paths, 'path');
    renderTopTable('#uaTable', data.top_user_agents, 'ua');
    renderTopTable('#refTable', data.top_referers, 'referer');
    renderCharts(data);
}

function renderMeta(data) {
    const m = data.meta;
    const parts = [
        `${fmtNum(m.rows)} ${t('metaRows')}`,
        m.skipped_lines ? `${t('metaSkipped')} ${fmtNum(m.skipped_lines)}` : null,
        m.files.length > 1 ? `${m.files.length} ${t('metaFiles')}` : null,
        `${t('metaLoad')} ${m.load_ms.toFixed(0)}ms`,
        `${t('metaQuery')} ${data.query_ms.toFixed(1)}ms`,
    ].filter(Boolean);
    const meta = $('#meta');
    meta.textContent = parts.join(' · ');
    meta.title = m.files.join('\n');

    // Bound the date pickers to the data range (in the log's timezone).
    const toLocal = (ts) => new Date((ts + m.tz_offset) * 1000).toISOString().slice(0, 16);
    if (m.rows) {
        for (const id of ['#dateStart', '#dateEnd']) {
            $(id).min = toLocal(m.first_ts);
            $(id).max = toLocal(m.last_ts + 60);
        }
    }
}

function renderSecurity(sec) {
    const val = $('#val-security');
    const card = $('#card-security');
    const section = $('#sec-threats');
    if (sec.total_threats > 0) {
        val.textContent = `${fmtNum(sec.total_threats)}${t('threatCount')}`;
        val.style.color = 'var(--accent-danger)';
        card.classList.add('card-danger');
        section.classList.remove('hidden');
        const tbody = $('#threatTable tbody');
        tbody.replaceChildren(...sec.top_threats.map((th) => el('tr', {},
            el('td', { class: 'nowrap small' }, th.time),
            el('td', {}, el('span', { class: 'highlight-ip', onclick: () => openJourney(th.ip) }, th.ip)),
            el('td', {}, th.type),
            el('td', { class: `risk-${th.risk}` }, th.risk),
            el('td', { title: th.evidence }, short(th.evidence || '-', 60)),
        )));
        renderThreatChart(sec.stats);
    } else {
        val.textContent = t('safe');
        val.style.color = 'var(--accent-success)';
        card.classList.remove('card-danger');
        section.classList.add('hidden');
    }
}

function renderTopTable(sel, items, kind) {
    const tbody = document.querySelector(`${sel} tbody`);
    const rows = items.map(([value, count], i) => {
        let label = value;
        if (kind === 'referer' && value === '-') label = t('direct');
        const cell = el('td', { title: `${value}\n${t('clickFilter')}` });
        if (kind === 'ip') {
            cell.append(
                el('span', { class: 'highlight-ip', onclick: () => openJourney(value) }, value), ' ',
                el('button', { class: 'dns-btn', title: 'DNS / Geo', onclick: () => lookupOne(value, i) }, icon('fa-solid fa-magnifying-glass')),
                ' ',
                el('button', { class: 'dns-btn', title: t('clickFilter'), onclick: () => setFilter('ip', value) }, icon('fa-solid fa-filter')),
            );
        } else {
            cell.classList.add('clickable-cell');
            cell.addEventListener('click', () => setFilter(kind, value));
            cell.append(short(label, 70));
        }
        const tr = el('tr', {}, el('td', { class: 'muted' }, `#${i + 1}`), cell, el('td', {}, fmtNum(count)));
        if (kind === 'ip') tr.append(el('td', { id: `dns-res-${i}`, class: 'muted small' }, '-'));
        return tr;
    });
    tbody.replaceChildren(...rows);
}

// ===========================================================================
// Filters
// ===========================================================================
function setFilter(kind, value) {
    state.filters[kind] = state.filters[kind] === value ? '' : value;
    renderChips();
    analyze();
}

function renderChips() {
    const chips = [];
    for (const [k, v] of Object.entries(state.filters)) {
        if (!v) continue;
        chips.push(el('span', { class: 'chip', title: v },
            el('b', {}, t('f_' + k)), ' ', short(v, 40), ' ',
            el('button', { class: 'chip-x', title: '×', onclick: () => setFilter(k, v) }, '×'),
        ));
    }
    $('#chips').replaceChildren(...chips);
}

// ===========================================================================
// Charts
// ===========================================================================
const charts = {};

function makeChart(id, config) {
    if (charts[id]) charts[id].destroy();
    charts[id] = new Chart(document.getElementById(id), config);
}

function renderCharts(data) {
    if (typeof Chart === 'undefined') return;
    const c = chartColors();
    const scales = {
        y: { beginAtZero: true, grid: { color: c.grid }, ticks: { color: c.text } },
        x: { grid: { color: c.grid }, ticks: { color: c.text, maxRotation: 0, autoSkip: true, maxTicksLimit: 12 } },
    };

    let labels, req, err;
    if (state.view === 'timeline') {
        labels = data.timeline.labels;
        req = data.timeline.requests;
        err = data.timeline.errors;
    } else {
        labels = data.hour_of_day.map((_, h) => String(h).padStart(2, '0') + ':00');
        req = data.hour_of_day;
        err = null;
    }
    const datasets = [{
        label: t('requests'), data: req, borderColor: '#2f81f7', backgroundColor: 'rgba(47,129,247,0.2)',
        borderWidth: 2, fill: true, tension: 0.3, pointRadius: 0, pointHitRadius: 8,
    }];
    if (err) {
        datasets.push({
            label: t('errors'), data: err, borderColor: '#f85149', backgroundColor: 'rgba(248,81,73,0.15)',
            borderWidth: 1.5, fill: true, tension: 0.3, pointRadius: 0, pointHitRadius: 8,
        });
    }
    makeChart('trafficChart', {
        type: state.view === 'timeline' ? 'line' : 'bar',
        data: { labels, datasets },
        options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            interaction: { mode: 'index', intersect: false },
            plugins: { legend: { display: !!err, labels: { color: c.text } } },
            scales,
            onClick: (evt, els) => {
                // Clicking a timeline bucket zooms into it.
                if (state.view !== 'timeline' || !els.length) return;
                const tl = data.timeline;
                const from = tl.start + els[0].index * tl.bucket_sec;
                setDateRange(from, from + tl.bucket_sec - 1, data.meta.tz_offset);
            },
        },
    });

    const codes = Object.keys(data.status_codes).sort();
    const colors = codes.map((code) => ({ 2: '#238636', 3: '#e3b341', 4: '#f85149', 5: '#a371f7' }[code[0]] || '#8b949e'));
    makeChart('statusChart', {
        type: 'doughnut',
        data: { labels: codes, datasets: [{ data: codes.map((k) => data.status_codes[k]), backgroundColor: colors, borderWidth: 0 }] },
        options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            plugins: { legend: { position: 'right', labels: { color: c.text } } },
            onClick: (evt, els) => { if (els.length) setFilter('status', codes[els[0].index]); },
        },
    });
}

function renderThreatChart(stats) {
    if (typeof Chart === 'undefined') return;
    const c = chartColors();
    makeChart('threatChart', {
        type: 'doughnut',
        data: {
            labels: Object.keys(stats),
            datasets: [{ data: Object.values(stats), backgroundColor: ['#f85149', '#e3b341', '#a371f7', '#d2a8ff', '#ff7b72'], borderWidth: 0 }],
        },
        options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            plugins: { legend: { position: 'right', labels: { color: c.text } } },
        },
    });
}

function setDateRange(from, to, tzOffset) {
    const toLocal = (ts) => new Date((ts + tzOffset) * 1000).toISOString().slice(0, 16);
    $('#dateStart').value = toLocal(from);
    $('#dateEnd').value = toLocal(to);
    analyze();
}

// ===========================================================================
// Log lines
// ===========================================================================
function logRow(r) {
    return el('tr', { class: r.threats ? 'threat-row' : null },
        el('td', { class: 'nowrap small' }, r.time),
        el('td', {}, el('span', { class: 'highlight-ip', onclick: () => openJourney(r.ip) }, r.ip)),
        el('td', { title: r.request + (r.threats ? '\n⚠ ' + r.threats.join(', ') : '') },
            r.threats ? icon('fa-solid fa-triangle-exclamation danger-text') : null, r.threats ? ' ' : null, short(r.request, 90)),
        el('td', { class: statusClass(r.status) }, r.status),
        el('td', { class: 'nowrap small' }, fmtBytes(r.bytes)),
        el('td', { class: 'small muted', title: r.user_agent }, short(r.user_agent, 50)),
    );
}

async function loadLogs(reset) {
    const tbody = $('#logTable tbody');
    try {
        const body = requestBody({ limit: 200 });
        if (!reset && state.nextCursor >= 0) body.before = state.nextCursor;
        const data = await api('/api/logs', body);
        const rows = data.rows.map(logRow);
        if (reset) {
            tbody.replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 6, class: 'muted center' }, t('noRows')))]));
        } else {
            tbody.append(...rows);
        }
        state.nextCursor = data.next;
        $('#btn-more').classList.toggle('hidden', data.next < 0);
    } catch (e) {
        console.error(e);
    }
}

// ===========================================================================
// Block list
// ===========================================================================
async function loadBlocklist() {
    try {
        const data = await api('/api/blocklist', requestBody());
        state.suspects = data.suspects;
    } catch (e) {
        console.error(e);
        state.suspects = [];
    }
    renderBlocklist();
}

function allowPrefixes() {
    return $('#blk-allow').value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

function isAllowed(ip) {
    return allowPrefixes().some((p) => ip.startsWith(p));
}

function isSelected(s) {
    if (isAllowed(s.ip)) return false;
    return state.blockOverride.has(s.ip) ? state.blockOverride.get(s.ip) : s.recommended;
}

function renderBlocklist() {
    const list = state.suspects || [];
    $('#sec-block').classList.toggle('hidden', list.length === 0);
    if (!list.length) return;
    const rec = list.filter((s) => s.recommended).length;
    $('#block-summary').textContent = t('blockSummary')(list.length, rec);

    const onlyRec = $('#blk-only-rec').checked;
    const rows = list.filter((s) => !onlyRec || s.recommended || state.blockOverride.get(s.ip)).map((s) => {
        const allowed = isAllowed(s.ip);
        const cb = el('input', { type: 'checkbox' });
        cb.checked = isSelected(s);
        cb.disabled = allowed;
        cb.addEventListener('change', () => { state.blockOverride.set(s.ip, cb.checked); renderBlockOutput(); });
        return el('tr', { class: allowed ? 'allowed-row' : null },
            el('td', {}, cb),
            el('td', { class: 'nowrap' }, el('span', { class: 'highlight-ip', onclick: () => openJourney(s.ip) }, s.ip),
                allowed ? el('span', { class: 'tag' }, t('allowed')) : null),
            el('td', { class: 'nowrap' }, s.score.toFixed(1)),
            el('td', { class: `risk-${s.max_risk || 'Low'}` }, s.max_risk || '-'),
            el('td', { class: 'small', title: s.evidence || '' }, s.kinds.length ? s.kinds.join(', ') : '-'),
            el('td', { class: 'nowrap small' }, `${fmtNum(s.threat_hits)} / ${fmtNum(s.client_errors)} / ${fmtNum(s.requests)}`),
            el('td', { class: 'nowrap small' }, s.last_seen),
            el('td', { class: 'small' }, s.reasons.map((r) => t('r_' + r)).join(', ') || '-'),
        );
    });
    $('#blockTable tbody').replaceChildren(...rows);
    renderBlockOutput();
}

// mergeCIDR replaces 3+ selected IPv4 addresses sharing a /24 with the range.
function mergeCIDR(ips) {
    const groups = new Map();
    const out = [];
    for (const ip of ips) {
        const m = ip.match(/^(\d+\.\d+\.\d+)\.\d+$/);
        if (!m) { out.push(ip); continue; }
        if (!groups.has(m[1])) groups.set(m[1], []);
        groups.get(m[1]).push(ip);
    }
    for (const [prefix, members] of groups) {
        if (members.length >= 3) out.push(`${prefix}.0/24`);
        else out.push(...members);
    }
    return out;
}

function renderBlockOutput() {
    const chosen = (state.suspects || []).filter(isSelected);
    const reasonOf = new Map(chosen.map((s) => [s.ip, (s.kinds.length ? s.kinds : s.reasons.map((r) => t('r_' + r))).join(', ')]));
    let ips = chosen.map((s) => s.ip);
    if ($('#blk-cidr').checked) ips = mergeCIDR(ips);

    const fmt = $('#blk-format').value;
    const stamp = new Date().toISOString().slice(0, 19).replace('T', ' ');
    const header = `Server Log Cockpit block list (${stamp} UTC, ${ips.length} entries)`;
    let text = '';
    if (!ips.length) {
        text = '';
    } else if (fmt === 'nginx') {
        text = `# ${header}\n# include this file in an http/server block, then: nginx -s reload\n` +
            ips.map((ip) => `deny ${ip};` + (reasonOf.has(ip) ? `  # ${reasonOf.get(ip)}` : '')).join('\n') + '\n';
    } else if (fmt === 'iptables') {
        text = `# ${header}\n` + ips.map((ip) => `${ip.includes(':') ? 'ip6tables' : 'iptables'} -A INPUT -s ${ip} -j DROP`).join('\n') + '\n';
    } else if (fmt === 'winfw') {
        text = `# ${header}\n# Run in an elevated PowerShell\n` +
            'New-NetFirewallRule -DisplayName "Server Log Cockpit block" -Direction Inbound -Action Block -RemoteAddress @(\n' +
            ips.map((ip) => `    "${ip}"`).join(',\n') + '\n)\n';
    } else {
        text = ips.join('\n') + '\n';
    }
    $('#blk-output').value = text;
    $('#blk-count').textContent = t('blockCount')(ips.length);
    const selectable = (state.suspects || []).filter((s) => !isAllowed(s.ip));
    $('#blk-all').checked = chosen.length > 0 && chosen.length === selectable.length;
}

const blockFileNames = { nginx: 'blocklist.conf', iptables: 'blocklist.sh', winfw: 'blocklist.ps1', plain: 'blocklist.txt' };

function downloadBlocklist() {
    const text = $('#blk-output').value;
    if (!text) return;
    const a = el('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: blockFileNames[$('#blk-format').value] });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function copyBlocklist() {
    const text = $('#blk-output').value;
    if (!text) return;
    try {
        await navigator.clipboard.writeText(text);
    } catch {
        $('#blk-output').select();
        document.execCommand('copy');
    }
    const label = $('#blk-copy span');
    label.textContent = t('copied');
    setTimeout(() => { label.textContent = t('copy'); }, 1500);
}

function setAllBlocks(fn) {
    for (const s of state.suspects || []) state.blockOverride.set(s.ip, fn(s));
    renderBlocklist();
}

// ===========================================================================
// Journey modal
// ===========================================================================
async function openJourney(ip) {
    state.journeyIP = ip;
    $('#journey-ip').textContent = ip;
    const tbody = $('#journeyTable tbody');
    tbody.replaceChildren(el('tr', {}, el('td', { colspan: 4, class: 'center' }, 'Loading...')));
    $('#journeyModal').classList.remove('hidden');
    try {
        const data = await api('/api/ip_history', { filepath: logPath(), ip });
        if (!data.history.length) {
            tbody.replaceChildren(el('tr', {}, el('td', { colspan: 4, class: 'center' }, t('noHistory'))));
            return;
        }
        const rows = data.history.map((h) => el('tr', { class: h.threats ? 'threat-row' : null },
            el('td', { class: 'nowrap small' }, h.time),
            el('td', { title: h.request }, short(h.request.split(' ').slice(0, 2).join(' '), 80)),
            el('td', { class: statusClass(h.status) }, h.status),
            el('td', { class: 'small muted', title: `${h.referer}\n${h.user_agent}` },
                short(h.referer === '-' ? t('direct') : h.referer, 40)),
        ));
        if (data.truncated) rows.unshift(el('tr', {}, el('td', { colspan: 4, class: 'muted center small' }, t('truncated'))));
        tbody.replaceChildren(...rows);
    } catch (e) {
        tbody.replaceChildren(el('tr', {}, el('td', { colspan: 4, class: 'center danger-text' }, e.message)));
    }
}

function closeJourney() { $('#journeyModal').classList.add('hidden'); }

// ===========================================================================
// Live monitor (Server-Sent Events)
// ===========================================================================
let liveTimer = null;

function toggleLive() {
    const on = $('#liveMonitor').checked;
    $('#live-terminal').classList.toggle('hidden', !on);
    $('#lbl-live').classList.toggle('active', on);
    if (state.es) { state.es.close(); state.es = null; }
    if (!on) return;
    if (!logPath()) { $('#liveMonitor').checked = false; toggleLive(); $('#logPath').focus(); return; }

    $('#live-filename').textContent = logPath();
    const es = new EventSource('/api/live?path=' + encodeURIComponent(logPath()));
    state.es = es;
    es.addEventListener('update', (ev) => {
        const msg = JSON.parse(ev.data);
        appendTerminal(msg.lines || []);
        // Coalesce bursts of updates into one dashboard refresh.
        clearTimeout(liveTimer);
        liveTimer = setTimeout(() => { if (state.loaded) analyze({ silent: true }); }, 500);
    });
    es.addEventListener('error', (ev) => {
        if (ev.data) console.error('live:', ev.data);
    });
}

function appendTerminal(lines) {
    if (!lines.length) return;
    const box = $('#terminal-content');
    box.querySelector('.system-msg')?.remove();
    for (const line of lines) {
        const m = line.match(/" (\d{3}) /);
        const div = el('div', { class: 'terminal-line ' + (m ? statusClass(+m[1]) : '') }, line);
        box.prepend(div);
    }
    while (box.children.length > 300) box.lastChild.remove();
}

function clearTerminal() {
    $('#terminal-content').replaceChildren(el('div', { class: 'terminal-line system-msg' }, t('waiting')));
}

// ===========================================================================
// File chooser
// ===========================================================================
async function chooseFile() {
    const btn = $('#btn-choose');
    const orig = btn.innerHTML;
    btn.replaceChildren(icon('fa-solid fa-spinner fa-spin'));
    btn.disabled = true;
    try {
        const data = await api('/api/choose_file');
        if (data.path) $('#logPath').value = data.path;
    } catch (e) {
        // 409: a dialog was already open; the server brought it to the front.
        if (e.status !== 409) alert(t('errDialog') + ': ' + e.message);
    } finally {
        btn.innerHTML = orig;
        btn.disabled = false;
    }
}

// ===========================================================================
// DNS / GeoIP
// ===========================================================================
function isPrivateIP(ip) {
    return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|fe80:|fc|fd)/i.test(ip);
}

async function lookupOne(ip, index) {
    const cell = document.getElementById(`dns-res-${index}`);
    if (!cell) return;
    cell.replaceChildren(icon('fa-solid fa-circle-notch fa-spin'));
    let host = '?';
    try { host = (await api('/api/dns_lookup', { ip })).hostname; } catch { /* keep ? */ }

    let flag = null;
    if (isPrivateIP(ip)) {
        flag = icon('fa-solid fa-house');
    } else {
        try {
            const res = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`);
            if (res.ok) {
                const g = await res.json();
                if (g.country && /^[A-Za-z]{2}$/.test(g.country)) {
                    flag = el('img', { src: `https://flagcdn.com/16x12/${g.country.toLowerCase()}.png`, alt: g.country, title: g.country_name || g.country, class: 'flag' });
                }
            }
        } catch { /* offline or rate limited */ }
    }
    cell.replaceChildren(...[flag, flag ? ' ' : null, el('span', { class: 'hostname' }, host)].filter(Boolean));
}

async function resolveAll() {
    const btn = $('#resolveAllBtn');
    const label = btn.querySelector('span');
    label.textContent = t('resolving');
    btn.disabled = true;
    const ips = (state.data?.top_ips || []).map(([ip]) => ip);
    for (let i = 0; i < ips.length; i++) {
        const cell = document.getElementById(`dns-res-${i}`);
        if (!cell || cell.textContent.trim() !== '-') continue;
        await lookupOne(ips[i], i);
        await new Promise((r) => setTimeout(r, 600)); // be gentle with the free GeoIP API
    }
    label.textContent = t('resolve');
    btn.disabled = false;
}

// ===========================================================================
// Wiring
// ===========================================================================
function debounce(fn, ms) {
    let id;
    return (...a) => { clearTimeout(id); id = setTimeout(() => fn(...a), ms); };
}

async function init() {
    state.lang = storeGet('lang') || 'jp';
    state.theme = storeGet('theme') || 'dark';
    applyTheme();
    applyLanguage();

    $('#analyzeBtn').addEventListener('click', () => analyze());
    $('#logPath').addEventListener('keydown', (e) => { if (e.key === 'Enter') analyze(); });
    $('#btn-choose').addEventListener('click', chooseFile);
    $('#btn-theme').addEventListener('click', () => {
        state.theme = state.theme === 'dark' ? 'light' : 'dark';
        storeSet('theme', state.theme);
        applyTheme();
    });
    $('#btn-lang').addEventListener('click', () => {
        state.lang = state.lang === 'en' ? 'jp' : 'en';
        storeSet('lang', state.lang);
        applyLanguage();
    });
    $('#liveMonitor').addEventListener('change', toggleLive);
    $('#btn-clear-terminal').addEventListener('click', clearTerminal);
    $('#resolveAllBtn').addEventListener('click', resolveAll);
    $('#btn-more').addEventListener('click', () => loadLogs(false));
    $('#btn-journey-close').addEventListener('click', closeJourney);
    $('#btn-journey-filter').addEventListener('click', () => { closeJourney(); setFilter('ip', state.journeyIP); });
    $('#journeyModal').addEventListener('click', (e) => { if (e.target.id === 'journeyModal') closeJourney(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeJourney(); });
    $('#card-error').addEventListener('click', () => {
        // Toggle between "all errors" (4xx then 5xx) and no status filter.
        const cur = state.filters.status;
        state.filters.status = cur === '' ? '4xx' : cur === '4xx' ? '5xx' : '';
        renderChips();
        analyze();
    });
    document.querySelectorAll('.seg-btn').forEach((b) => b.addEventListener('click', () => {
        state.view = b.dataset.view;
        document.querySelectorAll('.seg-btn').forEach((x) => x.classList.toggle('active', x === b));
        if (state.data) renderCharts(state.data);
    }));

    $('#blk-allow').value = storeGet('blockAllow') || '';
    $('#blk-allow').addEventListener('input', debounce(() => { storeSet('blockAllow', $('#blk-allow').value); renderBlocklist(); }, 200));
    $('#blk-only-rec').addEventListener('change', renderBlocklist);
    $('#blk-select-rec').addEventListener('click', () => setAllBlocks((s) => s.recommended));
    $('#blk-select-none').addEventListener('click', () => setAllBlocks(() => false));
    $('#blk-all').addEventListener('change', (e) => setAllBlocks(() => e.target.checked));
    $('#blk-format').addEventListener('change', renderBlockOutput);
    $('#blk-cidr').addEventListener('change', renderBlockOutput);
    $('#blk-copy').addEventListener('click', copyBlocklist);
    $('#blk-download').addEventListener('click', downloadBlocklist);

    const requery = debounce(() => { if (state.loaded) analyze(); }, 300);
    $('#searchQ').addEventListener('input', requery);
    $('#dateStart').addEventListener('change', requery);
    $('#dateEnd').addEventListener('change', requery);
    $('#botFilter').addEventListener('change', requery);

    try {
        const cfg = await (await fetch('/api/config')).json();
        if (cfg.last_log_path) $('#logPath').value = cfg.last_log_path;
        if (!cfg.can_choose_file) $('#btn-choose').classList.add('hidden');
    } catch { /* ignore */ }
}

init();
