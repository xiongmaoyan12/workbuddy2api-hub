/* Drive the dashboard's daily-activity surface in Node.
 *
 * Two things break silently here. A status chip can be rendered from the wrong
 * account's event - the string is still somewhere in the table, so a whole-table
 * substring check cannot see it - and the history modal can ask the wrong
 * question (wrong range, missing account filter), which looks fine on screen
 * until someone trusts a filtered list. Both are per-account properties, so
 * this suite reads the rendered rows back through their data-label and asserts
 * the query string the panel actually builds.
 *
 * The page functions are the real ones out of dashboard.html; only fetch and
 * the DOM are stubbed.
 *
 * Requires node (no other dependency).
 *
 *   node _test_activity_history.js
 */
const assert = require('assert');
const {dashboardScript, dashboardHtml} = require('./_dashboard_source.js');

const code = dashboardScript();
const page = dashboardHtml();

// --- fixtures ---------------------------------------------------------------
const stamp = (d) => {
  const p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
};
const TODAY = stamp(new Date());

// One account per state, and both realms, so a chip taken from the wrong row
// changes the answer rather than duplicating it.
const ACCOUNTS = [
  {uid: 'cn-uid-0001', nickname: '甲 · 国内', realm: 'cn', enabled: true,
   source: 'panel', lastCheckin: null},
  {uid: 'cn-uid-0004', nickname: '丁 · 失败', realm: 'cn', enabled: true,
   source: 'panel', lastCheckin: null},
  {uid: 'intl-uid-0002', nickname: '乙 · 国际', realm: 'intl', enabled: true,
   source: 'panel', lastDailyChat: TODAY + ' 09:00:00'},
  {uid: 'cn-uid-0003', nickname: '丙 · 无记录', realm: 'cn', enabled: true,
   source: 'panel', lastCheckin: null},
];

// Newest first, as the API returns them.
const TODAY_ROWS = [
  {ts: TODAY + 'T10:00:00+08:00', uid: 'cn-uid-0001', nickname: '甲 · 国内',
   realm: 'cn', task: 'checkin', trigger: 'scheduler', ok: true, message: '签到成功'},
  {ts: TODAY + 'T08:00:00+08:00', uid: 'cn-uid-0004', nickname: '丁 · 失败',
   realm: 'cn', task: 'checkin', trigger: 'manual', ok: false,
   message: '<img src=x onerror=alert(1)> 上游 500'},
];

const WEEK_ROWS = [
  {ts: TODAY + 'T10:00:00+08:00', uid: 'cn-uid-0001', nickname: '甲 · 国内',
   realm: 'cn', task: 'checkin', trigger: 'scheduler', ok: true, message: '签到成功'},
  {ts: '2026-10-07T09:30:00+08:00', uid: 'intl-uid-0002', nickname: '乙 · 国际',
   realm: 'intl', task: 'daily_chat', trigger: 'scheduler', ok: true, message: '活跃完成'},
];

// A real overflow case, including characters that must be escaped in both text
// and title. Keep this separate from today's account-status fixtures.
const LONG_MESSAGE = '<img src=x onerror=alert(1)> 上游 500 "重试" & '
  + '详细错误说明与无空格标识0123456789'.repeat(100) + ' 完整消息末尾';
const MESSAGE_ROWS = TODAY_ROWS.map(row => row.ok ? {...row} : {...row, message: LONG_MESSAGE});
const escapeHtml = text => String(text).replace(/[&<>"]/g,
  char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[char]));

// --- fake network -----------------------------------------------------------
let calls = [];
let historyReply = () => ({rows: WEEK_ROWS, total: 2, limit: 200, range: '7d',
                           filters: {uid: '', task: '', result: ''}});
const reply = (payload) => Promise.resolve({
  ok: true, status: 200,
  json: () => Promise.resolve(payload), text: () => Promise.resolve(''),
});

const dom = require('./_dom_stub.js');
const {window: domWindow} = dom.installDom({
  fetch: (url) => {
    const target = String(url);
    calls.push(target);
    if (target.startsWith('/activity/history')) {
      const payload = historyReply();
      return payload instanceof Error ? Promise.reject(payload) : reply(payload);
    }
    if (target.startsWith('/accounts')) return reply({accounts: ACCOUNTS});
    return reply({});
  },
});
domWindow.ACCOUNTS = ACCOUNTS;
global.ACCOUNTS = domWindow.ACCOUNTS;

const api = new Function(code + `
  window.updateUI = updateUI;
  window.toast = toast;
  return { loadAccounts, loadActivityToday, renderAccounts, openActivityHistory,
           closeActivityHistory, setActivityFilter, loadActivityHistory };`)();

// --- tiny row reader --------------------------------------------------------
// Same shape as the other dashboard suites: split rows, read a labelled cell.
// Matching is on data-label and text only, so attribute order or an extra class
// is not a failure.
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const rowsOf = (html) => html.split(/<tr[^>]*>/).slice(1).map(r => r.split(/<\/tr>/)[0]);
const cellOf = (row, label) => {
  const m = row.match(new RegExp('<td[^>]*data-label="' + escapeRe(label) + '"[^>]*>([\\s\\S]*?)</td>'));
  return m ? m[1] : null;
};
const accountRow = (html, name) => {
  const hits = rowsOf(html).filter(r => (cellOf(r, '账号') || '').includes(name));
  return hits.length === 1 ? hits[0] : null;
};
const chipOf = (html, name) => {
  const row = accountRow(html, name);
  return row === null ? null : (cellOf(row, '今日活动') || '');
};
// Read leaf badge text separately from tooltip text, hidden compatibility labels
// and the nested mobile task switch. Track hidden ancestors as well as the span
// itself; an invisible legacy string must never satisfy a visible-state check.
const attrsOf = source => Object.fromEntries([...String(source).matchAll(
  /([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g,
)].map(([, name, double, single]) => [name.toLowerCase(), double ?? single]));
const hasClass = (attrs, token) => String(attrs.class || '').split(/\s+/).includes(token);
const declarationsOf = source => Object.fromEntries(String(source || '').split(';')
  .filter(part => part.includes(':')).map(part => {
    const colon = part.indexOf(':');
    return [part.slice(0, colon).trim().toLowerCase(),
            part.slice(colon + 1).trim().toLowerCase().replace(/\s*!important$/, '!important')];
  }));
const activityBadgesOf = chip => {
  const stack = [], badges = [];
  for (const match of String(chip || '').matchAll(/<(\/?)(div|span)\b([^>]*)>|([^<]+)/g)) {
    if (match[4] !== undefined) {
      if (stack.length) stack[stack.length - 1].text += match[4];
    } else if (!match[1]) {
      const attrs = attrsOf(match[3]);
      const style = declarationsOf(attrs.style);
      stack.push({tag: match[2], attrs, text: '', hidden:
        stack.some(node => node.hidden) || /\bhidden(?:\s|=|$)/.test(match[3])
        || style.display === 'none' || style.visibility === 'hidden'});
    } else {
      const node = stack.pop();
      if (node && node.tag === 'span' && !node.hidden && hasClass(node.attrs, 'badge')
          && /^openActivityHistory\(/.test(node.attrs.onclick || '')) badges.push(node);
    }
  }
  return badges;
};
const badgeHasState = (badge, uid, label, text, state) => !!badge
  && badge.text === label + ' · ' + text
  && badge.attrs.onclick === 'openActivityHistory(&quot;' + uid + '&quot;)'
  && ['off', 'ok', 'bad', 'warn'].filter(token => hasClass(badge.attrs, token)).join() === state;
const hasActivityState = (html, name, label, text, state) => {
  const account = ACCOUNTS.find(a => a.nickname === name);
  const badges = activityBadgesOf(chipOf(html, name)).filter(b => b.text.startsWith(label + ' · '));
  return !!account && badges.length === 1
    && badgeHasState(badges[0], account.uid, label, text, state);
};
const neutralCnChip = (chip, uid) => {
  const badges = activityBadgesOf(chip);
  return badges.length === 2 && ['Buddy 加油站', '成长计划'].every(label => {
    const hits = badges.filter(b => b.text.startsWith(label + ' · '));
    return hits.length === 1 && badgeHasState(hits[0], uid, label, '无本地记录', 'off');
  });
};
const accountsOut = () => document.getElementById('accounts').innerHTML;
const historyOut = () => document.getElementById('activityHistoryRows').innerHTML;

// Source-level layout contracts, scoped to the history table and message cell.
// This fake DOM has no CSS layout engine: do not infer truncation from innerHTML
// alone, nor accept an unrelated ellipsis rule elsewhere in the large page.
const activityModalOf = source => {
  const start = source.indexOf('id="activityHistoryModal"');
  const end = source.indexOf('id="creditsDetailModal"', start);
  return start >= 0 && end > start ? source.slice(start, end) : '';
};
const historyTableOf = source => {
  const tables = [...activityModalOf(source).matchAll(/<table\b([^>]*)>([\s\S]*?)<\/table>/g)]
    .filter(([, , body]) => [...body.matchAll(/<tbody\b([^>]*)>/g)]
      .some(([, attrs]) => attrsOf(attrs).id === 'activityHistoryRows'));
  return tables.length === 1 ? {tag: tables[0][0], attrs: attrsOf(tables[0][1])} : null;
};
const historyHasCards = source => {
  const table = historyTableOf(source);
  return !!table && hasClass(table.attrs, 'data-cards');
};
const messageSpanOf = (html, name) => {
  const row = accountRow(html, name);
  const cell = row === null ? '' : (cellOf(row, '说明') || '');
  const spans = [...cell.matchAll(/<span\b([^>]*)>([^<]*)<\/span>/g)]
    .map(([, attrs, text]) => ({attrs: attrsOf(attrs), text}))
    .filter(span => hasClass(span.attrs, 'note-clip'));
  return spans.length === 1 ? spans[0] : null;
};
const cssRulesOf = source => {
  const css = [...source.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/g)]
    .map(([, body]) => body.replace(/\/\*[\s\S]*?\*\//g, '')).join('\n');
  const stack = [], rules = [];
  // Braces inside quoted CSS values are not block delimiters.
  for (const [, text, brace] of css.matchAll(/((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^{}"'])*)([{}])/g)) {
    if (brace === '{') stack.push(text.trim());
    else {
      const selector = stack.pop();
      if (selector && !selector.startsWith('@')) {
        rules.push({selector: selector.replace(/\s+/g, ' '), parents: stack.slice(),
                    style: declarationsOf(text)});
      }
    }
  }
  return rules;
};
const ruleHasStyle = (source, selector, media, expected) => {
  const rules = cssRulesOf(source).filter(rule => rule.selector === selector
    && rule.parents.map(parent => parent.replace(/\s+/g, '')).join() === media);
  return rules.length === 1
    && Object.entries(expected).every(([name, value]) => rules[0].style[name] === value);
};
const boundedNote = span => !!span && hasClass(span.attrs, 'note-clip')
  && declarationsOf(span.attrs.style)['max-width'] === '420px';
const desktopNoteClips = (source, span) => boundedNote(span)
  && ruleHasStyle(source, '.note-clip', '', {
    display: 'inline-block', overflow: 'hidden', 'text-overflow': 'ellipsis', 'white-space': 'nowrap',
  });
const phoneNoteWraps = (source, span) => boundedNote(span) && historyHasCards(source)
  && ruleHasStyle(source, 'table.data-cards .note-clip', '@media(max-width:640px)', {
    'white-space': 'normal', overflow: 'visible', 'text-overflow': 'clip',
    'overflow-wrap': 'anywhere', 'word-break': 'break-word',
  });
const fullWidthEmpty = html => {
  const rows = rowsOf(html);
  const cells = [...String(rows[0] || '').matchAll(/<td\b([^>]*)>/g)];
  return rows.length === 1 && cells.length === 1
    && attrsOf(cells[0][1]).colspan === '5' && hasClass(attrsOf(cells[0][1]), 'empty');
};

let pass = 0, fail = 0;
const check = (label, cond, extra) => {
  if (cond) { pass++; console.log('  [PASS] ' + label); }
  else { fail++; console.log('  [FAIL] ' + label + (extra ? '  ' + extra : '')); }
};

(async () => {
  const todayReply = () => ({rows: TODAY_ROWS, total: 2, limit: 200, range: 'today',
                             filters: {uid: '', task: '', result: ''}});

  console.log('[1] compact status is bound to the account row it describes');
  // The page resets window.ACCOUNTS at load time, so the fixtures go in through
  // the real loader rather than by poking the global.
  window.VIEW_REALM = 'cn';
  historyReply = todayReply;
  await api.loadAccounts();
  let out = accountsOut();

  check('every account in the view renders exactly one row',
        ['甲 · 国内', '丁 · 失败', '丙 · 无记录'].every(n => accountRow(out, n) !== null));
  check('the other realm is not in this view', accountRow(out, '乙 · 国际') === null);
  check('a CN account with a recorded success says so on its own visible badge',
        hasActivityState(out, '甲 · 国内', 'Buddy 加油站', '已领', 'ok'),
        JSON.stringify(chipOf(out, '甲 · 国内')));
  check('a CN account with a recorded failure says so on its own visible badge',
        hasActivityState(out, '丁 · 失败', 'Buddy 加油站', '失败', 'bad'),
        JSON.stringify(chipOf(out, '丁 · 失败')));
  check('no event leaves the Buddy 加油站 badge explicitly off with 无本地记录',
        hasActivityState(out, '丙 · 无记录', 'Buddy 加油站', '无本地记录', 'off'),
        JSON.stringify(chipOf(out, '丙 · 无记录')));
  check('no event leaves the 成长计划 badge explicitly off with 无本地记录',
        hasActivityState(out, '丙 · 无记录', '成长计划', '无本地记录', 'off'),
        JSON.stringify(chipOf(out, '丙 · 无记录')));
  const neutralChip = chipOf(out, '丙 · 无记录');
  const successChip = chipOf(out, '甲 · 国内');
  check('the no-record account has exactly the two neutral activity badges',
        neutralCnChip(neutralChip, 'cn-uid-0003'));
  check('the failure chip is rendered as a failure, not as a success',
        hasActivityState(out, '丁 · 失败', 'Buddy 加油站', '失败', 'bad'),
        JSON.stringify(chipOf(out, '丁 · 失败')));
  check('a gas-station success does not claim growth-plan completion',
        hasActivityState(out, '甲 · 国内', '成长计划', '无本地记录', 'off'));
  check('no other row claims the failure',
        ['甲 · 国内', '丙 · 无记录'].every(name =>
          activityBadgesOf(chipOf(out, name)).every(badge =>
            !badge.text.includes('失败') && !hasClass(badge.attrs, 'bad'))));
  const visibleBadges = rowsOf(out).flatMap(row => activityBadgesOf(cellOf(row, '今日活动')));
  check('exactly one visible activity badge carries the success state',
        visibleBadges.filter(b => b.text === 'Buddy 加油站 · 已领' && hasClass(b.attrs, 'ok')).length === 1);
  check('exactly one visible activity badge carries the failure state',
        visibleBadges.filter(b => b.text === 'Buddy 加油站 · 失败' && hasClass(b.attrs, 'bad')).length === 1);
  check('the 今日活动 cell is labelled for the phone layout',
        (chipOf(out, '甲 · 国内') !== null));

  window.VIEW_REALM = 'intl';
  api.renderAccounts();
  out = accountsOut();
  check('an INTL account that completed today is visibly labelled 今日活跃',
        hasActivityState(out, '乙 · 国际', '今日活跃', '已完成', 'ok')
        && activityBadgesOf(chipOf(out, '乙 · 国际')).length === 1,
        JSON.stringify(chipOf(out, '乙 · 国际')));

  console.log();
  console.log('[2] the chip opens the modal pre-filtered to its account');
  window.VIEW_REALM = 'cn';
  api.renderAccounts();
  out = accountsOut();
  check('the chip carries the account uid into the click handler',
        (chipOf(out, '甲 · 国内') || '').includes('openActivityHistory(&quot;cn-uid-0001&quot;)'),
        JSON.stringify(chipOf(out, '甲 · 国内')));
  calls = [];
  historyReply = () => ({rows: WEEK_ROWS, total: 2, limit: 200, range: '7d',
                         filters: {uid: 'cn-uid-0001', task: '', result: ''}});
  await api.openActivityHistory('cn-uid-0001');
  check('the modal asks for that account',
        calls.length === 1 && calls[0] === '/activity/history?range=7d&limit=200&uid=cn-uid-0001',
        JSON.stringify(calls));
  check('the modal defaults to the last 7 days',
        calls.length === 1 && calls[0].includes('range=7d'), JSON.stringify(calls));
  check('the account select is pre-filtered too',
        document.getElementById('actUid').value === 'cn-uid-0001',
        document.getElementById('actUid').value);
  check('the modal is shown',
        document.getElementById('activityHistoryModal').style.display === 'flex',
        document.getElementById('activityHistoryModal').style.display);
  check('the modal lists the rows it received', historyOut().includes('签到成功'));
  api.closeActivityHistory();
  check('closing hides the modal again',
        document.getElementById('activityHistoryModal').style.display === 'none',
        document.getElementById('activityHistoryModal').style.display);

  console.log();
  console.log('[3] each filter asks the server the right question');
  await api.openActivityHistory('');          // the toolbar entry: all accounts
  check('with no account picked the query omits uid',
        calls[calls.length - 1] === '/activity/history?range=7d&limit=200',
        calls[calls.length - 1]);
  await api.setActivityFilter('range', 'today');
  check('range=today replaces the default window',
        calls[calls.length - 1] === '/activity/history?range=today&limit=200',
        calls[calls.length - 1]);
  await api.setActivityFilter('range', '30d');
  check('range=30d is passed through',
        calls[calls.length - 1] === '/activity/history?range=30d&limit=200',
        calls[calls.length - 1]);
  await api.setActivityFilter('uid', 'intl-uid-0002');
  check('an account filter is appended',
        calls[calls.length - 1] === '/activity/history?range=30d&limit=200&uid=intl-uid-0002',
        calls[calls.length - 1]);
  await api.setActivityFilter('task', 'checkin');
  check('a task filter is appended',
        calls[calls.length - 1].endsWith('&task=checkin'), calls[calls.length - 1]);
  await api.setActivityFilter('result', 'failed');
  check('a result filter is appended',
        calls[calls.length - 1].endsWith('&result=failed'), calls[calls.length - 1]);
  check('filtering never reloads the account list',
        calls.filter(u => u.startsWith('/accounts')).length === 0, JSON.stringify(calls));
  await api.setActivityFilter('range', '7d');
  await api.setActivityFilter('uid', '');
  await api.setActivityFilter('task', '');
  await api.setActivityFilter('result', '');

  console.log();
  console.log('[4] messages are escaped and long ones stay out of the layout');
  historyReply = () => ({rows: MESSAGE_ROWS, total: 2, limit: 200, range: '7d',
                         filters: {uid: '', task: '', result: ''}});
  await api.loadActivityHistory();
  const messageRows = historyOut();
  const longNote = messageSpanOf(messageRows, '丁 · 失败');
  check('the overflow fixture is a genuinely long upstream message', LONG_MESSAGE.length > 2000);
  check('an upstream message cannot become markup',
        !messageRows.includes('<img src=x') && !!longNote
        && longNote.text === escapeHtml(LONG_MESSAGE), messageRows.slice(0, 200));
  check('the target note-clip tooltip retains the complete escaped upstream message',
        !!longNote && longNote.attrs.title === escapeHtml(LONG_MESSAGE),
        longNote && longNote.attrs.title.slice(-100));
  check('the target message span is width-bounded and bound to desktop ellipsis CSS',
        desktopNoteClips(page, longNote));
  check('the same message span uses the narrower middle-screen CSS limit',
        boundedNote(longNote) && ruleHasStyle(page, 'td[data-label="说明"] .note-clip',
          '@media(min-width:641px)and(max-width:960px)', {'max-width': '300px!important'}));
  check('the same message span wraps the full text in phone cards instead of clipping it',
        phoneNoteWraps(page, longNote));
  check('both results render, each on its own row',
        (cellOf(accountRow(messageRows, '丁 · 失败') || '', '结果') || '').includes('badge bad')
        && (cellOf(accountRow(messageRows, '甲 · 国内') || '', '结果') || '').includes('badge ok'));

  console.log();
  console.log('[5] empty and failing payloads degrade without touching the accounts');
  historyReply = () => ({rows: [], total: 0, limit: 200, range: '7d', filters: {}});
  await api.loadActivityHistory();
  check('an empty window says so', historyOut().includes('没有活动记录'), historyOut());
  check('an empty list has exactly one full-width empty-state cell', fullWidthEmpty(historyOut()));
  historyReply = () => new Error('500');
  await api.loadActivityHistory();
  check('a failing read says so instead of rendering a stale list',
        historyOut().includes('读取失败') && !historyOut().includes('完整消息末尾'), historyOut());
  check('a failed list has exactly one full-width empty-state cell', fullWidthEmpty(historyOut()));
  check('the accounts are still rendered after the history read failed',
        accountRow(accountsOut(), '甲 · 国内') !== null);
  check('the account success is present before the failing activity refresh',
        hasActivityState(accountsOut(), '甲 · 国内', 'Buddy 加油站', '已领', 'ok'));

  calls = [];
  historyReply = () => new Error('offline');
  await api.loadAccounts();
  out = accountsOut();
  check('a failed activity read leaves the account area intact',
        accountRow(out, '甲 · 国内') !== null && accountRow(out, '丙 · 无记录') !== null);
  check('after the failed read the former success has a neutral gas-station badge',
        hasActivityState(out, '甲 · 国内', 'Buddy 加油站', '无本地记录', 'off'),
        JSON.stringify(chipOf(out, '甲 · 国内')));
  check('after the failed read its growth-plan badge is also explicitly neutral',
        hasActivityState(out, '甲 · 国内', '成长计划', '无本地记录', 'off'));
  check('all CN activity chips are exactly neutral, with no stale success or failure',
        ACCOUNTS.filter(a => a.realm === 'cn').every(a =>
          neutralCnChip(chipOf(out, a.nickname), a.uid)));
  const offlineChip = chipOf(out, '甲 · 国内');
  check('loadAccounts asks for today\u2019s activity',
        calls.some(u => u === '/activity/history?range=today&limit=200'), JSON.stringify(calls));

  console.log();
  console.log('[6] switching realm keeps every status on its own account');
  historyReply = todayReply;
  await api.loadActivityToday();
  window.VIEW_REALM = 'cn';
  api.renderAccounts();
  out = accountsOut();
  check('the CN view shows the CN accounts',
        accountRow(out, '甲 · 国内') !== null && accountRow(out, '丁 · 失败') !== null);
  check('the CN view drops the INTL account', accountRow(out, '乙 · 国际') === null);
  check('the success stays on 甲 after the realm switch',
        hasActivityState(out, '甲 · 国内', 'Buddy 加油站', '已领', 'ok'),
        JSON.stringify(chipOf(out, '甲 · 国内')));
  check('the failure stays on 丁 after the realm switch',
        hasActivityState(out, '丁 · 失败', 'Buddy 加油站', '失败', 'bad'),
        JSON.stringify(chipOf(out, '丁 · 失败')));
  window.VIEW_REALM = 'intl';
  api.renderAccounts();
  out = accountsOut();
  check('the INTL view shows the completion on 乙, not on a CN row',
        hasActivityState(out, '乙 · 国际', '今日活跃', '已完成', 'ok'),
        JSON.stringify(chipOf(out, '乙 · 国际')));

  console.log();
  console.log('[7] the surfaces the phone layout depends on are still there');
  const modal = activityModalOf(page);
  check('the modal markup is in the shipped page',
        modal.includes('签到与每日活跃记录'), modal.slice(0, 80));
  check('the history table in the activity modal retains the data-cards class token',
        historyHasCards(page));
  check('every filter control is in the modal',
        ['actRange', 'actUid', 'actTask', 'actResult'].every(id => modal.includes('id="' + id + '"')));
  check('an empty or failed list spans the whole card grid', fullWidthEmpty(historyOut()), historyOut());
  historyReply = () => ({rows: WEEK_ROWS, total: 2, limit: 200, range: '7d', filters: {}});
  await api.loadActivityHistory();
  check('every history row has all five correctly labelled phone-layout cells',
        rowsOf(historyOut()).length === WEEK_ROWS.length && rowsOf(historyOut()).every(row => {
          const cells = [...row.matchAll(/<td\b([^>]*)>/g)];
          return cells.length === 5
            && cells.map(([, attrs]) => attrsOf(attrs)['data-label']).join('|') === '时间|账号|任务|结果|说明';
        }));
  check('the toolbar entry exists next to the account controls',
        page.includes('onclick="openActivityHistory()"'));

  console.log();
  console.log('[8] in-memory negative controls reject the regressions, not just old markup');
  // These are copies of rendered strings/CSS, never mutations of the page or
  // fixtures. Every rejection has a passing baseline for the same predicate.
  check('neutral-chip controls start from a valid rendered account chip',
        neutralCnChip(neutralChip, 'cn-uid-0003'));
  const wrongGasState = neutralChip.replace('class="badge off"', 'class="badge bad"');
  check('a red gas-station badge is rejected even with neutral text and hidden compatibility text',
        wrongGasState !== neutralChip && !neutralCnChip(wrongGasState, 'cn-uid-0003'));
  const wrongGrowthState = neutralChip.replace(
    /class="badge off"([^>]*>成长计划 · 无本地记录)/, 'class="badge ok"$1');
  check('a falsely successful growth-plan badge is rejected independently',
        wrongGrowthState !== neutralChip && !neutralCnChip(wrongGrowthState, 'cn-uid-0003'));
  const wrongText = neutralChip.replace('Buddy 加油站 · 无本地记录', 'Buddy 加油站 · 失败');
  check('an off badge with failure text is rejected despite the neutral hidden legacy label',
        wrongText !== neutralChip && !neutralCnChip(wrongText, 'cn-uid-0003'));
  const hiddenGas = neutralChip.replace('style="cursor:pointer;white-space:nowrap"',
    'style="display:none;cursor:pointer;white-space:nowrap"');
  check('a hidden neutral badge cannot satisfy the visible-state contract',
        hiddenGas !== neutralChip && !neutralCnChip(hiddenGas, 'cn-uid-0003'));
  check('a whole hidden activity group cannot satisfy the visible-state contract',
        !neutralCnChip('<div style="display:none">' + neutralChip + '</div>', 'cn-uid-0003'));
  check('a chip from the wrong account is rejected', !neutralCnChip(neutralChip, 'cn-uid-0001'));
  const staleSuccess = offlineChip.replace(/^[\s\S]*?<\/div>/, successChip.match(/^[\s\S]*?<\/div>/)[0]);
  check('stale visible success after an offline refresh is rejected even with a neutral legacy label',
        neutralCnChip(offlineChip, 'cn-uid-0001') && staleSuccess !== offlineChip
        && !neutralCnChip(staleSuccess, 'cn-uid-0001'));

  const noEllipsis = page.replace(/(\.note-clip\s*\{[^}]*?)text-overflow\s*:\s*ellipsis\s*;/,
    '$1');
  check('removing ellipsis from the bound desktop rule is rejected despite unrelated ellipsis CSS',
        desktopNoteClips(page, longNote) && noEllipsis !== page
        && noEllipsis.includes('text-overflow:ellipsis') && !desktopNoteClips(noEllipsis, longNote));
  const longMessageRow = accountRow(messageRows, '丁 · 失败');
  const noClip = messageRows.replace(longMessageRow,
    longMessageRow.replace('class="note-clip"', 'class="unbound-note"'));
  check('desktop CSS alone is insufficient if the target message span loses note-clip',
        noClip !== messageRows && !desktopNoteClips(page, messageSpanOf(noClip, '丁 · 失败')));
  const noPhoneWrap = page.replace(/(table\.data-cards \.note-clip\s*\{[^}]*?)white-space\s*:\s*normal\s*;/,
    '$1');
  check('removing the bound phone wrapping rule is rejected',
        phoneNoteWraps(page, longNote) && noPhoneWrap !== page && !phoneNoteWraps(noPhoneWrap, longNote));
  const noCards = page.replace(historyTableOf(page).tag,
    historyTableOf(page).tag.replace('data-cards', 'not-data-cards'));
  check('removing the history table class is rejected despite other data-cards tables in the page',
        historyHasCards(page) && noCards !== page && noCards.includes('class="data-cards')
        && !historyHasCards(noCards) && !phoneNoteWraps(noCards, longNote));

  console.log();
  console.log('PASS=' + pass + ' FAIL=' + fail);
  process.exit(fail ? 1 : 0);
})();
