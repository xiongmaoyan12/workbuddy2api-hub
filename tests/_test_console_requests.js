/* Console overview / request-page UI contracts. Synthetic DOM and responses only.
 * Run: node tests/_test_console_requests.js
 */
'use strict';
const assert = require('node:assert/strict');
const {dashboardHtml, dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');
const html = dashboardHtml();
const script = dashboardScript();
// Compile each actual inline block so HTML/script-boundary mistakes fail early.
for(const [index, match] of [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].entries()){
  new (require('node:vm').Script)(match[1], {filename:'dashboard-block-' + index + '.js'});
}

// Read the actual shipped functions, not a second implementation.
function source(name){
  const match = new RegExp('(^|\\n)([ \\t]*)(?:async )?function ' + name + '\\(').exec(script);
  assert.ok(match, 'missing function: ' + name);
  const start = match.index + match[1].length;
  const end = script.indexOf('\n' + match[2] + '}', start);
  assert.ok(end > start, 'missing function end: ' + name);
  return script.slice(start, end + match[2].length + 2);
}
const countId = id => [...html.matchAll(new RegExp('\\bid="' + id + '"', 'g'))].length;
for(const id of ['pageRequests', 'recentRequestsSection', 'recent', 'recentFailModal', 'btnNavRequests']){
  assert.equal(countId(id), 1, id + ' must have exactly one instance');
}
const overviewAt = html.indexOf('<div id="pageOverview"');
const requestsAt = html.indexOf('<div id="pageRequests"');
const gatewayAt = html.indexOf('<div id="pageGateway"');
assert.ok(overviewAt > 0 && requestsAt > overviewAt && gatewayAt > requestsAt);
assert.ok(html.indexOf('id="recentRequestsSection"') > requestsAt);
assert.ok(html.indexOf('id="recentRequestsSection"') < gatewayAt);
assert.ok(html.includes('id="overviewRecent"'));
assert.ok(!/html\[data-ui="next"\] #pageOverview > div:first-child/.test(html), 'positional header hiding must not hide the signal panel');
assert.ok(/renderOverviewRecent\(rows, t\.accounts_map/.test(script));
assert.ok(!/getJSON|fetch|setInterval/.test(source('renderOverviewRecent')), 'summary must reuse the response');
assert.ok(/requests:\s*\{\s*title: '请求记录'/.test(script), 'new chrome needs request metadata');
assert.ok(/var order = \[[^\]]*'requests'/.test(source('nextApplyHiddenPages')));
assert.ok(/var MORE_TABS = \[[^\]]*'gateway'/.test(script), 'mobile More must represent the gateway models page');
assert.ok(/document\.body\.appendChild\(requestModal\)/.test(script), 'failure modal must escape inactive pages');
assert.ok(/requestHost\.appendChild\(requestSection\)/.test(script), 'classic must retain the existing request section');
assert.ok(html.includes('关键词只检索已加载页') && html.includes('样本成功率'));
assert.ok(/#pageRequests \.recent-filterbar \.console-search\{flex:0 0 auto;height:36px/.test(html), 'column filter layout must not turn a 220px flex basis into input height');
assert.ok(/\.next-icon-btn svg\{width:16px;height:16px;flex:0 0 16px\}/.test(html), 'mobile menu glyph must not shrink');
assert.ok(/id="overviewRouteSelect" data-cs-native="on"/.test(html), 'routing dialog keeps an accessible native select');
assert.ok(html.includes("sel.dataset.csNative === 'on'"), 'select enhancer must honor the native opt-out');
assert.ok(/id="overviewRouteDialog"[^>]*oncancel="cancelOverviewRoute\(event\)"/.test(html));
assert.ok(/html\[data-ui="next"\] #overviewRouteSave\{color:var\(--on-accent\)\}/.test(html), 'confirmation text must use the matching accent ink');
// Compute contrast from the actual overview tokens in both modes.
const overviewCss = html.slice(html.indexOf('/* 新布局：以「接入 → 默认出口 → 出站连接」'));
function luminance(hex){
  let digits = hex.slice(1);
  if(digits.length === 3) digits = [...digits].map(c => c + c).join('');
  const rgb = digits.match(/../g).map(c => parseInt(c, 16) / 255)
    .map(c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
}
for(const suffix of ['', '[data-theme="dark"]']){
  const at = overviewCss.indexOf('html[data-ui="next"]' + suffix + '{');
  assert.ok(at >= 0);
  const tokens = overviewCss.slice(at, overviewCss.indexOf('}', at));
  const color = name => {
    const match = new RegExp('--' + name + ':(#[0-9a-f]{3,6})(?:;|\\s)', 'i').exec(tokens);
    assert.ok(match, 'missing overview color: ' + name);
    return luminance(match[1]);
  };
  const ink = color('on-accent'), fill = color('accent');
  const ratio = (Math.max(ink, fill) + 0.05) / (Math.min(ink, fill) + 0.05);
  assert.ok(ratio >= 4.5, 'confirmation text contrast must pass in ' + (suffix || 'light') + ': ' + ratio);
}

function harness(next){
  dom.installDom();
  const get = id => document.getElementById(id);
  const tabs = ['overview','requests','gateway','accounts','tasks','analytics','logs','settings','agents','media'];
  const pages = tabs.map(t => get('page' + t[0].toUpperCase() + t.slice(1)));
  document.querySelector = selector => selector === '.main-page.active'
    ? pages.find(p => p.classList.contains('active')) || null : null;
  document.documentElement.setAttribute('data-console-layout', 'on');
  window.__NEXT_UI__ = next;
  window.REALM_OPTIONS = ['intl','cn'];
  window.ACTIVE_GATEWAY_REALM = 'intl';
  window.VIEW_REALM = 'intl';
  const dialog = get('overviewRouteDialog');
  dialog.open = false;
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = () => { dialog.open = false; };
  const posts = [];
  const views = [];
  const hidden = new Set();
  let fail = false;
  let pending = null;
  const noop = () => {};
  const deps = {
    document, window, location, localStorage,
    history: {replaceState(_state, _title, url){ window.location.href = url; }},
    AGENTS_AVAILABLE: true, PANEL_READY: false, MAIN_TAB_STORE: 'wb-proxy-main-tab',
    syncConsoleContext: noop, accountsTabActive: () => false, loadAccounts: noop,
    pageHidden: key => hidden.has(key), firstVisiblePage: () => next ? 'overview' : 'settings', initPageNav: noop,
    applyConsoleView: view => views.push(view), loadGrowthTasks: noop, loadActivityBoard: noop,
    loadAnalytics: noop, loadAnalyticsMatrix: noop, loadSettings: noop, loadProxySlots: noop,
    loadAgents: noop, loadMediaPage: noop, startLogPolling: noop, fetchNewLogs: noop,
    stopLogPolling: noop, restorePageNavHash: noop, toast: noop,
    realmLabel: realm => ({intl:'国际版', cn:'国内版', codearts:'CodeArts'}[realm] || realm),
    esc: value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
    fmt: value => String(value),
    postJSON: async (url, body) => {
      posts.push({url, body});
      if(pending) await pending;
      if(fail) throw new Error('synthetic save failure');
      return {current: body.realm, options: ['intl','cn']};
    },
  };
  window.updateUI = () => {};
  const api = new Function(...Object.keys(deps), `
    let currentMainTab = 'overview';
    let _accountsSeparateTab = true;
    let overviewRouteSaving = false;
    ${['switchMainTab','nextCurrentTab','openRecentRequests','renderOverviewRecent',
       'openOverviewRoute','cancelOverviewRoute','closeOverviewRoute','saveOverviewRoute','toggleOverviewDiagnostics',
       'renderServiceStatus','recentServerFilters','overviewRecentFilterScope','recentUrl'].map(source).join('\n')}
    let RECENT_LIMIT = 20, RECENT_PAGE = 3;
    const RECENT_FILTERS = {outcome:'failed', account:'fixture-account', model:'fixture-model', key:'fixture-key', query:'local only'};
    return {switchMainTab, nextCurrentTab, openRecentRequests, renderOverviewRecent,
      openOverviewRoute, cancelOverviewRoute, closeOverviewRoute, saveOverviewRoute, toggleOverviewDiagnostics,
      renderServiceStatus, overviewRecentFilterScope, recentUrl, filters: RECENT_FILTERS,
      current: () => currentMainTab};
  `)(...Object.values(deps));
  return {api, get, dialog, posts, views, hidden, failSave: () => { fail = true; },
    holdSave: () => { let release; pending = new Promise(resolve => { release = resolve; }); return release; }};
}

(async () => {
  let h = harness(true);
  h.api.switchMainTab('requests');
  assert.equal(h.api.current(), 'requests');
  assert.equal(h.api.nextCurrentTab(), 'requests');
  assert.ok(h.get('pageRequests').classList.contains('active'));
  assert.ok(!h.get('pageOverview').classList.contains('active'));
  assert.equal(h.get('btnNavRequests').getAttribute('aria-current'), 'page');
  h.api.switchMainTab('overview');
  assert.ok(!h.get('pageRequests').classList.contains('active'));
  assert.equal(h.get('btnNavRequests').getAttribute('aria-current'), null);
  h.api.openRecentRequests();
  assert.equal(h.api.current(), 'requests');
  assert.deepEqual(h.views, [], 'new shell must not run legacy subviews');
  h.hidden.add('requests');
  h.api.openRecentRequests();
  assert.equal(h.api.current(), 'overview', 'hidden request bookmark must not activate a blank page');

  const rows = Array.from({length:10}, (_, i) => ({iso:'2026-12-03T10:00:00', model:i ? 'fixture-' + i : '<unsafe>',
    account:'fixture-account', total_tokens:100 + i, outcome:i % 2 ? 'failed' : 'completed'}));
  h.api.renderOverviewRecent(rows, {'fixture-account':{nickname:'Synthetic account'}});
  const rendered = h.get('overviewRecent').innerHTML;
  assert.equal((rendered.match(/<tr>/g) || []).length, 7, 'one header and at most six rows');
  assert.ok(rendered.includes('&lt;unsafe&gt;') && !rendered.includes('<unsafe>'));
  assert.ok(rendered.includes('Synthetic account'));
  // Treat any write as focus/sort loss; unchanged refreshes must not rebuild.
  let writes = 0;
  let summaryHtml = rendered;
  Object.defineProperty(h.get('overviewRecent'), 'innerHTML', {
    configurable:true, get:() => summaryHtml, set:value => { writes++; summaryHtml = value; },
  });
  h.api.renderOverviewRecent(rows, {'fixture-account':{nickname:'Synthetic account'}});
  assert.equal(writes, 0, 'unchanged summary must preserve its DOM and keyboard focus');
  h.api.renderOverviewRecent(rows, {'fixture-account':{nickname:'Renamed account'}});
  assert.equal(writes, 1, 'account nickname changes must still update the summary');
  h.api.renderOverviewRecent([], {});
  assert.ok(h.get('overviewRecent').innerHTML.includes('当前已加载页没有请求记录'));

  const url = new URL(h.api.recentUrl(), 'http://fixture.invalid');
  assert.equal(url.searchParams.get('page'), '3');
  assert.equal(url.searchParams.get('outcome'), 'failed');
  assert.equal(url.searchParams.get('account'), 'fixture-account');
  assert.equal(url.searchParams.get('query'), null, 'keyword must stay local to the loaded page');
  assert.ok(h.api.overviewRecentFilterScope().includes('沿用请求页筛选'));
  assert.ok(h.api.overviewRecentFilterScope().includes('模型：fixture-model'));
  assert.ok(h.api.overviewRecentFilterScope().includes('本页关键词不作用于摘要'));

  h.api.renderServiceStatus({ok:true, accounts_ready:1, accounts:1, outbound_tls:{bridge_state:'ready', last_route:'synthetic route'}});
  assert.ok(h.get('overviewTlsState').textContent.includes('ready'));
  h.api.renderServiceStatus(null);
  assert.equal(h.get('overviewTlsState').textContent, '离线 · TLS 状态未知');
  assert.equal(h.get('overviewTlsRoute').textContent, '—');

  h.api.openOverviewRoute();
  assert.ok(h.dialog.open);
  h.get('overviewRouteSelect').value = 'cn';
  h.api.closeOverviewRoute();
  assert.equal(h.posts.length, 0, 'cancel must not POST');
  assert.equal(window.ACTIVE_GATEWAY_REALM, 'intl');
  h.api.openOverviewRoute();
  h.get('overviewRouteSelect').value = 'cn';
  await h.api.saveOverviewRoute(h.get('saveButton'));
  assert.deepEqual(h.posts, [{url:'/realm', body:{realm:'cn'}}]);
  assert.equal(window.ACTIVE_GATEWAY_REALM, 'cn');
  assert.equal(window.VIEW_REALM, 'intl', 'saving the default must not change the view');
  assert.ok(!h.dialog.open);
  assert.equal(h.get('saveButton').disabled, false);
  h.api.openOverviewRoute();
  h.get('overviewRouteSelect').value = 'intl';
  h.failSave();
  await h.api.saveOverviewRoute(h.get('saveButton'));
  assert.ok(h.dialog.open, 'failed save leaves the confirmation open');
  assert.equal(window.ACTIVE_GATEWAY_REALM, 'cn');
  assert.equal(h.get('overviewRouteError').hidden, false);

  h = harness(true);
  h.api.openOverviewRoute();
  h.get('overviewRouteSelect').value = 'cn';
  const release = h.holdSave();
  const saving = h.api.saveOverviewRoute(h.get('saveButton'));
  let prevented = false;
  h.api.cancelOverviewRoute({preventDefault:() => { prevented = true; }});
  assert.ok(prevented, 'Escape must not dismiss an in-flight save');
  await h.api.saveOverviewRoute(h.get('saveButton'));
  assert.equal(h.posts.length, 1, 'in-flight save cannot be submitted twice');
  h.failSave();
  release();
  await saving;
  assert.ok(h.dialog.open && !h.get('overviewRouteError').hidden, 'save error remains visible');
  prevented = false;
  h.api.cancelOverviewRoute({preventDefault:() => { prevented = true; }});
  assert.equal(prevented, false, 'Escape is allowed again after saving finishes');

  h = harness(false);
  h.api.openRecentRequests();
  assert.equal(h.api.current(), 'gateway', 'classic retains gateway subview');
  assert.equal(h.views.at(-1), 'requests');
  assert.ok(h.get('pageGateway').classList.contains('active'));
  assert.ok(!h.get('pageRequests').classList.contains('active'));
  assert.equal(new URL(window.location.href).searchParams.get('tab'), 'requests', 'classic bookmark preserves request intent');
  h.hidden.add('gateway');
  h.api.openRecentRequests();
  assert.equal(h.api.current(), 'settings', 'classic request subview cannot activate its hidden parent');
  console.log('console overview / request-page contracts passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
