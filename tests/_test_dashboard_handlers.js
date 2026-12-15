/* Every inline event handler in the dashboard must have a function behind it.
 *
 * A handler name that no longer exists fails only in the browser, only when
 * that exact control is used, and only as a console error - no server-side
 * test can see it. The empty state's "登录新账号 (OAuth)" button shipped that
 * way for a month (issue #66): it still called startLogin(), which had been
 * replaced by openLoginModal() back in v1.1.0, so the first button a fresh
 * deployment puts in front of a new user did nothing at all.
 *
 * The sweep is textual on purpose: it reads the shipped dashboard.html, so it
 * covers every handler at once instead of the one that happened to be
 * reported, and it keeps working when the page is refactored.
 *
 * Run with Node: node tests/_test_dashboard_handlers.js
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const html = fs.readFileSync(path.join(__dirname, '..', 'dashboard.html'), 'utf8');

// Inline attributes, e.g. onclick="setAnalyticsRange('today')".
const HANDLER_ATTR = /\son(?:click|change|input|submit|keydown|keyup|blur|focus)\s*=\s*"([^"]*)"/g;
// A plain call: `foo(` counts, `this.foo(` is a method and does not.
const CALL = /(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(/g;
// Keywords and browser builtins, which are not page functions.
const NOT_PAGE_FUNCTIONS = new Set([
  'if', 'for', 'while', 'switch', 'return', 'typeof', 'new', 'function',
  'alert', 'confirm', 'prompt', 'setTimeout', 'setInterval', 'clearTimeout',
  'parseInt', 'parseFloat', 'Number', 'String', 'Boolean', 'Date', 'Math',
  'JSON', 'encodeURIComponent', 'decodeURIComponent', 'esc',
]);

const referenced = new Set();
for (const [, body] of html.matchAll(HANDLER_ATTR)) {
  for (const [, name] of body.matchAll(CALL)) {
    if (!NOT_PAGE_FUNCTIONS.has(name)) referenced.add(name);
  }
}

const defined = new Set();
for (const [, name] of html.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(/g)) defined.add(name);
for (const [, name] of html.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\()/g)) {
  defined.add(name);
}
// `window.name = function(...)` is the other way this page defines a handler;
// the theme block's applyTheme / selectTheme / toggleThemeMenu all use it.
// Whether such a name is actually reachable from an inline attribute is a
// scope question this textual sweep cannot answer - _test_dashboard_theme.js
// executes the theme block and checks that.
for (const [, name] of html.matchAll(/window\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\()/g)) {
  defined.add(name);
}

const missing = [...referenced].filter(name => !defined.has(name)).sort();

// A regex that stopped matching would let this test pass silently, so insist
// it is still looking at a real page.
assert.ok(referenced.size >= 30,
  `the sweep found only ${referenced.size} handlers; the extraction broke, not the page`);

assert.deepStrictEqual(missing, [],
  `inline handlers with no function behind them: ${missing.join(', ')}`);

// The reported case, pinned directly so a rename cannot quietly reintroduce it.
assert.ok(/onclick="openLoginModal\(\)"/.test(html),
  'the empty-state login button must call openLoginModal()');
assert.ok(html.includes('id="nextDiagnostics"')
  && html.includes('id="diagTlsAdvice"')
  && html.includes("async function copyDiagnostics(btn)"),
  'the overview must expose read-only diagnostics and a copy action');
assert.ok(/recent_errors = \[row for row in reversed\(LOG_BUFFER\)[\s\S]*?info\["recent_errors"\] = recent_errors/.test(
  require('fs').readFileSync(require('path').join(__dirname, '..', 'wb_proxy.py'), 'utf8')),
  'the public health endpoint should expose only the last masked warning/error rows');
assert.ok(html.includes("id=\"diagLastError\"") && html.includes("health.recent_errors"),
  'overview diagnostics should show the sanitized recent error summary');
assert.ok(html.includes("读取本地健康状态；若已配置 CodeArts，会探测其健康状态但不发模型请求、不消耗积分。"),
  'the diagnostics card must accurately describe the local-only check and CodeArts probe behavior');
assert.ok(html.includes('id="nextSettingsSearch"')
  && html.includes('id="nextSettingsFavToggle"')
  && html.includes('function nextSettingsFilter()')
  && html.includes('function nextSettingsToggleFavorite(section, button)'),
  'settings must expose search and persistent per-section favorites');
assert.ok(/info\["api_key_configured"\] = bool\(API_KEY or auth_required\(\)\)/.test(
  require('fs').readFileSync(require('path').join(__dirname, '..', 'wb_proxy.py'), 'utf8')),
  'health should expose only whether API auth is configured, never the key');
assert.ok(/id="nextDesktopMoreBtn"[^>]*aria-controls="nextDesktopMore"[^>]*onclick="nextOpenDesktopMore\(\)"/.test(html),
  'the desktop More control must point to its collapsible panel');
assert.ok(/id="nextDesktopMore" class="next-desktop-more" hidden[\s\S]*?data-next-tab="tasks"[\s\S]*?data-next-tab="agents"[\s\S]*?data-next-tab="media"[\s\S]*?data-next-tab="logs"/.test(html),
  'the More panel must include tasks, agents, media, and logs');
assert.ok(/function nextOpenDesktopMore\(\)[\s\S]*?panel\.hidden = !panel\.hidden;[\s\S]*?aria-expanded/.test(html),
  'the More control must toggle visibility and announce the expanded state');
assert.ok(!/html\[data-ui="next"\] \.next-desktop-more\{display:none!important\}/.test(html),
  'the desktop More panel must not be force-hidden on desktop');
assert.ok(/@media \(max-width:860px\)[\s\S]{0,180}#nextDesktopMoreBtn[\s\S]*?#nextDesktopMore\{display:none!important\}/.test(html),
  'the desktop More panel should only be hidden in the mobile layout');
assert.ok(!/onclick="startLogin\(\)"/.test(html),
  'nothing may call the removed startLogin()');

console.log(`dashboard handler assertions passed (${referenced.size} handlers checked)`);
