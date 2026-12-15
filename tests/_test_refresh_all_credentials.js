/* 刷新凭证：账号工具栏的批量按钮，只作用于当前筛选 / 勾选范围。
 *
 * CHANGELOG 的账号分组（#707）与多选治理说明了批量操作的范围收紧。
 * 原样抽取 acctScopeUids() 与 refreshAccounts()：有勾选时优先勾选的账号，
 * 否则使用当前筛选结果；只发一次带显式 uids 的请求，空范围不得退化成全池。
 * 同时保留成功 / 失败提示、加载账号、按钮禁用与复位、账号工具栏及英文词条检查。
 *
 * Run with Node: node tests/_test_refresh_all_credentials.js
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const html = fs.readFileSync(path.join(__dirname, '..', 'dashboard.html'), 'utf8');

const start = html.indexOf('async function refreshAccounts');
const end = html.indexOf('async function setAll');
assert.ok(start > 0 && end > start,
  'dashboard.html 里找不到 refreshAccounts，测试需要更新');

const source = html.slice(start, end);
const scopeStart = html.indexOf('function acctScopeUids(){');
const scopeEnd = html.indexOf('function updateBatchPoolBar', scopeStart);
assert.ok(scopeStart > 0 && scopeEnd > scopeStart,
  'dashboard.html 里找不到 acctScopeUids，测试需要更新');
const scopeSource = html.slice(scopeStart, scopeEnd);

function makeHarness(response, {filteredUids = ['a', 'b'], pickedUids = []} = {}) {
  const calls = { posts: [], toasts: [], loads: 0 };
  const postJSON = async (url, body) => {
    calls.posts.push({ url, body });
    if (response instanceof Error) throw response;
    return response;
  };
  const toast = (msg, kind) => calls.toasts.push({ msg, kind });
  const loadAccounts = async () => { calls.loads++; };
  // 运行真实 scope 决策；只提供勾选 / 筛选输入，不改写被测源码或请求体。
  const acctSelUids = () => pickedUids.slice();
  const filteredAccountsForBulk = () => filteredUids.map(uid => ({uid}));
  const factory = new Function('postJSON', 'toast', 'loadAccounts',
    'acctSelUids', 'filteredAccountsForBulk',
    scopeSource + '\n' + source + '\nreturn refreshAccounts;');
  return { fn: factory(postJSON, toast, loadAccounts, acctSelUids, filteredAccountsForBulk), calls };
}

function makeButton() {
  return { disabled: false, textContent: '刷新凭证' };
}

(async () => {
  // 1) 无勾选时只刷新当前筛选的多个账号，一次 POST 且显式传入完整 uids。
  {
    const filteredUids = ['b', 'd', 'a'];
    const h = makeHarness({ results: filteredUids.map(uid => ({uid, ok: true})) },
      {filteredUids});
    const btn = makeButton();
    await h.fn(btn);
    assert.strictEqual(h.calls.posts.length, 1, '批量刷新应只发一次请求');
    assert.strictEqual(h.calls.posts[0].url, '/accounts/refresh');
    assert.deepStrictEqual(h.calls.posts[0].body, {uids: filteredUids},
      '必须精确传入当前 scope，不能漏账号、扩展范围或用空请求体刷新全池');
  }

  // 2) 全部成功：报「刷新完成: 2/2」，用 ok 配色
  {
    const h = makeHarness({ results: [{ uid: 'a', ok: true }, { uid: 'b', ok: true }] });
    await h.fn(makeButton());
    assert.strictEqual(h.calls.toasts.length, 1, '全成功不该再弹第二条');
    assert.strictEqual(h.calls.toasts[0].msg, '刷新完成: 2/2');
    assert.strictEqual(h.calls.toasts[0].kind, 'ok');
  }

  // 3) 部分失败：第一条报完成数并降级成 warn，第二条带出错误与失败条数
  {
    const h = makeHarness({ results: [
      { uid: 'a', ok: true },
      { uid: 'b', ok: false, error: 'HTTP 401' },
      { uid: 'c', ok: false, error: 'HTTP 401' },
    ] }, {filteredUids: ['a', 'b', 'c']});
    const btn = makeButton();
    await h.fn(btn);
    assert.strictEqual(h.calls.toasts.length, 2);
    assert.strictEqual(h.calls.toasts[0].msg, '刷新完成: 1/3');
    assert.strictEqual(h.calls.toasts[0].kind, 'warn', '有失败时完成提示不能再报绿');
    assert.strictEqual(h.calls.toasts[1].msg, '刷新失败: HTTP 401 (2)',
      '失败提示要带上原因和条数');
    assert.strictEqual(h.calls.toasts[1].kind, 'bad');
    assert.strictEqual(h.calls.loads, 1, '部分失败也要重载账号列表');
    assert.strictEqual(btn.disabled, false);
    assert.strictEqual(btn.textContent, '刷新凭证');
    assert.strictEqual(h.calls.posts.length, 1, '部分失败不能自动补发或扩大范围');
  }

  // 4) 后端没给 error 时兜底成「未知错误」，不能出现 undefined
  {
    const h = makeHarness({ results: [{ uid: 'a', ok: false }] }, {filteredUids: ['a']});
    await h.fn(makeButton());
    assert.strictEqual(h.calls.toasts.length, 2);
    assert.strictEqual(h.calls.toasts[1].msg, '刷新失败: 未知错误 (1)');
    assert.strictEqual(h.calls.toasts[1].kind, 'bad');
    assert.strictEqual(h.calls.loads, 1, '收到失败结果也要重载账号列表');
  }

  // 5) 请求本身失败（网络 / 面板会话过期）：走 catch，报 bad，不留假成功
  {
    const h = makeHarness(new Error('unauthorized'));
    const btn = makeButton();
    await h.fn(btn);
    assert.strictEqual(h.calls.toasts.length, 1);
    assert.strictEqual(h.calls.toasts[0].msg, '刷新失败: unauthorized');
    assert.strictEqual(h.calls.toasts[0].kind, 'bad');
    assert.deepStrictEqual(h.calls.posts,
      [{url: '/accounts/refresh', body: {uids: ['a', 'b']}}],
      '网络失败不能自动补发或回退成全池刷新');
    assert.strictEqual(h.calls.loads, 0, '网络失败没有可重载的刷新结果');
    assert.strictEqual(btn.disabled, false, '网络失败也要恢复按钮');
    assert.strictEqual(btn.textContent, '刷新凭证');
  }

  // 6) 收到刷新结果后要重画账号卡片，否则新凭证不在面板上体现
  {
    const h = makeHarness({ results: [{ uid: 'a', ok: true }] }, {filteredUids: ['a']});
    await h.fn(makeButton());
    assert.strictEqual(h.calls.loads, 1, '刷新后必须重载账号列表');
  }

  // 7) 请求实际悬停期间禁用按钮、显示进度；结束后复位，仍只发一次 POST。
  {
    let resolveResponse;
    const response = new Promise(resolve => { resolveResponse = resolve; });
    const h = makeHarness(response, {filteredUids: ['a']});
    const btn = makeButton();
    const pending = h.fn(btn);
    assert.strictEqual(btn.disabled, true, '请求在飞时应禁用按钮，防连点');
    assert.strictEqual(btn.textContent, '刷新中...');
    assert.strictEqual(h.calls.posts.length, 1);
    assert.strictEqual(h.calls.loads, 0, '响应前不能重载账号列表');
    assert.deepStrictEqual(h.calls.toasts, [], '响应前不能报刷新完成');
    resolveResponse({ results: [{ uid: 'a', ok: true }] });
    await pending;
    assert.strictEqual(btn.disabled, false);
    assert.strictEqual(btn.textContent, '刷新凭证');
    assert.strictEqual(h.calls.posts.length, 1);
  }

  // 8) 没传按钮也不能炸（按钮是可选的）
  {
    const h = makeHarness({ results: [{ uid: 'a', ok: true }] }, {filteredUids: ['a']});
    await h.fn();
    assert.strictEqual(h.calls.toasts[0].msg, '刷新完成: 1/1');
    assert.strictEqual(h.calls.posts.length, 1);
    assert.strictEqual(h.calls.loads, 1);
  }

  // 9) 按钮必须位于账号列表自己的工具栏，不能被别处同名文案或词条蒙混通过。
  {
    const section = html.match(/<section\b[^>]*\bid="workbuddyAccountsSection"[^>]*>([\s\S]*?)<\/section>/);
    assert.ok(section, '找不到 WorkBuddy 账号列表区块');
    const bar = section[1].match(/<div class="toolbar">([\s\S]*?)<div id="accounts">/);
    assert.ok(bar, '找不到账号列表工具栏');
    const buttons = [...bar[1].matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)]
      .filter(match => /\bonclick="refreshAccounts\(this\)"/.test(match[1]));
    assert.strictEqual(buttons.length, 1, '账号工具栏必须恰有一个 refreshAccounts 按钮');
    assert.strictEqual(buttons[0][2].replace(/<[^>]*>/g, '').trim(), '刷新凭证');
    assert.ok(/title="[^"]*有勾选时只刷新勾选的账号，没有勾选时刷新当前筛选结果的全部账号[^"]*"/.test(buttons[0][1]),
      '按钮说明必须与实际勾选 / 筛选范围一致');
  }

  // 10) 验证当前按钮文案的英文词条，而非仍留在字典里的旧「一键」词条。
  {
    assert.ok(/'刷新凭证':\s*'Refresh token'/.test(html),
      'DICT 里缺少当前「刷新凭证」按钮的英文词条');
  }

  // 11) 多个勾选账号优先于更大的筛选集合，不能刷到未勾选的 a / c。
  {
    const pickedUids = ['d', 'b'];
    const h = makeHarness({ results: pickedUids.map(uid => ({uid, ok: true})) },
      {filteredUids: ['a', 'b', 'c', 'd'], pickedUids});
    const btn = makeButton();
    await h.fn(btn);
    assert.deepStrictEqual(h.calls.posts,
      [{url: '/accounts/refresh', body: {uids: pickedUids}}],
      '勾选范围必须原样用于唯一一次 POST，不能退回筛选全集或全池');
    assert.deepStrictEqual(h.calls.toasts, [{msg: '刷新完成: 2/2', kind: 'ok'}]);
    assert.strictEqual(h.calls.loads, 1);
    assert.strictEqual(btn.disabled, false);
    assert.strictEqual(btn.textContent, '刷新凭证');
  }

  // 12) 即使筛选集合为空，有勾选时也必须精确刷新该单一目标。
  {
    const h = makeHarness({ results: [{uid: 'd', ok: true}] },
      {filteredUids: [], pickedUids: ['d']});
    await h.fn(makeButton());
    assert.deepStrictEqual(h.calls.posts,
      [{url: '/accounts/refresh', body: {uids: ['d']}}]);
    assert.strictEqual(h.calls.toasts[0].msg, '刷新完成: 1/1');
  }

  // 13) 无勾选、筛选也无账号：不发 POST、不重载，只警告并恢复按钮。
  {
    const h = makeHarness(new Error('no target must not POST'), {filteredUids: []});
    const btn = makeButton();
    btn.disabled = true;
    btn.textContent = '刷新中...';
    await h.fn(btn);
    assert.deepStrictEqual(h.calls.posts, [], '空范围不得发送 {} 或空 uids 误刷全池');
    assert.strictEqual(h.calls.loads, 0);
    assert.deepStrictEqual(h.calls.toasts, [{msg: '当前没有可刷新的账号', kind: 'warn'}]);
    assert.strictEqual(btn.disabled, false);
    assert.strictEqual(btn.textContent, '刷新凭证');
  }

  // 14) 空范围且没有按钮同样安全退出，不能绕过 no-target 保护。
  {
    const h = makeHarness(new Error('no target must not POST'), {filteredUids: []});
    await h.fn();
    assert.deepStrictEqual(h.calls.posts, []);
    assert.strictEqual(h.calls.loads, 0);
    assert.deepStrictEqual(h.calls.toasts, [{msg: '当前没有可刷新的账号', kind: 'warn'}]);
  }

  console.log('ok - refresh all credentials (14 cases)');
})().catch(error => { console.error(error); process.exitCode = 1; });
