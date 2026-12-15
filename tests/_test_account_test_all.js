/* 批量「测试」：账号工具栏入口、明确作用域、网络归因与结果转义。
 *
 * 页面脚本只在显式沙箱中运行。fetch 按路由返回固定夹具，未登记的请求
 * 一律拒绝，绝不回落到真实服务。每次操作只允许一个批量 POST；延迟响应
 * 验证飞行期间按钮禁用、没有逐账号并发请求。服务端探针并发不由本套件模拟。
 *
 * Run with Node: node tests/_test_account_test_all.js
 */
'use strict';
const assert = require('assert');
const vm = require('node:vm');
const {dashboardHtml} = require('./_dashboard_source.js');
const {loadDashboard} = require('./_dashboard_sandbox.js');

let checks = 0;
function check(label, ok, detail) {
  checks++;
  assert.ok(ok, label + (detail === undefined ? '' : '  -> ' + detail));
}
function same(label, actual, expected) {
  checks++;
  assert.deepStrictEqual(actual, expected, label);
}
const clone = value => JSON.parse(JSON.stringify(value));
const html = dashboardHtml();

/* 只检查真实账号区的工具栏按钮，不让行内「测试」、注释或脚本字符串顶替入口。 */
const section = html.match(/<section\b[^>]*\bid="workbuddyAccountsSection"[^>]*>([\s\S]*?)<\/section>/);
check('账号区必须存在', section);
const markup = section[1].replace(/<!--[\s\S]*?-->/g, '');
const toolbarStart = markup.indexOf('<div class="toolbar">');
const toolbarEnd = markup.indexOf('<div id="accounts">', toolbarStart);
check('账号工具栏应在账号列表容器之前', toolbarStart >= 0 && toolbarEnd > toolbarStart);
const toolbar = markup.slice(toolbarStart, toolbarEnd);
const testButtons = [...toolbar.matchAll(/<button\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/button>/g)]
  .filter(button => /(?:^|\s)onclick="testAccounts\(this\)"/.test(button[1]));
same('账号工具栏只能有一个 testAccounts(this) 入口', testButtons.length, 1);
same('批量按钮当前文案为「测试」', testButtons[0][2].trim(), '测试');
check('工具栏说明勾选优先与当前筛选范围', testButtons[0][1].includes('有勾选时只测勾选的账号')
  && testButtons[0][1].includes('没有勾选时测当前筛选结果的全部账号'));
const modal = html.match(/<div class="modal-mask" id="testAllModal">([\s\S]*?)(?=<div class="modal-mask"|$)/);
check('结果弹窗 #testAllModal 必须在页面上', modal);
check('弹窗应包含结果容器 #testAllBody', /id="testAllBody"/.test(modal[1]));
check('弹窗重新测试仍绑定 testAccounts(null)', /onclick="testAccounts\(null\)"[^>]*>重新测试</.test(modal[1]));
check('弹窗要能关掉', /onclick="closeTestAll\(\)"/.test(modal[1]));

const CN_GOOD = 'cn000001-0000';
const CN_BAD = 'cn000002-0000';
const CN_OTHER_GROUP = 'cn000003-0000';
const INTL = 'intl000001-0000';
function account(uid, nickname, realm, extra) {
  return Object.assign({uid, nickname, realm, enabled: true, source: 'oauth', product: 'workbuddy',
    poolScope: 'text', group: '目标组', weight: 1, expiresIn: '7d',
    // 回读不触发自动补积分；本套件只允许 /accounts/test 产生 POST。
    credits: {remain: 10, size: 10}}, extra);
}
const ACCOUNTS = [
  account(CN_GOOD, '好账号', 'cn'),
  account(CN_BAD, '坏账号', 'cn'),
  account(CN_OTHER_GROUP, '其他组账号', 'cn', {group: '其他组'}),
  account(INTL, '国际账号', 'intl'),
  account('cn-media-0000', '媒体账号', 'cn', {poolScope: 'media'}),
  account('cn-query-0000', '搜索外', 'cn'),
  account('cn-disabled-0000', '停用账号', 'cn', {enabled: false}),
];
const NET_OK = {realm: 'cn', host: 'www.workbuddy.cn', ip: '1.2.3.4', ok: true,
  dns_ms: 4, tcp_ms: 21, error: ''};
const NET_DOWN = {realm: 'cn', host: 'www.workbuddy.cn', ip: '', ok: false,
  dns_ms: null, tcp_ms: null, error: 'DNS 解析失败：gaierror'};
const PARTIAL = {
  ok: true, network: NET_OK,
  summary: {realm: 'cn', model: 'fixture-model', tested: 2, passed: 1, failed: 1,
    networkDown: false, elapsed_ms: 1234},
  results: [
    {uid: CN_GOOD, nickname: '好账号', realm: 'cn', ok: true, elapsed_ms: 900,
      reply: 'Hi!', error: '', network: false},
    {uid: CN_BAD, nickname: '坏账号', realm: 'cn', ok: false, elapsed_ms: 30,
      status: 429, reply: '', error: 'HTTP 429: 频率限制', network: false, fails: 2},
  ],
};
function passedReply(uids, realm = 'cn') {
  return {ok: true, network: Object.assign({}, NET_OK, {realm}),
    summary: {realm, model: 'fixture-model', tested: uids.length, passed: uids.length,
      failed: 0, networkDown: false, elapsed_ms: 20},
    results: uids.map(uid => ({uid, nickname: ACCOUNTS.find(a => a.uid === uid).nickname,
      realm, ok: true, elapsed_ms: 10, reply: 'OK', error: '', network: false}))};
}
function response(body, status = 200) {
  return {status, ok: status >= 200 && status < 300,
    json: () => Promise.resolve(clone(body)),
    text: () => Promise.resolve(JSON.stringify(body))};
}

const requests = [];
const unexpected = [];
const toasts = [];
let activeTests = 0;
let maxActiveTests = 0;
let testResponder = () => Promise.resolve(response(PARTIAL));
const page = loadDashboard({
  fetch: (url, options = {}) => {
    const request = {url: String(url), method: String(options.method || 'GET').toUpperCase(),
      body: options.body};
    requests.push(request);
    if(request.url === '/accounts/test' && request.method === 'POST') {
      activeTests++;
      maxActiveTests = Math.max(maxActiveTests, activeTests);
      return testResponder().finally(() => { activeTests--; });
    }
    if(request.method === 'GET') {
      if(request.url === '/panel/status') return Promise.resolve(response({authenticated: false}));
      if(request.url === '/accounts?realm=all') return Promise.resolve(response({accounts: ACCOUNTS}));
      if(request.url === '/usage/by-account') return Promise.resolve(response({accounts: []}));
      if(request.url === '/activity/history?range=today&limit=200') return Promise.resolve(response({rows: []}));
      if(request.url === '/proxy/slots') return Promise.resolve(response({slots: []}));
      if(request.url === '/scheduler') return Promise.resolve(response({}));
    }
    unexpected.push(request);
    return Promise.reject(new Error('未登记的假 fetch: ' + request.method + ' ' + request.url));
  },
});
page.toast = (msg, kind) => { toasts.push({msg: String(msg), kind}); };
same('dashboard 应暴露 testAccounts', typeof page.testAccounts, 'function');
same('dashboard 应暴露 testAccount', typeof page.testAccount, 'function');
const bodyHtml = () => page.document.getElementById('testAllBody').innerHTML;
const modalShown = () => page.document.getElementById('testAllModal').classList.contains('show');
const button = () => ({disabled: false, textContent: '测试'});
function resetScope(options = {}) {
  page.ACCOUNTS = clone(ACCOUNTS);
  page.VIEW_REALM = options.realm || 'cn';
  // 这些是页面的顶层 lexical 状态，不是 window 属性；只在本测试沙箱内设置。
  vm.runInContext('Object.assign(ACCOUNT_FILTERS, ' + JSON.stringify({
    query: options.query === undefined ? '账号' : options.query,
    status: 'healthy', group: '目标组', errorCode: '',
  }) + '); POOL_FILTER = "text"; ACCOUNT_SELECTED.clear();'
    + JSON.stringify(options.selected || []) + '.forEach(uid => ACCOUNT_SELECTED.add(uid));', page);
  requests.length = 0;
  toasts.length = 0;
  testResponder = () => Promise.resolve(response(PARTIAL));
}
function expectRequest(expected) {
  const calls = requests.filter(r => r.url === '/accounts/test');
  same('该操作只能请求一次 /accounts/test', calls.length, 1);
  same('测试接口必须使用 POST', calls[0].method, 'POST');
  same('该操作总共只能发出一个 POST（不可逐账号扇出或顺带写其他接口）',
    requests.filter(r => r.method === 'POST').length, 1);
  same('测试请求体必须精确匹配目标 scope', JSON.parse(calls[0].body), expected);
}
function expectReset(btn) {
  same('按钮完成后必须重新启用', btn.disabled, false);
  same('按钮最终文案必须是「测试」', btn.textContent, '测试');
}
function expectReload() {
  same('测试完成后应回读一次真实账号列表路由',
    requests.filter(r => r.url === '/accounts?realm=all' && r.method === 'GET').length, 1);
  same('按路由返回的账号夹具应保留完整多 realm 名单',
    Array.from(page.ACCOUNTS, a => a.uid), ACCOUNTS.map(a => a.uid));
  check('账号回读不得因坏夹具失败', !toasts.some(t => t.msg.includes('账号加载失败')), JSON.stringify(toasts));
}

(async () => {
  // 等初始 /panel/status 假响应落定；不启动已认证面板或真实服务。
  await Promise.resolve();
  await Promise.resolve();

  // 无勾选：当前 realm + 号池 + 搜索 + 状态 + 分组，不得退化为整池或当前分页。
  resetScope();
  let release;
  testResponder = () => new Promise(resolve => { release = resolve; });
  const btn = button();
  const pending = page.testAccounts(btn);
  same('飞行期间按钮禁用', btn.disabled, true);
  same('飞行期间显示测试中', btn.textContent, '测试中...');
  check('等待响应时已打开结果弹窗', modalShown());
  same('等待响应时只有一个批量请求，没有逐账号并发请求', requests.length, 1);
  same('等待响应时只有一个在途测试请求', activeTests, 1);
  expectRequest({realm: 'cn', uids: [CN_GOOD, CN_BAD]});
  check('响应到达前不得提前报告完成', toasts.length === 0);
  release(response(PARTIAL));
  await pending;
  expectRequest({realm: 'cn', uids: [CN_GOOD, CN_BAD]});
  expectReset(btn);
  expectReload();
  const shown = bodyHtml();
  check('渲染本机连通性与主机', shown.includes('本机网络正常') && shown.includes('www.workbuddy.cn'));
  check('渲染 DNS/TCP 耗时', shown.includes('DNS 4ms') && shown.includes('TCP 21ms'));
  check('通过行显示账号与回复', shown.includes('好账号') && shown.includes('Hi!'));
  check('失败行显示账号与原因', shown.includes('坏账号') && shown.includes('HTTP 429'));
  check('失败行显示连续失败次数', shown.includes('连续失败 2 次'));
  check('部分失败使用 warn 汇总', toasts.some(t => t.msg === '测试: 1/2 通过 (1234ms)' && t.kind === 'warn'));

  // 勾选优先于当前筛选，但另一个 realm 的残留选择绝不能越界。
  resetScope({selected: [CN_OTHER_GROUP, INTL]});
  testResponder = () => Promise.resolve(response(passedReply([CN_OTHER_GROUP])));
  const selectedBtn = button();
  await page.testAccounts(selectedBtn);
  expectRequest({realm: 'cn', uids: [CN_OTHER_GROUP]});
  expectReset(selectedBtn);
  expectReload();
  check('全通过使用 ok 汇总', toasts.some(t => t.msg === '测试: 1/1 通过 (20ms)' && t.kind === 'ok'));

  resetScope({realm: 'intl'});
  testResponder = () => Promise.resolve(response(passedReply([INTL], 'intl')));
  await page.testAccounts(null);
  expectRequest({realm: 'intl', uids: [INTL]});
  expectReload();
  check('重新测试不带按钮也应展示结果', modalShown() && bodyHtml().includes('国际账号'));

  // 空筛选结果与空账号池都必须无 POST，不能退回服务端整池测试。
  for(const emptyPool of [false, true]) {
    resetScope({query: emptyPool ? '账号' : '不存在的账号'});
    if(emptyPool) page.ACCOUNTS = [];
    const emptyBtn = button();
    await page.testAccounts(emptyBtn);
    same('空 scope 不得发送任何请求（emptyPool=' + emptyPool + '）', requests, []);
    expectReset(emptyBtn);
    check('空 scope 仍展示明确结果', modalShown() && bodyHtml().includes('当前没有可测试的账号。'));
    check('空 scope 使用 warn 提示', toasts.some(t => t.msg === '当前没有可测试的账号。' && t.kind === 'warn'));
  }

  resetScope();
  const down = clone(PARTIAL);
  down.network = NET_DOWN;
  down.summary = Object.assign({}, down.summary, {passed: 0, failed: 2, networkDown: true});
  down.results = down.results.map(row => Object.assign({}, row, {ok: false, reply: '', fails: 0,
    error: '本机网络不可用：DNS 解析失败', network: true}));
  testResponder = () => Promise.resolve(response(down));
  const downBtn = button();
  await page.testAccounts(downBtn);
  expectRequest({realm: 'cn', uids: [CN_GOOD, CN_BAD]});
  expectReset(downBtn);
  expectReload();
  const downHtml = bodyHtml();
  check('网络行报不通并写出原因', downHtml.includes('本机网络不通') && downHtml.includes('DNS 解析失败'));
  check('断网的账号行不能标成失败', !downHtml.includes('>失败<'));
  same('两条账号行都应标成本机网络', (downHtml.match(/<span class="badge warn">本机网络<\/span>/g) || []).length, 2);
  check('断网 toast 说明网络故障与不计入熔断', toasts.some(t => t.kind === 'bad'
    && t.msg.includes('本机网络不通') && t.msg.includes('未被计入熔断')));

  // 上游昵称、回复、失败原因都只能当文本，不能成为结果弹窗中的 HTML。
  resetScope();
  const escapedReply = clone(PARTIAL);
  escapedReply.results[0].nickname = '<img src=x onerror=alert(1)>';
  escapedReply.results[0].reply = '<b>bold</b>';
  escapedReply.results[1].error = '<script>bad</script> & HTTP 429';
  testResponder = () => Promise.resolve(response(escapedReply));
  await page.testAccounts(null);
  expectRequest({realm: 'cn', uids: [CN_GOOD, CN_BAD]});
  const escaped = bodyHtml();
  check('昵称里的 HTML 被完整转义', !escaped.includes('<img') && escaped.includes('&lt;img src=x onerror=alert(1)&gt;'));
  check('回复里的 HTML 被完整转义', !escaped.includes('<b>bold</b>') && escaped.includes('&lt;b&gt;bold&lt;/b&gt;'));
  check('失败原因里的 HTML 与 & 被转义', !escaped.includes('<script>bad</script>')
    && escaped.includes('&lt;script&gt;bad&lt;/script&gt; &amp; HTTP 429'));
  check('转义后仍保留失败次数', escaped.includes('连续失败 2 次'));

  // HTTP 错误与 fetch 拒绝都应走错误结果并复位，不能误报成功或重试扇出。
  for(const failure of ['http', 'transport']) {
    resetScope();
    const message = '<b>fixture failure</b>';
    testResponder = failure === 'http'
      ? () => Promise.resolve(response({error: {message}}, 503))
      : () => Promise.reject(new Error(message));
    const failedBtn = button();
    await page.testAccounts(failedBtn);
    expectRequest({realm: 'cn', uids: [CN_GOOD, CN_BAD]});
    expectReset(failedBtn);
    check(failure + ' 错误应展示请求失败并转义原因', bodyHtml().includes('测试请求失败: ')
      && bodyHtml().includes('&lt;b&gt;fixture failure&lt;/b&gt;') && !bodyHtml().includes('<b>fixture failure</b>'));
    same(failure + ' 错误不得继续回读或重试', requests.length, 1);
    check(failure + ' 错误不得报通过', !toasts.some(t => t.msg.includes('通过')));
  }

  // 单账号路径仍只带 uid；网络故障与账号失败必须区分，所有分支都复位按钮。
  const singleCases = [
    {reply: {ok: true, uid: CN_GOOD, elapsed_ms: 10, model: 'fixture-model', reply: 'OK'},
      expected: '测试通过 (10ms) [fixture-model]: OK', kind: 'ok'},
    {reply: {ok: false, uid: CN_GOOD, status: 500, network: true, error: '本机网络不可用：DNS 解析失败'},
      expected: '本机网络不可用: 本机网络不可用：DNS 解析失败', kind: 'bad'},
    {reply: {ok: false, uid: CN_GOOD, status: 429, error: 'HTTP 429: 频率限制'},
      expected: '测试失败: HTTP 429: 频率限制', kind: 'bad'},
  ];
  for(const item of singleCases) {
    resetScope();
    testResponder = () => Promise.resolve(response(item.reply));
    const rowBtn = button();
    await page.testAccount(CN_GOOD, rowBtn);
    expectRequest({uid: CN_GOOD});
    expectReset(rowBtn);
    expectReload();
    check('单账号反馈应区分成功、网络与账号失败', toasts.some(t => t.msg === item.expected && t.kind === item.kind));
    if(item.reply.network) check('本机断网不得报账号测试失败', !toasts.some(t => t.msg.includes('测试失败')));
  }

  page.closeTestAll();
  same('关闭结果弹窗应移除 show', modalShown(), false);
  same('所有在途假测试均已结束', activeTests, 0);
  same('按顺序完成各场景，最多一个在途批量/单账号测试请求', maxActiveTests, 1);
  same('所有请求都必须命中显式假路由，不能默默忽略额外请求', unexpected, []);
  console.log('account test-all assertions passed (' + checks + ' checks)');
})().catch(err => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});
