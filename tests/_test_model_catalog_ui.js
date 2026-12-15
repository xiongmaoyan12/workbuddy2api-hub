/* Model catalogue semantics and safety contracts.
 * Synthetic DOM/HTTP responses only; never contacts the gateway or provider.
 * Run: node tests/_test_model_catalog_ui.js
 */
'use strict';
const assert = require('node:assert/strict');
const {dashboardHtml, dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');
const html = dashboardHtml();
const healthHeader = html.match(/<th id="modelHealthTh"[\s\S]*?<\/th>/)[0];
const modelTableMarkup = html.match(/<table id="modelsTable"[\s\S]*?<\/table>/)[0];
const headers = [...modelTableMarkup.matchAll(/<th\b[^>]*>([\s\S]*?)<\/th>/g)].map(m=>m[1].replace(/<[^>]+>/g,'').trim());
assert.equal(headers.length,11);
assert.deepEqual(headers.slice(8,10),['福利 / 类型','对外名称']);
const sortSelect = html.match(/<select id="modelCatalogSort"[^>]*>([\s\S]*?)<\/select>/)[1];
const sortOptions = [...sortSelect.matchAll(/<option value="(\d+)">([^<]+)<\/option>/g)];
assert.deepEqual(sortOptions.map(m=>Number(m[1])),[0,1,2,3,4,5,6,7,8]);
assert.equal(sortOptions[8][2],headers[8]);
assert.match(html,/if\(th\.getAttribute\('title'\) === SORT_HINT\) th\.removeAttribute\('title'\)/,
  'sorting cleanup must not remove catalogue-specific explanatory titles');
assert.doesNotMatch(healthHeader,/onclick=/,'table headers must not run a paid model test');
assert.match(html,/<button[^>]*id="btnTestModels"[^>]*onclick="testAllModels\(this\)"/);
assert.ok(html.includes('.console-filterbar:not(.acct-filterbar):not(.recent-filterbar):not(.model-catalog-filters)'), 'classic must retain model filters');
assert.match(html,/body\.win-capped #gatewayModelsSection > \.model-catalog-header\{position:static\}/, 'mobile scroll must not be hidden behind a large sticky catalogue header');

const FIXTURE = {
  codearts: {realm:'codearts', data:[
    {id:'preview-codearts-benefit', name:'CA Benefit', benefit:true, category:'Synthetic <group>', tags:['<img src=x>', 'safe-tag'], supports_vision:true, supports_tool_calls:true, supports_reasoning:true, context_length:128000, max_output_tokens:16384},
    {id:'preview-codearts-partial', name:'CA Partial', model_category:'Synthetic text', tags:['partial-tag'], supports_tool_calls:false},
  ], catalog:{source:'synthetic-preview'}},
  intl: {realm:'intl', data:[
    {id:'preview-fast', name:'Fast'},
    {id:'preview-alpha', name:'Alpha'},
    {id:'friendly-fast', name:'Friendly Fast'},
  ], catalog:{source:'synthetic-preview'}},
  cn: {realm:'cn', data:[
    {id:'preview-fast', name:'Fast'},
    {id:'cn-only', name:'CN only'},
  ], catalog:{source:'synthetic-preview'}},
};
const INITIAL_BROWSER_NOW = Date.UTC(2026, 11, 3, 12, 0, 0);
const clone = value => JSON.parse(JSON.stringify(value));
function response(payload, ok=true){
  return {ok, status:ok?200:500, json:async()=>clone(payload),
    text:async()=>JSON.stringify(payload)};
}
function isImplicitSelectionConfirmation(text){
  // Only acknowledge the one-time conversion from implicit all-selected to an
  // explicit global list. Test and global-toggle confirmations stay opt-in.
  return String(text).includes('默认全选改为固定清单');
}
function harness(configured=true, options={}){
  const tbody = dom.makeElement('tbody');
  const boxes = ['preview-fast','preview-alpha','friendly-fast'].map(id=>{
    const box = dom.makeElement('input');
    box.dataset.modelId = id;
    box.classList.add('model-pick');
    box.checked = true;
    return box;
  });
  const requests = [], confirmations = [];
  const controls = {
    confirm:false, materializationConfirm:true, failToggle:false,
    failHealth:false, failDisabled:false, failSettings:false,
    failSelectionGet:false, failSelectionPost:false, failAlias:false,
    holdTest:null, holdIntl:null, holdToggle:null, holdAlias:null,
    holdSelectionGet:null, holdSelectionPost:null,
    healthModels:null, disabledList:['removed-global-id'],
    normalizeSelection:null,
  };
  let selectionConfigured = configured;
  let selection = configured ? ['preview-fast','cn-only'] : [];
  let aliases = {'friendly-fast':'preview-fast'};
  const toggleStats = {active:0, maxConcurrent:0};
  const aliasStats = {active:0, maxConcurrent:0};
  const selectionPostPayloads = [];
  let browserNow = INITIAL_BROWSER_NOW;
  const BrowserDate = class extends Date {
    constructor(...args){ super(...(args.length ? args : [browserNow])); }
    static now(){ return browserNow; }
  };
  const freshHealth = ()=>controls.healthModels ? clone(controls.healthModels) : ({
    'preview-fast':{ok:true, realm:'cn', elapsed_ms:321,
      checked_at:Math.floor(browserNow/1000)-60, age_seconds:60},
    'preview-alpha':{ok:false, realm:'intl', status:503,
      checked_at:Math.floor(browserNow/1000)-120, age_seconds:120},
  });
  dom.installDom({
    confirm:text=>{
      confirmations.push(text);
      if(typeof controls.confirm === 'function') return !!controls.confirm(text);
      return controls.confirm === true
        || (controls.materializationConfirm && isImplicitSelectionConfirmation(text));
    },
    querySelector:{'#modelsTable tbody':tbody},
    querySelectorAll:{'#modelsTable input.model-pick':boxes},
    fetch:async(url, opts={})=>{
      const parsed = new URL(String(url), 'http://synthetic.invalid');
      const method = String(opts.method||'GET').toUpperCase();
      requests.push({url:String(url), method, headers:opts.headers||{}, body:opts.body||''});
      if(parsed.pathname === '/v1/models'){
        const realm = parsed.searchParams.get('realm');
        if(realm === 'intl' && controls.holdIntl) await controls.holdIntl;
        return response(FIXTURE[realm] || {realm, data:[], catalog:{source:'synthetic-preview'}});
      }
      if(parsed.pathname === '/settings' && method === 'GET'){
        if(controls.failSettings) return response({error:{message:'Synthetic settings read failure'}},false);
        return response({model_aliases_enabled:!controls.aliasesOff, model_aliases:aliases});
      }
      if(parsed.pathname === '/settings/save' && method === 'POST'){
        const body = JSON.parse(opts.body||'{}');
        if(!Object.prototype.hasOwnProperty.call(body,'model_aliases'))
          throw new Error('unexpected settings save in model alias fixture');
        aliasStats.active++;
        aliasStats.maxConcurrent = Math.max(aliasStats.maxConcurrent, aliasStats.active);
        try{
          if(controls.holdAlias) await controls.holdAlias;
          if(controls.failAlias) return response({error:{message:'Synthetic alias save failure'}},false);
          aliases = clone(body.model_aliases);
          return response({model_aliases:aliases});
        }finally{ aliasStats.active--; }
      }
      if(parsed.pathname === '/agents/model-selection'){
        if(method === 'POST'){
          const body = JSON.parse(opts.body||'{}');
          selectionPostPayloads.push(clone(body.models));
          if(controls.holdSelectionPost) await controls.holdSelectionPost;
          if(controls.failSelectionPost)
            return response({error:{message:'Synthetic selection save failure'}},false);
          selection = Array.isArray(controls.normalizeSelection)
            ? clone(controls.normalizeSelection) : clone(body.models);
          controls.normalizeSelection = null;
          selectionConfigured = true;
          return response({configured:true, selected_models:selection});
        }
        if(controls.holdSelectionGet) await controls.holdSelectionGet;
        if(controls.failSelectionGet)
          return response({error:{message:'Synthetic selection read failure'}},false);
        return response({configured:selectionConfigured, selected_models:selection});
      }
      if(parsed.pathname === '/models/health'){
        if(controls.failHealth) return response({error:{message:'Synthetic health read failure'}},false);
        return response({models:freshHealth()});
      }
      if(parsed.pathname === '/models/disabled'){
        if(controls.failDisabled) return response({error:{message:'Synthetic disabled read failure'}},false);
        return response({disabled:controls.disabledList});
      }
      if(parsed.pathname === '/models/test'){
        if(!options.allowSimulatedActions) throw new Error('unexpected simulated action');
        if(controls.holdTest) await controls.holdTest;
        return response({realm:parsed.searchParams.get('realm'),tested:2,ok:1});
      }
      if(parsed.pathname === '/models/toggle'){
        if(!options.allowSimulatedActions) throw new Error('unexpected simulated action');
        toggleStats.active++;
        toggleStats.maxConcurrent = Math.max(toggleStats.maxConcurrent, toggleStats.active);
        try{
          if(controls.holdToggle) await controls.holdToggle;
          if(controls.failToggle) return response({error:{message:'Synthetic save failure'}},false);
          const body = JSON.parse(opts.body||'{}');
          const current = controls.disabledList.slice();
          controls.disabledList = current.filter(name=>String(name).toLowerCase() !== String(body.model).toLowerCase());
          if(!body.enabled) controls.disabledList.push(body.model);
          return response({disabled:controls.disabledList});
        }finally{ toggleStats.active--; }
      }
      throw new Error('unexpected synthetic request: ' + parsed.pathname);
    },
  });
  // A browser window is the global object. Keep that identity for this one
  // binding rather than two unrelated arrays in Node's fake window/global.
  Object.defineProperty(global,'MODELS_DATA', {configurable:true,
    get:()=>window.MODELS_DATA, set:value=>{window.MODELS_DATA=value;}});
  const api = new Function('Date', dashboardScript() + `
    return {
      loadModels, loadAgentModelSelection, applyModelPickAction, changeModelPick,
      renderAvailableModels, modelHealthState, modelHealthInner, loadModelHealth, testAllModels,
      toggleModelEnabled, saveModelSelection, saveModelMapFromCell,
      selection:()=>Array.from(AGENT_MODEL_SELECTION),
      selectionReady:()=>MODEL_SELECTION_READY,
      aliases:()=>Object.assign({},window.MODEL_ALIASES || {}),
      setPanelToken:value=>{PANEL_TOKEN=value;},
      setView:value=>{window.VIEW_REALM=value;},
      setFilter:(kind,pick,health)=>{MODEL_CATALOG_KIND=kind;MODEL_CATALOG_PICK=pick;MODEL_CATALOG_HEALTH=health;},
      setQuery:value=>{MODEL_CATALOG_FILTER=value;},
      selectionFilters:()=>({kind:MODEL_CATALOG_KIND,pick:MODEL_CATALOG_PICK,health:MODEL_CATALOG_HEALTH}),
      sortKinds:()=>SORT_COL_KINDS.modelsTable.slice(),
      clearFilters:clearModelCatalogFilter,
      renderEmpty:(state)=>{
        MODELS_DATA=[];
        MODEL_CATALOG_LOADING=state==='loading';
        MODEL_CATALOG_ERROR=state==='error'?'Synthetic error':'';
        renderAvailableModels();
      },
    };`)(BrowserDate);
  api.setPanelToken('synthetic-panel-token');
  return {
    api, requests, tbody, boxes, controls, confirmations, toggleStats, aliasStats,
    selectionPostPayloads,
    advanceBrowserTime:ms=>{browserNow+=ms;},
    browserNow:()=>browserNow,
  };
}
const postsTo = (h, path)=>h.requests.filter(request=>request.method==='POST' && new URL(request.url,'http://synthetic.invalid').pathname===path);
const getsTo = (h, path)=>h.requests.filter(request=>request.method==='GET' && new URL(request.url,'http://synthetic.invalid').pathname===path);
function visibleCells(h, id){
  const row = [...h.tbody.innerHTML.matchAll(/<tr data-model-row="([^"]+)">([\s\S]*?)<\/tr>/g)].find(m=>m[1]===id);
  assert.ok(row, 'missing row: ' + id);
  return [...row[2].matchAll(/<td\b([^>]*)>([\s\S]*?)<\/td>/g)]
    .filter(m=>!/(?:^|\s)hidden(?:\s|$)/.test(m[1])).map(m=>m[2]);
}
const cellText = markup=>markup.replace(/<[^>]+>/g,'').trim();
function assertEmptySpans(h, n){
  h.api.setQuery('no-such-synthetic-model');
  h.api.renderAvailableModels();
  assert.match(h.tbody.innerHTML, /没有符合当前条件/);
  assert.ok(h.tbody.innerHTML.includes('colspan="' + n + '"'));
  h.api.clearFilters();
  for(const [state, text] of [['loading','正在载入'],['error','Synthetic error'],['empty','暂无目录条目']]){
    h.api.renderEmpty(state);
    assert.ok(h.tbody.innerHTML.includes(text) && h.tbody.innerHTML.includes('colspan="' + n + '"'), state);
  }
}
function deferred(){
  let resolve;
  const promise = new Promise(done=>{resolve=done;});
  return {promise, resolve};
}
function aliasInput(id, previous, value){
  const input = dom.makeElement('input');
  input.setAttribute('data-model-id',id);
  input.setAttribute('data-external',previous);
  input.value = value;
  return input;
}

(async()=>{
  // Counts use separate denominators: local catalogue entries vs global client IDs.
  let h = harness(true);
  await h.api.loadModels();
  await h.api.loadAgentModelSelection();
  assert.match(h.tbody.innerHTML, /friendly-fast/);
  assert.match(h.tbody.innerHTML, /映射到：preview-fast/);
  const count = document.getElementById('availModelCount').innerHTML;
  assert.match(count, /当前目录 国际版 <strong>3<\/strong> 条/);
  assert.match(count, /本出口客户端已选 <strong>1 \/ 3<\/strong>/);
  assert.match(count, /全局客户端配置 <strong>2<\/strong> 个 ID（含目录外 1）/);

  // Alias rows are searchable/filterable and not mistaken for independent targets.
  h.api.setFilter('alias','all','all');
  h.api.renderAvailableModels();
  assert.match(h.tbody.innerHTML, /friendly-fast/);
  assert.doesNotMatch(h.tbody.innerHTML, /data-model-row="preview-alpha"/);
  await h.api.loadModelHealth();
  assert.equal(h.api.modelHealthState('preview-fast','intl'), 'untested',
    'a CN record must not appear as an Intl success');
  assert.equal(h.api.modelHealthState('preview-fast','cn'), 'passed');
  assert.match(h.api.modelHealthInner('preview-fast'), /未测试/);
  assert.doesNotMatch(h.api.modelHealthInner('preview-fast'), /321 ms/);
  assert.equal((h.api.modelHealthInner('preview-alpha').match(/HTTP 503/g)||[]).length, 1);
  assert.match(document.getElementById('modelDisabledList').innerHTML, /removed-global-id/);

  // New, unconfigured selection: first edit fetches both realm catalogues and
  // preserves IDs that exist only in the other realm. The harness confirms only
  // the explicit-list materialization notice, not paid/global destructive actions.
  h = harness(false);
  await h.api.loadModels();
  const single = h.boxes[0];
  h.requests.length = 0;
  single.checked = false;
  await h.api.changeModelPick(single);
  const catalogGets = h.requests.filter(request=>request.method==='GET' && request.url.includes('/v1/models?realm='));
  assert.deepEqual(catalogGets.map(request=>new URL(request.url,'http://synthetic.invalid').searchParams.get('realm')).sort(), ['cn','intl']);
  assert.ok(h.api.selection().includes('cn-only'), 'single edit preserves CN-only default selection');
  assert.ok(!h.api.selection().includes('preview-fast'), 'single edit applies the unchecked intent');
  for(const request of catalogGets){
    assert.equal(request.headers.Authorization, undefined, 'panel catalogue reads cannot inherit a realm-bound API key');
    assert.equal(request.headers['X-Panel-Token'], 'synthetic-panel-token');
  }

  // Cancelling first materialization performs neither the two catalogue reads nor a save.
  h = harness(false);
  await h.api.loadModels();
  h.requests.length = 0;
  h.controls.materializationConfirm = false;
  const canceledBox = h.boxes[0];
  canceledBox.checked = false;
  await h.api.changeModelPick(canceledBox);
  assert.equal(h.requests.filter(request=>request.url.includes('/v1/models?realm=')).length,0);
  assert.equal(postsTo(h,'/agents/model-selection').length,0);
  assert.deepEqual(h.api.selection(),[]);

  // Bulk none only removes current-realm IDs; the CN-only choice survives.
  h = harness(false);
  await h.api.loadModels();
  await h.api.applyModelPickAction('none');
  assert.deepEqual(h.api.selection(), ['cn-only']);

  // Selection-filter membership refreshes with a bulk action, not merely its
  // count. Previously an unpicked filter left two stale rows after none.
  h.api.setFilter('all','unpicked','all');
  h.api.renderAvailableModels();
  assert.match(h.tbody.innerHTML,/preview-alpha/);
  await h.api.applyModelPickAction('all');
  assert.doesNotMatch(h.tbody.innerHTML,/data-model-row=/);
  assert.match(h.tbody.innerHTML,/没有符合当前条件/);
  h.api.setFilter('all','all','all');
  h.api.renderAvailableModels();

  // Guarded destructive/costly actions stay inert unless the user confirms.
  const before = h.requests.length;
  await h.api.testAllModels(document.getElementById('btnTestModels'));
  await h.api.toggleModelEnabled('preview-fast', false);
  assert.equal(h.requests.length, before);
  assert.ok(h.api.testAllModels.toString().includes('/models/test?realm='));
  assert.ok(h.api.testAllModels.toString().includes('{panelOnly:true}'));
  assert.equal(h.requests.some(request=>request.url.includes('/models/test') || request.url.includes('/models/toggle')), false);

  // Valid paid-test confirmation must explicitly load health/disabled state first.
  // Simulated handlers remain entirely local; confirmation alone is insufficient.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  await h.api.loadModelHealth();
  h.controls.confirm = true;
  let release;
  h.controls.holdTest = new Promise(resolve=>{release=resolve;});
  const button = document.getElementById('btnTestModels');
  const running = h.api.testAllModels(button);
  assert.equal(button.disabled,true);
  await h.api.testAllModels(button);
  const testRequests = postsTo(h,'/models/test');
  assert.equal(testRequests.length,1);
  assert.equal(testRequests[0].url,'/models/test?realm=intl');
  assert.deepEqual(JSON.parse(testRequests[0].body),{models:['preview-fast','preview-alpha']});
  assert.equal(testRequests[0].headers.Authorization,undefined);
  assert.equal(testRequests[0].headers['X-Panel-Token'],'synthetic-panel-token');
  assert.match(h.confirmations.find(text=>text.includes('消耗积分')),/消耗积分/);
  release();
  await running;
  assert.equal(button.disabled,false);

  // Cancelling and failed toggles leave the original state unchanged; a
  // successful disable is global and confirmed in plain language.
  h.controls.failToggle = true;
  await h.api.toggleModelEnabled('preview-fast',false);
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'untested');
  h.controls.failToggle = false;
  await h.api.toggleModelEnabled('preview-fast',false);
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'disabled');
  assert.ok(h.confirmations.some(text=>text.includes('所有出口')));
  await h.api.toggleModelEnabled('preview-fast',true);
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'untested');

  // A late catalogue response must never repaint a newer realm view.
  h = harness(true);
  let releaseIntl;
  h.controls.holdIntl = new Promise(resolve=>{releaseIntl=resolve;});
  const intlLoad = h.api.loadModels();
  h.api.setView('cn');
  await h.api.loadModels();
  releaseIntl();
  await intlLoad;
  assert.match(h.tbody.innerHTML,/cn-only/);
  assert.doesNotMatch(h.tbody.innerHTML,/preview-alpha/);
  assert.match(document.getElementById('availModelCount').innerHTML,/当前目录 国内版/);
  h.api.setFilter('alias','unpicked','failed');
  h.api.renderAvailableModels();
  const settingsReads = getsTo(h,'/settings').length;
  h.api.setView('codearts');
  await h.api.loadModels();
  assert.equal(getsTo(h,'/settings').length,settingsReads,'CodeArts must not load the WorkBuddy alias settings');
  const workbuddyOnly = ['modelPickActions','btnTestModels','modelDisabledSection','modelCatalogHelp',
    'modelCatalogPickFilterLabel','modelCatalogHealthFilterLabel','modelCatalogKindFilterLabel','modelAliasTh'];
  for(const id of workbuddyOnly) assert.equal(document.getElementById(id).hidden,true,id);
  assert.deepEqual(h.api.selectionFilters(),{kind:'all',pick:'all',health:'all'});
  for(const id of ['modelCatalogKind','modelCatalogPick','modelCatalogHealth']){
    assert.equal(document.getElementById(id).value,'all',id);
    assert.equal(document.getElementById(id).disabled,true,id);
  }
  assert.match(document.getElementById('availModelCount').innerHTML,/不适用 CodeArts/);
  assert.equal(document.getElementById('modelHealthTh').textContent,'目录状态');
  assert.deepEqual(h.api.sortKinds(),['text','text','num','text','num','num','text','text','text',null,null]);
  const benefit = visibleCells(h,'preview-codearts-benefit');
  const partial = visibleCells(h,'preview-codearts-partial');
  assert.equal(benefit.length,10);
  assert.equal(partial.length,10);
  assert.equal(cellText(benefit[2]),'—','benefit is not a price');
  assert.match(benefit[8],/^<span class="model-catalog-markers">/,
    'catalogue badges must share a wrapping container on mobile');
  assert.match(benefit[8],/目录标记为福利/);
  assert.match(benefit[8],/data-no-i18n>Synthetic &lt;group&gt;<\/span>/);
  assert.match(benefit[8],/data-no-i18n>safe-tag<\/span>/);
  assert.match(benefit[8],/&lt;img src=x&gt;/);
  assert.doesNotMatch(benefit[8],/<img\b|<group>/);
  assert.equal(cellText(benefit[9]),'目录来源：CodeArts');
  assert.match(h.tbody.innerHTML,/data-label="目录状态"/);
  for(const index of [2,4,5,6,7]) assert.equal(cellText(partial[index]),'—',headers[index]);
  assert.match(partial[8],/Synthetic text/);
  assert.doesNotMatch(partial[8],/badge ok/);
  assert.doesNotMatch(h.tbody.innerHTML,/type="checkbox"|model-map-input|model-health-action|Pro Only|限时免费/);
  for(const query of ['SAFE-TAG','福利','vision']){
    h.api.setQuery(query);
    h.api.renderAvailableModels();
    assert.match(h.tbody.innerHTML,/data-model-row="preview-codearts-benefit"/);
    assert.doesNotMatch(h.tbody.innerHTML,/data-model-row="preview-codearts-partial"/);
  }
  h.api.setQuery('Synthetic text');
  h.api.renderAvailableModels();
  assert.match(h.tbody.innerHTML,/data-model-row="preview-codearts-partial"/);
  assert.doesNotMatch(h.tbody.innerHTML,/data-model-row="preview-codearts-benefit"/);
  assertEmptySpans(h,10);

  h.api.setView('intl');
  await h.api.loadModels({fresh:true});
  for(const id of workbuddyOnly) assert.equal(document.getElementById(id).hidden,false,id);
  for(const id of ['modelCatalogKind','modelCatalogPick','modelCatalogHealth']) assert.equal(document.getElementById(id).disabled,false,id);
  assert.equal(document.getElementById('modelHealthTh').textContent,'测试状态 / 全局启停');
  const fast = visibleCells(h,'preview-fast');
  assert.equal(fast.length,11);
  assert.match(fast[0],/type="checkbox"/);
  assert.equal(cellText(fast[8]),'—');
  assert.match(fast[9],/model-map-input/);
  assert.match(fast[10],/model-health-action/);
  assertEmptySpans(h,11);
  h.controls.aliasesOff = true;
  await h.api.loadModels({fresh:true});
  assert.equal(document.getElementById('modelAliasTh').hidden,true);
  assert.equal(visibleCells(h,'preview-fast').length,10);
  assertEmptySpans(h,10);

  // Independent health failure after prior success must not retain a green fact;
  // recovery is a read-only GET and can restore the current record.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  h.api.setView('cn');
  await h.api.loadModelHealth();
  assert.equal(h.api.modelHealthState('preview-fast','cn'),'passed');
  h.controls.confirm = true;
  h.controls.failHealth = true;
  const healthPostsBefore = h.requests.filter(request=>request.method==='POST').length;
  await h.api.loadModelHealth();
  assert.notEqual(h.api.modelHealthState('preview-fast','cn'),'passed',
    'a failed health read must not present the prior green record as current');
  assert.doesNotMatch(h.api.modelHealthInner('preview-fast'),/通过[^<]*321 ms/);
  assert.match(h.api.modelHealthInner('preview-fast'),/记录读取失败|未知/);
  const healthPostsAfter = h.requests.filter(request=>request.method==='POST').length;
  assert.equal(healthPostsAfter,healthPostsBefore,'health failure recovery must stay read-only');
  h.controls.failHealth = false;
  await h.api.loadModelHealth();
  assert.equal(h.api.modelHealthState('preview-fast','cn'),'passed');

  // A successful empty blacklist followed by a disabled-read failure is unknown,
  // not evidence that all models are enabled. Both paid tests and toggles stay inert.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  h.controls.disabledList = [];
  await h.api.loadModelHealth();
  assert.doesNotMatch(document.getElementById('modelDisabledList').innerHTML,/removed-global-id/);
  h.controls.failDisabled = true;
  await h.api.loadModelHealth();
  assert.match(h.api.modelHealthInner('preview-fast'),/停用状态未知/);
  h.controls.confirm = true;
  const postsBeforeUnknownBlacklist = h.requests.filter(request=>request.method==='POST').length;
  await h.api.testAllModels(document.getElementById('btnTestModels'));
  await h.api.toggleModelEnabled('preview-fast',false);
  assert.equal(h.requests.filter(request=>request.method==='POST').length,postsBeforeUnknownBlacklist,
    'unknown global disabled state must prevent paid tests and toggles');
  const disabledGetsBeforeRecovery = getsTo(h,'/models/disabled').length;
  await h.api.loadModelHealth();
  assert.equal(getsTo(h,'/models/disabled').length,disabledGetsBeforeRecovery+1);
  assert.equal(h.requests.filter(request=>request.method==='POST').length,postsBeforeUnknownBlacklist,
    'recovering unknown state performs GET only');

  // Confirmation cannot bypass unknown prerequisites: health not read, then alias
  // settings unknown, each independently block a paid test POST.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  h.controls.confirm = true;
  const beforeHealthRead = h.requests.filter(request=>request.method==='POST').length;
  await h.api.testAllModels(document.getElementById('btnTestModels'));
  assert.equal(h.requests.filter(request=>request.method==='POST').length,beforeHealthRead,
    'health must be read before a confirmed paid test can POST');
  h = harness(true, {allowSimulatedActions:true});
  h.controls.failSettings = true;
  await h.api.loadModels();
  await h.api.loadModelHealth();
  h.controls.confirm = true;
  const beforeUnknownAliases = h.requests.filter(request=>request.method==='POST').length;
  await h.api.testAllModels(document.getElementById('btnTestModels'));
  assert.equal(h.requests.filter(request=>request.method==='POST').length,beforeUnknownAliases,
    'unknown alias settings must prevent a confirmed paid test POST');

  // A failed disabled read also prevents a confirmed toggle even if the previous
  // successful read was empty. A failed health read blocks paid test, not recovery.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  await h.api.loadModelHealth();
  h.controls.confirm = true;
  h.controls.failHealth = true;
  await h.api.loadModelHealth();
  const beforeUnknownHealthTest = postsTo(h,'/models/test').length;
  await h.api.testAllModels(document.getElementById('btnTestModels'));
  assert.equal(postsTo(h,'/models/test').length,beforeUnknownHealthTest);

  // Health age is server age_seconds plus elapsed browser time, not checked_at
  // compared to the browser wall clock or a server-supplied timestamp alone.
  h = harness(true);
  await h.api.loadModels();
  h.controls.healthModels = {
    'preview-fast':{ok:true, realm:'intl', checked_at:1, age_seconds:86370},
  };
  await h.api.loadModelHealth();
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'passed',
    '23h 59m 30s server age is still inside the 24h validity window');
  h.controls.healthModels['preview-fast'].age_seconds = undefined;
  h.controls.healthModels['preview-fast'].checked_at = Math.floor(h.browserNow()/1000) - 1;
  await h.api.loadModelHealth();
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'unknown',
    'without a server age, browser wall-clock skew cannot prove freshness');
  h.controls.healthModels['preview-fast'].age_seconds = 86370;
  await h.api.loadModelHealth();
  h.advanceBrowserTime(29_000);
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'passed');
  h.advanceBrowserTime(2_000);
  assert.equal(h.api.modelHealthState('preview-fast','intl'),'expired',
    'adding elapsed browser time past 24h expires the evidence');
  assert.match(h.api.modelHealthInner('preview-fast'),/过期|已过期/);

  // Enabling a globally disabled ID absent from this directory must refresh the
  // current catalogue after the toggle succeeds.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  await h.api.loadModelHealth();
  h.controls.confirm = true;
  assert.doesNotMatch(h.tbody.innerHTML,/removed-global-id/);
  const catalogReadsBeforeEnable = h.requests.filter(request=>request.url.includes('/v1/models?realm=intl')).length;
  await h.api.toggleModelEnabled('removed-global-id',true);
  const catalogReadsAfterEnable = h.requests.filter(request=>request.url.includes('/v1/models?realm=intl')).length;
  assert.ok(catalogReadsAfterEnable > catalogReadsBeforeEnable,
    'enabling a directory-external ID refreshes the current directory');

  // Toggles are globally serialized across different IDs (or a second action is
  // rejected); per-ID-only pending locks are not enough.
  h = harness(true, {allowSimulatedActions:true});
  await h.api.loadModels();
  await h.api.loadModelHealth();
  h.controls.confirm = true;
  const toggleBarrier = deferred();
  h.controls.holdToggle = toggleBarrier.promise;
  const toggleOne = h.api.toggleModelEnabled('preview-fast',false);
  const firstTogglePosts = postsTo(h,'/models/toggle').length;
  const toggleTwo = h.api.toggleModelEnabled('preview-alpha',false);
  assert.ok(firstTogglePosts <= 1);
  assert.equal(h.toggleStats.maxConcurrent,1,'different-ID toggle requests must never overlap');
  toggleBarrier.resolve();
  await Promise.all([toggleOne,toggleTwo]);
  assert.equal(h.toggleStats.maxConcurrent,1);

  // Two inline alias edits may serialize and preserve both changes, or clearly
  // disable/block the second edit while the first whole-map save is pending.
  h = harness(true);
  await h.api.loadModels();
  const aliasBarrier = deferred();
  h.controls.holdAlias = aliasBarrier.promise;
  const firstAliasInput = aliasInput('preview-fast','friendly-fast','fast-public');
  const secondAliasInput = aliasInput('preview-alpha','','alpha-public');
  const aliasOne = h.api.saveModelMapFromCell(firstAliasInput);
  assert.equal(firstAliasInput.disabled,true);
  const aliasTwo = h.api.saveModelMapFromCell(secondAliasInput);
  const secondWasClearlyBlocked = secondAliasInput.disabled;
  assert.equal(h.aliasStats.maxConcurrent,1,'alias whole-map writes must not overlap');
  aliasBarrier.resolve();
  await Promise.all([aliasOne,aliasTwo]);
  const finalAliases = h.api.aliases();
  const bothAliasChangesPersisted = finalAliases['fast-public']==='preview-fast'
    && finalAliases['alpha-public']==='preview-alpha';
  assert.ok(bothAliasChangesPersisted || secondWasClearlyBlocked,
    'overlapping alias edits must preserve both changes or clearly block the second');

  // A delayed failed selection save A cannot roll back a newer local edit B.
  h = harness(true);
  await h.api.loadModels();
  await h.api.loadAgentModelSelection();
  const fastBox = h.boxes.find(box=>box.dataset.modelId==='preview-fast');
  const alphaBox = h.boxes.find(box=>box.dataset.modelId==='preview-alpha');
  fastBox.checked = false;
  await h.api.changeModelPick(fastBox);
  const selectionBarrier = deferred();
  h.controls.holdSelectionPost = selectionBarrier.promise;
  h.controls.failSelectionPost = true;
  const saveA = h.api.saveModelSelection();
  assert.equal(postsTo(h,'/agents/model-selection').length,1);
  alphaBox.checked = true;
  await h.api.changeModelPick(alphaBox);
  selectionBarrier.resolve();
  await saveA;
  assert.ok(h.api.selection().includes('preview-alpha'),
    'a newer edit remains visible after the earlier save fails');

  // A server-normalized successful selection becomes the rollback baseline.
  h = harness(true);
  await h.api.loadModels();
  await h.api.loadAgentModelSelection();
  h.controls.normalizeSelection = ['preview-fast','cn-only'];
  await h.api.applyModelPickAction('all');
  await h.api.saveModelSelection();
  assert.deepEqual(h.api.selection().sort(),['cn-only','preview-fast']);
  h.controls.failSelectionPost = true;
  const normalizedFastBox = h.boxes.find(box=>box.dataset.modelId==='preview-fast');
  normalizedFastBox.checked = false;
  await h.api.changeModelPick(normalizedFastBox);
  await h.api.saveModelSelection();
  assert.deepEqual(h.api.selection().sort(),['cn-only','preview-fast'],
    'failed later edits roll back to the server-normalized accepted list');

  // A late selection GET cannot clobber a newer checkbox edit made while it waits.
  h = harness(true);
  await h.api.loadModels();
  await h.api.loadAgentModelSelection();
  const selectionReadBarrier = deferred();
  h.controls.holdSelectionGet = selectionReadBarrier.promise;
  const lateSelectionRead = h.api.loadAgentModelSelection();
  const lateReadAlphaBox = h.boxes.find(box=>box.dataset.modelId==='preview-alpha');
  lateReadAlphaBox.checked = true;
  await h.api.changeModelPick(lateReadAlphaBox);
  selectionReadBarrier.resolve();
  await lateSelectionRead;
  assert.ok(h.api.selection().includes('preview-alpha'),
    'a late GET response cannot overwrite a newer local edit');

  console.log('model catalogue UI contracts passed (synthetic responses only)');
})().catch(error=>{console.error(error);process.exitCode=1;});
