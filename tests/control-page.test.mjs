import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM, VirtualConsole} from 'jsdom';

// API order, deliberately unranked; `ips` stands for any extra field the API sends.
const LIST = [
  ['zw', 'Zimbabwe'], ['fr', 'France'], ['ng', 'Nigeria'], ['us', 'United States'], ['pl', 'Poland'],
  ['dz', 'Algeria'], ['de', 'Germany'], ['ro', 'Romania'], ['gb', 'United Kingdom'],
].map(([code, name], ips) => ({code, name, ips}));
const STORAGE = '浏览器存储不可用，关闭页面后不会保留会话。';
const INVALID_PROXY = '代理地址格式不正确，应为 socks5://、http:// 或 https://[用户:密码@]主机:端口。';
const GLOBALS = ['window', 'document', 'HTMLElement', 'Event', 'ShifterWebProxy'];
const originals = new Map(GLOBALS.map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
const settle = () => new Promise(resolve => setImmediate(resolve));
let instance = 0;

function install(values) {
  for (const [key, value] of Object.entries(values)) Object.defineProperty(globalThis, key, {configurable: true, writable: true, value});
}
function restore() {
  for (const [key, descriptor] of originals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else delete globalThis[key];
  }
}

// The control page on a fresh document; scripts are not executed and no resources load.
async function dom(t, url = 'http://localhost:8080/') {
  const html = await readFile(new URL('../web/control/index.html', import.meta.url), 'utf8');
  const errors = [];
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', error => errors.push(error.message));
  const {window} = new JSDOM(html, {url, pretendToBeVisual: true, virtualConsole});
  install({window, document: window.document, HTMLElement: window.HTMLElement, Event: window.Event});
  t.after(() => {
    restore();
    window.close();
    assert.deepEqual(errors, [], 'jsdom reported errors');
  });
  return window;
}

function fakeProxy() {
  const calls = [], impl = {};
  let state = {status: 'initializing', countries: [], country: 'us', active: false, busy: false, loading: false};
  let listener, resolveInit;
  const initialized = new Promise(resolve => { resolveInit = resolve; });
  const facade = {
    getState: () => structuredClone(state),
    subscribe(callback) { listener = callback; callback(structuredClone(state)); return () => { listener = undefined; }; },
    init() { calls.push(['init']); return initialized; },
  };
  for (const method of ['search', 'navigate', 'back', 'forward', 'reload', 'changeCountry', 'stop', 'destroy']) {
    facade[method] = (...args) => { calls.push([method, ...args]); return impl[method] ? impl[method](...args) : Promise.resolve(); };
  }
  const fake = {
    calls, impl, options: undefined,
    create(options) { fake.options = options; return facade; },
    emit(patch) { state = {...state, ...patch}; listener?.(structuredClone(state)); },
    resolveInit: () => resolveInit(),
    called: method => calls.filter(([name]) => name === method),
  };
  return fake;
}

async function loadApp(t, {apiOrigin} = {}) {
  const window = await dom(t);
  const fake = fakeProxy();
  install({ShifterWebProxy: {create: options => fake.create(options)}});
  if (apiOrigin) window.SHIFTER_API_ORIGIN = apiOrigin;
  await import(new URL(`../web/control/app.js?case=${++instance}`, import.meta.url));
  return page(window, {fake});
}

async function start(t, state = {}) {
  const app = await loadApp(t);
  app.fake.resolveInit();
  await settle();
  app.fake.emit({status: 'ready', countries: LIST, ...state});
  return app;
}

function page(window, extra) {
  const {document} = window;
  const $ = id => document.getElementById(id);
  return {
    window, document, $, body: document.body, ...extra,
    notice: () => ($('notice').hidden ? null : $('notice').textContent),
    controls: () => ['back', 'forward', 'reload', 'stop'].map($).map(button => button.disabled),
  };
}

test('control page: minimal Chinese layout has no country picker, country input or login', async t => {
  const window = await dom(t);
  const {$, document} = page(window);
  assert.equal(document.documentElement.lang, 'zh-CN');
  assert.match(document.title, /简易网页代理/);
  assert.equal(document.querySelector('select'), null);
  for (const id of ['country', 'country-trigger', 'country-options', 'country-picker', 'site-nav', 'session-menu', 'menu-toggle', 'home']) {
    assert.equal($(id), null, id);
  }
  assert.equal(document.querySelector('[data-browser-action]'), null);
  assert.equal($('test-proxy').textContent, '测试代理');
  assert.match($('proxy').getAttribute('placeholder'), /socks5:\/\/.*http:\/\/.*https:\/\//);
  const html = await readFile(new URL('../web/control/index.html', import.meta.url), 'utf8');
  for (const legacy of ['country-picker.js', 'country-orbits.js', 'country-marquee.js', 'shifter-reveal.js', 'Log In', 'FAQ']) {
    assert.equal(html.includes(legacy), false, legacy);
  }
  const minimal = await readFile(new URL('../web/control/minimal.html', import.meta.url), 'utf8');
  assert.equal(minimal.includes('id="country"'), false);
  assert.equal(minimal.includes('<select'), false);
  assert.match(minimal, /country:'us'/);
});

test('control page: creates the SDK in the runtime host and enables input after init', async t => {
  const {$, fake} = await loadApp(t);
  assert.equal(fake.options.container, $('runtime-host'));
  assert.equal('apiOrigin' in fake.options, false);
  fake.emit({status: 'ready', countries: LIST});
  assert.equal($('go').disabled, true);
  fake.resolveInit();
  await settle();
  assert.equal($('go').disabled, false);
  const configured = await loadApp(t, {apiOrigin: 'http://api.test'});
  assert.equal(configured.fake.options.apiOrigin, 'http://api.test');
});

test('control page: status labels', async t => {
  const {$, fake} = await start(t);
  const labels = {idle: '就绪', initializing: '准备中…', ready: '就绪', verifying: '验证中…',
    connecting: '正在连接…', browsing: '浏览中', interrupted: '连接中断', stopped: '已停止',
    expired: '今日额度已用完', exhausted: '今日额度已用完', unknown: '就绪'};
  for (const [status, label] of Object.entries(labels)) {
    fake.emit({status});
    assert.equal($('status').textContent, label, status);
  }
});

test('control page: browser controls follow busy and active', async t => {
  const {$, fake, controls} = await start(t);
  fake.emit({active: true});
  assert.deepEqual(controls(), [false, false, false, false]);
  fake.emit({busy: true});
  assert.deepEqual(controls(), [true, true, true, true]);
  assert.equal($('go').disabled, true);
  fake.emit({busy: false, active: false});
  assert.deepEqual(controls(), [true, true, true, true]);
  assert.equal($('go').disabled, false);
});

test('control page: allowance shows remaining time and traffic', async t => {
  const {$, fake} = await start(t);
  fake.emit({remainingSeconds: 3661, session: {remainingBytes: 2_500_000_000}});
  assert.equal($('timer').textContent, '01:01:01');
  assert.equal($('traffic').textContent, '2.50 GB');
  fake.emit({session: undefined});
  assert.equal($('traffic').textContent, '0.00 GB');
});

test('control page: ended sessions show the allowance message in browser mode', async t => {
  const {$, body, fake} = await start(t);
  for (const status of ['exhausted', 'expired']) {
    fake.emit({status, active: false});
    assert.equal($('expired').hidden, false, status);
    assert.equal($('empty').hidden, true);
    assert.equal($('runtime-host').hidden, true);
    assert.equal(body.classList.contains('is-browsing'), true);
    $('expired-home').click();
    assert.equal(body.classList.contains('is-browsing'), false);
  }
});

test('control page: loading indicator, SDK errors and the storage warning', async t => {
  const {$, fake, notice} = await start(t);
  fake.emit({loading: true});
  assert.equal($('page-loading').hidden, false);
  assert.equal($('viewport').getAttribute('aria-busy'), 'true');
  fake.emit({loading: false});
  assert.equal($('page-loading').hidden, true);
  assert.equal($('viewport').getAttribute('aria-busy'), 'false');
  fake.emit({error: {code: 'NETWORK_UNAVAILABLE', message: 'Connection lost'}});
  assert.equal(notice(), '无法连接代理服务，请稍后重试。');
  fake.emit({error: {code: 'NETWORK', message: 'Connection lost'}});
  assert.equal(notice(), 'Connection lost');
  fake.emit({error: null, persistent: false});
  assert.equal(notice(), STORAGE);
  fake.emit({loading: true});
  assert.equal(notice(), STORAGE);
  fake.emit({loading: false});
  assert.equal(notice(), STORAGE);
});

test('control page: submit searches from the landing view and navigates while browsing', async t => {
  const {$, body, fake, notice} = await start(t);
  const submit = async address => { $('address').value = address; $('navigate').requestSubmit(); await settle(); };
  fake.impl.search = async () => fake.emit({active: true, status: 'browsing'});
  await submit('example.com');
  assert.deepEqual(fake.called('search'), [['search', {url: 'example.com', country: 'us'}]]);
  assert.equal(body.classList.contains('is-browsing'), true);
  await submit('second.example');
  assert.deepEqual(fake.called('navigate'), [['navigate', 'second.example']]);
  fake.emit({busy: true});
  await submit('third.example');
  assert.equal(fake.calls.length, 3, 'a busy page starts nothing');
  fake.emit({busy: false, active: false});
  $('expired-home').click();
  assert.equal(body.classList.contains('is-browsing'), false);
  fake.impl.search = () => Promise.reject({code: 'CANCELLED', message: 'Search cancelled'});
  await submit('example.com');
  assert.equal(notice(), null);
  fake.impl.search = () => Promise.reject({code: 'INVALID_PROXY', message: 'Enter a valid proxy address'});
  await submit('example.com');
  assert.equal(fake.called('search').length, 3);
  assert.equal(notice(), INVALID_PROXY);
});

test('control page: an optional proxy string is forwarded only when set', async t => {
  const {$, fake} = await start(t);
  const proxyUrl = 'http://user:password@proxy.example.com:8080';
  fake.impl.search = async () => fake.emit({active: true, status: 'browsing'});
  $('proxy').value = `  ${proxyUrl}  `;
  $('address').value = 'example.com';
  $('navigate').requestSubmit();
  await settle();
  assert.deepEqual(fake.called('search'), [['search', {url: 'example.com', country: 'us', proxy: proxyUrl}]]);
});

test('control page: proxy test reports each step and failure reason', async t => {
  const {$, fake, window} = await start(t);
  const calls = [];
  let reply = {ok: true, status: 200, body: {
    ok: true, failure: null, stage: null, totalMs: 123,
    steps: [
      {name: 'connect', status: 'ok', ms: 5},
      {name: 'auth', status: 'ok', ms: 1},
      {name: 'connect_target', status: 'ok', ms: 20},
      {name: 'first_byte', status: 'ok', ms: 97},
    ],
  }};
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({url, options});
    if (reply instanceof Error) throw reply;
    return {ok: reply.ok, status: reply.status, json: async () => reply.body};
  });
  const result = () => ({text: $('proxy-result').textContent, hidden: $('proxy-result').hidden, tone: $('proxy-result').className});
  $('test-proxy').click();
  await settle();
  assert.equal(calls.length, 0);
  assert.deepEqual(result(), {text: '请先填写代理地址。', hidden: false, tone: 'error'});

  const value = 'socks5://user:password@proxy.example.com:1080';
  $('proxy').value = value;
  $('test-proxy').click();
  await settle();
  await settle();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/proxy/check');
  assert.equal(calls[0].options.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].options.body), {proxy: value});
  assert.equal(result().tone, 'ok');
  assert.match(result().text, /测试通过（123 ms）/);
  assert.match(result().text, /连接代理 ✓.*认证 ✓.*CONNECT 443 ✓.*读取首个字节 ✓/);
  assert.equal($('test-proxy').disabled, false);
  assert.equal($('test-proxy').textContent, '测试代理');

  reply = {ok: true, status: 200, body: {
    ok: false, failure: 'PROXY_NO_DATA', stage: 'first_byte', totalMs: 5000,
    steps: [
      {name: 'connect', status: 'ok', ms: 5},
      {name: 'auth', status: 'ok', ms: 1},
      {name: 'connect_target', status: 'ok', ms: 20},
      {name: 'first_byte', status: 'failed', ms: 4974},
    ],
  }};
  $('test-proxy').click();
  await settle();
  await settle();
  assert.equal(result().tone, 'error');
  assert.match(result().text, /测试失败：已连接但无数据/);
  assert.match(result().text, /读取首个字节 ✗/);

  reply = {ok: false, status: 400, body: {code: 'INVALID_PROXY', error: 'Enter a valid proxy address'}};
  $('test-proxy').click();
  await settle();
  await settle();
  assert.equal(result().tone, 'error');
  assert.equal(result().text, INVALID_PROXY);

  reply = new Error('offline');
  $('test-proxy').click();
  await settle();
  await settle();
  assert.equal(result().tone, 'error');
  assert.equal(result().text, '无法连接代理服务，请稍后重试。');

  $('proxy').value = 'https://proxy.example.com:8443';
  $('proxy').dispatchEvent(new window.Event('input'));
  assert.deepEqual(result(), {text: '', hidden: true, tone: ''});
  assert.equal(fake.calls.length, 1, 'proxy tests never touch the browsing session');
});

test('control page: interrupted sessions show the recorded proxy failure reason', async t => {
  const {fake, notice} = await start(t);
  fake.emit({status: 'interrupted', error: null, session: {failure: 'PROXY_NO_DATA'}});
  assert.equal(notice(), '代理已连接，但出口在 15 秒内没有返回数据（该代理可能屏蔽了 HTTPS/443）。');
  fake.emit({status: 'browsing', error: null, session: {failure: 'PROXY_NO_DATA'}});
  assert.equal(notice(), null, 'a healthy browsing state hides stale failure codes');
  fake.emit({status: 'interrupted', error: null, session: {failure: 'PROXY_AUTH_FAILED'}});
  assert.equal(notice(), '代理认证失败，请检查用户名和密码。');
  fake.emit({status: 'interrupted', error: {code: 'NETWORK_UNAVAILABLE', message: 'x'}, session: {failure: 'PROXY_AUTH_FAILED'}});
  assert.equal(notice(), '无法连接代理服务，请稍后重试。');
});

test('control page: action errors stay until the next action and SDK errors take precedence', async t => {
  const {$, fake, notice} = await start(t);
  fake.impl.search = () => Promise.reject({code: 'INVALID_PROXY', message: 'Enter a valid proxy address'});
  $('address').value = 'example.com';
  $('navigate').requestSubmit();
  await settle();
  assert.equal(notice(), INVALID_PROXY);
  fake.emit({remainingSeconds: 3599});
  assert.equal(notice(), INVALID_PROXY, 'a clock tick keeps the notice');
  fake.emit({error: {code: 'NETWORK_UNAVAILABLE', message: 'Connection lost'}});
  assert.equal(notice(), '无法连接代理服务，请稍后重试。', 'SDK errors take precedence');
  fake.emit({error: null});
  assert.equal(notice(), INVALID_PROXY);
  fake.impl.search = async () => fake.emit({active: true, status: 'browsing'});
  $('navigate').requestSubmit();
  await settle();
  assert.equal(notice(), null, 'the next action clears it');
});

test('control page: stop, resume and pagehide', async t => {
  const {$, window, body, fake} = await start(t, {active: true, status: 'browsing'});
  fake.impl.stop = async () => fake.emit({active: false, status: 'stopped'});
  assert.equal($('resume').hidden, false);
  $('resume').click();
  assert.equal(body.classList.contains('is-browsing'), true);
  assert.equal($('resume').hidden, true);
  $('stop').click();
  await settle();
  assert.deepEqual(fake.called('stop'), [['stop']]);
  assert.equal(body.classList.contains('is-browsing'), false);
  assert.equal($('resume').hidden, true);

  fake.emit({active: true, status: 'browsing'});
  $('back').click();
  await settle();
  assert.deepEqual(fake.called('back'), [['back']]);

  window.dispatchEvent(new window.Event('pagehide'));
  window.dispatchEvent(new window.Event('pagehide'));
  assert.deepEqual(fake.called('destroy'), [['destroy']]);
});
