import {formatTime, formatTraffic} from './allowance.js';

const $ = id => document.getElementById(id);
const proxy = ShifterWebProxy.create({container:$('runtime-host'), ...(window.SHIFTER_API_ORIGIN ? {apiOrigin:window.SHIFTER_API_ORIGIN} : {})});
const COUNTRY = 'us';
const API_ORIGIN = (window.SHIFTER_API_ORIGIN || '').replace(/\/$/, '');
let current = proxy.getState(), configured = false, loading = false, pageNotice = '', testingProxy = false;

const STORAGE = '浏览器存储不可用，关闭页面后不会保留会话。';
const labels = {
  idle: '就绪',
  initializing: '准备中…',
  ready: '就绪',
  verifying: '验证中…',
  connecting: '正在连接…',
  browsing: '浏览中',
  interrupted: '连接中断',
  stopped: '已停止',
  expired: '今日额度已用完',
  exhausted: '今日额度已用完',
};
const errors = {
  INVALID_COUNTRY: '当前国家不可用，请刷新页面重试。',
  INVALID_PROXY: '代理地址格式不正确，应为 socks5://、http:// 或 https://[用户:密码@]主机:端口。',
  INVALID_URL: '请输入有效的网址，例如 example.com。',
  NETWORK_UNAVAILABLE: '无法连接代理服务，请稍后重试。',
  VERSION_MISMATCH: '代理脚本版本不匹配，请刷新页面。',
  CLEANUP_FAILED: '清理上一个浏览会话失败，请刷新页面后重试。',
  BUSY: '正在处理上一个操作，请稍候。',
  NO_SESSION: '当前没有浏览会话，请先打开一个网址。',
  AUTH_REQUIRED: '会话已失效，请重新打开网址。',
  STORAGE_UNAVAILABLE: STORAGE,
  RECOVERY_UNAVAILABLE: '连接恢复失败，请重新打开网址。',
  SESSION_ENDED: '会话已结束，请重新打开网址。',
  INVALID_INPUT: '输入无效，请检查网址。',
  ORIGIN_DENIED: '当前页面来源不被允许。',
  SERVICE_UNAVAILABLE: '代理服务暂时不可用，请稍后重试。',
  RUNTIME_TIMEOUT: '浏览引擎启动超时，请点击刷新重试。',
  RUNTIME_ERROR: '浏览引擎出错，请刷新页面后重试。',
  DESTROYED: '页面已关闭。',
  PROXY_UNREACHABLE: '代理不可达，请检查地址、端口和网络。',
  PROXY_AUTH_FAILED: '代理认证失败，请检查用户名和密码。',
  PROXY_CONNECT_REJECTED: '代理拒绝了 CONNECT 请求（可能禁止访问 HTTPS/443）。',
  PROXY_PROTOCOL_ERROR: '代理响应异常，请确认协议类型（socks5、http 或 https）。',
  PROXY_NO_DATA: '代理已连接，但出口在 15 秒内没有返回数据（该代理可能屏蔽了 HTTPS/443）。',
  UPSTREAM_UNREACHABLE: '上游服务不可达。',
  UPSTREAM_AUTH_FAILED: '上游认证失败。',
  UPSTREAM_CONNECT_REJECTED: '上游拒绝了目标连接。',
  UPSTREAM_PROTOCOL_ERROR: '上游响应异常。',
  UPSTREAM_NO_DATA: '上游已连接，但出口在 15 秒内没有返回数据（可能屏蔽了 HTTPS/443）。',
};
const messageFor = error => !error ? '' : (errors[error.code] || error.message || '操作失败，请重试。');

const stepLabels = {connect: '连接代理', auth: '认证', connect_target: 'CONNECT 443', first_byte: '读取首个字节'};
const checkFailures = {
  PROXY_UNREACHABLE: '代理不可达',
  PROXY_AUTH_FAILED: '认证失败',
  PROXY_CONNECT_REJECTED: 'CONNECT 被拒',
  PROXY_PROTOCOL_ERROR: '代理协议错误',
  PROXY_NO_DATA: '已连接但无数据',
};
function proxyResult(text = '', tone = '') {
  const element = $('proxy-result');
  element.textContent = text;
  element.className = tone;
  element.hidden = !text;
}
function describeCheck(report) {
  const mark = status => status === 'ok' ? '✓' : status === 'failed' ? '✗' : '—';
  const steps = (report.steps || []).map(step => `${stepLabels[step.name] || step.name} ${mark(step.status)}`).join(' · ');
  const ms = Number.isFinite(report.totalMs) ? `（${report.totalMs} ms）` : '';
  if (report.ok) return `测试通过${ms}：${steps}`;
  const reason = checkFailures[report.failure] || report.failure || '未知错误';
  return `测试失败：${reason}${ms}：${steps}`;
}

// Page notices stay until the visitor's next action; SDK state emissions (such as the clock) keep them.
function notice(text = '') { $('notice').textContent = text; $('notice').hidden = !text; }
function announce(text) { pageNotice = text; notice(text); }

function browserMode(on) {
  document.body.classList.toggle('is-browsing', on);
  $('resume').hidden = !current.active || on;
  $('go-label').textContent = on ? '前往' : '打开';
  $('address').placeholder = on ? '输入网址' : '输入网址，例如 example.com';
  if (!on) $('address').focus({preventScroll:true});
}

proxy.subscribe(state => {
  current = state;
  const ended = ['expired','exhausted'].includes(state.status);
  if (state.url && document.activeElement !== $('address')) $('address').value = state.url;
  $('status').textContent = labels[state.status] || '就绪';
  $('timer').textContent = formatTime(state.remainingSeconds || 0);
  $('traffic').textContent = formatTraffic(state.session?.remainingBytes);
  $('go').disabled = state.busy || !configured;
  for (const id of ['back','forward','reload','stop']) $(id).disabled = state.busy || !state.active;
  $('runtime-host').hidden = !state.active;
  $('empty').hidden = state.active || ended;
  $('expired').hidden = !ended;
  $('resume').hidden = !state.active || document.body.classList.contains('is-browsing');
  // The SDK owns loading deadlines, including silent connection recovery.
  if (state.loading !== loading) {
    loading = state.loading;
    $('page-loading').hidden = !loading;
    $('viewport').setAttribute('aria-busy', String(loading));
  }
  const failure = state.status === 'interrupted' && state.session?.failure ? (errors[state.session.failure] || '') : '';
  notice(state.error ? messageFor(state.error) : failure || pageNotice || (state.persistent === false ? STORAGE : ''));
  if (ended) browserMode(true);
});

async function run(action) {
  pageNotice = '';
  try { await action(); }
  catch (error) { if (error?.code !== 'CANCELLED') announce(messageFor(error)); }
}

$('navigate').addEventListener('submit', event => {
  event.preventDefault(); if (current.busy || !configured) return;
  run(async () => {
    if (document.body.classList.contains('is-browsing') && current.active) await proxy.navigate($('address').value);
    else {
      const options = {url:$('address').value, country:COUNTRY};
      const proxyUrl = $('proxy').value.trim();
      if (proxyUrl) options.proxy = proxyUrl;
      await proxy.search(options);
    }
    if (current.active) browserMode(true);
  });
});

for (const command of ['back','forward','reload']) $(command).onclick = () => run(() => proxy[command]());
$('stop').onclick = () => run(async () => {
  await proxy.stop();
  browserMode(false);
});
$('expired-home').onclick = () => browserMode(false);
$('resume').onclick = () => browserMode(true);
$('proxy').addEventListener('input', () => { if (!testingProxy) proxyResult(); });
$('test-proxy').onclick = async () => {
  if (testingProxy) return;
  const value = $('proxy').value.trim();
  if (!value) { proxyResult('请先填写代理地址。', 'error'); return; }
  testingProxy = true;
  $('test-proxy').disabled = true;
  $('test-proxy').textContent = '测试中…';
  proxyResult('正在测试代理…');
  try {
    const response = await fetch(`${API_ORIGIN}/api/v1/proxy/check`, {
      method: 'POST', credentials: 'omit',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({proxy: value}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) proxyResult(messageFor({code: data.code, message: data.error}), 'error');
    else proxyResult(describeCheck(data), data.ok ? 'ok' : 'error');
  } catch {
    proxyResult(messageFor({code: 'NETWORK_UNAVAILABLE'}), 'error');
  } finally {
    testingProxy = false;
    $('test-proxy').disabled = false;
    $('test-proxy').textContent = '测试代理';
  }
};
run(async () => { await proxy.init(); configured = true; $('go').disabled = false; });
window.addEventListener('pagehide', () => proxy.destroy(), {once:true});
