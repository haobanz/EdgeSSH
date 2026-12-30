import { listHosts } from '../cloud-api';
import { configure, stopTransport, probeCertificate } from './socket.mjs';
import { openSession } from './iron-session.mjs';
import { bindInputs } from './input.mjs';

const $ = (sel) => document.querySelector(sel);
const canvas = $('canvas');
const status = $('#status');
const password = $('#password');
const verify = $('#verify');
const errors = {
  TLS_CERT_INVALID: '证书无效或已过期，请检查服务器证书和本机时间。',
  TLS_CERT_REJECTED: '连接时服务器证书发生变化，已阻止登录。请重新核对指纹。',
  PROOF: '服务器证书验证失败，已阻止登录。',
  NLA_REQUIRED: '服务器未启用兼容的网络级别身份验证（NLA）。',
  TIMEOUT: '连接超时，请检查远程桌面服务、地址和端口。',
  NETWORK: '无法连接远程桌面，请检查登录状态、地址、端口和防火墙。',
  HEARTBEAT: '未收到心跳响应，连接已中断。',
  EXPIRED: '登录已过期，请返回主机列表重新验证。',
  CLOSED: '远程桌面已断开。',
  RDP_CONNECT_1: 'Windows 密码错误。',
  RDP_CONNECT_2: 'Windows 登录失败，请核对用户名、域和密码。',
  RDP_CONNECT_3: 'Windows 拒绝访问，请检查远程登录权限。',
  RDP_CONNECT_6: 'RDP 协议协商失败，请检查服务器的 NLA 和 TLS 设置。',
  WASM: '桌面组件加载失败，请刷新页面并使用支持 WebAssembly 的浏览器。',
  STORAGE: '浏览器禁止存储证书指纹，请允许本站使用本地存储后重试。',
  HOST: '未找到这台 RDP 主机，请返回主机列表重新选择。',
};
let session,
  unbind,
  timeout,
  done = false;
function finish(code = 'CLOSED') {
  if (done) return;
  done = true;
  clearTimeout(timeout);
  unbind?.();
  try {
    session?.close();
  } catch {}
  stopTransport();
  password.value = '';
  canvas.hidden = $('nav').hidden = $('form').hidden = $('#certificate').hidden = true;
  canvas.width = 0;
  $('section').hidden = false;
  $('#retry').hidden = code === 'HOST';
  status.textContent = errors[code] || '连接失败，请检查服务器、登录凭据和证书后重试。';
  status.classList.toggle('error', code !== 'CLOSED');
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
}

$('#disconnect').onclick = () => finish();
$('#retry').onclick = () => location.reload();
$('#fullscreen').hidden = !document.fullscreenEnabled;
$('#fullscreen').onclick = async () => {
  if (document.fullscreenElement) await document.exitFullscreen();
  else await document.documentElement.requestFullscreen();
  canvas.focus();
};
document.addEventListener('fullscreenchange', () => {
  $('#fullscreen').textContent = document.fullscreenElement ? '退出全屏' : '全屏';
});
window.addEventListener('pagehide', () => finish());
window.addEventListener('auth-required', () => finish('EXPIRED'));

async function start() {
  const id = location.hash.slice(1);
  if (!/^[a-f0-9-]{36}$/.test(id)) return finish('HOST');
  const host = (await listHosts()).find((h) => h.id === id && h.protocol === 'rdp');
  if (!host) return finish('HOST');
  const { username, host: destination, port, name, updatedAt } = host;
  const address = (destination.includes(':') ? '[' + destination + ']' : destination) + ':' + port;
  $('#label').textContent = $('h1').textContent = name;
  document.title = name + ' · RDP · EdgeSSH';
  $('#target').textContent = username + '@' + address;
  $('#target').hidden = false;
  const endpoint = new URL('/api/rdp', location.origin);
  endpoint.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  endpoint.search = new URLSearchParams({ host: id, updatedAt: String(updatedAt) });
  const url = endpoint.href;
  status.textContent = '正在读取服务器证书…';
  const tlsModule = await WebAssembly.compileStreaming(fetch('/rdp/tls.wasm')).catch(() => {
    throw Error('WASM');
  });
  const pin = await probeCertificate(url, tlsModule);
  if (done) return;
  const fingerprint = Array.from(pin, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
  const key = 'edgessh.rdp.sha256.' + id + '.' + address;
  let trusted;
  try {
    trusted = localStorage.getItem(key);
  } catch {
    return finish('STORAGE');
  }
  $('#certificate').hidden = false;
  $('#digest').textContent = fingerprint;
  if (trusted && trusted !== fingerprint) {
    status.classList.add('error');
    status.textContent = '证书已更换，已阻止登录。请先联系管理员核实更换原因。';
    $('#previous').textContent = trusted;
    $('#changed').hidden = false;
    $('#forget').onclick = () => {
      if (localStorage.getItem(key) === trusted) localStorage.removeItem(key);
      location.reload();
    };
    return;
  }
  status.textContent = trusted ? '证书与此浏览器保存的指纹一致。' : '首次连接，请先独立核对服务器证书。';
  $('#check').hidden = !!trusted;
  $('form').hidden = false;
  verify.checked = false;
  function update() {
    $('#connect').disabled = password.disabled = !trusted && !verify.checked;
    if (password.disabled) password.value = '';
    else password.focus();
  }
  verify.onchange = update;
  update();
  $('form').onsubmit = async (e) => {
    e.preventDefault();
    if (done || password.disabled || !password.value || (!trusted && !verify.checked)) return;
    try {
      if (localStorage.getItem(key) !== trusted) return finish('TLS_CERT_REJECTED');
      localStorage.setItem(key, fingerprint);
    } catch {
      return finish('STORAGE');
    }
    password.disabled = true;
    $('form').hidden = $('#certificate').hidden = true;
    status.textContent = '正在建立加密连接…';
    timeout = setTimeout(() => finish('TIMEOUT'), 45000);
    let size;
    try {
      configure({
        url,
        destination,
        pin,
        tlsModule,
        onStage(stage, code) {
          if (done) return;
          if (stage === 'verified') status.textContent = '证书已通过验证，正在登录 Windows…';
          if (stage === 'failure' || stage === 'socket-closed') finish(code);
        },
      });
      const pending = openSession({
        canvas,
        destination,
        url,
        username,
        password: password.value,
        resolution: $('#resolution').value.split('x').map(Number),
        onStatus(stage, meta) {
          if (stage === 'connected') size = meta;
          if (stage === 'closed' || stage === 'error') finish(meta.code);
        },
      });
      password.value = '';
      session = await pending;
      if (done) {
        session.close();
        return;
      }
      clearTimeout(timeout);
      $('section').hidden = true;
      $('nav').hidden = canvas.hidden = false;
      $('#label').textContent = name + ' · ' + size.width + ' × ' + size.height;
      unbind = bindInputs(canvas, session, size.width, size.height);
    } catch (error) {
      finish(error.message);
    }
  };
}
start().catch((e) => finish(e.message));
