import { listHosts } from '../cloud-api';
import { configure, stopTransport, probeCertificate } from './socket.mjs';
import { describeError } from './diagnostics.mjs';
import { openSession, prepareClient } from './iron-session.mjs';
import { bindInputs } from './input.mjs';

const $ = (sel) => document.querySelector(sel);
const canvas = $('canvas');
const status = $('#status');
const password = $('#password');
const verify = $('#verify');
const graphics = $('#graphics');
const startup = new AbortController();
let phase = 'HOSTS';
function step(name, message) {
  phase = name;
  status.textContent = message;
}
let session,
  unbind,
  timeout,
  done = false;
function finish(code = 'CLOSED') {
  if (done) return;
  done = true;
  startup.abort();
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
  status.textContent = code === 'CLOSED' ? '远程桌面已断开。' : describeError(phase, code);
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
graphics.onchange = () => {
  $('#graphics-hint').hidden = graphics.value !== 'smooth';
};

async function loadTarget(id) {
  const [hosts, tlsModule] = await Promise.all([
    listHosts(),
    WebAssembly.compileStreaming(fetch('/rdp/tls.wasm', { signal: startup.signal })).catch(() => {
      throw Error('WASM');
    }),
  ]);
  if (done) return;
  const host = hosts.find((h) => h.id === id && h.protocol === 'rdp');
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
  step('PROBE', '正在读取服务器证书…');
  const pin = await probeCertificate(url, tlsModule, startup.signal);
  if (done) return;
  step('LOAD', '正在准备远程桌面…');
  return { name, username, destination, address, url, tlsModule, pin };
}

async function start() {
  const id = location.hash.slice(1);
  if (!/^[a-f0-9-]{36}$/.test(id)) return finish('HOST');
  // The certificate probe only needs the smaller TLS module. Keep the login
  // form hidden until both the probe and the desktop client are ready.
  const [target] = await Promise.all([loadTarget(id), prepareClient()]);
  if (done || !target) return;
  const { name, username, destination, address, url, tlsModule, pin } = target;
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
    step('WS', '正在连接远程桌面中继…');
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
          if (stage === 'websocket') step('X224', '正在协商远程桌面协议…');
          if (stage === 'x224') step('TLS', '正在验证加密连接…');
          if (stage === 'verified') step('NLA', '证书已通过验证，正在登录 Windows…');
          if (stage === 'setup') step('SETUP', '正在建立桌面会话…');
          if (stage === 'failure' || stage === 'socket-closed') finish(code);
        },
      });
      const pending = openSession({
        canvas,
        destination,
        url,
        username,
        password: password.value,
        graphics: graphics.value,
        resolution: $('#resolution').value.split('x').map(Number),
        onStatus(stage, meta) {
          if (stage === 'connected') {
            size = meta;
            phase = 'DISPLAY';
          }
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
      try {
        unbind = bindInputs(canvas, session, size.width, size.height);
      } catch {
        finish('RDP_INPUT');
      }
    } catch (error) {
      finish(error.message);
    }
  };
}
start().catch((e) => {
  // Module loading can now fail while the certificate probe is in flight.
  if (e.message === 'WASM' || e.message === 'RDP_INIT') phase = 'LOAD';
  finish(e.message);
});
