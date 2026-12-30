import type { connect } from 'cloudflare:sockets';
import { toSocketHostname } from './security';
import { rdpTarget } from './rdp-target';

// 限定为一个 TPKT/X.224 CR，后接可选的 mstshash Cookie 和 RDP_NEG_REQ。
// 删除明文用户名，固定线上请求格式，不允许将其他数据夹带到目标 TCP 服务。
export function nlaRequest(bytes: Uint8Array): Uint8Array | null {
  const n = bytes.length;
  if (n < 19 || n > 260 || bytes[0] !== 3 || bytes[1] || bytes[2] * 256 + bytes[3] !== n
    || bytes[4] !== n - 5 || bytes[5] !== 0xe0 || bytes.subarray(6, 11).some(Boolean)) return null;
  if (n > 19) {
    const cookie = new TextDecoder().decode(bytes.subarray(11, n - 8));
    if (!/^Cookie: mstshash=[^\x00-\x1f\x7f]*\r\n$/.test(cookie)) return null;
  }
  const req = bytes.subarray(n - 8);
  if (req[0] !== 1 || req[1] || req[2] !== 8 || req[3] || ![2, 3, 10, 11].includes(req[4])
    || req[5] || req[6] || req[7]) return null;
  return Uint8Array.of(3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, ...req);
}

export function nlaConfirmed(bytes: Uint8Array, offered: number): boolean {
  return bytes.length === 19 && bytes[0] === 3 && bytes[1] === 0 && bytes[2] === 0 && bytes[3] === 19
    && bytes[4] === 14 && bytes[5] === 0xd0 && bytes[10] === 0 && bytes[11] === 2 && bytes[13] === 8
    && bytes[14] === 0 && (bytes[15] === 2 || bytes[15] === 8) && (bytes[15] & offered) !== 0
    && !bytes.subarray(16).some(Boolean);
}

// WebSocket 和 TCP 都可能拆分或合并 TLS 记录。这里只检查记录边界，不解密 CredSSP 或桌面内容。
export class TlsRecords {
  private readonly header = new Uint8Array(5);
  private count = 0;
  private remaining = 0;
  private first = true;

  accept(bytes: Uint8Array): boolean {
    let pos = 0;
    while (pos < bytes.length) {
      if (this.remaining === 0) {
        while (this.count < 5 && pos < bytes.length) this.header[this.count++] = bytes[pos++];
        if (this.count < 5) return true;
        this.count = 0;
        const [type, major, minor, hi, lo] = this.header;
        this.remaining = hi * 256 + lo;
        if ((this.first && type !== 22) || type < 20 || type > 23 || major !== 3 || minor < 1 || minor > 3
          || this.remaining < 1 || this.remaining > 18432) return false;
        this.first = false;
      }
      const n = Math.min(this.remaining, bytes.length - pos);
      this.remaining -= n;
      pos += n;
    }
    return true;
  }
}

export function openRdpRelay(request: Request, state: DurableObjectState, dial: typeof connect): Response {
  const address = request.headers.get('x-rdp-address');
  const port = Number(request.headers.get('x-rdp-port'));
  const expiresAt = Number(request.headers.get('x-rdp-expiry'));
  if (request.method !== 'GET' || request.headers.get('Upgrade') !== 'websocket'
    || !address || !/^(?:[\d.]+|[\da-f:]*:[\da-f:]*)$/.test(address)
    || !Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) return new Response(null, { status: 403 });
  try { rdpTarget(address, port); } catch { return new Response(null, { status: 403 }); }

  // 每条连接独占一个新 DO。活动 TCP 流无法休眠，断开时同时关闭两端。
  const pair = new WebSocketPair();
  const peer = pair[1];
  let socket: Socket | undefined;
  let writer: WritableStreamDefaultWriter<Uint8Array> | undefined;
  let closed = false;
  let pending = 0;
  const clientRecords = new TlsRecords();
  const serverRecords = new TlsRecords();
  let deadline = Date.now() + 15_000;
  let timer: ReturnType<typeof setTimeout>;

  function finish(code = 1000, reason = 'Disconnected') {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    try { peer.close(code, reason); } catch { /* already closed */ }
    socket?.close().catch(() => {});
  }
  function checkDeadline() {
    const delay = Math.min(expiresAt, deadline) - Date.now();
    if (delay <= 0) return finish(1008, expiresAt <= deadline ? 'Session expired' : 'Timeout');
    timer = setTimeout(checkDeadline, delay);
  }

  async function pump(hello: Uint8Array) {
    try {
      socket = dial({ hostname: toSocketHostname(address!), port });
      socket.closed.catch(() => {});
      await socket.opened;
      if (closed) return;
      const upstream = socket.writable.getWriter();
      const reader = socket.readable.getReader();
      await upstream.write(hello);
      const confirm = new Uint8Array(19);
      let received = 0;
      while (!closed) {
        const { done, value } = await reader.read();
        if (done || closed) break;
        if (!writer) {
          if (received + value.length > confirm.length) return finish(1008, 'Bad RDP response');
          confirm.set(value, received);
          received += value.length;
          if (received < confirm.length) continue;
          if (!nlaConfirmed(confirm, hello[15])) return finish(1008, 'NLA required');
          writer = upstream;
          deadline = Date.now() + 90_000;
          peer.send(confirm);
          continue;
        }
        if (!serverRecords.accept(value)) return finish(1008, 'Bad TLS record');
        for (let i = 0; i < value.length; i += 32768) peer.send(value.subarray(i, i + 32768));
      }
      finish();
    } catch { finish(1011, 'RDP connection failed'); }
  }

  peer.binaryType = 'arraybuffer';
  peer.accept();
  checkDeadline();
  peer.addEventListener('message', ({ data }) => {
    if (closed) return;
    if (Date.now() >= expiresAt) return finish(1008, 'Session expired');
    if (writer) deadline = Date.now() + 90_000;
    if (data === 'ping') { peer.send('pong'); return; }
    if (!(data instanceof ArrayBuffer) || !data.byteLength || data.byteLength > 65536
      || pending + data.byteLength > 1048576) return finish(1008, 'Invalid frame');
    const bytes = new Uint8Array(data);
    if (!writer) {
      const hello = socket ? null : nlaRequest(bytes);
      if (!hello) return finish(1008, 'Bad RDP request');
      state.waitUntil(pump(hello));
      return;
    }
    if (!clientRecords.accept(bytes)) return finish(1008, 'Bad TLS record');
    pending += bytes.length;
    writer.write(bytes).then(() => { pending -= bytes.length; }, () => finish(1011, 'RDP write failed'));
  });
  peer.addEventListener('close', () => finish());
  peer.addEventListener('error', () => finish(1011));
  return new Response(null, { status: 101, webSocket: pair[0] });
}
