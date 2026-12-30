import { tlsClient, equal, recordReader } from './tls.mjs';
import { getRequest, checkConfirm, response, join } from './path.mjs';
import { relayError } from './diagnostics.mjs';

let pending = null;
let live = null;

export function configure({ url, destination, pin, tlsModule, onStage }) {
  if (pending || live) throw Error('BUSY');
  if (pin.length !== 32) throw Error('TLS_CERT_REJECTED');
  pending = { url, destination, pin, tlsModule, onStage };
}
export function stopTransport() {
  pending = null;
  const active = live;
  live = null;
  active?.close();
}

// Imported only in the IronRDP module. The native WebSocket constructor is left untouched.
export class RdpSocket extends EventTarget {
  binaryType = 'arraybuffer';
  #wire;
  #tls;
  #pin;
  #destination;
  #stage;
  #confirm = new Uint8Array();
  #mode = 'path';
  #timer;
  #desktopSetup = false;
  #records = recordReader((record) => this.#processRecord(record));
  #lastReply = 0;
  #closed = false;
  constructor() {
    super();
    if (!pending) throw Error('NO_TARGET');
    const { url, destination, pin, tlsModule, onStage } = pending;
    pending = null;
    this.#tls = tlsClient(tlsModule);
    this.#pin = pin;
    this.#destination = destination;
    this.#stage = onStage;
    const wire = (this.#wire = new WebSocket(url));
    live = this;
    wire.binaryType = 'arraybuffer';
    wire.onopen = () => {
      this.#stage('websocket');
      this.#lastReply = performance.now();
      this.#timer = setInterval(() => {
        if (wire.readyState !== 1) return;
        if (performance.now() - this.#lastReply > 65000) return this.#fail('HEARTBEAT');
        wire.send('ping');
      }, 20000);
      this.dispatchEvent(new Event('open'));
    };
    wire.onmessage = ({ data }) => {
      try {
        if (this.#closed) return;
        if (data === 'pong') {
          this.#lastReply = performance.now();
          this.#stage('heartbeat');
          return;
        }
        if (!(data instanceof ArrayBuffer)) throw Error('PROTOCOL');
        this.#receive(new Uint8Array(data));
      } catch (e) {
        this.#fail(e.message);
      }
    };
    wire.onerror = () => this.#fail('NETWORK');
    wire.onclose = (e) => {
      clearInterval(this.#timer);
      if (live === this) live = null;
      this.#closed = true;
      this.dispatchEvent(
        new CloseEvent('close', {
          code: e.code,
          wasClean: e.wasClean,
          reason: 'session closed',
        }),
      );
      this.#stage('socket-closed', relayError(e.reason));
    };
  }
  get readyState() {
    return this.#wire.readyState;
  }
  get bufferedAmount() {
    return this.#wire.bufferedAmount;
  }
  close() {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#timer);
    if (this.#mode === 'active' && this.#wire.readyState === 1) {
      try {
        this.#tls.notifyClose();
        this.#write(this.#tls.flush());
      } catch {}
    }
    this.#wire.close(1000, 'Disconnect');
  }
  #fail(reason) {
    if (this.#closed) return;
    const code = [
      'HEARTBEAT',
      'TLS_RECORD',
      'TLS_INPUT',
      'TLS_PACKET',
      'TLS_WRITE',
      'TLS_READ',
      'TLS_INTERNAL',
      'NETWORK',
      'PATH_INVALID',
      'TLS_CERT_REJECTED',
      'TLS_CERT_INVALID',
      'NLA_REQUIRED',
      'PROTOCOL',
      'PROOF',
      'THROTTLE',
    ].includes(reason)
      ? reason
      : 'PROTOCOL';
    this.#stage('failure', code);
    this.close();
    this.dispatchEvent(new Event('error'));
  }
  #write(b) {
    if (this.#wire.bufferedAmount + b.length > 1048576) throw Error('THROTTLE');
    for (let i = 0; i < b.length; i += 16384) this.#wire.send(b.subarray(i, i + 16384));
  }
  #plain(b) {
    // Both response() and tls.plain() already own their entire ArrayBuffer.
    this.dispatchEvent(new MessageEvent('message', { data: b.buffer }));
  }
  #queued = 0;
  #outbound = Promise.resolve();
  send(data) {
    let item;
    if (data instanceof ArrayBuffer) item = new Uint8Array(data);
    else if (ArrayBuffer.isView(data) && data.buffer instanceof ArrayBuffer)
      item = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    else item = data instanceof Blob ? data : new Blob([data]);
    const size = item instanceof Blob ? item.size : item.byteLength;
    if (this.#queued + size > 1048576) return this.#fail('THROTTLE');
    // Snapshot mutable inputs before returning to IronRDP, including views into
    // Wasm memory. Keep them in the same queue as asynchronous Blob reads.
    if (item instanceof Uint8Array) item = item.slice();
    this.#queued += size;
    this.#outbound = this.#outbound
      .then(async () => {
        if (this.#closed) return;
        const chunk = item instanceof Blob ? new Uint8Array(await item.arrayBuffer()) : item;
        this.#queued -= size;
        if (!this.#closed) this.#sendBytes(chunk);
      })
      .catch(() => this.#fail('PROTOCOL'));
  }
  #sendBytes(chunk) {
    try {
      if (this.#mode === 'path') {
        const req = getRequest(chunk, this.#destination);
        this.#mode = 'confirm';
        this.#write(req);
        return;
      }
      if (this.#mode !== 'active') throw Error('PROTOCOL');
      // TPKT + X.224 Data TPDU marks the switch from CredSSP to RDP setup.
      if (
        !this.#desktopSetup &&
        chunk.length >= 7 &&
        chunk[0] === 3 &&
        chunk[1] === 0 &&
        chunk[4] === 2 &&
        chunk[5] === 0xf0 &&
        chunk[6] === 0x80
      ) {
        this.#desktopSetup = true;
        this.#stage('setup');
      }
      for (let i = 0; i < chunk.length; i += 16384) {
        this.#tls.send(chunk.subarray(i, i + 16384));
        this.#write(this.#tls.flush());
      }
    } catch (e) {
      this.#fail(e.message);
    }
  }
  #receive(b) {
    if (this.#mode === 'confirm') {
      this.#confirm = join(this.#confirm, b);
      if (this.#confirm.length < 19) return;
      const protocol = checkConfirm(this.#confirm);
      this.#stage('x224', protocol === 8 ? 'HYBRID_EX' : 'HYBRID');
      this.#mode = 'tls';
      this.#tls.begin(this.#pin);
      this.#write(this.#tls.flush());
      return;
    }
    if (this.#mode === 'path') throw Error('PROTOCOL');
    this.#records(b);
  }
  #processRecord(record) {
    if (this.#closed) return;
    this.#tls.push(record);
    this.#write(this.#tls.flush());
    if (this.#mode === 'tls' && this.#tls.ready()) {
      const peer = this.#tls.cert();
      if (!equal(this.#tls.observed(), this.#pin)) throw Error('PROOF');
      this.#mode = 'active';
      this.#stage('verified');
      this.#plain(response(this.#confirm, peer, this.#destination));
    }
    if (this.#mode === 'active') {
      while (true) {
        const p = this.#tls.plain();
        if (!p.length) break;
        this.#plain(p);
      }
    }
  }
}

// No credentials, CredSSP or application data on this connection. The verifier
// records the certificate digest, then deliberately aborts the TLS handshake.
export function probeCertificate(url, tlsModule, signal) {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const tls = tlsClient(tlsModule);
    const records = recordReader((record) => {
      tls.push(record);
      if (tls.ready()) throw Error('PROOF');
      const out = tls.flush();
      if (out.length) wire.send(out);
    });
    const wire = new WebSocket(url);
    wire.binaryType = 'arraybuffer';
    const timer = setTimeout(() => finish('TIMEOUT'), 16000);
    const cancel = () => finish('CLOSED');
    signal?.addEventListener('abort', cancel);
    let confirm = new Uint8Array();
    function finish(error, digest) {
      signal?.removeEventListener('abort', cancel);
      clearTimeout(timer);
      wire.onclose = wire.onerror = wire.onmessage = null;
      wire.close();
      if (error) reject(Error(error));
      else resolve(digest);
    }
    wire.onopen = () =>
      wire.send(Uint8Array.of(3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 11, 0, 0, 0));
    wire.onclose = (e) => finish(relayError(e.reason));
    wire.onerror = () => finish('NETWORK');
    wire.onmessage = ({ data }) => {
      try {
        if (!(data instanceof ArrayBuffer)) throw Error('PROTOCOL');
        const b = new Uint8Array(data);
        if (confirm.length < 19) {
          confirm = join(confirm, b);
          if (confirm.length < 19) return;
          checkConfirm(confirm);
          tls.begin(new Uint8Array());
          wire.send(tls.flush());
          return;
        }
        records(b);
      } catch (error) {
        if (error.message === 'TLS_CERT_REJECTED') {
          const digest = tls.observed();
          if (digest.length === 32) return finish(null, digest);
        }
        finish(error.message);
      }
    };
  });
}
