// Uses only standard browser APIs, no Node TLS or socket bindings.
const now = () => performance.now();
const assert = (value, msg) => {
  if (!value) throw Error(msg);
};
export function tlsClient(mod) {
  let e;
  const empty = new Uint8Array();
  const mem = () => new DataView(e.memory.buffer);
  const sys = {
    random_get(ptr, n) {
      for (let off = 0; off < n; off += 65536)
        crypto.getRandomValues(new Uint8Array(e.memory.buffer, ptr + off, Math.min(n - off, 65536)));
      return 0;
    },
    clock_time_get(id, _, ptr) {
      const us = id === 0 ? Date.now() * 1000 : Math.floor(now() * 1000);
      mem().setBigUint64(ptr, BigInt(us) * 1000n, true);
      return 0;
    },
    environ_sizes_get(a, b) {
      mem().setUint32(a, 0, true);
      mem().setUint32(b, 0, true);
      return 0;
    },
    environ_get() {
      return 0;
    },
    fd_write() {
      return 8;
    },
    proc_exit(n) {
      throw Error('WASI exit ' + n);
    },
  };
  e = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: sys }).exports;
  const put = (b) => {
    assert(b.length <= 65536, 'overflow');
    const p = e.input();
    new Uint8Array(e.memory.buffer, p, b.length).set(b);
  };
  const io = (op, b) => {
    if (b) put(b);
    const n = e.io(op, b?.length ?? 0);
    if (n === -12) throw Error('TLS_CERT_INVALID');
    if (n === -10) throw Error('TLS_CERT_REJECTED');
    if (n === -5) throw Error('TLS_INPUT');
    if (n === -6) throw Error('TLS_PACKET');
    if (n === -7 || n === -9) throw Error('TLS_WRITE');
    if (n === -8) throw Error('TLS_READ');
    assert(n >= 0, 'TLS_INTERNAL');
    if (n === 0) return empty;
    // The next call reuses Wasm memory. Return an exact, independently owned buffer.
    return new Uint8Array(e.memory.buffer, e.output(), n).slice();
  };
  return {
    begin(pin) {
      put(pin);
      assert(e.begin(pin.length, 0) === 0, 'bad trust anchor');
    },
    push: (b) => io(0, b),
    flush: () => io(1),
    plain: () => io(2),
    send: (b) => io(3, b),
    cert: () => io(4),
    notifyClose: () => io(5),
    observed: () => io(6),
    ready: () => e.ready(),
  };
}
export const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const headerSize = 5;
const maxPayload = 18432;
function recordSize(bytes, offset) {
  const length = bytes[offset + 3] * 256 + bytes[offset + 4];
  if (length === 0 || length > maxPayload) throw Error('TLS_RECORD');
  return headerSize + length;
}

// Feed rustls one complete record at a time so plaintext can be drained between
// records. The view is borrowed only for the duration of the synchronous callback.
export function recordReader(consume) {
  let record;
  let used = 0;
  let size = headerSize;
  return (chunk) => {
    let offset = 0;
    while (offset < chunk.length) {
      if (used === 0 && chunk.length - offset >= headerSize) {
        const length = recordSize(chunk, offset);
        if (length <= chunk.length - offset) {
          consume(chunk.subarray(offset, offset + length));
          offset += length;
          continue;
        }
        size = length;
      }
      record ??= new Uint8Array(headerSize + maxPayload);
      const take = Math.min(size - used, chunk.length - offset);
      record.set(chunk.subarray(offset, offset + take), used);
      used += take;
      offset += take;
      if (used < size) continue;
      if (size === headerSize) {
        size = recordSize(record, 0);
        continue;
      }
      consume(record.subarray(0, size));
      used = 0;
      size = headerSize;
    }
  };
}
