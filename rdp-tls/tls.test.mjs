// Exercise the distributed Wasm against a local TLS peer. No actual RDP credentials or hosts.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, webcrypto, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createServer } from 'node:tls';

const wasm = new WebAssembly.Module(
  readFileSync(new URL('../frontend/public/rdp/tls.wasm', import.meta.url)),
);

function ephemeralCertificate() {
  const dir = mkdtempSync(join(tmpdir(), 'edgessh-rdp-test-'));
  try {
    const path = join(dir, 'key.pem');
    const cert = execFileSync('openssl', [
      'req', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1',
      '-subj', '/CN=RDP-TEST', '-keyout', path,
    ], { stdio: ['ignore', 'pipe', 'ignore'] });
    return { cert, key: readFileSync(path) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const serverOptions = ephemeralCertificate();
const der = new X509Certificate(serverOptions.cert).raw;
const pin = createHash('sha256').update(der).digest();
const payload = Buffer.from('test echo');

function client(offset = 0) {
  const view = () => new DataView(e.memory.buffer);
  const e = new WebAssembly.Instance(wasm, {
    wasi_snapshot_preview1: {
      random_get(p, n) {
        webcrypto.getRandomValues(new Uint8Array(e.memory.buffer, p, n));
        return 0;
      },
      clock_time_get(id, _, p) {
        const ms = id === 0 ? Date.now() + offset : Math.floor(performance.now());
        view().setBigUint64(p, BigInt(ms) * 1_000_000n, true);
        return 0;
      },
      environ_sizes_get(a, b) {
        view().setUint32(a, 0, true);
        view().setUint32(b, 0, true);
        return 0;
      },
      environ_get: () => 0,
      fd_write: () => 8,
      proc_exit: (n) => assert.fail('WASI exit ' + n),
    },
  }).exports;
  const put = (b) => {
    const p = e.input();
    new Uint8Array(e.memory.buffer, p, b.length).set(b);
    return b.length;
  };
  return {
    e,
    begin: (b) => e.begin(put(b), 0),
    io(op, b = []) {
      const n = e.io(op, put(b));
      if (n < 0) return n;
      const p = e.output();
      return Buffer.from(new Uint8Array(e.memory.buffer, p, n));
    },
  };
}

test('invalid ABI input fails closed', () => {
  const { begin, io, e } = client();
  assert.equal(begin([1]), -1);
  assert.equal(e.begin(32, 1), -1);
  assert.equal(e.io(0, 65537), -1);
  assert.equal(io(3, payload), -2);
  assert.equal(begin([]), 0);
  assert.equal(begin(pin), -2);
  assert.equal(io(6).length, 0);
  assert.equal(io(3, payload), -9);
});

const day = 86_400_000;
for (const version of ['TLSv1.2', 'TLSv1.3']) {
  for (const [name, expected, error, offset] of [
    ['pinned leaf and echo', pin, 0],
    ['probe', [], -10],
    ['wrong pin', Buffer.alloc(32), -10],
    ['expired leaf', pin, -12, 2 * day],
    ['future leaf', pin, -12, -2 * day],
  ]) {
    test(version + ' ' + name, { timeout: 5000 }, async () => {
      let received = 0;
      const server = createServer(
        { ...serverOptions, minVersion: version, maxVersion: version },
        (peer) => {
          peer.on('error', () => {});
          peer.on('data', (bytes) => {
            received += bytes.length;
            peer.write(bytes);
          });
        },
      );
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      const socket = createConnection(server.address().port, '127.0.0.1');
      socket.setTimeout(3000, () => socket.destroy(new Error('TLS timeout')));
      try {
        const { e, begin, io } = client(offset);
        assert.equal(begin(expected), 0);
        assert.equal(io(3, payload), -9);
        assert.equal(io(4), -9);
        socket.write(io(1));
        let sent = false;
        for await (const chunk of socket) {
          // Exercise handshake records split across arbitrary input buffers.
          for (let p = 0; p < chunk.length; p += 127) {
            const result = io(0, chunk.subarray(p, p + 127));
            if (result < 0) {
              assert.notEqual(error, 0);
              assert.equal(result, error);
              assert.equal(e.ready(), 0);
              assert.equal(io(3, payload), -9);
              assert.equal(io(4), -9);
              assert.deepEqual(io(6), error === -10 ? pin : Buffer.alloc(0));
              assert.equal(received, 0);
              return;
            }
            const encrypted = io(1);
            if (encrypted.length) socket.write(encrypted);
            if (!e.ready()) continue;
            assert.equal(error, 0);
            if (!sent) {
              assert.deepEqual(io(4), der);
              assert.deepEqual(io(6), pin);
              assert.equal(io(3, payload).length, 0);
              socket.write(io(1));
              sent = true;
            }
            const echoed = io(2);
            if (echoed.length) {
              assert.deepEqual(echoed, payload);
              assert.equal(received, payload.length);
              assert.equal(io(5).length, 0);
              const close = io(1);
              assert.ok(close.length > 0);
              socket.end(close);
              return;
            }
          }
        }
        assert.fail('TLS socket closed unexpectedly');
      } finally {
        socket.destroy();
        await new Promise((resolve) => server.close(resolve));
      }
    });
  }
}
