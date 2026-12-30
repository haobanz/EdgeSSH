// In-memory TLS peer. Neither TCP access nor credentials are needed.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import { setImmediate as next } from 'node:timers/promises';
import { TLSSocket, createSecureContext } from 'node:tls';
import { recordReader, tlsClient } from '../frontend/src/rdp/tls.mjs';

const pem = execFileSync(
  'openssl',
  [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-days',
    '1',
    '-subj',
    '/CN=LOCAL',
    '-keyout',
    '-',
    '-out',
    '-',
  ],
  { stdio: ['ignore', 'pipe', 'ignore'] },
).toString();
const key = pem.match(/-----BEGIN (?:RSA )?PRIVATE KEY-----[^]+?-----END (?:RSA )?PRIVATE KEY-----/)[0];
const cert = pem.match(/-----BEGIN CERTIFICATE-----[^]+?-----END CERTIFICATE-----/)[0];
const pin = createHash('sha256').update(new X509Certificate(cert).raw).digest();
const mod = new WebAssembly.Module(
  readFileSync(new URL('../frontend/public/rdp/tls.wasm', import.meta.url)),
);

for (const version of ['TLSv1.2', 'TLSv1.3']) {
  test(
    version + ' mixed TLS bursts survive record fragmentation and coalescing',
    { timeout: 5000 },
    async (t) => {
      const chunks = [];
      const wire = new Duplex({
        read() {},
        write(chunk, _, cb) {
          chunks.push(Buffer.from(chunk));
          cb();
        },
      });
      const peer = new TLSSocket(wire, {
        isServer: true,
        secureContext: createSecureContext({ cert, key, minVersion: version, maxVersion: version }),
      });
      t.after(() => {
        peer.destroy();
        wire.destroy();
      });
      const client = tlsClient(mod);
      client.begin(pin);
      const plaintext = [];
      const consume = (record) => {
        client.push(record);
        const out = client.flush();
        if (out.length) wire.push(Buffer.from(out));
        while (client.ready()) {
          const block = client.plain();
          if (!block.length) break;
          plaintext.push(block);
        }
      };
      const input = recordReader(consume);
      wire.push(Buffer.from(client.flush()));
      for (let i = 0; i < 16; i++) {
        await next();
        if (chunks.length) input(Buffer.concat(chunks.splice(0)));
      }
      assert.equal(client.ready(), 1);
      // An individual write creates adjacent 16 KiB + 1 KiB records. A train of
      // full-size records alone does not cause the same deframer backpressure.
      const data = Array.from({ length: 16 }, (_, i) => Buffer.alloc(17 * 1024, i + 1));
      for (const part of data) {
        await new Promise((resolve, reject) =>
          peer.write(part, (err) => (err ? reject(err) : resolve())),
        );
      }
      const bytes = Buffer.concat(chunks.splice(0));
      assert.ok(bytes.length > 17 * 1024 * data.length);
      for (let pos = 0; pos < bytes.length; pos += 8192) input(bytes.subarray(pos, pos + 8192));
      assert.deepEqual(Buffer.concat(plaintext), Buffer.concat(data));
    },
  );
}
