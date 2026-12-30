import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { setImmediate as next } from 'node:timers/promises';
import { response } from '../frontend/src/rdp/path.mjs';
import { configure, RdpSocket, stopTransport } from '../frontend/src/rdp/socket.mjs';
import { recordReader } from '../frontend/src/rdp/tls.mjs';

test('完整 TLS 记录直接使用收包视图，跨包记录才使用拼接缓冲区', () => {
  const bytes = Uint8Array.of(23, 3, 3, 0, 1, 9);
  const chunk = Uint8Array.of(...bytes, ...bytes, ...bytes, ...bytes);
  const buffers: ArrayBufferLike[] = [];
  const receive = recordReader((record: Uint8Array) => {
    assert.deepEqual(record, bytes);
    buffers.push(record.buffer);
  });
  receive(chunk.subarray(0, 2));
  receive(chunk.subarray(2, -1));
  receive(chunk.subarray(-1));
  assert.equal(buffers.length, 4);
  assert.notEqual(buffers[0], chunk.buffer);
  assert.equal(buffers[1], chunk.buffer);
  assert.equal(buffers[2], chunk.buffer);
  assert.equal(buffers[3], buffers[0]);

  const badHeader = Uint8Array.of(23, 3, 3, 72, 1);
  receive(badHeader.subarray(0, 4));
  assert.throws(() => receive(badHeader.subarray(4)), /TLS_RECORD/);
});

// Model the Wasm ABI with one reusable output area. Real TLS peers are covered
// separately by rdp-burst.test.ts.
function transport(t: TestContext) {
  const sent: Uint8Array[] = [];
  const failures: string[] = [];
  const memory = new WebAssembly.Memory({ initial: 2 });
  const output = new Uint8Array(memory.buffer, 65536);
  let pending = 0;
  const api = {
    memory,
    input: () => 0,
    output: () => output.byteOffset,
    ready: () => 1,
    begin: () => 0,
    io(op: number, n: number) {
      output.fill(0);
      if (op === 0) pending = n - 5;
      if (op === 2 && pending) {
        const size = pending;
        pending = 0;
        output.set(new Uint8Array(memory.buffer, 5, size));
        return size;
      }
      if (op === 3) sent.push(new Uint8Array(memory.buffer, 0, n).slice());
      if (op === 4) return 1;
      if (op === 6) return 32;
      return 0;
    },
  };
  const wire = {
    readyState: 1,
    bufferedAmount: 0,
    send() {},
    close() {},
    onmessage(_event: { data: ArrayBufferLike }) {},
  };
  t.mock.method(WebAssembly, 'Instance', function () {
    return { exports: api };
  });
  // Node 22.12 exposes WebSocket lazily. Mock the global without assuming
  // that its descriptor already contains a constructor.
  const original = Object.getOwnPropertyDescriptor(globalThis, 'WebSocket');
  Object.defineProperty(globalThis, 'WebSocket', {
    configurable: true,
    value: function () { return wire; },
  });
  t.after(() => {
    stopTransport();
    if (original) Object.defineProperty(globalThis, 'WebSocket', original);
    else Reflect.deleteProperty(globalThis, 'WebSocket');
  });
  configure({
    destination: 'x',
    pin: new Uint8Array(32),
    onStage(stage: string, reason: string) {
      if (stage === 'failure') failures.push(reason);
    },
  });
  const socket = new RdpSocket();
  const receive = (data: Uint8Array) => wire.onmessage({ data: data.buffer });
  return { socket, sent, failures, receive };
}

test('明文事件独占精确长度的缓冲区，异步 Blob 与可变视图按提交顺序发送', async (t) => {
  const { socket, sent, failures, receive } = transport(t);
  const received: Uint8Array[] = [];
  socket.addEventListener('message', (event) => received.push(new Uint8Array(event.data)));
  const request = Buffer.from(
    '3026a00402020d3ea2030c0178a3020c00a6150413030000130ee00000000000010008000b000000',
    'hex',
  );
  socket.send(request);
  request.fill(0);
  await next();
  const confirm = Uint8Array.from(Buffer.from('030000130ed000000000000201080008000000', 'hex'));
  receive(confirm);
  receive(Uint8Array.of(23, 3, 3, 0, 2, 1, 2, 23, 3, 3, 0, 1, 3));
  assert.deepEqual(received, [
    response(confirm, Uint8Array.of(0), 'x'),
    Uint8Array.of(1, 2),
    Uint8Array.of(3),
  ]);

  const gate = Promise.withResolvers<ArrayBuffer>();
  const first = new Blob([Uint8Array.of(4)]);
  t.mock.method(first, 'arrayBuffer', () => gate.promise);
  const source = Uint8Array.of(0, 5, 6, 0);
  socket.send(first);
  socket.send(new DataView(source.buffer, 1, 2));
  socket.send(source.buffer);
  source.fill(0);
  await next();
  assert.deepEqual(sent, []);
  gate.resolve(Uint8Array.of(4).buffer);
  await next();
  assert.deepEqual(sent, [Uint8Array.of(4), Uint8Array.of(5, 6), Uint8Array.of(0, 5, 6, 0)]);
  assert.deepEqual(failures, []);
});

test('Blob 和二进制视图共享 1 MiB 排队上限', (t) => {
  const { socket, failures } = transport(t);
  socket.send(new Blob([Uint8Array.of(1)]));
  socket.send(new Uint8Array(1048575));
  assert.deepEqual(failures, []);
  socket.send(new Uint8Array(1));
  assert.deepEqual(failures, ['THROTTLE']);
});

test('Blob 读取失败时关闭队列，后续二进制输入不可越过失败消息', async (t) => {
  const { socket, failures } = transport(t);
  const bad = new Blob();
  t.mock.method(bad, 'arrayBuffer', async () => {
    throw Error('unreadable');
  });
  socket.send(bad);
  socket.send(Uint8Array.of(0));
  await next();
  assert.deepEqual(failures, ['PROTOCOL']);
});
