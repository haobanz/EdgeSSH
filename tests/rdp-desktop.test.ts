import assert from 'node:assert/strict';
import { test } from 'node:test';
import { recordReader } from '../frontend/src/rdp/tls.mjs';
import { classifyIronError, describeError, relayError } from '../frontend/src/rdp/diagnostics.mjs';
import { graphicsOptions } from '../frontend/src/rdp/iron-session.mjs';

test('仅流畅模式请求 H.264，浏览器没有解码接口时仍可使用现代图形', () => {
  const decoder = { isConfigSupported: async () => ({ supported: true }) };
  assert.deepEqual(graphicsOptions('classic', decoder), { legacy: true, h264: false });
  assert.deepEqual(graphicsOptions('modern', decoder), { legacy: false, h264: false });
  assert.deepEqual(graphicsOptions('smooth', decoder), { legacy: false, h264: true });
  assert.deepEqual(graphicsOptions('smooth', null), { legacy: false, h264: false });
  assert.deepEqual(graphicsOptions('smooth', {}), { legacy: false, h264: false });
  assert.deepEqual(graphicsOptions('unknown', decoder), { legacy: true, h264: false });
});

test('RDP 按完整 TLS 记录处理数据，兼容拆分包、合并包并限制长度', () => {
  const a = Uint8Array.of(22, 3, 3, 0, 1, 42);
  const b = Uint8Array.of(23, 3, 3, 0, 3, 0, 1, 2);
  const bytes = Uint8Array.of(...a, ...b);
  for (let step = 1; step <= bytes.length; step++) {
    const records = [];
    const accept = recordReader((record) => records.push(record.slice()));
    for (let pos = 0; pos < bytes.length; pos += step) accept(bytes.subarray(pos, pos + step));
    assert.deepEqual(records, [a, b]);
  }
  for (const header of [
    [23, 3, 3, 0, 0],
    [22, 3, 3, 72, 1],
    [22, 3, 3, 255, 255],
  ]) {
    assert.throws(() => recordReader(assert.fail)(Uint8Array.from(header)), /TLS_RECORD/);
  }
});

test('RDP 显示 Windows 明确返回的登录状态，未知错误与断开原因不回显', () => {
  const cases = {
    'STATUS_ACCOUNT_LOCKED_OUT [0xc0000234]': 'WIN_LOCKED',
    'STATUS_PASSWORD_EXPIRED [0xc0000071]': 'WIN_PASSWORD_EXPIRED',
    'STATUS_LOGON_TYPE_NOT_GRANTED [0xc000015b]': 'WIN_LOGON_RIGHT',
    'NSTATUS code 0xc0000193': 'WIN_EXPIRED',
    'NSTATUS code 0xc0000022': 'RDP_CONNECT_3',
  };
  const privateText = 'untrusted-server-text';
  for (const [status, expected] of Object.entries(cases)) {
    const code = classifyIronError({
      kind: () => 0,
      backtrace: () => privateText + ' status is ' + status,
    });
    assert.equal(code, expected);
    assert.ok(describeError('NLA', code).includes('NLA_' + expected));
    assert.ok(!describeError('NLA', code).includes(privateText));
  }
  assert.equal(classifyIronError({ kind: () => 2 }), 'RDP_CONNECT_2');
  assert.equal(
    classifyIronError({ backtrace: () => '[TsRequest] custom error: invalid integer len' }),
    'RDP_CREDSSP',
  );
  assert.equal(relayError('Session expired'), 'EXPIRED');
  assert.equal(relayError(privateText), 'REMOTE_CLOSED');
  for (const code of [privateText, 'constructor', '__proto__', 'toString']) {
    assert.ok(describeError(privateText, code).endsWith('UNKNOWN_UNEXPECTED'));
  }
});

test('桌面建立后不把数据流、画布或图形故障归因于密码', () => {
  for (const [text, code] of [
    ['canvas initialization', 'RDP_CANVAS'],
    ['invalid bitmap', 'RDP_GRAPHICS'],
    ['read frame', 'RDP_FRAME'],
    ['server redirection is not supported', 'RDP_REDIRECT'],
    ['other failure', 'RDP_STREAM'],
  ]) {
    const error = { kind: () => 0, backtrace: () => text };
    assert.equal(classifyIronError(error, 'STREAM'), code);
    assert.ok(describeError('DISPLAY', code).includes('DISPLAY_' + code));
    assert.ok(!describeError('DISPLAY', code).includes('密码'));
  }
  assert.equal(
    classifyIronError(
      {
        kind() {
          throw Error('unavailable');
        },
      },
      'STREAM',
    ),
    'RDP_STREAM',
  );
  assert.equal(classifyIronError(new Error(), 'INIT'), 'RDP_INIT');
});
