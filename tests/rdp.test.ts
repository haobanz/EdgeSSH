import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { decryptHost } from '../src/accounts/crypto.ts';

const bundle = await build({
  stdin: { contents: `export { default } from './src/worker.ts';
    export { nlaRequest, nlaConfirmed, TlsRecords } from './src/backend/rdp-relay.ts';`,
    resolveDir: process.cwd(), loader: 'ts' },
  plugins: [{ name: 'no-real-sockets', setup(build) {
    build.onResolve({ filter: /^cloudflare:sockets$/ }, () => ({ path: 'sockets', namespace: 'test' }));
    build.onLoad({ filter: /.*/, namespace: 'test' }, () => ({ contents: 'export function connect() { throw Error("Real sockets forbidden"); }' }));
  } }], bundle: true, format: 'esm', platform: 'neutral', write: false,
});
const { default: worker, nlaRequest, nlaConfirmed, TlsRecords } =
  await import(`data:text/javascript;base64,${Buffer.from(bundle.outputFiles[0].text).toString('base64')}`);

const origin = 'https://ssh.example.com';
const keys = await generateKeyPair('RS256');
const jwk = await exportJWK(keys.publicKey);
const rdp = { protocol: 'rdp', name: 'Windows', host: '8.8.8.8', port: 3389, username: 'OFFICE\\alice', authMethod: 'password' };

async function fixture(t: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  t.after(() => sqlite.close());
  for (const file of ['0001_accounts.sql', '0002_workspace_state.sql']) {
    sqlite.exec(readFileSync(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
  }
  const DB = { prepare(sql: string) {
    const query = sqlite.prepare(sql);
    let args: any[] = [];
    const statement = {
      bind(...values: any[]) { args = values; return statement; },
      async first() { return query.get(...args) ?? null; },
      async run() { return { meta: { changes: Number(query.run(...args).changes) } }; },
      async all() { return { results: query.all(...args) }; },
    };
    return statement;
  } };
  const calls: Request[] = [];
  const env = {
    AUTH_PROVIDER: 'cloudflare', ACCESS_TEAM_DOMAIN: 'rdp-test.cloudflareaccess.com', ACCESS_AUD: 'rdp-aud',
    ENCRYPTION_KEY: Buffer.alloc(32, 5).toString('base64'), DB,
    SSH_SESSIONS: {
      newUniqueId() { return crypto.randomUUID(); },
      get() { return { async fetch(request: Request) { calls.push(request); return new Response(null, { status: 204 }); } }; },
    },
  };
  const expires = Math.floor(Date.now() / 1000) + 3600;
  const token = await new SignJWT({ email: 'admin@example.com' }).setProtectedHeader({ alg: 'RS256', kid: 'test' })
    .setIssuer(`https://${env.ACCESS_TEAM_DOMAIN}`).setAudience(env.ACCESS_AUD).setSubject('test')
    .setIssuedAt().setExpirationTime(expires).sign(keys.privateKey);
  const dns = { ipv4: '8.8.4.4', ipv6: '2606:4700:4700::1111' };
  t.mock.method(globalThis, 'fetch', async (input: string | URL | Request) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.href === `https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
      return Response.json({ keys: [{ ...jwk, kid: 'test', alg: 'RS256' }] });
    }
    assert.equal(url.origin, 'https://cloudflare-dns.com');
    const record = url.searchParams.get('type') === 'A' ? { type: 1, data: dns.ipv4 } : { type: 28, data: dns.ipv6 };
    const result = Response.json({ Status: 0, Answer: [record] }, { headers: { 'Content-Type': 'application/dns-json' } });
    return Object.defineProperty(result, 'url', { value: url.href });
  });
  const request = (path: string, method = 'GET', body?: unknown, headers: Record<string, string> = {}) =>
    worker.fetch(new Request(origin + path, { method, body: body === undefined ? undefined : JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', Origin: origin, 'Cf-Access-Jwt-Assertion': token, ...headers } }), env);
  const create = async (input: unknown = rdp) => {
    const response = await request('/api/hosts', 'POST', input);
    assert.equal(response.status, 201);
    return (await response.json()).host;
  };
  const upgrade = (host: { id: string; updatedAt: number }, more = '', headers = {}) =>
    request(`/api/rdp?host=${host.id}&updatedAt=${host.updatedAt}${more}`, 'GET', undefined, { Upgrade: 'websocket', ...headers });
  return { sqlite, env, calls, request, create, upgrade, expires, dns };
}

test('RDP 主机加密增删改查，不保存凭据，不允许切换现有主机协议', async t => {
  const { sqlite, env, request, create, upgrade } = await fixture(t);
  const host = await create();
  assert.equal(host.protocol, 'rdp');
  assert.equal(host.username, rdp.username);
  assert.equal(host.hasCredential, false);
  assert.deepEqual((await (await request('/api/hosts')).json()).hosts, [host]);
  const row = sqlite.prepare('SELECT encrypted_payload FROM hosts WHERE id = ?').get(host.id)!;
  assert.ok(!String(row.encrypted_payload).includes('alice'));
  const stored = await decryptHost<Record<string, unknown>>(String(row.encrypted_payload), env.ENCRYPTION_KEY, 'admin', host.id);
  for (const key of ['password', 'privateKey', 'keyPassphrase', 'keychainId', 'jumpHostId']) assert.ok(!(key in stored));
  const path = `/api/hosts/${host.id}`;
  for (const action of ['credentials', 'location', 'system']) assert.equal((await request(path + '/' + action, 'POST', {})).status, 400);
  const ssh = { host: '127.0.0.1', port: 22, username: 'alice', authMethod: 'password', password: 'test' };
  assert.equal((await request(path, 'PUT', ssh)).status, 409);
  const other = await create(ssh);
  assert.equal((await request('/api/hosts/' + other.id, 'PUT', rdp)).status, 409);
  assert.equal((await upgrade(other)).status, 400);
  const updated = (await (await request(path, 'PUT', { ...rdp, port: 3390 })).json()).host;
  assert.equal(updated.port, 3390);
  assert.ok(updated.updatedAt > host.updatedAt);
  assert.equal((await upgrade(host)).status, 409);
  assert.equal((await request(path, 'DELETE')).status, 200);
  assert.equal((await upgrade(updated)).status, 404);
});

test('RDP 拒绝私网、非法地址、端口、密码及 SSH 配置', async t => {
  const { request } = await fixture(t);
  for (const input of [
    ...['localhost', '127.1', '0x7f.0.0.1', '10.1.1.1', '169.254.169.254', '[::1]', 'ff02::1', '::ffff:127.0.0.1',
      '64:ff9b::7f00:1', '192.168.0.1', '2001:db8::1', '8.8.8.8:80', '8.8.8.8/path'].map(host => ({ host })),
    ...[25, 0, -1, 65536, 3.5, '3389'].map(port => ({ port })),
    ...['password', 'privateKey', 'keychainId', 'keyPassphrase', 'fingerprint', 'jumpHostId', 'initialCommand'].map(key => ({ [key]: 'test' })),
    { username: '' }, { username: 'ali\nce' }, { authMethod: 'publickey' }, { protocol: 'http' },
  ]) assert.equal((await request('/api/hosts', 'POST', { ...rdp, ...input })).status, 400, JSON.stringify(input));
});

test('RDP 仅允许有效同源登录、保存版本和当前工作区，目标与截止时间只来自服务端', async t => {
  const { create, upgrade, calls, expires, request, sqlite, dns } = await fixture(t);
  const host = await create({ ...rdp, host: 'desktop.example.com' });
  assert.equal((await upgrade(host, '', { 'Cf-Access-Jwt-Assertion': '' })).status, 401);
  assert.equal((await upgrade(host, '', { 'Cf-Access-Jwt-Assertion': 'invalid' })).status, 401);
  assert.equal((await upgrade(host, '', { Origin: 'https://other.example.com' })).status, 403);
  assert.equal((await upgrade(host, '', { Origin: '' })).status, 403);
  assert.equal((await request('/api/rdp', 'POST')).status, 405);
  assert.equal((await request('/api/rdp')).status, 426);
  assert.equal((await upgrade(host, '', { 'Sec-WebSocket-Protocol': 'x' })).status, 400);
  for (const extra of ['&host=8.8.8.8', '&port=3389', '&updatedAt=1', '&ip=1.1.1.1']) {
    assert.equal((await upgrade(host, extra)).status, 400);
  }
  assert.equal((await upgrade({ ...host, id: '8.8.8.8' })).status, 400);
  assert.equal((await upgrade({ ...host, updatedAt: host.updatedAt + 1 })).status, 409);
  dns.ipv6 = '::1';
  assert.equal((await upgrade(host)).status, 400);
  dns.ipv6 = '2606:4700:4700::1111';
  assert.equal(calls.length, 0);
  assert.equal((await upgrade(host, '', { Cookie: 'secret', 'x-rdp-address': '127.0.0.1', 'x-rdp-port': '77', 'x-account-id': 'evil' })).status, 204);
  assert.equal(calls.length, 1);
  assert.deepEqual(Object.fromEntries(calls[0].headers), {
    upgrade: 'websocket', 'x-account-id': 'admin', 'x-rdp-address': dns.ipv4, 'x-rdp-port': '3389', 'x-rdp-expiry': String(expires * 1000),
  });
  sqlite.exec("UPDATE workspace_state SET account_id = 'other'");
  assert.equal((await upgrade(host)).status, 404);
  assert.equal(calls.length, 1);
});

test('X.224 仅允许 NLA，剥离明文用户名，校验跨消息 TLS 记录', () => {
  const hello = Uint8Array.from(Buffer.from('030000130ee00000000000010008000b000000', 'hex'));
  const confirm = Uint8Array.from(Buffer.from('030000130ed000000000000201080008000000', 'hex'));
  assert.deepEqual(nlaRequest(hello), hello);
  const cookie = Buffer.from('Cookie: mstshash=alice\r\n');
  const full = Uint8Array.from([...hello.slice(0, 11), ...cookie, ...hello.slice(11)]);
  full[3] += cookie.length; full[4] += cookie.length;
  assert.deepEqual(nlaRequest(full), hello);
  full[11] = 0;
  assert.equal(nlaRequest(full), null);
  for (const bad of [new Uint8Array(0), hello.slice(1), confirm, hello.with(15, 1), hello.with(13, 7)]) assert.equal(nlaRequest(bad), null);
  assert.ok(nlaConfirmed(confirm, 11));
  assert.ok(nlaConfirmed(confirm.with(15, 2), 11));
  assert.ok(!nlaConfirmed(confirm, 3));
  assert.ok(!nlaConfirmed(confirm.with(15, 1), 11));
  assert.ok(!nlaConfirmed(confirm.with(11, 3), 11));
  const records = new TlsRecords();
  assert.ok(records.accept(Uint8Array.of(22, 3)));
  assert.ok(records.accept(Uint8Array.of(1, 0, 4, 1, 2)));
  assert.ok(records.accept(Uint8Array.of(3, 4, 23, 3, 3, 0, 2, 5, 6)));
  assert.ok(!records.accept(Uint8Array.of(23, 3, 3, 255, 255)));
  assert.ok(!new TlsRecords().accept(Uint8Array.of(23, 3, 3, 0, 1, 1)));
});

test('workerd DO 支持二进制转发、分片确认和独立心跳，拒绝明文与超长帧', { timeout: 15_000 }, async t => {
  const { Miniflare, convertV4MiniflareOptions } = await import('miniflare');
  const { create, sqlite, env } = await fixture(t);
  const host = await create();
  const row = sqlite.prepare('SELECT * FROM hosts WHERE id = ?').get(host.id);
  const result = await build({
    stdin: { resolveDir: process.cwd(), loader: 'ts', contents: `
      import { openRdpRelay } from './src/backend/rdp-relay.ts';
      import { rdpUpgrade } from './src/backend/rdp-route.ts';
      function dial() {
        let controller;
        let first = true;
        const readable = new ReadableStream({ start(c) { controller = c; } });
        const writable = new WritableStream({ write(bytes) {
          if (!first) return controller.enqueue(bytes);
          first = false;
          const confirm = Uint8Array.of(3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 1, 8, 0, 8, 0, 0, 0);
          controller.enqueue(confirm.slice(0, 7));
          controller.enqueue(confirm.slice(7));
        } });
        return { readable, writable, opened: Promise.resolve(), closed: Promise.resolve(),
          async close() { controller.close(); } };
      }
      export class TestSession {
        constructor(state) { this.state = state; }
        fetch(req) { return openRdpRelay(req, this.state, dial); }
      }
      export default { fetch(request, env) {
        const DB = { prepare: () => ({ bind: () => ({ first: async () => (${JSON.stringify(row)}) }) }) };
        return rdpUpgrade(request, { DB, ENCRYPTION_KEY: ${JSON.stringify(env.ENCRYPTION_KEY)}, SSH_SESSIONS: env.SESSIONS },
          { account: { id: 'admin' }, expiresAt: Date.now() + 30000 });
      } };
    ` }, bundle: true, format: 'esm', platform: 'neutral', write: false,
  });
  const options = {
    modules: true, script: result.outputFiles[0].text, compatibilityDate: '2026-07-01',
    durableObjects: { SESSIONS: 'TestSession' }, durableObjectsPersist: false,
  };
  const mf = new Miniflare(convertV4MiniflareOptions ? convertV4MiniflareOptions(options) : options);
  t.after(() => mf.dispose());
  async function open() {
    const response = await mf.dispatchFetch(`${origin}/api/rdp?host=${host.id}&updatedAt=${host.updatedAt}`,
      { headers: { Upgrade: 'websocket', Origin: origin } });
    assert.equal(response.status, 101);
    const ws = response.webSocket!;
    ws.accept();
    return ws;
  }
  const send = (ws: any, data: string | Uint8Array, event = 'message') => new Promise<any>((resolve) => {
    ws.addEventListener(event, resolve, { once: true });
    ws.send(data);
  });
  const ws = await open();
  assert.equal((await send(ws, 'ping')).data, 'pong');
  const reply = await send(ws, Buffer.from('030000130ee00000000000010008000b000000', 'hex'));
  assert.equal(Buffer.from(reply.data).toString('hex'), '030000130ed000000000000201080008000000');
  const bytes = Buffer.from('1603030003010203', 'hex');
  assert.deepEqual(Buffer.from((await send(ws, bytes)).data), bytes);
  assert.equal((await send(ws, new Uint8Array(65537), 'close')).code, 1008);
  assert.equal((await send(await open(), 'bad', 'close')).code, 1008);
});

test('只有远程桌面页允许 Wasm，连接仅限同源', async () => {
  const env = { ASSETS: { fetch: () => new Response('<!doctype html>', { headers: { 'Content-Type': 'text/html' } }) } };
  for (const path of ['/', '/rdp', '/rdp.html', '/rdp/', '/rdp-other']) {
    const response = await worker.fetch(new Request(origin + path), env);
    const policy = response.headers.get('Content-Security-Policy');
    assert.equal(response.status, 200);
    const desktop = ['/rdp', '/rdp.html', '/rdp/'].includes(path);
    assert.equal(policy.includes("'wasm-unsafe-eval'"), desktop);
    if (desktop) {
      assert.match(policy, /connect-src 'self';/);
      assert.match(policy, /form-action 'none'/);
      assert.equal(response.headers.get('Cache-Control'), 'no-store');
    }
  }
});
