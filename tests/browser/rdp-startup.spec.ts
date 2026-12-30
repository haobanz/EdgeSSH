import { expect, test } from '@playwright/test';

test('RDP 并行加载组件和读取证书，组件失败时关闭探测且不允许登录', async ({ page }) => {
  const id = '12345678-1234-4567-8123-123456789012';
  const host = { id, protocol: 'rdp', host: 'example.test', port: 3389, name: 'Lab', username: 'lab', updatedAt: 1 };
  const hosts = Promise.withResolvers<void>();
  const client = Promise.withResolvers<void>();
  const requests = new Set<string>();
  let probes = 0;
  let closed = false;
  await page.route('**/api/hosts', async (route) => {
    requests.add('hosts');
    await hosts.promise;
    await route.fulfill({ json: { hosts: [host] } });
  });
  await page.route('**/rdp/tls.wasm', (route) => {
    requests.add('tls');
    return route.continue();
  });
  await page.route('**/rdp/iron-*.wasm', async (route) => {
    requests.add('client');
    await client.promise;
    await route.fulfill({ status: 503, body: 'offline' });
  });
  await page.routeWebSocket('**/api/rdp?*', (ws) => {
    ws.onMessage(() => { probes++; });
    ws.onClose(() => { closed = true; });
  });
  try {
    await page.goto('/rdp.html#' + id);
    await expect.poll(() => requests.size).toBe(3);
    expect(probes).toBe(0);
    hosts.resolve();
    await expect.poll(() => probes).toBe(1);
    await expect(page.locator('#password')).toBeHidden();
    await expect(page.locator('#connect')).toBeDisabled();
    client.resolve();
    await expect(page.locator('#status')).toContainText('LOAD_RDP_INIT');
    await expect.poll(() => closed).toBe(true);
    expect(probes).toBe(1);
    await expect(page.locator('form')).toBeHidden();
  } finally {
    hosts.resolve();
    client.resolve();
  }
});
