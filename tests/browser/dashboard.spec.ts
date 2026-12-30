import { test, expect, type Page } from '@playwright/test';

const host = {
  id: 'alpha', name: 'Tokyo production', host: '192.0.2.10', port: 2222, username: 'deploy',
  group: '生产环境', authMethod: 'publickey', initialCommand: 'tmux attach', termType: 'xterm-256color',
  encoding: 'utf-8', fingerprint: `SHA256:${'A'.repeat(43)}`, system: null,
  location: { countryCode: 'JP', country: 'Japan', city: 'Tokyo', latitude: 35.68, longitude: 139.69 },
  hasCredential: true, updatedAt: Date.now(),
};

async function dashboardFixture(page: Page) {
  await page.route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/me') {
      return route.fulfill({ json: { account: { username: 'Administrator' }, provider: 'cloudflare' } });
    }
    if (path === '/api/hosts') return route.fulfill({ json: { hosts: [host] } });
    if (path === '/api/snippets') return route.fulfill({ json: { snippets: [] } });
    if (path === '/api/keychain') return route.fulfill({ json: { keys: [] } });
    if (path === '/api/forward-rules') return route.fulfill({ json: { rules: [] } });
    if (path === '/api/forwarding') return route.fulfill({ json: { previewAvailable: false } });
    return route.fulfill({ json: {} });
  });
  await page.goto('/');
}

for (const reducedMotion of ['no-preference', 'reduce'] as const) {
  test(`地球旋转按钮循环并遵循系统偏好：${reducedMotion}`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion });
    await dashboardFixture(page);
    const button = page.locator('#pause-globe');
    const canvas = page.locator('#host-globe canvas');
    await expect(canvas).toBeVisible();
    await button.scrollIntoViewIfNeeded();
    const snapshot = () => canvas.evaluate((el: HTMLCanvasElement) => el.toDataURL());
    const checkMotion = async (moving: boolean) => {
      const before = await snapshot();
      if (moving) {
        await expect.poll(async () => (await snapshot()) !== before).toBe(true);
      } else {
        // 跨多帧比较，防止暂停后调度器又启动旋转。
        await page.waitForTimeout(250);
        expect(await snapshot()).toBe(before);
      }
    };
    await expect(button).toHaveText('暂停旋转');
    await checkMotion(reducedMotion === 'no-preference');
    await button.click();
    await expect(button).toHaveText('继续旋转');
    await checkMotion(false);
    await button.click();
    await expect(button).toHaveText('强制旋转');
    await checkMotion(reducedMotion === 'no-preference');
    await button.click();
    await expect(button).toHaveText('暂停旋转');
    await canvas.hover();
    await checkMotion(true);
    const marker = page.locator('.globe-marker');
    await marker.focus();
    await checkMotion(false);
    await expect(marker).toBeFocused();
    await button.focus();
    await checkMotion(true);
    await button.click();
    await expect(button).toHaveText('继续旋转');
    await checkMotion(false);
  });
}

test('侧栏仅保留总览主机入口，切换后仍可搜索和添加主机', async ({ page }) => {
  await dashboardFixture(page);

  const navigation = page.getByRole('navigation', { name: '主导航' });
  const overview = navigation.getByRole('button', { name: '总览', exact: true });
  await expect(overview).toHaveCount(1);
  await expect(navigation.getByRole('button', { name: '主机', exact: true })).toHaveCount(0);
  await expect(page.locator('#rail-hosts')).toHaveCount(0);
  await expect(overview).toHaveAttribute('aria-current', 'page');

  await navigation.getByRole('button', { name: '文件管理', exact: true }).click();
  await expect(page.locator('body')).toHaveAttribute('data-view', 'files');
  await overview.click();
  await expect(page.locator('body')).toHaveAttribute('data-view', 'dashboard');
  await expect(overview).toHaveAttribute('aria-current', 'page');
  await expect(navigation.locator('[aria-current="page"]')).toHaveCount(1);
  await expect(page.locator('#host-list')).toContainText(host.name);

  const search = page.getByRole('searchbox', { name: '搜索主机' });
  await search.fill('no-matching-host');
  await expect(page.locator('#host-list')).toContainText('没有匹配的主机');
  await search.fill('Tokyo');
  await expect(page.locator('#host-list')).toContainText(host.name);
  await page.getByRole('button', { name: '＋ 添加主机', exact: true }).click();
  await expect(page.getByRole('dialog', { name: '添加主机' })).toBeVisible();
});

test('主机列表编辑打开正确弹窗并回填资料', async ({ page }) => {
  await dashboardFixture(page);

  await page.getByRole('button', { name: '编辑 Tokyo production' }).click();

  const editor = page.getByRole('dialog', { name: '编辑主机' });
  await expect(editor).toBeVisible();
  await expect(editor.getByLabel('名称')).toHaveValue(host.name);
  await expect(editor.getByLabel('主机地址')).toHaveValue(host.host);
  await expect(editor.getByLabel('SSH 用户名')).toHaveValue(host.username);
  await expect(editor.getByLabel('端口')).toHaveValue(String(host.port));
  await expect(editor.locator('select[name="authMethod"]')).toHaveValue(host.authMethod);
  await expect(editor.locator('textarea[name="privateKey"]')).toHaveValue('');
  await expect(page.locator('dialog[aria-labelledby="forward-key-heading"]')).not.toHaveAttribute('open', '');

  await editor.getByRole('button', { name: '取消' }).click();
  await expect(editor).toBeHidden();
  await page.getByRole('button', { name: '编辑 Tokyo production' }).click();
  await expect(editor).toBeVisible();
});

test('主机分组下拉首项新建，编辑时从空白输入并只保存最终组名', async ({ page }) => {
  await dashboardFixture(page);
  await expect(page.locator('#host-list')).toContainText(host.name);
  const form = page.locator('#cloud-host-form');
  const group = form.locator('select[name=group]');
  const input = form.locator('input[name=newGroup]');
  await page.getByRole('button', { name: '＋ 添加主机', exact: true }).click();
  await expect(group).toHaveValue('个人');
  await expect(group.locator('option').first()).toContainText('新建分组');
  await group.selectOption({ index: 0 });
  await expect(input).toBeFocused();
  await expect(input).toHaveValue('');
  await input.fill('   ');
  await expect(form.locator('input[name=newGroup]:invalid')).toHaveCount(1);
  await group.selectOption(host.group);
  await expect(input).toBeHidden();
  await expect(input).toBeDisabled();
  await form.getByRole('button', { name: '取消' }).click();

  await page.getByRole('button', { name: '编辑 Tokyo production' }).click();
  await expect(group).toHaveValue(host.group);
  await group.selectOption({ index: 0 });
  await expect(input).toBeFocused();
  await expect(input).toHaveValue('');
  await input.fill(' 测试环境 ');
  const saved = page.waitForRequest(request => request.method() === 'PUT' && request.url().endsWith('/api/hosts/alpha'));
  await page.route('**/api/hosts/alpha', route => route.fulfill({ json: { host: { ...host, group: '测试环境' } } }));
  await form.locator('#save-cloud-host').click();
  const body = (await saved).postDataJSON();
  expect(body.group).toBe('测试环境');
  expect(body).not.toHaveProperty('newGroup');
  await expect(form).toBeHidden();
});

test('RDP 仅保存连接资料，独立打开桌面并隔离 SSH 凭据与主机列表', async ({ page, context }) => {
  await dashboardFixture(page);
  await expect(page.locator('#host-list')).toContainText(host.name);
  const input = {
    protocol: 'rdp', name: 'Windows', group: '个人', host: 'win.example.com',
    port: 3389, username: 'DOMAIN\\user', authMethod: 'password',
  };
  const desktop = { ...host, ...input, id: 'win-1', initialCommand: '', fingerprint: '', location: null, hasCredential: false };
  const writes: unknown[] = [];
  const sshRequests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path.endsWith('/credentials') || path === '/api/session') sshRequests.push(path);
  });
  await page.route('**/api/hosts', route => {
    if (route.request().method() === 'GET') return route.fulfill({ json: { hosts: [host, desktop] } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { host: desktop } });
  });
  await context.route('**/rdp.html*', route => route.fulfill({ body: '<html></html>', contentType: 'text/html' }));

  await page.getByRole('button', { name: '＋ 添加主机', exact: true }).click();
  const form = page.locator('#cloud-host-form');
  const protocol = form.getByLabel('连接协议');
  await expect(protocol).toHaveValue('ssh');
  await form.locator('[name=password]').fill('ssh-only');
  await form.locator('[name=jumpHostId]').selectOption(host.id);
  await protocol.selectOption('rdp');
  await expect(form.getByLabel('端口')).toHaveValue('3389');
  await expect(form.locator('[name=password]')).toBeHidden();
  await expect(form.locator('[name=jumpHostId]')).toBeDisabled();
  await expect(form.locator('#test-cloud-host')).toBeHidden();
  await form.getByLabel('名称').fill(input.name);
  await form.getByLabel('主机地址').fill(input.host);
  await form.getByLabel('RDP 用户名').fill(input.username);
  await form.locator('#save-cloud-host').click();

  const row = page.locator('.host-row').filter({ hasText: input.name });
  await expect(row).toContainText('RDP 远程桌面');
  expect(writes).toEqual([input]);
  await expect(row.locator('.host-location-refresh')).toHaveCount(0);
  await row.getByRole('button', { name: '编辑 Windows' }).click();
  await expect(protocol).toBeDisabled();
  await expect(protocol).toHaveValue('rdp');
  await expect(form.getByLabel('RDP 用户名')).toHaveValue(input.username);
  await form.getByRole('button', { name: '取消' }).click();
  await page.getByRole('button', { name: '＋ 添加主机', exact: true }).click();
  await expect(protocol).toBeEnabled();
  await expect(protocol).toHaveValue('ssh');
  await expect(form.getByLabel('端口')).toHaveValue('22');
  await expect(form.locator('[name=password]')).toHaveValue('');
  for (const selector of ['#files-host', '.forward-page select[name=host]', '#jump-host', '#cloud-host-form select[name=jumpHostId]']) {
    await expect(page.locator(selector).locator('option[value=alpha]')).toHaveCount(1);
    await expect(page.locator(selector).locator('option[value=win-1]')).toHaveCount(0);
  }
  await form.getByRole('button', { name: '取消' }).click();
  await expect(page.locator('#profile-list')).toContainText(host.name);
  await expect(page.locator('#profile-list')).not.toContainText(input.name);
  const opened = context.waitForEvent('page');
  await row.getByRole('button', { name: '桌面' }).click();
  const tab = await opened;
  await expect(tab).toHaveURL(new URL('/rdp.html#win-1', page.url()).href);
  expect(await tab.evaluate(() => window.opener === null)).toBe(true);
  await expect(page.locator('body')).toHaveAttribute('data-view', 'dashboard');
  expect(sshRequests).toEqual([]);
});

test('未选首页配色时沿用浅色终端偏好，手动选择后独立记忆', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('workers-webssh.theme', 'light'));
  await dashboardFixture(page);
  const body = page.locator('body');
  await expect(body).toHaveAttribute('data-dashboard-palette', 'white');
  await page.locator('#dashboard-theme').click();
  await page.getByRole('menuitemradio', { name: '薄荷黑' }).click();
  await page.reload();
  await expect(body).toHaveAttribute('data-dashboard-palette', 'mint');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
});

test('首页配色按钮弹出色标菜单，支持手动切换、键盘操作与刷新持久化', async ({ page }) => {
  await dashboardFixture(page);
  const toggle = page.getByRole('button', { name: '切换首页配色' });
  const menu = page.getByRole('menu', { name: '选择首页配色' });
  const canvas = page.locator('#host-globe canvas');
  const terminalTheme = await page.locator('html').getAttribute('data-theme');
  const background = () => page.locator('#dashboard').evaluate(el => getComputedStyle(el).backgroundColor);
  const globe = () => canvas.evaluate((el: HTMLCanvasElement) => el.toDataURL());

  await expect(toggle).toHaveText('');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(menu).toBeHidden();
  await expect(canvas).toBeVisible();
  expect(await background()).toBe('rgb(8, 11, 16)');

  // 弹出菜单展示全部 4 套配色与双色圆点标识，且不造成视口横向溢出。
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitemradio')).toHaveCount(4);
  await expect(menu.getByRole('menuitemradio', { name: '薄荷黑' })).toHaveAttribute('aria-checked', 'true');
  const swatches = await menu.locator('.palette-swatch').evaluateAll(nodes =>
    nodes.map(node => getComputedStyle(node).backgroundImage));
  expect(swatches.every(image => image.includes('linear-gradient'))).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

  // 点击菜单外部收起且不改变当前配色。
  await page.locator('#hosts-heading').click();
  await expect(menu).toBeHidden();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(await background()).toBe('rgb(8, 11, 16)');

  // 暂停地球后手动切换到炭黑橙，地球颜色同步更新且仍保持暂停。
  await page.locator('#pause-globe').click();
  const before = await globe();
  await toggle.click();
  await menu.getByRole('menuitemradio', { name: '炭黑橙' }).click();
  await expect(menu).toBeHidden();
  expect(await background()).toBe('rgb(16, 16, 17)');
  expect(await globe()).not.toBe(before);
  await expect(page.locator('#pause-globe')).toHaveAttribute('aria-pressed', 'true');

  // 直接跳选深海蓝并刷新，确认选中态与配色持久保留。
  await toggle.click();
  await menu.getByRole('menuitemradio', { name: '深海蓝' }).click();
  await page.reload();
  await expect(toggle).toBeVisible();
  expect(await background()).toBe('rgb(9, 15, 30)');

  // 键盘打开并按方向键切换到浅白橙，再按 Escape 验证关闭回焦。
  await toggle.focus();
  await page.keyboard.press('ArrowDown');
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitemradio', { name: '深海蓝' })).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(menu.getByRole('menuitemradio', { name: '浅白橙' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(menu).toBeHidden();
  expect(await background()).toBe('rgb(250, 251, 253)');

  await toggle.click();
  await expect(menu).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeHidden();
  await expect(toggle).toBeFocused();

  // 直接切回薄荷黑，终端自身明暗主题不受影响。
  await toggle.click();
  await menu.getByRole('menuitemradio', { name: '薄荷黑' }).click();
  expect(await background()).toBe('rgb(8, 11, 16)');
  expect(await page.locator('html').getAttribute('data-theme')).toBe(terminalTheme);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

for (const [palette, background, surface] of [
  ['white', 'rgb(250, 251, 253)', 'rgb(255, 255, 255)'],
  ['mint', 'rgb(8, 11, 16)', 'rgb(17, 24, 32)'],
  ['orange', 'rgb(16, 16, 17)', 'rgb(25, 25, 27)'],
  ['blue', 'rgb(9, 15, 30)', 'rgb(17, 28, 49)'],
]) {
  test(`管理页和弹窗沿用总览配色，终端保持独立：${palette}`, async ({ page }) => {
    const scheme = palette === 'white' ? 'light' : 'dark';
    const terminal = scheme === 'light' ? 'dark' : 'light';
    await page.addInitScript(({ palette, terminal }) => {
      localStorage.setItem('workers-webssh.dashboardPalette', palette);
      localStorage.setItem('workers-webssh.theme', terminal);
    }, { palette, terminal });
    await dashboardFixture(page);
    const dashboard = page.locator('#dashboard');
    const toggle = page.locator('#dashboard-theme');
    await expect(dashboard).toHaveCSS('background-color', background);

    for (const [view, panel, create] of [
      ['files', '.files-browser'],
      ['snippets', '.snippet-page .snippet-search', '.snippet-page [data-new]'],
      ['keychain', '.keychain-toolbar input', '.keychain-page [data-new]'],
      ['forward', '.forward-empty', '[data-new-rule]'],
      ['agent-cli', '.agent-cli-command'],
    ]) {
      await page.locator(`#rail-${view}`).click();
      await expect(page.locator('body')).toHaveAttribute('data-view', view);
      await expect(dashboard).toHaveCSS('background-color', background);
      await expect(toggle).toBeVisible();
      const card = page.locator(panel).first();
      await expect(card).toBeVisible();
      await expect(card).toHaveCSS('background-color', surface);
      await expect(card).toHaveCSS('color-scheme', scheme);
      if (view === 'forward') {
        const track = page.locator('.forward-switch');
        const line = await track.evaluate(el => getComputedStyle(el).borderTopColor);
        await expect(track).toHaveCSS('background-color', line);
      }
      if (create) {
        await page.locator(create).click();
        const dialog = page.getByRole('dialog');
        await expect(dialog).toHaveCSS('color-scheme', scheme);
        await expect(dialog).toHaveCSS('background-color', view === 'snippets' ? background : surface);
        await page.keyboard.press('Escape');
        await expect(dialog).toBeHidden();
      }
    }

    await toggle.click();
    await page.getByRole('menuitemradio', { name: palette === 'mint' ? '炭黑橙' : '薄荷黑' }).click();
    await expect(dashboard).not.toHaveCSS('background-color', background);
    await page.locator('#quick-connect').click();
    await expect(page.locator('#connection-panel')).toHaveClass(/\bopen\b/);
    await expect(page.locator('html')).toHaveAttribute('data-theme', terminal);
    await expect(page.locator('#terminal-card')).toHaveCSS('background-color',
      terminal === 'light' ? 'rgb(255, 255, 255)' : 'rgb(8, 13, 18)');
  });
}
