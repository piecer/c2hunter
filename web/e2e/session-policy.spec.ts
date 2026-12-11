import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { expect, test as base, type Page } from '@playwright/test';

// No route mocks: built frontend, real HTTP middleware and private SQLite store.
const test = base.extend<{ backend: { origin: string; advance: (seconds: number) => Promise<void> } }>({
  backend: async ({ browser }, provide) => {
    expect(browser.isConnected()).toBe(true);
    const child = spawn('../.venv/bin/python', ['e2e/session-policy-server.py'], { stdio: ['pipe', 'pipe', 'inherit'] });
    const lines = createInterface({ input: child.stdout });
    try {
      const origin = await new Promise<string>((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', code => reject(new Error(`Backend exited before readiness: ${code}`)));
        lines.on('line', line => { if (line.startsWith('TEST_ORIGIN=')) resolve(line.slice('TEST_ORIGIN='.length)); });
      });
      await expect.poll(async () => { try { return (await fetch(`${origin}/api/v1/ready`)).status; } catch { return 0; } }).toBe(200);
      await provide({ origin, advance: async seconds => {
        const ack = new Promise<void>(resolve => {
          const listener = (line: string) => { if (line === 'CLOCK_ADVANCED') { lines.off('line', listener); resolve(); } };
          lines.on('line', listener);
        });
        child.stdin.write(JSON.stringify({ advance: seconds }) + '\n'); await ack;
      } });
    } finally {
      const exited = child.exitCode !== null ? Promise.resolve() : once(child, 'exit');
      child.kill('SIGTERM');
      const force = setTimeout(() => child.kill('SIGKILL'), 5000);
      await exited; clearTimeout(force); lines.close();
    }
  },
});

async function login(page: Page, origin: string, language: 'en' | 'ko', analyst = false) {
  await page.goto(`${origin}/login`);
  await page.getByLabel(language === 'en' ? 'Username' : '사용자 이름', { exact: true }).fill(analyst ? 'analyst' : 'admin');
  await page.locator('input[name="password"]').fill(analyst ? 'test-session-policy-analyst' : 'test-session-policy-password');
  await page.getByRole('button', { name: language === 'en' ? 'Sign in' : '로그인', exact: true }).click();
  await expect(page.getByRole('heading', { name: language === 'en' ? 'Account' : '계정', exact: true })).toBeVisible();
}

for (const [language, width] of [['en', 1280], ['ko', 390]] as const) {
  test(`real session policy save and fresh login ${language} ${width}`, async ({ page, backend }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(lang => localStorage.setItem('c2hunter-report-language', lang), language);
    await login(page, backend.origin, language);
    const me = async () => (await page.request.get(`${backend.origin}/api/v1/auth/me`)).json();
    const before = (await me()).session_timeouts;
    if (width === 390) await page.getByRole('button', { name: '메뉴 / Menu', exact: true }).click();
    await page.getByRole('link', { name: language === 'en' ? 'Session policy' : '세션 유지 시간', exact: true }).click();
    await expect(page.getByText(language === 'en' ? 'Applies from next login only. Existing sessions remain unchanged.' : '다음 로그인부터 적용됩니다. 기존 세션은 변경되지 않습니다.')).toBeVisible();
    await page.getByRole('button', { name: language === 'en' ? 'Use extended preset (2h / 24h)' : '확장 프리셋 사용 (2시간 / 24시간)', exact: true }).click();
    expect((await (await page.request.get(`${backend.origin}/api/v1/admin/session-policy`)).json()).revision).toBe(1);
    await page.getByRole('button', { name: language === 'en' ? 'Save policy' : '정책 저장', exact: true }).click();
    await expect(page.getByText(language === 'en' ? 'Policy saved for new logins.' : '새 로그인에 적용할 정책을 저장했습니다.', { exact: true })).toBeVisible();
    const saved = await (await page.request.get(`${backend.origin}/api/v1/admin/session-policy`)).json();
    expect(saved).toMatchObject({ revision: 2, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400, source: 'saved' });
    expect((await me()).session_timeouts).toEqual(before);
    await page.reload();
    await expect(page.getByRole('combobox', { name: language === 'en' ? 'Idle timeout' : '비활동 제한 시간', exact: true })).toHaveValue('7200');
    await expect(page.getByRole('combobox', { name: language === 'en' ? 'Absolute login lifetime' : '최대 로그인 유지 시간', exact: true })).toHaveValue('86400');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: testInfo.outputPath(`session-policy-${language}.png`), fullPage: true });
    if (width === 390) await page.getByRole('button', { name: '메뉴 / Menu', exact: true }).click();
    await page.getByRole('button', { name: language === 'en' ? 'Sign out' : '로그아웃', exact: true }).click();
    await login(page, backend.origin, language);
    expect((await me()).session_timeouts).toMatchObject({ idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 });
    const cookie = (await page.context().cookies()).find(item => item.name === 'c2hunter_session')!;
    expect(cookie.httpOnly).toBe(true); expect(cookie.sameSite).toBe('Lax');
    expect(cookie.expires - Date.now() / 1000).toBeGreaterThan(86300);
    await expect(page.getByText(language === 'en' ? 'Inactivity deadline (server snapshot)' : '비활동 만료 시각 (서버 조회 기준)', { exact: true })).toBeVisible();
    await expect(page.getByText(language === 'en' ? 'Absolute expiry' : '최대 만료 시각', { exact: true })).toBeVisible();
  });
}

test('real analyst context cannot access policy and exact idle boundary retires admin', async ({ page, browser, backend }) => {
  await page.addInitScript(() => localStorage.setItem('c2hunter-report-language', 'en'));
  await login(page, backend.origin, 'en');
  const other = await browser.newContext();
  try {
    const analyst = await other.newPage();
    await analyst.addInitScript(() => localStorage.setItem('c2hunter-report-language', 'en'));
    await login(analyst, backend.origin, 'en', true);
    await expect(analyst.getByRole('link', { name: 'Session policy', exact: true })).toHaveCount(0);
    expect((await analyst.request.get(`${backend.origin}/api/v1/admin/session-policy`)).status()).toBe(403);
    await page.getByRole('link', { name: 'Session policy', exact: true }).click();
    await expect(page.getByRole('combobox', { name: 'Idle timeout', exact: true })).toHaveValue('1800');
    await backend.advance(1800);
    await page.getByRole('button', { name: 'Refresh policy', exact: true }).click();
    await expect(page).toHaveURL(/\/login$/);
    expect((await page.request.get(`${backend.origin}/api/v1/auth/me`)).status()).toBe(401);
  } finally { await other.close(); }
});

test('real server enforces absolute expiry despite repeated authenticated activity', async ({ page, backend }) => {
  await page.addInitScript(() => localStorage.setItem('c2hunter-report-language', 'en'));
  await login(page, backend.origin, 'en');
  for (let i = 0; i < 25; i++) {
    await backend.advance(1700);
    expect((await page.request.get(`${backend.origin}/api/v1/auth/me`)).status()).toBe(200);
  }
  await backend.advance(700);
  expect((await page.request.get(`${backend.origin}/api/v1/auth/me`)).status()).toBe(401);
  await page.reload(); await expect(page).toHaveURL(/\/login$/);
});
