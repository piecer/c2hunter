import { expect, test } from '@playwright/test';
import { installApiFixture } from './route-fixture';
import { installNamedSession, preloginCsrf } from './named-session-fixture';

test('sign-in keeps language and connection recovery in view without scrolling a desktop page', async ({ page }) => {
  await page.route('**/api/v1/auth/csrf', route => route.fulfill({ json: preloginCsrf }));
  await page.route('**/api/v1/auth/me', route => route.fulfill({ status: 401, json: { error: { code: 'AUTH_REQUIRED' } } }));
  await page.goto('/login');
  await expect(page.getByRole('button', { name: '로그인', exact: true })).toBeEnabled();
  expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBeLessThanOrEqual(page.viewportSize()!.height);
  const login = page.getByRole('main');
  await login.getByRole('combobox', { name: '보고서 언어' }).selectOption('en');
  await expect(login.getByRole('button', { name: 'Retry secure connection' })).toBeInViewport();
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(login.getByLabel('Password')).toBeInViewport();
  await expect(login.getByRole('button', { name: 'Sign in', exact: true })).toBeInViewport();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
});

// Exercise the shipped shell and route owners with the existing transport fixtures.
test('compact navigation gives space to the current form without losing the draft or route', async ({ page }) => {
  await installApiFixture(page);
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await page.goto('/analyses/upload');
  const field = page.getByLabel('Analysis name', { exact: true });
  await field.fill('Unsubmitted review');
  const current = page.locator('aside a[aria-current="page"]');
  await expect(current).toHaveCount(1);
  await expect(current).toHaveAccessibleName('Upload PCAP');
  const main = page.getByRole('main');
  const original = (await main.boundingBox())!.width;
  const toggle = page.getByRole('button', { name: /사이드바/ });
  await toggle.focus();
  await page.keyboard.press('Enter');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect((await main.boundingBox())!.width).toBeGreaterThan(original + 100);
  await expect(field).toHaveValue('Unsubmitted review');
  const menu = page.getByRole('navigation', { name: 'Primary' });
  await expect(menu.getByRole('link', { name: 'Candidates' })).toBeInViewport();
  await menu.getByRole('link', { name: 'Analysis history' }).click();
  await expect(current).toHaveAccessibleName('Analysis history');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(toggle).toBeHidden();
  await page.getByRole('button', { name: '메뉴 / Menu' }).click();
  await expect(menu.getByText('Analysis history', { exact: true })).toBeVisible();
  await page.setViewportSize({ width: 1366, height: 768 });
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(menu.getByText('Analysis history', { exact: true })).toBeVisible();
});

for (const [parent, child] of [['/account', '/account/activity'], ['/external-sensors', '/external-sensors/enroll']]) {
  test(`sidebar marks ${parent}/ current but not its child route`, async ({ page }) => {
    await installNamedSession(page);
    await page.route(/\/api\/v1\/(auth\/sessions|auth\/activity|sensor-enrollments)(\?|$)/, route => route.fulfill({ json: { items: [], total: 0 } }));
    await page.goto(`${parent}/`);
    const current = page.locator('aside a[aria-current="page"]');
    await expect(current).toHaveCount(1);
    await expect(current).toHaveAttribute('href', parent);
    await page.locator(`aside a[href="${child}"]`).click();
    await expect(current).toHaveCount(1);
    await expect(current).toHaveAttribute('href', child);
  });
}

test('dashboard surfaces counts and opens each workflow as an applied server filter', async ({ page }) => {
  await installApiFixture(page);
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await page.goto('/');
  const metrics = page.getByRole('region', { name: '운영 핵심 지표' });
  await expect(metrics).toBeInViewport({ ratio: 1 });
  const shortcuts = page.getByRole('group', { name: '처리 상태별 후보 보기' });
  const states = ['NEEDS_REVIEW', 'IN_REVIEW', 'ACTION_REQUIRED', 'ACTION_IN_PROGRESS'];
  await expect(shortcuts.getByRole('link')).toHaveCount(states.length);
  for (const state of states) {
    const link = shortcuts.locator(`a[href="/candidates?workflow_status=${state}"]`);
    const sent = page.waitForRequest(request => {
      const url = new URL(request.url());
      return url.pathname === '/api/v1/candidates' && url.searchParams.get('workflow_status') === state;
    });
    await link.click();
    expect((await sent).method()).toBe('GET');
    await expect(page.getByRole('combobox', { name: '처리 상태' })).toHaveValue(state);
    const selected = page.getByRole('region', { name: 'Candidate 처리 현황' }).getByRole('button', { pressed: true });
    await expect(selected).toHaveCount(1);
    await expect(selected).toContainText(['미분석', '분석 중', '조치 필요', '조치 중'][states.indexOf(state)]);
    await page.goBack();
  }
});

test('dashboard explains zero C2 shortcut counts when only communication status is present', async ({ page }) => {
  await installNamedSession(page);
  await page.route('**/api/v1/dashboard', route => route.fulfill({ json: {
    generated_at: '2026-07-20T10:10:00Z',
    fleet: { total: 0, online: 0, offline: 0, degraded: 0, dropped_packets: 0 },
    analyses: { total: 1, active: 0, completed_24h: 1, failed_24h: 0, partially_completed_24h: 0, by_status: {} },
    candidates: { total: 0, communication_status: 1, critical: 0, high: 0, medium: 0, low: 0, new_24h: 0, needs_review: 0, in_review: 0, action_required: 0, action_in_progress: 0 },
    candidate_trend: [], priority_candidates: [], recent_analyses: [], sensor_quality: [], attention: [],
  } }));
  await page.goto('/');
  const shortcuts = page.getByRole('group', { name: '처리 상태별 후보 보기' });
  await expect(shortcuts.getByRole('link', { name: '분석 필요 0' })).toHaveAttribute('href', '/candidates?workflow_status=NEEDS_REVIEW');
  const scope = '건수는 C2 탐지만 집계합니다. 후보 목록은 통신 상태도 포함하며 중복 탐지를 통합합니다.';
  await expect(shortcuts).toHaveAccessibleDescription(scope);
  await expect(page.getByText(scope)).toBeVisible();
  await expect(page.getByText('검토 또는 조치가 필요한 C2 후보가 없습니다.')).toBeVisible();
});

test('a narrow workspace keeps alert titles readable beside the expanded sidebar', async ({ page }) => {
  await page.setViewportSize({ width: 820, height: 900 });
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await installApiFixture(page);
  await page.goto('/');
  await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible();
  const title = page.locator('.attention-panel li strong').first();
  await expect(title).toBeVisible();
  const lines = await title.evaluate(node => node.getBoundingClientRect().height / parseFloat(getComputedStyle(node).lineHeight));
  expect(lines).toBeLessThanOrEqual(2);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(820);
});

test('analysts can check exact hourly counts, including zeroes, on a narrow display', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await installApiFixture(page);
  await page.goto('/');
  const trend = page.getByRole('img', { name: '최근 24시간 시간별 신규 후보' });
  await expect(trend).toBeVisible();
  const toggle = page.getByText('시간별 수치 보기', { exact: true });
  await toggle.focus();
  await page.keyboard.press('Enter');
  const rows = page.getByRole('table', { name: '시간별 신규 후보 수' }).locator('tbody tr');
  await expect(rows).toHaveCount(3);
  await expect(rows.first().locator('time')).toHaveAttribute('datetime', '2026-07-20T08:00:00Z');
  await expect(rows.first().getByRole('cell').last()).toHaveText('0');
  await expect(rows.last().getByRole('cell').last()).toHaveText('1');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test('mobile filter labels stay alongside their checkbox instead of collapsing to a single letter', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await installApiFixture(page);
  await page.goto('/candidates');
  const check = page.getByRole('checkbox', { name: 'Include suppressed candidates' });
  await expect(check).toBeVisible();
  const sizes = await check.evaluate(input => {
    const label = input.closest('label')!;
    return { checkbox: input.clientWidth, label: label.clientWidth, height: label.clientHeight };
  });
  expect(sizes.checkbox).toBeLessThan(sizes.label / 2);
  expect(sizes.height).toBeLessThan(60);
  const heights = await page.locator('.candidate-filters select, .candidate-filters input[type="number"]').evaluateAll(fields => fields.map(field => field.getBoundingClientRect().height));
  expect(Math.min(...heights)).toBeGreaterThanOrEqual(44);
  expect(Math.max(...heights) - Math.min(...heights)).toBeLessThanOrEqual(1);
  await expect(page.getByRole('button', { name: 'Apply filters', exact: true })).toBeInViewport();
});

test('history presents readable sort options without changing the submitted key', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('c2hunter-token', 'test'));
  await installApiFixture(page);
  await page.goto('/analyses');
  const sort = page.getByLabel('Sort analyses');
  await expect(sort.locator('option:checked')).toHaveText('Newest first');
  await sort.selectOption({ label: 'Name: A to Z' });
  await page.getByRole('button', { name: 'Apply history filters' }).click();
  await expect(page).toHaveURL(/\/analyses\?sort=name$/);
});
