import { expect, test, type Page } from '@playwright/test';
import { withLegacyAuthentication } from './auth-fixture';

const targetName = 'Target IP (분석 대상 IP)';
// Built UI + intercepted API; does not claim real capture/backend acceptance.
async function fixture(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem('c2hunter-token', 'target-ip-browser-fixture');
    localStorage.setItem('c2hunter-report-language', 'en');
  });
  const requests: Record<string, unknown>[] = [];
  await page.route('**/api/v1/**', withLegacyAuthentication(async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === 'POST') {
      requests.push(request.postDataJSON());
      return route.fulfill({ status: 422, json: { error: { code: 'TEST_STOP', message: 'Fixture admission stopped' } } });
    }
    if (path === '/api/v1/analysis-jobs/target-job') return route.fulfill({ json: { id: 'target-job', name: 'Target scope browser', status: 'COMPLETED', dataset_id: 'retained', flow_count: 120, packet_count: 900, analysis: { module: 'c2', target_ip: '2001:db8:1234:5678:90ab:cdef:1234:5678', single_host_detection_enabled: false } } });
    if (path === '/api/v1/sensors') return route.fulfill({ json: { items: [{ sensor_id: 'sensor-1', name: 'Test sensor' }], total: 1 } });
    return route.fulfill({ json: { items: [], total: 0 } });
  }));
  return requests;
}

for (const source of ['LIVE', 'HISTORICAL', 'PCAP_UPLOAD']) test(`${source} target has native form ownership and exact request scope`, async ({ page }) => {
  const requests = await fixture(page);
  await page.goto(source === 'PCAP_UPLOAD' ? '/analyses/upload' : '/analyses/new');
  await page.getByLabel('Analysis name').fill('Target browser submission');
  if (source === 'PCAP_UPLOAD') await page.getByLabel('Capture file').setInputFiles({ name: 'target.pcap', mimeType: 'application/vnd.tcpdump.pcap', buffer: Buffer.from('fixture') });
  else {
    await page.getByRole('checkbox', { name: 'Test sensor' }).check();
    await page.getByLabel('Data source').selectOption(source);
  }
  await page.getByText('Advanced options / 고급 설정').click();
  const target = page.getByRole('textbox', { name: targetName });
  await target.fill(' 2001:db8::8 ');
  await expect(target).toHaveAccessibleDescription(/either endpoint in both directions/);
  await expect(page.getByRole('checkbox', { name: 'Single-host detection (단일 호스트 탐지)' })).not.toBeChecked();
  // Native Enter from the target field exercises real form association.
  await target.press('Enter');
  await expect(page.getByRole('alert')).toContainText('Fixture admission stopped');
  expect(requests).toHaveLength(1);
  expect(requests[0]).toMatchObject({ analysis: { target_ip: '2001:db8::8', single_host_detection_enabled: false, minimum_distinct_clients: 3 } });
});

for (const width of [1280, 390]) test(`recorded scope and clear remain readable at ${width}px`, async ({ page }, info) => {
  await page.setViewportSize({ width, height: 900 });
  const requests = await fixture(page);
  await page.goto('/analyses/target-job');
  const scope = page.getByLabel('Target IP scope');
  await expect(scope).toContainText('2001:db8:1234:5678:90ab:cdef:1234:5678');
  await expect(scope).toContainText('not target-matched counts');
  expect(await scope.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath('target-result.png'), fullPage: true });
  await page.getByRole('button', { name: 'Work information', exact: true }).click();
  const target = page.getByRole('textbox', { name: targetName });
  await expect(target).toHaveValue('2001:db8:1234:5678:90ab:cdef:1234:5678');
  await target.fill('');
  await target.press('Enter');
  await expect(page.getByRole('alert')).toContainText('Fixture admission stopped');
  expect(requests).toHaveLength(1);
  expect(requests[0]).toMatchObject({ target_ip: null, single_host_detection_enabled: false });
  expect(requests[0]).not.toHaveProperty('traffic_selection');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
