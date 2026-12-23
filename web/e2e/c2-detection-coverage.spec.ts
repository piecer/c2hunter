import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { installNamedSession } from './named-session-fixture';

// Real worker and SQLite publication, replayed HTTP bodies. This is NOT a deployed GUI test.
const root = fileURLToPath(new URL('../../', import.meta.url));
type Wire = Record<string, string>;

// Keep a fresh API and database for this test. Forward only the actual comparison
// body (including its generated request key), never session headers or cookies.
async function withPublication(run: (wire: Wire, submit: (body: string) => Promise<Wire>) => Promise<void>) {
  const worker = spawn(process.env.C2HUNTER_TEST_PYTHON ?? `${root}/.venv/bin/python`,
    ['-IB', `${root}/web/tests/c2_review_job_fixture.py`, '--interactive'], { timeout: 30000 });
  const done = new Promise<number | null>(resolve => {
    worker.once('error', () => resolve(null));
    worker.once('close', resolve);
  });
  worker.stderr.resume();
  const output = createInterface({ input: worker.stdout })[Symbol.asyncIterator]();
  const next = async (): Promise<Wire> => {
    const message = await output.next();
    if (message.done) throw new Error('Missing synthetic publication');
    return JSON.parse(message.value);
  };
  try {
    await run(await next(), body => {
      worker.stdin.end(`${body}\n`);
      return next();
    });
  } finally {
    if (!worker.stdin.writableEnded) worker.stdin.end();
    expect(await done).toBe(0);
  }
}

for (const [width, language] of [[390, 'ko'], [1280, 'en']] as const) {
  test(`saved coverage and omitted flow · ${language} at ${width}`, async ({ page }, info) => withPublication(async (wire, submit) => {
    const ko = language === 'ko';
    const job = JSON.parse(wire.job);
    const guide = JSON.parse(wire.guide);
    const candidate = JSON.parse(wire.detail);
    const base = `/api/v1/analysis-jobs/${job.id}`;
    let readback: Wire | undefined;
    let childReads = 0;
    const errors: string[] = [];
    const writes: string[] = [];
    page.on('pageerror', error => errors.push(error.name));
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(lang => localStorage.setItem('c2hunter-report-language', lang), language);
    await page.route('**/api/v1/**', async route => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      if (request.method() !== 'GET') writes.push(path);
      const respond = (body: string) => route.fulfill({ contentType: 'application/json', body });
      if (path === `${base}/reanalyze` && request.method() === 'POST' && writes.length === 1) {
        expect(request.postDataJSON()).toEqual({ idempotency_key: expect.stringMatching(/\S+/),
          single_host_detection_enabled: true, ...(ko ? {} : { c2_policy_version: 'service-v1' }) });
        readback = await submit(request.postData()!);
        return route.fulfill({ status: 201, contentType: 'application/json', body: readback.created });
      }
      if (request.method() !== 'GET') return route.abort();
      if (readback && path === `/api/v1/analysis-jobs/${JSON.parse(readback.child).id}`) {
        childReads++;
        return respond(readback.child);
      }
      if (path === `/api/v1/candidates/${candidate.id}`) return respond(wire.detail);
      if (path === '/api/v1/detector-weight-presets') return respond(wire.presets);
      if (path === '/api/v1/sensor-pcaps' && url.searchParams.get('analysis_job_id') === job.id) return respond(wire.archives);
      if (path === base) return respond(wire.job);
      if (path === `${base}/candidates`) return respond(wire.candidates);
      if (path === `${base}/flows`) return respond(url.searchParams.get('page') === '2' ? wire.tail : wire.flows);
      if (path === `${base}/flows/${guide.flow_id}/detection-guidance`) return respond(wire.guide);
      const routeName = path.replace(base, '/job').replace(/[^/]*[0-9a-f]{8}[^/]*/gi, ':id');
      errors.push(`outside fixture: ${routeName}`);
      return route.abort();
    });
    await installNamedSession(page);
    await page.goto(`/analyses/${job.id}`);
    const summary = page.getByRole('region', { name: ko ? 'C2 결과 요약' : 'C2 result summary', exact: true });
    await expect(summary.getByText(ko ? /주기적 비콘 · 1건/ : /Periodic beacon · 1/)).toBeVisible();
    await expect(summary.getByRole('alert', { name: ko ? '분석 시점 후보 선택' : 'Candidate selection at analysis time' }))
      .toContainText(ko ? '선택 1 / 대상 2 · 제외 1' : '1 of 2 eligible selected · 1 omitted');
    const open = summary.getByRole('button', { name: ko ? '보존 Flow 확인' : 'Inspect retained flows' });
    await expect(open).toBeInViewport();
    await page.screenshot({ path: info.outputPath('coverage.png') });
    await open.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { name: 'All analysis flows' })).toBeFocused();
    const inspect = page.getByRole('button', { name: `탐지 조정 가이드 ${guide.flow_id}`, exact: true });
    await inspect.click();
    const detail = page.getByRole('region', { name: '탐지 조정 가이드', exact: true });
    await expect(detail).toContainText(ko ? '상위 후보 수 제한' : 'Outside the candidate limit');
    await expect(detail).toContainText(ko ? '당시 설정 · service-v1 · 최소 점수 0 · 후보 한도 1' : 'Saved policy · service-v1 · Minimum score 0 · Limit 1');
    await expect(detail).toContainText(ko ? '모의 재평가' : 'hypothetical');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await page.screenshot({ path: info.outputPath('omitted.png') });
    await page.getByRole('button', { name: 'Next flows' }).click();
    await expect(page.getByText('Flows 51–56 of 56')).toBeVisible();
    await page.getByRole('button', { name: 'Previous flows' }).click();
    await expect(inspect).toBeVisible();
    expect(writes).toEqual([]);
    const comparison = page.getByRole('region', { name: ko ? 'C2 재분석 비교' : 'Compare C2 reanalysis' });
    await comparison.getByRole('button', { name: ko ? '단일 호스트만 켜고 실행' : 'Run hunting' }).click();
    await expect(comparison.getByRole('link')).toBeVisible();
    const child = JSON.parse(readback!.child);
    expect(childReads).toBe(0);
    await expect(comparison.getByRole('link')).toHaveAttribute('href', `/analyses/${child.id}`);
    await comparison.getByRole('button', { name: ko ? '비교 새로고침' : 'Refresh comparison' }).click();
    const counts = comparison.getByRole('table', { name: ko ? '저장된 집계' : 'Saved counts' });
    await expect(counts.getByRole('row').filter({ hasText: ko ? '한도 초과 제외' : 'Omitted by cap' }).getByRole('cell')).toHaveText(['1', '1', '0']);
    expect(childReads).toBe(1);
    await expect(comparison.getByRole('alert')).toHaveCount(0);
    await counts.scrollIntoViewIfNeeded();
    const tableFits = await comparison.getByRole('group').evaluateAll(groups => groups.map(group => group.scrollWidth <= group.clientWidth));
    expect.soft(tableFits).toEqual([true, true]);
    await page.screenshot({ path: info.outputPath('comparison.png') });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await page.goto(`/candidates/${candidate.id}`);
    await expect(page.getByRole('region', { name: 'Candidate result summary' })).toContainText(String(candidate.score));
    const last = candidate.evidence.length - 1;
    await page.getByLabel('Evidence selection').selectOption(String(last));
    const surface = page.getByRole(width < 1200 ? 'dialog' : 'region', { name: 'Selected candidate detail' });
    await expect(surface).toContainText(candidate.evidence[last].description);
    await page.screenshot({ path: info.outputPath('evidence.png') });
    await info.attach('synthetic-provenance', { body: JSON.stringify({ job: job.id, sensors: job.sensor_ids,
      parent: child.parent_job_id, child: child.id, dataset: child.dataset_id, flow: guide.flow_id,
      candidate: candidate.id, evidenceIndex: last, evidenceType: candidate.evidence[last].type }), contentType: 'application/json' });
    expect(writes).toEqual([`${base}/reanalyze`]);
    expect(errors).toEqual([]);
  }));
}
