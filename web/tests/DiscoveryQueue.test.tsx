import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { refreshAccountAuthentication, setAuthentication, type Role } from '../src/authentication';

const job = { id: 'selected', name: 'Selected run', status: 'COMPLETED', analysis: { module: 'c2' } };
const detail = '/api/v1/analysis-jobs/selected';
const endpoint = `${detail}/discovery-queue`;
const title = 'Manual review queue';
const empty = {
  version: 'manual-review-v1', job_id: job.id, reviewed_at: '2026-12-01T00:00:00Z',
  manual_only: true, history: 'NOT_EVALUATED', external_ti: 'NOT_QUERIED', budget: 5,
  page: 1, page_size: 20, total: 0, selected_count: 0, omitted_count: 0, observation_count: 3, excluded_peers: 2,
  snapshot: { state: 'MISSING', revision: null, approved_at: null, expires_at: null, outside_count: 0 },
  warnings: ['PRODUCER_COMPLETENESS_UNKNOWN', 'UNKNOWN_CODE'], items: [],
  arms: ['RULE', 'BEHAVIOR', 'IOC', 'COMBINED'].map(name => ({ name, pool: 0, selected: [], gained: [], displaced: [] })),
};

async function mount(role?: Role) {
  setAuthentication(role ? null : 'legacy-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const review = vi.fn<(path: string, init: RequestInit) => Promise<Response>>();
  const fetcher = vi.fn(async (path: string, init: RequestInit) => {
    if (path === '/api/v1/auth/me') return Response.json({
      auth_kind: 'session', audit_available: true, identity_scope: 'user:reviewer',
      user: { id: 'reviewer', username: 'Reviewer', active: true, must_change_password: false, role },
      session_id: 'test-session', csrf_token: 'test-csrf',
    });
    if (path === detail) return Response.json(job);
    if (path.startsWith(`${detail}/candidates?`)) return Response.json({ items: [], total: 0, page: 1, page_size: 25 });
    if (path.startsWith(endpoint)) return review(path, init);
    throw new Error('Unexpected request');
  });
  vi.stubGlobal('fetch', fetcher);
  if (role) await refreshAccountAuthentication();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const user = userEvent.setup();
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/selected']}><App/></MemoryRouter></QueryClientProvider>);
  await screen.findByRole('heading', { name: job.name });
  return { user, client, review, fetcher };
}

async function opened(role?: Role) {
  const result = await mount(role);
  const panel = screen.getByRole('region', { name: title });
  const view = within(panel);
  await result.user.click(view.getByText(title));
  const load = await view.findByRole('button', { name: 'Load saved review' });
  const create = view.getByRole('button', { name: 'Create review' });
  return { ...result, panel, view, load, create };
}

it('loads a saved empty review over authenticated bounded GET, retaining uncertainty and refusing a foreign reload', async () => {
  const { user, review, panel, view, load, create } = await opened();
  review.mockResolvedValueOnce(Response.json(empty))
    .mockResolvedValueOnce(Response.json({ ...empty, job_id: 'other', warnings: ['FOREIGN', ...empty.warnings] }));
  await user.click(load);
  expect(review).toHaveBeenCalledTimes(1);
  const [path, init] = review.mock.calls[0];
  expect(path).toBe(`${endpoint}?page=1`);
  expect(init).toMatchObject({ method: 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store' });
  expect(init.body).toBeUndefined();
  expect(new Headers(init.headers).get('authorization')).toBe('Bearer legacy-test');
  expect(await view.findByRole('status')).toHaveTextContent('Review peers: 0 · Selected: 0 · Omitted: 0');
  expect(panel).toHaveTextContent('No review peers. This is not a safety verdict.');
  expect(panel).toHaveTextContent('Observed rows: 3 · Excluded peers: 2');
  expect(panel).toHaveTextContent('Snapshot at review: Missing');
  expect(panel).toHaveTextContent(empty.reviewed_at);
  expect(panel).toHaveTextContent('History not evaluated · External intelligence not queried');
  expect(panel).not.toHaveTextContent('Outside the matching window');
  expect(view.getByText(/Source completeness is unknown/)).toBeVisible();
  expect(view.getByText('UNKNOWN_CODE')).toBeVisible();
  expect(create).toBeDisabled();
  await user.click(load);
  expect(await view.findByRole('alert')).toHaveTextContent('Could not verify the review');
  expect(panel).not.toHaveTextContent(/FOREIGN|UNKNOWN_CODE|Observed rows/);
  expect(review).toHaveBeenCalledTimes(2);
});

it('keeps warning codes visible and labels the keyboard-accessible review surfaces in both languages', async () => {
  const { user, view, panel, load, review } = await opened('ADMIN');
  review.mockResolvedValueOnce(Response.json(maximum(1)));
  load.focus();
  await user.keyboard('{Enter}');
  expect(await view.findByText(/Source completeness is unknown/)).toBeVisible();
  expect(panel).toHaveTextContent('PRODUCER_COMPLETENESS_UNKNOWN');
  expect(view.getByRole('group', { name: 'Review pages' })).toBeVisible();
  const scroll = view.getByRole('region', { name: 'Review peers' });
  expect(scroll).toHaveAttribute('tabindex', '0');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(view.getByRole('group', { name: '검토 페이지' })).toBeVisible();
  expect(view.getByRole('region', { name: '검토 대상' })).toBe(scroll);
  expect(view.getByText('UNKNOWN_CODE')).toBeVisible();
  expect(review).toHaveBeenCalledOnce();
});

it('explains why capture quality limits timing, without hiding the code or fetching on translation', async () => {
  const { user, panel, review, load } = await opened();
  review.mockResolvedValueOnce(Response.json({ ...empty, warnings: ['PRODUCER_COMPLETENESS_UNKNOWN', 'SOURCE_PARTIAL'] }));
  await user.click(load);
  expect(panel).toHaveTextContent('Incomplete capture: recurrence excluded.');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(panel).toHaveTextContent('수집이 불완전해 주기성을 제외했습니다.');
  expect(panel).toHaveTextContent('SOURCE_PARTIAL');
  expect(review).toHaveBeenCalledOnce();
});

it.each([
  {
    code: 'CAPTURE_CLOCK_UNCERTAINTY', timing: false,
    en: 'Capture clock uncertainty: recurrence excluded from behavior scoring.',
    ko: '수집 시계의 정확도가 불확실해 행동 점수에서 주기성을 제외했습니다.',
  },
  {
    code: 'CAPTURE_CLOCK_UNOBSERVED', timing: true,
    en: 'Clock offset not recorded. Recurrence can still count if other checks pass.',
    ko: '시계 오차가 기록되지 않았습니다. 다른 조건을 충족하면 주기성을 행동 점수에 반영할 수 있습니다.',
  },
  {
    code: 'INSUFFICIENT_DISTINCT_TIMESTAMPS', timing: true,
    en: 'Some streams have too few distinct timestamps to assess recurrence.',
    ko: '일부 통신은 서로 다른 관측 시각이 부족해 주기성을 판단할 수 없습니다.',
  },
])('explains $code alongside the recorded timing evidence in both languages', async ({ code, timing, en, ko }) => {
  const { user, review, view, load } = await opened();
  const report = maximum(1);
  report.warnings = [code, 'PRODUCER_COMPLETENESS_UNKNOWN'];
  report.items[0].timing = timing;
  review.mockResolvedValueOnce(Response.json(report));
  await user.click(load);
  expect(view.getByText(en)).toContainElement(view.getByText(code));
  expect(view.getByText(code)).toBeVisible();
  expect(view.queryByText('35 · Timing') !== null).toBe(timing);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(view.getByText(ko)).toContainElement(view.getByText(code));
  expect(view.getByText(code)).toBeVisible();
  expect(view.queryByText('35 · 시간 패턴') !== null).toBe(timing);
  expect(review).toHaveBeenCalledOnce();
});

const interval = { revision: 'v-01', approved_at: '2026-11-01T00:00:00Z', expires_at: empty.reviewed_at };

it('keeps timing veto contradictions out of the panel and accepts an explicit corrected retry', async () => {
  const { user, view, panel, review, load } = await opened();
  const report = maximum(1);
  report.warnings = ['PRODUCER_COMPLETENESS_UNKNOWN', 'SOURCE_PARTIAL'];
  const wrong = { ...report, items: report.items.map((row, i) => ({ ...row, timing: !i })) };
  review.mockResolvedValueOnce(Response.json(wrong)).mockResolvedValueOnce(Response.json(report));
  await user.click(load);
  expect(view.queryByRole('table')).toBeNull();
  expect(view.getByRole('alert')).toHaveTextContent('Could not verify the review');
  expect(panel).not.toHaveTextContent(/SOURCE_PARTIAL|Observed rows/);
  expect(review).toHaveBeenCalledOnce();
  await user.click(load);
  expect(view.getByRole('table', { name: 'Review peers' })).toBeVisible();
  expect(view.queryByRole('alert')).toBeNull();
  expect(review).toHaveBeenCalledTimes(2);
});

it('refuses the entire expired review when a row was supposedly counted outside the window', async () => {
  const { user, view, panel, review, load } = await opened();
  const snapshot = { ...interval, state: 'EXPIRED', outside_count: 1 };
  review.mockResolvedValueOnce(Response.json({ ...empty, snapshot }));
  await user.click(load);
  expect(view.getByRole('alert')).toHaveTextContent('Could not verify the review.');
  expect(panel).not.toHaveTextContent(/v-01|Observed rows|Outside the matching window/);
  expect(review).toHaveBeenCalledOnce();
});

it.each([
  ['EXPIRED', empty.reviewed_at, 'Expired', '만료'],
  ['FUTURE', '2026-10-31T23:59:59.999999Z', 'Not yet valid', '승인 전'],
])('identifies the saved %s snapshot at review time without presenting unevaluated rows as zero', async (state, reviewed_at, en, ko) => {
  const { user, panel, review, load } = await opened();
  const snapshot = { ...interval, state, outside_count: 0 };
  review.mockResolvedValueOnce(Response.json({ ...empty, reviewed_at, snapshot }));
  await user.click(load);
  expect(panel).toHaveTextContent(`Snapshot at review: ${en} · ${reviewed_at}`);
  expect(panel).toHaveTextContent('Revision: v-01');
  expect(panel).toHaveTextContent(`Approved: ${snapshot.approved_at}`);
  expect(panel).toHaveTextContent(`Expires: ${snapshot.expires_at}`);
  expect(panel).toHaveTextContent('Outside the matching window: not evaluated');
  expect(panel).not.toHaveTextContent(/Outside the matching window: \d/);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(panel).toHaveTextContent(`검토 시점 스냅샷: ${ko} · ${reviewed_at}`);
  expect(panel).toHaveTextContent('매칭 기간 밖의 관측: 미평가');
  expect(panel).not.toHaveTextContent(/매칭 기간 밖의 관측: \d/);
  expect(panel).not.toHaveTextContent('No review peers');
  expect(review).toHaveBeenCalledOnce();
});

it.each([0, 1])('shows the READY outside-window count of %i in both languages', async outside_count => {
  const { user, panel, review, load } = await opened();
  const snapshot = { ...interval, state: 'READY', outside_count };
  review.mockResolvedValueOnce(Response.json({ ...empty, reviewed_at: interval.approved_at, snapshot }));
  await user.click(load);
  expect(panel).toHaveTextContent('Snapshot at review: Ready');
  expect(panel).toHaveTextContent(`Outside the matching window: ${outside_count}`);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(panel).toHaveTextContent('검토 시점 스냅샷: 사용 가능');
  expect(panel).toHaveTextContent(`매칭 기간 밖의 관측: ${outside_count}행`);
  expect(review).toHaveBeenCalledOnce();
});

it('keeps rule-only peers in a local fixed-budget comparison, separate from an empty review list', async () => {
  const { user, load, review, view, panel } = await opened();
  const arms = empty.arms.map(arm => ({ ...arm, pool: 1, selected: ['2001:db8::5'] }));
  review.mockResolvedValueOnce(Response.json({ ...empty, arms }));
  await user.click(load);
  expect(await view.findByText(/No review peers/)).toBeVisible();
  expect(panel).not.toHaveTextContent('2001:db8::5');
  await user.click(view.getByText('Compare selections · Fixed limit: 5'));
  const table = await view.findByRole('table', { name: 'Selections compared with rules' });
  expect(table.parentElement).toHaveAttribute('tabindex', '0');
  expect(within(table).getAllByRole('rowheader').map(cell => cell.textContent)).toEqual(['Rules', 'Rules + behavior', 'Rules + IOC', 'Combined']);
  expect(within(table).getAllByText('2001:db8::5')).toHaveLength(4);
  expect(panel).toHaveTextContent(/rule-only peers/i);
  expect(panel).toHaveTextContent(/not measured accuracy/i);
  expect(panel).toHaveTextContent(/no model calls/i);
  expect(review).toHaveBeenCalledOnce();
});

it('separates rule scores from grouped discovery signals and shows every omission and fixed-budget swap', async () => {
  const { user, review, panel, create, view } = await opened();
  const rules = Array.from({ length: 5 }, (_, i) => `192.0.2.${i + 1}`);
  const both = '2001:db8::6', match = '192.0.2.7', omitted = '192.0.2.8';
  const reserved = { rule_score: null, timing: false, reason: 'DISCOVERY_RESERVED' };
  const behavior = { ...reserved, priority: 'BEHAVIOR', kinds: [], distinct: 0 };
  const combined = [both, match];
  const arms = empty.arms.map(({ name }, index) => {
    if (!index) return { name, pool: 5, selected: rules, gained: [], displaced: [] };
    const gained = index === 1 ? [both, omitted] : index === 2 ? [match, both] : combined;
    return { name, pool: index === 3 ? 8 : 7, selected: [...gained, ...rules.slice(0, 3)], gained, displaced: rules.slice(3) };
  });
  const snapshot = { state: 'READY', revision: 'v1', approved_at: interval.approved_at, expires_at: '2027-01-01T00:00:00Z', outside_count: 0 };
  review.mockResolvedValueOnce(Response.json({
    ...empty, total: 4, selected_count: 3, omitted_count: 1, observation_count: 65, arms, snapshot,
    items: [
      { ...reserved, peer: both, priority: 'BOTH', timing: true, behavior_score: 51, kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 4 },
      { ...reserved, peer: match, priority: 'IOC', behavior_score: null, kinds: ['IP'], distinct: 1 },
      { ...behavior, peer: rules[0], rule_score: 78, behavior_score: 0, reason: 'RANKED' },
      { ...behavior, peer: omitted, behavior_score: 24, reason: 'BUDGET_LIMIT' },
    ],
  }));
  await user.click(create);
  expect(panel).toHaveTextContent('Review peers: 4 · Selected: 3 · Omitted: 1');
  expect(panel).toHaveTextContent(/one IOC group.*timing.*behavior.*no extra votes/i);
  const table = view.getByRole('table', { name: 'Review peers' });
  expect(table.parentElement).toHaveAttribute('tabindex', '0');
  expect(within(table).getByRole('columnheader', { name: 'Original rule score' })).toBeVisible();
  const rows = within(table).getAllByRole('row').slice(1);
  expect(rows.map(row => within(row).getByRole('rowheader').textContent)).toEqual([both, match, rules[0], omitted]);
  const cells = (index: number) => within(rows[index]).getAllByRole('cell').map(cell => cell.textContent);
  expect(cells(0)).toEqual(['IOC + behavior', '—', '51 · Timing', 'Certificate SHA-256, Domain, IP · 4 distinct', 'Selected · Reserved']);
  expect(cells(1)).toEqual(['IOC', '—', '—', 'IP · 1 distinct', 'Selected · Reserved']);
  expect(cells(2)).toEqual(['Behavior', '78', '0', '—', 'Selected · Ranked']);
  expect(cells(3)).toEqual(['Behavior', '—', '24', '—', 'Omitted · Budget limit']);
  await user.click(view.getByText('Compare selections · Fixed limit: 5'));
  const comparison = await view.findByRole('table', { name: 'Selections compared with rules' });
  const last = within(comparison).getAllByRole('row').at(-1)!;
  expect(within(last).getAllByRole('cell').map(cell => cell.textContent)).toEqual([
    '8', arms[3].selected.join(', '), combined.join(', '), rules.slice(3).join(', '),
  ]);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(table).toHaveTextContent('인증서 SHA-256, 도메인, IP');
  expect(table).toHaveTextContent('미선택 · 한도 초과');
  expect(panel).toHaveTextContent('검토 대상 4개 · 선택 3개 · 미선택 1개');
  expect(review).toHaveBeenCalledOnce();
});

function maximum(page: number) {
  const peers = Array.from({ length: 256 }, (_, i) => `2001:db8:ffff:ffff:ffff:ffff:ffff:${i.toString(16)}`).sort();
  const items = peers.map((peer, i) => ({
    peer, rule_score: null, behavior_score: 35,
    priority: 'BEHAVIOR', timing: false, kinds: [], distinct: 0,
    reason: i < 2 ? 'DISCOVERY_RESERVED' : i < 5 ? 'RANKED' : 'BUDGET_LIMIT',
  }));
  const selected = items.slice(0, 5).map(row => row.peer);
  const arms = empty.arms.map((arm, i) => i % 2 ? { ...arm, pool: 256, selected, gained: selected } : arm);
  return { ...empty, page, arms, excluded_peers: 0, total: 256, observation_count: 8192, selected_count: 5, omitted_count: 251,
    items: items.slice((page - 1) * 20, page * 20) };
}

it('shows all 256 peers by explicit GETs, preserves combined totals and never presents a wrong page', async () => {
  const { user, load, create, review, view, panel } = await opened();
  review.mockImplementation(async path => Response.json(maximum(Number(path.split('=')[1]))));
  await user.click(load);
  expect(panel).toHaveTextContent('Review peers: 256 · Selected: 5 · Omitted: 251');
  const previous = view.getByRole('button', { name: 'Previous review page' });
  const next = view.getByRole('button', { name: 'Next review page' });
  const peers = new Set<string>();
  for (let page = 1; page <= 13; page++) {
    if (page > 1) await user.click(next);
    expect(previous).toHaveProperty('disabled', page === 1);
    expect(next).toHaveProperty('disabled', page === 13);
    expect(create).toBeDisabled();
    expect(view.getByRole('status')).toHaveTextContent(`Page ${page} of 13`);
    expect(panel).toHaveTextContent('Selected: 5 · Omitted: 251');
    expect(review.mock.calls[page - 1][0]).toBe(`${endpoint}?page=${page}`);
    const rows = within(view.getByRole('table', { name: 'Review peers' })).getAllByRole('rowheader');
    expect(rows.map(row => row.textContent)).toEqual(maximum(page).items.map(item => item.peer));
    rows.forEach(row => peers.add(row.textContent!));
  }
  expect(peers.size).toBe(256);
  await user.click(previous);
  expect(view.getByRole('status')).toHaveTextContent('Page 12 of 13');
  await user.click(load);
  expect(view.getByRole('status')).toHaveTextContent('Page 1 of 13');
  review.mockResolvedValueOnce(Response.json(maximum(1)));
  await user.click(next);
  expect(await view.findByRole('alert')).toHaveTextContent('Could not verify the review');
  expect(view.queryByRole('table')).toBeNull();
  expect(review.mock.calls.every(([, init]) => init.method === 'GET' && init.body === undefined)).toBe(true);
  expect(review).toHaveBeenCalledTimes(16);
});

it('refuses to mix a different immutable snapshot, repeated peers or a changed replay into the same queue', async () => {
  const { user, view, load, review, create } = await opened();
  const first = maximum(1), second = maximum(2);
  const duplicate = { ...second, items: [first.items[10], ...second.items.slice(1)] };
  const replay = { ...first, items: first.items.map(row => ({ ...row, behavior_score: 36 })) };
  for (const [target, page] of [
    ['Next review page', { ...second, observation_count: 8191 }], ['Next review page', duplicate],
    ['Load saved review', replay],
  ] as const) {
    review.mockResolvedValueOnce(Response.json(first)).mockResolvedValueOnce(Response.json(page));
    await user.click(load);
    expect(await view.findByRole('table', { name: 'Review peers' })).toBeVisible();
    await user.click(view.getByRole('button', { name: target }));
    expect(view.queryByRole('table', { name: 'Review peers' })).toBeNull();
    expect(await view.findByRole('alert')).toHaveTextContent('Could not verify the review');
    expect(create).toBeDisabled();
  }
});

it('retires a late GET on leaving the selected job, including a stale 401 after returning', async () => {
  const { user, client, load, review } = await opened();
  const { pending, finish } = deferred();
  review.mockReturnValueOnce(pending);
  await user.click(load);
  const signal = review.mock.calls[0][1].signal;
  expect(signal?.aborted).toBe(false);
  await act(async () => { client.setQueryData(['job', job.id], { ...job, id: 'other' }); });
  await waitFor(() => expect(screen.queryByRole('region', { name: title })).not.toBeInTheDocument());
  expect(signal?.aborted).toBe(true);
  await act(async () => { client.setQueryData(['job', job.id], job); });
  const panel = await screen.findByRole('region', { name: title });
  await user.click(within(panel).getByText(title));
  await act(async () => { finish(new Response(null, { status: 401 })); });
  expect(await within(panel).findByRole('button', { name: 'Load saved review' })).toBeEnabled();
  expect(within(panel).queryByRole('alert')).toBeNull();
  expect(review).toHaveBeenCalledOnce();
});

it('never dispatches with a replacement legacy owner before the App receives the change notification', async () => {
  const { user, review, create } = await opened();
  localStorage.setItem('c2hunter-token', 'different-test');
  await user.click(create);
  expect(review).not.toHaveBeenCalled();
});

it('does not publish a real response body completed after a silent owner change', async () => {
  const { user, review, load, panel } = await opened();
  let stream!: ReadableStreamDefaultController<Uint8Array>;
  const response = new Response(new ReadableStream({ start(controller) { stream = controller; } }));
  review.mockResolvedValueOnce(response);
  await user.click(load);
  expect(response.bodyUsed).toBe(true);
  localStorage.setItem('c2hunter-token', 'replacement-test');
  await act(async () => {
    stream.enqueue(new TextEncoder().encode(JSON.stringify(empty)));
    stream.close();
  });
  expect(panel).not.toHaveTextContent(/UNKNOWN_CODE|No review peers|Observed rows/);
  expect(review).toHaveBeenCalledOnce();
});

it('keeps a late write from appearing in the successor session, even with the same job and token', async () => {
  const { user, review, create, panel } = await opened();
  const { pending, finish } = deferred();
  review.mockReturnValueOnce(pending);
  await user.click(create);
  act(() => { setAuthentication('other-test'); setAuthentication('legacy-test'); });
  await waitFor(() => expect(panel).not.toBeInTheDocument());
  const successor = await screen.findByRole('region', { name: title });
  await user.click(within(successor).getByText(title));
  await act(async () => { finish(Response.json(empty)); });
  expect(successor).not.toHaveTextContent(/UNKNOWN_CODE|No review peers|Observed rows/);
  expect(await within(successor).findByRole('button', { name: 'Load saved review' })).toBeEnabled();
  expect(review).toHaveBeenCalledOnce();
});

function deferred() {
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  return { pending, finish };
}

it('admits one bodyless POST with the named session and no concurrent actions, even across disclosure toggles', async () => {
  const { user, fetcher, review, view, load, create } = await opened('ANALYST');
  const { pending, finish } = deferred();
  review.mockReturnValueOnce(pending);
  fetcher.mockClear();
  act(() => { create.click(); create.click(); load.click(); });
  expect(review).toHaveBeenCalledTimes(1);
  const [path, init] = review.mock.calls[0];
  expect(path).toBe(endpoint);
  expect(init).toMatchObject({ method: 'POST', credentials: 'same-origin', redirect: 'error' });
  expect(init.body).toBeUndefined();
  const headers = new Headers(init.headers);
  expect(headers.get('x-csrf-token')).toBe('test-csrf');
  expect(headers.get('authorization')).toBeNull();
  expect(headers.get('content-type')).toBeNull();
  expect(create).toBeDisabled();
  expect(load).toBeDisabled();
  expect(view.getByRole('status')).toHaveTextContent('Creating review');
  await user.click(view.getByText(title));
  await waitFor(() => expect(create).not.toBeInTheDocument());
  await user.click(view.getByText(title));
  expect(await view.findByRole('button', { name: 'Create review' })).toBeDisabled();
  await act(async () => { finish(Response.json(empty)); });
  expect(await view.findByText(/No review peers/)).toBeVisible();
  expect(view.getByRole('button', { name: 'Create review' })).toBeDisabled();
  expect(view.getByRole('button', { name: 'Load saved review' })).toBeEnabled();
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('covers busy and unavailable reviews on 503 without diagnosing a cause or retrying on translation', async () => {
  const { user, view, review, create, load } = await opened('ANALYST');
  review.mockResolvedValueOnce(new Response(null, { status: 503 }));
  await user.click(create);
  const alert = await view.findByRole('alert');
  expect(alert).toHaveTextContent('Review service is busy or unavailable. Creation unconfirmed.');
  expect(alert).not.toHaveTextContent('Review configuration or storage unavailable.');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(alert).toHaveTextContent('검토 서비스가 혼잡하거나 사용 불가 상태입니다. 생성 여부를 확인할 수 없습니다.');
  expect(alert).not.toHaveTextContent('검토 설정 또는 저장소를 사용할 수 없습니다.');
  expect(create).toBeDisabled();
  expect(load).toBeEnabled();
  expect(review).toHaveBeenCalledOnce();
});

it('keeps a failed create unconfirmed until an explicit GET and never renders server error text', async () => {
  const { user, review, panel, view, create, load } = await opened('ANALYST');
  review.mockRejectedValueOnce(new Error('DO-NOT-REFLECT'));
  await user.click(create);
  expect(await view.findByRole('alert')).toHaveTextContent('Creation unconfirmed. Load the saved review to check.');
  expect(review).toHaveBeenCalledTimes(1);
  expect(create).toBeDisabled();
  expect(panel).not.toHaveTextContent('DO-NOT-REFLECT');
  for (const [status, message] of [
    [409, 'Conflicting or unsupported job source.'], [413, 'Review limit exceeded.'],
    [503, 'Review service is busy or unavailable.'], [403, 'Review access denied.'],
    [500, 'Review request failed.'], [404, 'No saved review found.'],
  ] as const) {
    review.mockResolvedValueOnce(new Response('DO-NOT-REFLECT', { status }));
    await user.click(load);
    expect(await view.findByRole('alert')).toHaveTextContent(message);
    expect(panel).not.toHaveTextContent('DO-NOT-REFLECT');
  }
  expect(create).toBeEnabled();
  review.mockResolvedValueOnce(Response.json(empty));
  await user.click(create);
  expect(await view.findByText(/No review peers/)).toBeVisible();
  expect(view.queryByRole('alert')).toBeNull();
  expect(review.mock.calls.map(([, init]) => init.method)).toEqual(['POST', 'GET', 'GET', 'GET', 'GET', 'GET', 'GET', 'POST']);
});

it('offers manual review only for the active completed C2 job, with no request on open or language change', async () => {
  const { user, client, review } = await mount();
  const parent = screen.getByRole('region', { name: 'C2 result summary' });
  const panel = within(parent).queryByRole('region', { name: title });
  expect(panel).toBeInTheDocument();
  expect(panel).not.toHaveTextContent('Create review');
  await user.click(within(panel!).getByText(title));
  expect(await within(panel!).findByRole('button', { name: 'Load saved review' })).toBeEnabled();
  expect(within(panel!).getByRole('button', { name: 'Create review' })).toBeEnabled();
  expect(panel).toHaveTextContent(/manual checks.*not a probability/i);
  expect(panel).toHaveTextContent(/no match.*not.*benign/i);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(within(panel!).getByRole('button', { name: '저장된 검토 불러오기' })).toBeEnabled();
  expect(within(panel!).getByRole('button', { name: '검토 생성' })).toBeEnabled();
  for (const patch of [{ id: 'other' }, { status: 'PARTIALLY_COMPLETED' }, { analysis: { module: 'other' } }]) {
    await act(async () => { client.setQueryData(['job', job.id], { ...job, ...patch }); });
    await waitFor(() => expect(screen.queryByRole('region', { name: '수동 검토 대기열' })).not.toBeInTheDocument());
    await act(async () => { client.setQueryData(['job', job.id], job); });
    await screen.findByRole('region', { name: '수동 검토 대기열' });
  }
  expect(review).not.toHaveBeenCalled();
});

it.each(['VIEWER', 'ANALYST', 'ADMIN'] as const)('uses the current account role for %s', async role => {
  const { review } = await mount(role);
  expect(Boolean(screen.queryByRole('region', { name: title }))).toBe(role !== 'VIEWER');
  expect(review).not.toHaveBeenCalled();
});
