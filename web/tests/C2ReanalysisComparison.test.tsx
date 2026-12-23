import { StrictMode } from 'react';
import Panel from '../src/C2ReanalysisComparison';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Job } from '../src/analysis';
import { ReportLanguageContext, type ReportLanguage } from '../src/reportLanguageContext';

const api = vi.hoisted(() => ({ post: vi.fn(), get: vi.fn() }));
vi.mock('../src/api', () => ({ api }));
const access = vi.hoisted(() => ({ analyst: true, epoch: 1 }));
vi.mock('../src/authentication', () => ({
  hasRole: (role: string) => access.analyst && role === 'ANALYST',
  captureAuthentication: () => ({ epoch: access.epoch }),
  currentAuthentication: (snapshot: { epoch: number }) => snapshot.epoch === access.epoch,
}));

const source: Job = {
  id: 'original', dataset_id: 'retained', name: 'Saved analysis', status: 'COMPLETED',
  analysis: {
    module: 'c2', minimum_candidate_score: 43, max_candidates: 4, minimum_distinct_clients: 5,
    command_correlation_window_seconds: 12, single_host_detection_enabled: false,
    detector_weights: { single_host_composite_beacon: 0.8 }, target_ip: '192.0.2.42',
  },
  flow_count: 98, candidate_count: 3,
  candidate_selection: { eligible_count: 3, selected_count: 3, omitted_count: 0, limit: 4, truncated: false },
};
const child: Job = {
  ...source, id: 'child#1', parent_job_id: source.id, mode: 'REANALYSIS', status: 'ANALYZING',
  analysis: { ...source.analysis, single_host_detection_enabled: true },
  candidate_count: 0, candidate_selection: undefined,
};
function RouteCheck() {
  return <span data-testid="location" data-path={useLocation().pathname}/>;
}
function view(job = source, visible = true, language: ReportLanguage = 'en') {
  expect(Panel, 'mountable comparison panel').toBeTypeOf('function');
  return <StrictMode><MemoryRouter initialEntries={['/analyses/original']}>
    <RouteCheck/><ReportLanguageContext.Provider value={language}><Panel job={job} visible={visible}/></ReportLanguageContext.Provider>
  </MemoryRouter></StrictMode>;
}

beforeEach(() => {
  access.analyst = true;
  access.epoch = 1;
  vi.resetAllMocks();
});
afterEach(cleanup);

it('shows just the saved baseline in either language without guessing omitted or invalid settings', () => {
  const { rerender } = render(view());
  const panel = screen.getByRole('region', { name: 'Compare C2 reanalysis' });
  expect(panel.textContent).toContain('Original · original');
  expect(panel.textContent).toContain('Dataset: retained');
  expect(panel.textContent).toContain('PolicyNot recorded'); // legacy serializer omits this field
  expect(panel.textContent).toContain('Single-host detectionOff');
  expect(panel.textContent).toContain('Minimum score43');
  expect(panel.textContent).toContain('Candidate cap4');
  expect(panel.textContent).toContain('Minimum clients5');
  expect(panel.textContent).toContain('Command window (s)12');
  expect(panel.textContent).toContain('Target IP192.0.2.42');
  expect(panel.textContent).toContain('Single-host weight0.8');
  rerender(view({ ...source, analysis: { module: 'c2', max_candidates: 0, minimum_candidate_score: false } }, true, 'ko'));
  const korean = screen.getByRole('region', { name: 'C2 재분석 비교' });
  expect(korean.textContent).toContain('후보 한도기록 없음');
  expect(korean.textContent).toContain('최소 점수기록 없음');
  expect(korean.textContent).toContain('단일 호스트 탐지기록 없음');
  expect(api.post).not.toHaveBeenCalled();
  expect(api.get).not.toHaveBeenCalled();
});

it('requires a visible, authorized, completed C2 source with a bound retained dataset', () => {
  const { rerender, container } = render(view(source, false));
  expect(container.textContent).toBe('');
  for (const changes of [
    { id: ' ' }, { id: '..' }, { dataset_id: '' }, { dataset_id: undefined }, { status: 'PARTIALLY_COMPLETED' },
    { status: 'ANALYZING' }, { analysis: { module: 'network_anomaly' } }, { analysis: {} },
    { traffic_selection: { source_dataset_id: 'different' } },
  ]) {
    rerender(view({ ...source, ...changes }));
    expect(container.textContent).toBe('');
  }
  access.analyst = false;
  rerender(view());
  expect(container.textContent).toBe('');
  expect(api.post).not.toHaveBeenCalled();
  expect(api.get).not.toHaveBeenCalled();
});

const button = (name: string) => screen.getByRole('button', { name });
const host = 'Run single-host only';

it('starts only a manual host override, with an idempotency key, and links without fetching or redirecting', async () => {
  const job = { ...source, id: 'job#1' };
  api.post.mockResolvedValue({ ...child, parent_job_id: job.id });
  render(view(job));
  const panel = screen.getByRole('region');
  expect(panel.textContent).toContain('this job only');
  expect(panel.textContent).toContain('no global defaults');
  expect(panel.textContent).toContain('false positives');
  expect(panel.textContent).toContain('score, weights and cap');
  expect(panel.textContent).toContain('cannot recover missing traffic');
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(button(host));
  const link = await screen.findByRole('link', { name: 'Open child analysis: child#1' });
  expect(link.getAttribute('href')).toBe('/analyses/child%231');
  expect(screen.getByTestId('location').getAttribute('data-path')).toBe('/analyses/original');
  expect(api.post.mock.calls).toEqual([['/analysis-jobs/job%231/reanalyze', {
    single_host_detection_enabled: true, idempotency_key: expect.stringMatching(/\S+/),
  }]]);
  expect(api.get).not.toHaveBeenCalled();
});

const hunt = 'Run hunting';
const hunting = {
  ...child, id: 'hunting', status: 'COMPLETED',
  analysis: { ...child.analysis, c2_policy_version: 'service-v1' },
  candidate_count: 4,
  candidate_selection: { limit: 4, eligible_count: 7, selected_count: 4, omitted_count: 3, truncated: true },
};

it('adds only the explicit service-v1 opt-in to single-host for hunting, even from a legacy source', async () => {
  api.post.mockResolvedValueOnce(child).mockResolvedValueOnce(hunting);
  const { rerender } = render(view());
  expect(screen.getByRole('region').textContent).toContain('Hunting: single-host + service-v1');
  expect(screen.getByRole('region').textContent).toContain('does not restrict traffic to one host');
  fireEvent.click(button(host));
  await screen.findByRole('link');
  fireEvent.click(button(hunt));
  await screen.findByRole('link', { name: 'Open child analysis: hunting' });
  expect(screen.queryByText(/child#1/)).toBeNull();
  expect(api.post.mock.calls[1]).toEqual(['/analysis-jobs/original/reanalyze', {
    single_host_detection_enabled: true, c2_policy_version: 'service-v1', idempotency_key: expect.stringMatching(/\S+/),
  }]);
  expect(api.post.mock.calls[1][1].idempotency_key).not.toBe(api.post.mock.calls[0][1].idempotency_key);
  expect(screen.getByRole('status').textContent).toContain('Requested: Hunting');
  expect(screen.getAllByRole('table')).toHaveLength(1); // POST is not a comparison read, even when completed
  expect(api.get).not.toHaveBeenCalled();
  rerender(view(source, true, 'ko'));
  expect(button('헌팅 실행')).toBeTruthy();
  expect(screen.getByRole('region').textContent).toContain('오탐');
  expect(screen.getByRole('status').textContent).toContain('요청: 헌팅');
});

it('does not link or allow a read for unbound creation receipts', async () => {
  for (const changes of [
    { id: source.id }, { id: '..' }, { id: 45 }, { parent_job_id: 'other' }, { parent_job_id: undefined },
    { dataset_id: 'different' }, { analysis: { module: 'ddos_attack' } }, { mode: 'LIVE' },
    { idempotency_key: 'other' }, { status: undefined }, { traffic_selection: {} },
  ]) {
    const { unmount } = render(view());
    api.post.mockResolvedValueOnce({ ...child, ...changes });
    fireEvent.click(button(host));
    expect((await screen.findByRole('alert')).textContent).toContain('Could not verify the child');
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Refresh comparison' })).toBeNull();
    unmount();
  }
  expect(api.get).not.toHaveBeenCalled();
});

function held() {
  let release!: (job: Job) => void;
  const promise = new Promise<Job>(resolve => { release = resolve; });
  return { promise, release };
}

it('takes one synchronous admission across both presets and retains the pending job across work switches', async () => {
  const pending = held();
  api.post.mockReturnValue(pending.promise);
  const { rerender } = render(view());
  const first = button(host);
  const second = button(hunt);
  act(() => { first.click(); second.click(); first.click(); });
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(first.hasAttribute('disabled')).toBe(true);
  expect(second.hasAttribute('disabled')).toBe(true);
  rerender(view(source, false));
  expect(screen.queryByRole('button')).toBeNull();
  expect(screen.getByRole('status').textContent).toContain('Creating comparison');
  rerender(view());
  expect(button(host).hasAttribute('disabled')).toBe(true);
  rerender(view(source, false));
  await act(async () => pending.release(child));
  rerender(view());
  expect(button(host).hasAttribute('disabled')).toBe(false);
  expect(screen.getByRole('link').textContent).toContain(child.id);
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(api.get).not.toHaveBeenCalled();
});

it('retires the previous success at dispatch, then offers an exact manual retry for an unconfirmed POST', async () => {
  const pending = held();
  api.post.mockResolvedValueOnce(child).mockReturnValueOnce(pending.promise).mockResolvedValueOnce(hunting);
  const { rerender } = render(view());
  fireEvent.click(button(host));
  await screen.findByRole('link');
  fireEvent.click(button(hunt));
  expect(screen.queryByRole('link')).toBeNull();
  await act(async () => pending.release({ ...hunting, parent_job_id: 'wrong' }));
  expect(screen.getByRole('alert').textContent).toContain('Could not verify');
  expect(api.post).toHaveBeenCalledTimes(2);
  const retry = 'Retry same request: Hunting';
  fireEvent.click(button(retry));
  expect(api.post.mock.calls[2]).toEqual(api.post.mock.calls[1]);
  await screen.findByRole('link', { name: 'Open child analysis: hunting' });
  expect(screen.queryByRole('alert')).toBeNull();
  api.post.mockRejectedValueOnce(new Error('untrusted response'));
  fireEvent.click(button(host));
  expect((await screen.findByRole('alert')).textContent).not.toContain('untrusted response');
  expect(screen.queryByRole('link')).toBeNull();
  rerender(view(source, false));
  expect(screen.getByRole('alert').textContent).toContain('Could not verify');
  expect(screen.queryByRole('button')).toBeNull();
  rerender(view());
  api.post.mockResolvedValueOnce(child);
  fireEvent.click(button('Retry same request: Single-host only'));
  await screen.findByRole('link');
  expect(api.post.mock.calls[4]).toEqual(api.post.mock.calls[3]);
  expect(api.get).not.toHaveBeenCalled();
});

it('retires late POST success and retry ownership through source, dataset, policy and authority ABA', async () => {
  for (const changes of [
    { id: 'replacement' }, { dataset_id: 'replacement' }, { status: 'FAILED' },
    { analysis: { ...source.analysis, minimum_candidate_score: 61 } },
  ]) {
    const pending = held();
    api.post.mockReturnValueOnce(pending.promise);
    const { rerender, unmount } = render(view());
    fireEvent.click(button(host));
    rerender(view({ ...source, ...changes }));
    rerender(view());
    await act(async () => pending.release(child));
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(button(host).hasAttribute('disabled')).toBe(false);
    api.post.mockRejectedValueOnce(new Error('failure'));
    fireEvent.click(button(host));
    await screen.findByRole('alert');
    rerender(view({ ...source, ...changes }));
    rerender(view());
    expect(screen.queryByRole('alert')).toBeNull();
    unmount();
  }
  const { rerender } = render(view());
  api.post.mockClear();
  access.analyst = false;
  fireEvent.click(button(host));
  expect(api.post).not.toHaveBeenCalled();
  access.analyst = true;
  access.epoch++;
  fireEvent.click(button(hunt));
  expect(api.post).not.toHaveBeenCalled();
  rerender(view());
  const pending = held();
  api.post.mockReturnValueOnce(pending.promise);
  fireEvent.click(button(host));
  expect(api.post).toHaveBeenCalledTimes(1);
  access.epoch++;
  await act(async () => pending.release(child));
  expect(screen.queryByRole('link')).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  rerender(view());
  expect(button(host).hasAttribute('disabled')).toBe(false);
});

const refresh = 'Refresh comparison';
const counts = 'Saved counts';
function cells(table: string, label: string) {
  const row = within(screen.getByRole('table', { name: table })).getByRole('rowheader', { name: label }).closest('tr')!;
  return within(row).getAllByRole('cell').map(cell => cell.textContent);
}

it('compares actual saved settings and count deltas only from an explicit child read, not the intent or POST', async () => {
  api.post.mockResolvedValueOnce(hunting);
  api.get.mockResolvedValueOnce({ ...hunting, candidate_count: 1, warnings: ['Short observation window'] });
  const { rerender } = render(view());
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  expect(api.get).not.toHaveBeenCalled();
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(api.get.mock.calls).toEqual([['/analysis-jobs/hunting']]);
  expect(cells('Recorded settings', 'Policy')).toEqual(['Not recorded', 'service-v1']);
  expect(cells('Recorded settings', 'Single-host detection')).toEqual(['Off', 'On']);
  expect(cells('Recorded settings', 'Minimum score')).toEqual(['43', '43']);
  expect(cells('Recorded settings', 'Candidate cap')).toEqual(['4', '4']);
  expect(cells(counts, 'Flow rows')).toEqual(['98', '98', '0']);
  expect(cells(counts, 'Eligible')).toEqual(['3', '7', '+4']);
  expect(cells(counts, 'Selected at analysis')).toEqual(['3', '4', '+1']);
  expect(cells(counts, 'Omitted by cap')).toEqual(['0', '3', '+3']);
  expect(cells(counts, 'Saved job count')).toEqual(['3', '1', '-2']);
  expect(screen.getByRole('region').textContent).toContain('Child − original');
  expect(screen.getByRole('region').textContent).toContain('not proof of improvement');
  expect(screen.getByRole('region').textContent).toContain('Short observation window');
  rerender(view(source, true, 'ko'));
  expect(cells('저장된 집계', '분석 시 선택')).toEqual(['3', '4', '+1']);
  expect(api.get).toHaveBeenCalledTimes(1);
  expect(api.post).toHaveBeenCalledTimes(1);
});

it('requires the bound completed C2 child each read and retires any previous result on unconfirmed reads', async () => {
  api.post.mockResolvedValueOnce(child);
  render(view());
  fireEvent.click(button(host));
  await screen.findByRole('link');
  const complete = { ...child, status: 'COMPLETED', candidate_count: 3, candidate_selection: source.candidate_selection };
  for (const changes of [
    { parent_job_id: 'other' }, { dataset_id: 'another' }, { id: 'other' }, { id: source.id },
    { mode: 'PCAP_UPLOAD' }, { analysis: { module: 'ddos_attack' } }, { analysis: {} },
    { idempotency_key: 'wrong' }, { status: 'UNRECOGNIZED' },
    { status: 'FAILED' }, { status: 'CANCELLED' }, { status: 'PARTIALLY_COMPLETED' },
  ]) {
    api.get.mockResolvedValueOnce({ ...complete, ...changes });
    fireEvent.click(button(refresh));
    await screen.findByRole('alert');
    expect(screen.queryByRole('table', { name: counts })).toBeNull();
    expect(cells('Recorded settings', 'Single-host detection')).toEqual(['Off']);
  }
  api.get.mockResolvedValueOnce(child);
  fireEvent.click(button(refresh));
  await screen.findByText(/ANALYZING/);
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  api.get.mockResolvedValueOnce(complete);
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(screen.queryByText(/ANALYZING/)).toBeNull();
  api.get.mockRejectedValueOnce(new Error('private details'));
  fireEvent.click(button(refresh));
  expect((await screen.findByRole('alert')).textContent).not.toContain('private details');
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  expect(cells('Recorded settings', 'Single-host detection')).toEqual(['Off']);
  expect(api.get.mock.calls.every(([path]) => path === '/analysis-jobs/child%231')).toBe(true);
  expect(api.post).toHaveBeenCalledTimes(1);
});

it('serializes reads and writes, drops late reads after ABA, and checks authority at click and settlement', async () => {
  api.post.mockResolvedValue(hunting);
  const pending = held();
  api.get.mockResolvedValueOnce(hunting).mockReturnValueOnce(pending.promise);
  const { rerender } = render(view());
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  const read = button(refresh);
  const write = button(host);
  act(() => { read.click(); write.click(); read.click(); });
  expect(api.get).toHaveBeenCalledTimes(2);
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(button(hunt).hasAttribute('disabled')).toBe(true);
  expect(button(refresh).hasAttribute('disabled')).toBe(true);
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  rerender(view({ ...source, dataset_id: 'other' }));
  rerender(view());
  await act(async () => pending.release(hunting));
  expect(screen.queryByRole('link')).toBeNull();
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  access.analyst = false;
  fireEvent.click(button(refresh));
  expect(api.get).toHaveBeenCalledTimes(2);
  access.analyst = true;
  const denied = held();
  api.get.mockReturnValueOnce(denied.promise);
  fireEvent.click(button(refresh));
  expect(api.get).toHaveBeenCalledTimes(3);
  access.epoch++;
  await act(async () => denied.release(hunting));
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  expect(screen.queryByRole('link')).toBeNull();
});

it('retains real zeroes but never invents counts, settings or deltas from an incomplete read', async () => {
  api.post.mockResolvedValueOnce(child);
  api.get.mockResolvedValueOnce({ ...child, status: 'COMPLETED', analysis: { module: 'c2', target_ip: source.analysis?.target_ip }, flow_count: -1,
    candidate_count: Number.MAX_SAFE_INTEGER + 1 });
  render(view({ ...source, candidate_count: 0, candidate_selection: undefined }));
  fireEvent.click(button(host));
  await screen.findByRole('link');
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(cells(counts, 'Flow rows')).toEqual(['98', 'Unknown', 'Unknown']);
  expect(cells(counts, 'Saved job count')).toEqual(['0', 'Unknown', 'Unknown']);
  expect(cells(counts, 'Selected at analysis')).toEqual(['Unknown', 'Unknown', 'Unknown']);
  expect(cells('Recorded settings', 'Single-host detection')).toEqual(['Off', 'Not recorded']);
  expect(cells('Recorded settings', 'Candidate cap')).toEqual(['4', 'Not recorded']);
  expect(screen.getByRole('region').textContent).toContain('Unknown is not zero');
});

it('rejects inconsistent saved selection tuples instead of computing misleading deltas', async () => {
  api.post.mockResolvedValueOnce(hunting);
  render(view());
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  for (const change of [
    { eligible_count: 2 }, { selected_count: 3, omitted_count: 4 }, { omitted_count: 0 },
    { truncated: false }, { limit: 5, selected_count: 5, omitted_count: 2 }, { eligible_count: '7' },
  ]) {
    api.get.mockResolvedValueOnce({ ...hunting, candidate_selection: { ...hunting.candidate_selection, ...change } });
    fireEvent.click(button(refresh));
    await screen.findByRole('table', { name: counts });
    expect(cells(counts, 'Eligible')).toEqual(['3', 'Unknown', 'Unknown']);
    expect(cells(counts, 'Selected at analysis')).toEqual(['3', 'Unknown', 'Unknown']);
    expect(cells(counts, 'Omitted by cap')).toEqual(['0', 'Unknown', 'Unknown']);
    expect(screen.getByRole('alert').textContent).toContain('Inconsistent saved counts');
  }
  api.get.mockResolvedValueOnce({ ...hunting, candidate_count: 5 });
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(cells(counts, 'Saved job count')).toEqual(['3', 'Unknown', 'Unknown']);
  expect(screen.getByRole('alert').textContent).toContain('Inconsistent saved counts');
});

it('compares the inherited saved traffic selection, never a different slice of the same dataset', async () => {
  const selection = {
    version: 'reanalysis-traffic-selection-v1', source_job_id: 'root', source_dataset_id: source.dataset_id,
    source_flow_count: 200, selected_flow_count: 98, source_packet_count: 500, selected_packet_count: 150,
    include_filters: [{ port: 80, protocol: 'TCP' }], exclude_filters: [],
  };
  const scoped = { ...source, mode: 'REANALYSIS', parent_job_id: 'root', traffic_selection: selection };
  const same = { ...hunting, traffic_selection: { ...selection, include_filters: [{ protocol: 'TCP', port: 80 }] } };
  const changed = { ...hunting, traffic_selection: { ...selection, include_filters: [{ protocol: 'UDP', port: 80 }] } };
  api.post.mockResolvedValueOnce(same);
  render(view(scoped));
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  expect(api.post.mock.calls[0][1]).not.toHaveProperty('traffic_selection');
  for (const other of [changed, hunting, { ...same, analysis: { ...same.analysis, target_ip: undefined } }, { ...same, analysis: { ...same.analysis, target_ip: '192.0.2.43' } }]) {
    api.get.mockResolvedValueOnce(other);
    fireEvent.click(button(refresh));
    await screen.findByRole('alert');
    expect(screen.queryByRole('table', { name: counts })).toBeNull();
  }
  api.get.mockResolvedValueOnce(same);
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(screen.queryByRole('alert')).toBeNull();
  api.post.mockResolvedValueOnce(changed);
  fireEvent.click(button(hunt));
  await screen.findByRole('alert');
  expect(screen.queryByRole('link')).toBeNull();
});

const policyCoverage = {
  version: 'service-v1', traced_peer_count: 0, scored_count: 10, eligible_count: 7, selected_count: 4,
  warnings: ['COMMAND_LEGACY_FALLBACK', 'SERVICE_SCOPE_AMBIGUOUS', 'TRACE_TRUNCATED'],
};

it('does not compare a contradictory service summary or imply that the saved job count tracks deletions', async () => {
  api.post.mockResolvedValueOnce(hunting);
  render(view());
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  for (const value of [
    { ...policyCoverage, warnings: ['SERVICE_POLICY_APPLIED', 'SERVICE_SCOPE_FALLBACK', 'TRACE_TRUNCATED'] },
    { ...policyCoverage, extra: true },
  ]) {
    api.get.mockResolvedValueOnce({ ...hunting, c2_policy_coverage: value });
    fireEvent.click(button(refresh));
    await screen.findByRole('table', { name: counts });
    expect(cells(counts, 'Scored IPs')).toEqual(['Unknown', 'Unknown', 'Unknown']);
    expect(cells(counts, 'Eligible')).toEqual(['3', 'Unknown', 'Unknown']);
    expect(screen.getByRole('alert')).toHaveTextContent('Inconsistent saved counts');
    expect(screen.getByText(/saved job counts may not reflect later deletions/i)).toBeVisible();
  }
});

it('uses only published service coverage for scored IPs and carries its limitations next to the counts', async () => {
  api.post.mockImplementationOnce((_path, body) => ({ ...hunting, idempotency_key: body.idempotency_key }));
  render(view());
  fireEvent.click(button(hunt));
  await screen.findByRole('link');
  api.get.mockResolvedValueOnce({ ...hunting, idempotency_key: api.post.mock.calls[0][1].idempotency_key,
    c2_policy_coverage: policyCoverage });
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(cells(counts, 'Scored IPs')).toEqual(['Unknown', '10', 'Unknown']);
  const panel = screen.getByRole('region');
  for (const warning of policyCoverage.warnings) expect(panel.textContent).toContain(warning);
  expect(panel.textContent).toContain('Peer trace truncated');
  expect(panel.textContent).toContain('Service scope ambiguous');
  expect(panel.textContent).toContain('Legacy command fallback');
  for (const invalid of [
    { version: 'other' }, { selected_count: 2 }, { eligible_count: 6 }, { scored_count: 3 },
    { traced_peer_count: 12 }, { warnings: [] }, { warnings: ['unknown warning'] },
  ]) {
    api.get.mockResolvedValueOnce({ ...hunting, c2_policy_coverage: { ...policyCoverage, ...invalid } });
    fireEvent.click(button(refresh));
    await screen.findByRole('table', { name: counts });
    expect(cells(counts, 'Scored IPs')).toEqual(['Unknown', 'Unknown', 'Unknown']);
    expect(screen.getByRole('alert').textContent).toContain('Inconsistent saved counts');
    expect(panel.textContent).not.toContain('unknown warning');
  }
});

it('keeps both wide tables in keyboard-reachable local scroll areas with full identifiers', async () => {
  const longId = 'x'.repeat(512);
  const longChild = { ...hunting, id: longId };
  api.post.mockResolvedValueOnce(longChild);
  api.get.mockResolvedValueOnce(longChild);
  render(view());
  fireEvent.click(button(hunt));
  expect((await screen.findByRole('link')).textContent).toContain(longId);
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  for (const name of ['Recorded settings', counts]) {
    const group = screen.getByRole('group', { name });
    expect(group.tabIndex).toBe(0);
    expect(within(group).getByRole('table', { name })).toBeTruthy();
  }
});

it('retains reported child warnings even if completion is partial, and signals malformed warning data safely', async () => {
  api.post.mockResolvedValueOnce(child);
  api.get.mockResolvedValueOnce({ ...child, status: 'PARTIALLY_COMPLETED', warnings: ['Some batches missing'] });
  render(view());
  fireEvent.click(button(host));
  await screen.findByRole('link');
  fireEvent.click(button(refresh));
  await screen.findByText(/PARTIALLY_COMPLETED/);
  expect(screen.getByRole('region').textContent).toContain('Some batches missing');
  expect(screen.queryByRole('table', { name: counts })).toBeNull();
  api.get.mockResolvedValueOnce({ ...child, status: 'COMPLETED', warnings: ['Capture cut short', { raw: 'invalid text' }] });
  fireEvent.click(button(refresh));
  await screen.findByRole('table', { name: counts });
  expect(screen.getByRole('region').textContent).toContain('Capture cut short');
  expect(screen.getByRole('region').textContent).not.toContain('invalid text');
  expect(screen.getByRole('alert').textContent).toContain('Some child warnings could not be displayed');
});

it('makes already enabled overrides explicit and still inherits the original policy for host-only requests', async () => {
  const service = { ...source, analysis: hunting.analysis };
  api.post.mockResolvedValueOnce(hunting);
  const { rerender } = render(view(service));
  expect(screen.getByRole('region').textContent).toContain('Both presets match the recorded switches');
  expect(screen.getByRole('region').textContent).toContain('minimum score, weights and cap');
  expect(screen.getByRole('region').textContent).toContain('The cap may omit eligible candidates');
  fireEvent.click(button(host));
  await screen.findByRole('link');
  expect(api.post.mock.calls[0][1]).not.toHaveProperty('c2_policy_version');
  rerender(view({ ...source, analysis: child.analysis }));
  expect(screen.getByRole('region').textContent).toContain('Single-host detection is already on');
  expect(screen.getByRole('region').textContent).not.toContain('Both presets match');
  expect(api.post).toHaveBeenCalledTimes(1);
});
