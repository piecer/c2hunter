import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { initializeAccountAuthentication, setAuthentication } from '../src/authentication';
afterEach(() => setAuthentication(null));
import App from '../src/App';
import { api } from '../src/api';

const originalJobId = 'original/full?job#id';
const savedSelection = {
  version: 'reanalysis-traffic-selection-v1', source_job_id: originalJobId, source_dataset_id: 'selection-dataset',
  include_filters: [{ candidate_ip: '10.0.0.7', protocol: 'TCP', port: 443 }], exclude_filters: [{ candidate_ip: '2001:db8::/64' }],
  source_flow_count: 120, selected_flow_count: 75, source_packet_count: 1200, selected_packet_count: 500,
};
function mountSelection(overrides: Record<string, unknown> = {}) {
  localStorage.setItem('c2hunter-token', 'test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const job = { id: 'selection-job', name: 'Selected C2', status: 'COMPLETED', dataset_id: 'selection-dataset', analysis: { module: 'c2' }, ...overrides };
  const get = vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === '/analysis-jobs/selection-job') return job;
    if (path === `/analysis-jobs/${encodeURIComponent(originalJobId)}`) return { ...job, id: originalJobId, name: 'Original C2', traffic_selection: undefined };
    return { items: [], total: 0 };
  });
  const post = vi.spyOn(api, 'post').mockImplementation(() => new Promise(() => {}));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const rendered = render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/selection-job']}><App/></MemoryRouter></QueryClientProvider>);
  return { ...rendered, client, job, get, post };
}

it.each(['ddos_attack', 'network_anomaly'])('keeps traffic-selection controls out of the %s workflow', async module => {
  mountSelection({ analysis: { module } });
  await screen.findByRole('heading', { name: 'Selected C2' });
  fireEvent.click(screen.getByRole('button', { name: module === 'network_anomaly' ? 'Work information' : '작업 상세 / Job details' }));
  expect(screen.queryByRole('button', { name: 'Reanalyze with applied filters' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Reanalyze original traffic' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Add filter' })).not.toBeInTheDocument();
});

it('leaves ordinary weights reanalysis selection omitted on a filtered child', async () => {
  const { post } = mountSelection({ traffic_selection: savedSelection, analysis: { module: 'c2', max_candidates: 37, single_host_detection_enabled: true, detector_weights: { periodic_beacon: 1.7 } } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  const body = post.mock.calls[0][1] as Record<string, unknown>;
  expect(Object.keys(body).sort()).toEqual(['detector_weights', 'idempotency_key', 'max_candidates', 'single_host_detection_enabled', 'target_ip']);
  expect(body).toMatchObject({ idempotency_key: expect.any(String), detector_weights: { periodic_beacon: 1.7 }, max_candidates: 37, single_host_detection_enabled: true, target_ip: null });
  expect(body).not.toHaveProperty('traffic_selection');
});

it('serializes the existing advanced endpoint builder without adding a one-way predicate', async () => {
  const { post } = mountSelection();
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  fireEvent.click(screen.getByLabelText('Filter 1 payload only'));
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '2001:db8::7' } });
  fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'UDP' } });
  fireEvent.change(screen.getByLabelText('Filter 1 external service port'), { target: { value: '0' } });
  fireEvent.change(screen.getByLabelText('Filter 1 source port'), { target: { value: '51000' } });
  fireEvent.change(screen.getByLabelText('Filter 1 destination port'), { target: { value: '443' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).toEqual({ idempotency_key: expect.any(String), traffic_selection: { include_filters: [{ candidate_ip: '2001:db8::7', protocol: 'UDP', port: 0, source_port: 51000, destination_port: 443 }], exclude_filters: [] } });
});

it('reanalyzes the applied C2 filter conditions, not the unsaved draft or the current 50-row page', async () => {
  localStorage.setItem('c2hunter-token', 'test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const job = {
    id: 'selection-job', name: 'C2 traffic selection', status: 'COMPLETED', dataset_id: 'selection-dataset',
    analysis: { module: 'c2', max_candidates: 37, single_host_detection_enabled: false, detector_weights: { periodic_beacon: 1.7 } },
    flow_count: 120, packet_count: 1200,
  };
  const get = vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === '/analysis-jobs/selection-job') return job;
    if (path.includes('/candidates?')) return { items: [], total: 0 };
    if (path.includes('/flows?')) {
      const parameters = new URLSearchParams(path.split('?')[1]);
      const page = Number(parameters.get('page'));
      return {
        items: Array.from({ length: page === 1 ? 50 : 25 }, (_, index) => ({
          flow_id: `flow-${(page - 1) * 50 + index}`, job_id: job.id, timestamp: '2026-01-01T00:00:00Z',
          source_ip: '10.0.0.7', destination_ip: '203.0.113.7', source_port: 51000, destination_port: 443,
          protocol: 'TCP', direction: 'OUTBOUND', has_payload: true,
        })),
        page, page_size: 50, total: 75,
      };
    }
    return { items: [] };
  });
  // Leave admission pending so this assertion cannot be masked by navigation.
  const post = vi.spyOn(api, 'post').mockImplementation(() => new Promise(() => {}));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/selection-job']}><App/></MemoryRouter></QueryClientProvider>);

  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  await screen.findByRole('table', { name: 'Analysis flows' });
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '10.0.0.7' } });
  fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'TCP' } });
  fireEvent.change(screen.getByLabelText('Filter 1 external service port'), { target: { value: '443' } });
  fireEvent.click(screen.getByRole('button', { name: 'Add filter out' }));
  fireEvent.change(screen.getByLabelText('Filter out 1 endpoint IP or CIDR'), { target: { value: '2001:db8::/64' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(get.mock.calls.some(([path]) => path.includes('include_filter=') && path.includes('10.0.0.7'))).toBe(true));
  fireEvent.click(screen.getByRole('button', { name: 'Next flows' }));
  await screen.findByText('Flows 51–75 of 75');
  // This newer draft has not been applied and must never enter detector input.
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '10.0.0.99' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));

  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0]).toEqual(['/analysis-jobs/selection-job/reanalyze', {
    idempotency_key: expect.any(String),
    traffic_selection: {
      include_filters: [{ candidate_ip: '10.0.0.7', protocol: 'TCP', port: 443, has_payload: true }],
      exclude_filters: [{ candidate_ip: '2001:db8::/64' }],
    },
  }]);
  // No page, flow IDs, weights, cap or single-host override: backend inherits options.
  expect(get.mock.calls.filter(([path]) => path.includes('/flows?')).map(([path]) => new URLSearchParams(path.split('?')[1]).get('page_size'))).toEqual(['50', '50', '50']);
});

it('shows selected versus original scope in results and work without pretending child flow review previews the original', async () => {
  const { get } = mountSelection({ traffic_selection: savedSelection, warnings: ['Original capture limited to 1200 packets'], capture: { max_packets: 1200, bpf_filter: 'tcp' }, source: { captured_packet_count: 1500, parsed_packet_count: 1200, skipped_packet_count: 300 } });
  const scope = await screen.findByRole('region', { name: 'Reanalysis traffic scope' });
  expect(within(scope).getByText('75 / 120 flows · 500 / 1200 packets (selected / original)')).toBeVisible();
  expect(within(scope).getByText(/10\.0\.0\.7/)).toBeVisible();
  expect(within(scope).getByText(/2001:db8::\/64/)).toBeVisible();
  expect(within(scope).getByRole('link', { name: `Original traffic source: ${originalJobId}` })).toHaveAttribute('href', `/analyses/${encodeURIComponent(originalJobId)}`);
  expect(screen.getByText('Original capture limited to 1200 packets')).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  const workScope = screen.getByRole('region', { name: 'Work traffic scope' });
  expect(within(workScope).getByText('75 / 120 flows · 500 / 1200 packets (selected / original)')).toBeVisible();
  expect(screen.getByText(/This table reviews only this child’s selected traffic; it does not preview the full original source/)).toBeVisible();
  expect(screen.getByText(/New criteria replace the selection against the original retained source/)).toBeVisible();
  expect(screen.getByRole('link', { name: 'Review original traffic to choose replacement criteria' })).toHaveAttribute('href', `/analyses/${encodeURIComponent(originalJobId)}`);
  expect(get.mock.calls.filter(([path]) => path.includes('/flows?')).every(([path]) => path.startsWith('/analysis-jobs/selection-job/flows?'))).toBe(true);
  expect(screen.getByText('1,500')).toBeVisible();
  fireEvent.change(screen.getByLabelText('Report language'), { target: { value: 'ko' } });
  expect(screen.getByRole('region', { name: '재분석 트래픽 범위' })).toHaveTextContent('선택 / 원본');
  expect(screen.getByRole('region', { name: '작업 트래픽 범위' })).toHaveTextContent('75 / 120');
});

it('restores original retained traffic explicitly while table Reset alone never requests reanalysis', async () => {
  const { post } = mountSelection({ traffic_selection: savedSelection, analysis: { module: 'c2', max_candidates: 37, single_host_detection_enabled: true, detector_weights: { periodic_beacon: 1.7 } } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
  expect(post).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText('Report language'), { target: { value: 'ko' } });
  fireEvent.click(screen.getByRole('button', { name: '원본 전체로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0]).toEqual(['/analysis-jobs/selection-job/reanalyze', {
    idempotency_key: expect.any(String), traffic_selection: { include_filters: [], exclude_filters: [] },
  }]);
});

it.each(['ANALYZING', 'FAILED', 'CANCELLED', undefined])('does not offer traffic reanalysis for an unavailable or non-final source (%s)', async status => {
  const { post } = mountSelection({ status });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  expect(screen.queryByRole('button', { name: 'Reanalyze with applied filters' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Reanalyze original traffic' })).not.toBeInTheDocument();
  expect(post).not.toHaveBeenCalled();
});

it('limits traffic reanalysis to analyst authority while keeping selected scope readable to viewers', async () => {
  setAuthentication('test');
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => Response.json(String(input).endsWith('/csrf')
    ? { setup_required: false, account_login_enabled: false, dev_login_enabled: true }
    : { auth_kind: 'bearer', user: null, session_id: null, csrf_token: null, principal: { subject: 'viewer', role: 'VIEWER' }, identity_scope: 'legacy:viewer', audit_available: true })));
  await initializeAccountAuthentication();
  mountSelection({ traffic_selection: savedSelection });
  expect(await screen.findByRole('region', { name: 'Reanalysis traffic scope' })).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  expect(screen.queryByRole('button', { name: 'Reanalyze with applied filters' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Reanalyze original traffic' })).not.toBeInTheDocument();
});

it('opens the exact original source for a real full-source flow review and submits replacement criteria on that source', async () => {
  const { get, post } = mountSelection({ traffic_selection: savedSelection });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  fireEvent.click(screen.getByRole('link', { name: 'Review original traffic to choose replacement criteria' }));
  await screen.findByRole('heading', { name: 'Original C2' });
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  await waitFor(() => expect(get.mock.calls.some(([path]) => path.startsWith(`/analysis-jobs/${encodeURIComponent(originalJobId)}/flows?`))).toBe(true));
  expect(screen.queryByText(/This table reviews only this child’s selected traffic/)).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '192.0.2.0/24' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0]).toEqual([`/analysis-jobs/${encodeURIComponent(originalJobId)}/reanalyze`, { idempotency_key: expect.any(String), traffic_selection: { include_filters: [{ candidate_ip: '192.0.2.0/24', has_payload: true }], exclude_filters: [] } }]);
});

it.each(['COMPLETED', 'PARTIALLY_COMPLETED'])('explains full-condition and single-host scope without enabling single-host detection (%s)', async status => {
  const { post } = mountSelection({ status, analysis: { module: 'c2', single_host_detection_enabled: false } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  expect(screen.getByText(/Uses the last applied conditions across retained source traffic, not this 50-row page/)).toBeVisible();
  expect(screen.getByText(/Endpoint IP\/CIDR matches either endpoint in both directions/)).toBeVisible();
  expect(screen.getByText(/Narrowing to one host does not enable single-host detection/)).toBeVisible();
  fireEvent.change(screen.getByLabelText('Report language'), { target: { value: 'ko' } });
  expect(screen.getByText(/단일 호스트 탐지가 자동으로 활성화되지 않습니다/)).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '적용한 필터로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).not.toHaveProperty('single_host_detection_enabled');
});

it('retires pending filter intent irreversibly on draft A→B→A and retains its created-child feedback without navigation', async () => {
  const { post, get } = mountSelection();
  let resolve!: (created: { id: string }) => void;
  post.mockImplementation(() => new Promise(done => { resolve = done; }));
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '10.0.0.99' } });
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  expect(screen.getByText('Creating traffic reanalysis…')).toBeVisible();
  await act(async () => resolve({ id: 'retired/child#1' }));
  expect(await screen.findByRole('link', { name: 'View created reanalysis: retired/child#1' })).toHaveAttribute('href', '/analyses/retired%2Fchild%231');
  expect(get.mock.calls.some(([path]) => path === '/analysis-jobs/retired%2Fchild%231')).toBe(false);
  expect(screen.getByRole('heading', { name: 'Selected C2' })).toBeVisible();
});

it.each([
  null,
  { ...savedSelection, version: 'future-selection-v2' },
  { ...savedSelection, source_dataset_id: 'foreign-dataset' },
  { ...savedSelection, selected_flow_count: 121 },
  { ...savedSelection, selected_packet_count: '500' },
  { ...savedSelection, include_filters: [null] },
  { ...savedSelection, include_filters: [{ candidate_ip: '10.0.0.7', protocol: null }] },
  { ...savedSelection, source_job_id: '' },
  { ...savedSelection, surprise: true },
])('fails closed on malformed present selection metadata without claiming full traffic or offering source-dependent actions (%j)', async traffic_selection => {
  mountSelection({ traffic_selection });
  expect(await screen.findByRole('alert', { name: 'Traffic selection unavailable' })).toHaveTextContent('Saved traffic selection could not be verified');
  expect(screen.queryByRole('link', { name: /Original traffic source/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  expect(screen.queryByRole('button', { name: 'Reanalyze with applied filters' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Reanalyze original traffic' })).not.toBeInTheDocument();
});
