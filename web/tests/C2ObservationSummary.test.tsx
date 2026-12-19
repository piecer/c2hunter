import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';

const observed = {
  version: 'c2-observation-v1', rows: 3, legacy: 0, packet: 0, aggregate: 3,
  complete: 3, sampled: 0, unsupported: 0, limited: 0,
  payload_packets: 5, retained_packets: 5, bursts: 4, headers: 2, incomplete: 1, opaque: 0,
  dns_queries: 1, dns_responses: 0, http_requests: 0, http_responses: 0, tls_clients: 1, tls_servers: 0,
};
const noPayload = {
  ...observed, aggregate: 0, packet: 3, payload_packets: 0, retained_packets: 0, bursts: 0,
  headers: 0, incomplete: 0, dns_queries: 0, tls_clients: 0,
};
const job = {
  id: 'selected', name: 'Selected run', status: 'COMPLETED', analysis: { module: 'c2', target_ip: '192.0.2.1' },
  packet_count: 9, flow_count: 3, warnings: ['Capture loss reported'],
};
const detail = '/api/v1/analysis-jobs/selected';
const candidates = `${detail}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;

function mount(fields: Record<string, unknown>) {
  localStorage.setItem('c2hunter-token', 'test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const user = userEvent.setup();
  const fetcher = vi.fn(async (path: string) => {
    if (path === detail) return Response.json({ ...job, ...fields });
    if (path === candidates) return Response.json({ items: [{ id: 'one', candidate_ip: '192.0.2.1', score: 60, severity: 'MEDIUM' }], total: 1, page: 1, page_size: 25 });
    if (path.startsWith('/api/v1/analysis-jobs?')) return Response.json({
      items: [{ ...job, ...fields }, { ...job, id: 'legacy', name: 'Older run' }], total: 2, page: 1, page_size: 50,
    });
    if (path === '/api/v1/analysis-jobs/legacy') return Response.json({ ...job, id: 'legacy', name: 'Older run' });
    if (path.startsWith('/api/v1/analysis-jobs/legacy/candidates?')) return Response.json({ items: [], total: 0 });
    throw new Error('Unexpected request');
  });
  vi.stubGlobal('fetch', fetcher);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/selected']}><App/></MemoryRouter></QueryClientProvider>);
  return { user, client, paths: () => fetcher.mock.calls.map(([path]) => path) };
}

it('opens and closes the selected dataset evidence locally without changing the target or candidate result', async () => {
  const { user, paths } = mount({ c2_observations: observed });
  await screen.findByRole('link', { name: '192.0.2.1' });
  const panel = screen.getByRole('region', { name: 'Dataset observations' });
  const toggle = within(panel).getByText('Dataset observations');
  expect(panel).toHaveTextContent('Payload counts known for 3 of 3 rows');
  expect(panel).not.toHaveTextContent('Retained in bursts');
  await user.click(toggle);
  await waitFor(() => expect(panel).toHaveTextContent('Known payload packets: 5 · Retained in bursts: 5 · Bursts: 4'));
  expect(panel).toHaveTextContent('Packet rows: 0 · Aggregate rows: 3');
  expect(panel).toHaveTextContent('All dataset rows, not just the target IP or a candidate. These counts do not affect scores.');
  expect(screen.getByText('Capture loss reported')).toBeVisible();
  expect(screen.getByRole('table', { name: 'Analysis candidates' })).toHaveTextContent('60');
  await user.click(toggle);
  await waitFor(() => expect(panel).not.toHaveTextContent('Retained in bursts'));
  expect(paths()).toEqual([detail, candidates]);
});

it('shows exact observed counts without using an oversized parent as a measured unit', async () => {
  const { user } = mount({ c2_observations: observed, packet_count: 2 ** 53 });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Known payload packets: 5 · Retained in bursts: 5 · Bursts: 4'));
  expect(panel).not.toHaveTextContent((2 ** 53).toLocaleString());
});

it.each([
  { c2_observations: null },
  { c2_observations: { ...noPayload, legacy: 1, aggregate: 2, packet: 0, complete: 2 }, packet_count: 2 },
  { c2_observations: { ...observed, raw: 'DO-NOT-REFLECT' } },
  { c2_observations: { ...observed, headers: 0 } },
  { c2_observations: observed, flow_count: 2 },
  { c2_observations: observed, packet_count: 4 },
])('warns on invalid observations without reflecting values or disabling candidate review: case %#', async fields => {
  const { user, paths } = mount(fields);
  await screen.findByRole('link', { name: '192.0.2.1' });
  expect(screen.getByText('Dataset observations could not be verified. Payload counts are unknown.')).toHaveAttribute('role', 'alert');
  expect(document.body).not.toHaveTextContent(/DO-NOT-REFLECT|Known payload packets/);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(screen.getByText('데이터셋 관측 정보를 검증할 수 없습니다. 페이로드 수를 알 수 없습니다.')).toBeVisible();
  await user.click(screen.getByRole('button', { name: '후보 검토로 이동' }));
  expect(screen.getByRole('heading', { name: '탐지 후보' })).toHaveFocus();
  expect(paths()).toEqual([detail, candidates]);
});

it('keeps coverage warnings visible when collapsed and translates the open first-payload breakdown in place', async () => {
  const mixed = {
    ...observed, rows: 28, legacy: 2, aggregate: 26, complete: 23, sampled: 1, unsupported: 1, limited: 1,
    payload_packets: 29, retained_packets: 27, bursts: 24, headers: 21, incomplete: 1, opaque: 2,
    dns_queries: 1, dns_responses: 2, http_requests: 3, http_responses: 4, tls_clients: 5, tls_servers: 6,
  };
  const { user, paths } = mount({ c2_observations: mixed, flow_count: 28, packet_count: 40 });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent('Payload counts known for 24 of 28 rows');
  expect(within(panel).getByText(/Dataset payload total unknown/)).toBeVisible();
  expect(panel).toHaveTextContent('Missing observations: 2 · Unsupported rows: 1 · Budget-limited rows: 1');
  expect(within(panel).getByText('Sampled rows: 1. Burst timing is incomplete.')).toBeVisible();
  expect(panel).not.toHaveTextContent('DNS queries');
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Rows with complete burst data: 23'));
  expect(panel).toHaveTextContent('Known payload packets: 29 · Retained in bursts: 27 · Bursts: 24');
  expect(panel).toHaveTextContent('First-payload header samples: 21 · Incomplete: 1 · Opaque: 2');
  expect(panel).toHaveTextContent('DNS queries: 1 · DNS responses: 2');
  expect(panel).toHaveTextContent('HTTP requests: 3 · HTTP responses: 4');
  expect(panel).toHaveTextContent('TLS ClientHello: 5 · TLS ServerHello: 6');
  expect(panel).toHaveTextContent(/first payload packet per row.*not full messages or sessions/i);
  expect(panel).toHaveTextContent(/include retransmissions/i);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(screen.getByRole('region', { name: '데이터셋 관측 정보' })).toBe(panel);
  expect(panel).toHaveTextContent('전체 28행 중 24행의 페이로드 수 확인');
  expect(panel).toHaveTextContent('관측 정보 누락: 2행 · 미지원: 1행 · 관측 한도 도달: 1행');
  expect(panel).toHaveTextContent('일부만 보존한 행: 1. 버스트 시각 정보가 불완전합니다.');
  expect(panel).toHaveTextContent('확인된 페이로드 패킷: 29 · 버스트에 보존된 패킷: 27 · 버스트: 24');
  expect(panel).toHaveTextContent('첫 페이로드 헤더 표본: 21 · 불완전: 1 · 식별 불가: 2');
  expect(panel).toHaveTextContent('DNS 질의: 1 · DNS 응답: 2');
  expect(panel).toHaveTextContent('HTTP 요청: 3 · HTTP 응답: 4');
  expect(panel).toHaveTextContent(/데이터셋 전체 행.*점수에 영향을 주지 않습니다/);
  expect(panel).not.toHaveTextContent(/Dataset observations|Budget|Unknown|First-payload/);
  expect(paths()).toEqual([detail, candidates]);
});

it('distinguishes missing, budget-limited and unsupported rows even when no payload counts are known', async () => {
  const { user } = mount({ c2_observations: { ...noPayload, legacy: 1, packet: 2, complete: 0, unsupported: 1, limited: 1 } });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent('Payload counts unknown for all 3 rows');
  expect(panel).toHaveTextContent('Missing observations: 1 · Unsupported rows: 1 · Budget-limited rows: 1');
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Packet rows: 2 · Aggregate rows: 0'));
  expect(panel).not.toHaveTextContent(/payload packets: 0|Bursts: 0|header samples: 0|DNS queries: 0/i);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Report language' }), 'ko');
  expect(panel).toHaveTextContent('전체 3행의 페이로드 수를 알 수 없음');
  expect(panel).not.toHaveTextContent('페이로드 패킷: 0');
});

it('labels a lone budget marker as unknown, not an observed zero', async () => {
  const { user } = mount({ flow_count: 1, packet_count: 1, c2_observations: {
    ...noPayload, rows: 1, packet: 1, complete: 0, limited: 1,
  } });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent('Payload count unknown for the only row');
  expect(within(panel).getByText('Budget-limited rows: 1')).toBeVisible();
  expect(panel).not.toHaveTextContent(/Missing|Unsupported/);
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Packet rows: 1'));
  expect(panel).not.toHaveTextContent('payload packets: 0');
});

it('keeps a full observation budget with additional missing rows compact before and after expansion', async () => {
  const { user } = mount({ flow_count: 5000, packet_count: 5000, c2_observations: {
    ...noPayload, rows: 5000, legacy: 904, packet: 4096, complete: 4095, limited: 1,
    payload_packets: 4095, retained_packets: 4095, bursts: 4095, headers: 4095, dns_queries: 4095,
  } });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent('Payload counts known for 4095 of 5000 rows');
  expect(panel).toHaveTextContent('Missing observations: 904 · Budget-limited rows: 1');
  expect(panel.querySelector('details')?.children).toHaveLength(1);
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('DNS queries: 4095'));
  expect(panel.querySelectorAll('*').length).toBeLessThan(20);
});

it.each([0, 1])('preserves observed zero for the known subset with %i missing rows', async missing => {
  const { user } = mount({ c2_observations: { ...noPayload, legacy: missing, packet: 3 - missing, complete: 3 - missing } });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent(`Payload counts known for ${3 - missing} of 3 rows`);
  if (missing) expect(panel).toHaveTextContent('Dataset payload total unknown · Missing observations: 1');
  else expect(panel).not.toHaveTextContent(/unknown|Missing|Unsupported|Budget-limited|Sampled/);
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Known payload packets: 0 · Retained in bursts: 0 · Bursts: 0'));
  expect(panel).not.toHaveTextContent('First-payload header samples');
});

it('retires open details in history and shows nothing for an absent field on the next job', async () => {
  const { user } = mount({ c2_observations: observed });
  await user.click(await screen.findByText('Dataset observations'));
  await screen.findByText(/Known payload packets: 5/);
  await user.click(screen.getByRole('link', { name: 'Back to analysis history' }));
  const history = await screen.findByRole('table', { name: 'Analysis history' });
  expect(history).toHaveTextContent('Selected run');
  expect(document.body).not.toHaveTextContent(/Dataset observations|Known payload packets/);
  await user.click(within(history).getByRole('link', { name: 'Older run' }));
  await screen.findByRole('heading', { name: 'Older run' });
  expect(document.body).not.toHaveTextContent(/Dataset observations|Known payload packets/);
  expect(screen.getByText('Capture loss reported')).toBeVisible();
});

it('retires expanded evidence on an invalid refresh and admits a fresh collapsed snapshot on recovery', async () => {
  const fields: Record<string, unknown> = { c2_observations: observed };
  const { user, client } = mount(fields);
  const refresh = async (value: unknown) => {
    fields.c2_observations = value;
    await act(async () => { await client.refetchQueries({ queryKey: ['job', job.id], exact: true }); });
  };
  await user.click(await screen.findByText('Dataset observations'));
  await screen.findByText(/Known payload packets: 5/);
  await refresh(null);
  await screen.findByText(/Dataset observations could not be verified/);
  expect(document.body).not.toHaveTextContent('Known payload packets');
  await refresh(noPayload);
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).not.toHaveTextContent('Known payload packets');
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Known payload packets: 0'));
});

it('retains known packet counts when the sampled burst prefix is empty', async () => {
  const { user } = mount({ c2_observations: {
    ...noPayload, aggregate: 3, packet: 0, sampled: 1, complete: 2, payload_packets: 3, opaque: 1,
  } });
  const panel = await screen.findByRole('region', { name: 'Dataset observations' });
  expect(panel).toHaveTextContent('Sampled rows: 1. Burst timing is incomplete.');
  expect(panel).not.toHaveTextContent('total unknown');
  await user.click(within(panel).getByText('Dataset observations'));
  await waitFor(() => expect(panel).toHaveTextContent('Known payload packets: 3 · Retained in bursts: 0 · Bursts: 0'));
  expect(panel).toHaveTextContent('First-payload header samples: 0 · Incomplete: 0 · Opaque: 1');
  expect(panel).not.toHaveTextContent('DNS queries');
});

it.each([
  { id: 'different' }, { status: 'ANALYZING' }, { status: 'PARTIALLY_COMPLETED' }, { status: 'FAILED' },
  { analysis: { module: 'ddos_attack' } }, { analysis: { module: 'network_anomaly' } },
])('ignores evidence outside the selected completed C2 result: case %#', async override => {
  mount({ ...override, c2_observations: observed });
  await screen.findByRole('heading', { name: job.name });
  expect(document.body).not.toHaveTextContent(/Dataset observations|Payload counts/);
});
