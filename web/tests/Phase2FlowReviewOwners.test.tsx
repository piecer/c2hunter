import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode, useLayoutEffect, useRef, useState } from 'react';
import { Link, MemoryRouter, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { FlowReviewPanel, JobFlowReviewPanel } from '../src/FlowReview';
import { useCandidateDetailSelection } from '../src/useCandidateDetailSelection';
import { initializeAccountAuthentication, setAuthentication } from '../src/authentication';
import { api } from '../src/api';

const candidate = { id: 'direct-a', job_id: 'direct-job', candidate_ip: '203.0.113.7', score: 80, severity: 'HIGH', evidence: [] };
const flow = { flow_id: 'flow/part?query#fragment%', job_id: candidate.job_id, timestamp: '2026-11-15T00:00:00Z', source_ip: '10.0.0.7', destination_ip: candidate.candidate_ip, protocol: 'TCP', direction: 'OUTBOUND', has_payload: true, current_label: { verdict: 'C2' } };
const job = { id: candidate.job_id, name: 'Direct job', status: 'COMPLETED', dataset_id: 'direct-dataset', analysis: { module: 'c2' } };
type Kind = 'candidate' | 'job';
afterEach(() => setAuthentication(null));

function CandidateOwner({ visible }: { visible: boolean }) {
  const q = useQuery({ queryKey: ['candidate', candidate.id], queryFn: async () => candidate });
  const focus = useRef<HTMLElement | null>(null);
  const navigation = useCandidateDetailSelection(q.data, false, focus);
  return <FlowReviewPanel candidate={q.data!} navigation={navigation} visible={visible}/>;
}
function FeatureOwner({ kind }: { kind: Kind }) {
  const [visible, setVisible] = useState(true);
  return <><button onClick={() => setVisible(value => !value)}>Toggle presentation</button>{kind === 'candidate' ? <CandidateOwner visible={visible}/> : <JobFlowReviewPanel job={job} visible={visible} onInvestigate={() => {}}/>}</>;
}
function RouteOwner({ kind }: { kind: Kind }) {
  const { id } = useParams();
  return <FeatureOwner key={id} kind={kind}/>;
}
function RouteProbe({ commit }: { commit: () => void }) {
  const location = useLocation();
  useLayoutEffect(() => { if (location.pathname === '/elsewhere') commit(); }, [location.pathname, commit]);
  return <output aria-label="Feature route">{location.pathname}</output>;
}
function callback(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}
function mount(kind: Kind) {
  localStorage.setItem('c2hunter-token', 'feature-token');
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['candidate', candidate.id], candidate);
  const actions: (() => void)[] = [];
  const get = vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path.endsWith('/detection-guidance')) return { conditions: [], adjustments: [], recommendations: [{ kind: 'MINIMUM_SCORE' }], warnings: [], recommended_reanalysis: { minimum_candidate_score: 17 } };
    if (path.endsWith('/payload-preview')) return { payload_ascii: 'direct payload', payload_hex: '00', sample_bytes: 1 };
    return { items: [flow], page: 1, page_size: 50, total: 1 };
  });
  let release!: (value: unknown) => void;
  const post = vi.spyOn(api, 'post').mockImplementation(() => new Promise(resolve => { release = resolve; }));
  const view = render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={['/owners/a']}><Routes><Route path="/owners/:id" element={<RouteOwner kind={kind}/>}/><Route path="*" element={<p>Destination</p>}/></Routes><Link to="/elsewhere">Leave feature</Link><Link to="/owners/a">Return to feature</Link><RouteProbe commit={() => actions.forEach(action => action())}/></MemoryRouter></QueryClientProvider></StrictMode>);
  const open = async () => {
    if (kind === 'candidate') fireEvent.click(await screen.findByRole('button', { name: `Inspect flow ${flow.flow_id}` }));
    await screen.findByRole('button', { name: `Mark C2 ${flow.flow_id}` });
  };
  const settle = async (value: unknown) => {
    await act(async () => release(value));
    await waitFor(() => expect(client.getMutationCache().getAll().every(mutation => mutation.state.status === 'success')).toBe(true));
  };
  return { ...view, client, get, post, actions, open, settle };
}

it.each<Kind>(['candidate', 'job'])('%s feature keeps admitted work mounted when presentation is hidden', async kind => {
  const fixture = mount(kind);
  await fixture.open();
  fireEvent.click(screen.getByRole('button', { name: `탐지 조정 가이드 ${flow.flow_id}` }));
  fireEvent.click(await screen.findByRole('button', { name: '추천 설정으로 재분석' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  fireEvent.click(screen.getByRole('button', { name: 'Toggle presentation' }));
  expect(screen.getByText(/Creating reanalysis/)).toBeInTheDocument();
  await fixture.settle({ id: 'created/part?query#fragment%' });
  expect(screen.getByLabelText('Feature route')).toHaveTextContent(`/analyses/${encodeURIComponent('created/part?query#fragment%')}`);
  expect(fixture.post).toHaveBeenCalledWith('/analysis-jobs/direct-job/reanalyze', { idempotency_key: expect.any(String), minimum_candidate_score: 17 });
});

it.each<Kind>(['candidate', 'job'])('%s feature revokes callbacks during layout cleanup and never revives them on ABA', async kind => {
  const fixture = mount(kind);
  await fixture.open();
  const preview = callback(screen.getByRole('button', { name: `Preview payload ${flow.flow_id}` }));
  const guidance = callback(screen.getByRole('button', { name: `탐지 조정 가이드 ${flow.flow_id}` }));
  fixture.actions.push(preview, guidance);
  const before = fixture.get.mock.calls.length;
  fireEvent.click(screen.getByRole('link', { name: 'Leave feature' }));
  expect(fixture.get).toHaveBeenCalledTimes(before);
  fireEvent.click(screen.getByRole('link', { name: 'Return to feature' }));
  await fixture.open();
  const after = fixture.get.mock.calls.length;
  await act(async () => { preview(); guidance(); });
  expect(fixture.get).toHaveBeenCalledTimes(after);
  fireEvent.click(screen.getByRole('button', { name: `Preview payload ${flow.flow_id}` }));
  await screen.findByText('direct payload');
  expect(fixture.get).toHaveBeenLastCalledWith(`/analysis-jobs/direct-job/flows/${encodeURIComponent(flow.flow_id)}/payload-preview`);
});

it.each<Kind>(['candidate', 'job'])('%s feature lets a retired C2 write settle but admits no automatic guidance read or route', async kind => {
  const fixture = mount(kind);
  await fixture.open();
  fireEvent.click(screen.getByRole('button', { name: `Mark C2 ${flow.flow_id}` }));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'Admitted before retirement' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  fireEvent.click(screen.getByRole('link', { name: 'Leave feature' }));
  await fixture.settle({ label: { verdict: 'C2' } });
  expect(fixture.get.mock.calls.some(([path]) => path.endsWith('/detection-guidance'))).toBe(false);
  expect(screen.getByLabelText('Feature route')).toHaveTextContent('/elsewhere');
  expect(fixture.post).toHaveBeenCalledTimes(1);
});

it.each(['unmount', 'other-user'] as const)('named-session job filtered export keeps applied filters and cannot cancel/download after %s', async retirement => {
  setAuthentication(null);
  let username = 'alice';
  const requests: { path: string; method: string; body: unknown }[] = [];
  let release!: (value: Response) => void;
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input); const method = init?.method ?? 'GET';
    requests.push({ path, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (path.endsWith('/csrf')) return Response.json({ csrf_token: 'pre', account_login_enabled: true, setup_required: false, dev_login_enabled: false });
    if (path.endsWith('/me')) return Response.json({ user: { id: username, username, role: 'ANALYST', active: true, must_change_password: false }, csrf_token: 'csrf', session_id: `sid-${username}`, identity_scope: `user:${username}`, audit_available: true, auth_kind: 'session' });
    if (path === '/api/v1/pcap-exports' && method === 'POST') return new Promise<Response>(resolve => { release = resolve; });
    return Response.json({ items: [flow], page: 1, page_size: 50, total: 75 });
  }));
  await initializeAccountAuthentication();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><MemoryRouter><JobFlowReviewPanel job={job} onInvestigate={() => {}}/></MemoryRouter></QueryClientProvider>);
  await screen.findByRole('table', { name: 'Analysis flows' });
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '10.0.0.7' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(requests.some(request => request.path.includes(encodeURIComponent('10.0.0.7')))).toBe(true));
  fireEvent.click(screen.getByRole('button', { name: 'Download filtered capture' }));
  await waitFor(() => expect(release).toBeTypeOf('function'));
  fireEvent.change(screen.getByLabelText('Filter 1 endpoint IP or CIDR'), { target: { value: '10.0.0.99' } });
  expect(requests.filter(request => request.path === '/api/v1/pcap-exports')).toEqual([{ path: '/api/v1/pcap-exports', method: 'POST', body: { job_id: job.id, include_filters: [{ candidate_ip: '10.0.0.7', has_payload: true }], exclude_filters: [] } }]);
  if (retirement === 'unmount') view.unmount();
  else { username = 'bob'; await initializeAccountAuthentication(); }
  await act(async () => release(Response.json({ id: 'named-filter-export', status: 'QUEUED' })));
  expect(requests.filter(request => request.method === 'POST').map(request => request.path)).toEqual(['/api/v1/pcap-exports']);
  expect(requests.some(request => request.path.includes('/named-filter-export'))).toBe(false);
  view.unmount();
  client.clear();
});
