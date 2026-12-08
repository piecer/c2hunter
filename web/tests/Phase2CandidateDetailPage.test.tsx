import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import CandidateDetail from '../src/CandidateDetail';
import { api } from '../src/api';
import { setAuthentication } from '../src/authentication';

const id = 'direct/part?query#fragment%';
const candidate = { id, job_id: 'source/part?query#fragment%', candidate_ip: '203.0.113.8', score: 80, severity: 'HIGH', evidence: [{ type: 'PERIODIC_BEACON', description: 'Original evidence', metrics: { sample_count: 7 } }] };
const candidateB = { ...candidate, id: 'direct-b', candidate_ip: '203.0.113.9' };
afterEach(() => setAuthentication(null));
function Witness() {
  const location = useLocation();
  return <output aria-label="Page route">{location.pathname}{location.search}</output>;
}
function mount(search = '') {
  localStorage.setItem('c2hunter-token', 'page-token');
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['candidate', id], candidate);
  client.setQueryData(['candidate', candidateB.id], candidateB);
  const get = vi.spyOn(api, 'get').mockImplementation(async path => path.endsWith('/ai-runs') ? { items: [{ id: 'run/part?', status: 'COMPLETED' }] } : { items: [] });
  let resolvePost!: (value: unknown) => void;
  const post = vi.spyOn(api, 'post').mockImplementation(() => new Promise(resolve => { resolvePost = resolve; }));
  const view = render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[`/candidates/${encodeURIComponent(id)}${search}`]}><Routes><Route path="/candidates/:id" element={<CandidateDetail/>}/><Route path="*" element={<p>Destination</p>}/></Routes><Link to="/candidates/direct-b">Visit page B</Link><Witness/></MemoryRouter></QueryClientProvider>);
  return { ...view, client, get, post, settle: async (value: unknown) => { await act(async () => resolvePost(value)); } };
}

it('direct page restores evidence from the URL while deferring AI and flow reads', async () => {
  const { get } = mount('?q=keep&detail=evidence&evidence=0');
  expect(await screen.findByRole('heading', { name: candidate.candidate_ip })).toBeInTheDocument();
  expect(document.querySelector('.evidence.detailed')).toHaveTextContent('Original evidence');
  expect(get).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'AI assessment' }));
  await waitFor(() => expect(get).toHaveBeenCalledWith(`/analysis-jobs/${encodeURIComponent(candidate.job_id)}/ai-runs`));
  await waitFor(() => expect(get).toHaveBeenCalledWith(`/ai-runs/${encodeURIComponent('run/part?')}/assessments`));
  expect(get.mock.calls.some(([path]) => path.includes('/flows?'))).toBe(false);
});

it('direct route-ID owner resets validation drafts between cached candidates', async () => {
  mount('?detail=validation');
  fireEvent.change(await screen.findByLabelText('Verdict note'), { target: { value: 'Draft belongs to A' } });
  fireEvent.click(screen.getByRole('link', { name: 'Visit page B' }));
  await screen.findByRole('heading', { name: candidateB.candidate_ip });
  fireEvent.click(screen.getByRole('button', { name: '판정 및 외부 검증' }));
  expect(screen.getByLabelText('Verdict note')).toHaveValue('');
});

it('direct page retains pending enrichment and completion feedback when its detail is hidden', async () => {
  const fixture = mount('?detail=validation');
  fireEvent.change(await screen.findByLabelText('Verdict note'), { target: { value: 'Keep this admission' } });
  fireEvent.click(screen.getByRole('button', { name: '판정 저장' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  fireEvent.click(screen.getByRole('button', { name: 'Network context' }));
  expect(screen.getByText('Candidate validation operation pending…')).toBeInTheDocument();
  // Updating the source remains the original callback, not a new page/provider.
  fixture.get.mockResolvedValue(candidate);
  await fixture.settle({ id: 'verdict', verdict: 'UNDER_REVIEW' });
  await screen.findByText('Candidate verdict recorded');
  expect(fixture.post).toHaveBeenCalledWith(`/candidates/${encodeURIComponent(id)}/verdicts`, { verdict: 'UNDER_REVIEW', confidence: 'MEDIUM', note: 'Keep this admission' });
  expect(fixture.get).toHaveBeenCalledWith(`/candidates/${encodeURIComponent(id)}`);
});

it('direct evidence replacement terminally retires a pending delete even after cached ABA', async () => {
  const fixture = mount('?detail=operations');
  let resolveDelete!: (value: unknown) => void;
  const remove = vi.spyOn(api, 'delete').mockImplementation(() => new Promise(resolve => { resolveDelete = resolve; }));
  fireEvent.click(await screen.findByRole('button', { name: 'Delete candidate' }));
  fireEvent.click(screen.getByRole('button', { name: 'Delete permanently' }));
  await waitFor(() => expect(remove).toHaveBeenCalledWith(`/candidates/${encodeURIComponent(id)}`));
  await act(async () => { fixture.client.setQueryData(['candidate', id], { ...candidate, evidence: [{ ...candidate.evidence[0], description: 'Replacement evidence' }] }); });
  await act(async () => { fixture.client.setQueryData(['candidate', id], candidate); });
  await act(async () => resolveDelete({}));
  await screen.findByText('Candidate deletion completed for the retired selection.');
  expect(screen.getByLabelText('Page route')).toHaveTextContent(`/candidates/${encodeURIComponent(id)}`);
  expect(remove).toHaveBeenCalledTimes(1);
});

it('direct candidate reanalysis reuses the shared fallback sequence rather than a page-local counter', async () => {
  const fixture = mount('?detail=operations');
  const { idempotencyKey } = await import('../src/idempotencyKey');
  vi.stubGlobal('crypto', {});
  vi.spyOn(Date, 'now').mockReturnValue(12345);
  vi.spyOn(Math, 'random').mockReturnValue(0.5);
  const before = idempotencyKey();
  fireEvent.click(await screen.findByRole('button', { name: 'Reanalyze' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  const body = fixture.post.mock.calls[0][1] as { idempotency_key: string };
  expect(fixture.post.mock.calls[0][0]).toBe(`/analysis-jobs/${encodeURIComponent(candidate.job_id)}/reanalyze`);
  const after = idempotencyKey();
  const sequence = (value: string) => Number(value.split('-')[1]);
  expect(sequence(body.idempotency_key)).toBe(sequence(before) + 1);
  expect(sequence(after)).toBe(sequence(body.idempotency_key) + 1);
  await fixture.settle({ id: 'created' });
});
