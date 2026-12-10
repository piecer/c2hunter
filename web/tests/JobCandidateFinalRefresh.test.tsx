import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { api } from '../src/api';

const id = 'final-refresh';
const root = `/analysis-jobs/${id}`;
const candidate = { id: 'retained-candidate', job_id: id, candidate_ip: '203.0.113.8', score: 80, severity: 'HIGH', evidence: [] };
const job = { id, name: 'Terminal candidate refresh', dataset_id: 'retained', analysis: { module: 'c2', target_ip: '10.0.0.8' } };
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}
function mount(page = 1) {
  localStorage.setItem('c2hunter-token', 'final-refresh-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  // Match deployed read freshness: terminal publication must not rely on staleTime.
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: 10_000, retry: 1, refetchOnWindowFocus: false } } });
  const view = render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={[`/analyses/${id}?candidate_page=${page}`]}><App/></MemoryRouter></QueryClientProvider></StrictMode>);
  return { ...view, client };
}

it.each([{ late: false, page: 1 }, { late: true, page: 1 }, { late: true, page: 2 }])('refreshes terminal list and opened AI membership, preserving page $page and fencing late preterminal empty=$late', async ({ late, page }) => {
  let status = 'ANALYZING';
  const empty = { items: [], total: 0, page, page_size: 25 };
  const oldList = deferred<typeof empty>();
  const oldKnown = deferred<typeof empty>();
  const finalList = deferred<{ items: typeof candidate[]; total: number; page: number; page_size: number }>();
  const finalKnown = deferred<{ items: typeof candidate[]; total: number }>();
  const listPath = `${root}/candidates?page=${page}&page_size=25&minimum_score=0&sort=-score`;
  const knownPath = `${root}/candidates?page_size=200`;
  const total = (page - 1) * 25 + 1;
  const get = vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === root) return { ...job, status, ...(status === 'COMPLETED' ? { candidate_selection: { selected_count: total, eligible_count: total, omitted_count: 0, limit: 100, truncated: false } } : {}) };
    if (path === listPath) return status === 'ANALYZING' ? oldList.promise : finalList.promise;
    if (path === knownPath) return status === 'ANALYZING' ? oldKnown.promise : finalKnown.promise;
    return { items: [], total: 0 };
  });
  const { client, unmount } = mount(page);
  await screen.findByRole('heading', { name: job.name });
  await waitFor(() => expect(get).toHaveBeenCalledWith(listPath));
  fireEvent.click(screen.getByRole('button', { name: 'AI investigation' }));
  await waitFor(() => expect(get).toHaveBeenCalledWith(knownPath));
  if (!late) await act(async () => { oldList.resolve(empty); oldKnown.resolve(empty); });
  status = 'COMPLETED';
  // A real parent query read publishes terminal status; no remount/reload.
  await act(async () => { await client.refetchQueries({ queryKey: ['job', id], exact: true }); });
  await waitFor(() => expect(get.mock.calls.filter(([path]) => path === listPath)).toHaveLength(2));
  await waitFor(() => expect(get.mock.calls.filter(([path]) => path === knownPath)).toHaveLength(2));
  expect(screen.queryByRole('heading', { name: '0 retained candidates · Not a safety verdict' })).not.toBeInTheDocument();
  expect(screen.queryByText(/The target may match no retained traffic/)).not.toBeInTheDocument();
  await act(async () => { finalList.resolve({ items: [candidate], total, page, page_size: 25 }); finalKnown.resolve({ items: [candidate], total }); });
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  await screen.findByRole('heading', { name: `${total} detected candidates · Review required` });
  expect(screen.getByRole('link', { name: candidate.candidate_ip })).toBeVisible();
  if (late) await act(async () => { oldList.resolve(empty); oldKnown.resolve(empty); });
  expect(screen.getByRole('heading', { name: `${total} detected candidates · Review required` })).toBeVisible();
  const activeKnown = client.getQueryCache().findAll({ queryKey: ['job-ai-known-candidates', id], type: 'active' });
  expect(activeKnown).toHaveLength(1);
  expect(activeKnown[0].state.data).toMatchObject({ items: [candidate] });
  // Existing prefix invalidation still reaches the current lifecycle/page key.
  await act(async () => { await client.invalidateQueries({ queryKey: ['job-candidates', id] }); });
  expect(get.mock.calls.filter(([path]) => path === listPath)).toHaveLength(3);
  expect(get.mock.calls.filter(([path]) => path.startsWith(`${root}/candidates?page=`)).every(([path]) => path === listPath)).toBe(true);
  unmount(); client.clear();
});

it('actual job polling refreshes a settled empty candidate list at completion and then stops terminal polling', async () => {
  let complete = false;
  const listPath = `${root}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const get = vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === root) return { ...job, status: complete ? 'COMPLETED' : 'ANALYZING' };
    if (path === listPath) {
      const items = complete ? [candidate] : [];
      // Distinct completion times keep the parent and child poll clocks apart.
      await new Promise(resolve => setTimeout(resolve, 80));
      return { items, total: items.length, page: 1, page_size: 25 };
    }
    return { items: [], total: 0 };
  });
  const { client, unmount } = mount();
  await waitFor(() => expect(client.getQueryCache().findAll({ queryKey: ['job-candidates', id], type: 'active' })[0]?.state.data).toMatchObject({ total: 0 }));
  complete = true;
  await screen.findByRole('heading', { name: '1 detected candidates · Review required' }, { timeout: 4500 });
  expect(screen.getByRole('link', { name: candidate.candidate_ip })).toBeVisible();
  const calls = get.mock.calls.length;
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 3200)); });
  expect(get.mock.calls).toHaveLength(calls);
  unmount(); client.clear();
}, 10000);
