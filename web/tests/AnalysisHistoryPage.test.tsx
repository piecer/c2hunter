import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import AnalysisHistory from '../src/AnalysisHistory';

const job = { id: 'history ?#%/opaque', name: 'Stored investigation', status: 'COMPLETED' };
const clients: QueryClient[] = [];
afterEach(() => { clients.forEach(client => client.clear()); clients.length = 0; });

function Navigation() {
  const location = useLocation();
  const navigate = useNavigate();
  return <><output aria-label="Location">{location.pathname}{location.search}</output><button onClick={() => navigate(-1)}>Browser Back</button><button onClick={() => navigate(1)}>Browser Forward</button></>;
}

function mount(route = '/analyses', handler: (url: URL, init?: RequestInit) => Promise<Response> = async () => listing()) {
  localStorage.setItem('c2hunter-token', 'history-page-test');
  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => handler(new URL(String(input), 'http://localhost'), init));
  vi.stubGlobal('fetch', fetcher);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  clients.push(client);
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[route]}><Navigation/><Routes>
    <Route path="*" element={<AnalysisHistory/>}/>
    <Route path="/analyses/:id" element={<h1>Isolated detail</h1>}/>
  </Routes></MemoryRouter></QueryClientProvider>);
  return { fetcher, client };
}

function listing(rows: unknown[] = [job], page = 1, total = rows.length) {
  return Response.json({ items: rows, page, page_size: 50, total });
}

function deferredResponse() {
  let release!: (response: Response) => void;
  const promise = new Promise<Response>(resolve => { release = resolve; });
  return { promise, release };
}

it('mounts using the caller query client and existing transport, loading then rendering the default page', async () => {
  const pending = deferredResponse();
  const { fetcher, client } = mount('/analyses', async () => pending.promise);
  expect(screen.getByRole('status', { name: '' })).toHaveTextContent('데이터를 불러오는 중입니다');
  pending.release(listing());
  expect(await screen.findByRole('link', { name: job.name })).toHaveAttribute('href', `/analyses/${encodeURIComponent(job.id)}`);
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls[0][0]).toBe('/api/v1/analysis-jobs?page=1&page_size=50&sort=-created_at&view=history');
  expect(client.getQueryCache().getAll().map(query => query.queryKey)).toEqual([['analysis-history', '']]);
  expect(screen.getByRole('heading', { name: 'Analysis history' })).toHaveAttribute('id', 'history-list-heading');
});

it('keeps drafts local and applies only whitelisted filters while preserving literal URLs until an explicit change', async () => {
  const route = '/analyses?page=3&search=beacon%20case&status=COMPLETED&source_type=PCAP_UPLOAD&sort=name&return_to=ignored';
  const { fetcher, client } = mount(route, async url => listing([job], Number(url.searchParams.get('page')), 151));
  await screen.findByRole('link', { name: job.name });
  expect(screen.getByLabelText('Location').textContent).toBe(route);
  expect(Object.fromEntries(new URL(String(fetcher.mock.calls[0][0]), 'http://localhost').searchParams)).toEqual({ page: '3', page_size: '50', sort: 'name', view: 'history', search: 'beacon case', status: 'COMPLETED', source_type: 'PCAP_UPLOAD' });
  expect(client.getQueryCache().getAll()[0].queryKey).toEqual(['analysis-history', 'page=3&search=beacon+case&status=COMPLETED&source_type=PCAP_UPLOAD&sort=name']);
  expect(screen.getByText('Analyses 101–150 of 151')).toBeVisible();
  await userEvent.clear(screen.getByLabelText('Search'));
  await userEvent.type(screen.getByLabelText('Search'), '  next draft  ');
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(screen.getByLabelText('Location').textContent).toBe(route);
  await userEvent.click(screen.getByRole('button', { name: 'Apply history filters' }));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  expect(screen.getByLabelText('Location').textContent).toBe('/analyses?search=next+draft&status=COMPLETED&source_type=PCAP_UPLOAD&sort=name');
  await userEvent.click(screen.getByRole('button', { name: 'Apply history filters' }));
  expect(fetcher).toHaveBeenCalledTimes(2);
  await userEvent.click(screen.getByRole('button', { name: 'Browser Back' }));
  expect(screen.getByLabelText('Location').textContent).toBe(route);
  expect(screen.getByLabelText('Search')).toHaveValue('beacon case');
  await userEvent.click(screen.getByRole('button', { name: 'Next analyses' }));
  expect(await screen.findByText('Analyses 151–151 of 151')).toBeVisible();
  expect(screen.getByRole('button', { name: 'Next analyses' })).toBeDisabled();
});

it.each(['page=0', 'page=1&page=2', 'status=UNKNOWN', 'source_type=REMOTE', 'sort=payload', `search=${'x'.repeat(201)}`])('rejects invalid %s without a request or silent URL rewrite', async query => {
  const route = `/analyses?${query}`;
  const { fetcher } = mount(route);
  expect(await screen.findByRole('alert')).toHaveTextContent('Invalid list filters');
  expect(screen.getByLabelText('Location').textContent).toBe(route);
  expect(fetcher).not.toHaveBeenCalled();
});

it.each([false, true])('shows empty state without inventing pagination metadata (reported: %s)', async reported => {
  mount('/analyses', async () => reported ? listing([]) : Response.json({ items: [] }));
  expect(await screen.findByText('표시할 데이터가 없습니다')).toBeVisible();
  if (reported) {
    expect(screen.getByText('Analyses 0–0 of 0')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Previous analyses' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Next analyses' })).toBeDisabled();
  } else {
    expect(screen.queryByText('Analyses 0–0 of 0')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Next analyses' })).not.toBeInTheDocument();
  }
});

it('keeps an empty out-of-range page navigable using server metadata', async () => {
  mount('/analyses?page=4', async url => listing([], Number(url.searchParams.get('page')), 100));
  await screen.findByText('표시할 데이터가 없습니다');
  expect(screen.getByRole('button', { name: 'Previous analyses' })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Next analyses' })).toBeDisabled();
  await userEvent.click(screen.getByRole('button', { name: 'Previous analyses' }));
  expect(screen.getByLabelText('Location').textContent).toBe('/analyses?page=3');
});

it('retries a failed list read through the same query and clears its visible error', async () => {
  let failed = true;
  const { fetcher, client } = mount('/analyses', async () => failed ? Response.json({ error: { message: 'History unavailable' } }, { status: 503 }) : listing());
  expect(await screen.findByRole('alert')).toHaveTextContent('History unavailable');
  failed = false;
  await userEvent.click(screen.getByRole('button', { name: '다시 시도' }));
  await screen.findByRole('link', { name: job.name });
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledTimes(2);
  expect(client.getQueryCache().getAll().map(query => query.queryKey)).toEqual([['analysis-history', '']]);
});

it('retains an edit owner and late error across query Back/Forward then invalidates history on successful retry', async () => {
  const pending = deferredResponse();
  let retry = false;
  const { fetcher, client } = mount('/analyses', async (url, init) => init?.method === 'PATCH'
    ? retry ? Response.json(job) : pending.promise
    : listing([{ ...job, name: url.searchParams.has('search') ? job.name : 'Other list row' }]));
  await screen.findByRole('link', { name: 'Other list row' });
  await userEvent.type(screen.getByLabelText('Search'), 'owner');
  await userEvent.click(screen.getByRole('button', { name: 'Apply history filters' }));
  await userEvent.click(await screen.findByRole('button', { name: `Edit ${job.name}` }));
  await userEvent.clear(screen.getByLabelText('Analysis name'));
  await userEvent.type(screen.getByLabelText('Analysis name'), 'Renamed');
  await userEvent.type(screen.getByLabelText('Analyst note'), 'retained note');
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  await userEvent.click(screen.getByRole('button', { name: 'Browser Back' }));
  expect(screen.getByLabelText('Analyst note')).toHaveValue('retained note');
  expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled();
  pending.release(Response.json({ error: { message: 'Edit rejected' } }, { status: 409 }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Edit rejected');
  await userEvent.click(screen.getByRole('button', { name: 'Browser Forward' }));
  expect(screen.getByRole('dialog')).toHaveTextContent('Edit rejected');
  expect(screen.getByLabelText('Analysis name')).toHaveValue('Renamed');
  retry = true;
  const readsBefore = fetcher.mock.calls.filter(([, init]) => !init?.method || init.method === 'GET').length;
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await waitFor(() => expect(fetcher.mock.calls.filter(([, init]) => !init?.method || init.method === 'GET').length).toBeGreaterThan(readsBefore));
  expect(client.getQueryState(['analysis-history', ''])?.isInvalidated).toBe(true);
  const writes = fetcher.mock.calls.filter(([, init]) => init?.method === 'PATCH');
  expect(writes).toHaveLength(2);
  for (const [url, init] of writes) {
    expect(url).toBe(`/api/v1/analysis-jobs/${encodeURIComponent(job.id)}`);
    expect(JSON.parse(String(init?.body))).toEqual({ name: 'Renamed', description: 'retained note' });
  }
});

it('requires confirmation for terminal deletion and keeps the pending target across Back/Forward and rejection', async () => {
  const pending = deferredResponse();
  const active = { id: 'active', name: 'Active analysis', status: 'ANALYZING' };
  const { fetcher } = mount('/analyses', async (_url, init) => init?.method === 'DELETE' ? pending.promise : listing([job, active]));
  await screen.findByRole('link', { name: job.name });
  expect(screen.getByRole('button', { name: 'Delete Active analysis' })).toBeDisabled();
  await userEvent.type(screen.getByLabelText('Search'), 'owner');
  await userEvent.click(screen.getByRole('button', { name: 'Apply history filters' }));
  await userEvent.click(await screen.findByRole('button', { name: `Delete ${job.name}` }));
  expect(fetcher.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: `Delete ${job.name}` }));
  await userEvent.click(screen.getByRole('button', { name: 'Delete permanently' }));
  await userEvent.click(screen.getByRole('button', { name: 'Browser Back' }));
  expect(screen.getByRole('dialog')).toHaveTextContent(job.name);
  expect(screen.getByRole('button', { name: 'Deleting…' })).toBeDisabled();
  await userEvent.click(screen.getByRole('button', { name: 'Browser Forward' }));
  expect(screen.getByRole('button', { name: 'Deleting…' })).toBeDisabled();
  pending.release(Response.json({ error: { message: 'Delete rejected' } }, { status: 409 }));
  const dialog = screen.getByRole('dialog');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('Delete rejected');
  expect(dialog).toHaveTextContent(job.name);
  const writes = fetcher.mock.calls.filter(([, init]) => init?.method === 'DELETE');
  expect(writes).toHaveLength(1);
  expect(writes[0][0]).toBe(`/api/v1/analysis-jobs/${encodeURIComponent(job.id)}`);
  expect(writes[0][1]?.body).toBeUndefined();
});

it('closes a confirmed successful delete and refreshes the current history page', async () => {
  let deleted = false;
  const { fetcher } = mount('/analyses', async (_url, init) => {
    if (init?.method === 'DELETE') { deleted = true; return new Response(null, { status: 204 }); }
    return listing(deleted ? [] : [job]);
  });
  await userEvent.click(await screen.findByRole('button', { name: `Delete ${job.name}` }));
  await userEvent.click(screen.getByRole('button', { name: 'Delete permanently' }));
  expect(await screen.findByText('표시할 데이터가 없습니다')).toBeVisible();
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledTimes(3);
});

it('uses compact sensor counts, including zero, and still renders legacy rows', async () => {
  mount('/analyses', async () => listing([
    { ...job, id: 'compact', sensor_count: 37, candidate_selection: { truncated: true, omitted_count: 13 } },
    { ...job, id: 'empty', sensor_count: 0 },
    { ...job, id: 'legacy', sensor_ids: ['left', 'right'] },
  ]));
  const rows = within(await screen.findByRole('table', { name: 'Analysis history' })).getAllByRole('row');
  expect(rows[1]).toHaveTextContent('37 sensor(s)');
  expect(rows[1]).toHaveTextContent('13 candidates omitted');
  expect(rows[2]).toHaveTextContent('0 sensor(s)');
  expect(rows[3]).toHaveTextContent('2 sensor(s)');
});

it('preserves unknown versus zero counts, source sizes and module warning qualifications', async () => {
  mount('/analyses', async () => listing([
    { ...job, id: 'missing', source_type: 'PCAP_UPLOAD', source: { filename: 'unknown.pcap' }, warnings: ['Capture omitted packets'] },
    { ...job, id: 'zero', candidate_count: 0, packet_count: 0, flow_count: 0, source_type: 'PCAP_UPLOAD', source: { filename: 'zero.pcap', size_bytes: 0 } },
    { ...job, id: 'network', analysis: { module: 'network_anomaly' }, network_anomaly: { summary: { issue_count: 0, coverage_complete: false, truncated: true, counts_are_lower_bounds: true }, warnings: ['Network report warning'] } },
    { ...job, id: 'ddos', analysis: { module: 'ddos_attack' }, candidate_count: 0, ddos_attack_summary: { verdict: 'possible' } },
  ]));
  const rows = within(await screen.findByRole('table', { name: 'Analysis history' })).getAllByRole('row');
  expect(rows[1]).toHaveTextContent('Unavailable candidates');
  expect(rows[1]).toHaveTextContent('Unavailable packets · Unavailable flows');
  expect(rows[1]).toHaveTextContent('unknown.pcap · Unknown size');
  expect(rows[1]).toHaveTextContent('Capture omitted packets');
  expect(rows[1]).toHaveTextContent('Not reported');
  expect(rows[2]).toHaveTextContent('0 candidates');
  expect(rows[2]).toHaveTextContent('0 packets · 0 flows');
  expect(rows[2]).toHaveTextContent('zero.pcap · 0 B');
  for (const text of ['0 Network issues', 'Coverage incomplete', 'Truncated', 'Counts are lower bounds', 'Network report warning']) expect(rows[3]).toHaveTextContent(text);
  for (const text of ['Unavailable DDoS findings', 'Unavailable confidence', 'Coverage unavailable', 'DDoS detail limits unavailable in this list']) expect(rows[4]).toHaveTextContent(text);
  expect(rows[4]).not.toHaveTextContent('candidates');
});

it('restores the history invoker and scroll when returning from detail', async () => {
  const scroll = vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  vi.stubGlobal('scrollY', 320);
  mount();
  const link = await screen.findByRole('link', { name: job.name });
  expect(link).toHaveAttribute('id', `history-list-heading-row-${encodeURIComponent(job.id)}`);
  await userEvent.click(link);
  await screen.findByRole('heading', { name: 'Isolated detail' });
  // POP itself must not move focus to the test harness's Back button.
  fireEvent.click(screen.getByRole('button', { name: 'Browser Back' }));
  expect(await screen.findByRole('link', { name: job.name })).toHaveFocus();
  expect(scroll).toHaveBeenCalledWith(0, 320);
});
