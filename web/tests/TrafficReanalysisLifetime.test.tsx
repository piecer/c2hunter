import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import TrafficReanalysisActions, { type TrafficSelectionFilters, type TrafficReanalysisJob } from '../src/TrafficReanalysisActions';
import ReportLanguageScope from '../src/ReportLanguage';
import { api, ApiError } from '../src/api';
import { setAuthentication } from '../src/authentication';

const source: TrafficReanalysisJob = { id: 'source/a#job', status: 'COMPLETED', dataset_id: 'dataset', analysis: { module: 'c2' } };
const selection: TrafficSelectionFilters = { include_filters: [{ candidate_ip: '2001:db8::/64', protocol: 'TCP', port: 443 }], exclude_filters: [] };
afterEach(() => setAuthentication(null));
function Path() { return <output aria-label="Current path">{useLocation().pathname}</output>; }
function mountAction() {
  setAuthentication('action-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let resolve!: (created: { id: string }) => void;
  let reject!: (error: Error) => void;
  const post = vi.spyOn(api, 'post').mockImplementation(() => new Promise((done, fail) => { resolve = done; reject = fail; }));
  const view = (job = source, filters = selection, intentOwner = 'draft-a', visible = true) => <QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/source-a']}><ReportLanguageScope showControl={false}><TrafficReanalysisActions job={job} selection={filters} intentOwner={intentOwner} visible={visible}/><Path/></ReportLanguageScope></MemoryRouter></QueryClientProvider>;
  const rendered = render(view());
  return { ...rendered, post, resolve: (value: { id: string }) => resolve(value), reject: (error: Error) => reject(error), view };
}

it('admits one immutable request even for two same-turn clicks across selection and restore', async () => {
  const { post } = mountAction();
  const applied = screen.getByRole('button', { name: 'Reanalyze with applied filters' });
  const original = screen.getByRole('button', { name: 'Reanalyze original traffic' });
  act(() => { fireEvent.click(applied); fireEvent.click(original); });
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][0]).toBe('/analysis-jobs/source%2Fa%23job/reanalyze');
  const body = post.mock.calls[0][1] as { idempotency_key: string; traffic_selection: TrafficSelectionFilters };
  expect(Object.isFrozen(body)).toBe(true);
  expect(Object.isFrozen(body.traffic_selection.include_filters[0])).toBe(true);
  expect(body.traffic_selection).toEqual(selection);
  expect(applied).toBeDisabled();
  expect(original).toBeDisabled();
});

it.each(['job', 'filters'])('does not navigate or reauthorize an already-dispatched request after %s A→B→A', async retirement => {
  const fixture = mountAction();
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  fixture.rerender(fixture.view(retirement === 'job' ? { ...source, id: 'source-b' } : source, selection, retirement === 'filters' ? 'draft-b' : 'draft-a'));
  fixture.rerender(fixture.view());
  await act(async () => fixture.resolve({ id: 'retired/created?job' }));
  expect(screen.getByLabelText('Current path')).toHaveTextContent('/analyses/source-a');
  expect(await screen.findByRole('link', { name: 'View created reanalysis: retired/created?job' })).toHaveAttribute('href', '/analyses/retired%2Fcreated%3Fjob');
  expect(fixture.post).toHaveBeenCalledTimes(1);
});

it('navigates to the literal created child for the current immutable owner', async () => {
  const fixture = mountAction();
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  await act(async () => fixture.resolve({ id: 'current/created?job' }));
  expect(screen.getByLabelText('Current path')).toHaveTextContent('/analyses/current%2Fcreated%3Fjob');
});

it.each(['job', 'filters', 'auth', 'unmount'])('rechecks %s ownership at mutation dispatch, not only at the click', async retirement => {
  const fixture = mountAction();
  act(() => {
    fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
    if (retirement === 'job') fixture.rerender(fixture.view({ ...source, id: 'source-b' }));
    if (retirement === 'filters') fixture.rerender(fixture.view(source, selection, 'draft-b'));
    if (retirement === 'auth') setAuthentication('replacement-account');
    if (retirement === 'unmount') fixture.unmount();
  });
  await act(async () => {});
  expect(fixture.post).not.toHaveBeenCalled();
});

it('never navigates on settlement after authentication A→B→A, even if the component remains mounted', async () => {
  const fixture = mountAction();
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  act(() => { setAuthentication('different-account'); setAuthentication('action-test'); });
  await act(async () => fixture.resolve({ id: 'late-child' }));
  expect(screen.getByLabelText('Current path')).toHaveTextContent('/analyses/source-a');
  expect(screen.queryByRole('link', { name: /View created reanalysis/ })).not.toBeInTheDocument();
});

it.each([
  ['REANALYSIS_NO_MATCHING_TRAFFIC', 'No traffic matched. Adjust the applied filters; no child analysis was created.'],
  ['REANALYSIS_SELECTION_SOURCE_UNAVAILABLE', 'Original retained traffic is unavailable. Restore or replacement requires the original source; inherited reanalysis may still be possible.'],
  ['REANALYSIS_SELECTION_SOURCE_NOT_FINAL', 'The original source must be completed or partially completed before selecting traffic.'],
  ['REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT', 'This request key belongs to different reanalysis criteria. Review the current intent before starting a new request.'],
])('retains readable %s feedback when presentation hides and retries the exact captured request', async (code, message) => {
  const fixture = mountAction();
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(1));
  const body = fixture.post.mock.calls[0][1];
  fixture.rerender(fixture.view(source, selection, 'draft-a', false));
  expect(screen.getByText('Creating traffic reanalysis…')).toBeVisible();
  await act(async () => fixture.reject(new ApiError('Server detail', 422, code)));
  expect(await screen.findByRole('alert')).toHaveTextContent(message);
  expect(screen.getByText(`Parent analysis: ${source.id}`)).toBeVisible();
  fixture.rerender(fixture.view());
  fireEvent.click(screen.getByRole('button', { name: 'Retry exact traffic reanalysis' }));
  await waitFor(() => expect(fixture.post).toHaveBeenCalledTimes(2));
  expect(fixture.post.mock.calls[1]).toEqual(fixture.post.mock.calls[0]);
  expect(fixture.post.mock.calls[1][1]).toBe(body);
});
