import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { api } from '../src/api';
import AnalysisConfiguration from '../src/AnalysisConfiguration';

function mount(route: string, job: Record<string, unknown> = {}) {
  localStorage.setItem('c2hunter-token', 'cap-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === '/analysis-jobs/cap-job') return { id: 'cap-job', name: 'Capped analysis', status: 'COMPLETED', dataset_id: 'cap-data', analysis: { module: 'c2' }, ...job };
    if (path.startsWith('/sensors')) return { items: [{ sensor_id: 'sensor-1', name: 'Cap sensor' }], total: 1 };
    return { items: [], total: 0 };
  });
  const post = vi.spyOn(api, 'post').mockRejectedValue(new Error('Test admission stopped'));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[route]}><App/></MemoryRouter></QueryClientProvider>);
  return { ...view, post };
}

async function creationForm(route: string) {
  const view = mount(route);
  fireEvent.change(screen.getByLabelText('Analysis name'), { target: { value: 'Candidate limit' } });
  if (route.endsWith('/upload')) fireEvent.change(screen.getByLabelText('Capture file'), { target: { files: [new File(['pcap'], 'cap.pcap')] } });
  else fireEvent.click(await screen.findByRole('checkbox', { name: 'Cap sensor' }));
  fireEvent.click(screen.getByText('Advanced options / 고급 설정'));
  return { ...view, form: screen.getByLabelText('Analysis name').closest('form')! };
}

it('shows candidate omissions and score priority on the default C2 result in both languages', async () => {
  mount('/analyses/cap-job', { candidate_selection: { limit: 100, eligible_count: 145, selected_count: 100, omitted_count: 45, truncated: true } });
  const warning = await screen.findByRole('alert', { name: 'Candidate selection at analysis time' });
  expect(warning).toBeVisible();
  expect(warning.closest('details')).toBeNull();
  expect(warning).toHaveTextContent('100 of 145 eligible selected · 45 omitted · Limit 100');
  expect(warning).toHaveTextContent(/highest scores/i);
  expect(warning).toHaveTextContent(/communication status/i);
  expect(warning).toHaveTextContent(/raw traffic facts are unchanged/i);
  expect(screen.queryByRole('heading', { name: 'Source and parsing' })).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Report language'), { target: { value: 'ko' } });
  const korean = screen.getByRole('alert', { name: '분석 시점 후보 선택' });
  expect(korean).toHaveTextContent('선택 100 / 대상 145 · 제외 45 · 제한 100');
  expect(korean).toHaveTextContent('점수가 높은 후보');
  fireEvent.click(screen.getByRole('button', { name: '작업 정보' }));
  expect(korean).toBeVisible();
});

it.each(['/analyses/new', '/analyses/upload'])('%s disables and omits the cap outside C2 while preserving its draft', async route => {
  const { post, form } = await creationForm(route);
  const input = screen.getByLabelText('Max candidates (최대 후보 수)');
  fireEvent.change(input, { target: { value: '1.5' } });
  for (const module of ['network_anomaly', 'ddos_attack']) {
    fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: module } });
    expect(input).toBeDisabled();
    expect(input).not.toBeVisible();
    expect(new FormData(form).has('max_candidates')).toBe(false);
    fireEvent.submit(form);
    await screen.findByText('Test admission stopped');
    expect(post.mock.lastCall?.[1]).toHaveProperty('analysis.module', module);
    expect(post.mock.lastCall?.[1]).not.toHaveProperty('analysis.max_candidates');
  }
  fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: 'c2' } });
  expect(input).toBeEnabled();
  expect(input).toBeVisible();
  expect(input).toHaveValue(1.5);
});

it.each(['/analyses/new', '/analyses/upload'])('%s accepts both candidate-cap boundaries', async route => {
  const { post, form } = await creationForm(route);
  for (const value of [1, 10000]) {
    fireEvent.change(screen.getByLabelText('Max candidates (최대 후보 수)'), { target: { value: String(value) } });
    fireEvent.submit(form);
    await screen.findByText('Test admission stopped');
    expect(post.mock.lastCall?.[1]).toHaveProperty('analysis.max_candidates', value);
  }
});

it('shows zero omissions as a non-warning selection snapshot', async () => {
  mount('/analyses/cap-job', { candidate_selection: { limit: 100, eligible_count: 12, selected_count: 12, omitted_count: 0, truncated: false } });
  expect(await screen.findByRole('status', { name: 'Candidate selection at analysis time' })).toHaveTextContent('12 of 12 eligible selected · 0 omitted · Limit 100');
  expect(screen.queryByRole('alert', { name: 'Candidate selection at analysis time' })).not.toBeInTheDocument();
});

it('does not invent selection counts for old C2 jobs', async () => {
  mount('/analyses/cap-job');
  await screen.findByRole('region', { name: 'C2 result summary' });
  expect(screen.queryByText('Candidate selection at analysis time')).not.toBeInTheDocument();
});

it.each(['network_anomaly', 'ddos_attack'])('does not show C2 caps in %s configuration', module => {
  render(<AnalysisConfiguration analysis={{ module, max_candidates: 100 }} detectorDefinitions={[]}/>);
  expect(screen.queryByText('Max candidates (최대 후보 수)')).not.toBeInTheDocument();
});

it.each([{ module: 'c2', max_candidates: 37 }, { module: 'c2' }, {}])('configuration presents the recorded candidate cap without inventing a historical default: %j', analysis => {
  render(<AnalysisConfiguration analysis={analysis} detectorDefinitions={[]}/>);
  const summary = screen.getByText('Max candidates (최대 후보 수)').closest('.config-summary-item')!;
  expect(summary).toHaveTextContent('max_candidates' in analysis ? '37' : 'Not recorded (기록 없음)');
  expect(summary).not.toHaveTextContent('100');
});

it('reanalysis blocks invalid caps without losing a draft across purpose switches', async () => {
  const { post } = mount('/analyses/cap-job', { analysis: { module: 'c2', max_candidates: 37 } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  for (const value of ['', '0', '-1', '1.5', '10001']) {
    fireEvent.change(screen.getByLabelText('Max candidates (최대 후보 수)'), { target: { value } });
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' })); });
    expect(post).not.toHaveBeenCalled();
  }
  const input = screen.getByLabelText('Max candidates (최대 후보 수)');
  input.focus();
  fireEvent.change(input, { target: { value: '17' } });
  expect(input).toHaveFocus();
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  expect(screen.queryByLabelText('Max candidates (최대 후보 수)')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  expect(screen.getByLabelText('Max candidates (최대 후보 수)')).toHaveValue(17);
  fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).toHaveProperty('max_candidates', 17);
});

it.each([37, undefined, 0, 10001, 1.5, '37'])('reanalysis initializes from recorded valid cap %s and sends an explicit numeric override', async recorded => {
  const { post } = mount('/analyses/cap-job', { analysis: { module: 'c2', max_candidates: recorded } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const input = screen.getByRole('spinbutton', { name: 'Max candidates (최대 후보 수)' });
  expect(input).toHaveValue(recorded === 37 ? 37 : 100);
  expect(input).toBeRequired();
  expect(input).toHaveAttribute('min', '1');
  expect(input).toHaveAttribute('max', '10000');
  expect(input).toHaveAttribute('step', '1');
  fireEvent.change(input, { target: { value: '25' } });
  fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][0]).toBe('/analysis-jobs/cap-job/reanalyze');
  expect(post.mock.calls[0][1]).toMatchObject({ max_candidates: 25, detector_weights: expect.any(Object) });
});

it.each(['/analyses/new', '/analyses/upload'])('%s blocks empty, fractional and out-of-range candidate caps before mutation', async route => {
  const { post, form } = await creationForm(route);
  const input = screen.getByRole('spinbutton', { name: 'Max candidates (최대 후보 수)' });
  for (const value of ['', '0', '-1', '1.5', '10001']) {
    fireEvent.change(input, { target: { value } });
    expect(input).toBeInvalid();
    await act(async () => { fireEvent.submit(form); });
    expect(post).not.toHaveBeenCalled();
  }
});

it.each(['/analyses/new', '/analyses/upload'])('%s defaults to a required integer candidate cap and sends its numeric value', async route => {
  const { post, form } = await creationForm(route);
  const input = screen.getByRole('spinbutton', { name: 'Max candidates (최대 후보 수)' });
  expect(input).toHaveValue(100);
  expect(input).toBeRequired();
  expect(input).toHaveAttribute('min', '1');
  expect(input).toHaveAttribute('max', '10000');
  expect(input).toHaveAttribute('step', '1');
  fireEvent.submit(form);
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).toHaveProperty('analysis.max_candidates', 100);
  await screen.findByText('Test admission stopped');
  fireEvent.change(input, { target: { value: '37' } });
  fireEvent.submit(form);
  await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
  expect(post.mock.calls[1][1]).toHaveProperty('analysis.max_candidates', 37);
});
