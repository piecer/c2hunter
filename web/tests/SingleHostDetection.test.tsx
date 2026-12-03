import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { api } from '../src/api';
import AnalysisConfiguration from '../src/AnalysisConfiguration';

const optionName = 'Single-host detection (단일 호스트 탐지)';

it.each([
  [{ module: 'c2', single_host_detection_enabled: true }, 'Enabled (활성)'],
  [{ module: 'c2', single_host_detection_enabled: false }, 'Disabled (비활성)'],
  [{ module: 'c2' }, 'Not recorded (기록 없음)'],
  [{}, 'Not recorded (기록 없음)'],
  [{ module: 'c2', single_host_detection_enabled: 'true' }, 'Not recorded (기록 없음)'],
] as const)('configuration reports the recorded single-host state without inventing a historical default: %j', (analysis, state) => {
  render(<AnalysisConfiguration analysis={analysis} detectorDefinitions={[]}/>);
  const item = screen.getByText(optionName).closest('.config-summary-item')!;
  expect(item).toHaveTextContent(state);
});

function mount(route: string, analysis: Record<string, unknown> = { module: 'c2' }) {
  localStorage.setItem('c2hunter-token', 'single-host-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === '/analysis-jobs/single-host-job') return { id: 'single-host-job', name: 'Single-host analysis', status: 'COMPLETED', dataset_id: 'retained-data', analysis };
    if (path.startsWith('/sensors')) return { items: [{ sensor_id: 'sensor-1', name: 'Test sensor' }], total: 1 };
    return { items: [], total: 0 };
  });
  const post = vi.spyOn(api, 'post').mockRejectedValue(new Error('Test admission stopped'));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[route]}><App/></MemoryRouter></QueryClientProvider>);
  return { ...view, post };
}

it.each([true, false, undefined, 'true', 1])('reanalysis initializes only from recorded boolean true (%j) and sends the selected explicit boolean', async recorded => {
  const { post } = mount('/analyses/single-host-job', { module: 'c2', single_host_detection_enabled: recorded });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const checkbox = screen.getByRole('checkbox', { name: optionName });
  const enabled = recorded === true;
  if (enabled) expect(checkbox).toBeChecked();
  else expect(checkbox).not.toBeChecked();
  fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][0]).toBe('/analysis-jobs/single-host-job/reanalyze');
  expect(post.mock.calls[0][1]).toHaveProperty('single_host_detection_enabled', enabled);
  await screen.findByText('Test admission stopped');
  fireEvent.click(checkbox);
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  expect(screen.queryByRole('checkbox', { name: optionName })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  const retained = screen.getByRole('checkbox', { name: optionName });
  if (enabled) expect(retained).not.toBeChecked();
  else expect(retained).toBeChecked();
  fireEvent.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
  expect(post.mock.calls[1][1]).toHaveProperty('single_host_detection_enabled', !enabled);
});

async function creationForm(source: string) {
  const upload = source === 'PCAP_UPLOAD';
  const view = mount(upload ? '/analyses/upload' : '/analyses/new');
  fireEvent.change(screen.getByLabelText('Analysis name'), { target: { value: 'Single-host analysis' } });
  if (upload) fireEvent.change(screen.getByLabelText('Capture file'), { target: { files: [new File(['pcap'], 'single-host.pcap')] } });
  else {
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Test sensor' }));
    fireEvent.change(screen.getByLabelText('Data source'), { target: { value: source } });
  }
  fireEvent.click(screen.getByText('Advanced options / 고급 설정'));
  return { ...view, form: screen.getByLabelText('Analysis name').closest('form')! };
}

it.each(['LIVE', 'PCAP_UPLOAD'])('%s hides and omits the C2-only option for other modules while retaining its C2 draft', async source => {
  const { post, form } = await creationForm(source);
  const checkbox = screen.getByRole('checkbox', { name: optionName });
  fireEvent.click(checkbox);
  for (const [index, module] of ['network_anomaly', 'ddos_attack'].entries()) {
    fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: module } });
    expect(checkbox).toBeDisabled();
    expect(checkbox).not.toBeVisible();
    expect(screen.queryByRole('checkbox', { name: optionName })).not.toBeInTheDocument();
    expect(new FormData(form).has('single_host_detection_enabled')).toBe(false);
    fireEvent.submit(form);
    await waitFor(() => expect(post).toHaveBeenCalledTimes(index + 1));
    expect(post.mock.calls[index][1]).not.toHaveProperty('analysis.single_host_detection_enabled');
    await screen.findByText('Test admission stopped');
  }
  fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: 'c2' } });
  expect(checkbox).toBeEnabled();
  expect(checkbox).toBeVisible();
  expect(checkbox).toBeChecked();
});

it.each(['network_anomaly', 'ddos_attack'])('does not show C2 single-host controls or summary in a %s job', async module => {
  mount('/analyses/single-host-job', { module, single_host_detection_enabled: true });
  await screen.findByRole('heading', { name: 'Single-host analysis' });
  expect(screen.queryByLabelText(optionName)).not.toBeInTheDocument();
  expect(screen.queryByText(optionName)).not.toBeInTheDocument();
});

it.each(['network_anomaly', 'ddos_attack'])('configuration omits the C2 single-host summary for %s even with a recorded C2 default', module => {
  render(<AnalysisConfiguration analysis={{ module, single_host_detection_enabled: true }} detectorDefinitions={[]}/>);
  expect(screen.queryByText(optionName)).not.toBeInTheDocument();
});

it.each(['LIVE', 'PCAP_UPLOAD'])('%s explains per-host composite checking, keepalive risk and the unchanged multi-host criteria in both languages', async source => {
  await creationForm(source);
  const checkbox = screen.getByRole('checkbox', { name: optionName });
  for (const text of [
    /periodic, small and stable traffic/i,
    /each internal host independently.*shared external peers/i,
    /benign keepalives.*false positives/i,
    /minimum internal hosts.*multi-host criteria.*not a global C2 gate/i,
    /443.*no.*bonus/i,
    /주기적.*소량.*안정/,
    /공유 외부 피어.*내부 호스트별/,
    /정상 keepalive.*오탐/,
    /최소 내부 호스트.*다중 호스트 기준.*전체 C2 탐지/,
  ]) expect(checkbox).toHaveAccessibleDescription(text);
});

it.each(['LIVE', 'HISTORICAL', 'PCAP_UPLOAD'])('%s sends the explicit selected single-host boolean, defaulting to off without lowering multi-host thresholds', async source => {
  const { post, form } = await creationForm(source);
  const checkbox = screen.getByRole('checkbox', { name: optionName });
  expect(checkbox).not.toBeChecked();
  expect(checkbox.closest('details')).toBe(screen.getByText('Advanced options / 고급 설정').closest('details'));
  const hosts = screen.getByLabelText('Minimum internal hosts');
  expect(hosts).toHaveAttribute('min', '2');
  expect(hosts).toHaveValue(3);
  for (const [index, enabled] of [false, true, false].entries()) {
    if (index > 0) fireEvent.click(checkbox);
    fireEvent.submit(form);
    await waitFor(() => expect(post).toHaveBeenCalledTimes(index + 1));
    expect(post.mock.calls[index][1]).toHaveProperty('analysis.single_host_detection_enabled', enabled);
    expect(post.mock.calls[index][1]).toHaveProperty('analysis.minimum_distinct_clients', 3);
    await screen.findByText('Test admission stopped');
  }
});
