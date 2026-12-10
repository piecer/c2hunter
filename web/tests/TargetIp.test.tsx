import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { api } from '../src/api';
import AnalysisConfiguration from '../src/AnalysisConfiguration';
import { metricLabel } from '../src/detectionLabels';

const targetName = 'Target IP (분석 대상 IP)';
const singleHostName = 'Single-host detection (단일 호스트 탐지)';
const reanalyzeName = '탐지 가중치로 재분석';
it('localizes event-size and event-payload variation independently from packet-size variation', () => {
  expect(metricLabel('event_size_coefficient_of_variation')).toBe('이벤트 크기 변동계수');
  expect(metricLabel('event_payload_coefficient_of_variation')).toBe('이벤트 페이로드 변동계수');
});
function Location() { return <output aria-label="Location">{useLocation().pathname}</output>; }
function mount(route: string, analysis: Record<string, unknown> = { module: 'c2' }) {
  localStorage.setItem('c2hunter-token', 'target-ip-test');
  localStorage.setItem('c2hunter-report-language', 'en');
  vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path === '/candidates/target-candidate') return { id: 'target-candidate', job_id: 'target-job', candidate_ip: '203.0.113.8', score: 80, severity: 'HIGH', evidence: [] };
    if (path.startsWith('/analysis-jobs/target-job/flows?')) return { items: [{ flow_id: 'retained-flow', job_id: 'target-job', timestamp: '2026-12-09T00:00:00Z', source_ip: path.includes('analysis_scope=true') ? '10.0.0.8' : '10.0.0.9', destination_ip: '203.0.113.8', protocol: 'TCP', direction: 'OUTBOUND', has_payload: true }], total: 1, page: 1, page_size: 50 };
    if (path === '/analysis-jobs/target-job') return { id: 'target-job', name: 'Target analysis', status: 'COMPLETED', dataset_id: 'retained-data', flow_count: 120, packet_count: 900, analysis, traffic_selection: { version: 'reanalysis-traffic-selection-v1', source_job_id: 'original', source_dataset_id: 'retained-data', include_filters: [{ candidate_ip: '10.0.0.8' }], exclude_filters: [], source_flow_count: 400, selected_flow_count: 120, source_packet_count: 2000, selected_packet_count: 900 } };
    if (path.startsWith('/sensors')) return { items: [{ sensor_id: 'sensor-1', name: 'Test sensor' }], total: 1 };
    return { items: [], total: 0 };
  });
  const post = vi.spyOn(api, 'post').mockRejectedValue(new Error('Test admission stopped'));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[route]}><Location/><App/></MemoryRouter></QueryClientProvider>);
  return { ...view, post };
}
async function creationForm(source: string) {
  const upload = source === 'PCAP_UPLOAD';
  const view = mount(upload ? '/analyses/upload' : '/analyses/new');
  fireEvent.change(screen.getByLabelText('Analysis name'), { target: { value: 'Target analysis' } });
  if (upload) fireEvent.change(screen.getByLabelText('Capture file'), { target: { files: [new File(['pcap'], 'target.pcap')] } });
  else {
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Test sensor' }));
    fireEvent.change(screen.getByLabelText('Data source'), { target: { value: source } });
  }
  fireEvent.click(screen.getByText('Advanced options / 고급 설정'));
  return { ...view, form: screen.getByLabelText('Analysis name').closest('form')! };
}

it.each(['LIVE', 'HISTORICAL', 'PCAP_UPLOAD'])('%s owns an optional target field and serializes only a trimmed nonblank target without changing detection thresholds', async source => {
  const { post, form } = await creationForm(source);
  const target = screen.getByRole('textbox', { name: targetName });
  expect((target as HTMLInputElement).form).toBe(form);
  expect(target).toHaveAttribute('name', 'target_ip');
  expect(target).not.toBeRequired();
  for (const [index, value] of ['', ' 10.0.0.8 ', ' 2001:db8::8 ', '   '].entries()) {
    fireEvent.change(target, { target: { value } });
    fireEvent.submit(form);
    await waitFor(() => expect(post).toHaveBeenCalledTimes(index + 1));
    const wire = JSON.parse(JSON.stringify(post.mock.calls[index][1]));
    if (value.trim()) expect(wire.analysis.target_ip).toBe(value.trim());
    else expect(wire.analysis).not.toHaveProperty('target_ip');
    expect(wire.analysis.single_host_detection_enabled).toBe(false);
    expect(wire.analysis.minimum_distinct_clients).toBe(3);
    expect(screen.getByLabelText('Minimum internal hosts')).toHaveAttribute('min', '2');
    await screen.findByText('Test admission stopped');
  }
});

it.each(['10.0.0.8', '2001:db8::8', null, undefined])('reanalysis initializes recorded target %j and clears it explicitly without resetting other options or traffic selection', async recorded => {
  const { post } = mount('/analyses/target-job', { module: 'c2', target_ip: recorded, single_host_detection_enabled: true, max_candidates: 42, detector_weights: { periodic_beacon: 1.5 } });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const target = screen.getByRole('textbox', { name: targetName });
  expect(target).toHaveValue(recorded ?? '');
  expect(screen.getByRole('checkbox', { name: singleHostName })).toBeChecked();
  fireEvent.click(screen.getByRole('button', { name: reanalyzeName }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).toHaveProperty('target_ip', recorded ?? null);
  await screen.findByText('Test admission stopped');
  fireEvent.change(target, { target: { value: ' 2001:db8::9 ' } });
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  expect(screen.getByRole('textbox', { name: targetName })).toHaveValue(' 2001:db8::9 ');
  fireEvent.click(screen.getByRole('button', { name: reanalyzeName }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
  expect(post.mock.calls[1][1]).toHaveProperty('target_ip', '2001:db8::9');
  await screen.findByText('Test admission stopped');
  fireEvent.change(screen.getByRole('textbox', { name: targetName }), { target: { value: '   ' } });
  fireEvent.click(screen.getByRole('button', { name: reanalyzeName }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(3));
  const wire = JSON.parse(JSON.stringify(post.mock.calls[2][1]));
  expect(post.mock.calls[2][0]).toBe('/analysis-jobs/target-job/reanalyze');
  expect(wire).toMatchObject({ target_ip: null, single_host_detection_enabled: true, max_candidates: 42, detector_weights: { periodic_beacon: 1.5 } });
  expect(wire).not.toHaveProperty('traffic_selection');
});

it.each(['LIVE', 'HISTORICAL', 'PCAP_UPLOAD'])('%s explains exact endpoint scope and independent beacon opt-in, not a port exemption or bonus', async source => {
  await creationForm(source);
  const target = screen.getByRole('textbox', { name: targetName });
  for (const text of [/exact IPv4 or IPv6/i, /not a hostname, CIDR or zone ID/i, /either endpoint in both directions/i, /blank removes only.*not existing traffic selection/i, /cannot recover uncaptured packets/i, /check.*single-host detection.*host-local beacons/i, /80.*443.*neither exempt.*nor.*bonus/i, /양방향.*끝점/, /단일 호스트 탐지.*별도로/, /임계값.*변경하지/]) expect(target).toHaveAccessibleDescription(text);
  expect(screen.getByRole('checkbox', { name: singleHostName })).not.toBeChecked();
});

it.each(['LIVE', 'HISTORICAL', 'PCAP_UPLOAD'])('%s omits the target for non-C2 modules but retains its C2 draft across disclosure and module switches', async source => {
  const { post, form } = await creationForm(source);
  const target = screen.getByRole('textbox', { name: targetName });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  fireEvent.click(screen.getByText('Advanced options / 고급 설정'));
  expect(new FormData(form).get('target_ip')).toBe('10.0.0.8');
  for (const [index, module] of ['network_anomaly', 'ddos_attack'].entries()) {
    fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: module } });
    expect(target).toBeDisabled();
    expect(target).not.toBeVisible();
    expect(new FormData(form).has('target_ip')).toBe(false);
    fireEvent.submit(form);
    await waitFor(() => expect(post).toHaveBeenCalledTimes(index + 1));
    expect(post.mock.calls[index][1]).not.toHaveProperty('analysis.target_ip');
    await screen.findByText('Test admission stopped');
  }
  fireEvent.change(screen.getByLabelText('Analysis module'), { target: { value: 'c2' } });
  fireEvent.click(screen.getByText('Advanced options / 고급 설정'));
  expect(target).toBeEnabled();
  expect(target).toBeVisible();
  expect(target).toHaveValue('10.0.0.8');
});

it.each(['2001:db8::8', null, undefined])('overview and configuration expose recorded target %j, separately from retained source counts', async target_ip => {
  mount('/analyses/target-job', { module: 'c2', ...(target_ip !== undefined ? { target_ip } : {}) });
  const overview = await screen.findByRole('region', { name: 'C2 result summary' });
  const scope = within(overview).getByLabelText('Target IP scope');
  expect(scope).toHaveTextContent(target_ip ?? 'No target IP restriction');
  expect(scope).toHaveTextContent(/retained source.*flow.*packet.*not target-matched/i);
  expect(scope).toHaveTextContent(/existing traffic selection.*still applies/i);
  expect(within(overview).getByText('120')).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  const config = screen.getByRole('region', { name: '분석 구성' });
  const summary = within(config).getByText(targetName).closest('.config-summary-item');
  expect(summary).toHaveTextContent(target_ip ?? 'No target IP restriction');
  fireEvent.change(screen.getByRole('textbox', { name: targetName }), { target: { value: '10.0.0.9' } });
  expect(scope).toHaveTextContent(target_ip ?? 'No target IP restriction');
  expect(scope).not.toHaveTextContent('10.0.0.9');
});

it.each(['network_anomaly', 'ddos_attack'])('does not expose C2 target configuration for %s', module => {
  render(<AnalysisConfiguration analysis={{ module, target_ip: '10.0.0.8' }} detectorDefinitions={[]}/>);
  expect(screen.queryByText(targetName)).not.toBeInTheDocument();
});

it('zero target candidates warn about unmatched retained traffic rather than declaring a clean host in either language', async () => {
  mount('/analyses/target-job', { module: 'c2', target_ip: '10.0.0.8' });
  const overview = await screen.findByRole('region', { name: 'C2 result summary' });
  expect(overview).toHaveTextContent(/target may match no retained traffic/i);
  expect(overview).toHaveTextContent(/zero candidates.*does not mean.*target.*clean/i);
  fireEvent.change(screen.getByLabelText('Report language'), { target: { value: 'ko' } });
  expect(overview).toHaveTextContent(/대상 IP에 일치하는 보존 트래픽이 없을 수/);
  expect(overview).toHaveTextContent(/후보 0건.*대상 호스트.*정상.*의미하지/);
});

it('job raw flow review visibly warns about out-of-target retained source traffic without filtering it away', async () => {
  mount('/analyses/target-job', { module: 'c2', target_ip: '10.0.0.8' });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const warning = screen.getByLabelText('Retained source flow scope');
  expect(warning).toBeVisible();
  expect(warning).toHaveTextContent(/retained source flows.*outside Target IP/i);
  expect(warning).toHaveTextContent(/not.*target-scoped analysis input/i);
  expect(warning).toHaveTextContent(/보존된 원본.*대상 IP 범위 밖/);
  expect(warning).toHaveTextContent(/대상 IP로 제한한 분석 입력.*아닙니다/);
  expect(await screen.findByText(/10\.0\.0\.9/)).toBeVisible();
  const reads = vi.mocked(api.get).mock.calls.map(([path]) => path).filter(path => path.startsWith('/analysis-jobs/target-job/flows?'));
  expect(reads.length).toBeGreaterThan(0);
  expect(reads.every(path => !path.includes('target_ip') && !path.includes('analysis_scope'))).toBe(true);
});

it('candidate flow review explicitly opts into analysis target scope and identifies unchanged broader source exports', async () => {
  mount('/candidates/target-candidate');
  fireEvent.click(await screen.findByRole('button', { name: 'Flow review' }));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith('/analysis-jobs/target-job/flows?candidate_ip=203.0.113.8&page=1&page_size=50&analysis_scope=true'));
  const warning = screen.getByLabelText('Analysis-scoped candidate flows');
  expect(warning).toBeVisible();
  expect(warning).toHaveTextContent(/analysis target scope.*applied/i);
  expect(warning).toHaveTextContent(/broader retained source.*All analysis flows/i);
  expect(warning).toHaveTextContent(/export.*original source.*outside Target IP/i);
  expect(warning).toHaveTextContent(/분석 대상 IP 범위.*적용/);
  expect(warning).toHaveTextContent(/내보내기.*대상 IP 밖/);
  expect(screen.queryByLabelText('Retained source flow scope')).not.toBeInTheDocument();
  expect(await screen.findByText(/10\.0\.0\.8/)).toBeVisible();
  expect(screen.queryByText(/10\.0\.0\.9/)).not.toBeInTheDocument();
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

it('retires a target edit synchronously before mutation pending state has rendered', async () => {
  const { post, form } = await creationForm('LIVE');
  const pending = deferred<{ id: string }>();
  post.mockReturnValueOnce(pending.promise);
  const target = screen.getByRole('textbox', { name: targetName });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  act(() => {
    fireEvent.submit(form);
    fireEvent.change(target, { target: { value: '10.0.0.9' } });
  });
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  await act(async () => pending.resolve({ id: 'stale-target' }));
  expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/new');
});

it.each(['LIVE', 'HISTORICAL'])('%s retires target A→B→A pending intent without duplicate requests or stale navigation', async source => {
  const { post, form } = await creationForm(source);
  const pending = deferred<{ id: string }>();
  post.mockReturnValueOnce(pending.promise);
  const target = screen.getByRole('textbox', { name: targetName });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  fireEvent.submit(form);
  fireEvent.submit(form);
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  fireEvent.change(target, { target: { value: '10.0.0.9' } });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  expect(screen.getByRole('button', { name: 'Starting…' })).toBeDisabled();
  fireEvent.submit(form);
  expect(post).toHaveBeenCalledTimes(1);
  await act(async () => pending.resolve({ id: 'stale-target' }));
  await waitFor(() => expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/new'));
  const start = await screen.findByRole('button', { name: 'Start analysis' });
  post.mockResolvedValueOnce({ id: 'fresh-target' });
  fireEvent.click(start);
  await waitFor(() => expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/fresh-target'));
});

it.each(['success', 'error'])('reanalysis retires changed target %s feedback while retaining a single pending owner through view changes', async result => {
  const { post } = mount('/analyses/target-job', { module: 'c2', target_ip: '10.0.0.8' });
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const target = screen.getByRole('textbox', { name: targetName });
  const pending = deferred<{ id: string }>();
  post.mockReturnValueOnce(pending.promise);
  fireEvent.click(screen.getByRole('button', { name: reanalyzeName }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  fireEvent.change(target, { target: { value: '10.0.0.9' } });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
  expect(screen.getByRole('region', { name: 'Reanalysis status' })).toHaveTextContent('재분석 생성 중…');
  fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  expect(screen.getByRole('button', { name: '재분석 생성 중…' })).toBeDisabled();
  expect(post).toHaveBeenCalledTimes(1);
  await act(async () => { if (result === 'success') pending.resolve({ id: 'stale-target' }); else pending.reject(new Error('Stale target failed')); });
  const next = await screen.findByRole('button', { name: reanalyzeName });
  expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/target-job');
  expect(screen.queryByText('Stale target failed')).not.toBeInTheDocument();
  post.mockResolvedValueOnce({ id: 'fresh-target' });
  fireEvent.click(next);
  await waitFor(() => expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/fresh-target'));
});

it('PCAP target edits retire initiation before stale upload or navigation', async () => {
  const { post, form } = await creationForm('PCAP_UPLOAD');
  const upload = vi.spyOn(api, 'uploadWithProgress');
  const pending = deferred<{ id: string }>();
  post.mockReturnValueOnce(pending.promise);
  const target = screen.getByRole('textbox', { name: targetName });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  fireEvent.submit(form);
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  fireEvent.change(target, { target: { value: '10.0.0.9' } });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  await act(async () => pending.resolve({ id: 'stale-target' }));
  expect(upload).not.toHaveBeenCalled();
  expect(screen.getByLabelText('Location')).toHaveTextContent('/analyses/upload');
});

it('reanalysis target and submit belong to the same independent form', async () => {
  const { post } = mount('/analyses/target-job');
  fireEvent.click(await screen.findByRole('button', { name: 'Work information' }));
  const target = screen.getByRole('textbox', { name: targetName }) as HTMLInputElement;
  expect(target.form).not.toBeNull();
  expect((screen.getByRole('button', { name: reanalyzeName }) as HTMLButtonElement).form).toBe(target.form);
  fireEvent.change(target, { target: { value: '2001:db8::8' } });
  fireEvent.submit(target.form!);
  await waitFor(() => expect(post).toHaveBeenCalledWith('/analysis-jobs/target-job/reanalyze', expect.objectContaining({ target_ip: '2001:db8::8' })));
});

it.each(['LIVE', 'HISTORICAL'])('%s does not present a retired target failure as feedback for the new draft', async source => {
  const { post, form } = await creationForm(source);
  const pending = deferred<{ id: string }>();
  post.mockReturnValueOnce(pending.promise);
  const target = screen.getByRole('textbox', { name: targetName });
  fireEvent.change(target, { target: { value: '10.0.0.8' } });
  fireEvent.submit(form);
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  fireEvent.change(target, { target: { value: '10.0.0.9' } });
  await act(async () => pending.reject(new Error('Stale target failed')));
  await screen.findByRole('button', { name: 'Start analysis' });
  expect(screen.queryByText('Stale target failed')).not.toBeInTheDocument();
  expect(screen.getByRole('status', { name: 'Submission phase' })).not.toHaveTextContent('요청 실패');
  expect(target).toHaveValue('10.0.0.9');
});
