import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { render, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import Coverage from '../src/C2DetectionCoverage';
import type { Job } from '../src/analysis';
import { ReportLanguageContext, type ReportLanguage } from '../src/reportLanguageContext';

const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve('../.venv/bin/python');
const reports: Record<string, Job> = JSON.parse(execFileSync(python, ['-B', 'tests/c2_detection_coverage_fixture.py'], { encoding: 'utf8' }));
const { capped } = reports;

function lens(job: Job, language: ReportLanguage = 'en', selectedId = job.id) {
  expect(Coverage, 'C2 detection coverage should be available').toBeTypeOf('function');
  return <ReportLanguageContext.Provider value={language}><Coverage job={job} selectedId={selectedId}/></ReportLanguageContext.Provider>;
}

it('shows the published funnel in both languages, distinct from current retention', () => {
  expect(capped).not.toHaveProperty('c2_policy_trace');
  expect(capped).toMatchObject({ flow_count: 17, candidate_count: 1, c2_policy_coverage: {
    version: 'service-v1', traced_peer_count: 3, scored_count: 3, eligible_count: 2, selected_count: 1,
    warnings: ['SERVICE_POLICY_APPLIED'],
  } });
  const changed = { ...capped, candidate_count: 0 };
  const { rerender } = render(lens(changed));
  const region = screen.getByRole('region', { name: 'Detection coverage' });
  expect(region).toHaveTextContent('Observed source flow rows: 17');
  expect(region).toHaveTextContent('Evaluated IPs: 3');
  expect(region).toHaveTextContent('Service policy applied');
  expect(region).toHaveTextContent('not the current retained count');
  const warning = within(region).getByRole('alert', { name: 'Candidate selection at analysis time' });
  expect(warning).toHaveTextContent('1 of 2 eligible selected · 1 omitted · Limit 1');
  expect(warning).toHaveTextContent(/highest scores.*communication status.*raw traffic facts are unchanged/i);
  expect(warning.closest('details')).toBeNull();
  rerender(lens(changed, 'ko'));
  expect(screen.getByRole('region', { name: '탐지 범위' })).toHaveTextContent('관측 원본 Flow 행: 17');
  expect(region).toHaveTextContent('평가한 IP: 3');
  expect(region).toHaveTextContent('서비스 정책 적용');
  const korean = within(region).getByRole('alert', { name: '분석 시점 후보 선택' });
  expect(korean).toHaveTextContent('선택 1 / 대상 2 · 제외 1 · 제한 1');
  expect(korean).toHaveTextContent('점수가 높은 후보');
});

it('distinguishes original zero selections from legacy unknown evaluation and missing results', () => {
  const { legacy, zero } = reports;
  expect(legacy).not.toHaveProperty('c2_policy_coverage');
  const { rerender } = render(lens(legacy));
  const region = screen.getByRole('region', { name: 'Detection coverage' });
  expect(region).toHaveTextContent('Evaluated IPs: Unknown');
  expect(within(region).getByRole('status', { name: 'Candidate selection at analysis time' }))
    .toHaveTextContent('3 of 3 eligible selected · 0 omitted · Limit 100');
  expect(within(region).queryByRole('alert')).toBeNull();
  rerender(lens({ id: legacy.id, status: 'COMPLETED', name: 'Earlier', analysis: { module: 'c2' } }));
  expect(region).toHaveTextContent('Observed source flow rows: Unknown');
  expect(region).toHaveTextContent('Selection counts unknown');
  expect(region).not.toHaveTextContent(/0|Candidate selection at analysis time/);
  rerender(lens(zero));
  expect(region).toHaveTextContent('Evaluated IPs: 3');
  expect(within(region).getByRole('status')).toHaveTextContent('0 of 0 eligible selected · 0 omitted · Limit 100');
  rerender(lens({ ...legacy, analysis: { module: 'c2' }, candidate_selection: capped.candidate_selection,
    candidate_count: 0 }, 'ko'));
  expect(region).toHaveTextContent('평가한 IP: 확인 불가');
  expect(within(region).getByRole('alert', { name: '분석 시점 후보 선택' })).toHaveTextContent('선택 1 / 대상 2');
});

it('retires a stale result and only shows a selected terminal C2 job', () => {
  const { container, rerender } = render(lens(capped));
  expect(container).toHaveTextContent('Evaluated IPs: 3');
  for (const [job, selected] of [
    [capped, 'elsewhere'], [{ ...capped, id: '' }, ''], [{ ...capped, id: ' padded' }, ' padded'],
    [{ ...capped, analysis: { ...capped.analysis, module: 'network_anomaly' } }, capped.id],
    [{ ...capped, analysis: { ...capped.analysis, module: null } }, capped.id],
    ...['FAILED', 'CANCELLED', 'ANALYZING', 'unknown'].map(status => [{ ...capped, status }, capped.id] as const),
  ] as const) {
    rerender(lens(job, 'en', selected));
    expect(container).toBeEmptyDOMElement();
  }
  rerender(lens({ ...capped, status: 'PARTIALLY_COMPLETED' }));
  expect(container).toHaveTextContent('Evaluated IPs: 3');
  expect(container).toHaveTextContent('Partial result');
});

function expectUnverified(job: Job) {
  const { container, unmount } = render(lens(job));
  expect(screen.getByRole('alert', { name: 'Unverified detection coverage' })).toHaveTextContent('Selection counts unknown');
  expect(container).toHaveTextContent('Evaluated IPs: Unknown');
  expect(container).not.toHaveTextContent(/eligible selected|Service policy applied|untrusted/);
  unmount();
}

it('refuses inconsistent selection, retention and saved limits without consulting private data', () => {
  for (const delta of [
    { selected_count: 0 }, { eligible_count: 1 }, { omitted_count: 0 }, { truncated: false },
    { limit: 2 }, { limit: 0 }, { eligible_count: Number.MAX_SAFE_INTEGER + 1 }, { selected_count: true },
    { selected_count: 'untrusted' }, { omitted_count: 0.5 }, { extra: 1 },
  ]) expectUnverified({ ...capped, candidate_selection: { ...capped.candidate_selection, ...delta } } as Job);
  for (const count of [2, -1, NaN, -0]) expectUnverified({ ...capped, candidate_count: count });
  for (const max of [0, '1', 2, null]) expectUnverified({ ...capped, analysis: { ...capped.analysis, max_candidates: max } });
  const stale = { ...reports.legacy, analysis: { module: 'c2' } };
  const selection = { limit: 10001, selected_count: 3, eligible_count: 3, omitted_count: 0, truncated: false };
  expectUnverified({ ...stale, candidate_selection: selection });
  expectUnverified({ ...stale, candidate_selection: { ...selection, limit: 10000, eligible_count: 4, omitted_count: 1, truncated: true } });
  const valid = { ...stale, candidate_selection: { ...selection, limit: 10000 } };
  const unreadable = Object.defineProperty({ ...valid }, 'candidate_selection', { get: () => { throw Error('untrusted'); } });
  expectUnverified(unreadable);
  const isolated = Object.defineProperty({ ...valid }, 'c2_policy_trace', { get: () => { throw Error('untrusted'); } });
  render(lens(isolated));
  expect(screen.getByRole('status')).toHaveTextContent('3 of 3 eligible selected · 0 omitted · Limit 10000');
});

const coverage = capped.c2_policy_coverage as Record<string, unknown>;
function withCoverage(delta: Record<string, unknown>): Job {
  return { ...capped, c2_policy_coverage: { ...coverage, ...delta } };
}

it('checks service coverage against the original job, saved settings, selection and closed warning set', () => {
  for (const delta of [
    { version: 'legacy' }, { version: ['service-v1'] }, { peers: { untrusted: true } },
    { traced_peer_count: 2049 }, { traced_peer_count: 2 }, { traced_peer_count: 3.5 },
    { scored_count: 1 }, { scored_count: 4 }, { scored_count: null }, { scored_count: -1 },
    { eligible_count: 1 }, { selected_count: 0 }, { warnings: 'SERVICE_POLICY_APPLIED' },
    { warnings: ['untrusted'] }, { warnings: ['toString'] }, { warnings: [{ toString: null }] },
    { warnings: ['SERVICE_POLICY_APPLIED', 'SERVICE_POLICY_APPLIED'] },
    { warnings: ['SERVICE_POLICY_APPLIED', 'COMMAND_LEGACY_FALLBACK'] },
    { warnings: ['SERVICE_POLICY_APPLIED', 'SERVICE_SCOPE_FALLBACK'] },
    { warnings: ['TRACE_TRUNCATED'] }, { warnings: Array(1) },
  ]) expectUnverified(withCoverage(delta));
  for (const delta of [
    { c2_policy_version: 'legacy' }, { c2_policy_version: null }, { c2_policy_version: 'later' },
    { minimum_candidate_score: 0 }, { minimum_candidate_score: 101 }, { minimum_candidate_score: -1 },
    { command_correlation_window_seconds: 31 }, { command_correlation_window_seconds: 0 },
    { single_host_detection_enabled: 1 },
  ]) expectUnverified({ ...capped, analysis: { ...capped.analysis, ...delta } });
  for (const value of [undefined, false, null, {}, []]) expectUnverified({ ...capped, c2_policy_coverage: value });
  const missing = { ...capped };
  delete missing.c2_policy_coverage;
  expectUnverified(missing);
  const detached = { ...capped };
  delete detached.candidate_selection;
  expectUnverified(detached);
  expectUnverified({ ...capped, dataset_id: '' });
  expectUnverified({ ...capped, analysis: { c2_policy_version: 'service-v1', minimum_candidate_score: 48 } });
  const unreadable = Object.defineProperty({ ...coverage }, 'warnings', { get: () => { throw Error('untrusted'); } });
  expectUnverified({ ...capped, c2_policy_coverage: unreadable });
  const hidden = Object.defineProperty({ ...coverage }, 'untrusted', { value: true });
  expectUnverified({ ...capped, c2_policy_coverage: hidden });
  render(lens(withCoverage({ traced_peer_count: 2048, warnings: [] })));
  expect(screen.getByRole('region')).toHaveTextContent('Evaluated IPs: 3');
  expect(screen.getByRole('region')).not.toHaveTextContent('Service policy applied');
});

it('explains every actual producer limitation, keeping truncation distinct from selection loss', () => {
  const { ambiguous, fallback, truncated } = reports;
  expect(ambiguous.c2_policy_coverage).toMatchObject({ warnings: ['SERVICE_POLICY_APPLIED', 'SERVICE_SCOPE_AMBIGUOUS'] });
  expect(fallback.c2_policy_coverage).toMatchObject({ warnings: ['COMMAND_LEGACY_FALLBACK', 'SERVICE_SCOPE_FALLBACK'] });
  expect(truncated.c2_policy_coverage).toMatchObject({ traced_peer_count: 0, scored_count: 2049,
    warnings: ['COMMAND_LEGACY_FALLBACK', 'SERVICE_SCOPE_FALLBACK', 'TRACE_TRUNCATED'] });
  const { rerender } = render(lens(ambiguous));
  const region = screen.getByRole('region');
  expect(region).toHaveTextContent('Service grouping was ambiguous');
  expect(region).toHaveTextContent('Service policy applied');
  rerender(lens(ambiguous, 'ko'));
  expect(region).toHaveTextContent('서비스 구분이 모호');
  rerender(lens(fallback));
  expect(region).toHaveTextContent('Command correlation used legacy rules');
  expect(region).toHaveTextContent('Scoring fell back to legacy rules');
  expect(region).not.toHaveTextContent('Service policy applied');
  rerender(lens(truncated));
  expect(region).toHaveTextContent('Evaluated IPs: 2049');
  expect(region).toHaveTextContent('2 of 2049 eligible selected · 2047 omitted · Limit 2');
  expect(region).toHaveTextContent('Trace limit reached');
  expect(region).toHaveTextContent('per-IP omission reasons are unavailable');
  expect(region).not.toHaveTextContent('2001:db8');
  rerender(lens(truncated, 'ko'));
  expect(region).toHaveTextContent('명령 상관 분석에 기존 규칙');
  expect(region).toHaveTextContent('점수 계산에 기존 규칙');
  expect(region).toHaveTextContent('추적 한도 도달');
  expect(region).toHaveTextContent('IP별 제외 사유');
  expect(region.querySelector('details')).toBeNull();
});

it('distinguishes source rows from a reanalysis subset and never presents malformed row counts', () => {
  const subset = { ...capped, traffic_selection: {
    version: 'reanalysis-traffic-selection-v1', source_job_id: 'parent', source_dataset_id: capped.dataset_id,
    source_flow_count: 70, selected_flow_count: 17, source_packet_count: 280, selected_packet_count: capped.packet_count,
    include_filters: [{ port: 443 }], exclude_filters: [],
  } };
  const { rerender } = render(lens(subset));
  const region = screen.getByRole('region');
  expect(region).toHaveTextContent('Observed source flow rows: 70');
  expect(region).toHaveTextContent('Rows selected for this job: 17');
  expect(region).toHaveTextContent('not target-IP matches');
  rerender(lens(subset, 'ko'));
  expect(region).toHaveTextContent('관측 원본 Flow 행: 70');
  expect(region).toHaveTextContent('이 작업에 선택한 행: 17');
  for (const delta of [
    { traffic_selection: { ...subset.traffic_selection, selected_flow_count: 33 } }, { traffic_selection: null },
    { traffic_selection: { ...subset.traffic_selection, source_dataset_id: 'other' } },
    { flow_count: -1 }, { flow_count: Infinity }, { flow_count: true }, { flow_count: 0.01 },
    { flow_count: 'untrusted' }, { flow_count: Number.MAX_SAFE_INTEGER + 1 }, { packet_count: 16 },
  ]) {
    rerender(lens({ ...capped, ...delta } as Job));
    expect(region).toHaveTextContent('Observed source flow rows: Unknown');
    expect(region).toHaveTextContent('Source counts could not be verified');
    expect(region).not.toHaveTextContent(/Rows selected for this job|untrusted/);
  }
  rerender(lens({ ...reports.legacy, flow_count: 0, packet_count: 0, candidate_count: 0,
    candidate_selection: reports.zero.candidate_selection }));
  expect(region).toHaveTextContent('Observed source flow rows: 0');
});

it('keeps delivery gaps and short-window caveats visible, even for zero results and reanalysis', () => {
  const { unconfirmed } = reports;
  expect(unconfirmed).toMatchObject({ capture_incomplete: true, capture_delivery: { status: 'UNCONFIRMED' }, flow_count: 0 });
  const { rerender } = render(lens(unconfirmed));
  const region = screen.getByRole('region');
  expect(region).toHaveTextContent('Evaluated IPs: 0');
  expect(region).toHaveTextContent('Flow batch delivery is unconfirmed');
  expect(region).toHaveTextContent('Short windows can miss intermittent activity');
  rerender(lens(unconfirmed, 'ko'));
  expect(region).toHaveTextContent('Flow 배치 전달 완료를 확인할 수 없습니다');
  expect(region).toHaveTextContent('관측 시간이 짧으면');
  const delivery = { version: 'capture-delivery-v1', scope: 'FLOW_DATASET', status: 'PARTIAL',
    dataset_id: capped.dataset_id, sensors: [{ streams: [{ missing_sequences: 2 }] }] };
  const child = { ...capped, mode: 'REANALYSIS', capture_incomplete: true, capture_delivery: delivery };
  rerender(lens(child));
  expect(region).toHaveTextContent('Flow batch delivery is partial');
  expect(region).toHaveTextContent('Missing batch sequences');
  rerender(lens(child, 'ko'));
  expect(region).toHaveTextContent('일부 Flow 배치');
  expect(region).toHaveTextContent('배치 순번 누락');
  rerender(lens({ ...child, capture_delivery: { ...delivery, dataset_id: 'foreign' } } as Job));
  expect(region).toHaveTextContent('Flow batch delivery is unconfirmed');
  expect(region).not.toHaveTextContent('Missing batch sequences');
  rerender(lens({ ...capped, mode: 'LIVE' }));
  expect(region).toHaveTextContent('Flow batch delivery is unconfirmed');
  rerender(lens({ ...capped, warnings: unconfirmed.warnings }));
  expect(region).toHaveTextContent('Flow batch delivery is unconfirmed');
  rerender(lens({ ...capped, warnings: ['untrusted'] }));
  expect(region).not.toHaveTextContent(/Flow batch delivery|untrusted/);
  expect(region).toHaveTextContent('Short windows can miss intermittent activity');
});

it('carries saved source limitations independently of policy counts without treating missing data as zero', () => {
  const delivery = { version: 'capture-delivery-v1', scope: 'FLOW_DATASET', status: 'PARTIAL', dataset_id: capped.dataset_id,
    sensors: [{ streams: [{ missing_sequences: null }, { status: 'UNCONFIRMED', queue_losses: 1 }] }] };
  const gaps = { ...capped, capture_incomplete: true, capture_delivery: delivery,
    capture_limit: { discarded_packets: 12 }, capture_quality: { dropped_packet_count: 2, clock_skew_detected: true },
    source: { skipped_packet_count: 1 }, c2_policy_coverage: null };
  const { rerender } = render(lens(gaps));
  const region = screen.getByRole('region');
  expect(region).toHaveTextContent('Flow batch delivery is partial');
  expect(region).toHaveTextContent('Some streams are unconfirmed');
  expect(region).toHaveTextContent('Capture loss reported');
  expect(region).toHaveTextContent('Sensor clock skew');
  expect(region).toHaveTextContent('Packet limit reached');
  expect(region).toHaveTextContent('Parser skipped packets');
  expect(region).not.toHaveTextContent('Missing batch sequences');
  rerender(lens(gaps, 'ko'));
  expect(region).toHaveTextContent('캡처 손실');
  expect(region).toHaveTextContent('센서 시계 오차');
  expect(region).toHaveTextContent('패킷 한도');
  expect(region).toHaveTextContent('파싱에서 제외된 패킷');
  const inherited = { ...reports.legacy, capture_incomplete: true };
  rerender(lens(inherited));
  expect(region).toHaveTextContent('Incomplete capture');
  const available = { ...reports.legacy, capture_incomplete: false,
    capture_delivery: { ...delivery, status: 'COMPLETE', sensors: [{ streams: [{ missing_sequences: 0, queue_losses: 0 }] }] },
    source: { skipped_packet_count: 0 }, capture_quality: { dropped_packet_count: 0, clock_skew_detected: false } };
  rerender(lens(available));
  expect(region).not.toHaveTextContent(/Flow batch delivery|Capture loss|Sensor clock|Incomplete capture|Parser skipped|Packet limit/);
});

it('does not repair malformed zero counts or inconsistent saved settings on a legacy selection', () => {
  for (const key of ['eligible_count', 'selected_count']) {
    expectUnverified({ ...reports.zero, c2_policy_coverage: { ...reports.zero.c2_policy_coverage as object, [key]: -0 } });
  }
  for (const change of [{ minimum_candidate_score: false }, { single_host_detection_enabled: 1 },
    { command_correlation_window_seconds: -1 }, { c2_policy_version: 'unknown' }]) {
    expectUnverified({ ...reports.legacy, analysis: { ...reports.legacy.analysis, ...change } });
  }
  expectUnverified({ ...capped, dataset_id: ' padded' });
});

it('labels the coverage section for heading navigation and keeps caveats outside disclosures', () => {
  render(lens(reports.truncated, 'ko'));
  const region = screen.getByRole('region', { name: '탐지 범위' });
  const heading = within(region).getByRole('heading', { name: '탐지 범위', level: 3 });
  expect(heading).toBeVisible();
  expect(region).toHaveAttribute('lang', 'ko');
  expect(region.querySelector('details, [hidden], [aria-hidden=true]')).toBeNull();
});
