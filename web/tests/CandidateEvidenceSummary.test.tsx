import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { api } from '../src/api';
import type { Candidate } from '../src/candidate';
import CandidateDetail from '../src/CandidateDetail';

const candidate: Candidate = {
  id: 'detail-example', job_id: 'job-a', candidate_ip: '203.0.113.17', candidate_kind: 'C2',
  score: 71, severity: 'HIGH', flow_count: 7, packet_count: 25, byte_count: 512,
  current_verdict: { id: 'decision', verdict: 'FALSE_POSITIVE', confidence: 'HIGH', note: 'Expected service', created_by: 'Reviewer', created_at: '2026-02-01T00:00:00Z' },
  workflow_status: 'FALSE_POSITIVE', evidence: [{ type: 'PERIODIC_BEACON', contribution: 12 }],
};

function Search() {
  return <output aria-label="Location">{useLocation().search}</output>;
}

function mount(data: Candidate, search = '?q=keep') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  const get = vi.spyOn(api, 'get').mockRejectedValue(new Error('Unexpected read'));
  const post = vi.spyOn(api, 'post').mockRejectedValue(new Error('Unexpected write'));
  client.setQueryData(['candidate', data.id], data);
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[`/candidates/${data.id}${search}`]}>
    <Routes><Route path="/candidates/:id" element={<CandidateDetail/>}/></Routes><Search/>
  </MemoryRouter></QueryClientProvider>);
  return { client, get, post, summary: within(screen.getByRole('region', { name: 'Candidate result summary' })) };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  localStorage.removeItem('c2hunter-report-language');
});

it('keeps the saved detector result separate from the human verdict and on-demand AI in both languages', () => {
  const { summary, get, post } = mount(candidate);
  expect(summary.queryByRole('heading', { name: /규칙 기반 탐지.*C2 검토 후보.*71 · HIGH/ })).toBeVisible();
  expect(summary.getByText('분석가 판정: 오탐')).toBeVisible();
  expect(summary.getByText('오탐 처리 완료')).toBeVisible();
  expect(summary.getByText(/AI: 별도 확인.*안전 판정이 아닙니다/)).toBeVisible();
  expect(summary.getByText(/다음 확인: 탐지 근거를 선택하여 관측 사실과 한계를 검토하세요/)).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByRole('heading', { name: /Rule-based detection.*C2 candidate for review.*71 · HIGH/ })).toBeVisible();
  expect(summary.getByText('Analyst verdict: False positive')).toBeVisible();
  expect(summary.getByText(/AI: Check separately.*not a safety verdict/)).toBeVisible();
  expect(summary.getByText(/Next check: Select evidence/)).toBeVisible();
  expect(summary.getByText('Flows')).toBeVisible();
  expect(screen.getByRole('combobox', { name: 'Report language' })).toHaveValue('en');
  expect(screen.getByLabelText('Location')).toHaveTextContent('?q=keep');
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});

it('labels saved payload-only credit as a weak signal, not a confirmed port match', () => {
  const { summary } = mount({ ...candidate, score: 16, severity: 'LOW', evidence: [{
    type: 'ANALYST_PAYLOAD_SIGNATURE', contribution: 16, warnings: ['payload_only_match_review'],
    metrics: { match_mode: 'PAYLOAD_ONLY', signature_service_port: 443, match_weight: 0.2 },
  }] });
  expect(summary.getByRole('listitem')).toHaveTextContent(/페이로드만 일치.*×0\.2/);
  expect(summary.getByText(/등록 포트와의 일치가 확인되지/)).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByRole('listitem')).toHaveTextContent(/Payload only.*×0\.2/);
  expect(summary.getByText(/registered port was not confirmed/)).toBeVisible();
});

it('counts prefix and SimHash support separately without extrapolating from examples', () => {
  const { summary } = mount({ ...candidate, evidence: [{
    type: 'ANALYST_PAYLOAD_SIGNATURE', contribution: 60, warnings: ['structural_match_review'],
    metrics: { match_mode: 'STRUCTURAL', match_weight: 0.75, matched_flow_count: 23,
      similarity_basis_counts: { SIMHASH: 2, PREFIX: 1, PREFIX_AND_SIMHASH: 20 }, comparisons: [] },
  }, { type: 'ANALYST_PAYLOAD_SIGNATURE', contribution: 60,
    metrics: { match_mode: 'STRUCTURAL', comparisons: [{ prefix_match: true }] } }] });
  const [current, older] = summary.getAllByRole('listitem');
  expect(current).toHaveTextContent(/SimHash만 2.*접두부만 1.*둘 다 20/);
  expect(older).not.toHaveTextContent(/SimHash만|접두부만|둘 다/);
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(current).toHaveTextContent(/SimHash only 2.*prefix only 1.*both 20/);
});

it('ranks the three largest saved contributions without reordering evidence or treating raw score as contribution', () => {
  const evidence = [
    { type: 'COMMON_DESTINATION', raw_score: 95, warnings: ['Limited host coverage'] },
    { type: 'NON_WELL_KNOWN_PORT', contribution: 3 },
    { type: 'MULTI_SENSOR_CONTEXT', contribution: 6 },
    { type: 'PERIODIC_BEACON', contribution: 18.5, description: 'Retained interval pattern', metrics: { period_seconds: 63 } },
    { type: 'PROTOCOL_PAYLOAD_SIMILARITY', contribution: 6 },
  ];
  const { summary, client, get } = mount({ ...candidate, evidence });
  expect(summary.queryByText(/저장된 기여도 순/)).toBeVisible();
  const rows = summary.getAllByRole('listitem');
  expect(rows).toHaveLength(3);
  expect(rows[0]).toHaveTextContent(/#4.*주기적 비콘.*18\.5.*63초/);
  expect(rows[1]).toHaveTextContent(/#3.*다중 센서 관측.*6/);
  expect(rows[2]).toHaveTextContent(/#5.*프로토콜·페이로드 유사성.*6/);
  expect(summary.getByText('Limited host coverage')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByText(/by saved contribution/)).toBeVisible();
  expect(summary.getAllByRole('listitem')[0]).toHaveTextContent(/#4.*Periodic Beacon.*18\.5.*63 s/);
  fireEvent.change(screen.getByLabelText('Evidence selection'), { target: { value: '3' } });
  expect(screen.getByLabelText('Location')).toHaveTextContent('?q=keep&detail=evidence&evidence=3');
  expect(screen.getByRole('region', { name: 'Selected candidate detail' })).toHaveTextContent('Retained interval pattern');
  expect(client.getQueryData<Candidate>(['candidate', candidate.id])?.evidence?.[0].type).toBe('COMMON_DESTINATION');
  expect(get).not.toHaveBeenCalled();
});

it('shows counterevidence, scope and warning meanings even when the source is outside the top three', () => {
  const { summary } = mount({ ...candidate,
    adjustments: [
      { kind: 'LOW_SAMPLE', points: -20, explanation: 'Sparse observations' },
      { kind: 'DETECTOR_WEIGHT_COMMON_DESTINATION', points: 4, explanation: 'Weight' },
      { kind: 'CDN_CLOUD', points: -10, explanation: 'Shared infrastructure' },
    ],
    evidence: [
      { type: 'PERIODIC_BEACON', contribution: 9 },
      { type: 'MULTI_SENSOR_CONTEXT', contribution: 8 },
      { type: 'COMMON_DESTINATION', contribution: 7 },
      { type: 'SINGLE_HOST_BEACON', contribution: 6, warnings: ['single_host_hunting_mode', 'benign_periodic_traffic_possible'] },
      { type: 'TCP_COMMUNICATION_ATTEMPT_PATTERN', contribution: 0, warnings: ['capture_loss_or_asymmetry_possible', 'source warning'] },
    ],
  });
  const limits = summary.queryByRole('region', { name: '반대 근거 및 관측 한계' });
  expect(limits).toBeVisible();
  expect(limits).toHaveTextContent(/이 후보에 보존된 근거만/);
  expect(limits).toHaveTextContent(/표본 부족 감점 -20.*CDN·클라우드 감점 -10/);
  expect(limits).not.toHaveTextContent('가중치');
  expect(limits).toHaveTextContent(/정상 keepalive.*오탐/);
  expect(limits).toHaveTextContent(/캡처 손실.*비대칭/);
  expect(summary.getByText('source warning')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  const coverage = summary.getByRole('region', { name: 'Counterevidence and coverage' });
  expect(coverage).toHaveTextContent(/Low Sample -20.*CDN.*Cloud -10/);
  expect(coverage).toHaveTextContent(/Capture loss.*asymmetric/);
  expect(coverage).toHaveTextContent(/Benign periodic traffic.*false positives/);
  expect(coverage).toHaveTextContent(/this candidate only/);
  expect(coverage).toHaveTextContent('source warning');
});

it.each([
  { kind: 7 }, { kind: null }, { kind: undefined }, { kind: '  ' }, { kind: ['LOW_SAMPLE'] },
  { kind: { toString: null } },
])('preserves a deduction with an invalid imported kind (%j) in both languages', ({ kind }) => {
  const adjustments = [
    { kind, points: -5, explanation: 'Imported adjustment' },
    { kind: 'LOW_SAMPLE', points: -10, explanation: 'Sparse observations' },
  ];
  // Imported JSON can predate the string-only ScoreAdjustment contract.
  const { summary, get, post } = mount({ ...candidate, adjustments } as Candidate);
  expect(summary.getByText('저장된 감점: 점수 조정 -5 · 표본 부족 감점 -10')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByText('Saved deductions: Score adjustment -5 · Low Sample -10')).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '점수 조정 및 작업' }));
  const detail = within(screen.getByRole('region', { name: 'Selected candidate detail' }));
  expect(detail.getByText('Score adjustment · Imported adjustment')).toBeVisible();
  expect(detail.getByText('Low Sample · Sparse observations')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: 'Report language' }), { target: { value: 'ko' } });
  expect(detail.getByText('점수 조정 · Imported adjustment')).toBeVisible();
  expect(detail.getByText('표본 부족 감점 · Sparse observations')).toBeVisible();
  expect(detail.getByText('-5')).toBeVisible();
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});

it('pages a large retained set with native controls, absolute URL indices and one selected detail', () => {
  const evidence = Array.from({ length: 43 }, (_, index) => ({
    type: 'PERIODIC_BEACON', description: `Source row ${index + 1}`, contribution: index,
    warnings: index === 42 ? ['Last row warning'] : [],
  }));
  const { get, post, summary } = mount({ ...candidate, evidence });
  const nav = within(screen.getByRole('navigation', { name: 'Candidate detail selection' }));
  const picker = nav.getByRole('combobox', { name: 'Evidence selection' });
  const choices = () => within(picker).getAllByRole<HTMLOptionElement>('option').filter(option => option.value !== '');
  expect(choices()).toHaveLength(20);
  expect(summary.getByText('Last row warning')).toBeVisible();
  expect(nav.getByRole('status')).toHaveTextContent('근거 1–20 / 43');
  expect(nav.getByRole('button', { name: '이전 근거 페이지' })).toBeDisabled();
  fireEvent.click(nav.getByRole('button', { name: '다음 근거 페이지' }));
  expect(nav.getByRole('status')).toHaveTextContent('근거 21–40 / 43');
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(nav.getByRole('status')).toHaveTextContent('Evidence 21–40 / 43');
  expect(choices()[0]).toHaveTextContent('Evidence 21 · Periodic Beacon');
  fireEvent.click(nav.getByRole('button', { name: 'Next evidence page' }));
  expect(nav.getByRole('button', { name: 'Next evidence page' })).toBeDisabled();
  expect(choices().map(option => option.value)).toEqual(['40', '41', '42']);
  expect(screen.getByLabelText('Location').textContent).toBe('?q=keep');
  fireEvent.change(picker, { target: { value: '42' } });
  expect(screen.getByLabelText('Location').textContent).toBe('?q=keep&detail=evidence&evidence=42');
  const selected = screen.getByRole('region', { name: 'Selected candidate detail' });
  expect(selected).toHaveTextContent('Source row 43');
  expect(selected).toHaveTextContent('Last row warning');
  expect(within(selected).getAllByRole('article')).toHaveLength(1);
  fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
  expect(picker).toHaveFocus();
  expect(choices()[0].value).toBe('40');
  fireEvent.click(nav.getByRole('button', { name: 'Previous evidence page' }));
  expect(choices()).toHaveLength(20);
  expect(choices()[0].value).toBe('20');
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});

it('binds the picker to the deep link and retires its page on evidence replacement even with the same row count', async () => {
  const evidence = Array.from({ length: 55 }, (_, index) => ({ type: 'PERIODIC_BEACON', description: `Original ${index + 1}` }));
  const { client } = mount({ ...candidate, evidence }, '?context=kept&detail=evidence&evidence=52');
  const nav = within(screen.getByRole('navigation', { name: 'Candidate detail selection' }));
  expect(nav.getByRole('status')).toHaveTextContent('근거 41–55 / 55');
  expect(nav.getByLabelText('Evidence selection')).toHaveValue('52');
  expect(screen.getByRole('region', { name: 'Selected candidate detail' })).toHaveTextContent('Original 53');
  await act(async () => { client.setQueryData(['candidate', candidate.id], { ...candidate, evidence, packet_count: 89 }); });
  expect(nav.getByLabelText('Evidence selection')).toHaveValue('52');
  await act(async () => { client.setQueryData(['candidate', candidate.id], {
    ...candidate, evidence: evidence.map(item => ({ ...item, description: 'Different snapshot' })),
  }); });
  expect(await screen.findByText(/Selected evidence is no longer available/)).toBeVisible();
  expect(nav.getByRole('status')).toHaveTextContent('근거 1–20 / 55');
  expect(nav.getByLabelText('Evidence selection')).toHaveValue('');
  expect(screen.getByRole('region', { name: 'Selected candidate detail' })).not.toHaveTextContent('Different snapshot');
  expect(screen.getByLabelText('Location').textContent).toBe('?context=kept&detail=evidence&evidence=52');
});

it('distinguishes unavailable from empty evidence and does not direct users to nonexistent choices', async () => {
  const unavailable: Candidate = { ...candidate, current_verdict: undefined, workflow_status: 'NEEDS_REVIEW',
    flow_count: undefined, packet_count: 0, byte_count: undefined, evidence: undefined, evidence_count: 8 };
  const { summary, client } = mount(unavailable);
  expect(summary.getByText('보존 탐지 신호').closest('article')).toHaveTextContent('확인 불가');
  expect(summary.getByText('흐름').closest('article')).toHaveTextContent('기록 없음');
  expect(summary.getByText('패킷').closest('article')).toHaveTextContent('0');
  expect(summary.getByText('통신량').closest('article')).toHaveTextContent('크기 미기록');
  expect(summary.getByRole('alert')).toHaveTextContent(/보고된 근거 8개.*목록을 확인할 수 없습니다/);
  expect(summary.getByText(/다음 확인: 원본 분석/)).toBeVisible();
  expect(summary.queryByRole('list')).toBeNull();
  expect(screen.queryByLabelText('Evidence selection')).toBeNull();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByRole('alert')).toHaveTextContent(/8 reported.*list unavailable/);
  await act(async () => { client.setQueryData(['candidate', candidate.id], { ...unavailable, evidence: [], evidence_count: 0 }); });
  expect(await summary.findByText('No evidence retained.')).toBeVisible();
  expect(summary.getByText('Retained signals').closest('article')).toHaveTextContent('0');
  expect(summary.queryByRole('alert')).toBeNull();
  expect(summary.queryByText(/Select evidence/)).toBeNull();
  await act(async () => { client.setQueryData(['candidate', candidate.id], { ...candidate, evidence_count: 8 }); });
  expect(await summary.findByRole('alert')).toHaveTextContent(/8 reported.*1 available/);
  expect(summary.getByText(/Next check: Select evidence/)).toBeVisible();
});

it('describes communication-only evidence without calling a zero contribution a C2 signal', () => {
  const { summary, get } = mount({ ...candidate, candidate_kind: 'COMMUNICATION_STATUS', score: 0, severity: 'LOW',
    workflow_status: 'NEEDS_REVIEW', current_verdict: undefined, adjustments: [],
    evidence: [{ type: 'TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE', contribution: 0,
      warnings: ['retry_analysis_incomplete'], metrics: { reason: 'observation_budget_exceeded' } }],
  });
  expect(summary.queryByText('통신 상태 후보')).toBeVisible();
  expect(summary.getByText(/C2 점수에 반영되지 않는 통신 관측/)).toBeVisible();
  expect(summary.getByText(/TCP 재시도 분석이 불완전/)).toBeVisible();
  expect(summary.queryByText(/저장된 기여도 순/)).toBeNull();
  expect(summary.getByText(/다음 확인:.*양방향/)).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.getByRole('heading')).toHaveTextContent(/Communication status only.*0 · LOW/);
  expect(summary.getByText(/not scored as C2/)).toBeVisible();
  expect(summary.getByText(/Next check:.*both directions/)).toBeVisible();
  expect(summary.queryByText(/C2 candidate for review/)).toBeNull();
  expect(get).not.toHaveBeenCalled();
});

it('retains the compact direct jump and switches the open evidence labels without changing its URL or selection', () => {
  const evidence = Array.from({ length: 30 }, (_, index) => ({
    type: 'PERIODIC_BEACON', description: `Saved reason ${index + 1}`, raw_score: index,
  }));
  const { get } = mount({ ...candidate, evidence });
  expect(screen.getByRole('button', { name: '근거 1 · 주기적 비콘' })).toBeVisible();
  const picker = screen.getByLabelText('Evidence selection');
  fireEvent.change(picker, { target: { value: '29' } });
  const panel = within(screen.getByRole('region', { name: 'Selected candidate detail' }));
  expect(panel.getByRole('heading', { name: '탐지 근거' })).toBeVisible();
  expect(panel.getByText('Saved reason 30')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(panel.queryByRole('heading', { name: 'Detection evidence' })).toBeVisible();
  expect(panel.getByText('Saved reason 30')).toBeVisible();
  expect(panel.getByText('Raw score').nextElementSibling).toHaveTextContent('29');
  expect(panel.queryByText('+29')).toBeNull();
  expect(panel.getByText('Contribution not reported')).toBeVisible();
  expect(screen.getByLabelText('Evidence selection')).toBe(picker);
  expect(picker).toHaveValue('29');
  expect(screen.getByLabelText('Location').textContent).toBe('?q=keep&detail=evidence&evidence=29');
  expect(get).not.toHaveBeenCalled();
});

it.each(['ko', 'en'])('keeps warning meanings, source codes and return focus in the narrow %s dialog', language => {
  localStorage.setItem('c2hunter-report-language', language);
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
  const { get, post } = mount({ ...candidate, evidence: [{ type: 'PERIODIC_BEACON',
    warnings: ['clock_skew', 'Legacy limitation'], contribution: 10 }] });
  const opener = screen.getByRole('button', { name: language === 'ko' ? '근거 1 · 주기적 비콘' : 'Evidence 1 · Periodic Beacon' });
  fireEvent.click(opener);
  const dialog = screen.getByRole('dialog', { name: 'Selected candidate detail' });
  expect(dialog).toHaveAttribute('aria-modal', 'true');
  expect(within(dialog).getByRole('heading', { name: 'Selected candidate detail' })).toHaveFocus();
  expect(dialog).toHaveTextContent(language === 'ko' ? /시계 오차/ : /Clock skew/);
  expect(within(dialog).getByText('clock_skew')).toBeVisible();
  expect(within(dialog).getByText('Legacy limitation')).toBeVisible();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Close candidate detail' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(opener).toHaveFocus();
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});

it('does not present a different candidate cached under the selected URL', async () => {
  const { client, get, post } = mount(candidate, '?detail=evidence&evidence=0');
  expect(screen.getByRole('region', { name: 'Selected candidate detail' })).toBeVisible();
  await act(async () => { client.setQueryData(['candidate', candidate.id], {
    ...candidate, id: 'another-record', candidate_ip: '203.0.113.137',
  }); });
  await screen.findByText(/선택한 후보와 저장된 결과가 일치하지 않습니다|203\.0\.113\.137/);
  expect(screen.queryByText('203.0.113.137')).toBeNull();
  expect(screen.getByRole('alert')).toHaveTextContent('선택한 후보와 저장된 결과가 일치하지 않습니다');
  expect(screen.queryByRole('region', { name: 'Candidate result summary' })).toBeNull();
  expect(screen.queryByRole('navigation', { name: 'Candidate detail selection' })).toBeNull();
  expect(screen.getByLabelText('Location').textContent).toBe('?detail=evidence&evidence=0');
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});

it('keeps partial saved external coverage distinct from the analyst result when switching language', () => {
  const { summary, get, post } = mount({ ...candidate,
    threat_intelligence: { origin: 'AUTO', status: 'PARTIAL', summary: {}, providers: {} },
  });
  expect(summary.getByText('자동 조회 부분 완료')).toBeVisible();
  expect(summary.queryByText('미조회')).toBeNull();
  fireEvent.change(screen.getByRole('combobox', { name: '보고서 언어' }), { target: { value: 'en' } });
  expect(summary.queryByText('Automatic TI lookup: Partial')).toBeVisible();
  expect(summary.getByText('Analyst verdict: False positive')).toBeVisible();
  expect(summary.queryByText('Not checked')).toBeNull();
  expect(get).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});
