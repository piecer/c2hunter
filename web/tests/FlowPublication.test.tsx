import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { useRef } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { FlowReviewPanel, JobFlowReviewPanel } from '../src/FlowReview';
import { useCandidateDetailSelection } from '../src/useCandidateDetailSelection';

const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
type Guidance = { flow_id: string; candidate_ip: string; initially_detected: boolean; rescore_candidate_present?: boolean; actual_publication?: unknown };
type ReviewRow = { flow_id: string; job_id: string; external_ip: string };
type Reports = Record<'capped' | 'excluded' | 'deleted' | 'none0' | 'none5' | 'below', Guidance> & Record<'conflict' | 'later', ReviewRow>;
const reports: Reports = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_publication_fixture.py')], { encoding: 'utf8', timeout: 30000 }));

const job = { id: 'review', name: 'Review', dataset_id: 'fixture', status: 'COMPLETED', analysis: { module: 'c2' } };

async function openGuide(report: Guidance, source = report) {
  const flow = {
    flow_id: source.flow_id, job_id: job.id, timestamp: '2026-01-01T00:00:00Z', protocol: 'TCP', direction: 'OUTBOUND',
    source_ip: '10.0.0.1', destination_ip: source.candidate_ip, external_ip: source.candidate_ip, current_label: { verdict: 'C2' },
  };
  const path = `/api/v1/analysis-jobs/${job.id}/flows`;
  vi.stubGlobal('fetch', async (url: string) => {
    if (url.startsWith(`${path}?`)) return Response.json({ items: [flow], page: 1, page_size: 50, total: 1 });
    if (url === `${path}/${flow.flow_id}/detection-guidance`) return Response.json(report);
    throw new Error(`Unexpected request: ${url}`);
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><JobFlowReviewPanel job={job} onInvestigate={() => {}}/></MemoryRouter></QueryClientProvider>);
  fireEvent.click(await screen.findByRole('button', { name: `탐지 조정 가이드 ${flow.flow_id}` }));
  return screen.findByRole('region', { name: '탐지 조정 가이드' });
}

const candidate = { id: 'winner', job_id: job.id, candidate_ip: reports.later.external_ip, score: 0, severity: 'LOW', evidence: [] };

function CandidateReview() {
  const navigation = useCandidateDetailSelection(candidate, false, useRef<HTMLElement | null>(null));
  return <FlowReviewPanel candidate={candidate} navigation={navigation}/>;
}

const page = (row: ReviewRow) => ({ items: [row], page: 1, page_size: 50, total: 1 });

it.each(['job', 'candidate'])('shows an unresolved label instead of offering guidance: %s', async kind => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['candidate', candidate.id], candidate);
  vi.stubGlobal('fetch', async () => Response.json(page(reports.later)));
  render(<QueryClientProvider client={client}><MemoryRouter>
    {kind === 'job' ? <JobFlowReviewPanel job={job} onInvestigate={() => {}}/> : <CandidateReview/>}
  </MemoryRouter></QueryClientProvider>);
  const id = reports.later.flow_id;
  if (kind === 'candidate') fireEvent.click(await screen.findByRole('button', { name: `Inspect flow ${id}` }));
  const guide = { name: `탐지 조정 가이드 ${id}` };
  expect(await screen.findByRole('button', guide)).toBeVisible();
  await act(async () => {
    client.setQueriesData({ queryKey: [`${kind}-flows`, job.id] }, page(reports.conflict));
  });
  const unresolved = await screen.findAllByText('Unresolved label');
  expect(unresolved).toHaveLength(kind === 'job' ? 1 : 2);
  for (const marker of unresolved) expect(marker).toBeVisible();
  expect(screen.queryByText('Unreviewed')).not.toBeInTheDocument();
  expect(screen.queryByText('C2')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', guide)).not.toBeInTheDocument();
});

it.each(['none0', 'none5'] as const)('does not score absent rescore evidence: %s', async key => {
  const report = reports[key];
  const panel = await openGuide(report);
  expect(within(panel).getAllByRole('heading', { level: 4 })[1]).toHaveTextContent('모의 재평가 · 근거 없음');
  expect(panel).not.toHaveTextContent(/점수 기준 미충족|현재 \d+점|\d+점 부족|예상 \d+점/);
  expect(panel).toHaveTextContent('새 탐지 조건이 필요합니다');
  expect(within(panel).getByRole('button', { name: '추천 설정으로 재분석' })).toBeDisabled();
  expect(report.rescore_candidate_present).toBe(false);
});

it.each([
  ['capped', '점수 기준 충족', '현재 0점 · 후보 기준 0점'],
  ['below', '점수 기준 미충족', '현재 0점 · 후보 기준 5점 · 5점 부족'],
  ['excluded', '정책으로 억제됨', '현재 0점 · 후보 기준 0점'],
] as const)('keeps an actual zero rescore distinct from missing evidence: %s', async (key, outcome, score) => {
  const report = reports[key];
  const panel = await openGuide(report);
  expect(within(panel).getByRole('heading', { name: `모의 재평가 · ${outcome}` })).toBeVisible();
  expect(within(panel).getByText(score)).toBeVisible();
  expect(report.rescore_candidate_present).toBe(true);
});

it.each([
  ['capped', true, '미게시', '사유: 상위 후보 수 제한 · 당시 점수 0점 · 현재 미보존', '점수 기준 충족'],
  ['excluded', false, 'C2 후보로 게시', '당시 점수 0점 · 게시 후 제외', '정책으로 억제됨'],
  ['deleted', true, 'C2 후보로 게시', '당시 점수 0점 · 게시 후 미보존', '점수 기준 충족'],
] as const)('leads with the saved IP result, not the simulated threshold: %s', async (key, threshold, status, detail, simulated) => {
  const report = reports[key];
  expect(report.initially_detected).toBe(threshold);
  const panel = await openGuide(report);
  expect(panel).not.toHaveTextContent(/최초 분석|실제 탐지 근거|0점 부족/);
  expect(panel).toHaveTextContent('이 Flow나 서비스의 C2 판정이 아닙니다');
  const headings = within(panel).getAllByRole('heading', { level: 4 });
  expect(headings[0]).toHaveTextContent(`IP ${report.candidate_ip} · 실제 게시 결과: ${status}`);
  expect(within(panel).getByText(detail)).toBeVisible();
  expect(headings[1]).toHaveTextContent(`모의 재평가 · ${simulated}`);
  expect(within(panel).getByRole('heading', { name: '모의 재평가에 따른 권장 변경' })).toBeVisible();
  expect(within(panel).getAllByRole('button')).toHaveLength(2);
});

it.each([
  ['C2', 'PUBLISHED', 84, 'RETAINED', 'C2 후보로 게시', '당시 점수 84점 · 현재 보존 중'],
  ['C2', 'PUBLISHED', null, 'RETAINED', 'C2 후보로 게시', '당시 점수 확인 불가 · 현재 보존 중'],
  ['COMMUNICATION_STATUS', 'COMMUNICATION_STATUS', 0, 'RETAINED', '통신 상태 후보로 게시', '당시 점수 0점 · 현재 보존 중'],
  ['COMMUNICATION_STATUS', 'COMMUNICATION_STATUS', null, 'EXCLUDED', '통신 상태 후보로 게시', '당시 점수 확인 불가 · 게시 후 제외'],
  ['NOT_PUBLISHED', 'BELOW_MINIMUM', 9, 'NOT_RETAINED', '미게시', '사유: 최소 후보 점수 미달 · 당시 점수 9점 · 현재 미보존'],
  ['NOT_PUBLISHED', 'POLICY_FILTERED', null, 'NOT_RETAINED', '미게시', '사유: 당시 정책으로 제외 · 현재 미보존'],
  ['NOT_PUBLISHED', 'NO_POST_GATE_EVIDENCE', null, 'NOT_RETAINED', '미게시', '사유: 탐지 조건 통과 후 남은 근거 없음 · 현재 미보존'],
  ['NOT_PUBLISHED', 'UNKNOWN', null, 'NOT_RETAINED', '미게시', '사유: 확인 불가 · 현재 미보존'],
] as const)('keeps %s/%s (score %s) distinct from a positive rescore', async (status, reason, score, retention, outcome, detail) => {
  const report = { ...reports.capped, current_score: 35, minimum_candidate_score: 20,
    actual_publication: { scope: 'IP', status, reason, retention, score } };
  const panel = await openGuide(report);
  expect(within(panel).getAllByRole('heading', { level: 4 })[0]).toHaveTextContent(`실제 게시 결과: ${outcome}`);
  expect(within(panel).getByText(detail)).toBeVisible();
  expect(within(panel).getByRole('heading', { name: '모의 재평가 · 점수 기준 충족' })).toBeVisible();
  expect(within(panel).getByText('현재 35점 · 후보 기준 20점')).toBeVisible();
  expect(panel).not.toHaveTextContent('당시 점수 35점');
});

const legacy = {
  flow_id: 'old', candidate_ip: '192.0.2.5', initially_detected: false, suppressed_by_policy: false,
  current_score: 5, minimum_candidate_score: 20, score_gap: 15, conditions: [], adjustments: [], recommendations: [], warnings: [],
};
const published = { scope: 'IP', status: 'C2', reason: 'PUBLISHED', retention: 'RETAINED', score: 70 };

it.each([
  ['old response', legacy],
  ['unknown', { actual_publication: { scope: 'IP', status: 'UNKNOWN', reason: 'UNKNOWN', retention: 'UNKNOWN', score: null } }],
  ['null', { actual_publication: null }],
  ['non-IP', { actual_publication: { ...published, scope: 'FLOW' } }],
  ['wrong reason', { actual_publication: { ...published, reason: 'TOP_N_CAP' } }],
  ['wrong retention', { actual_publication: { ...published, retention: ['RETAINED'] } }],
  ['invalid score', { actual_publication: { ...published, score: true } }],
  ['missing score', { actual_publication: { ...published, score: undefined } }],
  ['unexpected field', { actual_publication: { ...published, extra: 'untrusted' } }],
  ['unknown code', { actual_publication: { ...published, status: 'untrusted' } }],
  ['other flow', { actual_publication: published, flow_id: 'other' }],
  ['other IP', { actual_publication: published, candidate_ip: '192.0.2.9' }],
] as const)('does not infer publication from the manual label or score: %s', async (_, change) => {
  const panel = await openGuide({ ...legacy, ...change }, legacy);
  expect(panel).toHaveTextContent('IP 192.0.2.5 · 실제 게시 결과: 확인 불가');
  expect(panel).toHaveTextContent('사유와 보존 상태를 확인할 수 없습니다.');
  expect(panel).not.toHaveTextContent(/최초 분석|미게시|후보로 게시|당시 점수|untrusted|192\.0\.2\.9/);
  expect(panel).toHaveTextContent('모의 재평가 · 점수 기준 미충족');
  expect(panel).toHaveTextContent('현재 5점 · 후보 기준 20점 · 15점 부족');
});
