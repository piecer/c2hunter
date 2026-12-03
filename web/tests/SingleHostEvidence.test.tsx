import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { api } from '../src/api';
import CandidateQueueWarnings from '../src/CandidateQueueWarnings';

const candidate = {
  id: 'single-host-candidate', job_id: 'single-host-job', candidate_ip: '203.0.113.9', score: 60, severity: 'HIGH',
  hosts: ['10.0.0.5'], sensors: ['sensor-a'],
  evidence: [{
    type: 'SINGLE_HOST_BEACON', detector: 'single_host_composite_beacon', contribution: 60,
    description: 'Host-scoped qualified composite beacon',
    metrics: { detection_scope: 'HOST', internal_host: '10.0.0.5', service_port: 443 },
    warnings: ['single_host_hunting_mode', 'benign_periodic_traffic_possible', 'legacy_warning'],
  }],
  adjustments: [
    { kind: 'SINGLE_HOST_HUNTING_MODE', points: 0, explanation: 'Qualified composite evidence excludes the population single-host penalty.' },
    { kind: 'SINGLE_HOST', points: -10, explanation: 'Legacy single-host penalty' },
    { kind: 'LOW_SAMPLE', points: -5, explanation: 'Legacy low-sample penalty' },
  ],
};

function mount() {
  localStorage.setItem('c2hunter-token', 'single-host-evidence-test');
  vi.spyOn(api, 'get').mockImplementation(async path => path === '/candidates/single-host-candidate' ? candidate : { items: [] });
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/candidates/single-host-candidate']}><App/></MemoryRouter></QueryClientProvider>);
}

it('labels the zero-point hunting adjustment without changing legacy penalty labels', async () => {
  mount();
  fireEvent.click(await screen.findByRole('button', { name: '점수 조정 및 작업' }));
  const adjustment = screen.getByTitle('SINGLE_HOST_HUNTING_MODE');
  expect(adjustment).toHaveTextContent('단일 호스트 탐지 모드 · Qualified composite evidence excludes the population single-host penalty.');
  expect(within(adjustment.closest('li')!).getByText('0', { exact: true })).toBeVisible();
  expect(screen.getByTitle('SINGLE_HOST')).toHaveTextContent('단일 호스트 감점 · Legacy single-host penalty');
  expect(screen.getByTitle('LOW_SAMPLE')).toHaveTextContent('표본 부족 감점 · Legacy low-sample penalty');
});

it('identifies the independent host scope alongside the source host and service port', async () => {
  mount();
  fireEvent.click(await screen.findByRole('button', { name: '근거 1 · 단일 호스트 비콘' }));
  const evidence = screen.getByRole('heading', { name: '탐지 근거' }).closest('section')!;
  expect(within(evidence).getByTitle('detection_scope')).toHaveTextContent('탐지 범위호스트별 검사');
  expect(within(evidence).getByTitle('internal_host')).toHaveTextContent('내부 호스트10.0.0.5');
  expect(within(evidence).getByTitle('service_port')).toHaveTextContent('서비스 포트443');
});

it('explains opt-in and benign-periodic warnings in candidate summary and evidence details while retaining unknown warnings', async () => {
  mount();
  const summary = await screen.findByRole('region', { name: 'Candidate result summary' });
  for (const text of [/Single-host hunting mode:/, /Benign periodic traffic.*false positives/, /내부 호스트별로 독립 검사/, /정상 keepalive.*오탐/]) expect(summary).toHaveTextContent(text);
  expect(within(summary).getByText('legacy_warning', { exact: true })).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '근거 1 · 단일 호스트 비콘' }));
  const evidence = screen.getByRole('heading', { name: '탐지 근거' }).closest('section')!;
  expect(within(evidence).getByTitle('single_host_hunting_mode')).toHaveTextContent('Single-host hunting mode:');
  expect(within(evidence).getByTitle('benign_periodic_traffic_possible')).toHaveTextContent(/false positives/);
  expect(within(evidence).getByText('legacy_warning', { exact: true })).toBeVisible();
});

it.each(['en', 'ko'] as const)('queue explains single-host evidence warnings in %s while keeping source codes reachable', language => {
  render(<CandidateQueueWarnings evidence={candidate.evidence} language={language}/>);
  const region = screen.getByRole('region', { name: language === 'en' ? 'Evidence limitations' : '근거 관측 한계' });
  expect(region).toHaveTextContent(language === 'en' ? 'Single-host hunting mode:' : '단일 호스트 탐지 모드:');
  expect(region).toHaveTextContent(language === 'en' ? 'Benign periodic traffic, including keepalives, can produce false positives.' : '정상 keepalive 등 주기 통신으로 인한 오탐 가능성이 있습니다.');
  fireEvent.click(within(region).getByRole('button', { name: language === 'en' ? 'Show all evidence warnings' : '모든 근거 경고 보기' }));
  for (const warning of candidate.evidence[0].warnings) expect(within(region).getByText(warning, { exact: true })).toBeVisible();
});
