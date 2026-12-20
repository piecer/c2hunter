import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { JobFlowReviewPanel } from '../src/FlowReview';
import type { Job } from '../src/analysis';
import { api } from '../src/api';
import { captureAuthentication } from '../src/authentication';
import type { Candidate } from '../src/candidate';
import type { Page } from '../src/listData';

type Policy = 'service' | 'legacy';
type Mode = 'delayed' | 'retry' | 'warm' | 'live' | 'stale';
type Row = Candidate & { updated_at?: string };
type Guide = { candidate_ip: string; actual_publication: { status: 'C2' | 'UNKNOWN' | 'NOT_PUBLISHED'; reason: string; retention: string }; recommended_reanalysis: object };
type Snapshot = { queue: Page<Row>; detail: Row; guides: Guide[] };
type History = { job: Job; ids: string[]; labels: { latest: { page: object } }; phases: Record<string, Snapshot> };
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const histories: Record<Policy, History> = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_guidance_returns_fixture.py')], { encoding: 'utf8', timeout: 30000 }));
const action = '추천 설정으로 재분석';
const button = (name: string) => screen.getByRole('button', { name });
const panel = () => screen.queryByRole('region', { name: '탐지 조정 가이드' });

function capture(element: HTMLElement) {
  return (Object.entries(element).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

function gate() {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  return { pending, release };
}

function checkGuide(guide: Guide, index: number) {
  const { status, reason, retention } = guide.actual_publication;
  const text = { C2: 'C2 후보로 게시', NOT_PUBLISHED: '미게시', UNKNOWN: '확인 불가' }[status];
  expect(panel()).toHaveTextContent(`IP ${guide.candidate_ip} · 실제 게시 결과: ${text}`);
  if (reason === 'BELOW_MINIMUM') expect(panel()).toHaveTextContent('최소 후보 점수 미달');
  if (status === 'C2') expect(panel()).toHaveTextContent(retention === 'RETAINED' ? '현재 보존 중' : '게시 후 미보존');
  if (index === 1) expect(button(action)).toBeEnabled();
}

async function overlap(policy: Policy, index: number, mode: Mode, held: boolean) {
  const { job, ids, labels, phases } = histories[policy];
  const deleting = mode === 'delayed' || mode === 'retry';
  const source = phases.plus, target = deleting ? phases.missing : source;
  const id = ids[index], opener = `탐지 조정 가이드 ${id}`;
  const base = `/analysis-jobs/${job.id}`;
  const queue = `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const detail = `${base}/candidates/${source.detail.id}`;
  const key = ['job-candidates', job.id, 1, job.status];
  const preview = ['candidate-queue-preview', captureAuthentication().epoch, job.id, source.detail.id];
  const client = new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 10000, refetchOnWindowFocus: false } } });
  const list = gate(), guide = gate();
  const events: string[] = [], reads: string[] = [], posts: unknown[] = [];
  let stage = 'initial', attempts = 0;
  client.getQueryCache().subscribe(event => {
    if (event.type === 'updated' && event.query.queryKey[0] === 'job-candidates') events.push(event.action.type);
  });
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const snapshot = phases[stage];
    if (url === `/api/v1${queue}`) {
      if (++attempts === 2 && (deleting || mode === 'stale')) {
        await list.pending;
        if (mode === 'retry') throw new TypeError('Interrupted list read');
      }
      // The late request either sampled before the edit or sampled after deletion.
      return Response.json(mode === 'stale' ? snapshot.queue : phases[stage].queue);
    }
    if (url === `/api/v1${detail}`) return Response.json(snapshot.detail);
    if (url.startsWith(`/api/v1${base}/flows?`)) return Response.json(labels.latest.page);
    if (url === `/api/v1${base}/flows/${id}/detection-guidance`) {
      reads.push(stage);
      if (held && reads.length === 1) await guide.pending;
      return Response.json(snapshot.guides[index]);
    }
    if (url === `/api/v1${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Local reanalysis intercepted');
    }
    throw new Error(`Unexpected offline request: ${url}`);
  });
  const project = (queryKey = key, path = queue) => client.fetchQuery({ queryKey, queryFn: () => api.get(path), staleTime: 0 });
  const mount = () => render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
    <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
  </MemoryRouter></QueryClientProvider></StrictMode>);
  await project();
  if (mode !== 'warm') mount();
  const pending = deleting || mode === 'stale' ? project() : undefined;
  if (pending) expect(client.isFetching({ queryKey: key })).toBe(1);
  stage = 'plus';
  await act(async () => { await project(preview, detail); });
  expect(client.getQueryData(key)).toEqual(phases.initial.queue);
  expect(client.getQueryData(preview)).toEqual(source.detail);
  expect(phases.initial.queue.items[0].updated_at).toBeUndefined();
  expect(source.detail.updated_at).toBeTruthy();
  expect(source.queue.items[0].updated_at).toBe(source.detail.updated_at);
  if (mode === 'warm') mount();
  const open = await screen.findByRole('button', { name: opener });
  const old = [capture(open)];
  fireEvent.click(open);
  await waitFor(() => expect(reads).toEqual(['plus']));
  if (held) await waitFor(() => expect(button(opener)).toBeDisabled());
  if (!held) {
    const send = await screen.findByRole('button', { name: action });
    checkGuide(source.guides[index], index);
    if (index === 1) old.push(capture(send));
    old.push(capture(button('가이드 닫기')));
  }
  fireEvent.click(button(`Mark benign ${id}`));
  const draft = screen.getByLabelText('Analyst note');
  fireEvent.change(draft, { target: { value: 'Keep this draft' } });
  if (deleting) {
    expect(target.queue.total).toBe(0);
    expect(target.guides[index].actual_publication).not.toEqual(source.guides[index].actual_publication);
    stage = 'missing';
  }
  await act(async () => { list.release(); await (pending ?? project()); });
  expect(client.getQueryData(key)).toEqual(mode === 'stale' ? phases.initial.queue : target.queue);
  await act(async () => { guide.release(); });
  // Query settles before the observer notification that commits the result.
  await waitFor(() => {
    expect(client.isMutating()).toBe(0);
    expect(button(opener)).toBeEnabled();
  });
  const delivered = !!panel();
  await act(async () => { await project(); });
  expect(client.getQueryData(key)).toEqual(target.queue);
  expect(attempts).toBe(mode === 'retry' ? 4 : 3);
  expect(events).toEqual(['fetch', 'success', 'fetch', ...(mode === 'retry' ? ['failed'] : []), 'success', 'fetch', 'success']);
  expect([delivered, !!panel()]).toEqual([!deleting, !deleting]);
  expect(screen.getByLabelText('Analyst note')).toBe(draft);
  expect(draft).toHaveValue('Keep this draft');
  expect(button(opener)).toBeEnabled();
  if (deleting) {
    await act(async () => old.forEach(click => click()));
    expect(reads).toEqual(['plus']);
    expect(posts).toEqual([]);
    fireEvent.click(button(opener));
    await screen.findByRole('button', { name: action });
    await act(async () => old.forEach(click => click()));
  }
  checkGuide(target.guides[index], index);
  expect(reads).toEqual(deleting ? ['plus', 'missing'] : ['plus']);
  expect(posts).toEqual([]);
  if (index === 1) {
    fireEvent.click(button(action));
    await screen.findByText('Local reanalysis intercepted');
    expect(posts).toEqual([{ idempotency_key: expect.any(String), ...target.guides[index].recommended_reanalysis }]);
  }
}

for (const held of [false, true]) {
  for (const mode of ['delayed', 'warm', 'live'] as const) {
    it.each([['service', 0], ['service', 1], ['legacy', 0], ['legacy', 1]] as const)(
      `${mode} queue after preview: %s peer %i, held=${held}`, (policy, index) => overlap(policy, index, mode, held));
  }
  it.each(['legacy', 'service'] as const)(`automatic retry accepts empty %s queue, held=${held}`,
    policy => overlap(policy, 1, 'retry', held));
  it(`a delayed pristine queue keeps the edited sibling guide, held=${held}`,
    () => overlap('service', 1, 'stale', held));
}
