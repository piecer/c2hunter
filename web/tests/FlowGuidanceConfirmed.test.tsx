import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { JobFlowReviewPanel } from '../src/FlowReview';
import type { Job } from '../src/analysis';
import { api } from '../src/api';
import { captureAuthentication } from '../src/authentication';
import type { Candidate } from '../src/candidate';
import type { Page } from '../src/listData';

type Policy = 'service' | 'legacy' | 'above';
type Phase = 'initial' | 'first' | 'restored' | 'second' | 'unchanged' | 'repaired' | 'review';
type Row = Candidate & { updated_at?: string };
type Guide = { candidate_ip: string; actual_publication: { status: 'C2' | 'NOT_PUBLISHED' | 'UNKNOWN' }; recommended_reanalysis: object };
type Snapshot = { queue: Page<Row>; detail: Row; guides: Guide[] };
type History = { job: Job; ids: string[]; page: object; phases: Record<Phase, Snapshot> };
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const histories: Record<Policy, History> = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_guidance_confirmed_fixture.py')], { encoding: 'utf8', timeout: 30000 }));
const action = '추천 설정으로 재분석';
const opener = (id: string) => screen.getByLabelText(`탐지 조정 가이드 ${id}`);
const panel = (id: string) => document.getElementById(`detection-guidance-${id}`)?.closest('section');

function capture(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

function review(policy: Policy) {
  const { job, ids, page, phases } = histories[policy];
  const cid = phases.initial.detail.id;
  const base = `/analysis-jobs/${job.id}`;
  const queue = `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const preview = `${base}/candidates/${cid}`;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10000 } } });
  const reads: string[] = [], posts: unknown[] = [];
  let phase: Phase = 'initial';
  let delay: Promise<void> | undefined;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const snapshot = phases[phase];
    if (url === `/api/v1${queue}`) return Response.json(snapshot.queue);
    if (url === `/api/v1${preview}`) return Response.json(snapshot.detail);
    if (url.startsWith(`/api/v1${base}/flows?`)) return Response.json(page);
    const index = ids.findIndex(id => url === `/api/v1${base}/flows/${id}/detection-guidance`);
    if (index !== -1) {
      reads.push(`${phase}:${index}`);
      await delay;
      return Response.json(snapshot.guides[index]);
    }
    if (url === `/api/v1${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Reanalysis intercepted locally');
    }
    throw new Error(`Unexpected fixture request: ${url}`);
  });
  const mount = async () => {
    render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
      <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
    </MemoryRouter></QueryClientProvider></StrictMode>);
    await screen.findByLabelText(`탐지 조정 가이드 ${ids[1]}`);
  };
  const project = async (next: Phase, detail: boolean, onAccepted?: () => void) => {
    phase = next;
    const queryKey = detail ? ['candidate-queue-preview', captureAuthentication().epoch, job.id, cid] : ['job-candidates', job.id, 1, job.status];
    await act(async () => {
      await client.fetchQuery({ queryKey, queryFn: () => api.get(detail ? preview : queue), staleTime: 0 });
      expect(client.getQueryData(queryKey)).toEqual(phases[next][detail ? 'detail' : 'queue']);
      onAccepted?.();
    });
  };
  const send = () => within(panel(ids[1])!).getByRole('button', { name: action });
  const check = (at: Phase) => {
    phases[at].guides.forEach(({ candidate_ip, actual_publication }, index) => {
      const text = { C2: 'C2 후보로 게시', NOT_PUBLISHED: '미게시', UNKNOWN: '확인 불가' }[actual_publication.status];
      expect(panel(ids[index])).toHaveTextContent(`IP ${candidate_ip} · 실제 게시 결과: ${text}`);
      if (actual_publication.status === 'C2') expect(panel(ids[index])).toHaveTextContent('현재 보존 중');
    });
    expect(send()).toBeEnabled();
  };
  const open = async (at: Phase, held = false) => {
    phase = at;
    let release!: () => void;
    delay = held ? new Promise<void>(resolve => { release = resolve; }) : undefined;
    const count = reads.length;
    const old = ids.map(id => capture(opener(id)));
    ids.forEach(id => fireEvent.click(opener(id)));
    await waitFor(() => expect(reads.slice(count)).toEqual([`${at}:0`, `${at}:1`]));
    const settle = async () => {
      if (held) await act(async () => { release(); });
      await waitFor(() => {
        expect(client.isMutating()).toBe(0);
        ids.forEach(id => expect(opener(id)).toBeEnabled());
      });
    };
    let reanalyze: (() => void) | undefined;
    if (held) await waitFor(() => ids.forEach(id => expect(opener(id)).toBeDisabled()));
    else {
      await settle();
      await waitFor(() => check(at));
      reanalyze = capture(send());
      old.push(reanalyze, capture(within(panel(ids[1])!).getByRole('button', { name: '가이드 닫기' })));
    }
    return { settle, old, reanalyze };
  };
  const submit = async () => {
    fireEvent.click(send());
    await screen.findByText('Reanalysis intercepted locally');
    expect(posts).toEqual([{ idempotency_key: expect.any(String), ...phases[phase].guides[1].recommended_reanalysis }]);
  };
  return { mount, ids, phases, open, project, reads, posts, check, submit };
}

for (const detail of [false, true]) {
  for (const held of [false, true]) {
    it.each(['service', 'legacy'] as const)(`%s: new edit after both projections confirmed, preview=${detail}, held=${held}`, async policy => {
      const t = review(policy);
      const { initial, first, restored, second } = t.phases;
      const edited = policy === 'service' ? 65 : 4;
      expect([initial, first, restored, second].map(s => s.detail.score)).toEqual([60, edited, 60, edited]);
      expect(second.detail.updated_at! > first.detail.updated_at!).toBe(true);
      expect(restored.guides.map(g => g.actual_publication.status)).toEqual(['C2', 'NOT_PUBLISHED']);
      expect(second.guides.map(g => g.actual_publication.status)).toEqual(['UNKNOWN', 'UNKNOWN']);
      await t.project('initial', detail);
      await t.mount();
      await t.project('first', !detail);
      await t.open('first');
      await t.project('first', detail); // Exact stamp, even though the local baseline differs.
      t.check('first');
      // Both lists still show the first edit. Only the guides sample the restored state.
      const restoredRead = await t.open('restored', held);
      fireEvent.click(screen.getByLabelText(`Mark benign ${t.ids[1]}`));
      const draft = screen.getByLabelText('Analyst note');
      fireEvent.change(draft, { target: { value: 'Review later' } });
      await t.project('second', detail, restoredRead.reanalyze);
      await restoredRead.settle();
      expect({ visible: t.ids.map(id => !!panel(id)), writes: t.posts.length }).toEqual({ visible: [false, false], writes: 0 });
      const invokeOld = () => act(async () => { restoredRead.old.forEach(call => call()); });
      await invokeOld();
      expect(t.reads).toEqual(['first:0', 'first:1', 'restored:0', 'restored:1']);
      await t.open('second');
      await t.project('second', !detail);
      await invokeOld();
      t.check('second');
      expect(t.reads).toEqual(['first:0', 'first:1', 'restored:0', 'restored:1', 'second:0', 'second:1']);
      expect(t.posts).toEqual([]);
      expect(screen.getByLabelText('Analyst note')).toBe(draft);
      expect(draft).toHaveValue('Review later');
      await t.submit();
    });
  }

  it(`a warm pair already shows the edited score before the only guide reads, preview=${detail}`, async () => {
    const t = review('service');
    await t.project('first', !detail);
    await t.project('first', detail);
    await t.mount();
    const read = await t.open('restored');
    await t.project('second', detail, read.reanalyze);
    expect(t.ids.map(id => !!panel(id))).toEqual([false, false]);
    expect(t.posts).toEqual([]);
    await t.open('second');
    await t.submit();
  });

  it(`a warm service winner confirms the same original score across a workflow touch, preview=${detail}`, async () => {
    const t = review('service');
    await t.project('repaired', !detail);
    await t.project('repaired', detail);
    await t.mount();
    await t.open('repaired');
    expect(panel(t.ids[0])).toHaveTextContent('당시 점수 60점');
    await t.project('review', detail);
    t.check('review');
    await t.submit();
  });

  it(`keeps a legacy sibling above the saved minimum, preview=${detail}`, async () => {
    const t = review('above');
    await t.project('initial', detail);
    await t.mount();
    await t.project('first', !detail);
    await t.project('first', detail);
    await t.open('restored');
    await t.project('second', detail);
    expect(t.phases.second.detail.score).toBe(65);
    expect(t.phases.second.guides[1]).toEqual(t.phases.restored.guides[1]);
    expect(panel(t.ids[1])).toHaveTextContent('실제 게시 결과: 미게시');
    expect(t.reads).toEqual(['restored:0', 'restored:1']);
    await t.submit();
  });

  it.each(['service', 'legacy'] as const)(`%s: keeps consistent reads across zero adjustment and workflow metadata, preview=${detail}`, async policy => {
    const t = review(policy);
    await t.project('initial', detail);
    await t.mount();
    await t.project('second', !detail);
    await t.project('second', detail);
    const read = await t.open('second', detail);
    await t.project('unchanged', detail);
    await read.settle();
    t.check('unchanged');
    await t.project('repaired', !detail);
    await t.project('repaired', detail);
    await t.open('repaired');
    await t.project('review', detail);
    t.check('review');
    expect(t.reads).toEqual(['second:0', 'second:1', 'repaired:0', 'repaired:1']);
    await t.submit();
  });
}
