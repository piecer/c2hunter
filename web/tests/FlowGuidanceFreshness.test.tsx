import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode, useRef } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { api } from '../src/api';
import type { Candidate } from '../src/candidate';
import CandidateQueuePreview from '../src/CandidateQueuePreview';
import { FlowReviewPanel, JobFlowReviewPanel } from '../src/FlowReview';
import { useCandidateDetailSelection } from '../src/useCandidateDetailSelection';

type Kind = 'job' | 'candidate';
type Phase = 'valid' | 'benign' | 'conflict' | 'empty' | 'renewed' | 'restored' | 'excluded' | 'adjusted';
type Snapshot = { page: { items: { flow_id: string }[] }; saved?: unknown; detail?: Candidate & { excluded?: boolean };
  queue?: { items: Candidate[]; total: number };
  guidance: { status?: number; error?: { code: string }; recommended_reanalysis?: object } };
type History = { id: string } & Record<Phase, Snapshot>;
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const histories: Record<Kind | 'published', History> = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_publication_fixture.py'), 'freshness'], { encoding: 'utf8', timeout: 30000 }));
const job = { id: 'review', name: 'Review', status: 'COMPLETED', analysis: { module: 'c2' } };
const base = `/api/v1/analysis-jobs/${job.id}`;
const panel = () => screen.queryByRole('region', { name: '탐지 조정 가이드' });
const action = { name: '추천 설정으로 재분석' };

function CandidateReview({ id }: { id: string }) {
  const { data } = useQuery<Candidate>({ queryKey: ['candidate', id], queryFn: () => api.get(`/candidates/${id}`) });
  const navigation = useCandidateDetailSelection(data, false, useRef<HTMLElement | null>(null));
  return data && <FlowReviewPanel candidate={data} navigation={navigation}/>;
}

function savedClick(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

async function mount(kind: Kind, delay: boolean | 'write' = false, initial: Phase = 'valid') {
  const data = histories[kind === 'job' && initial !== 'valid' ? 'published' : kind];
  const id = data.id;
  let phase: Phase = initial;
  const detail = data[initial].detail;
  let failPage = false;
  const reads: Phase[] = [];
  const writes: unknown[] = [];
  const posts: unknown[] = [];
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  const queryKey = [`${kind}-flows`, job.id];
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (detail && url === `${kind === 'candidate' ? '/api/v1' : base}/candidates/${detail.id}`) return Response.json(data[phase].detail);
    if (url.startsWith(`${base}/flows?`)) {
      expect(url.includes('analysis_scope=true')).toBe(kind === 'candidate');
      if (failPage) throw new Error('Flow refresh interrupted');
      return Response.json(data[phase].page);
    }
    if (url === `${base}/flows/${id}/detection-guidance`) {
      const report = data[phase].guidance;
      reads.push(phase);
      if (delay === true && reads.length === 1) await held;
      return Response.json(report, { status: report.status ?? 200 });
    }
    if (url === `${base}/flow-labels` && init?.method === 'POST') {
      const body = JSON.parse(String(init.body));
      writes.push(body);
      phase = body.verdict === 'BENIGN' ? 'benign' : 'restored';
      return Response.json(data[phase].saved, { status: 201 });
    }
    if (url === `${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      if (delay === 'write') await held;
      throw new Error('Intercepted reanalysis');
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
    {kind === 'candidate' ? <CandidateReview id={detail!.id}/> : <>
      {detail && <CandidateQueuePreview id={detail.id} jobId={job.id}/>}
      <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
    </>}
  </MemoryRouter></QueryClientProvider></StrictMode>);
  if (kind === 'job' && detail) await screen.findByText(detail.id);
  if (kind === 'candidate') fireEvent.click(await screen.findByRole('button', { name: `Inspect flow ${id}` }));
  const opener = { name: `탐지 조정 가이드 ${id}` };
  const button = await screen.findByRole('button', opener);
  const refresh = async (next: Phase) => {
    phase = next;
    await act(async () => { await client.refetchQueries({ queryKey }); });
    if (next === 'conflict') await screen.findAllByText('Unresolved label');
    else if (next === 'empty') await waitFor(() => expect(screen.queryByRole('button', opener)).toBeNull());
    else await screen.findByText(next);
  };
  const settle = async () => {
    await act(async () => { release(); });
    await waitFor(() => expect(client.isMutating()).toBe(0));
  };
  const interrupt = async () => {
    failPage = true;
    await act(async () => { await client.refetchQueries({ queryKey }); });
    await screen.findByText('Flow refresh interrupted');
    failPage = false;
  };
  const updateDetail = async (next: Phase) => {
    phase = next;
    const key = [kind === 'candidate' ? 'candidate' : 'candidate-queue-preview'];
    await act(async () => { await client.refetchQueries({ queryKey: key }); });
    expect(client.getQueriesData({ queryKey: key })[0][1]).toEqual(data[next].detail);
    await act(async () => { await client.refetchQueries({ queryKey }); });
    expect(client.getQueriesData({ queryKey })[0][1]).toEqual(data[next].page);
  };
  return { data, client, queryKey, id, opener, button, reads, posts, writes, refresh, settle, interrupt, updateDetail };
}

it('job: a retired guide does not discard an already admitted write or hide its failure', async () => {
  const { button, data, posts, reads, refresh, settle } = await mount('job', 'write');
  fireEvent.click(button);
  fireEvent.click(await screen.findByRole('button', action));
  await waitFor(() => expect(posts).toHaveLength(1));
  await refresh('benign');
  expect(panel()).toBeNull();
  const pending = screen.queryByText(/Creating reanalysis/);
  await settle();
  expect(pending).not.toBeNull();
  expect(await screen.findByText('Intercepted reanalysis')).toBeVisible();
  expect(panel()).toBeNull();
  expect(reads).toEqual(['valid']);
  expect(posts).toEqual([{ idempotency_key: expect.any(String), ...data.valid.guidance.recommended_reanalysis }]);
});

it('job: a changed job candidate list cannot leave a retained summary open', async () => {
  const { data, button, client, reads, opener } = await mount('job', false, 'restored');
  const key = ['job-candidates', job.id, 1, job.status];
  expect(data.restored.queue?.items[0].candidate_ip).toBe(data.restored.detail!.candidate_ip);
  expect(data.excluded.queue?.total).toBe(0);
  await act(async () => { client.setQueryData(key, data.restored.queue); });
  fireEvent.click(screen.getByRole('button', opener));
  await screen.findByText(/현재 보존 중/);
  await act(async () => { client.setQueryData(key, data.restored.queue); });
  expect(panel()).toBeVisible();
  await act(async () => { client.setQueryData(key, data.excluded.queue); });
  expect(panel()).toBeNull();
  expect(button).toBeEnabled();
  expect(reads).toEqual(['restored']);
});

for (const kind of ['job', 'candidate'] as const) {
  it(`${kind}: an intervening conflict cannot be batched away before guidance delivery`, async () => {
    const { button, client, queryKey, data, opener, settle, reads, posts } = await mount(kind, true);
    fireEvent.click(button);
    await waitFor(() => expect(reads).toEqual(['valid']));
    await act(async () => {
      client.setQueriesData({ queryKey }, data.conflict.page);
      client.setQueriesData({ queryKey }, data.valid.page);
    });
    await settle();
    expect(panel()).toBeNull();
    expect(screen.getByRole('button', opener)).toBeEnabled();
    expect(reads).toEqual(['valid']);
    expect(posts).toEqual([]);
  });

  it.each([
    ['restored', 'excluded', /현재 보존 중/, /게시 후 제외/],
    ['excluded', 'adjusted', /게시 후 제외/, /실제 게시 결과: 확인 불가/],
  ] as const)(`${kind}: same-label detail %s → %s retires the guide, not a draft`, async (before, after, previous, expected) => {
    const { data, button, id, opener, reads, posts, updateDetail } = await mount(kind, false, before);
    expect(data[before].page).toEqual(data[after].page);
    expect(data[before].detail!.evidence).toEqual(data[after].detail!.evidence);
    expect(data[after].detail).toMatchObject({ excluded: true, score: after === 'excluded' ? 0 : 5 });
    fireEvent.click(button);
    await screen.findByText(previous);
    const stalePost = savedClick(screen.getByRole('button', action));
    fireEvent.click(screen.getByRole('button', { name: `Mark benign ${id}` }));
    const draft = screen.getByLabelText('Analyst note');
    fireEvent.change(draft, { target: { value: 'Retain same-row draft' } });
    await updateDetail(after);
    expect(panel()).toBeNull();
    expect(screen.getByLabelText('Analyst note')).toBe(draft);
    expect(draft).toHaveValue('Retain same-row draft');
    expect(reads).toEqual([before]);
    fireEvent.click(screen.getByRole('button', opener));
    expect(await screen.findByText(expected)).toBeVisible();
    expect(reads).toEqual([before, after]);
    await act(async () => stalePost());
    expect(posts).toEqual([]);
  });

  it(`${kind}: same-label detail changes fence late results across a return to the original score`, async () => {
    const { button, reads, posts, opener, updateDetail, settle } = await mount(kind, true, 'excluded');
    fireEvent.click(button);
    await waitFor(() => expect(reads).toEqual(['excluded']));
    await updateDetail('adjusted');
    await updateDetail('excluded');
    await settle();
    expect(panel()).toBeNull();
    fireEvent.click(screen.getByRole('button', opener));
    expect(await screen.findByText(/게시 후 제외/)).toBeVisible();
    expect(reads).toEqual(['excluded', 'excluded']);
    expect(posts).toEqual([]);
  });

  it.each(['benign', 'conflict'] as const)(`${kind}: failed follow-up cannot roll back an accepted %s label`, async phase => {
    const { data, client, queryKey, opener, button, reads, refresh, interrupt } = await mount(kind);
    fireEvent.click(button);
    await screen.findByRole('button', action);
    await refresh(phase);
    const text = phase === 'benign' ? 'BENIGN' : 'Unresolved label';
    expect(screen.getAllByText(text)).toHaveLength(kind === 'candidate' ? 2 : 1);
    await interrupt();
    expect(client.getQueriesData({ queryKey })[0][1]).toEqual(data[phase].page);
    expect(screen.queryByText('C2')).not.toBeInTheDocument();
    if (kind === 'candidate') expect(screen.getByText(text)).toBeVisible();
    expect(screen.queryByRole('button', opener)).toBeNull();
    expect(panel()).toBeNull();
    await refresh('restored');
    expect(screen.getByRole('button', opener)).toBeEnabled();
    expect(panel()).toBeNull();
    expect(reads).toEqual(['valid']);
  });

  it(`${kind}: retires the open report on BENIGN save and binds automatic guidance to the new C2 save`, async () => {
    const { id, button, opener, reads, writes, posts } = await mount(kind);
    fireEvent.click(button);
    await screen.findByRole('button', action);
    for (const verdict of ['BENIGN', 'C2']) {
      fireEvent.click(screen.getByRole('button', { name: `Mark ${verdict === 'C2' ? 'C2' : 'benign'} ${id}` }));
      fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: verdict === 'C2' ? 'restored' : 'benign' } });
      if (verdict === 'C2') fireEvent.click(screen.getByLabelText('Create payload signature'));
      fireEvent.click(screen.getByRole('button', { name: `Save ${verdict} label` }));
      await screen.findByText(`${verdict} label saved.`);
      await screen.findByText(verdict === 'C2' ? 'restored' : 'benign');
      if (verdict === 'BENIGN') {
        expect(screen.queryByRole('button', opener)).toBeNull();
        expect(panel()).toBeNull();
        expect(screen.queryByRole('button', action)).toBeNull();
      }
    }
    expect(await screen.findByRole('region', { name: '탐지 조정 가이드' })).toBeVisible();
    expect(reads).toEqual(['valid', 'restored']);
    expect(writes).toEqual(['BENIGN', 'C2'].map(verdict => expect.objectContaining({ flow_id: id, create_signature: false, verdict })));
    expect(posts).toEqual([]);
  });

  it.each(['benign', 'conflict', 'empty', 'renewed'] as const)(`${kind}: discards in-flight C2 guidance on %s even when C2 returns`, async phase => {
    const { data, button, opener, reads, refresh, settle, posts } = await mount(kind, true);
    fireEvent.click(button);
    await waitFor(() => expect(reads).toEqual(['valid']));
    await refresh(phase);
    if (phase !== 'renewed') {
      expect(data[phase].guidance).toMatchObject({ status: 409, error: { code: 'C2_LABEL_REQUIRED' } });
      expect(screen.queryByRole('button', opener)).toBeNull();
    }
    await settle();
    expect(panel()).toBeNull();
    await refresh('restored');
    expect(panel()).toBeNull();
    expect(reads).toEqual(['valid']);
    fireEvent.click(screen.getByRole('button', opener));
    expect(await screen.findByRole('region', { name: '탐지 조정 가이드' })).toBeVisible();
    expect(reads).toEqual(['valid', 'restored']);
    expect(posts).toEqual([]);
  });

  it(`${kind}: retires captured actions at cache acceptance, including C2 → conflict → same C2`, async () => {
    const { button, opener, reads, data, client, queryKey, refresh, posts } = await mount(kind);
    const staleRead = savedClick(button);
    fireEvent.click(button);
    const stalePost = savedClick(await screen.findByRole('button', action));
    await act(async () => {
      client.setQueriesData({ queryKey }, data.conflict.page);
      staleRead(); stalePost();
    });
    await screen.findAllByText('Unresolved label');
    expect(posts).toEqual([]);
    expect(reads).toEqual(['valid']);
    expect(panel()).toBeNull();
    await refresh('valid');
    expect(panel()).toBeNull();
    fireEvent.click(screen.getByRole('button', opener));
    const fresh = await screen.findByRole('button', action);
    await act(async () => { staleRead(); stalePost(); });
    expect(posts).toEqual([]);
    expect(reads).toEqual(['valid', 'valid']);
    if (kind === 'job') {
      expect(fresh).toBeEnabled();
      fireEvent.click(fresh);
      await screen.findByText('Intercepted reanalysis');
      expect(posts).toEqual([{ idempotency_key: expect.any(String), ...data.valid.guidance.recommended_reanalysis }]);
    }
  });
}
