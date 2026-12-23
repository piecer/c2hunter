import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import { JobFlowReviewPanel } from '../src/FlowReview';
import type { Job } from '../src/analysis';
import type { Candidate } from '../src/candidate';
import type { Page } from '../src/listData';

const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
type Kind = 'siblings' | 'ipv6' | 'miss' | 'legacy';
type Phase = 'before' | 'changed' | 'restored' | 'excluded' | 'adjusted';
type Snapshot = { queue: Page<Candidate>; detail: Candidate; guides: { candidate_ip: string; actual_publication: { status: string }; recommended_reanalysis?: object }[] };
type History = Record<Phase, Snapshot> & { job: Job; ids: string[]; page: object };
type LabelSnapshot = { page: object; saved: { label: { verdict: string; created_at: string } } };
const cases: Record<Kind, History> & { miss: { labels: LabelSnapshot[] } } = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_guidance_sources_fixture.py')], { encoding: 'utf8', timeout: 30000 }));
const panel = () => screen.queryByRole('region', { name: '탐지 조정 가이드' });
const action = { name: '추천 설정으로 재분석' };

function deferred() {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  return { pending, release };
}

function capturedClick(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

async function open(kind: Kind, index: number, late = false, prime: boolean | 'pending' = false) {
  const history = cases[kind];
  const { job, ids, before } = history;
  const id = ids[index];
  const base = `/api/v1/analysis-jobs/${job.id}`;
  const key = ['job-candidates', job.id, 1, job.status];
  const waiting = deferred();
  const oldQueue = deferred();
  let heldPhase: Phase | undefined = prime === 'pending' ? 'changed' : undefined;
  const reads: Phase[] = [], posts: unknown[] = [];
  let phase: Phase = 'before';
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  localStorage.setItem('c2hunter-token', 'fixture');
  localStorage.setItem('c2hunter-report-language', 'en');
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const state = history[phase];
    if (url === base) return Response.json(job);
    if (url === `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`) {
      if (!heldPhase) return Response.json(state.queue);
      const snapshot = history[heldPhase].queue;
      await oldQueue.pending;
      return Response.json(snapshot);
    }
    if (url === `${base}/candidates/${before.detail.id}`) return Response.json(state.detail);
    if (url.startsWith(`${base}/flows?`)) return Response.json(history.page);
    if (url === `${base}/flows/${id}/detection-guidance`) {
      reads.push(phase);
      if (late && reads.length === 1) await waiting.pending;
      return Response.json(state.guides[index]);
    }
    if (init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Local interception');
    }
    throw new Error(`Offline: ${url}`);
  });
  render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={[`/analyses/${job.id}`]}>
    <App/>
  </MemoryRouter></QueryClientProvider></StrictMode>);
  await screen.findByRole('button', { name: 'Work information' });
  if (prime === 'pending') expect(client.isFetching({ queryKey: key })).toBe(1);
  else {
    await screen.findByRole('table', { name: 'Analysis candidates' });
    expect(client.getQueryData(key)).toEqual(before.queue);
  }
  const work = () => fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
  work();
  const opener = await screen.findByRole('button', { name: `탐지 조정 가이드 ${id}` });
  if (prime === true) await act(async () => { await client.refetchQueries({ queryKey: key }); });
  fireEvent.click(opener);
  await waitFor(() => expect(reads).toEqual(['before']));
  const original = !late ? capturedClick(await screen.findByRole('button', action)) : undefined;
  const refresh = async (next: Phase, preview = false) => {
    phase = next;
    if (preview) {
      fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
      fireEvent.click(await screen.findByRole('button', { name: `Preview candidate ${before.detail.candidate_ip}` }));
      await screen.findByText(before.detail.id);
      expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(history[next].detail);
      work();
    } else {
      await act(async () => { await client.refetchQueries({ queryKey: key }); });
      expect(client.getQueryData(key)).toEqual(history[next].queue);
    }
  };
  const settle = async () => {
    await act(async () => { waiting.release(); });
    await waitFor(() => expect(client.isMutating()).toBe(0));
    expect(screen.getByRole('button', { name: `탐지 조정 가이드 ${id}` })).toBeEnabled();
  };
  const delayRefresh = (snapshot: Phase = phase) => {
    heldPhase = snapshot;
    const pending = client.refetchQueries({ queryKey: key });
    expect(client.isFetching({ queryKey: key })).toBe(1);
    heldPhase = undefined;
    return () => act(async () => { oldQueue.release(); await pending; });
  };
  return { history, client, key, reads, posts, refresh, settle, original, id, delayRefresh, oldQueue };
}

for (const late of [false, true]) {
  it.each([
    ['siblings', 1, 'changed', false], ['siblings', 1, 'changed', true],
    ['miss', 1, 'changed', false], ['miss', 1, 'changed', true],
    ['ipv6', 0, 'changed', false], ['ipv6', 0, 'excluded', true],
  ] as const)(`retires %s peer %i on %s, preview=%s, late=${late}`, async (kind, index, phase, preview) => {
    const { history, reads, posts, refresh, settle, original, id } = await open(kind, index, late, !preview);
    const literal = history.before.guides[index].candidate_ip;
    if (kind === 'ipv6') expect(literal).not.toBe(history.before.detail.candidate_ip);
    if (!late) expect(panel()).toHaveTextContent(`IP ${literal} · Actual publication: ${kind === 'miss' ? 'Not published' : 'Published as a C2 candidate'}`);
    if (!preview) {
      await refresh('before');
      if (!late) expect(panel()).toBeVisible();
    }
    await refresh(phase, preview);
    await settle();
    expect(panel()).toBeNull();
    expect(reads).toEqual(['before']);
    fireEvent.click(screen.getByRole('button', { name: `탐지 조정 가이드 ${id}` }));
    expect(await screen.findByText(phase === 'excluded' ? /Excluded after publication/ : /Actual publication: Unknown/)).toBeVisible();
    expect(reads).toEqual(['before', phase]);
    await act(async () => { original?.(); });
    expect(posts).toEqual([]);
    // A lagging projection catching up to the already observed edit is not another edit.
    await refresh(phase);
    expect(panel()).toBeVisible();
    if (kind === 'miss') {
      fireEvent.click(screen.getByRole('button', action));
      await screen.findByText('Local interception');
      expect(posts).toEqual([{ idempotency_key: expect.any(String), ...history[phase].guides[index].recommended_reanalysis }]);
    }
  });
}

it('keeps the first unchanged queue, unchanged preview and unrelated exclusion; still fences a later change to that excluded score', async () => {
  const { refresh, reads } = await open('siblings', 1);
  await refresh('before');
  expect(panel()).toBeVisible();
  await refresh('before', true);
  expect(panel()).toBeVisible();
  await refresh('excluded', true);
  expect(panel()).toBeVisible();
  await refresh('adjusted', true);
  expect(panel()).toBeNull();
  expect(reads).toEqual(['before']);
});

it('a legacy sibling score is not part of the displayed IP history', async () => {
  const { refresh } = await open('legacy', 1);
  await refresh('changed', true);
  expect(panel()).toBeVisible();
});

it('the queue can first report a different same-peer score after work opens', async () => {
  const { history, client, key, oldQueue } = await open('ipv6', 0, false, 'pending');
  expect(panel()).toHaveTextContent('Original score 0');
  await act(async () => { oldQueue.release(); });
  await waitFor(() => expect(client.getQueryData(key)).toEqual(history.changed.queue));
  expect(history.changed.queue.items[0].score).toBe(5);
  expect(panel()).toBeNull();
});

it('an overlapping older queue cannot undo a confirmed preview edit or consume the next real score change', async () => {
  const { refresh, delayRefresh, id, reads } = await open('miss', 1);
  const finish = delayRefresh();
  await refresh('changed', true);
  expect(panel()).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: `탐지 조정 가이드 ${id}` }));
  await screen.findByText(/Actual publication: Unknown/);
  await finish();
  expect(panel()).toBeVisible();
  await refresh('restored');
  expect(panel()).toBeNull();
  expect(reads).toEqual(['before', 'changed']);
});

it('an unchanged preview does not mask a successful overlapping queue score edit', async () => {
  const { history, client, key, delayRefresh, refresh, original, posts } = await open('miss', 1);
  const finish = delayRefresh('changed');
  await refresh('before', true);
  expect(panel()).toBeVisible();
  await finish();
  expect(client.getQueryData(key)).toEqual(history.changed.queue);
  expect(panel()).toBeNull();
  await act(async () => original!());
  expect(posts).toEqual([]);
});

it('a sibling score round trip revokes captured callbacks synchronously without discarding the draft', async () => {
  const { history, client, key, reads, posts, original, id } = await open('miss', 1, false, true);
  const oldRead = capturedClick(screen.getByRole('button', { name: `탐지 조정 가이드 ${id}` }));
  fireEvent.click(screen.getByRole('button', { name: `Mark benign ${id}` }));
  const draft = screen.getByLabelText('Analyst note');
  fireEvent.change(draft, { target: { value: 'Keep this draft' } });
  await act(async () => {
    client.setQueryData(key, history.changed.queue);
    client.setQueryData(key, history.restored.queue);
    original!(); oldRead();
  });
  expect(panel()).toBeNull();
  expect(screen.getByLabelText('Analyst note')).toBe(draft);
  expect(draft).toHaveValue('Keep this draft');
  expect(reads).toEqual(['before']);
  expect(posts).toEqual([]);
});

for (const late of [false, true]) {
  it.each([
    [0, 1, true], [0, 1, false], [1, 3, false], [1, 1, false], [1, 2, true],
  ] as const)(`default snapshot %i arrives after TCP %i, save=%s, delayed guidance or followup=${late}`, async (start, next, save) => {
    const { job, ids, labels, before } = cases.miss;
    const id = ids[1];
    const base = `/api/v1/analysis-jobs/${job.id}`;
    const old = deferred(), held = deferred();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10000 } } });
    const events: string[] = [], writes: unknown[] = [];
    const verdict = labels[next].saved.label.verdict;
    const c2 = verdict === 'C2';
    const opener = { name: `탐지 조정 가이드 ${id}` };
    let step: number = save ? start : next;
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      if (url.startsWith(`${base}/flows?`)) {
        const filter = JSON.parse(new URLSearchParams(url.split('?')[1]).get('include_filter')!);
        if (!filter.protocol) {
          if (events.length) {
            events.push(`reset ${step}`);
            return Response.json(labels[step].page);
          }
          events.push('default start');
          await old.pending;
          events.push('default delivered');
          return Response.json(labels[start].page);
        }
        expect(filter).toEqual({ protocol: 'TCP', has_payload: true });
        events.push(`TCP ${step}`);
        if (!c2 && late && writes.length) await held.pending;
        return Response.json(labels[step].page);
      }
      if (url === `${base}/flow-labels` && init?.method === 'POST') {
        writes.push(JSON.parse(String(init.body)));
        step = next;
        events.push('saved');
        return Response.json(labels[next].saved, { status: 201 });
      }
      if (url === `${base}/flows/${id}/detection-guidance`) {
        events.push(`guide ${step}`);
        if (c2 && late) await held.pending;
        return Response.json(before.guides[1]);
      }
      throw new Error(`Offline: ${url}`);
    });
    render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
      <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
    </MemoryRouter></QueryClientProvider></StrictMode>);
    await waitFor(() => expect(events).toEqual(['default start']));
    fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'TCP' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
    if (!save || !c2) fireEvent.click(await screen.findByRole('button', opener));
    if (!c2) await screen.findByRole('button', action);
    if (save) {
      fireEvent.click(await screen.findByRole('button', { name: `Mark ${c2 ? 'C2' : 'benign'} ${id}` }));
      fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'synthetic' } });
      if (c2) fireEvent.click(screen.getByLabelText('Create payload signature'));
      fireEvent.click(screen.getByRole('button', { name: `Save ${verdict} label` }));
      await screen.findByText(`${verdict} label saved.`);
      expect(writes).toEqual([{ flow_id: id, verdict, confidence: 'HIGH', note: 'synthetic', create_signature: false, signature_description: '' }]);
    }
    await waitFor(() => expect(events).toContain(`TCP ${next}`));
    const active = () => client.getQueryCache().find({ queryKey: ['job-flows', job.id], type: 'active', exact: false })?.state.data;
    if (c2) {
      await waitFor(() => expect(active()).toEqual(labels[next].page));
      await waitFor(() => expect(events).toContain(`guide ${next}`));
      if (!late) await screen.findByRole('button', action);
    } else {
      expect(panel()).toBeNull();
      expect(screen.queryByRole('button', opener)).toBeNull();
    }
    await act(async () => { old.release(); });
    await waitFor(() => expect(events.at(-1)).toBe('default delivered'));
    expect(Boolean(screen.queryByRole('button', opener))).toBe(c2);
    await act(async () => { held.release(); });
    await waitFor(() => expect(client.isFetching() + client.isMutating()).toBe(0));
    expect(active()).toEqual(labels[next].page);
    expect(events.filter(e => e.startsWith('guide'))).toEqual([`guide ${c2 ? next : start}`]);
    if (c2) expect(await screen.findByRole('button', action)).toBeEnabled();
    else {
      expect(screen.queryByRole('button', opener)).toBeNull();
      expect(panel()).toBeNull();
    }
    if (start !== next) {
      // The old response must not become fresh for ten seconds on filter return.
      fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
      await waitFor(() => expect(client.isFetching()).toBe(0));
      expect(active()).toEqual(labels[next].page);
      expect(Boolean(screen.queryByRole('button', opener))).toBe(c2);
    }
  });
}

it('an earlier successful BENIGN response cannot take over a later accepted C2 label and guide', async () => {
  const { job, ids, labels, before } = cases.miss;
  const id = ids[1];
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const held = deferred();
  let step = 1, saved = false;
  const reads: number[] = [];
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (url.includes('/flows?')) return Response.json(labels[step].page);
    if (url.endsWith('/flow-labels') && init?.method === 'POST') {
      expect(JSON.parse(String(init.body))).toMatchObject({ flow_id: id, verdict: 'BENIGN' });
      saved = true;
      await held.pending;
      return Response.json(labels[2].saved, { status: 201 });
    }
    if (url.endsWith(`/flows/${id}/detection-guidance`)) {
      reads.push(step);
      return Response.json(before.guides[1]);
    }
    throw new Error(`Offline: ${url}`);
  });
  render(<QueryClientProvider client={client}><MemoryRouter>
    <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
  </MemoryRouter></QueryClientProvider>);
  fireEvent.click(await screen.findByRole('button', { name: `Mark benign ${id}` }));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'synthetic' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save BENIGN label' }));
  await waitFor(() => expect(saved).toBe(true));
  step = 3;
  const queryKey = ['job-flows', job.id];
  await act(async () => { await client.refetchQueries({ queryKey }); });
  expect(client.getQueriesData({ queryKey })[0][1]).toEqual(labels[3].page);
  fireEvent.click(await screen.findByRole('button', { name: `탐지 조정 가이드 ${id}` }));
  await screen.findByRole('button', action);
  await act(async () => { held.release(); });
  await screen.findByText('BENIGN label saved.');
  await waitFor(() => expect(client.isFetching()).toBe(0));
  expect(panel()).toBeVisible();
  expect(reads).toEqual([3]);
});
