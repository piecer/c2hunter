import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { focusManager, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import type { Job } from '../src/analysis';
import type { Candidate } from '../src/candidate';
import type { Page } from '../src/listData';

type Phase = 'initial' | 'base' | 'bad' | 'returned' | 'again' | 'otherBad' | 'upper' | 'between' | 'renewed';
type Guide = { flow_id: string; actual_publication: { status: 'UNKNOWN' | 'NOT_PUBLISHED' }; recommended_reanalysis: object };
type Snapshot = { queue: Page<Candidate>; sibling: Guide; detail: Candidate; winner: { flow_id: string; actual_publication: { status: string; score: number | null } } | null };
type Confirmation = { preview?: boolean; winner?: Phase; deferWinner?: boolean };
type History = { job: Job; page: object; phases: Record<Phase, Snapshot> };
const histories: Record<string, History> = {};
for (const policy of ['legacy', 'service-v1']) {
  const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve('../.venv/bin/python');
  const args = ['-I', '-B', resolve('tests/flow_guidance_eligibility_fixture.py'), policy];
  Object.assign(histories, JSON.parse(execFileSync(python, args, { encoding: 'utf8', timeout: 30000 })));
}

function barrier() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

// Use the real route queryFn and retryer. The guide can start before the failure,
// during the pause, or after the successful attempt sampled its response.
async function exercise(name: string, seed: Phase, guide: Phase, retry: Phase,
  order: 'before failure' | 'during pause' | 'after sample' | 'before sample' | 'cold' | 'before mount', held = false, knownList = false,
  confirm: Confirmation = {}) {
  const { job, page, phases } = histories[name];
  const base = `/api/v1/analysis-jobs/${job.id}`;
  const queue = `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const list = knownList ? `${base}/candidates?page_size=200` : queue;
  const queryKey = knownList ? ['job-ai-known-candidates', job.id, job.status] : ['job-candidates', job.id, 1, job.status];
  const client = new QueryClient({ defaultOptions: { queries: { retry: 1, retryDelay: 0, staleTime: 10_000, refetchOnWindowFocus: false } } });
  const failed = barrier(), sampled = barrier(), deliver = barrier(), answer = barrier();
  const cold = order === 'cold';
  const overlaps = order === 'before sample' || order === 'before mount';
  const sample = barrier();
  const interrupted = cold ? 1 : 2;
  const old = phases[guide].sibling;
  const current = phases[order === 'after sample' ? guide : retry].sibling;
  const winner = confirm.winner && phases[confirm.winner].winner;
  const original = barrier(), requested = barrier();
  const detail = phases[retry].detail;
  const reads: string[] = [], posts: object[] = [];
  let attempts = 0;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (url === base) return Response.json(job);
    if (url === list) {
      const attempt = ++attempts;
      if (attempt === interrupted) {
        await failed.promise;
        throw new TypeError('Interrupted queue refresh');
      }
      if (overlaps && attempt === interrupted + 1) await sample.promise;
      const result = Response.json(phases[attempt < interrupted ? seed : retry].queue);
      if (attempt === interrupted + 1) { sampled.release(); await deliver.promise; }
      return result;
    }
    if (url === queue) return Response.json(phases[seed].queue);
    if (url === `${base}/candidates/${detail.id}`) return Response.json(detail);
    if (url.startsWith(`${base}/flows?`)) return Response.json(page);
    if (winner && url === `${base}/flows/${winner.flow_id}/detection-guidance`) {
      requested.release();
      if (confirm.deferWinner) await original.promise;
      return Response.json(winner);
    }
    if (url === `${base}/flows/${old.flow_id}/detection-guidance`) {
      const response = reads.length ? current : old;
      reads.push(response.actual_publication.status);
      if (held) await answer.promise;
      return Response.json(response);
    }
    if (url === `${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Intercepted locally');
    }
    return Response.json({ items: [], total: 0 });
  });
  localStorage.setItem('c2hunter-token', 'test');
  localStorage.setItem('c2hunter-report-language', 'en');
  const view = render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={[`/analyses/${job.id}`]}><App/></MemoryRouter></QueryClientProvider></StrictMode>);
  const label = `탐지 조정 가이드 ${old.flow_id}`;
  const panel = () => document.getElementById(`detection-guidance-${old.flow_id}`)?.closest('section');
  const send = () => within(panel()!).getByRole('button', { name: '추천 설정으로 재분석' });
  const check = (value: Guide) => expect(panel()).toHaveTextContent(`Actual publication: ${value.actual_publication.status === 'UNKNOWN' ? 'Unknown' : 'Not published'}`);
  try {
    const work = await screen.findByRole('button', { name: 'Work information' });
    if (cold) {
      await waitFor(() => expect(attempts).toBe(1));
      expect(client.getQueryData(queryKey)).toBeUndefined();
    } else {
      await screen.findByRole('table', { name: 'Analysis candidates' });
      if (knownList) fireEvent.click(screen.getByRole('button', { name: 'AI investigation' }));
      await waitFor(() => expect(client.getQueryData(queryKey)).toEqual(phases[seed].queue));
    }
    if (order !== 'before mount') {
      fireEvent.click(work);
      await screen.findByLabelText(label);
    }
    const refresh = cold ? undefined : client.refetchQueries({ queryKey, exact: true }, { throwOnError: true });
    expect(attempts).toBe(interrupted);
    if (order === 'during pause') {
      focusManager.setFocused(false);
      failed.release();
      await waitFor(() => expect(client.getQueryState(queryKey)?.fetchStatus).toBe('paused'));
    } else if (order === 'after sample') {
      failed.release();
      await sampled.promise;
    } else if (overlaps) {
      failed.release();
      await waitFor(() => expect(attempts).toBe(interrupted + 1));
      if (order === 'before mount') fireEvent.click(work);
    }
    if (winner) {
      const first = await screen.findByLabelText(`탐지 조정 가이드 ${winner.flow_id}`);
      expect(winner.actual_publication).toMatchObject({ status: 'C2', score: 60 });
      fireEvent.click(first);
      await requested.promise;
      if (confirm.deferWinner) await waitFor(() => expect(first).toBeDisabled());
      else await screen.findByText(/Original score 60/);
    }
    const opener = await screen.findByLabelText(label);
    fireEvent.click(opener);
    await waitFor(() => expect(reads).toEqual([old.actual_publication.status]));
    let captured: (() => void) | undefined;
    if (held) expect(opener).toBeDisabled();
    else {
      await waitFor(() => check(old));
      const button = send();
      expect(button).toBeEnabled();
      captured = (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
    }
    expect(attempts).toBe(interrupted + Number(overlaps || order === 'after sample'));
    await act(async () => {
      failed.release();
      focusManager.setFocused(true);
      sample.release();
      await sampled.promise;
      deliver.release();
      await refresh;
    });
    expect(attempts).toBe(interrupted + 1);
    await waitFor(() => expect(client.getQueryData(queryKey)).toEqual(phases[retry].queue));
    if (overlaps && confirm.preview) {
      if (!held) check(old);
      fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
      fireEvent.click(await screen.findByRole('button', { name: `Preview candidate ${detail.candidate_ip}` }));
      await screen.findByText(detail.id);
      expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(detail);
      fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
      fireEvent.click(work);
      expect(attempts).toBe(interrupted + 1);
    } else if (overlaps) {
      // The first request could equally have sampled *before* the guide. Only
      // the independent read below proves the contradiction, at the same stamp.
      if (!held) check(old);
      await act(async () => { await client.refetchQueries({ queryKey, exact: true }); });
      expect(attempts).toBe(interrupted + 2);
      expect(client.getQueryData(queryKey)).toEqual(phases[retry].queue);
    }
    await act(async () => { original.release(); answer.release(); });
    await waitFor(() => expect(client.isMutating()).toBe(0));
    if (old.actual_publication.status !== current.actual_publication.status) {
      await act(async () => { captured?.(); });
      expect(posts).toEqual([]);
      expect(panel()).toBeFalsy();
      await act(async () => { await client.refetchQueries({ queryKey, exact: true }); });
      expect(attempts).toBe(interrupted + 2 + Number(overlaps && !confirm.preview));
      expect(panel()).toBeFalsy();
      fireEvent.click(screen.getByLabelText(label));
      await waitFor(() => check(current));
    } else check(current);
    fireEvent.click(send());
    await screen.findByText('Intercepted locally');
    expect(posts).toEqual([{ idempotency_key: expect.any(String), ...current.recommended_reanalysis }]);
  } finally {
    view.unmount();
    client.clear();
    focusManager.setFocused(undefined);
    failed.release(); sample.release(); deliver.release(); answer.release(); original.release();
  }
}

for (const policy of ['legacy', 'service-v1']) {
  const name = `${policy}-operational-1`;
  it(`${policy}: later retry retires the actionable guide`, () =>
    exercise(name, 'initial', 'initial', 'bad', 'before failure'));
  it(`${policy}: late answer sampled during backoff cannot revive after recovery`, () =>
    exercise(name, 'bad', 'bad', 'returned', 'during pause', true));
  it(`${policy}: warm same-score edit invalidates a guide read during backoff`, () =>
    exercise(name, 'bad', 'returned', 'again', 'during pause'));
  it(`${policy}: delayed retry delivery cannot retire a newer guide`, () =>
    exercise(name, 'initial', 'returned', 'bad', 'after sample'));
  it(`${policy}: unchanged uncertainty survives a retry`, () =>
    exercise(name, 'bad', 'bad', 'otherBad', 'before failure'));
}
it('legacy: complete retry at a different eligible score retires a hidden miss', () =>
  exercise('legacy-c2-2', 'base', 'bad', 'returned', 'before failure'));
it('the secondary candidate list also dates the actual retry', () =>
  exercise('service-v1-operational-1', 'initial', 'initial', 'bad', 'before failure', false, true));

for (const held of [false, true]) {
  for (const name of ['legacy-operational-1', 'service-v1-operational-1', 'legacy-c2-1', 'service-v1-c2-1']) {
    it(`${name}: an independently fetched complete preview confirms a return, held=${held}`, () =>
      exercise(name, 'initial', 'bad', 'returned', 'before mount', held, false, { preview: true }));
  }
  for (const name of ['service-v1-c2-1', 'service-v1-c2-2']) {
    it(`${name}: winner known before the first list disproves the sibling, held=${held}`, () =>
      exercise(name, 'initial', 'initial', 'upper', 'cold', held, false, { winner: 'initial' }));
    it(`${name}: first full return uses an already displayed original, held=${held}`, () =>
      exercise(name, 'initial', 'upper', 'between', 'cold', held, false, { winner: 'initial' }));
    it(`${name}: a late original uses the independent confirmation, held=${held}`, () =>
      exercise(name, 'upper', 'between', 'renewed', 'before sample', held, false, { winner: 'between', deferWinner: true }));
    it(`${name}: a late original completes a confirmed restoration, held=${held}`, () =>
      exercise(name, 'returned', 'upper', 'between', 'before sample', held, false, { winner: 'returned', deferWinner: true }));
    it(`${name}: the first edited list cannot swallow a pending original, held=${held}`, () =>
      exercise(name, 'initial', 'initial', 'upper', 'cold', held, false, { winner: 'initial', deferWinner: true }));
    it(`${name}: a compatible first list preserves the sibling despite a late original, held=${held}`, () =>
      exercise(name, 'initial', 'initial', 'between', 'cold', held, false, { winner: 'initial', deferWinner: true }));
    it(`${name}: a delayed old sample is not a newer confirmation, held=${held}`, () =>
      exercise(name, 'upper', 'between', 'upper', 'after sample', held, false, { winner: 'between', deferWinner: true }));
  }
  for (const name of ['legacy-operational-1', 'service-v1-operational-1', 'legacy-c2-2']) {
    it(`${name}: first complete selection after Work opens resolves uncertainty, held=${held}`, () =>
      exercise(name, 'initial', 'bad', 'returned', 'cold', held));
    it(`${name}: independent confirmation of a return after an overlapping retry, held=${held}`, () =>
      exercise(name, 'base', 'bad', 'returned', 'before sample', held));
  }
  for (const policy of ['legacy', 'service-v1']) {
    it(`${policy}: retry begun before Work needs an independent confirmation, held=${held}`, () =>
      exercise(`${policy}-operational-1`, 'initial', 'initial', 'bad', 'before mount', held));
    it(`${policy}: same invalid score confirmed after a hidden recovery, held=${held}`, () =>
      exercise(`${policy}-operational-2`, 'bad', 'returned', 'again', 'before sample', held));
    it(`${policy}: compatible repeated observations preserve the current guide, held=${held}`, () =>
      exercise(`${policy}-operational-1`, 'bad', 'bad', 'otherBad', 'before sample', held));
  }
  it(`cold service C2 cannot infer an original score from an edited winner, held=${held}`, () =>
    exercise('service-v1-c2-1', 'initial', 'upper', 'renewed', 'cold', held));
  it(`first below-floor observation preserves a compatible unknown sibling, held=${held}`, () =>
    exercise('service-v1-c2-1', 'initial', 'bad', 'again', 'cold', held));
}
