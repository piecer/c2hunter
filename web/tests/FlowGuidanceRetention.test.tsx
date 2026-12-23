import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../src/App';
import type { Job } from '../src/analysis';
import type { Candidate } from '../src/candidate';
import type { Page } from '../src/listData';

type Guide = { flow_id: string; actual_publication: { status: string; retention: string }; recommended_reanalysis: object };
type Snapshot = { queue: Page<Candidate>; winner: Guide; sibling: Guide; detail: Candidate | null };
type History = { job: Job; page: object; phases: Record<string, Snapshot> };
const cases: Record<string, History> = JSON.parse(execFileSync(process.env.C2HUNTER_TEST_PYTHON ?? resolve('../.venv/bin/python'),
  ['-I', '-B', resolve('tests/flow_guidance_eligibility_fixture.py'), 'retention'], { encoding: 'utf8', timeout: 30000 }));

function latch() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

const panel = (guide: Guide) => document.getElementById(`detection-guidance-${guide.flow_id}`)?.closest('section');
const open = async (guide: Guide) => fireEvent.click(await screen.findByLabelText(`탐지 조정 가이드 ${guide.flow_id}`));
const send = (guide: Guide) => within(panel(guide)!).getByRole('button', { name: '추천 설정으로 재분석' });

// The preview starts first, but samples after the queue. The first edit's
// timestamp, not the order in which the requests started, identifies it.
for (const seed of ['initial', 'returned']) for (const held of [false, true]) {
  it(`${seed} queue cannot roll back the preview's new edit, held=${held}`, async () => {
    const { job, phases, page } = cases['retention-1'];
    const { sibling, detail } = phases.upper;
    const base = `/api/v1/analysis-jobs/${job.id}`;
    const key = ['job-candidates', job.id, 1, job.status];
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    const preview = latch(), deliver = latch(), answer = latch();
    const posts: object[] = [];
    let lists = 0, previews = 0, guides = 0;
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      if (url === base) return Response.json(job);
      if (url.startsWith(`${base}/flows?`)) return Response.json(page);
      if (url === `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`) {
        const attempt = ++lists;
        const response = Response.json((attempt < 3 ? phases[seed] : phases.upper).queue);
        if (attempt === 2) await deliver.promise;
        return response;
      }
      if (url === `${base}/candidates/${detail!.id}`) {
        previews++;
        await preview.promise;
        return Response.json(detail);
      }
      if (url === `${base}/flows/${sibling.flow_id}/detection-guidance`) {
        guides++;
        if (held) await answer.promise;
        return Response.json(sibling);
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
    try {
      await screen.findByRole('table', { name: 'Analysis candidates' });
      const work = screen.getByRole('button', { name: 'Work information' });
      fireEvent.click(work);
      await screen.findByLabelText(`탐지 조정 가이드 ${sibling.flow_id}`);
      fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
      fireEvent.click(await screen.findByRole('button', { name: `Preview candidate ${detail!.candidate_ip}` }));
      await waitFor(() => expect(previews).toBeGreaterThan(0));
      const queue = client.refetchQueries({ queryKey: key, exact: true }, { throwOnError: true });
      await waitFor(() => expect(lists).toBe(2));
      await act(async () => { preview.release(); });
      await screen.findByText(detail!.id);
      expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(detail);
      fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
      fireEvent.click(work);
      await open(sibling);
      await waitFor(() => expect(guides).toBe(1));
      const outcome = 'Actual publication: Unknown';
      if (!held) await waitFor(() => expect(panel(sibling)).toHaveTextContent(outcome));
      await act(async () => { deliver.release(); await queue; answer.release(); });
      expect(client.getQueryData(key)).toEqual(phases[seed].queue);
      await waitFor(() => expect(client.isMutating()).toBe(0));
      await waitFor(() => expect(panel(sibling)).toHaveTextContent(outcome));
      await act(async () => { await client.refetchQueries({ queryKey: key, exact: true }); });
      expect(client.getQueryData(key)).toEqual(phases.upper.queue);
      expect(panel(sibling)).toHaveTextContent(outcome);
      expect(guides).toBe(1);
      fireEvent.click(send(sibling));
      await screen.findByText('Intercepted locally');
      expect(posts).toEqual([{ idempotency_key: expect.any(String), ...sibling.recommended_reanalysis }]);
    } finally {
      view.unmount(); client.clear(); preview.release(); deliver.release(); answer.release();
    }
  });
}

// The first list samples the pristine winner. Only the sibling guide sees
// the restoration between two distinct edits to the same score.
for (const order of ['list-first', 'preview-first', 'before-work-refresh', 'open-early', 'detail', 'unobserved'] as const) {
  for (const count of [1, 2]) for (const held of [false, true]) {
    it(`original score: ${order}, selected=${count}, held=${held}`, async () => {
      const { job, page, phases: { initial, upper, between, renewed } } = cases[`retention-${count}`];
      const first = order === 'unobserved' ? upper : initial;
      const { sibling } = between;
      const key = ['job-candidates', job.id, 1, job.status];
      const base = `/api/v1/analysis-jobs/${job.id}`;
      const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
      const list = latch(), preview = latch(), answer = latch();
      let lists = 0, previews = 0, flows = 0;
      let current = upper;
      const posts: object[] = [], reads: Guide[] = [];
      vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
        if (url === base) return Response.json(job);
        if (url.startsWith(`${base}/flows?`)) { flows++; return Response.json(page); }
        if (url === `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`) {
          if (++lists > 1) return Response.json(current.queue);
          const response = Response.json(first.queue);
          await list.promise;
          return response;
        }
        if (url === `${base}/candidates/${upper.detail!.id}`) {
          previews++;
          await preview.promise;
          return Response.json(current.detail);
        }
        if (url === `${base}/flows/${sibling.flow_id}/detection-guidance`) {
          const guide = current.sibling;
          reads.push(guide);
          if (held && current === between) await answer.promise;
          return Response.json(guide);
        }
        if (url === `${base}/reanalyze` && init?.method === 'POST') {
          posts.push(JSON.parse(String(init.body)));
          throw new Error('Intercepted locally');
        }
        return Response.json({ items: [], total: 0 });
      });
      localStorage.setItem('c2hunter-token', 'test');
      localStorage.setItem('c2hunter-report-language', 'en');
      const entry = `/analyses/${job.id}?candidate=${encodeURIComponent(upper.detail!.id)}`;
      const view = render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={[entry]}><App/></MemoryRouter></QueryClientProvider></StrictMode>);
      const deliverList = async () => {
        await act(async () => { list.release(); });
        await waitFor(() => expect(client.getQueryData(key)).toEqual(first.queue));
      };
      const refresh = async () => {
        await act(async () => { await client.refetchQueries({ queryKey: key, exact: true }, { throwOnError: true }); });
        expect(client.getQueryData(key)).toEqual(current.queue);
      };
      try {
        await waitFor(() => { expect(lists).toBe(1); expect(previews).toBeGreaterThan(0); });
        if (order === 'list-first') await deliverList();
        await act(async () => { preview.release(); });
        await screen.findByText(upper.detail!.id);
        expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(upper.detail);
        fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
        if (order === 'preview-first' || order === 'before-work-refresh' || order === 'unobserved') await deliverList();
        if (order === 'before-work-refresh') await refresh();
        expect(flows).toBe(0);
        fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
        await open(sibling);
        const unknown = 'Actual publication: Unknown';
        await waitFor(() => expect(panel(sibling)).toHaveTextContent(unknown));
        if (order === 'open-early') await deliverList();
        if (order !== 'detail') await refresh();
        expect(panel(sibling)).toHaveTextContent(unknown);
        expect(send(sibling)).toBeEnabled();
        fireEvent.click(screen.getByRole('button', { name: `Mark benign ${sibling.flow_id}` }));
        const draft = screen.getByLabelText('Analyst note');
        fireEvent.change(draft, { target: { value: 'Preserved draft' } });
        current = between;
        await open(sibling);
        await waitFor(() => expect(reads).toEqual([upper.sibling, sibling]));
        let captured: (() => void) | undefined;
        if (!held) {
          await waitFor(() => expect(panel(sibling)).toHaveTextContent('Actual publication: Not published'));
          captured = (Object.entries(send(sibling)).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
        }
        current = renewed;
        if (order === 'detail') {
          // Only the independent preview sees the renewed edit.
          fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
          await deliverList();
          fireEvent.click(await screen.findByRole('button', { name: `Preview candidate ${renewed.detail!.candidate_ip}` }));
          await waitFor(() => expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(renewed.detail));
          fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
          fireEvent.click(screen.getByRole('button', { name: 'Work information' }));
        } else await refresh();
        await act(async () => { answer.release(); });
        await waitFor(() => expect(client.isMutating()).toBe(0));
        expect(screen.getByLabelText('Analyst note')).toHaveValue('Preserved draft');
        if (order === 'unobserved') {
          expect(panel(sibling)).toHaveTextContent('Actual publication: Not published');
          expect(send(sibling)).toBeEnabled();
          return;
        }
        await act(async () => { captured?.(); });
        expect(posts).toEqual([]);
        expect(panel(sibling)).toBeFalsy();
        await open(sibling);
        await waitFor(() => expect(panel(sibling)).toHaveTextContent(unknown));
        expect(reads).toEqual([upper.sibling, sibling, renewed.sibling]);
        await act(async () => { captured?.(); });
        expect(posts).toEqual([]);
        fireEvent.click(send(sibling));
        await screen.findByText('Intercepted locally');
        expect(posts).toEqual([{ idempotency_key: expect.any(String), ...renewed.sibling.recommended_reanalysis }]);
      } finally {
        view.unmount(); client.clear(); list.release(); preview.release(); answer.release();
      }
    });
  }
}

// Work can open before any list has settled. Sample each guide at the instant
// it is requested, independently of delivery and of the first queue sample.
function mount(count: number, first: string, next: string, preview?: string) {
  const { job, page, phases } = cases[`retention-${count}`];
  const current = phases[preview ?? next];
  const base = `/api/v1/analysis-jobs/${job.id}`;
  const queryKey = ['job-candidates', job.id, 1, job.status];
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  const queue = latch(), winner = latch(), sibling = latch(), sampled = latch(), deliver = latch();
  let refresh = phases[next];
  const reads: Guide[] = [], posts: object[] = [];
  let lists = 0;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (url === base) return Response.json(job);
    if (url === `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`) {
      const firstList = ++lists === 1;
      await queue.promise;
      const result = Response.json(firstList ? phases[next].queue : refresh.queue);
      if (!firstList) { sampled.release(); await deliver.promise; }
      return result;
    }
    if (url.startsWith(`${base}/flows?`)) return Response.json(page);
    if (current.detail && url === `${base}/candidates/${current.detail.id}`) return Response.json(current.detail);
    for (const role of ['winner', 'sibling'] as const) {
      const fresh = current[role];
      if (url !== `${base}/flows/${fresh.flow_id}/detection-guidance`) continue;
      const original = phases[role === 'sibling' && preview ? 'upper' : first][role];
      const guide = reads.includes(original) ? fresh : original;
      reads.push(guide);
      await (role === 'winner' ? winner : sibling).promise;
      return Response.json(guide);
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
  return {
    client, phases, reads, posts, current, winner, sibling,
    async start() {
      const work = await screen.findByRole('button', { name: 'Work information' });
      await waitFor(() => expect(lists).toBe(1));
      expect(client.getQueryData(queryKey)).toBeUndefined();
      fireEvent.click(work);
      await open(phases[first].winner);
      await waitFor(() => expect(reads).toEqual([phases[first].winner]));
      return work;
    },
    async confirm(beforeDelivery?: () => Promise<void>, sameStamp = false) {
      await act(async () => { queue.release(); });
      await waitFor(() => expect(client.getQueryData(queryKey)).toEqual(phases[next].queue));
      if (sameStamp) refresh = current;
      const pending = client.refetchQueries({ queryKey, exact: true }, { throwOnError: true });
      await sampled.promise;
      await beforeDelivery?.();
      await act(async () => { deliver.release(); await pending; });
      expect(lists).toBe(2);
      expect(client.getQueryData(queryKey)).toEqual(refresh.queue);
    },
    async preview(work: HTMLElement) {
      const detail = current.detail!;
      fireEvent.click(screen.getByRole('button', { name: 'Results & evidence' }));
      fireEvent.click(await screen.findByRole('button', { name: `Preview candidate ${detail.candidate_ip}` }));
      await screen.findByText(detail.id);
      expect(client.getQueriesData({ queryKey: ['candidate-queue-preview'] })[0][1]).toEqual(detail);
      fireEvent.click(screen.getByRole('button', { name: 'Close candidate detail' }));
      fireEvent.click(work);
    },
    async finish() {
      await act(async () => { winner.release(); sibling.release(); });
      await waitFor(() => expect(client.isMutating()).toBe(0));
      expect(lists).toBe(2);
    },
    close() {
      view.unmount(); client.clear();
      queue.release(); winner.release(); sibling.release(); deliver.release();
    },
  };
}

const retention = { initial: 'Currently retained', full: 'Currently retained', excluded: 'Excluded after publication', gone: 'No longer retained' };
for (const held of [false, true]) {
  const mode = held ? 'held' : 'live';
  for (const phase of ['bad', 'upper']) {
    it(`${mode}: first ${phase} score cannot contradict an already unknown publication`, async () => {
      const route = mount(1, phase, phase);
      const { current } = route;
      try {
        expect(current.winner.actual_publication.status).toBe('UNKNOWN');
        if (!held) route.winner.release();
        await route.start();
        if (!held) await waitFor(() => expect(panel(current.winner)).toHaveTextContent('Actual publication: Unknown'));
        await route.confirm();
        await route.finish();
        await waitFor(() => expect(panel(current.winner)).toHaveTextContent('Actual publication: Unknown'));
        expect(route.reads).toEqual([current.winner]);
      } finally { route.close(); }
    });
  }
  for (const [first, next, count] of [
    ['initial', 'initial', 1], ['full', 'full', 2], ['initial', 'excluded', 1], ['initial', 'gone', 1],
    ['initial', 'excluded', 2], ['initial', 'gone', 2], ['excluded', 'excluded', 1], ['gone', 'gone', 1],
  ] as const) {
    it(`${mode}: first complete list (${count} selected), ${first} → ${next} reconciles retention without guessing the reason`, async () => {
      const route = mount(count, first, next);
      const { current, phases, reads } = route;
      try {
        if (!held) route.winner.release();
        route.sibling.release();
        await route.start();
        if (!held) await waitFor(() => expect(panel(current.winner)).toHaveTextContent(retention[first]));
        await open(current.sibling);
        await waitFor(() => expect(send(current.sibling)).toBeEnabled());
        await route.confirm();
        await route.finish();
        expect(send(current.sibling)).toBeEnabled();
        expect(reads).toEqual([phases[first].winner, phases[first].sibling]);
        if (first !== next) {
          expect(panel(current.winner)).toBeFalsy();
          await open(current.winner);
        }
        await waitFor(() => expect(panel(current.winner)).toHaveTextContent(retention[next]));
      } finally { route.close(); }
    });
  }
  for (const order of ['after', 'matching', 'newer']) {
    it(`${mode}: ${order} preview cannot hide a different peer's absence`, async () => {
      const route = mount(2, 'initial', 'gone', 'goneTouch');
      try {
        if (!held) route.winner.release();
        const work = await route.start();
        if (!held) await screen.findByText(/Currently retained/);
        await route.confirm(order === 'after' ? undefined : () => route.preview(work), order === 'matching');
        if (order === 'after') await route.preview(work);
        await route.finish();
        expect(panel(route.current.winner)).toBeFalsy();
        await open(route.current.winner);
        await screen.findByText(/No longer retained/);
      } finally { route.close(); }
    });
  }
  for (const preview of ['winnerTouch', 'otherTouch']) for (const order of ['after', 'matching', 'newer']) {
    const scenario = order === 'after' ? 'after the complete return' : `before delivery of the complete return (${order} stamp)`;
    it(`${mode}: ${preview} ${scenario} does not erase the pending original`, async () => {
      const route = mount(2, 'initial', 'full', preview);
      const { current, phases, reads, posts } = route;
      try {
        const work = await route.start();
        if (!held) route.sibling.release();
        await open(current.sibling);
        await waitFor(() => expect(reads).toEqual([phases.initial.winner, phases.upper.sibling]));
        let captured: (() => void) | undefined;
        if (!held) {
          await waitFor(() => expect(panel(current.sibling)).toHaveTextContent('Actual publication: Unknown'));
          const button = send(current.sibling);
          expect(button).toBeEnabled();
          captured = (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
        }
        await route.confirm(order === 'after' ? undefined : () => route.preview(work), order === 'matching');
        expect(phases.full.queue.items).toHaveLength(2);
        if (order === 'after') await route.preview(work);
        if (!held) expect(send(current.sibling)).toBeEnabled();
        await route.finish();
        await act(async () => { captured?.(); });
        expect(posts).toEqual([]);
        expect(panel(current.sibling)).toBeFalsy();
        await open(current.sibling);
        await waitFor(() => expect(panel(current.sibling)).toHaveTextContent('Actual publication: Not published'));
        fireEvent.click(send(current.sibling));
        await screen.findByText('Intercepted locally');
        expect(posts).toEqual([{ idempotency_key: expect.any(String), ...current.sibling.recommended_reanalysis }]);
      } finally { route.close(); }
    });
  }
}
