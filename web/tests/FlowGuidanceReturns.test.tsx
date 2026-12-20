import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { JobFlowReviewPanel } from '../src/FlowReview';
import { api } from '../src/api';
import type { Job } from '../src/analysis';
import { captureAuthentication, setAuthentication } from '../src/authentication';
import type { Candidate } from '../src/candidate';
import { defaultFlowFilters } from '../src/flowFilterText';
import type { Page } from '../src/listData';
import type { FlowLabel } from '../src/useGuidanceSource';

type Label = 'old' | 'benign' | 'new' | 'renew' | 'tie' | 'latest';
type Flow = { flow_id: string; job_id: string; current_label: FlowLabel | null; current_label_unresolved?: boolean };
type Guide = { actual_publication: { status: string }; recommended_reanalysis: object };
type History = {
  job: Job; ids: string[];
  labels: Record<Label, { page: Page<Flow>; save: { label: FlowLabel }; guide?: Guide }>;
  phases: Record<string, { queue: Page<Candidate>; detail: Candidate; guides: Guide[] }>;
};
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const cases: Record<'legacy' | 'service' | 'excluded', History> = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_guidance_returns_fixture.py')], { encoding: 'utf8', timeout: 30000 }));
const panel = () => screen.queryByRole('region', { name: '탐지 조정 가이드' });
const button = (name: string) => screen.getByRole('button', { name });
const action = '추천 설정으로 재분석';
function capture(element: HTMLElement) {
  return (Object.entries(element).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}
function gate() {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  return { pending, release };
}
function review(client: QueryClient, job: Job) {
  return render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
    <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
  </MemoryRouter></QueryClientProvider></StrictMode>);
}

function publication(kind: keyof typeof cases, index: number, late: boolean) {
  const { job, ids, labels, phases } = cases[kind];
  const id = ids[index], cid = phases.initial.detail.id;
  const base = `/api/v1/analysis-jobs/${job.id}`;
  const queue = `/analysis-jobs/${job.id}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const preview = `/analysis-jobs/${job.id}/candidates/${cid}`;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10000 } } });
  const held = gate(), delayed = gate();
  const reads: string[] = [], writes: unknown[] = [];
  let stage = 'initial', blocked = false;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const at = phases[stage];
    if (url === `/api/v1${queue}` || url === `/api/v1${preview}`) {
      if (blocked) await delayed.pending;
      return Response.json(url.endsWith(cid) ? at.detail : at.queue);
    }
    if (url.startsWith(`${base}/flows?`)) return Response.json(labels.latest.page);
    if (url === `${base}/flows/${id}/detection-guidance`) {
      reads.push(stage);
      if (late && reads.length === 1) await held.pending;
      return Response.json(at.guides[index]);
    }
    if (url === `${base}/reanalyze` && init?.method === 'POST') {
      writes.push(JSON.parse(String(init.body)));
      throw new Error('Intercepted current reanalysis');
    }
    throw new Error(`Unexpected fixture request: ${url}`);
  });
  const project = (next: string, detail: boolean, hold = false, epoch = captureAuthentication().epoch) => {
    stage = next;
    const queryKey = detail ? ['candidate-queue-preview', epoch, job.id, cid] : ['job-candidates', job.id, 1, job.status];
    blocked = hold;
    const pending = client.fetchQuery({ queryKey, queryFn: () => api.get(detail ? preview : queue), staleTime: 0 });
    expect(client.isFetching({ queryKey })).toBe(1);
    blocked = false;
    return async () => {
      await act(async () => { if (hold) delayed.release(); await pending; });
      expect(client.getQueryData(queryKey)).toEqual(phases[next][detail ? 'detail' : 'queue']);
    };
  };
  const open = async (next: string) => {
    stage = next;
    const n = reads.length;
    const opener = await screen.findByRole('button', { name: `탐지 조정 가이드 ${id}` });
    expect(opener).toBeEnabled();
    const oldOpen = capture(opener);
    fireEvent.click(opener);
    await waitFor(() => expect(reads).toHaveLength(n + 1));
    if (!n && late) return [oldOpen];
    await screen.findByRole('button', { name: action });
    const status = phases[next].guides[index].actual_publication.status;
    expect(panel()).toHaveTextContent(`실제 게시 결과: ${{ C2: 'C2 후보로 게시', UNKNOWN: '확인 불가', NOT_PUBLISHED: '미게시' }[status]}`);
    return [oldOpen, capture(button(action)), capture(button('가이드 닫기'))];
  };
  const verify = async (old: (() => void)[], from: string, to: string) => {
    await act(async () => { held.release(); });
    await waitFor(() => expect(client.isMutating()).toBe(0));
    expect(panel() === null).toBe(true);
    await act(async () => old.forEach(call => call()));
    expect(reads).toEqual([from]);
    expect(writes).toEqual([]);
    await open(to);
    await act(async () => old.forEach(call => call()));
    expect(panel()).toBeVisible();
    expect(reads).toEqual([from, to]);
    expect(writes).toEqual([]);
    if (index === 1) {
      expect(button(action)).toBeEnabled();
      fireEvent.click(button(action));
      await screen.findByText('Intercepted current reanalysis');
      expect(writes).toEqual([{ idempotency_key: expect.any(String), ...phases[to].guides[index].recommended_reanalysis }]);
    }
  };
  return { mount: () => review(client, job), project, open, verify, id };
}

for (const late of [false, true]) {
  it.each([[0, false, true], [1, true, true], [0, true, true], [1, false, true], [0, false, false], [1, true, false]] as const)(`same projection changes again for peer %i, warm mount=%s, preview=%s, held=${late}`, async (index, warm, detail) => {
    const t = publication('service', index, late);
    await t.project('initial', !detail)();
    if (!warm) t.mount();
    const finish = t.project('plus', !detail, true);
    await t.project('returned', detail)();
    // Strict delivery order for cache seeding; the producer's own stamps are untouched.
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now + 1);
    await finish();
    if (warm) t.mount();
    const old = await t.open('returned');
    fireEvent.click(button(`Mark benign ${t.id}`));
    const note = screen.getByLabelText('Analyst note');
    fireEvent.change(note, { target: { value: 'Retain through return' } });
    await t.project('again', detail)();
    expect(screen.getByLabelText('Analyst note')).toBe(note);
    expect(note).toHaveValue('Retain through return');
    await t.verify(old, 'returned', 'again');
  });

  it.each([[false, 'floor', 'under'], [true, 'floor', 'under'], [false, 'under', 'recovered'], [true, 'under', 'recovered']] as const)(`legacy preview=%s, floor crossing %s to %s, held=${late}`, async (detail, from, to) => {
    const t = publication('legacy', 1, late);
    await t.project(from, false)();
    t.mount();
    const old = await t.open(from);
    await t.project(to, detail)();
    await t.verify(old, from, to);
  });

  it.each(['legacy', 'service'] as const)(`sibling queue loss in %s, held=${late}`, async kind => {
    const t = publication(kind, 1, late);
    await t.project('prior', false)();
    t.mount();
    const old = await t.open('prior');
    await t.project('missing', false)();
    await t.verify(old, 'prior', 'missing');
  });
}

it('preserves a stable sibling on a confirmed exclusion, a different epoch and a repeated page', async () => {
  const t = publication('excluded', 1, false);
  await t.project('prior', false)();
  t.mount();
  await t.open('prior');
  await t.project('plus', true, false, captureAuthentication().epoch - 1)();
  await t.project('missing', true)();
  await t.project('missing', false)();
  await t.project('missing', false)();
  expect(panel()).toBeVisible();
  expect(button(action)).toBeEnabled();
});

it('a strictly older delayed queue does not retire a fresh guide read after the timestamped return', async () => {
  const t = publication('service', 1, false);
  await t.project('initial', false)();
  t.mount();
  const finish = t.project('plus', false, true);
  await t.project('returned', true)();
  const old = await t.open('returned');
  await finish();
  expect(panel()).toBeVisible();
  await t.project('again', false)();
  await t.verify(old, 'returned', 'again');
});

it.each([0, 1])('a delayed pristine queue cannot seed over a newer edit for peer %i on remount', async index => {
  const t = publication('service', index, false);
  const finish = t.project('initial', false, true);
  await t.project('plus', true)();
  vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 1);
  await finish();
  t.mount();
  const old = await t.open('plus');
  await t.project('returned', false)();
  await t.verify(old, 'plus', 'returned');
});

it.each([[0, true], [1, true], [0, false], [1, false]] as const)('a new edit on the same projection is not catch-up for peer %i, preview=%s', async (index, detail) => {
  const t = publication('service', index, false);
  await t.project('initial', detail)();
  t.mount();
  await t.project('plus', !detail)();
  // The guide is read after restoration, but neither list has seen it. The
  // next +5 has the same value as the other projection, not the same stamp.
  const old = await t.open('returned');
  await t.project('again', detail)();
  await t.verify(old, 'returned', 'again');
});

function filterReview(from: Label, to: Label, mode: 'warm' | 'read' | 'cold' | 'renew' | 'retired') {
  const { job, ids, labels } = cases.service;
  const id = ids[1], base = `/api/v1/analysis-jobs/${job.id}`;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10000 } } });
  const stage = gate(), ack = gate();
  const calls: string[] = [], reads: Label[] = [], writes: unknown[] = [], unexpected: string[] = [];
  const verdict = labels[to].save.label.verdict;
  const c2 = verdict === 'C2';
  const name = `탐지 조정 가이드 ${id}`;
  let phase = from;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (url.startsWith(`${base}/flows?`)) {
      const at = phase;
      const filter = JSON.parse(new URLSearchParams(url.split('?')[1]).get('include_filter')!);
      const kind = filter.protocol === 'TCP' ? 'tcp' : 'default';
      expect(filter).toEqual(kind === 'tcp' ? { has_payload: true, protocol: 'TCP' } : { has_payload: true });
      calls.push(`${kind} ${at}`);
      if ((mode === 'cold' && kind === 'tcp' && at === from) || (mode === 'warm' && kind === 'default' && at === to)) await stage.pending;
      return Response.json(labels[at].page);
    }
    if (url === `${base}/flow-labels` && init?.method === 'POST') {
      writes.push(JSON.parse(String(init.body)));
      if (mode === 'cold' || mode === 'retired') await ack.pending;
      phase = to;
      return Response.json(labels[to].save, { status: 201 });
    }
    if (url === `${base}/flows/${id}/detection-guidance`) {
      const at = phase;
      reads.push(at);
      if (mode === 'renew' && reads.length === 1) await stage.pending;
      if (labels[at].guide) return Response.json(labels[at].guide);
    }
    unexpected.push(url);
    throw new Error('Unexpected fixture request');
  });
  const mark = () => screen.findByRole('button', { name: `Mark C2 ${id}` });
  const apply = () => {
    if (mode === 'read') phase = to;
    fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'TCP' } });
    fireEvent.click(button('Apply filters'));
  };
  const save = async () => {
    fireEvent.click(button(`Mark ${c2 ? 'C2' : 'benign'} ${id}`));
    fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'synthetic' } });
    if (c2) fireEvent.click(screen.getByLabelText('Create payload signature'));
    fireEvent.click(button(`Save ${verdict} label`));
    await waitFor(() => expect(writes).toEqual([{ flow_id: id, verdict, confidence: 'HIGH', note: 'synthetic', create_signature: false, signature_description: '' }]));
  };
  const check = (expected: Label) => {
    const active = client.getQueriesData<Page<Flow>>({ queryKey: ['job-flows', job.id], type: 'active' });
    expect(active).toHaveLength(1);
    const row = active[0][1]?.items.find(r => r.flow_id === id);
    const wanted = labels[expected].page.items.find(r => r.flow_id === id)!;
    expect(row?.current_label?.created_at).toBe(wanted.current_label?.created_at);
    expect(row).toEqual(wanted);
    const visible = within(button(`Mark C2 ${id}`).closest('tr')!);
    expect(visible.getByText(wanted.current_label?.verdict ?? 'Unresolved label')).toBeVisible();
    expect(!!screen.queryByRole('button', { name })).toBe(wanted.current_label?.verdict === 'C2');
    expect(unexpected).toEqual([]);
  };
  const drain = async () => waitFor(() => expect(client.isFetching() + client.isMutating()).toBe(0));
  return { client, job, labels, calls, reads, name, stage, ack, mark, save, apply, check, drain };
}

for (const mode of ['warm', 'cold', 'read'] as const) {
  it.each([['old', 'benign'], ['benign', 'new']] as const)(`${mode}: %s to %s survives reset or a late destination read`, async (from, to) => {
    const t = filterReview(from, to, mode);
    const c2 = to === 'new';
    const view = review(t.client, t.job);
    await t.mark();
    t.check(from);
    const stale = !c2 ? capture(button(t.name)) : undefined;
    if (!c2) {
      fireEvent.click(button(t.name));
      await screen.findByRole('button', { name: action });
    }
    if (mode === 'cold') {
      await t.save();
      t.apply();
      await waitFor(() => expect(t.calls).toEqual([`default ${from}`, `tcp ${from}`]));
      await act(async () => t.ack.release());
      await waitFor(() => expect(t.client.isMutating()).toBe(0));
      await act(async () => t.stage.release());
      await t.drain();
      await t.mark();
    } else {
      t.apply();
      await t.mark();
      if (mode === 'warm') {
        await t.save();
        await screen.findByText(`${c2 ? 'C2' : 'BENIGN'} label saved.`);
        if (c2) await screen.findByRole('button', { name: action });
      }
      await t.drain();
      t.check(to);
      fireEvent.click(button('Reset'));
      if (mode === 'warm') await waitFor(() => expect(t.calls).toContain(`default ${to}`));
    }
    await t.mark();
    t.check(to);
    if (!c2) expect(panel()).toBeNull();
    else if (mode === 'warm') expect(panel()).toBeVisible();
    await act(async () => { stale?.(); t.stage.release(); });
    await t.drain();
    t.check(to);
    expect(t.reads).toEqual(!c2 ? [from] : mode === 'warm' ? [to] : []);
    if (c2) {
      if (mode === 'warm') {
        expect(panel()).toBeVisible();
        fireEvent.click(button('가이드 닫기'));
      }
      fireEvent.click(button(t.name));
      expect(await screen.findByRole('button', { name: action })).toBeEnabled();
      expect(t.reads).toEqual(mode === 'warm' ? [to, to] : [to]);
    }
    view.unmount();
    review(t.client, t.job);
    await t.mark();
    await t.drain();
    t.check(to);
  });
}

it('uses an already settled newer label after remount, never another job or flow', async () => {
  const t = filterReview('old', 'benign', 'read');
  const key = ['job-flows', t.job.id, defaultFlowFilters(), 1];
  const filters = defaultFlowFilters();
  filters.include[0].protocol = 'TCP';
  t.client.setQueryData(['job-flows', t.job.id, filters, 1], t.labels.benign.page, { updatedAt: Date.now() - 50 });
  t.client.setQueryData(key, t.labels.old.page);
  t.client.setQueryData(['job-flows', cases.legacy.job.id, filters, 1], t.labels.latest.page);
  t.client.setQueryData(['job-flows', t.job.id, filters, 2], cases.legacy.labels.latest.page);
  review(t.client, t.job);
  await t.mark();
  t.check('benign');
  expect(t.calls).toEqual([]);
  expect(t.client.getQueryData(key)).toEqual(t.labels.benign.page);
});

it('keeps a producer-resolved conflict on a warm return', async () => {
  const t = filterReview('renew', 'tie', 'read');
  review(t.client, t.job);
  await t.mark();
  t.apply();
  await screen.findByText('Unresolved label');
  fireEvent.click(button('Reset'));
  await t.drain();
  t.check('tie');
});

it('an older settled projection cannot retire a new guide before the filter cache is reconciled', async () => {
  const t = filterReview('benign', 'new', 'read');
  review(t.client, t.job);
  await t.mark();
  t.apply();
  fireEvent.click(await screen.findByRole('button', { name: t.name }));
  await screen.findByRole('button', { name: action });
  await act(async () => {
    t.client.setQueryData(['job-flows', t.job.id, defaultFlowFilters(), 1], t.labels.benign.page);
  });
  expect(panel()).toBeVisible();
  fireEvent.click(button('Reset'));
  await t.drain();
  t.check('new');
  expect(panel()).toBeVisible();
  expect(t.reads).toEqual(['new']);
});

it('does not import a newer verdict from a mismatched page or epoch', async () => {
  const t = filterReview('old', 'benign', 'read');
  const filters = defaultFlowFilters();
  filters.include[0].protocol = 'TCP';
  t.client.setQueryData(['job-flows', t.job.id, defaultFlowFilters(), 1], t.labels.old.page);
  t.client.setQueryData(['job-flows', t.job.id, filters, 2], t.labels.benign.page);
  await t.client.fetchQuery({ queryKey: ['job-flows', t.job.id, filters, 1], queryFn: async () => t.labels.benign.page,
    meta: { flowEpoch: captureAuthentication().epoch - 1 } });
  review(t.client, t.job);
  await t.mark();
  t.check('old');
  expect(t.calls).toEqual([]);
});

it('an earlier authentication epoch cannot invalidate a successor or launch an automatic read', async () => {
  const t = filterReview('benign', 'new', 'retired');
  const view = review(t.client, t.job);
  await t.mark();
  await t.save();
  view.unmount();
  t.client.clear();
  setAuthentication(null);
  review(t.client, t.job);
  await t.mark();
  await act(async () => t.ack.release());
  await t.drain();
  expect(t.calls).toEqual(['default benign', 'default benign']);
  expect(t.reads).toEqual([]);
  t.check('benign');
});

it('a renewed C2 save queues its automatic read behind the old request, without duplicating either', async () => {
  const t = filterReview('new', 'renew', 'renew');
  review(t.client, t.job);
  await t.mark();
  fireEvent.click(button(t.name));
  await waitFor(() => expect(t.reads).toEqual(['new']));
  await t.save();
  await screen.findByText('C2 label saved.');
  expect(t.reads).toEqual(['new']);
  await act(async () => t.stage.release());
  await t.drain();
  expect(t.reads).toEqual(['new', 'renew']);
  expect(await screen.findByRole('button', { name: action })).toBeEnabled();
  t.check('renew');
});
