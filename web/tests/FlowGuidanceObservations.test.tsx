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

type Policy = 'service' | 'legacy' | 'above' | 'multiple';
type Phase = 'initial' | 'base' | 'first' | 'other_touch' | 'restored' | 'second' | 'same' | 'repaired' | 'review' | 'excluded';
type Guide = {
  flow_id: string; candidate_ip: string; recommended_reanalysis: object;
  actual_publication: { status: 'C2' | 'NOT_PUBLISHED' | 'UNKNOWN'; retention: string };
};
type Row = Candidate & { updated_at?: string };
type Snapshot = { queue: Page<Row>; detail: Row; guides: Guide[] };
type History = { job: Job; ids: string[]; page: Page<{ flow_id: string; external_ip: string }>; phases: Record<Phase, Snapshot> };
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const histories: Record<Policy, History> = JSON.parse(execFileSync(python,
  ['-I', '-B', resolve(directory, 'flow_guidance_observations_fixture.py')], { encoding: 'utf8', timeout: 30000 }));
const policies = ['service', 'legacy'] as const;
const action = '추천 설정으로 재분석';

function capture(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

function gate() {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  return { release, pending };
}

async function review(policy: Policy, adapt?: (data: History) => void) {
  const data = structuredClone(histories[policy]);
  adapt?.(data);
  const { job, ids, phases } = data;
  const base = `/analysis-jobs/${job.id}`;
  const cid = phases.initial.detail.id;
  const queue = `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`;
  const detail = `${base}/candidates/${cid}`;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const reads: string[] = [], posts: unknown[] = [];
  let phase: Phase = 'initial';
  let delay: Promise<void> | undefined;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const snapshot = phases[phase];
    if (url.startsWith(`/api/v1${base}/flows?`)) return Response.json(data.page);
    if (url === `/api/v1${detail}`) return Response.json(snapshot.detail);
    if (url === `/api/v1${queue}`) {
      const response = Response.json(snapshot.queue);
      await delay;
      return response;
    }
    const index = ids.findIndex(id => url === `/api/v1${base}/flows/${id}/detection-guidance`);
    if (index !== -1) {
      const response = Response.json(snapshot.guides[index]);
      reads.push(`${phase}:${index}`);
      await delay;
      return response;
    }
    if (url === `/api/v1${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Local interception');
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
    <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
  </MemoryRouter></QueryClientProvider></StrictMode>);
  await screen.findByLabelText(`탐지 조정 가이드 ${ids[0]}`);
  const opener = (i: number) => screen.getByLabelText(`탐지 조정 가이드 ${ids[i]}`);
  const panel = (i: number) => document.getElementById(`detection-guidance-${ids[i]}`)?.closest('section');
  const send = (i: number) => within(panel(i)!).getByRole('button', { name: action });
  const visible = () => ids.map((_, i) => !!panel(i));
  const check = (at: Phase, index: number) => {
    const { candidate_ip } = phases.initial.guides[index];
    const { status, retention } = phases[at].guides[index].actual_publication ?? { status: 'UNKNOWN' };
    const outcome = { C2: 'C2 후보로 게시', NOT_PUBLISHED: '미게시', UNKNOWN: '확인 불가' }[status];
    expect(panel(index)).toHaveTextContent(`IP ${candidate_ip} · 실제 게시 결과: ${outcome}`);
    if (status === 'C2') expect(panel(index)).toHaveTextContent(retention === 'RETAINED' ? '현재 보존 중' : '게시 후 제외');
  };
  const holdQueue = async (at: Phase) => {
    const barrier = gate();
    phase = at;
    delay = barrier.pending;
    const queryKey = ['job-candidates', job.id, 1, job.status];
    const pending = client.fetchQuery({ queryKey, queryFn: () => api.get(queue) });
    expect(client.isFetching({ queryKey })).toBe(1);
    delay = undefined;
    return () => act(async () => { barrier.release(); expect(await pending).toEqual(phases[at].queue); });
  };
  const project = async (at: Phase, preview: boolean, callback?: () => void) => {
    phase = at;
    const queryKey = preview ? ['candidate-queue-preview', captureAuthentication().epoch, job.id, cid] : ['job-candidates', job.id, 1, job.status];
    await act(async () => {
      await client.fetchQuery({ queryKey, queryFn: () => api.get(preview ? detail : queue) });
      expect(client.getQueryData(queryKey)).toEqual(phases[at][preview ? 'detail' : 'queue']);
      callback?.();
    });
  };
  const open = async (at: Phase, indices: number[], hold = false) => {
    const barrier = gate();
    phase = at;
    delay = hold ? barrier.pending : undefined;
    const before = reads.length;
    const callbacks = indices.map(i => capture(opener(i)));
    indices.forEach(i => fireEvent.click(opener(i)));
    await waitFor(() => expect(reads.slice(before)).toEqual(indices.map(i => `${at}:${i}`)));
    delay = undefined;
    const settle = async () => {
      if (hold) await act(async () => barrier.release());
      await waitFor(() => indices.forEach(i => expect(opener(i)).toBeEnabled()));
    };
    let reanalyze: (() => void) | undefined;
    if (hold) await waitFor(() => indices.forEach(i => expect(opener(i)).toBeDisabled()));
    else {
      await settle();
      await waitFor(() => indices.forEach(i => check(at, i)));
      if (indices.includes(2) && policy !== 'multiple') {
        expect(send(2)).toBeEnabled();
        reanalyze = capture(send(2));
        callbacks.push(reanalyze, capture(within(panel(2)!).getByRole('button', { name: '가이드 닫기' })));
      }
    }
    return { settle, callbacks, reanalyze };
  };
  const draft = () => {
    fireEvent.click(screen.getByLabelText(`Mark benign ${ids[2]}`));
    const input = screen.getByLabelText('Analyst note');
    fireEvent.change(input, { target: { value: 'Keep this draft' } });
    return () => {
      expect(screen.getByLabelText('Analyst note')).toBe(input);
      expect(input).toHaveValue('Keep this draft');
    };
  };
  const submit = async (at: Phase, index = 2) => {
    fireEvent.click(send(index));
    await screen.findByText('Local interception');
    expect(posts).toEqual([{ idempotency_key: expect.any(String), ...phases[at].guides[index].recommended_reanalysis }]);
  };
  return { project, holdQueue, open, panel, check, send, draft, reads, posts, visible, submit, client, job, phases };
}

for (const held of [false, true]) {
  for (const preview of [false, true]) {
    it.each(policies)(`%s: repair after confirmed return retires intervening uncertainty, preview=${preview}, held=${held}`, async policy => {
      const t = await review(policy);
      await t.project('initial', false);
      await t.project('first', false);
      await t.project('restored', true);
      await t.project('restored', false);
      await t.open('restored', [0, 2]);
      const repeat = await t.holdQueue('restored');
      const old = await t.open('second', [0, 2], held);
      const draft = t.draft();
      await repeat(); // The very same stamp is not another repair.
      if (!held) [0, 2].forEach(i => t.check('second', i));
      await t.project('repaired', preview, old.reanalyze);
      await t.project('repaired', preview);
      if (held) {
        await old.settle();
        if (t.panel(2)) await act(async () => { fireEvent.click(t.send(2)); });
      }
      expect({ visible: t.visible(), posts: t.posts.length }).toEqual({ visible: [false, false, false, false], posts: 0 });
      await t.open('repaired', [0, 2]);
      await t.project('repaired', !preview);
      await act(async () => old.callbacks.forEach(call => call()));
      expect(t.reads).toEqual(['restored:0', 'restored:2', 'second:0', 'second:2', 'repaired:0', 'repaired:2']);
      [0, 2].forEach(i => t.check('repaired', i));
      draft();
      await t.submit('repaired');
    });
  }

  for (const [from, to] of [['base', 'first'], ['first', 'restored']] as const) {
    it.each(policies)(`%s: peer guide supersedes ${from} with ${to} before projections, held=${held}`, async policy => {
      const t = await review(policy);
      await t.project(from, false);
      const old = await t.open(from, [0, 2], held);
      const draft = t.draft();
      await t.open(to, [3]);
      if (!held) {
        t.check(from, 0); // The other IP has had no new guide or candidate read yet.
        await act(async () => old.reanalyze!());
      }
      await t.open(to, [1]);
      if (held) {
        await old.settle();
        if (t.panel(2)) await act(async () => { fireEvent.click(t.send(2)); });
      }
      expect({ visible: t.visible(), posts: t.posts.length }).toEqual({ visible: [false, true, false, true], posts: 0 });
      await t.open(to, [0, 2]);
      await act(async () => old.callbacks.forEach(call => call()));
      expect(t.reads).toEqual([`${from}:0`, `${from}:2`, `${to}:3`, `${to}:1`, `${to}:0`, `${to}:2`]);
      [0, 1, 2, 3].forEach(i => t.check(to, i));
      draft();
      await t.submit(to);
    });
  }

  it.each(policies)(`%s: EXCLUDED displaces only the older RETAINED peer guide, held=${held}`, async policy => {
    const t = await review(policy);
    await t.project('repaired', true);
    await t.open('repaired', [2]);
    const old = await t.open('repaired', [0], held);
    await t.open('excluded', [1]);
    if (held) await old.settle();
    expect(t.visible()).toEqual([false, true, true, false]);
    t.check('excluded', 1);
    await t.submit('repaired');
  });

  it.each(policies)(`%s: unchanged IP facts coexist independently across a workflow touch, held=${held}`, async policy => {
    const t = await review(policy);
    await t.project('repaired', false);
    const old = await t.open('repaired', [0, 2], held);
    await t.open('review', [1, 3]);
    await t.project('review', true);
    if (held) await old.settle();
    [0, 1, 2, 3].forEach(i => t.check('review', i));
    await t.submit('repaired');
  });
}

it.each(policies)('%s: a held read cannot cross a peer ABA even when the latest fact matches it', async policy => {
  const t = await review(policy);
  const old = await t.open('base', [2], true);
  await t.open('first', [3]);
  await t.open('restored', [3]);
  await old.settle();
  expect(t.visible()).toEqual([false, false, false, true]);
  await t.submit('restored', 3);
});

it.each(policies)('%s: identical UNKNOWN facts survive the newer stamp at the still edited score', async policy => {
  const t = await review(policy);
  await t.project('initial', false);
  await t.project('second', false);
  await t.open('second', [0, 2]);
  await t.open('same', [1, 3]);
  await t.project('same', true);
  [0, 1, 2, 3].forEach(i => t.check('same', i));
  await t.submit('same');
});

it('legacy: both peers keep concurrent facts when a sibling score remains above the floor', async () => {
  const t = await review('above');
  await t.project('base', false);
  await t.open('base', [0, 2]);
  await t.open('first', [1, 3]);
  [0, 1, 2, 3].forEach(i => t.check('first', i));
  await t.project('first', true);
  t.check('first', 2);
  await t.submit('first');
});

it('service: an incomplete preview is not a restored two-member selection', async () => {
  const t = await review('multiple');
  await t.project('initial', true);
  await t.project('base', true);
  await t.open('base', [0]);
  await t.open('first', [0]);
  await t.project('restored', true);
  t.check('first', 0);
});

it('service: a warm sibling guide survives unrelated workflow metadata without a winner score', async () => {
  const t = await review('service');
  await t.project('repaired', false);
  await t.open('repaired', [2]);
  await t.project('review', true);
  t.check('review', 2);
  await t.submit('review');
});

it.each(['wrong flow', 'wrong peer', 'missing', 'extra field', 'bad retention', 'numeric score'])('an invalid %s response is not evidence of uncertainty', async kind => {
  const t = await review('service', ({ phases }) => {
    const guide = phases.first.guides[3];
    if (kind === 'wrong flow') guide.flow_id = phases.first.guides[2].flow_id;
    if (kind === 'wrong peer') guide.candidate_ip = phases.first.guides[0].candidate_ip;
    if (kind === 'missing') Reflect.deleteProperty(guide, 'actual_publication');
    if (kind === 'extra field') Object.assign(guide.actual_publication, { extra: true });
    if (kind === 'bad retention') guide.actual_publication.retention = 'RETAINED';
    if (kind === 'numeric score') Object.assign(guide.actual_publication, { score: 0 });
  });
  await t.open('base', [2]);
  await t.open('first', [3]);
  t.check('base', 2);
  await t.submit('base');
});
it.each(policies)('%s: a delayed older queue is not evidence against a newer UNKNOWN', async policy => {
  const t = await review(policy);
  await t.project('initial', false);
  await t.project('base', true);
  await t.open('base', [0, 2]);
  const finish = await t.holdQueue('restored');
  await t.open('second', [0, 2]);
  await finish();
  await t.project('restored', true); // Both projections now agree on the old stamp.
  [0, 2].forEach(i => t.check('second', i));
  await t.submit('second');
});

it.each(policies)('%s: a pristine score followed by uncertainty and a stamped full return requires a fresh read', async policy => {
  const t = await review(policy);
  await t.project('initial', false);
  await t.open('initial', [0, 2]);
  await t.open('first', [0, 2]);
  await t.project('restored', true);
  expect(t.visible()).toEqual([false, false, false, false]);
  await t.open('restored', [2]);
  await t.submit('restored');
});

it.each(['missing selection', 'inconsistent counts', 'partial queue'] as const)('no restoration from %s', async kind => {
  const t = await review('service', ({ job, phases }) => {
    if (kind === 'missing selection') delete job.candidate_selection;
    if (kind === 'inconsistent counts') job.candidate_selection!.eligible_count++;
    if (kind === 'partial queue') phases.restored.queue.total = 2;
  });
  await t.project('initial', false);
  await t.project('base', true);
  await t.open('base', [0, 2]);
  await t.open('first', [0, 2]);
  await t.project('restored', false);
  [0, 2].forEach(i => t.check('first', i));
  await t.submit('first');
});

it('service: a full two-winner return retires uncertainty only after all scores match', async () => {
  const t = await review('multiple');
  await t.project('initial', false);
  await t.project('base', false);
  await t.open('base', [0, 2]);
  await t.open('first', [0, 2]);
  await t.project('restored', false);
  expect(t.visible()).toEqual([false, false, false, false]);
});

it('canonical IPv6 peers conflict without rewriting the requested flow or its displayed literal', async () => {
  const t = await review('service', ({ page, ids, phases }) => {
    for (const i of [2, 3]) {
      const literal = i === 2 ? '2001:DB8:0:0:0:0:0:1' : '2001:db8::1';
      page.items.find(row => row.flow_id === ids[i])!.external_ip = literal;
      for (const snapshot of Object.values(phases)) snapshot.guides[i].candidate_ip = literal;
    }
  });
  await t.open('base', [2]);
  await t.open('first', [3]);
  expect(t.visible()).toEqual([false, false, false, true]);
  await t.submit('first', 3);
});

it('same publication does not share the second flow’s recommendation', async () => {
  const t = await review('service', ({ phases }) => {
    Object.assign(phases.base.guides[3].recommended_reanalysis, { minimum_candidate_score: 99 });
  });
  await t.open('base', [2]);
  await t.open('base', [3]);
  expect(t.visible()).toEqual([false, false, true, true]);
  await t.submit('base');
});

it('service: another winner’s touch cannot mask an inconsistent member', async () => {
  const t = await review('multiple');
  await t.project('initial', false);
  await t.project('second', false);
  await t.open('second', [0, 2]);
  await t.project('other_touch', false);
  [0, 2].forEach(i => t.check('other_touch', i));
});

it('other jobs and epochs do not supply repair evidence', async () => {
  const t = await review('service');
  await t.project('initial', false);
  await t.project('base', true);
  await t.open('base', [0, 2]);
  await t.open('first', [0, 2]);
  await act(async () => {
    const other = histories.legacy;
    t.client.setQueryData(['job-candidates', other.job.id, 1, other.job.status], other.phases.restored.queue);
    t.client.setQueryData(['candidate-queue-preview', captureAuthentication().epoch - 1, t.job.id, t.phases.restored.detail.id], t.phases.restored.detail);
  });
  [0, 2].forEach(i => t.check('first', i));
  await t.submit('first');
});

for (const delayed of [false, true]) {
  it.each(policies)(`%s: a lagging queue observing an unchanged edit preserves UNKNOWN, delayed=${delayed}`, async policy => {
    const t = await review(policy);
    await t.project('initial', false);
    await t.project('second', true);
    const read = await t.open('second', [0, 2], delayed);
    await t.project('same', false);
    if (delayed) await read.settle();
    [0, 2].forEach(i => t.check('same', i));
    await t.submit('same');
  });

  it.each(policies)(`%s: a lagging queue observing a workflow touch preserves the repaired guide, delayed=${delayed}`, async policy => {
    const t = await review(policy);
    await t.project('initial', false);
    await t.project('second', false);
    await t.project('repaired', true);
    const read = await t.open('repaired', [0, 2], delayed);
    await t.project('review', false);
    if (delayed) await read.settle();
    [0, 2].forEach(i => t.check('review', i));
    await t.submit('review');
  });
}

it('service: a delayed winner supplies a previously missing original score after the next edit', async () => {
  const t = await review('service');
  await t.project('first', false);
  await t.project('first', true);
  const winner = await t.open('restored', [0], true);
  const sibling = await t.open('restored', [2]);
  await t.project('second', true);
  await winner.settle();
  await act(async () => sibling.reanalyze!());
  expect({ visible: t.visible(), posts: t.posts.length }).toEqual({ visible: [false, false, false, false], posts: 0 });
  await t.open('second', [0, 2]);
  await t.submit('second');
});

for (const held of [false, true]) {
  it(`a full queue can complete partial repair evidence for an older guide, held=${held}`, async () => {
    const t = await review('multiple');
    await t.project('initial', false);
    await t.project('base', false);
    await t.open('base', [0, 2]);
    const earlier = await t.open('first', [0, 2], held);
    await t.project('restored', true);
    if (!held) [0, 2].forEach(i => t.check('first', i));
    await t.project('restored', false);
    if (held) await earlier.settle();
    expect(t.visible()).toEqual([false, false, false, false]);
    await t.open('restored', [0, 2]);
    await t.project('restored', false);
    [0, 2].forEach(i => t.check('restored', i));
  });

  it(`exact queue catch-up cannot contradict a guide started after the preview, held=${held}`, async () => {
    const t = await review('multiple');
    await t.project('initial', false);
    await t.project('base', false);
    await t.open('base', [0, 2]);
    await t.project('restored', true);
    const finish = await t.holdQueue('restored');
    const later = await t.open('second', [0, 2], held);
    await finish();
    if (held) await later.settle();
    [0, 2].forEach(i => t.check('second', i));
  });
}
