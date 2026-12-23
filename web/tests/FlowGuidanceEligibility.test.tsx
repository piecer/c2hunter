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

type Phase = 'initial' | 'base' | 'bad' | 'returned' | 'again' | 'touch' | 'otherBad' | 'floor' | 'under' | 'upper' | 'between' | 'renewed' | 'otherLow' | 'blocked';
type Surface = 'preview' | 'queue';
type Mode = 'live' | 'captured' | 'held';
type Guide = {
  flow_id: string; candidate_ip: string; recommended_reanalysis: object;
  actual_publication: { status: 'C2' | 'NOT_PUBLISHED' | 'UNKNOWN'; retention: string };
};
type Row = Candidate & { updated_at?: string };
type Snapshot = { queue: Page<Row>; detail: Row; sibling: Guide; winner: Guide | null };
type History = { job: Job; page: object; phases: Record<Phase, Snapshot> };
const directory = dirname(fileURLToPath(import.meta.url));
const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve(directory, '../../.venv/bin/python');
const policies = ['legacy', 'service-v1'] as const;
const histories: Record<string, History> = {};
for (const policy of policies) {
  const args = ['-I', '-B', resolve(directory, 'flow_guidance_eligibility_fixture.py'), policy];
  Object.assign(histories, JSON.parse(execFileSync(python, args, { encoding: 'utf8', timeout: 30000 })));
}
const modes = ['live', 'captured', 'held'] as const;

function gate() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

function capture(button: HTMLElement) {
  return (Object.entries(button).find(([key]) => key.startsWith('__reactProps$'))?.[1] as { onClick: () => void }).onClick;
}

function review(name: string) {
  const { job, page, phases } = histories[name];
  const { sibling, winner, detail } = phases.initial;
  const base = `/analysis-jobs/${job.id}`;
  const urls = { queue: `${base}/candidates?page=1&page_size=25&minimum_score=0&sort=-score`, preview: `${base}/candidates/${detail.id}` };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const reads: string[] = [], posts: unknown[] = [];
  let phase: Phase = 'initial';
  let holdGuide: Promise<void> | undefined, holdQueue: Promise<void> | undefined;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const state = phases[phase];
    if (url.startsWith(`/api/v1${base}/flows?`)) return Response.json(page);
    if (url === `/api/v1${urls.preview}`) return Response.json(state.detail);
    if (url === `/api/v1${urls.queue}`) {
      const response = Response.json(state.queue);
      await holdQueue;
      return response;
    }
    for (const peer of ['sibling', 'winner'] as const) {
      const guide = state[peer];
      if (guide && url === `/api/v1${base}/flows/${guide.flow_id}/detection-guidance`) {
        reads.push(`${phase}:${peer}`);
        const response = Response.json(guide);
        await holdGuide;
        return response;
      }
    }
    if (url === `/api/v1${base}/reanalyze` && init?.method === 'POST') {
      posts.push(JSON.parse(String(init.body)));
      throw new Error('Intercepted locally');
    }
    throw new Error(`Unexpected fixture request: ${url}`);
  });
  const opener = (g = sibling) => screen.getByLabelText(`탐지 조정 가이드 ${g.flow_id}`);
  const panel = (g = sibling) => document.getElementById(`detection-guidance-${g.flow_id}`)?.closest('section');
  const send = () => within(panel()!).getByRole('button', { name: '추천 설정으로 재분석' });
  const mount = async () => {
    render(<StrictMode><QueryClientProvider client={client}><MemoryRouter>
      <JobFlowReviewPanel job={job} onInvestigate={() => {}}/>
    </MemoryRouter></QueryClientProvider></StrictMode>);
    await screen.findByLabelText(`탐지 조정 가이드 ${sibling.flow_id}`);
  };
  const request = (at: Phase, surface: Surface) => {
    phase = at;
    const queryKey = surface === 'preview' ? ['candidate-queue-preview', captureAuthentication().epoch, job.id, detail.id] : ['job-candidates', job.id, 1, job.status];
    const pending = client.fetchQuery({ queryKey, queryFn: () => api.get(urls[surface]) });
    expect(client.isFetching({ queryKey })).toBe(1);
    return async () => {
      await pending;
      expect(client.getQueryData(queryKey)).toEqual(phases[at][surface === 'preview' ? 'detail' : 'queue']);
    };
  };
  const project = (at: Phase, surface: Surface, onAccepted?: () => void) => act(async () => {
    await request(at, surface)();
    onAccepted?.();
  });
  const delayed = (at: Phase) => {
    const barrier = gate();
    holdQueue = barrier.promise;
    const finish = request(at, 'queue');
    holdQueue = undefined;
    return () => act(async () => { barrier.release(); await finish(); });
  };
  const check = (at: Phase, peer: 'sibling' | 'winner' = 'sibling') => {
    const guide = phases[at][peer]!;
    const outcome = { C2: 'C2 후보로 게시', NOT_PUBLISHED: '미게시', UNKNOWN: '확인 불가' }[guide.actual_publication.status];
    expect(panel(guide)).toHaveTextContent(`IP ${guide.candidate_ip} · 실제 게시 결과: ${outcome}`);
    if (peer === 'sibling') expect(send()).toBeEnabled();
  };
  const open = async (at: Phase, mode: Mode = 'live', withWinner = false) => {
    phase = at;
    const barrier = gate();
    holdGuide = mode === 'held' ? barrier.promise : undefined;
    const before = reads.length;
    const callbacks = [capture(opener())];
    fireEvent.click(opener());
    if (withWinner) fireEvent.click(opener(winner!));
    await waitFor(() => expect(reads.slice(before)).toEqual([`${at}:sibling`, ...(withWinner ? [`${at}:winner`] : [])]));
    holdGuide = undefined;
    const settle = async () => {
      await act(async () => barrier.release());
      await waitFor(() => {
        expect(client.isMutating()).toBe(0);
        expect(opener()).toBeEnabled();
        if (withWinner) expect(opener(winner!)).toBeEnabled();
      });
    };
    let onAccepted: (() => void) | undefined;
    if (mode === 'held') await waitFor(() => expect(opener()).toBeDisabled());
    else {
      await settle();
      check(at);
      if (withWinner) check(at, 'winner');
      callbacks.push(capture(send()), capture(within(panel()!).getByRole('button', { name: '가이드 닫기' })));
      if (mode === 'captured') onAccepted = callbacks[1];
    }
    return { mode, at, settle, callbacks, onAccepted };
  };
  const draft = () => {
    fireEvent.click(screen.getByLabelText(`Mark benign ${sibling.flow_id}`));
    const note = screen.getByLabelText('Analyst note');
    fireEvent.change(note, { target: { value: 'Keep my note' } });
    return () => {
      expect(screen.getByLabelText('Analyst note')).toBe(note);
      expect(note).toHaveValue('Keep my note');
    };
  };
  const submit = async (at: Phase) => {
    fireEvent.click(send());
    await screen.findByText('Intercepted locally');
    expect(posts).toEqual([{ idempotency_key: expect.any(String), ...phases[at].sibling.recommended_reanalysis }]);
  };
  const retired = async (old: Awaited<ReturnType<typeof open>>, to: Phase, first: Surface) => {
    expect(phases[old.at].sibling.actual_publication).not.toEqual(phases[to].sibling.actual_publication);
    const keepDraft = draft();
    const partial = first === 'preview' && phases[to].queue.items.length > 1 && phases[to].sibling.actual_publication.status !== 'UNKNOWN';
    await project(to, first, partial ? undefined : old.onAccepted);
    if (partial) {
      if (old.mode !== 'held') check(old.at);
      await project(to, 'queue', old.onAccepted);
    }
    if (old.mode === 'held') await old.settle();
    if (old.mode !== 'captured' && panel()) await act(async () => { fireEvent.click(send()); });
    expect({ sibling: !!panel(), winner: !!winner && !!panel(winner), posts: posts.length }).toEqual({ sibling: false, winner: false, posts: 0 });
    const before = [...reads];
    await open(to);
    await project(to, first === 'queue' ? 'preview' : 'queue');
    await act(async () => old.callbacks.forEach(call => call()));
    expect(reads).toEqual([...before, `${to}:sibling`]);
    expect(posts).toEqual([]);
    check(to);
    keepDraft();
    await submit(to);
  };
  return { phases, mount, open, project, delayed, retired, check, submit, winner, panel };
}

it.each(policies)('shows the saved %s threshold and limit only for a verified selection', async policy => {
  const t = review(`${policy}-c2-1`);
  await t.mount();
  await t.open('initial');
  expect(t.panel()).toHaveTextContent(`당시 설정 · ${policy} · 최소 점수 5 · 후보 한도 2`);
  expect(t.panel()).toHaveTextContent('모의 재평가');
  await t.open('bad');
  expect(t.panel()).toHaveTextContent('당시 설정 확인 불가');
  expect(t.panel()).not.toHaveTextContent(`당시 설정 · ${policy}`);
});

for (const first of ['queue', 'preview'] as const) {
  for (const count of [1, 2]) {
    it.each(modes)(`legacy ${count}: 5 → guide-only 4 → 60 via ${first}, %s`, async mode => {
      const t = review(`legacy-c2-${count}`);
      await t.project('base', 'queue');
      await t.project('base', 'preview');
      await t.mount();
      await t.open('base', 'live', true);
      const old = await t.open('bad', mode, true);
      await t.retired(old, 'returned', first);
    });
  }

  it.each([['returned', 'again', 'floor'], ['floor', 'under', 'upper']] as const)(
    `legacy two winners: %s → guide-only %s → %s via ${first}`, async (start, during, end) => {
      const t = review('legacy-c2-2');
      await t.mount();
      await t.project(start, 'queue');
      await t.retired(await t.open(during, 'captured'), end, first);
    });

  it(`legacy: visible eligible score change via ${first} retires only the winner`, async () => {
    const t = review('legacy-c2-1');
    await t.project('base', 'queue');
    await t.mount();
    await t.open('base', 'live', true);
    expect(t.phases.base.sibling).toEqual(t.phases.returned.sibling);
    await t.project('returned', first);
    expect(t.panel(t.winner!)).toBeFalsy();
    t.check('returned');
    await t.submit('returned');
  });

  it(`legacy: ${first} sees 65 → 65, never the intervening 60`, async () => {
    const t = review('legacy-c2-1');
    await t.mount();
    await t.project('initial', first);
    await t.project('upper', first === 'queue' ? 'preview' : 'queue');
    await t.open('between', 'live', true);
    expect(t.phases.between.winner).toEqual(t.phases.renewed.winner);
    await t.project('renewed', first);
    t.check('renewed', 'winner');
    t.check('renewed');
    await t.submit('renewed');
  });

  for (const policy of policies) {
    it.each(modes)(`${policy}: operational 0 → 1 via ${first}, %s`, async mode => {
      const t = review(`${policy}-operational-1`);
      await t.project('initial', 'queue');
      await t.mount();
      await t.retired(await t.open('initial', mode), 'bad', first);
    });

    it.each(modes)(`${policy}: first operational observation is nonzero via ${first}, %s`, async mode => {
      const t = review(`${policy}-operational-1`);
      await t.mount();
      await t.retired(await t.open('initial', mode), 'otherBad', first);
    });

    it.each(modes)(`${policy}: warm operational 1 → guide-only 0 → new 1 via ${first}, %s`, async mode => {
      const t = review(`${policy}-operational-1`);
      await t.project('bad', 'queue');
      await t.project('bad', 'preview');
      await t.mount();
      const finish = t.delayed('bad');
      const old = await t.open('returned', mode);
      await finish(); // exact stamp, delayed until after the guide
      if (mode !== 'held') t.check('returned');
      await t.retired(old, 'again', first);
    });

    it.each(modes)(`${policy}: warm operational 1 → 0 via ${first}, %s`, async mode => {
      const t = review(`${policy}-operational-1`);
      await t.project('bad', 'queue');
      await t.mount();
      await t.retired(await t.open('bad', mode), 'returned', first);
    });

    it(`${policy}: warm operational 0 → guide-only 1 → new 0 via ${first}`, async () => {
      const t = review(`${policy}-operational-1`);
      await t.project('base', 'queue');
      await t.mount();
      await t.retired(await t.open('bad', 'held'), 'returned', first);
    });

    it.each(['touch', 'otherBad'] as const)(`${policy}: ${first} sees still invalid %s, sibling uncertainty stays`, async to => {
      const t = review(`${policy}-operational-1`);
      await t.mount();
      await t.project('initial', first);
      await t.project('bad', first === 'queue' ? 'preview' : 'queue');
      const old = await t.open('bad', 'held');
      expect(t.phases.bad.sibling).toEqual(t.phases[to].sibling);
      await t.project(to, first);
      await old.settle();
      t.check(to);
      await t.submit(to);
    });
  }
}

for (const policy of policies) {
  it(`${policy}: a delayed nonzero queue cannot retire a guide requested after its sample`, async () => {
    const t = review(`${policy}-operational-1`);
    await t.project('base', 'queue');
    await t.mount();
    const finish = t.delayed('bad');
    await t.open('returned');
    await finish();
    t.check('returned');
    await t.submit('returned');
  });

  it.each(['bad', 'base'] as const)(`${policy}: operational %s → 0 needs a complete two-winner selection`, async start => {
    const t = review(`${policy}-operational-2`);
    await t.project(start, 'queue');
    await t.mount();
    await t.retired(await t.open('bad', 'captured'), 'returned', 'preview');
  });

  it(`${policy}: an invalid operational preview rules out a known sibling without needing the rest`, async () => {
    const t = review(`${policy}-operational-2`);
    await t.project('bad', 'queue');
    await t.mount();
    await t.retired(await t.open('returned', 'captured'), 'otherBad', 'preview');
  });

  it(`${policy}: operational recovery cannot mask the other winner below minimum`, async () => {
    const t = review(`${policy}-operational-2`);
    await t.project('initial', 'queue');
    await t.mount();
    await t.project('otherLow', 'queue');
    await t.open('otherLow');
    await t.project('blocked', 'queue');
    t.check('blocked');
    await t.submit('blocked');
  });
}

for (const kind of ['legacy-c2', 'legacy-operational', 'service-v1-operational'] as const) {
  it.each(['live', 'held'] as const)(`${kind}: a same-stamp full queue preserves a later %s read`, async mode => {
    const t = review(`${kind}-2`);
    await t.project('base', 'queue');
    await t.mount();
    await t.project('returned', 'preview');
    const finish = t.delayed('returned');
    const later = await t.open('again', mode);
    await finish();
    if (mode === 'held') await later.settle();
    t.check('again');
    await t.submit('again');
  });
}

it('service C2: no original score inferred from a warm adjusted winner or a newer identical value', async () => {
  const t = review('service-v1-c2-1');
  await t.project('upper', 'queue');
  await t.mount();
  await t.open('upper');
  await t.project('renewed', 'preview');
  t.check('renewed');
  await t.submit('renewed');
});

it('service C2: a renewed above-floor edit still disagrees with the pristine score', async () => {
  const t = review('service-v1-c2-2');
  await t.project('initial', 'queue');
  await t.mount();
  await t.project('upper', 'queue');
  await t.open('upper');
  await t.project('renewed', 'queue');
  t.check('renewed');
  await t.submit('renewed');
});

it('legacy C2: an alternate valid score cannot mask another ineligible winner', async () => {
  const t = review('legacy-c2-2');
  await t.project('otherLow', 'queue');
  await t.mount();
  await t.open('otherLow');
  await t.project('blocked', 'queue');
  t.check('blocked');
  await t.submit('blocked');
});
