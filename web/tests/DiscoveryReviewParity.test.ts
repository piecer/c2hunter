import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createElement } from 'react';
import { expect, it, vi } from 'vitest';
import { setAuthentication } from '../src/authentication';
import DiscoveryQueue from '../src/DiscoveryQueue';
import { parseDiscoveryQueue, reviewHistory } from '../src/discoveryQueue';

const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve('../.venv/bin/python');
const reviewedAt = '2026-12-01T00:00:00Z';
const responses = execFileSync(python, ['-B', 'tests/discovery_review_fixture.py'], {
  encoding: 'utf8', timeout: 90_000,
}).split('\n');

const evidence: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'evidence'], {
  encoding: 'utf8', timeout: 90_000,
}));

function produced(name: string) {
  const body = evidence[name];
  expect(Buffer.byteLength(body)).toBeLessThanOrEqual(65536);
  const original = JSON.parse(body);
  parseDiscoveryQueue(original, original.job_id, original.page);
  return JSON.parse(body);
}

it('all_rows_outside: every matched peer needs an in-window observation', () => {
  const copy = produced('small');
  expect(copy.observation_count).toBe(3);
  copy.snapshot.outside_count = 3;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('ip_only_distinct_two: repeated observations cannot supply two different peer IPs', () => {
  const copy = produced('small');
  expect(copy.items[0].kinds).toEqual(['IP']);
  copy.items[0].distinct = 2;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('third_reservation: only the combined reservation prefix can carry the reserved reason', () => {
  const copy = produced('small');
  expect(copy.items[2].reason).toBe('RANKED');
  copy.items[2].reason = 'DISCOVERY_RESERVED';
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('limits mixed outbound overlap to the domain keys left in the same snapshot', () => {
  const copy = produced('mixedCapacity');
  expect(copy.items[0]).toMatchObject({ kinds: ['CERT_SHA256', 'DOMAIN'], distinct: 3 });
  expect(copy.items[1]).toMatchObject({ kinds: ['CERT_SHA256', 'IP'], distinct: 2047 });
  // Only one domain key fits. Two of the first peer's rows must be inbound.
  copy.observation_count--;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('requires the only available reservation to be marked', () => {
  const copy = produced('labels');
  copy.items[0].reason = 'RANKED';
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it.each([1, 2, 3])('requires ordered reservations ahead of rules in arm %i', index => {
  for (const slot of [0, 2]) {
    const copy = produced('contested');
    const arm = copy.arms[index];
    const { selected } = arm;
    [selected[slot], selected[1]] = [selected[1], selected[slot]];
    if (!slot) arm.gained.reverse();
    expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
  }
});

it.each([1, 2])('checks arm %i reservations against eligible omitted peers', index => {
  const copy = produced('contested');
  const arm = copy.arms[index];
  arm.selected[1] = arm.gained[1] = '192.0.2.2';
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it('checks combined reservations across the selected/omitted boundary', () => {
  const copy = produced('contested');
  const [high, first, second, ...others] = copy.items;
  first.reason = 'BUDGET_LIMIT';
  second.reason = 'DISCOVERY_RESERVED';
  copy.items = [high, second, first, ...others];
  copy.arms[3].selected[1] = copy.arms[3].gained[1] = second.peer;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it('ranked_90_to_zero: a visible score cannot drop below a later winner', () => {
  const copy = produced('ranked');
  expect(copy.items[2].rule_score).toBe(90);
  copy.items[2].rule_score = 0;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it.each([79, 80])('rejects a cutoff winner at %i behind a visible omitted IPv4 rule', score => {
  const copy = produced('cutoff');
  expect(copy.items[4]).toMatchObject({ peer: '192.0.2.6', rule_score: 81 });
  expect(copy.items[5]).toMatchObject({ peer: '192.0.2.5', rule_score: 80 });
  copy.items[4].rule_score = score;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it.each([1, 2, 3])('rejects an addition ahead of a positive IPv6 rule in arm %i', index => {
  const copy = produced('spelling');
  const { selected } = copy.arms[index];
  expect(selected.slice(2)).toEqual(['2001:db8::4', '2001:db8::3']);
  // The hidden spelling permits this tie, not a positive rule behind a zero.
  [selected[2], selected[3]] = [selected[3], selected[2]];
  copy.items[3].rule_score = 1;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it.each(['spelling', 'ruleOnly'])('keeps the same private rule tie order across arms: %s', name => {
  const copy = produced(name);
  const { selected } = copy.arms[2];
  expect(selected.slice(2)).toEqual(['2001:db8::4', '2001:db8::3']);
  [selected[2], selected[3]] = [selected[3], selected[2]];
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('refuses to skip a ranked addition for a later literal peer', () => {
  const copy = JSON.parse(responses[0]);
  const arm = copy.arms[2];
  arm.selected[4] = arm.gained[4] = copy.items[5].peer;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it('cannot gain an omitted rule, even with matching behavior', () => {
  const copy = produced('mixed');
  const arm = copy.arms[1];
  arm.selected[1] = arm.gained[1] = '198.51.100.6';
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it.each([1, 2, 3])('cannot gain a rule-only identity or skip a retained rule in arm %i', index => {
  const copy = produced('hidden');
  const baseline = copy.arms[0].selected;
  const arm = copy.arms[index];
  arm.selected[4] = '198.51.100.6';
  arm.gained.push(arm.selected[4]);
  arm.displaced = baseline.slice(3);
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
  arm.selected = [arm.gained[0], ...baseline.slice(1)];
  arm.gained.pop();
  arm.displaced = [baseline[0]];
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it('keeps unseen IOC reservation identities in known literal order', () => {
  const last = JSON.parse(responses[1]);
  const arm = last.arms[2];
  [arm.selected[0], arm.selected[1]] = [arm.selected[1], arm.selected[0]];
  arm.gained = [...arm.selected];
  expect(() => parseDiscoveryQueue(last, last.job_id, 2)).toThrow();
});

it('cannot replace selected evidence with a peer from an unopened page', () => {
  const first = produced('page1');
  const arm = first.arms[3];
  arm.selected[1] = arm.gained[1] = '192.0.2.9';
  first.items[1].reason = 'BUDGET_LIMIT';
  first.selected_count--;
  first.omitted_count++;
  expect(() => parseDiscoveryQueue(first, first.job_id, 1)).toThrow();
});

it('bounds selected rule overlaps even when page one has not been loaded', () => {
  const last = produced('page3');
  // All 41 review peers are additions; the remaining winners are rule-only.
  expect(last.selected_count).toBe(2);
  last.selected_count++;
  last.omitted_count--;
  expect(() => parseDiscoveryQueue(last, last.job_id, 3)).toThrow('Could not verify the review.');
});

it.each([2, 3])('uses other lanes’ known gains to check an unseen cutoff in arm %i', index => {
  const last = JSON.parse(responses[1]);
  const arm = last.arms[index];
  expect(arm.selected[4]).toBe('203.0.113.13');
  arm.selected[4] = arm.gained[4] = '203.0.113.14';
  expect(() => parseDiscoveryQueue(last, last.job_id, 2)).toThrow('Could not verify the review.');
});

it.each(['IOC', 'BOTH'])('keeps identical reservation criteria consistent on an isolated %s tail', lane => {
  const last = lane === 'IOC' ? JSON.parse(responses[1]) : produced('page3');
  const arm = last.arms[3];
  [arm.selected[0], arm.selected[1]] = [arm.selected[1], arm.selected[0]];
  [arm.gained[0], arm.gained[1]] = [arm.gained[1], arm.gained[0]];
  expect(() => parseDiscoveryQueue(last, last.job_id, last.page)).toThrow('Could not verify the review.');
});

it('enforces forced reservation tiers before an implied BOTH peer is paged in', () => {
  const first = produced('split1');
  expect(first.arms.map(({ pool }: { pool: number }) => pool)).toEqual([3, 22, 5, 24]);
  expect(produced('overlap1').arms[3].gained).toEqual(['198.51.100.19', '192.0.2.2']);
  first.arms[2].pool++;
  expect(() => parseDiscoveryQueue(first, first.job_id, 1)).toThrow('Could not verify the review.');
});

it('enforces forced reservation tiers and IOC order on an isolated mixed tail', () => {
  const tail = produced('split2');
  expect(tail.items[0].peer).toBe('198.51.100.19');
  const combined = tail.arms[3];
  combined.gained.reverse();
  combined.selected.splice(0, 2, ...combined.gained);
  expect(() => parseDiscoveryQueue(tail, tail.job_id, 2)).toThrow('Could not verify the review.');
});

it.each(['visible', 'pending'])('counts a forced overlap against a distinct %s intersection on an isolated tail', source => {
  const last = produced('overlap2');
  expect(last.arms[3].gained).toEqual(['198.51.100.19', '192.0.2.2']);
  if (source === 'visible') {
    Object.assign(last.items[0], { priority: 'BOTH', kinds: ['IP'], distinct: 1 });
  } else {
    const ioc = last.arms[2];
    ioc.selected[1] = ioc.gained[1] = last.arms[1].gained[0];
  }
  expect(() => parseDiscoveryQueue(last, last.job_id, 2)).toThrow('Could not verify the review.');
});

it('orders a forced overlap consistently across two unseen behavior reservations', () => {
  const last = produced('split2');
  last.arms[2].pool += 2;
  const combined = last.arms[3];
  combined.gained = [...last.arms[1].gained];
  combined.selected.splice(0, 2, ...combined.gained);
  expect(parseDiscoveryQueue(last, last.job_id, 2).page).toBe(2);
  combined.gained.reverse();
  combined.selected.splice(0, 2, ...combined.gained);
  expect(() => parseDiscoveryQueue(last, last.job_id, 2)).toThrow('Could not verify the review.');
});

it('reserves enough behavior-only places for unseen winners outside the combined prefix', () => {
  const last = { ...produced('split2'), page: 13, items: [] };
  // Two omitted behavior winners need two behavior-only places. A BOTH
  // winner would have won a combined reservation, independent of its IP.
  last.arms[2].pool = last.arms[3].pool - 2;
  expect(parseDiscoveryQueue(last, last.job_id, 13).page).toBe(13);
  last.arms[2].pool++;
  expect(() => parseDiscoveryQueue(last, last.job_id, 13)).toThrow('Could not verify the review.');
});

it.each([1, 2])('checks that the missing tiers fit the display gaps on page %i', page => {
  const copy = produced(`split${page}`);
  // An additional IOC-only omission must precede all behavior-only peers.
  // With no rows loaded the new counts are possible; either boundary here
  // leaves no room for the required tier on the unseen side.
  copy.arms[2].pool++;
  copy.arms[1].pool--;
  if (page === 2) Object.assign(copy.items[0], { priority: 'IOC', behavior_score: null, kinds: ['IP'], distinct: 1 });
  expect(parseDiscoveryQueue({ ...copy, page: 13, items: [] }, copy.job_id, 13).items).toEqual([]);
  expect(() => parseDiscoveryQueue(copy, copy.job_id, page)).toThrow('Could not verify the review.');
});

function promoted(page: number) {
  const copy = produced(`split${page}`);
  const behavior = copy.arms[1];
  behavior.selected.splice(0, 2, '198.51.100.19', '198.51.100.1');
  behavior.gained = behavior.selected.slice(0, 2);
  return copy;
}

it.each([1, 2])('refuses an impossible behavior promotion from page %i alone before committing history', page => {
  const wrong = promoted(page);
  const verify = reviewHistory();
  expect(() => verify(parseDiscoveryQueue(wrong, wrong.job_id, page))).toThrow('Could not verify the review.');
  for (const n of [page, 3 - page, page]) {
    const good = produced(`split${n}`);
    verify(parseDiscoveryQueue(good, good.job_id, n));
  }
  // A genuinely overlapping hit can win the combined reservation despite
  // its low behavior score. Neither arrival order requires a prefetch.
  const overlap = reviewHistory();
  for (const n of [page, 3 - page]) {
    const good = produced(`overlap${n}`);
    overlap(parseDiscoveryQueue(good, good.job_id, n));
  }
});

it('keeps an impossible behavior promotion out of the panel and accepts authentic manual retry', async () => {
  const wrong = promoted(1);
  const fetcher = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(wrong))
    .mockResolvedValueOnce(new Response(evidence.split1))
    .mockResolvedValueOnce(new Response(evidence.split2));
  vi.stubGlobal('fetch', fetcher);
  setAuthentication('synthetic');
  const user = userEvent.setup();
  render(createElement(DiscoveryQueue, { jobId: wrong.job_id }));
  await user.click(screen.getByText('수동 검토 대기열'));
  const load = await screen.findByRole('button', { name: '저장된 검토 불러오기' });
  expect(fetcher).not.toHaveBeenCalled();
  await user.click(load);
  expect(screen.queryByRole('table')).toBeNull();
  expect(screen.getByRole('alert')).toBeVisible();
  expect(fetcher).toHaveBeenCalledOnce();
  await user.click(load);
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.getByRole('table', { name: '검토 대상' })).toBeVisible();
  expect(fetcher).toHaveBeenCalledTimes(2);
  await user.click(screen.getByRole('button', { name: '다음 검토 페이지' }));
  expect(screen.getByRole('rowheader', { name: '198.51.100.19' })).toBeVisible();
  expect(fetcher.mock.calls.map(([path, init]) => [path, init?.method])).toEqual(
    [1, 1, 2].map(n => [`/api/v1/analysis-jobs/${wrong.job_id}/discovery-queue?page=${n}`, 'GET']),
  );
});

it('checks evidence across skipped pages in either arrival order without poisoning a retry', () => {
  const first = produced('page1'), second = produced('page2'), last = produced('page3');
  const verify = reviewHistory();
  const page1 = parseDiscoveryQueue(first, first.job_id, 1);
  verify(page1);
  const bad = produced('page3');
  bad.items[0].peer = '192.0.2.101'; // After the reservations, before page one's last omission.
  const misplaced = parseDiscoveryQueue(bad, bad.job_id, 3);
  expect(() => verify(misplaced)).toThrow('Could not verify the review.');
  const page3 = parseDiscoveryQueue(last, last.job_id, 3);
  verify(page3);
  verify(parseDiscoveryQueue(second, second.job_id, 2));
  verify(page1);
  const reverse = reviewHistory();
  reverse(misplaced);
  expect(() => reverse(page1)).toThrow('Could not verify the review.');
});

it.each(['score', 'labels'])('rechecks %s across independently plausible pages, then admits the real page', fault => {
  const first = produced('scored1'), second = produced('scored2'), bad = produced('scored2');
  if (fault === 'score') bad.items[0].rule_score = 100;
  else Object.assign(bad.items[0], { kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 3 });
  const verify = reviewHistory();
  const page1 = parseDiscoveryQueue(first, first.job_id, 1);
  const altered = parseDiscoveryQueue(bad, bad.job_id, 2);
  verify(page1);
  page1.items.length = 0; // Consumer mutation cannot erase the first receipt.
  expect(() => verify(altered)).toThrow('Could not verify the review.');
  verify(parseDiscoveryQueue(second, second.job_id, 2));
  verify(parseDiscoveryQueue(first, first.job_id, 1));
});

it('mixed_reverse_omitted: the omitted partition keeps descending behavior scores', () => {
  const copy = produced('mixed');
  expect(copy.omitted_count).toBe(2);
  copy.items.push(...copy.items.splice(-2).reverse());
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('keeps selected items in evidence order, not in arm order', () => {
  const copy = produced('mixed');
  [copy.items[0], copy.items[1]] = [copy.items[1], copy.items[0]];
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('breaks tied evidence by literal peer, not numeric IP', () => {
  const copy = JSON.parse(responses[0]);
  expect(copy.items[10].peer).toBe('203.0.113.19');
  expect(copy.items[11].peer).toBe('203.0.113.2');
  [copy.items[10], copy.items[11]] = [copy.items[11], copy.items[10]];
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow('Could not verify the review.');
});

it('accounts for rule-only peers and multiple labels without charging an IP twice', () => {
  const copy = produced('labels');
  expect(copy.items[0].distinct).toBe(4);
  expect(copy.snapshot.outside_count).toBe(1);
  expect(() => parseDiscoveryQueue({ ...copy, observation_count: 3 }, copy.job_id, 1)).toThrow();
  copy.snapshot.outside_count = 2;
  expect(() => parseDiscoveryQueue(copy, copy.job_id, 1)).toThrow();
});

it('charges unseen rule-free IOC peers on a partial page', () => {
  const last = JSON.parse(responses[1]);
  last.snapshot.outside_count = 1;
  expect(() => parseDiscoveryQueue(last, last.job_id, 2)).toThrow('Could not verify the review.');
});

it('admits the actual paged POST and GET, never the private pin or a new verdict', () => {
  const bodies = responses.slice(0, 2);
  expect(bodies).toHaveLength(2);
  const job = JSON.parse(bodies[0]).job_id;
  const verify = reviewHistory();
  const peers = bodies.flatMap((body, i) => {
    expect(Buffer.byteLength(body)).toBeLessThanOrEqual(65536);
    const value = JSON.parse(body);
    const page = parseDiscoveryQueue(value, job, i + 1);
    verify(page);
    expect(page).toMatchObject({
      reviewedAt, observed: 21, selected: 5, omitted: 16, total: 21,
      snapshot: { state: 'READY', outside: 0 },
    });
    expect(page.arms.map(arm => arm.pool)).toEqual([0, 0, 21, 21]);
    expect(page.items.every(item => item.rule === null && item.distinct === 1 && item.kinds.join() === 'DOMAIN')).toBe(true);
    for (const patch of [{ pin: 'private' }, { total: 1 }, { manual_only: false }]) {
      expect(() => parseDiscoveryQueue({ ...value, ...patch }, job, i + 1)).toThrow();
    }
    return page.items.map(item => item.ip);
  });
  expect(peers).toEqual(Array.from({ length: 21 }, (_, i) => `203.0.113.${i + 1}`).sort());
});

it('admits real EXPIRED and FUTURE responses but refuses an invented outside count on either', () => {
  const bodies = responses.slice(2, 4);
  expect(bodies).toHaveLength(2);
  const snapshots = [
    { state: 'EXPIRED', expires: reviewedAt },
    { state: 'FUTURE', approved: '2026-12-01T00:00:00.000001Z' },
  ];
  bodies.forEach((body, i) => {
    expect(Buffer.byteLength(body)).toBeLessThanOrEqual(65536);
    const value = JSON.parse(body);
    const page = parseDiscoveryQueue(value, value.job_id, 1);
    expect(page).toMatchObject({
      reviewedAt, observed: 21, total: 0, selected: 0, omitted: 0, items: [],
      snapshot: { ...snapshots[i], revision: 'fixture-v1', outside: 0 },
    });
    expect(page.arms.map(arm => arm.pool)).toEqual([0, 0, 0, 0]);
    const snapshot = { ...value.snapshot, outside_count: 1 };
    expect(() => parseDiscoveryQueue({ ...value, snapshot }, value.job_id, 1)).toThrow('Could not verify the review.');
  });
});

const peers = ['192.0.2.44', '2001:db8::1', '::ffff:192.0.2.44'];

it.each([['legacy', 4], ['service-v1', 6]] as const)(
  'keeps the mapped peer distinct on the actual %s POST and GET', (_, start) => {
    expect(responses).toHaveLength(8);
    const bodies = responses.slice(start, start + 2);
    expect(bodies[1]).toBe(bodies[0]);
    const job = JSON.parse(bodies[0]).job_id;
    const verify = reviewHistory();
    for (const body of bodies) {
      expect(Buffer.byteLength(body)).toBeLessThanOrEqual(65536);
      const value = JSON.parse(body);
      expect(value.items.map(({ peer }: { peer: string }) => peer)).toEqual(peers);
      const page = parseDiscoveryQueue(value, job, 1);
      verify(page);
      expect(page).toMatchObject({ reviewedAt, observed: 3, selected: 3, total: 3, snapshot: { state: 'READY' } });
      expect(page.items.map(item => item.ip)).toEqual(peers);
      expect(page.arms.slice(2)).toMatchObject([
        { name: 'IOC', selected: peers, gained: peers },
        { name: 'COMBINED', selected: peers, gained: peers },
      ]);
      const alias = JSON.parse(body.replaceAll('::ffff:192.0.2.44', '::ffff:c000:22c'));
      expect(() => parseDiscoveryQueue(alias, job, 1)).toThrow('Could not verify the review.');
    }
  },
);

it('displays the producer’s dotted mapped peer only after manual creation and reload', async () => {
  const [created, saved] = responses.slice(6);
  const jobId = JSON.parse(created).job_id;
  const fetcher = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(created))
    .mockResolvedValueOnce(new Response(saved));
  vi.stubGlobal('fetch', fetcher);
  setAuthentication('synthetic');
  const user = userEvent.setup();
  render(createElement(DiscoveryQueue, { jobId }));
  await user.click(screen.getByText('수동 검토 대기열'));
  const create = await screen.findByRole('button', { name: '검토 생성' });
  expect(fetcher).not.toHaveBeenCalled();
  for (const action of [create, screen.getByRole('button', { name: '저장된 검토 불러오기' })]) {
    await user.click(action);
    const table = screen.getByRole('table', { name: '검토 대상' });
    expect(within(table).getAllByRole('rowheader').map(cell => cell.textContent)).toEqual(peers);
    expect(within(table).getByRole('rowheader', { name: peers[2] })).toBeVisible();
  }
  expect(fetcher.mock.calls.map(([, init]) => init?.method)).toEqual(['POST', 'GET']);
});

function replay(name: string, order: number[]) {
  const verify = reviewHistory();
  for (const n of order) {
    const value = produced(`${name}${n}`);
    const page = parseDiscoveryQueue(value, value.job_id, n);
    verify(page);
    verify(page);
  }
}

function refuseAndRetry(name: string, wrong: { job_id: string; page: number }, altered?: ReturnType<typeof parseDiscoveryQueue>) {
  const { job_id: job, page } = wrong;
  const other = 3 - page;
  const good = (n: number) => parseDiscoveryQueue(produced(`${name}${n}`), job, n);
  const bad = () => parseDiscoveryQueue(wrong, job, page);
  expect(bad).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  for (const otherFirst of [false, true]) {
    const verify = reviewHistory();
    if (otherFirst) verify(good(other));
    expect(() => verify(bad())).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    // Exercise history independently of wire parsing on a detached projection.
    if (altered) expect(() => verify(altered)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    for (const n of [page, other, page]) verify(good(n));
  }
}

it('charges an unseen rule after a behavior omission even with a ready snapshot', () => {
  const wrong = produced('allBehavior1');
  expect(wrong).toMatchObject({ observation_count: 168, total: 21, snapshot: { state: 'READY' } });
  expect(wrong.items.at(-1)).toMatchObject({ priority: 'BEHAVIOR', reason: 'BUDGET_LIMIT' });
  const near = produced('iocRule1');
  expect(near.observation_count).toBe(167);
  expect(near.items[5]).toMatchObject({ peer: '192.0.2.21', priority: 'IOC', rule_score: 80 });
  replay('iocRule', [1, 2]);
  replay('iocRule', [2, 1]);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.observation_count--;
  altered.observed--;
  refuseAndRetry('allBehavior', wrong, altered);
});

it('cannot promote an unseen behavior winner through a gap filled by higher tiers', () => {
  const wrong = produced('filled2');
  expect(wrong.arms.map(({ pool }: { pool: number }) => pool)).toEqual([3, 24, 23, 44]);
  expect(wrong.arms[1].gained).toEqual(['198.51.100.1', '198.51.100.2']);
  expect(wrong.items[0].peer).toBe('198.51.100.1');
  const promoted = ['198.51.100.21', '198.51.100.1'];
  for (const name of ['room', 'interleaved']) {
    const near = produced(`${name}2`);
    expect(near.items).toEqual(wrong.items);
    expect(near.arms[1].gained).toEqual(promoted);
    expect(produced(`${name}1`).items[19].peer).toBe(promoted[0]);
    replay(name, [1, 2, 3]);
    replay(name, [3, 2, 1]);
  }
  expect(produced('interleaved1').items[18].rule_score).toBe(0);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 2);
  wrong.arms[1].selected.splice(0, 2, ...promoted);
  wrong.arms[1].gained = promoted;
  altered.arms[1].selected.splice(0, 2, ...promoted);
  altered.arms[1].gained = promoted;
  refuseAndRetry('filled', wrong, altered);
  replay('filled', [2, 3, 1]);
});

it.each(['allBehavior', 'iocRule', 'filled', 'room', 'interleaved', 'maximum'])(
  'admits every page including revisits in forward, reverse and skipped order: %s', name => {
    const pages = Array.from({ length: 13 }, (_, i) => i + 1);
    if (name === 'maximum') expect(produced('maximum13')).toMatchObject({ total: 256, page: 13 });
    replay(name, pages);
    replay(name, [...pages].reverse());
    replay(name, [...pages.filter(n => !(n % 2)), ...pages.filter(n => n % 2)]);
  },
);

it.each(['legacy', 'service-v1'])('keeps knowable IPv6 tie prefixes across all %s ranked arms', policy => {
  const padded = produced(`${policy}-padded1`);
  const canonical = produced(`${policy}-canonical1`);
  expect(padded.arms[0].selected[0]).toBe(policy === 'legacy' ? '2001:db8::6' : '2001:db8::1');
  expect(canonical.arms[0].selected[0]).toBe('2001:db8::1');
  for (const [kind, i] of [['padded', 1], ['canonical', 1], ['ipv4', 0], ['prefix', 0]] as const) {
    const name = `${policy}-${kind}`;
    const wrong = produced(`${name}1`);
    expect(wrong.items.every(({ rule_score }: { rule_score: number }) => rule_score === 40)).toBe(true);
    for (const { selected } of wrong.arms) [selected[i], selected[i + 1]] = [selected[i + 1], selected[i]];
    refuseAndRetry(name, wrong);
  }
});

it('requires a hidden cutoff score to clear a tied IPv6 omission', () => {
  const wrong = produced('hiddenCutoff1');
  expect(wrong.arms[0].selected.at(-1)).toBe('203.0.113.1');
  const omitted = wrong.items.at(-1);
  expect(omitted).toMatchObject({ peer: '2001:db8::1', rule_score: 79, reason: 'BUDGET_LIMIT' });
  omitted.rule_score++;
  refuseAndRetry('hiddenCutoff', wrong);
});

it('requires one hidden IPv6 spelling between both zero-ranked canonical additions', () => {
  const wrong = produced('zero1');
  const dotted = produced('dotted1');
  // Only the private dotted tail puts this rule between ::1 and ::2.
  expect(dotted.arms[3].selected.slice(2)).toEqual(['2001:db8::1', '2001:db8::c000:201', '2001:db8::2']);
  replay('dotted', [2, 1]);
  for (const { selected } of wrong.arms.slice(1)) {
    expect(selected.slice(2)).toEqual(['2001:db8::1', '2001:db8::2', '2001:db8::3']);
    [selected[3], selected[4]] = [selected[4], selected[3]];
  }
  refuseAndRetry('zero', wrong);
});

it.each([
  ['short', ['INSUFFICIENT_STREAM_SAMPLES']],
  ['common', ['COMMON_SERVICES_EXCLUDED']],
  ['disjoint', ['COMMON_SERVICES_EXCLUDED', 'INSUFFICIENT_STREAM_SAMPLES']],
] as const)('charges each disjoint rejected stream outside the timing cohort: %s', (name, codes) => {
  const exact = produced('timed1');
  expect(exact.observation_count).toBe(64);
  expect(exact.items[0].timing).toBe(true);
  const wrong = produced(`${name}1`);
  expect(wrong.items).toEqual(exact.items);
  expect(wrong.observation_count).toBe(64 + codes.length);
  expect(wrong.warnings).toEqual(expect.arrayContaining([...codes]));
  wrong.observation_count--;
  refuseAndRetry(name, wrong);
});

it.each(['rows', 'peers'])('a feature warning proves a cohort of %s without a winner', field => {
  const wrong = produced('feature1');
  expect(wrong).toMatchObject({ observation_count: 64, items: [] });
  expect(wrong.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
  expect(wrong.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  if (field === 'rows') wrong.observation_count--;
  else wrong.excluded_peers = 249;
  refuseAndRetry('feature', wrong);
});

it.each(['service', 'extraService'])('reserves a separate eligible profile for a small service: %s', name => {
  const wrong = produced(`${name}1`);
  const near = produced(`${name}Short1`);
  expect(wrong.observation_count).toBe(name === 'service' ? 8 : 72);
  expect(wrong.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
  expect(near.warnings).toContain('INSUFFICIENT_STREAM_SAMPLES');
  expect(near.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
  expect(near.observation_count).toBe(wrong.observation_count - 1);
  wrong.observation_count--;
  refuseAndRetry(name, wrong);
});

const noIntervals = 'INSUFFICIENT_DISTINCT_TIMESTAMPS';
const aggregate = 'AGGREGATED_FLOW_TIMING_UNAVAILABLE';
it('keeps packet and aggregate profiles separate even without a service warning', () => {
  const wrong = produced('splitProfiles1');
  expect(wrong).toMatchObject({ observation_count: 72, items: [] });
  expect(wrong.warnings).toEqual(expect.arrayContaining([
    noIntervals, aggregate, 'INSUFFICIENT_FEATURE_COHORT', 'INSUFFICIENT_SERVICE_COHORT',
  ]));
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  expect(altered.observed).toBe(72);
  const warnings = altered.warnings.filter(code => code !== 'INSUFFICIENT_SERVICE_COHORT');
  refuseAndRetry('splitProfiles', { ...wrong, warnings }, { ...altered, warnings });
  wrong.observation_count--;
  altered.observed--;
  refuseAndRetry('splitProfiles', { ...wrong, warnings }, { ...altered, warnings });
  refuseAndRetry('splitProfiles', wrong, altered);
});

it.each([
  ['service', ['CAPTURE_CLOCK_UNOBSERVED']],
  ['packet', [noIntervals]],
  ['aggregate', [aggregate]],
  ['twoProfiles', [noIntervals, aggregate]],
] as const)('requires support for profile warnings alone: %s', (name, codes) => {
  const wrong = produced(`${name}1`);
  expect(wrong.warnings).toEqual(expect.arrayContaining([...codes]));
  expect(wrong.observation_count).toBe(8 * codes.length);
  expect(wrong.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
  const warnings = ['PRODUCER_COMPLETENESS_UNKNOWN', ...codes].sort();
  const page = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  refuseAndRetry(name, { ...wrong, warnings }, { ...page, warnings });
  // Keep the mandatory service warning while isolating each profile cost.
  wrong.warnings = [...warnings, 'INSUFFICIENT_SERVICE_COHORT'].sort();
  expect(parseDiscoveryQueue(wrong, wrong.job_id, 1).observed).toBe(wrong.observation_count);
  wrong.observation_count--;
  refuseAndRetry(name, { ...wrong, warnings });
  refuseAndRetry(name, wrong);
});

it.each([['timedPacket', noIntervals], ['timedAggregate', aggregate]])(
  'does not spend a recurrence baseline on an untimed profile: %s', (name, code) => {
    const wrong = produced(`${name}1`);
    expect(wrong.observation_count).toBe(72);
    expect(wrong.items[0].timing).toBe(true);
    expect(wrong.warnings).toContain(code);
    expect(parseDiscoveryQueue(wrong, wrong.job_id, 1).observed).toBe(72);
    const warnings = wrong.warnings.filter((warning: string) => warning !== 'INSUFFICIENT_SERVICE_COHORT');
    if (code === aggregate) refuseAndRetry(name, { ...wrong, warnings });
    else expect(parseDiscoveryQueue({ ...wrong, warnings }, wrong.job_id, 1).observed).toBe(72);
    wrong.observation_count--;
    refuseAndRetry(name, { ...wrong, warnings });
    refuseAndRetry(name, wrong);
  },
);

it('needs a separate inbound certificate row beside eight qualifying outbound samples', () => {
  const wrong = produced('profileCert1');
  expect(wrong).toMatchObject({ observation_count: 9, items: [{ priority: 'IOC', kinds: ['CERT_SHA256'], distinct: 1 }] });
  expect(wrong.warnings).toContain(aggregate);
  const short = produced('shortCert1');
  expect(short).toMatchObject({ observation_count: 1, items: wrong.items });
  expect(short.warnings).toContain('INSUFFICIENT_STREAM_SAMPLES');
  expect(produced('profileIP1')).toMatchObject({ observation_count: 8, items: [{ kinds: ['IP'] }] });
  replay('shortCert', [1, 2]);
  replay('profileIP', [2, 1]);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.observation_count--;
  altered.observed--;
  refuseAndRetry('profileCert', wrong, altered);
});

it('keeps common services disjoint from direct labels but not from matching IPs', () => {
  const wrong = produced('commonDomain1');
  expect(wrong).toMatchObject({ observation_count: 3, items: [{ kinds: ['DOMAIN'], distinct: 2 }] });
  expect(wrong.warnings).toEqual(expect.arrayContaining(['COMMON_SERVICES_EXCLUDED', 'INSUFFICIENT_STREAM_SAMPLES']));
  expect(produced('shortDomain1')).toMatchObject({ observation_count: 2, items: wrong.items });
  const ordinary = produced('ordinaryDomain1');
  expect(ordinary).toMatchObject({ observation_count: 3, items: wrong.items });
  expect(ordinary.warnings).not.toContain('COMMON_SERVICES_EXCLUDED');
  expect(produced('commonIP1')).toMatchObject({ observation_count: 1, items: [{ kinds: ['IP'] }] });
  replay('commonIP', [2, 1]);
  replay('shortDomain', [1, 2]);
  const mixed = produced('sharedMixed1');
  expect(mixed.observation_count).toBe(4);
  expect(mixed.items).toEqual(expect.arrayContaining([
    expect.objectContaining({ kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 3 }),
    expect.objectContaining({ kinds: ['DOMAIN'], distinct: 1 }),
  ]));
  for (const [name, page] of [['commonDomain', wrong], ['sharedMixed', mixed]] as const) {
    const altered = parseDiscoveryQueue(page, page.job_id, 1);
    page.observation_count--;
    altered.observed--;
    refuseAndRetry(name, page, altered);
  }
});

it('requires an excluded peer for a trust warning, not a trust warning for every exclusion', () => {
  const wrong = produced('trusted1');
  const rowOnly = produced('rowOnly1');
  for (const page of [wrong, rowOnly]) {
    expect(page).toMatchObject({ excluded_peers: 1, observation_count: 0, total: 0, items: [] });
  }
  expect(wrong.warnings).toContain('TRUSTED_PEERS_EXCLUDED');
  expect(rowOnly.warnings).not.toContain('TRUSTED_PEERS_EXCLUDED');
  expect(produced('empty1')).toMatchObject({ excluded_peers: 0, observation_count: 0, items: [] });
  replay('rowOnly', [1, 2]);
  replay('empty', [2, 1]);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.excluded_peers = 0;
  altered.excluded = 0;
  refuseAndRetry('trusted', wrong, altered);
});

it('fits the known IOC winner into the omitted literal order before accepting page one', () => {
  const wrong = produced('iocTail1'), near = produced('iocEarlier1');
  expect(wrong).toMatchObject({ total: 21, selected_count: 5, observation_count: 77 });
  expect(wrong.items[0]).toMatchObject({ priority: 'BOTH', reason: 'DISCOVERY_RESERVED' });
  expect(wrong.items.at(-1)).toMatchObject({ peer: '198.51.100.8', priority: 'IOC', reason: 'BUDGET_LIMIT' });
  expect(produced('iocTail2').items[0].peer).toBe('198.51.100.9');
  expect(wrong.arms[2].selected[4]).toBe('198.51.100.13');
  const earlier = near.arms[2].selected[4];
  expect(earlier).toBe('198.51.100.120');
  expect(near.items[5]).toMatchObject({ peer: earlier, priority: 'IOC', reason: 'BUDGET_LIMIT' });
  expect(produced('iocEarlier2').items[0].peer).toBe('198.51.100.8');
  for (const name of ['iocTail', 'iocEarlier']) {
    replay(name, [1, 2, 1]);
    replay(name, [2, 1, 2]);
  }
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.arms[2].selected[4] = wrong.arms[2].gained[4] = earlier;
  altered.arms[2].selected[4] = altered.arms[2].gained[4] = earlier;
  expect(wrong.arms).toEqual(near.arms);
  refuseAndRetry('iocTail', wrong, altered);
});

it('fits displaced rule identities when a skipped page can only contain IOC rows', () => {
  const middle = produced('displaced2');
  expect(middle.arms[3].displaced).toEqual(['192.0.2.142', '192.0.2.144']);
  expect(middle.items.slice(0, 2)).toMatchObject([
    { peer: '192.0.2.142', priority: 'IOC' }, { peer: '192.0.2.144', priority: 'IOC' },
  ]);
  for (const n of [1, 3]) {
    const bad = produced(`displaced${n}`);
    // Alone the unseen rule could have behavior instead. The two IOC
    // boundaries together leave neither that option nor a rule-only seat.
    if (n === 1) bad.items.at(-1).peer = '192.0.2.143';
    else bad.items[0].peer = '192.0.2.141';
    const verify = reviewHistory();
    const good = (i: number) => parseDiscoveryQueue(produced(`displaced${i}`), bad.job_id, i);
    const altered = parseDiscoveryQueue(bad, bad.job_id, n);
    verify(good(4 - n));
    expect(() => verify(altered)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    for (const i of [n, 2, 4 - n, n]) verify(good(i));
  }
});

it('cannot spend an unseen selected intersection twice to move an IOC gain ahead of a rule', () => {
  const wrong = produced('singleLane2'), near = produced('bothLanes2');
  expect(wrong.items).toEqual(near.items);
  expect(wrong.items).toMatchObject([{ peer: '198.51.100.1', priority: 'IOC', rule_score: 0 }]);
  expect(wrong.arms[2].gained).toEqual(['192.0.2.100', '192.0.2.103']);
  expect(wrong.arms[1].gained).toContain('192.0.2.100');
  expect(wrong.arms[3].gained).toContain('192.0.2.100');
  const later = near.arms[2].gained[1];
  expect(produced('bothLanes1').items[5]).toMatchObject({ peer: later, priority: 'BOTH', reason: 'BUDGET_LIMIT' });
  replay('bothLanes', [2, 1]);
  replay('bothLanes', [1, 2]);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 2);
  wrong.arms[2].selected[1] = wrong.arms[2].gained[1] = later;
  altered.arms[2].selected[1] = altered.arms[2].gained[1] = later;
  expect(wrong.arms[2]).toEqual(near.arms[2]);
  refuseAndRetry('singleLane', wrong, altered);
});

it('cannot share one qualifying profile across two peers matching the same domain', () => {
  const near = produced('oneOwner1'), wrong = produced('twoOwners1');
  expect(near).toMatchObject({ observation_count: 10, items: [{ kinds: ['CERT_SHA256', 'DOMAIN'], distinct: 2 }] });
  expect(wrong.observation_count).toBe(11);
  expect(wrong.items).toMatchObject([{ kinds: ['DOMAIN'], distinct: 1 }, near.items[0]]);
  expect(wrong.warnings).toEqual(expect.arrayContaining([
    'COMMON_SERVICES_EXCLUDED', 'INSUFFICIENT_STREAM_SAMPLES', aggregate,
  ]));
  replay('oneOwner', [1, 2]);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.observation_count--;
  altered.observed--;
  refuseAndRetry('twoOwners', wrong, altered);
});

it('charges behavior for a hidden rule that no longer fits the IOC tail', () => {
  const wrong = produced('singleRow1');
  expect(wrong).toMatchObject({ observation_count: 41, total: 41 });
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  const peer = '192.0.2.143';
  wrong.items.at(-1).peer = peer;
  altered.items[19] = { ...altered.items[19], ip: peer };
  // The same ordering is possible if enough rows remain for behavior.
  const near = produced('displaced1');
  near.items.at(-1).peer = peer;
  expect(parseDiscoveryQueue(near, near.job_id, 1).items).toEqual(altered.items);
  refuseAndRetry('singleRow', wrong, altered);
});

const suppression = 'SUPPRESSED_CONTROL_OR_RETRY_ROWS';
it.each(['allSuppressed', 'mixedSuppression'])('requires a raw row for suppression: %s', name => {
  const wrong = produced(`${name}1`);
  expect(wrong.warnings).toContain(suppression);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  if (name === 'allSuppressed') {
    expect(wrong).toMatchObject({ observation_count: 0, excluded_peers: 1, items: [] });
    wrong.excluded_peers = altered.excluded = 0;
  } else {
    expect(wrong).toMatchObject({ observation_count: 1, excluded_peers: 0, items: [{ priority: 'IOC' }] });
    wrong.observation_count = altered.observed = 8192;
  }
  refuseAndRetry(name, wrong, altered);
});

it('allows a suppressed row to account for an exclusion at the raw ceiling', () => {
  const excluded = produced('excludedMaximum1');
  expect(excluded).toMatchObject({ observation_count: 8191, excluded_peers: 1 });
  expect(excluded.warnings).toContain(suppression);
  expect(produced('rawMaximum1')).toMatchObject({ observation_count: 8192, excluded_peers: 0 });
  for (const name of ['empty', 'rawMaximum', 'excludedMaximum']) replay(name, [2, 1, 2]);
});

it('requires distinct recurrence instants even if the approval and review spellings differ', () => {
  const wrong = produced('wide1');
  expect(wrong).toMatchObject({ observation_count: 64, snapshot: { outside_count: 0 }, items: [{ timing: true }] });
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  if (altered.snapshot.state !== 'READY') throw new Error('Expected ready timing fixture');
  for (const approved of [wrong.reviewed_at, wrong.reviewed_at.replace('Z', '.000000Z')]) {
    wrong.snapshot.approved_at = approved;
    refuseAndRetry('wide', wrong, { ...altered, snapshot: { ...altered.snapshot, approved } });
  }
});

it.each([
  ['31Z', '31Z', 56],
  ['30.999999Z', '31Z', 48],
  ['31.000001Z', '31.000006Z', 16],
  ['31.000993Z', '31.000999Z', 8],
  ['31.000999Z', '31.001005Z', 8],
  ['31.000001Z', '31.000008Z', 0],
] as const)('counts inclusive recurrence instants %s to %s at microsecond precision', (start, end, minimum) => {
  const wrong = produced('singleton1');
  expect(wrong).toMatchObject({
    observation_count: 64, reviewed_at: '2026-01-01T00:45:31Z',
    snapshot: { approved_at: wrong.reviewed_at, outside_count: 56 }, items: [{ priority: 'BOTH', timing: true }],
  });
  wrong.snapshot.approved_at = `2026-01-01T00:45:${start}`;
  wrong.reviewed_at = `2026-01-01T00:45:${end}`;
  wrong.snapshot.outside_count = minimum;
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  expect(altered.snapshot.outside).toBe(minimum);
  if (minimum) {
    wrong.snapshot.outside_count = minimum - 1;
    refuseAndRetry('singleton', wrong, { ...altered, snapshot: { ...altered.snapshot, outside: minimum - 1 } });
  }
});

it('requires recurrence instants only for timing evidence with a READY window', () => {
  const wrong = produced('noTimingHit1');
  expect(wrong).toMatchObject({ snapshot: { outside_count: 56 }, items: [{ priority: 'BEHAVIOR', timing: true }] });
  wrong.snapshot.outside_count = 0;
  refuseAndRetry('noTimingHit', wrong);
  wrong.items[0].timing = false;
  // Losing the timing score alone does not erase the measured baseline.
  refuseAndRetry('noTimingHit', wrong);
  wrong.warnings = [...wrong.warnings, noIntervals, 'INSUFFICIENT_FEATURE_COHORT'].sort();
  expect(parseDiscoveryQueue(wrong, wrong.job_id, 1).snapshot.outside).toBe(0);
  for (const name of ['timed', 'futureTiming', 'expiredTiming', 'wide', 'singleton', 'noTimingHit']) {
    expect(produced(`${name}1`).items[0].timing).toBe(true);
    replay(name, [2, 1, 2]);
  }
});

it('checks recurrence instants across pages before committing the ninth timing claim', () => {
  const first = produced('timingTail1'), wrong = produced('timingTail2');
  expect(first.snapshot.outside_count).toBe(56);
  expect(first.items[0]).toMatchObject({ timing: true, priority: 'BOTH' });
  expect(wrong.items).toHaveLength(8);
  for (const row of wrong.items) {
    expect(row.timing).toBe(false);
    row.timing = true;
  }
  const initial = parseDiscoveryQueue(first, first.job_id, 1);
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 2);
  const verify = reviewHistory();
  verify(initial);
  expect(() => verify(altered)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  verify(parseDiscoveryQueue(produced('timingTail2'), first.job_id, 2));
  verify(initial);
  const reverse = reviewHistory();
  reverse(altered);
  expect(() => reverse(initial)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  replay('timingTail', [2, 1, 2]);
});

it.each(['lower', 'equal'])('fits a hidden behavior reservation behind the %s rule overlap', name => {
  const wrong = produced(`${name}1`), high = produced('higher1');
  expect(wrong.items[0]).toMatchObject({ priority: 'BOTH', peer: '203.0.113.1', behavior_score: 49 });
  expect(wrong.items[19]).toMatchObject({ priority: 'BEHAVIOR', rule_score: 25, peer: '203.0.113.2' });
  expect(produced(`${name}2`).items[0].peer).toBe('203.0.113.3');
  expect(high.items[19]).toMatchObject({ peer: '203.0.113.3', behavior_score: 55 });
  expect(high.arms[1].gained).toEqual(['203.0.113.3', '203.0.113.1']);
  const tie = produced('tieFits1');
  expect(tie.arms[1].gained).toEqual(['203.0.113.2', '203.0.113.3']);
  expect(tie.items[19]).toMatchObject({ peer: '203.0.113.1', behavior_score: 49 });
  for (const source of [name, 'higher', 'tieFits']) {
    replay(source, [1, 2, 1]);
    replay(source, [2, 1, 2]);
  }
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  wrong.arms[1] = high.arms[1];
  altered.arms[1] = parseDiscoveryQueue(high, high.job_id, 1).arms[1];
  expect(wrong.arms).toEqual(high.arms);
  refuseAndRetry(name, wrong, altered);
});

it('bounds a hidden behavior reservation below a visible zero', () => {
  const floor = produced('floor1');
  expect(floor.arms[1].gained).toEqual(['203.0.113.3', '203.0.113.1']);
  expect(produced('floor2').items[0].behavior_score).toBe(0);
  floor.items[0].behavior_score = 0;
  refuseAndRetry('floor', floor);
});

it('bounds a hidden behavior reservation above a visible hundred', () => {
  const ceiling = produced('ceiling2');
  expect(ceiling.items[0]).toMatchObject({ peer: '198.51.100.4', behavior_score: 99 });
  expect(ceiling.arms[1].gained).toEqual(['203.0.113.1', '203.0.113.2']);
  expect(produced('later2').items[0]).toMatchObject({ peer: '203.0.113.3', behavior_score: 100 });
  replay('later', [2, 1]);
  ceiling.items[0].behavior_score = 100;
  refuseAndRetry('ceiling', ceiling);
});

it('fits both hidden behavior reservations between a rule and a visible nonwinner', () => {
  const wrong = produced('chain1'), near = produced('oneMore1');
  expect(wrong.items[0]).toMatchObject({ priority: 'BOTH', behavior_score: 0 });
  expect(wrong.items[19]).toMatchObject({ rule_score: 25, behavior_score: 1 });
  expect(wrong.arms[1].gained).toEqual(['203.0.113.3', '203.0.113.4']);
  expect(near.items[19].behavior_score).toBe(2);
  expect(near.arms[1].gained).toEqual(['203.0.113.4', '203.0.113.3']);
  replay('oneMore', [2, 1, 2]);
  wrong.arms[1] = near.arms[1];
  refuseAndRetry('chain', wrong);
});

it('fits the hidden behavior reservation across two skipped gaps in either arrival order', () => {
  const first = produced('twoGaps1'), wrong = produced('twoGaps3');
  expect(first.items[19]).toMatchObject({ peer: '198.51.100.100', behavior_score: 50 });
  expect(produced('twoGaps2').items[0]).toMatchObject({ peer: '203.0.113.3', behavior_score: 50 });
  expect(produced('lateGap4').items[0]).toMatchObject({ peer: '203.0.113.3', behavior_score: 5 });
  for (const name of ['twoGaps', 'lateGap']) {
    replay(name, [1, 3, 4, 2]);
    replay(name, [3, 1, 2, 4]);
  }
  // Only the middle gap could beat the selected BOTH peer's 49. Raising
  // its lower boundary closes that gap on a canonical tie, not in isolation.
  wrong.items[0].behavior_score = 50;
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 3);
  const good = (n: number) => parseDiscoveryQueue(produced(`twoGaps${n}`), first.job_id, n);
  const verify = reviewHistory();
  verify(good(1));
  expect(() => verify(altered)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  for (const n of [3, 4, 2, 1]) verify(good(n));
  const reverse = reviewHistory();
  reverse(altered);
  expect(() => reverse(good(1))).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
});

it.each(['Both', 'Solo'])('keeps omitted %s additions behind the visible behavior cutoff across gaps', suffix => {
  const name = `between${suffix}`;
  const first = produced(`${name}1`), wrong = produced(`${name}3`);
  expect(first.items[1]).toMatchObject({ peer: '203.0.113.2', behavior_score: 50 });
  expect(first.items[19]).toMatchObject({ rule_score: 25, behavior_score: 80 });
  expect(wrong.items).toMatchObject([{ peer: '198.51.100.99', rule_score: 25, behavior_score: 48 }]);
  expect(produced(`equalLast${suffix}3`).items[0]).toMatchObject({ peer: '203.0.113.99', behavior_score: 50 });
  for (const source of [name, `equalLast${suffix}`, `after${suffix}`]) {
    replay(source, [1, 3, 4, 2]);
    replay(source, [3, 1, 2, 4]);
  }
  // All twenty missing rows are additions. They must lose to the second
  // reservation yet precede the page-three rule, impossible on this tie.
  wrong.items[0].behavior_score = 50;
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 3);
  const good = (n: number) => parseDiscoveryQueue(produced(`${name}${n}`), first.job_id, n);
  const verify = reviewHistory();
  verify(good(1));
  expect(() => verify(altered)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  for (const n of [3, 2, 1]) verify(good(n));
  const reverse = reviewHistory();
  reverse(altered);
  expect(() => reverse(good(1))).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
});

it('links earlier BOTH omissions to a later hidden behavior cutoff on an isolated middle page', () => {
  const wrong = produced('linked2');
  expect(wrong.arms[1].gained).toEqual(['203.0.113.21', '203.0.113.22']);
  expect(wrong.arms[3].gained).toEqual(['203.0.113.1', '203.0.113.10']);
  expect(wrong.items[0]).toMatchObject({ priority: 'BOTH', rule_score: 25, behavior_score: 48 });
  expect(wrong.items[19]).toMatchObject({ priority: 'BEHAVIOR', rule_score: 25, behavior_score: 55 });
  replay('linked', [2, 3, 1]);
  replay('linked', [3, 1, 2]);
  // Page one needs 18 BOTH nonwinners ahead of 48. The two behavior
  // reservations on page three have to beat them but must now trail 47.
  wrong.items[19].behavior_score = 47;
  refuseAndRetry('linked', wrong);
});

it.each(['timingLabels', 'referenceLabels'])('limits direct labels to the shared in-window ticks: %s', name => {
  const wrong = produced(`${name}1`);
  expect(wrong).toMatchObject({ observation_count: 66, snapshot: { outside_count: 56, approved_at: wrong.reviewed_at } });
  expect(wrong.items[0]).toMatchObject({ kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 4 });
  expect(wrong.items.some((row: { timing: boolean }) => row.timing)).toBe(true);
  expect(wrong.items[0].timing).toBe(name === 'timingLabels');
  const altered = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  // One tick can share only one of this peer's two names with its eight
  // recurrence samples. The certificate is a separate inbound row too.
  wrong.observation_count = altered.observed = 65;
  const wider = { ...wrong, reviewed_at: wrong.reviewed_at.replace('Z', '.000001Z') };
  expect(parseDiscoveryQueue(wider, wider.job_id, 1).observed).toBe(65);
  refuseAndRetry(name, wrong, altered);
});

function placementPage(name: string, n: number) {
  const page = produced(`${name}${n}`);
  return parseDiscoveryQueue(page, page.job_id, n);
}

function replayPair(name: string, other: string) {
  for (const source of [name, other]) {
    replay(source, [1, 2, 3, 1]);
    replay(source, [3, 2, 1, 3]);
    replay(source, [1, 3, 2, 1]);
  }
  const header = (page: ReturnType<typeof parseDiscoveryQueue>) => ({ ...page, page: 0, items: [] });
  expect(header(placementPage(name, 1))).toEqual(header(placementPage(other, 3)));
}

function movedBoundary(name: string) {
  replayPair(name, `${name}Sorted`);
  const first = produced(`${name}1`);
  expect(first.arms[3].displaced).toContain('203.0.113.140');
  expect(first.items).toContainEqual(expect.objectContaining({
    peer: name.endsWith('109') ? '203.0.113.109' : '203.0.113.150', priority: 'BOTH',
  }));
  expect(first.items[19]).toMatchObject({ priority: 'IOC', peer: '203.0.113.138' });
  expect(placementPage(name, 2).items[0].ip).toBe('203.0.113.140');
  expect(placementPage(`${name}Sorted`, 2).items[0].ip).toBe('203.0.113.142');
  first.items[19].peer = '203.0.113.142';
  return first;
}

it.each(['cost150', 'cost109'])('does not reuse a displayed rule for the last cheap IOC seat: %s', name => {
  const wrong = movedBoundary(name);
  expect(wrong.observation_count).toBe(77);
  const altered = placementPage(name, 1);
  altered.items[19] = { ...altered.items[19], ip: wrong.items[19].peer };
  refuseAndRetry(name, wrong, altered);
});

it('allows a ninth behavior profile instead of an impossible IOC literal at the exact cost', () => {
  const tail = produced('costTail1');
  expect(tail.observation_count).toBe(84);
  expect(tail.items).toEqual(movedBoundary('cost150').items);
  expect(placementPage('costTail', 2).items[0]).toMatchObject({ ip: '203.0.113.140', priority: 'BEHAVIOR' });
  replay('costTail', [2, 1, 2]);
  tail.observation_count--;
  refuseAndRetry('costTail', tail);
});

it.each(['gap150', 'gap109', 'rawGap'])('charges a displaced rule once across skipped IOC boundaries: %s', name => {
  const wrong = movedBoundary(name);
  const first = parseDiscoveryQueue(wrong, wrong.job_id, 1);
  const last = placementPage(name, 3);
  expect(last.items[0].priority).toBe('IOC');
  const verify = reviewHistory();
  verify(last);
  expect(() => verify(first)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  for (const n of [1, 2, 3, 1]) verify(placementPage(name, n));
  const reverse = reviewHistory();
  reverse(first);
  expect(() => reverse(last)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  if (name === 'gap150') {
    expect(placementPage('gapTail', 1)).toEqual(first);
    for (const n of [3, 2, 1]) reverse(placementPage('gapTail', n));
  }
});

function incompatiblePair(a: string, b: string, order: number[]) {
  replayPair(a, b);
  for (const [source, foreign, n] of [[a, b, 1], [b, a, 3]] as const) {
    const verify = reviewHistory();
    const prior = placementPage(source, n);
    const incoming = placementPage(foreign, 4 - n);
    verify(prior);
    expect(() => verify(incoming)).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    verify(prior);
    verify(placementPage(source, 4 - n));
    for (const i of order) verify(placementPage(source, i));
  }
}

it('fits rawTie IOC winners between both scored boundaries before accepting a skipped page', () => {
  const first = placementPage('rawTie', 1);
  expect(first.arms[2].gained).toEqual(['203.0.113.104', '203.0.113.105']);
  expect(first.items.at(-1)).toMatchObject({ ip: '203.0.113.122', behavior: 49 });
  expect(placementPage('rawTie', 3).items[0]).toMatchObject({ ip: '203.0.113.141', behavior: 47 });
  expect(placementPage('rawLevel', 3).items[0]).toMatchObject({ ip: '203.0.113.141', behavior: 49 });
  expect(placementPage('rawTie', 2).items.filter(row => first.arms[2].gained.includes(row.ip))).toHaveLength(2);
  // Each third page is independently genuine. The higher one leaves no
  // integer score for either earlier name behind the first page's tie.
  incompatiblePair('rawTie', 'rawLevel', [2, 3, 1]);
});

it('cannot give two IOC winners the same remaining BOTH seat', () => {
  const first = placementPage('latePair', 1);
  const third = placementPage('lateSingle', 3);
  expect(first.arms[2].gained).toEqual(['203.0.113.101', '203.0.113.102']);
  expect(first.items.at(-1)).toMatchObject({ ip: '203.0.113.122', behavior: 50 });
  expect(third.items[0]).toMatchObject({ ip: '203.0.113.142', behavior: 50 });
  expect(placementPage('lateSingle', 4).items).toHaveLength(1);
  expect(placementPage('lateRoom', 4).items.map(row => row.ip)).toEqual(first.arms[2].gained);
  for (const name of ['latePair', 'lateSingle', 'lateRoom']) {
    replay(name, [3, 1, 4, 2, 1]);
    replay(name, [1, 3, 2, 4, 3]);
  }
  incompatiblePair('latePair', 'lateSingle', [4, 2, 3, 1]);
});

it('does not pay for a forced IOC rule with an unavailable behavior seat', () => {
  const first = placementPage('windowHead', 1);
  expect(first.observed - first.snapshot.outside).toBe(40);
  expect(first.items.every(row => row.kinds.length === 1)).toBe(true);
  expect(placementPage('windowHead', 3).items[0]).toMatchObject({ ip: '203.0.113.140', priority: 'BEHAVIOR' });
  expect(placementPage('windowEnd', 3).items[0]).toMatchObject({ ip: '203.0.113.174', priority: 'IOC' });
  // The literal fits the skipped interval, but the combined history
  // forces all 41 peers to have direct hits in a 40-row window.
  incompatiblePair('windowHead', 'windowEnd', [2, 1, 3]);
});

it('shares the scored interval between named winners and unnamed IOC followers', () => {
  const first = placementPage('lowerInterval', 1);
  const third = placementPage('upperInterval', 3);
  expect(first.arms[2].gained).toEqual(['203.0.113.130', '203.0.113.131']);
  expect(first.items.at(-1)).toMatchObject({ ip: '198.51.100.118', behavior: 50 });
  expect(third.items[0]).toMatchObject({ ip: '198.51.100.160', behavior: 50 });
  expect(placementPage('tiedInterval', 3).items[0]).toMatchObject({ ip: '203.0.113.160', behavior: 50 });
  replay('tiedInterval', [1, 3, 4, 2, 1]);
  replay('tiedInterval', [3, 1, 2, 4, 3]);
  // Only the two final seats can follow the IOC cutoff. The 20 earlier
  // vacancies cannot take a lower score or a later literal on this tie.
  incompatiblePair('lowerInterval', 'upperInterval', [4, 2, 1, 3]);
});

it.each(['alternate', 'either'])('leaves the one BOTH seat to a feasible IOC winner: %s', name => {
  const first = placementPage(name, 1);
  expect(first.arms[2].gained).toEqual(['203.0.113.101', '203.0.113.121']);
  expect(first.items[19]).toMatchObject({ ip: '203.0.113.149', behavior: 50 });
  const middle = placementPage(name, 2);
  expect(middle.items[0]).toMatchObject({
    ip: name === 'alternate' ? '203.0.113.121' : '203.0.113.101', priority: 'BOTH', behavior: 49,
  });
  expect(middle.items.at(-1)?.priority).toBe('IOC');
  replay(name, [1, 3, 2, 1]);
  replay(name, [3, 1, 2, 3]);
  const wrong = produced(`${name}1`);
  wrong.items[19].behavior_score = 0;
  // Neither earlier name can sort after this literal at the score floor.
  refuseAndRetry(name, wrong);
});

it('checks a named IOC winner against the ranked behavior cutoff before giving it a BOTH seat', () => {
  const wrong = produced('rankedSolo3');
  const near = produced('rankedShared3');
  expect(wrong.arms[2].gained).toEqual(['203.0.113.100', '203.0.113.102']);
  expect(wrong.arms[1].selected.at(-1)).toBe('203.0.113.105');
  expect(wrong.arms[3].selected.at(-1)).toBe('203.0.113.100');
  expect(near.arms[1].selected.at(-1)).toBe('203.0.113.101');
  for (const name of ['rankedSolo', 'rankedShared']) {
    replay(name, [3, 1, 4, 2, 3]);
    replay(name, [1, 3, 2, 4, 1]);
  }
  expect(wrong.items[19].peer).toBe('203.0.113.102');
  wrong.items[19].peer = '203.0.113.190';
  expect(wrong.items).toEqual(near.items);
  // .100 displaced the last rule, proving it ranks at zero. The IOC
  // winner .102 can lose to .101 on that tie, but cannot lose to .105.
  const verify = reviewHistory();
  expect(() => verify(parseDiscoveryQueue(wrong, wrong.job_id, 3))).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
  for (const n of [3, 1, 4, 2, 3]) verify(placementPage('rankedSolo', n));
});

const jointPages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'joint'], {
  encoding: 'utf8', timeout: 90_000,
}));

function jointFloor(name: string, floor: number, low: number) {
  const wire = jointPages[name];
  const original = JSON.parse(wire);
  expect(original.observation_count).toBe(floor);
  const good = () => parseDiscoveryQueue(JSON.parse(wire), original.job_id, 1);
  const page = good();
  expect(page.items.filter(row => row.timing)).toHaveLength(1);
  for (let observed = low; observed < floor; observed++) {
    const verify = reviewHistory();
    const wrong = { ...JSON.parse(wire), observation_count: observed };
    const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
    expect(() => parseDiscoveryQueue(wrong, original.job_id, 1), `wire ${observed}`).toThrow(invalid);
    expect(() => verify({ ...page, observed }), `history ${observed}`).toThrow(invalid);
    verify(good());
    verify(good());
  }
  return page;
}

it('joint profile floor: charges seven independent domain rows beyond the aggregate', () => {
  const page = jointFloor('joint', 79, 71);
  expect(page.snapshot).toMatchObject({ state: 'READY', approved: page.reviewedAt, outside: 56 });
  expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  expect(page.items).toHaveLength(8);
  expect(page.items.every(row => row.distinct === 2 && row.kinds.join() === 'DOMAIN')).toBe(true);
});

it('joint profile floor: shares two ticks across the second rollover, not a third', () => {
  const page = jointFloor('rollover', 79, 78);
  expect(page.snapshot).toMatchObject({ state: 'READY', outside: 48 });
  expect(page.warnings).toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  expect(page.items.every(row => row.distinct === 3)).toBe(true);
});

it('joint profile floor: charges inbound and common rows alongside both distinct profiles', () => {
  const page = jointFloor('jointMixed', 89, 88);
  expect(page.warnings).toEqual(expect.arrayContaining([
    'INSUFFICIENT_DISTINCT_TIMESTAMPS', 'AGGREGATED_FLOW_TIMING_UNAVAILABLE',
    'INSUFFICIENT_STREAM_SAMPLES', 'COMMON_SERVICES_EXCLUDED',
  ]));
  expect(page.items.find(row => row.timing)?.kinds).toEqual(['CERT_SHA256', 'DOMAIN', 'IP']);
});

it('joint profile floor: allows a full profile on another peer and a single-tick IP hit', () => {
  const other = jointFloor('alternateProfile', 72, 71);
  expect(other.items.filter(row => row.distinct === 8)).toHaveLength(1);
  expect(other.items.filter(row => row.distinct === 1)).toHaveLength(8);
  const single = jointFloor('jointIP', 72, 71);
  expect(single.items.find(row => row.timing)?.kinds).toEqual(['IP']);
  for (const name of ['wide', 'futureTiming', 'expiredTiming']) replay(name, [1, 2, 1]);
});

it('joint profile floor: keeps a short non-certificate stream independent of matching', () => {
  const input = JSON.parse(jointPages.jointShort);
  const page = parseDiscoveryQueue(input, input.job_id, 1);
  expect(page.items.find(row => row.timing)?.kinds).toEqual(['DOMAIN', 'IP']);
  expect(page.warnings).toContain('INSUFFICIENT_STREAM_SAMPLES');
});

const seatPages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'seats'], {
  encoding: 'utf8', timeout: 90_000,
}));
for (const [key, body] of Object.entries(seatPages)) {
  if (Object.hasOwn(evidence, key)) throw new Error('duplicate seat fixture');
  evidence[key] = body;
}

it('strict seats: no anonymous behavior predecessor can be the last reservation itself', () => {
  const name = 'seatPrefix';
  const second = produced(`${name}2`);
  expect(second.arms[1].gained).toEqual(['192.0.2.100', '192.0.2.101']);
  expect(placementPage(name, 1).items[3].ip).toBe('192.0.2.101');
  replay(name, [2, 1, 3, 2]);
  replay(name, [3, 1, 2, 3]);
  const altered = placementPage(name, 2);
  second.items[0].peer = second.arms[1].gained[1];
  altered.items[0] = { ...altered.items[0], ip: second.items[0].peer };
  refuseAndRetry(name, second, altered);
});

it('strict seats: two displaced rules cannot precede the second tied reservation', () => {
  const first = placementPage('seatEarly', 1);
  const last = placementPage('seatLate', 3);
  expect(first.items.at(-1)).toMatchObject({ ip: '192.0.2.100', behavior: 50 });
  expect(last.items[0]).toMatchObject({ ip: '192.0.2.101', behavior: 50 });
  expect(first.arms[3].displaced).toHaveLength(2);
  expect(first.arms[3].displaced.every(ip => !first.items.some(row => row.ip === ip))).toBe(true);
  const neighbor = placementPage('seatNeighbor', 1);
  expect(neighbor).toEqual({ ...first, items: first.items.map((row, i) => i === 19 ? { ...row, behavior: 51 } : row) });
  expect(placementPage('seatNeighbor', 3)).toEqual(last);
  expect(placementPage('seatNeighbor', 2).items.every(row => row.rule !== null)).toBe(true);
  for (const name of ['seatEarly', 'seatLate', 'seatNeighbor']) {
    replay(name, [1, 3, 2, 4, 1]);
    replay(name, [4, 2, 3, 1, 4]);
  }
  incompatiblePair('seatEarly', 'seatLate', [4, 2, 1, 3]);
});

it.each(['105', '118'])('literal capacity: selected IOC cutoff cannot supply fifteen predecessors of .%s', tail => {
  const name = 'literalLeft';
  const wrong = produced(`${name}2`);
  expect(wrong.arms[2].gained.at(-1)).toBe('192.0.2.104');
  const altered = placementPage(name, 2);
  wrong.items[0].peer = `192.0.2.${tail}`;
  altered.items[0] = { ...altered.items[0], ip: wrong.items[0].peer };
  refuseAndRetry(name, wrong, altered);
});

it('literal capacity: a gap between consecutive full decimal tails is empty in either direction', () => {
  expect(placementPage('literalLeft', 1).items.at(-1)?.ip).toBe('192.0.2.180');
  expect(placementPage('literalRight', 3).items[0].ip).toBe('192.0.2.181');
  incompatiblePair('literalLeft', 'literalRight', [3, 2, 1]);
});

it.each([
  ['decimalTie', 'IOC', '192.0.2.180', '192.0.2.199', '192.0.2.2'],
  ['shortTie', 'BOTH', '192.0.2.17', '192.0.2.188', '192.0.2.189'],
  ['mappedTie', 'BEHAVIOR', '::ffff:192.0.2.180', '::ffff:192.0.2.199', '::ffff:192.0.2.2'],
  ['hexTie', 'IOC', '2001:db8:1:1:1:1:1:1080', '2001:db8:1:1:1:1:1:1094', '2001:db8:1:1:1:1:1:1095'],
])('literal capacity: %s allows twenty canonical keys but not nineteen', (name, priority, lower, short, upper) => {
  const exact = `${name}Exact`, other = `${name}Short`;
  const previous = placementPage(exact, 1).items[19];
  expect(previous).toMatchObject({ ip: lower, priority });
  expect(placementPage(exact, 3).items[0]).toMatchObject({ ip: upper, priority, behavior: previous.behavior });
  expect(placementPage(other, 3).items[0]).toMatchObject({ ip: short, priority, behavior: previous.behavior });
  const middle = placementPage(exact, 2).items;
  expect(middle).toHaveLength(20);
  expect(middle.at(-1)?.ip).toBe(short);
  incompatiblePair(exact, other, [1, 2, 3]);
});

it('literal capacity: an unoccupied shorter hex word supplies the twentieth seat', () => {
  const occupied = placementPage('hexTieExact', 1);
  expect(occupied.arms[0].selected).toEqual(['2001:db8:1:1:1:1:1:109']);
  replayPair('hexOpenExact', 'hexOpenShort');
  const first = placementPage('hexOpenExact', 1);
  const third = placementPage('hexOpenShort', 3);
  for (const order of [[first, third], [third, first]]) {
    const verify = reviewHistory();
    for (const page of [...order, ...order]) verify(page);
  }
});

it.each(['ruleIOC', 'ruleBoth', 'ruleSolo', 'ruleMix', 'ruleOptional'])(
  'shared capacity: %s does not let an anonymous rule reuse a consumed literal', name => {
    const exact = `${name}Exact`, other = `${name}Short`;
    const first = placementPage(exact, 1);
    expect(first.items[19].ip).toBe('192.0.2.180');
    expect(placementPage(exact, 3).items[0].ip).toBe('192.0.2.2');
    expect(placementPage(other, 3).items[0].ip).toBe('192.0.2.199');
    if (name === 'ruleOptional') {
      expect(first.arms[3].displaced).toEqual(placementPage(exact, 2).items.slice(0, 2).map(row => row.ip));
    }
    incompatiblePair(exact, other, [1, 2, 3]);
  },
);

it('shared capacity: a ranked gain at zero also limits unnamed behavior peers', () => {
  const second = produced('rankedInterval2');
  expect(second.arms[1].gained.at(-1)).toBe('192.0.2.142');
  replay('rankedInterval', [2, 3, 1, 2]);
  second.items[0].peer = '192.0.2.143';
  refuseAndRetry('rankedInterval', second);
});

it('shared capacity: two scored tiers cannot each spend the same finite gap', () => {
  for (const name of ['twoEarly', 'twoLate']) {
    replay(name, [1, 3, 5, 2, 4, 1]);
    replay(name, [5, 3, 1, 4, 2, 5]);
  }
  const page = placementPage('twoEarly', 3);
  expect(page).toEqual(placementPage('twoLate', 3));
  expect(page.items[0]).toMatchObject({ ip: '192.0.2.180', priority: 'BOTH' });
  expect(page.items[19]).toMatchObject({ ip: '192.0.2.16', priority: 'BEHAVIOR' });
  for (const [a, b, start] of [['twoEarly', 'twoLate', 1], ['twoLate', 'twoEarly', 5]] as const) {
    const verify = reviewHistory();
    verify(placementPage(a, start));
    verify(page);
    expect(() => verify(placementPage(b, 6 - start))).toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    for (const n of [6 - start, 2, 4, 3, start]) verify(placementPage(a, n));
  }
});

it('shared capacity: an extra score point permits the ranked literal neighbor at midscale', () => {
  const second = produced('rankedLoose2');
  second.items[0].peer = '192.0.2.143';
  expect(second).toEqual(produced('rankedWitness2'));
  expect(placementPage('rankedWitness', 1).items[19].behavior).toBe(51);
  expect(placementPage('rankedInterval', 2).items[0].behavior).toBe(100);
  replayPair('rankedLoose', 'rankedWitness');
});

it('zero rule cutoff: a visible ranked zero must precede every anonymous IOC addition', () => {
  const first = placementPage('zeroRule', 1);
  expect(first.arms[3].selected.at(-1)).toBe('192.0.2.152');
  expect(first.items.find(row => row.ip === '192.0.2.152')?.rule).toBe(0);
  expect(placementPage('higherRule', 3).items[0].ip).toBe('192.0.2.153');
  expect(placementPage('higherRule', 1).items.find(row => row.ip === '192.0.2.152')?.rule).toBe(1);
  incompatiblePair('zeroRule', 'higherRule', [2, 1, 3]);
});

it('zero rule cutoff: private IPv6 ranking does not force the canonical display key on losers', () => {
  const first = placementPage('privateRule', 1);
  expect(first.arms[3].selected.at(-1)).toBe('::ffff:192.0.2.152');
  expect(placementPage('privateRule', 2).items[0].ip).toBe('192.0.2.102');
  replay('privateRule', [1, 3, 2, 1]);
  replay('privateRule', [3, 1, 2, 3]);
});

it.each([1, 2, 4, 7].flatMap(ticks => [1, 7].map(timed => ({ ticks, timed }))))(
  'keeps the separate service out of the measured cohort ($ticks ticks, $timed timing winners)',
  ({ ticks, timed }) => {
    const wire = jointPages[`separate-${ticks}-${timed}`];
    const original = JSON.parse(wire);
    const page = parseDiscoveryQueue(original, original.job_id, 1);
    expect(page.observed).toBe(73);
    expect(page.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
    expect(page.items.filter(row => row.timing)).toHaveLength(timed);
    expect(page.items.filter(row => row.behavior !== null)).toHaveLength(8);
    expect(page.items.find(row => row.ip === '203.0.113.8')?.distinct).toBe(ticks + 1);
    // The ninth peer cannot take a reference slot: eight winners already
    // occupy the qualifying service, and the ninth profile belongs elsewhere.
    const verify = reviewHistory();
    const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
    const wrong = { ...original, observation_count: 72 };
    expect(() => parseDiscoveryQueue(wrong, original.job_id, 1)).toThrow(invalid);
    expect(() => verify({ ...page, observed: 72 })).toThrow(invalid);
    verify(page);
    verify(parseDiscoveryQueue(JSON.parse(wire), original.job_id, 1));
  },
);

const partitions: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'partition'], {
  encoding: 'utf8', timeout: 90_000,
}));

function partitionRefusal(wire: string, observed: number, dropService = false) {
  const original = JSON.parse(wire);
  const good = () => parseDiscoveryQueue(JSON.parse(wire), original.job_id, 1);
  const page = good();
  const warnings = page.warnings.filter(code => !dropService || code !== 'INSUFFICIENT_SERVICE_COHORT');
  const verify = reviewHistory();
  const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
  const wrong = { ...original, warnings, observation_count: observed };
  expect.soft(() => parseDiscoveryQueue(wrong, original.job_id, 1), 'partition-wire').toThrow(invalid);
  expect.soft(() => verify({ ...page, warnings, observed }), 'partition-history').toThrow(invalid);
  expect(() => verify(good()), 'partition-retry').not.toThrow();
  verify(good());
  return page;
}

it.each([71, 72, 73, 74, 75, 76, 77, 78, 79])('partition floor: producer refuses %i rows before commit', observed => {
  const wire = partitions.producer;
  const raw = JSON.parse(wire);
  const page = parseDiscoveryQueue(raw, raw.job_id, 1);
  expect(page.observed).toBe(257);
  expect(page.items.filter(row => row.behavior !== null)).toHaveLength(9);
  expect(page.items.filter(row => row.timing).map(row => row.ip).sort()).toEqual(
    Array.from({ length: 8 }, (_, i) => `198.51.100.${i + 1}`),
  );
  expect(page.items.filter(row => !row.timing).map(row => row.ip)).toEqual(['198.51.100.25']);
  expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  expect(page.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
  expect(page.warnings).not.toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  partitionRefusal(wire, observed);
});

it.each([[8, 1, 80], [8, 8, 128], [9, 7, 136], [9, 8, 136]])(
  'partition floor: selector allows %i timed plus %i other winners at %i rows', (timed, other, rows) => {
    const page = partitionRefusal(partitions[`split-${timed}-${other}`], rows - 1);
    expect(page.observed).toBe(rows);
    expect(page.items.filter(row => row.timing)).toHaveLength(timed);
    expect(page.items.filter(row => !row.timing)).toHaveLength(other);
  },
);

it.each([1, 2, 4, 7].flatMap(ticks => [1, 7].map(timed => ({ ticks, timed }))))(
  'partition floor: aggregate cannot supply a measured reference ($ticks ticks, $timed timed)', ({ ticks, timed }) => {
    // Even without the small-service warning, the extra profile cannot
    // stand in for a packet reference and free a second in-window label.
    const page = partitionRefusal(jointPages[`separate-${ticks}-${timed}`], 72, true);
    expect(page.observed).toBe(73);
    expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  },
);

const rankGapPages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'rank-gap'], {
  encoding: 'utf8', timeout: 90_000,
}));

function rankedPage(name: string, n: number) {
  const wire = rankGapPages[`${name}${n}`];
  expect(Buffer.byteLength(wire)).toBeLessThanOrEqual(65536);
  return parseDiscoveryQueue(JSON.parse(wire), 'interval', n);
}

function rankedControl(name: string) {
  for (const order of [[1, 3, 2, 1], [3, 1, 2, 3]]) {
    const verify = reviewHistory();
    for (const n of order) verify(rankedPage(name, n));
  }
}

function rankedMix(head: string, tail: string, fits: boolean) {
  rankedControl(head);
  rankedControl(tail);
  for (const [source, other, start] of [[head, tail, 1], [tail, head, 3]] as const) {
    const verify = reviewHistory();
    const incoming = rankedPage(other, 4 - start);
    verify(rankedPage(source, start));
    if (fits) {
      verify(incoming);
      verify(rankedPage(head, 2));
      verify(incoming);
    } else {
      const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
      expect.soft(() => verify(incoming), `rank-refuse-${start}`).toThrow(invalid);
      expect.soft(() => verify(rankedPage(source, 4 - start)), `rank-retry-${start}`).not.toThrow();
      verify(rankedPage(source, start));
    }
  }
}

it.each([0, 1, 18, 19, 20, 21])('anonymous rank: %i free dotted keys for twenty IOC rules', capacity => {
  const head = `free${capacity}Head`, tail = `free${capacity}Tail`;
  const lower = rankedPage(head, 1).items[19].ip;
  const third = rankedPage(tail, 3);
  const upper = third.items[0].ip;
  const cutoff = third.arms[0].selected[4];
  expect([lower, upper]).toEqual(['192.0.2.119', '192.0.2.149']);
  expect(third.items.at(-1)).toMatchObject({ ip: cutoff, rule: 0 });
  expect(rankedPage(head, 3).items.at(-1)).toMatchObject({ ip: cutoff, rule: 1 });
  const possible = Array.from({ length: 256 }, (_, i) => `192.0.2.${i}`);
  expect(possible.filter(ip => lower < ip && cutoff < ip && ip < upper)).toHaveLength(capacity);
  expect(rankedPage(head, 2).items.filter(row => row.priority === 'IOC' && row.rule === 0)).toHaveLength(20);
  rankedMix(head, tail, capacity >= 20);
});

it('anonymous rank: fifth rule at .171 fences the reordered .119 to .149 IOC interval', () => {
  const first = rankedPage('orderedsorted', 1);
  const last = rankedPage('orderedboth', 3);
  expect(first).toEqual(rankedPage('orderedpoint', 1));
  expect(first.items[19].ip).toBe('192.0.2.119');
  expect(first.arms[0].selected[4]).toBe('192.0.2.171');
  expect(last.items[0].ip).toBe('192.0.2.149');
  expect(last.items[2]).toMatchObject({ ip: '192.0.2.171', rule: 0 });
  const neighbor = rankedPage('orderedpoint', 3);
  expect(neighbor.items[2].rule).toBe(1);
  neighbor.items[2] = { ...neighbor.items[2], rule: 0 };
  expect(neighbor).toEqual(last);
  rankedControl('orderedpoint');
  rankedMix('orderedsorted', 'orderedboth', false);
});

it.each(['BOTH', 'BEHAVIOR', 'occupied', 'indirect', 'mixed9', 'mixed10'])(
  'anonymous rank: shares the available identities for %s', name => {
    const head = `${name}Head`, tail = `${name}Tail`;
    const middle = rankedPage(head, 2).items;
    const third = rankedPage(tail, 3);
    if (name === 'indirect') {
      expect(third.items.at(-1)).toMatchObject({ ip: third.arms[0].selected[3], rule: 0 });
      expect(third.items.some(row => row.ip === third.arms[0].selected[4])).toBe(false);
    } else if (name === 'occupied') {
      expect(third.items[1].ip).toBe('192.0.2.148');
    } else if (name.startsWith('mixed')) {
      // The ten earlier additions need not lose to the fifth rule.
      expect(middle.filter(row => row.rule === null)).toHaveLength(10);
    } else {
      expect(middle.every(row => row.priority === name && row.behavior === 50)).toBe(true);
    }
    rankedMix(head, tail, name === 'mixed10');
  },
);

it.each(['hex', 'mapped'])('anonymous rank: private %s spelling can reverse the display tie', kind => {
  const name = `private${kind}`;
  const cutoff = rankedPage(name, 3).arms[0].selected[4];
  expect(rankedPage(name, 2).items.every(row => row.rule === 0 && row.ip < cutoff)).toBe(true);
  rankedControl(name);
});

it.each(['winner', 'loser'])('private rank: fixed first word of the IPv6 %s decides the tie', side => {
  const last = rankedPage(`${side}Tail`, 3);
  expect(last.items.at(-1)).toMatchObject({ rule: 0, ip: last.arms[0].selected[4] });
  expect(rankedPage(`${side}Head`, 2).items.every(row => row.rule === 0 && row.ip < last.arms[0].selected[4])).toBe(true);
  rankedMix(`${side}Head`, `${side}Tail`, false);
});

it.each([1, 2, 4, 7, 8].flatMap(ticks => [1, 7].map(timed => ({ ticks, timed }))))(
  'dual service: packet references can be nonwinners ($ticks ticks, $timed timed)', ({ ticks, timed }) => {
    const page = partitionRefusal(partitions[`dual-${ticks}-${timed}`], 127);
    expect(page.observed).toBe(128);
    expect(page.snapshot.outside).toBe(8 * (8 - ticks));
    expect(page.items.filter(row => row.timing)).toHaveLength(timed);
    expect(page.items.filter(row => row.behavior === null)).toHaveLength(8 - timed);
    expect(page.items.filter(row => row.behavior !== null && !row.timing && row.distinct === 8)).toHaveLength(8);
  },
);

it.each([1, 2, 4, 7, 8])('dual deficient: a third sample type needs its own profile (%i ticks)', ticks => {
  const page = partitionRefusal(partitions[`deficient-${ticks}`], 135);
  expect(page.observed).toBe(136);
  expect(page.items.filter(row => row.timing)).toHaveLength(8);
  expect(page.items.filter(row => !row.timing)).toHaveLength(8);
  expect(page.warnings).toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
});

const cohortPages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'cohort'], {
  encoding: 'utf8', timeout: 90_000,
}));
const cohortPolicies = ['legacy', 'service-v1'];

function cohortControl(wire: string) {
  const read = () => parseDiscoveryQueue(JSON.parse(wire), 'cohort', 1);
  const page = read();
  const verify = reviewHistory();
  verify(page);
  verify(read());
  return page;
}

it.each(cohortPolicies.flatMap(policy => ['aggregate', '8', 'deficient'].map(kind => ({ policy, kind }))))(
  'cohort warning: qualifying aggregate requires feature warning ($policy $kind)', ({ policy, kind }) => {
    const wire = cohortPages[`${policy}-${kind}`];
    const page = cohortControl(wire);
    expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
    expect(page.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
    expect(page.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
    const warnings = page.warnings.filter(code => code !== 'INSUFFICIENT_FEATURE_COHORT');
    const verify = reviewHistory();
    const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
    const wrong = { ...JSON.parse(wire), warnings };
    expect.soft(() => parseDiscoveryQueue(wrong, 'cohort', 1), 'feature-wire').toThrow(invalid);
    expect.soft(() => verify({ ...page, warnings }), 'feature-history').toThrow(invalid);
    expect(() => verify(page), 'feature-retry').not.toThrow();
    verify(parseDiscoveryQueue(JSON.parse(wire), 'cohort', 1));
  },
);

it.each(cohortPolicies.flatMap(policy => [72, 79, 80, 119, 120, 127].map(rows => ({ policy, rows }))))(
  'cohort budget: nonwinning aggregates still qualify ($policy $rows)', ({ policy, rows }) => {
    const wire = cohortPages[`${policy}-8`];
    const page = cohortControl(wire);
    expect(page.observed).toBe(128);
    expect(page.items.filter(row => row.timing)).toHaveLength(1);
    expect(page.items.filter(row => row.behavior !== null)).toHaveLength(1);
    expect(page.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
    partitionRefusal(wire, rows);
  },
);

it.each(cohortPolicies)('cohort budget: untimed packet and aggregate services qualify independently (%s)', policy => {
  const wire = cohortPages[`${policy}-deficient`];
  const page = cohortControl(wire);
  expect(page.observed).toBe(128);
  expect(page.items.some(row => row.timing)).toBe(false);
  expect(page.warnings).toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  expect(page.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
  partitionRefusal(wire, 127);
});

it('cohort budget: unflagged extra cannot explain nine winners in eighty rows', () => {
  const wire = partitions['split-8-1'];
  const page = parseDiscoveryQueue(JSON.parse(wire), 'partition', 1);
  expect(page.observed).toBe(80);
  expect(page.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
  expect(page.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
  partitionRefusal(wire, page.observed, true);
});

it.each(cohortPolicies)('cohort controls: packet or aggregate alone needs only one full service (%s)', policy => {
  const packet = cohortControl(cohortPages[`${policy}-0`]);
  expect(packet.observed).toBe(64);
  expect(packet.items.some(row => row.timing)).toBe(true);
  expect(packet.warnings).not.toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  const aggregate = cohortControl(cohortPages[`${policy}-aggregate`]);
  expect(aggregate.observed).toBe(64);
  expect(aggregate.items.some(row => row.timing)).toBe(false);
  expect(aggregate.warnings).not.toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
});

it.each(cohortPolicies.flatMap(policy => [[1, 72], ['short', 79], [2, 80], [7, 120]].map(([kind, rows]) => ({ policy, kind, rows }))))(
  'cohort controls: small service can share packet peers ($policy $rows)', ({ policy, kind, rows }) => {
    const wire = cohortPages[`${policy}-${kind}`];
    const page = cohortControl(wire);
    expect(page.observed).toBe(rows);
    expect(page.items.filter(row => row.timing)).toHaveLength(1);
    expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
    expect(page.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
    expect(page.warnings).not.toContain('INSUFFICIENT_FEATURE_COHORT');
    partitionRefusal(wire, page.observed, true);
  },
);

it('cohort controls: a full dual population can explain the same partial timing', () => {
  const wire = partitions['split-9-7'];
  const page = parseDiscoveryQueue(JSON.parse(wire), 'partition', 1);
  expect(page.observed).toBe(136);
  expect(page.warnings).toContain('INSUFFICIENT_SERVICE_COHORT');
  const warnings = page.warnings.filter(code => code !== 'INSUFFICIENT_SERVICE_COHORT');
  const dual = parseDiscoveryQueue({ ...JSON.parse(wire), warnings }, 'partition', 1);
  expect(dual.items).toEqual(page.items);
  reviewHistory()(dual);
  partitionRefusal(wire, 135, true);
});

const compressedPages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'compressed'], {
  encoding: 'utf8', timeout: 90_000,
}));

function compressedPage(name: string, n: number) {
  const wire = compressedPages[`${name}${n}`];
  expect(Buffer.byteLength(wire)).toBeLessThanOrEqual(65536);
  return parseDiscoveryQueue(JSON.parse(wire), 'interval', n);
}

function compressedControl(name: string) {
  for (const order of [[1, 3, 2, 1], [3, 1, 2, 3]]) {
    const verify = reviewHistory();
    for (const n of order) verify(compressedPage(name, n));
  }
}

function exactMiddle(head: string, tail: string, witness: string) {
  expect(compressedPages[`${witness}1`]).toBe(compressedPages[`${head}1`]);
  expect(compressedPages[`${witness}3`]).toBe(compressedPages[`${tail}3`]);
  for (const name of [head, tail, witness]) compressedControl(name);
  const first = compressedPage(head, 1), last = compressedPage(tail, 3);
  const middle = compressedPage(witness, 2);
  for (const order of [[first, last], [last, first]]) {
    const verify = reviewHistory();
    for (const page of [...order, middle, ...order]) verify(page);
  }
  return middle;
}

it.each(['six', 'nested'].flatMap(name => [1, 3].map(start => ({ name, start }))))(
  'compressed rank: twenty hidden rules cannot lose the suffix tie ($name page $start first)', ({ name, start }) => {
    const head = `${name}Head`, tail = `${name}Tail`;
    const prefix = name === 'six' ? '2001:db8::' : '2001:db8:4::';
    compressedControl(head);
    compressedControl(tail);
    const first = compressedPage(head, 1), last = compressedPage(tail, 3);
    expect(first.arms).toEqual(last.arms);
    expect(first.arms[3].selected.at(-1)).toBe(prefix + '8000');
    expect(first.arms[0].selected[4]).toBe(prefix + '9500');
    expect(first.items[19]).toMatchObject({ ip: prefix + '8100', priority: 'IOC', rule: 0 });
    expect(last.items[0]).toMatchObject({ ip: prefix + '8200', priority: 'IOC' });
    expect(compressedPage(head, 2).items.filter(row => row.rule === 0 && row.priority === 'IOC')).toHaveLength(20);
    const verify = reviewHistory();
    const source = start === 1 ? head : tail;
    const other = start === 1 ? last : first;
    verify(compressedPage(source, start));
    expect.soft(() => verify(other), 'compressed-refusal').toThrow(expect.objectContaining({ code: 'REVIEW_INVALID' }));
    expect(() => verify(compressedPage(source, 4 - start)), 'compressed-retry').not.toThrow();
    verify(compressedPage(source, 2));
    verify(compressedPage(source, start));
  },
);

it.each(['six', 'nested'])('compressed controls: a wider suffix admits the exact middle (%s)', name => {
  const middle = exactMiddle(`${name}Head`, `${name}Wide`, `${name}Exact`);
  expect(middle.items.filter(row => row.rule === 0 && row.priority === 'IOC')).toHaveLength(20);
});

it('compressed controls: nineteen IPv4 losers plus the displaced fifth reproduce both pages', () => {
  const middle = exactMiddle('v4Head', 'v4Tail', 'v4Exact');
  const fifth = middle.arms[0].selected[4];
  expect(middle.arms[3].displaced).toContain(fifth);
  expect(middle.items[0]).toMatchObject({ ip: fifth, priority: 'IOC', rule: 0 });
  const end = compressedPage('v4Tail', 3).items[0].ip;
  const space = Array.from({ length: 256 }, (_, n) => `192.0.2.${n}`).filter(ip => fifth < ip && ip < end).sort();
  expect(space).toHaveLength(19);
  expect(middle.items.slice(1).map(row => row.ip)).toEqual(space);
});

it('compressed controls: only dotted private tails allow the twenty earlier hex identities', () => {
  compressedControl('dotted');
  const middle = compressedPage('dotted', 2);
  const prefix = '2001:db8:1:1:1:1:';
  expect(middle.arms[0].selected[4]).toBe(prefix + '5000:9500');
  expect(middle.items.map(row => row.ip)).toEqual(
    Array.from({ length: 20 }, (_, i) => prefix + '4100:' + (0x8101 + i).toString(16)),
  );
  expect(middle.items.every(row => row.rule === 0 && row.priority === 'IOC')).toBe(true);
});

it.each(cohortPolicies.flatMap(policy => [8, 9].map(peers => ({ policy, peers }))))(
  'packet baseline: insufficient timestamps without a winner ($policy $peers)', ({ policy, peers }) => {
    const wire = cohortPages[`${policy}-packet-${peers}`];
    const page = cohortControl(wire);
    expect(page.items).toHaveLength(0);
    expect(page.observed).toBe(8 * peers);
    expect(page.warnings).toContain(noIntervals);
    expect(page.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
    expect(page.warnings.includes('INSUFFICIENT_FEATURE_COHORT')).toBe(peers === 8);
    partitionRefusal(wire, page.observed - 1);
    if (peers === 8) {
      const warnings = page.warnings.filter(code => code !== 'INSUFFICIENT_FEATURE_COHORT');
      const verify = reviewHistory();
      const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
      expect(() => parseDiscoveryQueue({ ...JSON.parse(wire), warnings }, 'cohort', 1)).toThrow(invalid);
      expect(() => verify({ ...page, warnings })).toThrow(invalid);
      verify(page);
    }
  },
);

it('mapped rule tail: preserves both private orders with the same public identity', () => {
  const rule = '::ffff:192.0.2.5', addition = '::ffff:203.0.113.7';
  for (const name of ['hexTail', 'decimalTail']) {
    const page = compressedPage(name, 1);
    expect(page.arms[0].selected).toEqual([rule]);
    expect(page.arms[3].selected.slice(2)).toEqual(name === 'hexTail' ? [addition, rule] : [rule, addition]);
    expect(page.items.filter(row => row.ip === rule)).toHaveLength(1);
    compressedControl(name);
  }
});

const coveragePages: Record<string, string> = JSON.parse(execFileSync(python, ['-B', 'tests/discovery_review_fixture.py', 'coverage'], {
  encoding: 'utf8', timeout: 90_000,
}));

const sharedCohorts = cohortPolicies.flatMap(policy => [[16, 128], [17, 129], [24, 136]].map(([labels, rows]) => ({
  policy, labels, rows, wire: coveragePages[`${policy}-dual-${labels}`],
})));

it.each(sharedCohorts)('shared cohorts: two services on the same peers ($policy $labels domains)', ({ labels, rows, wire }) => {
  const read = () => parseDiscoveryQueue(JSON.parse(wire), 'coverage', 1);
  const page = read();
  expect(page.observed).toBe(rows);
  expect(page.snapshot).toMatchObject({ state: 'READY', outside: 0 });
  expect(page.items).toHaveLength(1);
  expect(page.items[0]).toMatchObject({ distinct: labels, kinds: ['DOMAIN'], behavior: null });
  expect(page.warnings).toContain('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  expect(page.warnings).toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  expect(page.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
  expect(page.warnings).not.toContain('INSUFFICIENT_SERVICE_COHORT');
  const verify = reviewHistory();
  verify(page);
  verify(read());
});

it.each(sharedCohorts.flatMap(entry => Array.from({ length: entry.rows - 127 }, (_, i) => ({ ...entry, observed: 127 + i }))))(
  'shared cohorts: one peer cannot fill two places in one service ($policy $labels domains $observed rows)',
  ({ wire, observed }) => { partitionRefusal(wire, observed); },
);

const measuredWindows = cohortPolicies.flatMap(policy => [
  ['window-1-0-1', 7], ['window-8-0-1', 56], ['window-9-1-1', 56], ['window-8-0-2', 48],
].flatMap(([key, floor]) => [0, Number(floor) - 1].map(outside => ({
  policy, key, floor, outside, wire: coveragePages[`${policy}-${key}`],
}))));

it.each(measuredWindows)('measured support: no winner ($policy $key $outside outside)', ({ wire, floor, outside }) => {
  const original = JSON.parse(wire);
  const read = () => parseDiscoveryQueue(JSON.parse(wire), original.job_id, 1);
  const page = read();
  expect(page.items).toHaveLength(0);
  expect(page.snapshot).toMatchObject({ state: 'READY', outside: floor });
  expect(page.warnings).not.toContain('INSUFFICIENT_FEATURE_COHORT');
  const wrong = { ...original, snapshot: { ...original.snapshot, outside_count: outside } };
  const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
  const verify = reviewHistory();
  expect.soft(() => parseDiscoveryQueue(wrong, original.job_id, 1), 'window-wire').toThrow(invalid);
  expect.soft(() => verify({ ...page, snapshot: { ...page.snapshot, outside } }), 'window-history').toThrow(invalid);
  expect(() => verify(read()), 'window-retry').not.toThrow();
  verify(page);
});

it.each(cohortPolicies.flatMap(policy => [
  ['window-8-1-1', 49], ['window-8-8-1', 0], ['aggregate', 0], ['window-8-0-8', 0], ['missing', 0],
].map(([key, outside]) => ({ policy, key, outside }))))(
  'measured support: legitimate limits ($policy $key)', ({ policy, key, outside }) => {
    const raw = JSON.parse(coveragePages[`${policy}-${key}`]);
    const page = parseDiscoveryQueue(raw, raw.job_id, 1);
    expect(page.items).toHaveLength(0);
    expect(page.snapshot).toMatchObject({ state: key === 'missing' ? 'MISSING' : 'READY', outside });
    const verify = reviewHistory();
    verify(page);
    verify(parseDiscoveryQueue(raw, raw.job_id, 1));
  },
);

it.each(cohortPolicies.flatMap(policy => [0, 1].map(flat => ({ policy, flat }))))(
  'measured support: labels stay with their peer ($policy $flat deficient)', ({ policy, flat }) => {
    const wire = coveragePages[`${policy}-labels-${flat}`];
    const page = parseDiscoveryQueue(JSON.parse(wire), 'coverage', 1);
    expect(page.items.map(row => row.distinct)).toEqual(flat ? [2, 2] : [2]);
    expect(page.snapshot.outside).toBe(56);
    expect(page.observed).toBe(65 + 8 * flat);
    partitionRefusal(wire, page.observed - 1);
  },
);

it.each(['hidden', 'spelling', 'ruleOnly', 'split1', 'overlap1'])(
  'measured support: repeated timestamp controls need warnings (%s)', name => {
    const raw = produced(name);
    const page = parseDiscoveryQueue(raw, raw.job_id, 1);
    expect(page.warnings).toContain(noIntervals);
    expect(page.warnings).toContain('INSUFFICIENT_FEATURE_COHORT');
    const warnings = page.warnings.filter(code => code !== noIntervals && code !== 'INSUFFICIENT_FEATURE_COHORT');
    const verify = reviewHistory();
    const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
    expect.soft(() => parseDiscoveryQueue({ ...raw, warnings }, raw.job_id, 1)).toThrow(invalid);
    expect.soft(() => verify({ ...page, warnings })).toThrow(invalid);
    verify(page);
  },
);

const jointControls = cohortPolicies.flatMap(policy => [
  // Full and one are saved producer results; the remaining cases use the selector.
  { key: 'full', rows: 592, outside: 56, winners: 9, timed: 1 },
  { key: 'one', rows: 136, outside: 56, winners: 1, timed: 1 },
  { key: 'selected', rows: 136, outside: 56, winners: 9, timed: 1 },
  { key: 'missing', rows: 136, outside: 0, winners: 9, timed: 1 },
  { key: 'packet', rows: 80, outside: 63, winners: 9, timed: 1 },
  { key: 'two', rows: 80, outside: 54, winners: 9, timed: 1 },
  { key: 'packet-labels', rows: 89, outside: 63, winners: 9, timed: 1 },
  { key: 'dual-labels', rows: 137, outside: 56, winners: 9, timed: 1 },
  { key: 'timed', rows: 144, outside: 63, winners: 10, timed: 9 },
  { key: 'large', rows: 152, outside: 63, winners: 18, timed: 9 },
].map(entry => ({ ...entry, policy, wire: coveragePages[`${policy}-joint-${entry.key}`] })));

it.each(jointControls)('joint support: consistent population ($policy $key)', ({ wire, key, rows, outside, winners, timed }) => {
  const raw = JSON.parse(wire);
  const page = parseDiscoveryQueue(raw, raw.job_id, 1);
  expect(page.observed).toBe(rows);
  expect(page.snapshot).toMatchObject({ state: key === 'missing' ? 'MISSING' : 'READY', outside });
  if (key !== 'two' && key !== 'missing') expect(page.snapshot.approved).toBe(page.reviewedAt);
  expect(page.items.filter(row => row.behavior !== null)).toHaveLength(winners);
  expect(page.items.filter(row => row.timing)).toHaveLength(timed);
  expect(page.warnings).toEqual(expect.arrayContaining([
    'AGGREGATED_FLOW_TIMING_UNAVAILABLE', 'INSUFFICIENT_SERVICE_COHORT', 'INSUFFICIENT_FEATURE_COHORT',
  ]));
  expect(page.warnings).not.toContain('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  if (key.endsWith('-labels')) {
    expect(page.items.filter(row => row.distinct > 0)).toMatchObject([{ timing: true, distinct: 18, kinds: ['DOMAIN'] }]);
  }
  const verify = reviewHistory();
  verify(page);
  verify(parseDiscoveryQueue(JSON.parse(wire), raw.job_id, 1));
});

// The outside count limits the measured references; using fewer of them
// requires a second qualifying service in addition to the small profile.
const jointEdits: Record<string, number[][]> = {
  full: [[80, 56], [127, 56], [135, 56], [80, 62], [127, 62], [135, 62], [79, 56], [136, 55]],
  selected: [[80, 56], [127, 56], [135, 56], [80, 62], [127, 62], [135, 62], [79, 56], [136, 55]],
  packet: [[79, 63], [80, 62]],
  two: [[80, 53], [135, 53]],
  'packet-labels': [[88, 63], [89, 62]],
  'dual-labels': [[136, 56], [136, 62]],
  timed: [[143, 63], [143, 69], [144, 62]],
  large: [[151, 63], [152, 62]],
};

it.each(jointControls.flatMap(({ key, policy, wire }) => (jointEdits[key] ?? []).map(([observed, outside]) => ({
  key, policy, wire, observed, outside,
}))))('joint support: reject before saving ($policy $key $observed rows $outside outside)', ({ wire, observed, outside }) => {
  const original = JSON.parse(wire);
  const read = () => parseDiscoveryQueue(JSON.parse(wire), original.job_id, 1);
  const page = read();
  const wrong = { ...original, observation_count: observed, snapshot: { ...original.snapshot, outside_count: outside } };
  const altered = { ...page, observed, snapshot: { ...page.snapshot, outside } };
  const invalid = expect.objectContaining({ code: 'REVIEW_INVALID' });
  const verify = reviewHistory();
  expect.soft(() => parseDiscoveryQueue(wrong, original.job_id, 1), 'joint-wire').toThrow(invalid);
  expect.soft(() => verify(altered), 'joint-history').toThrow(invalid);
  expect(() => verify(read()), 'joint-retry').not.toThrow();
  verify(page);
});
