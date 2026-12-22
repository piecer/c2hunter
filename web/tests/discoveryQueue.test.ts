import { expect, it, vi } from 'vitest';
import { parseDiscoveryQueue, requestDiscoveryQueue, reviewHistory } from '../src/discoveryQueue';
import { hasAuthentication, setAuthentication } from '../src/authentication';

const approved = '2026-12-01T00:00:00Z';
const expires = '2026-12-01T00:00:00.000002Z';
const snapshot = { state: 'READY', revision: 'v.1-2', approved_at: approved, expires_at: expires, outside_count: 2 };
const base = {
  version: 'manual-review-v1', job_id: 'saved', reviewed_at: '2026-12-01T00:00:00.000001Z',
  manual_only: true, history: 'NOT_EVALUATED', external_ti: 'NOT_QUERIED', budget: 5,
  page: 1, page_size: 20, total: 0, selected_count: 0, omitted_count: 0, observation_count: 8192, excluded_peers: 0,
  // Timing-bearing examples need more than the boundary fixture's two ticks.
  warnings: ['PRODUCER_COMPLETENESS_UNKNOWN'], snapshot: { ...snapshot, approved_at: '2026-11-30T23:59:59Z' },
  arms: ['RULE', 'BEHAVIOR', 'IOC', 'COMBINED'].map(name => ({ name, pool: 0, selected: [], gained: [], displaced: [] })),
  items: [],
};
const parse = (value: unknown) => parseDiscoveryQueue(value, 'saved', 1);
const invalid = (value: unknown) => expect(() => parse(value)).toThrow('Could not verify the review.');

it('checks the approved interval at saved review time with microsecond precision and explicit missing metadata', () => {
  expect(() => parse(base)).not.toThrow();
  for (const [time, state] of [
    ['2026-11-30T23:59:59.999999Z', 'FUTURE'], [approved, 'READY'], [expires, 'EXPIRED'],
  ]) {
    const outside_count = state === 'READY' ? snapshot.outside_count : 0;
    const page = { ...base, reviewed_at: time, snapshot: { ...snapshot, state, outside_count } };
    expect(() => parse(page)).not.toThrow();
    const wrongState = state === 'READY' ? 'EXPIRED' : 'READY';
    invalid({ ...page, snapshot: { ...snapshot, state: wrongState } });
    invalid({ ...page, snapshot: { ...snapshot, state: wrongState, outside_count: 0 } });
  }
  for (const patch of [
    { revision: null }, { revision: ['v1'] }, { revision: '_v1' }, { revision: 'a'.repeat(65) }, { revision: 'v1\n' },
    { approved_at: '2026-11-31T00:00:00Z' }, { expires_at: approved }, { state: 'MISSING' },
    { outside_count: 8193 }, { outside_count: -1 }, { secret: 'DO-NOT-RENDER' },
  ]) invalid({ ...base, snapshot: { ...snapshot, ...patch } });
  const missing = { state: 'MISSING', revision: null, approved_at: null, expires_at: null, outside_count: 0 };
  expect(() => parse({ ...base, snapshot: missing })).not.toThrow();
  invalid({ ...base, snapshot: { ...missing, outside_count: 1 } });
  invalid({ ...base, snapshot: { ...missing, approved_at: undefined } });
});

it.each([
  ['FUTURE', '2026-11-30T23:59:59.999999Z'], ['EXPIRED', expires],
])('refuses a nonzero outside count for %s even within the observation bound', (state, reviewed_at) => {
  invalid({ ...base, reviewed_at, snapshot: { ...snapshot, state } });
});

it.each([
  { observed: 1, maximum: 255 },
  { observed: 8192, maximum: 0 },
])('charges excluded peers against raw occupancy with $observed authorized observations', ({ observed, maximum }) => {
  const report = { ...base, observation_count: observed, snapshot: { ...snapshot, outside_count: 0 } };
  expect(parse({ ...report, excluded_peers: maximum }).excluded).toBe(maximum);
  invalid({ ...report, excluded_peers: maximum + 1 });
  expect(parse({ ...report, observation_count: 0, excluded_peers: 256 }).observed).toBe(0);
});

it('validates all four fixed-budget arms including rule-only peers, exact set differences and canonical IP spelling', () => {
  const selected = ['192.0.2.1', '2001:db8::1', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', '192.0.2.4', '192.0.2.5'];
  const arms = base.arms.map(arm => ({ ...arm, pool: 6, selected }));
  expect(() => parse({ ...base, arms })).not.toThrow();
  expect(() => parse({ ...base, arms, observation_count: 6, excluded_peers: 250 })).not.toThrow();
  invalid({ ...base, arms, observation_count: 6, excluded_peers: 251 });
  invalid({ ...base, arms, excluded_peers: 251 });
  for (const patch of [
    { name: 'IOC' }, { name: ['BEHAVIOR'] }, { pool: 257 }, { pool: 4 }, { pool: true }, { extra: 'private' },
    { selected: [...selected, '192.0.2.6'] }, { selected: selected.slice(1) }, { selected: [...selected.slice(1), selected[1]] },
    { displaced: ['192.0.2.1'] }, { gained: ['192.0.2.8'] }, { selected: ['192.0.2.8', ...selected.slice(1)] },
  ]) invalid({ ...base, arms: arms.map((arm, i) => i === 1 ? { ...arm, ...patch } : arm) });
  for (const peer of ['192.00.2.1', '192.0.2.256', '2001:0db8::2', '2001:DB8::2', '2001:db8::2%zone', '2001:db8:::1', 'example.test', ['192.0.2.1']]) {
    invalid({ ...base, arms: arms.map(arm => ({ ...arm, selected: [peer, ...selected.slice(1)] })) });
  }
  invalid({ ...base, arms: arms.slice(1) });
  invalid({ ...base, arms: [...arms, arms[0]] });
  invalid({ ...base, arms: arms.map(arm => ({ ...arm, selected: Array(5) })) });
});

const subject = '2001:db8::1';
const item = {
  peer: subject, priority: 'BOTH', timing: true, rule_score: null, behavior_score: 0, reason: 'DISCOVERY_RESERVED',
  kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 2048,
};
const one = {
  ...base, total: 1, selected_count: 1, items: [item],
  arms: base.arms.map((arm, i) => !i ? arm : { ...arm, pool: 1, selected: [subject], gained: [subject] }),
};

const ipHit = { ...item, priority: 'IOC', timing: false, behavior_score: null, kinds: ['IP'], distinct: 1 };

it.each(['SOURCE_PARTIAL', 'CAPTURE_CLOCK_UNCERTAINTY'])('enforces the timing veto for %s', code => {
  const warnings = [...base.warnings, code].sort();
  expect(parse({ ...one, warnings, items: [{ ...item, timing: false }] }).items[0].behavior).toBe(0);
  invalid({ ...one, warnings });
});

it.each(['DOMAIN', 'CERT_SHA256'])('enforces the unavailable original veto for %s, not IP', kind => {
  const warnings = ['PCAP_ORIGINAL_UNAVAILABLE', ...base.warnings];
  const ip = { ...item, kinds: ['IP'], distinct: 1 };
  expect(parse({ ...one, warnings, items: [ip] }).items[0].timing).toBe(true);
  invalid({ ...one, warnings, items: [{ ...ip, kinds: [kind] }] });
});

it('requires a feasible hidden score for the rule displaced by a ranked zero', () => {
  const additions = ['192.0.2.2', '192.0.2.3', '192.0.2.4'];
  const cutoff = (hidden: string) => {
    const rules = ['203.0.113.1', '203.0.113.2', hidden];
    const selected = [...additions.slice(0, 2), ...rules.slice(0, 2), additions[2]];
    return {
      ...base, total: 3, selected_count: 3,
      items: additions.map((peer, i) => ({ ...ipHit, peer, reason: i < 2 ? 'DISCOVERY_RESERVED' : 'RANKED' })),
      arms: base.arms.map((arm, i) => i < 2 ? { ...arm, pool: 3, selected: rules }
        : { ...arm, pool: 6, selected, gained: additions, displaced: [hidden] }),
    };
  };
  expect(parse(cutoff('192.0.2.5')).selected).toBe(3);
  invalid(cutoff('192.0.2.1'));
});

it.each([
  { hidden: ['192.0.2.3'], gap: 1 },
  { hidden: ['192.0.2.4', '192.0.2.3'], gap: 2 },
  { hidden: ['192.0.2.4', '2001:db8::1', '192.0.2.3'], gap: 2 },
])('requires a feasible hidden score between known rules across $hidden', ({ hidden, gap }) => {
  const first = '192.0.2.1', last = '192.0.2.2';
  const selected = [first, ...hidden, last];
  const review = (right: number) => ({
    ...base, total: 2, selected_count: 2,
    items: [first, last].map((peer, i) => ({ ...ipHit, peer, rule_score: i ? right : 80, reason: 'RANKED' })),
    arms: base.arms.map(arm => ({ ...arm, selected, pool: selected.length })),
  });
  expect(parse(review(80 - gap)).selected).toBe(2);
  invalid(review(81 - gap));
});

function reviewWithPeers(...peers: string[]) {
  // Distinct behavior scores preserve the intended display order. Only the
  // first two additions are reserved; the rest rank by their literal IP.
  const ranked = [...peers.slice(0, 2), ...peers.slice(2).sort()];
  return {
    ...base, total: peers.length, selected_count: peers.length,
    items: peers.map((peer, i) => ({ ...item, peer, distinct: 3, behavior_score: 50 - i, reason: i < 2 ? 'DISCOVERY_RESERVED' : 'RANKED' })),
    arms: base.arms.map(arm => {
      const selected = arm.name === 'IOC' ? [...peers].sort() : ranked;
      return arm.name === 'RULE' ? arm : { ...arm, pool: peers.length, selected, gained: selected };
    }),
  };
}

it.each([
  [['DOMAIN'], 2047, ['IP'], 1],
  [['CERT_SHA256', 'IP'], 2047, ['DOMAIN'], 1],
  [['DOMAIN'], 2047, ['CERT_SHA256', 'DOMAIN'], 2048],
  [['CERT_SHA256', 'DOMAIN'], 2047, ['IP'], 1],
] as const)('bounds snapshot keys for %j and a second peer without summing shared labels #%#', (kinds, distinct, other, count) => {
  const report = reviewWithPeers('192.0.2.1', '192.0.2.2');
  const rows = (n: number) => ({ ...report, items: [
    { ...report.items[0], kinds, distinct: n }, { ...report.items[1], kinds: other, distinct: count },
  ] });
  expect(parse(rows(distinct)).items).toHaveLength(2);
  invalid(rows(distinct + 1));
});

it.each(['observations', 'peers'])('charges the minimum behavior cohort in %s even without extra warnings', field => {
  const report = { ...one, observation_count: 64, excluded_peers: 248,
    items: [{ ...item, kinds: ['IP'], distinct: 1 }], snapshot: { ...snapshot, outside_count: 63 } };
  expect(parse(report).observed).toBe(64);
  invalid(field === 'peers' ? { ...report, excluded_peers: 249 }
    : { ...report, observation_count: 63, snapshot: { ...snapshot, outside_count: 62 } });
});

it.each([
  { kinds: ['DOMAIN'], distinct: 10, minimum: 66 },
  { kinds: ['CERT_SHA256', 'DOMAIN', 'IP'], distinct: 5, minimum: 65 },
  { kinds: ['CERT_SHA256'], distinct: 2, minimum: 66 },
])('shares cohort outbound observations only with compatible $kinds hits', ({ kinds, distinct, minimum }) => {
  const report = { ...one, items: [{ ...item, kinds, distinct }] };
  expect(parse({ ...report, observation_count: minimum }).observed).toBe(minimum);
  invalid({ ...report, observation_count: minimum - 1 });
});

it('counts extra behavior peers on an isolated page including rules with no IOC alternative', () => {
  const peers = Array.from({ length: 21 }, (_, i) => `192.0.2.${i + 1}`).sort();
  const selected = peers.slice(0, 5);
  const arms = base.arms.map(arm => ({ ...arm, pool: 21, selected }));
  const missing = { state: 'MISSING', revision: null, approved_at: null, expires_at: null, outside_count: 0 };
  const last = { ...base, total: 21, page: 2, selected_count: 5, omitted_count: 16, arms, snapshot: missing,
    items: [{ ...item, peer: peers[20], rule_score: 0, priority: 'BEHAVIOR', reason: 'BUDGET_LIMIT', kinds: [], distinct: 0 }] };
  const tail = (observation_count: number) => parseDiscoveryQueue({ ...last, observation_count }, 'saved', 2);
  expect(tail(168).total).toBe(21);
  expect(() => tail(167)).toThrow('Could not verify the review.');
});

it('rechecks shared snapshot keys across pages without recording an over-budget retry', () => {
  const peers = Array.from({ length: 21 }, (_, i) => `192.0.2.${i + 1}`).sort();
  const selected = peers.slice(0, 5);
  const arms = base.arms.map((arm, i) => i < 2 ? arm : { ...arm, pool: 21, selected, gained: selected });
  const items = peers.map((peer, i) => ({ ...ipHit, peer, kinds: ['DOMAIN'], distinct: i ? 1 : 2048,
    reason: i < 2 ? 'DISCOVERY_RESERVED' : i < 5 ? 'RANKED' : 'BUDGET_LIMIT' }));
  const first = { ...base, total: 21, selected_count: 5, omitted_count: 16, arms, items: items.slice(0, 20) };
  const last = { ...first, page: 2, items: items.slice(20) };
  const changed = parseDiscoveryQueue({ ...last, items: [{ ...items[20], kinds: ['IP'] }] }, 'saved', 2);
  const verify = reviewHistory();
  verify(parse(first));
  expect(() => verify(changed)).toThrow('Could not verify the review.');
  verify(parseDiscoveryQueue(last, 'saved', 2));
});

it('accepts only a canonical IPv4 tail on the exact mapped prefix, distinct from native IPv4', () => {
  const mapped = '::ffff:192.0.2.44';
  const peers = ['192.0.2.44', mapped, '::ffff:0.0.0.0', '::ffff:255.255.255.255'];
  expect(parse(reviewWithPeers(...peers)).items.map(row => row.ip)).toEqual(peers);
  for (const tail of ['192.00.2.44', '192.0.2.044', '256.0.2.44', '192.0.2.256', '192.0.2', '192..2.44',
    '192.0.2.44.0', '192.0.2.44\n', '+192.0.2.44', '0xc0.0.2.44', '192.0.2.44%zone', '192.0.2.44:80']) {
    invalid(reviewWithPeers(`::ffff:${tail}`));
  }
  for (const prefix of ['::FFFF:', '0:0:0:0:0:ffff:', '::0:ffff:', '::ffff:0:', '::', '2001:db8::']) {
    invalid(reviewWithPeers(`${prefix}192.0.2.44`));
  }
  invalid(reviewWithPeers(mapped, mapped));
});

it('refuses hex aliases of mapped IPv6 alone or alongside the dotted peer, not neighboring IPv6', () => {
  const ordinary = ['::ffff', '::ffff:1', '::ffff:0:c000:22c', '::c000:22c', '2001:db8::ffff:c000:22c'];
  expect(parse(reviewWithPeers(...ordinary)).items.map(row => row.ip)).toEqual(ordinary);
  for (const [mapped, alias] of [
    ['::ffff:192.0.2.44', '::ffff:c000:22c'],
    ['::ffff:0.0.0.0', '::ffff:0:0'],
    ['::ffff:255.255.255.255', '::ffff:ffff:ffff'],
    ['::ffff:192.0.2.44', '0:0:0:0:0:ffff:c000:022c'],
  ]) {
    invalid(reviewWithPeers(mapped, alias));
    invalid(reviewWithPeers(alias));
  }
  const valid = reviewWithPeers('::ffff:192.0.2.44', '192.0.2.44');
  expect(parse(valid).total).toBe(2);
  invalid({ ...valid, items: [valid.items[0], valid.items[0]] });
});

it('rejects contradictory score, grouping, selection, identity or omission facts before presenting any row', () => {
  expect(() => parse(one)).not.toThrow();
  for (const patch of [
    { priority: 'IOC' }, { priority: ['BOTH'] }, { priority: 'RANKED' }, { peer: '2001:db8::2' }, { peer: 'test.example' },
    { rule_score: 0 }, { rule_score: true }, { behavior_score: -1 }, { behavior_score: 101 }, { behavior_score: 0.1 },
    { behavior_score: null, priority: 'IOC' }, { timing: 1 }, { timing: null }, { reason: 'BUDGET_LIMIT' }, { reason: 'OTHER' },
    { kinds: ['IP', 'IP'] }, { kinds: ['IP', 'DOMAIN'] }, { kinds: [] }, { kinds: ['OTHER'] }, { kinds: [['DOMAIN']] },
    { distinct: 0 }, { distinct: 2 }, { distinct: 2049 }, { raw: 'DO-NOT-REFLECT' },
  ]) invalid({ ...one, items: [{ ...item, ...patch }] });
  for (const key of Object.keys(item)) invalid({ ...one, items: [Object.fromEntries(Object.entries(item).filter(([k]) => k !== key))] });
  invalid({ ...one, items: [item, item], total: 2, selected_count: 2 });
  invalid({ ...one, reviewed_at: expires, snapshot: { ...snapshot, state: 'EXPIRED' } });
  invalid({ ...one, reviewed_at: expires, snapshot: { ...snapshot, state: 'EXPIRED', outside_count: 0 } });
  invalid({ ...one, selected_count: 0, omitted_count: 1 });
  invalid({ ...one, arms: one.arms.map((arm, i) => i === 2 ? { ...arm, pool: 0, selected: [], gained: [] } : arm) });
});

it('checks page cardinality, ordering, combined membership and the pool bounds even on partial pages', () => {
  const peers = Array.from({ length: 21 }, (_, i) => `192.0.2.${i + 1}`).sort();
  const items = peers.map((peer, i) => ({
    ...item, distinct: 3, peer, reason: i < 2 ? 'DISCOVERY_RESERVED' : i < 5 ? 'RANKED' : 'BUDGET_LIMIT',
  }));
  const selected = items.slice(0, 5).map(x => x.peer);
  const arms = base.arms.map((arm, i) => i ? { ...arm, pool: 21, selected, gained: selected } : arm);
  const page = { ...base, total: 21, selected_count: 5, omitted_count: 16, arms, items: items.slice(0, 20) };
  const last = { ...page, page: 2, items: items.slice(20) };
  expect(() => parse(page)).not.toThrow();
  expect(() => parseDiscoveryQueue(last, 'saved', 2)).not.toThrow();
  expect(() => parseDiscoveryQueue({ ...page, page: 13, items: [] }, 'saved', 13)).not.toThrow();
  expect(() => parseDiscoveryQueue({ ...last, items: [] }, 'saved', 2)).toThrow();
  expect(() => parseDiscoveryQueue({ ...last, items: items.slice(0, 1) }, 'saved', 2)).toThrow();
  for (const patch of [
    { items }, { page: 2 }, { items: items.slice(1) }, { items: page.items.slice().reverse() },
    { items: [...page.items.slice(0, 19), items[18]] }, { selected_count: 4, omitted_count: 17 },
    { arms: arms.map((arm, i) => i === 3 ? { ...arm, pool: 19 } : arm) },
    { arms: arms.map((arm, i) => i === 1 ? { ...arm, pool: 22 } : arm) },
  ]) invalid({ ...page, ...patch });
});

it('bounds the wire by actual bytes before parsing, cancels excess streams, and exposes only fixed errors', async () => {
  setAuthentication('legacy-test');
  const fetcher = vi.fn();
  vi.stubGlobal('fetch', fetcher);
  const request = () => requestDiscoveryQueue('saved', 'GET');
  const bytes = new TextEncoder().encode(JSON.stringify(one).padEnd(65536));
  fetcher.mockResolvedValueOnce(new Response(bytes));
  await expect(request()).resolves.toMatchObject({ total: 1, selected: 1 });
  for (const headers of [{ 'content-length': '65537' }, { 'content-length': '10' }, undefined]) {
    const cancel = vi.fn();
    const body = new ReadableStream({ start(controller) {
      controller.enqueue(bytes);
      controller.enqueue(new Uint8Array([32]));
    }, cancel });
    fetcher.mockResolvedValueOnce(new Response(body, { headers }));
    await expect(request()).rejects.toMatchObject({ name: 'ApiError', code: 'REVIEW_INVALID' });
    expect(cancel).toHaveBeenCalledOnce();
  }
  for (const response of [
    new Response(null), new Response('not-json'), new Response(Uint8Array.of(0xc0, 0x80)),
    Response.json({ ...base, private: true }), Response.json(base, { status: 201 }),
  ]) {
    fetcher.mockResolvedValueOnce(response);
    await expect(request()).rejects.toMatchObject({ name: 'ApiError', code: 'REVIEW_INVALID' });
  }
  const cancel = vi.fn();
  fetcher.mockResolvedValueOnce(new Response(new ReadableStream({ cancel }), { status: 503 }));
  await expect(request()).rejects.toMatchObject({ name: 'ApiError', status: 503, message: 'Review request failed.' });
  expect(cancel).toHaveBeenCalledOnce();
  fetcher.mockRejectedValueOnce(new Error('DO-NOT-REFLECT'));
  await expect(request()).rejects.toMatchObject({ name: 'ApiError', message: 'Review request failed.' });
  expect(hasAuthentication()).toBe(true);
  fetcher.mockResolvedValueOnce(new Response('unreadable', { status: 401 }));
  await expect(request()).rejects.toMatchObject({ name: 'ApiError', status: 401 });
  expect(hasAuthentication()).toBe(false);
});

it('admits only bounded selected-job paths and pages before making a request', async () => {
  setAuthentication('legacy-test');
  const fetcher = vi.fn();
  vi.stubGlobal('fetch', fetcher);
  for (const id of ['', '.', '..', 'a'.repeat(201)]) {
    await expect(requestDiscoveryQueue(id, 'GET')).rejects.toThrow();
    expect(() => parseDiscoveryQueue({ ...base, job_id: id }, id, 1)).toThrow();
  }
  for (const page of [0, -1, 1.2, 14, Infinity]) await expect(requestDiscoveryQueue('saved', 'GET', page)).rejects.toThrow();
  await expect(requestDiscoveryQueue('saved', 'POST', 2)).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
  const id = 'saved/#?';
  fetcher.mockResolvedValueOnce(Response.json({ ...base, job_id: id, page: 13 }));
  await expect(requestDiscoveryQueue(id, 'GET', 13)).resolves.toMatchObject({ page: 13 });
  expect(fetcher.mock.calls[0][0]).toBe('/api/v1/analysis-jobs/saved%2F%23%3F/discovery-queue?page=13');
});

it('closes the summary and arm membership without reading hidden, inherited or accessor data', () => {
  const foreign = ['192.0.2.2'];
  invalid({ ...one, arms: one.arms.map((arm, i) => i === 1 ? { ...arm, selected: foreign, gained: foreign } : arm) });
  const rules = base.arms.map(arm => ({ ...arm, pool: 1, selected: foreign }));
  const overlap = { ...item, rule_score: 0, reason: 'BUDGET_LIMIT' };
  invalid({ ...one, selected_count: 0, omitted_count: 1, arms: rules, items: [overlap] });
  expect(() => parse({ ...one, arms: rules, items: [{ ...overlap, peer: foreign[0], reason: 'RANKED' }] })).not.toThrow();
  for (const patch of [
    { version: 'manual-review-v2' }, { manual_only: 1 }, { budget: 6 }, { history: 'EVALUATED' }, { external_ti: 'QUERIED' },
    { reviewed_at: '2026-12-01T00:00:00.1Z' }, { job_id: 'other' }, { page_size: 21 }, { observation_count: 8193 },
    { observation_count: 1 }, { excluded_peers: 257 }, { selected_count: 0 }, { omitted_count: true }, { total: 257 },
    { warnings: ['PRIVATE MESSAGE', ...base.warnings] }, { warnings: ['OTHER'] }, { warnings: Array(33).fill('CODE') },
    { warnings: [...base.warnings, ...base.warnings] }, { warnings: [...base.warnings, ['Z']] }, { pin: 'PRIVATE' },
  ]) invalid({ ...one, ...patch });
  for (const key of Object.keys(one)) invalid(Object.fromEntries(Object.entries(one).filter(([k]) => k !== key)));
  const get = vi.fn(() => 'PRIVATE');
  invalid(Object.defineProperty({ ...one }, 'job_id', { enumerable: true, get }));
  invalid(Object.assign(Object.create({ hidden: true }), one));
  invalid({ ...one, items: [Object.defineProperty({ ...item }, 'key', { value: 'PRIVATE' })] });
  invalid({ ...one, items: Object.defineProperty([item], '0', { enumerable: true, get }) });
  invalid({ ...one, arms: Object.assign([...one.arms], { [Symbol()]: true }) });
  expect(get).not.toHaveBeenCalled();
});

it('keeps the two-tick READY fixture valid without recurrence but not with two outside samples and timing', () => {
  expect(() => parse({ ...base, snapshot })).not.toThrow();
  invalid({ ...one, snapshot });
  expect(parse({ ...one, snapshot: { ...snapshot, outside_count: 48 } }).items[0].timing).toBe(true);
});
