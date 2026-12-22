import { ApiError } from './api';
import { authenticationHeaders, captureAuthentication, currentAuthentication, hasAuthentication, hasRole, invalidateAuthentication } from './authentication';
import { readBoundedJSON } from './investigationTransport';
import { literalIP } from './investigationContract';

function invalid(): never {
  throw new ApiError('Could not verify the review.', 0, 'REVIEW_INVALID');
}

function check(valid: unknown): asserts valid {
  if (!valid) invalid();
}

function checkJob(jobId: string) {
  check(typeof jobId === 'string' && jobId && jobId !== '.' && jobId !== '..' && jobId.length <= 400 && [...jobId].length <= 200);
}

function record(value: unknown, fields: string): Record<string, unknown> {
  check(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype);
  const keys = fields.split(' ');
  check(Reflect.ownKeys(value).length === keys.length);
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    check(field?.enumerable && Object.hasOwn(field, 'value'));
  }
  return value as Record<string, unknown>;
}

function list(value: unknown, max: number): unknown[] {
  check(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype && value.length <= max);
  check(Reflect.ownKeys(value).length === value.length + 1);
  for (let i = 0; i < value.length; i++) {
    const field = Object.getOwnPropertyDescriptor(value, i);
    check(field?.enumerable && Object.hasOwn(field, 'value'));
  }
  return value;
}

function count(value: unknown, max = 256): number {
  check(typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0) && value >= 0 && value <= max);
  return value;
}

function stamp(value: unknown): string {
  check(typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{6})?Z$/.test(value));
  check(!value.startsWith('0000') && Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19));
  return value;
}

// Compare like precision without rounding sub-millisecond boundaries in Date.
const instant = (value: string) => value.length === 20 ? value.slice(0, -1) + '.000000Z' : value;

function parseSnapshot(value: unknown, reviewedAt: string, observed: number) {
  const { state, revision, approved_at, expires_at, outside_count } = record(value, 'state revision approved_at expires_at outside_count');
  const outside = count(outside_count, observed);
  check(state === 'READY' || outside === 0);
  if (state === 'MISSING') {
    check(revision === null && approved_at === null && expires_at === null);
    return { state, outside } as const;
  }
  check(typeof revision === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(revision));
  const approved = stamp(approved_at);
  const expires = stamp(expires_at);
  check(instant(approved) < instant(expires));
  const expected = instant(reviewedAt) < instant(approved) ? 'FUTURE' : instant(reviewedAt) >= instant(expires) ? 'EXPIRED' : 'READY';
  check(state === expected);
  return { state: expected, revision, approved, expires, outside } as const;
}

function canonicalPeer(value: string): boolean {
  // Python emits a dotted IPv4 tail for mapped IPv6. URL emits two hex
  // groups instead; accepting both would give one peer two identities.
  if (value.includes('.')) {
    const prefix = '::ffff:';
    const ipv4 = value.startsWith(prefix) ? value.slice(prefix.length) : value;
    return !ipv4.includes(':') && literalIP(ipv4);
  }
  if (/^::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(value)) return false;
  return literalIP(value) && new URL(`http://[${value}]/`).hostname === `[${value}]`;
}

function peer(value: unknown): string {
  check(typeof value === 'string' && value.length <= 39 && canonicalPeer(value));
  return value;
}

function parseArms(value: unknown) {
  const names = ['RULE', 'BEHAVIOR', 'IOC', 'COMBINED'] as const;
  const entries = list(value, names.length);
  check(entries.length === names.length);
  const arms = entries.map((entry, i) => {
    const arm = record(entry, 'name pool selected gained displaced');
    const name = names[i];
    check(arm.name === name);
    const pool = count(arm.pool);
    const selected = list(arm.selected, 5).map(peer);
    check(selected.length === Math.min(pool, 5) && new Set(selected).size === selected.length);
    return { name, pool, selected, gained: list(arm.gained, 5).map(peer), displaced: list(arm.displaced, 5).map(peer) };
  });
  const rules = arms[0].selected;
  function difference(left: string[], right: string[], provided: string[]) {
    const expected = left.filter(ip => !right.includes(ip));
    check(expected.length === provided.length && expected.every((ip, i) => provided[i] === ip));
  }
  for (const arm of arms) {
    difference(arm.selected, rules, arm.gained);
    difference(rules, arm.selected, arm.displaced);
  }
  return arms;
}

function parseItem(value: unknown, ready: boolean, selected: string[]) {
  const row = record(value, 'peer rule_score behavior_score timing kinds distinct priority reason');
  const ip = peer(row.peer);
  const rule = row.rule_score === null ? null : count(row.rule_score, 100);
  const behavior = row.behavior_score === null ? null : count(row.behavior_score, 100);
  const { timing, reason } = row;
  check(typeof timing === 'boolean' && (!timing || behavior !== null));
  const kinds = list(row.kinds, 3).map(kind => {
    check(kind === 'CERT_SHA256' || kind === 'DOMAIN' || kind === 'IP');
    return kind;
  });
  check(kinds.every((kind, i) => !i || kind > kinds[i - 1]));
  const distinct = count(row.distinct, 2048);
  check(kinds.length ? ready && distinct >= kinds.length : distinct === 0 && behavior !== null);
  if (kinds.length === 1 && kinds[0] === 'IP') check(distinct === 1);
  const priority = !kinds.length ? 'BEHAVIOR' : behavior === null ? 'IOC' : 'BOTH';
  check(row.priority === priority);
  check(reason === 'RANKED' || reason === 'BUDGET_LIMIT' || (reason === 'DISCOVERY_RESERVED' && rule === null));
  check(selected.includes(ip) === (reason !== 'BUDGET_LIMIT'));
  return { ip, rule, behavior, timing, kinds, distinct, priority, reason } as const;
}

type Item = ReturnType<typeof parseItem>;
type Arm = ReturnType<typeof parseArms>[number];

// The controller compares ASCII literals, not locale or address magnitude.
const literalOrder = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
const tier = { BOTH: 0, IOC: 1, BEHAVIOR: 2 };

function behaviorOrder(a: Item, b: Item) {
  return (b.behavior ?? 0) - (a.behavior ?? 0) || literalOrder(a.ip, b.ip);
}

function evidenceOrder(a: Item, b: Item) {
  return tier[a.priority] - tier[b.priority] || behaviorOrder(a, b);
}

function checkDisplayOrder(items: Item[]) {
  for (let i = 1; i < items.length; i++) {
    const previous = items[i - 1], current = items[i];
    if ((previous.reason === 'BUDGET_LIMIT') === (current.reason === 'BUDGET_LIMIT')) {
      check(evidenceOrder(previous, current) < 0);
    }
  }
}

function additionsFor(arm: Arm, extra: Item[]) {
  switch (arm.name) {
    case 'RULE': return [];
    case 'BEHAVIOR': return extra.filter(row => row.behavior !== null);
    case 'IOC': return extra.filter(row => row.kinds.length);
    case 'COMBINED': return extra;
  }
}

function checkReservations(arm: Arm, rules: Arm, additions: Item[], known: Set<string>) {
  const reserved = arm.selected.slice(0, Math.min(2, arm.pool - rules.pool));
  check(reserved.every(ip => arm.gained.includes(ip)));
  if (arm.name === 'IOC') {
    // Even a gain not yet paged in has a known IOC tie key.
    const ordered = [...known].sort();
    check(reserved.every((ip, i) => ip === ordered[i]));
    return reserved;
  }
  // Once unknown pages are removed, visible winners must still form the
  // first part of the lane's order, including candidates outside the budget.
  const eligible = new Set(additions.map(row => row.ip));
  const visible = reserved.filter(ip => eligible.has(ip));
  const ordered = [...additions].sort(arm.name === 'COMBINED' ? evidenceOrder : behaviorOrder);
  check(visible.every((ip, i) => ip === ordered[i].ip));
  return reserved;
}

// Only vary a single hextet at a time, never the product of eight words.
function wordSpellings(word: string) {
  let forms = [''];
  for (const digit of word) {
    const upper = digit.toUpperCase();
    forms = forms.flatMap(s => digit === upper ? [s + digit] : [s + digit, s + upper]);
  }
  return forms.flatMap(s => Array.from({ length: 5 - s.length }, (_, i) => '0'.repeat(i) + s));
}

// Greatest literal before a tied successor, or least after a predecessor.
// URL normalizes mapped tails to hex; both forms are possible in private.
// Memoize suffixes by whether the prefix is still tied and at what offset.
function ruleLiteral(ip: string, limit?: string, earliest = false) {
  const [head, tail] = new URL(`http://[${ip}]/`).hostname.slice(1, -1).split('::');
  const left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const words = [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
  const dotted = words.slice(6).map(word => parseInt(word, 16)).flatMap(n => [n >> 8, n & 255]).join('.');
  const choices = words.map(wordSpellings);
  const memo = new Map<string, string | undefined>();
  type Compression = 'available' | 'justUsed' | 'used';
  function best(i: number, compression: Compression, bound?: string): string | undefined {
    if (i === 8) return earliest && bound !== undefined ? undefined : '';
    const state = `${i}:${compression}:${bound?.length}`;
    if (memo.has(state)) return memo.get(state);
    let result: string | undefined;
    function offer(part: string, next: number, mode: Compression) {
      if (bound !== undefined && (earliest ? part < bound && !bound.startsWith(part) : part >= bound)) return;
      const suffix = best(next, mode, bound?.startsWith(part) ? bound.slice(part.length) : undefined);
      if (suffix === undefined) return;
      const candidate = part + suffix;
      if (result === undefined || (earliest ? candidate < result : candidate > result)) result = candidate;
    }
    const separator = i === 0 || compression === 'justUsed' ? '' : ':';
    const mode = compression === 'available' ? 'available' : 'used';
    for (const word of choices[i]) offer(separator + word, i + 1, mode);
    if (i === 6) offer(separator + dotted, 8, mode);
    if (compression === 'available') {
      for (let j = i; words[j] === '0'; j++) offer('::', j + 1, 'justUsed');
    }
    memo.set(state, result);
    return result;
  }
  return best(0, 'available', limit);
}

type RankedBound = { score: number; key: string };

function weakestRank(ip: string, rule: number | null | undefined, floor?: RankedBound): RankedBound {
  const variable = rule !== null && ip.includes(':');
  const score = rule === undefined ? floor?.score ?? 0 : rule ?? 0;
  check(!floor || score >= floor.score);
  const limit = score === floor?.score ? floor.key : undefined;
  const key = variable ? ruleLiteral(ip, limit) : ip;
  if (key !== undefined && (limit === undefined || key < limit)) return { score, key };
  // Only a rule with an undisclosed score can escape an impossible tie.
  check(rule === undefined && score < 100);
  const unbounded = variable ? ruleLiteral(ip) : ip;
  check(unbounded !== undefined);
  return { score: score + 1, key: unbounded };
}

// A successor to a known zero is also a zero, even across lanes. Only
// additions and IPv4 rules have a disclosed tie key; a saved IPv6 spelling
// need not have the same order as its canonical display identity.
function zeroCutoffs(scores: Map<string, number | null>, after: Map<string, Set<string>>, rankings: { ranked: string[] }[]) {
  const zero = new Set<string>();
  for (const [ip, score] of scores) if (score === null || score === 0) zero.add(ip);
  // The Set iterator visits newly added successors once, even at a merge.
  for (const ip of zero) for (const other of after.get(ip) ?? []) zero.add(other);
  // Take the earliest possible private spelling, subject to every forced
  // zero predecessor. The ranked graph has already been checked for cycles.
  const keys = new Map<string, string>();
  function first(ip: string): string {
    const known = keys.get(ip);
    if (known !== undefined) return known;
    let lower = '';
    for (const [prior, losers] of after) {
      if (zero.has(prior) && losers.has(ip)) lower = laterKey(lower, first(prior));
    }
    const key = scores.get(ip) !== null && ip.includes(':') ? ruleLiteral(ip, lower, true) : ip;
    check(key !== undefined && key > lower);
    keys.set(ip, key);
    return key;
  }
  return rankings.map(({ ranked }) => {
    const last = ranked.at(-1);
    return last && zero.has(last) ? first(last) : '';
  });
}

// All four ranked suffixes use one order. Each winner must precede the
// next winner, and the last must beat every known eligible omission.
function checkRanked(rules: string[], visible: Item[], rankings: { ranked: string[]; additions: Set<string> }[]) {
  const scores = new Map(visible.map(row => [row.ip, row.rule]));
  const after = new Map<string, Set<string>>();
  for (const { ranked, additions } of rankings) {
    for (const ip of additions) scores.set(ip, null); // Only additions rank at zero by definition.
    const remaining = new Set([...rules, ...visible.map(row => row.ip), ...additions]);
    ranked.forEach((ip, i) => {
      check(remaining.delete(ip));
      const losers = after.get(ip) ?? new Set<string>();
      if (i + 1 < ranked.length) losers.add(ranked[i + 1]);
      else remaining.forEach(other => losers.add(other));
      after.set(ip, losers);
    });
  }

  // The weakest feasible successor gives every predecessor the most room.
  // Use one such bound per peer across all arms, even for hidden rules.
  // Only ranked winners have successors (at most four arms of five).
  const solved = new Map<string, RankedBound>(), visiting = new Set<string>();
  function minimum(ip: string): RankedBound {
    const known = solved.get(ip);
    if (known) return known;
    check(!visiting.has(ip));
    visiting.add(ip);
    let floor: RankedBound | undefined;
    for (const other of after.get(ip) ?? []) {
      const next = minimum(other);
      if (!floor || next.score > floor.score || (next.score === floor.score && next.key < floor.key)) {
        floor = next;
      }
    }
    const bound = weakestRank(ip, scores.get(ip), floor);
    visiting.delete(ip);
    solved.set(ip, bound);
    return bound;
  }
  after.forEach((_, ip) => minimum(ip));
  return zeroCutoffs(scores, after, rankings);
}

export function parseDiscoveryQueue(value: unknown, jobId: string, page: number) {
  checkJob(jobId);
  const data = record(value, 'version job_id reviewed_at manual_only history external_ti budget page page_size total selected_count omitted_count observation_count excluded_peers snapshot warnings arms items');
  check(data.version === 'manual-review-v1' && data.job_id === jobId && data.manual_only === true);
  check(data.history === 'NOT_EVALUATED' && data.external_ti === 'NOT_QUERIED' && data.budget === 5);
  check(data.page === page && data.page_size === 20 && count(page, 13) > 0);
  const total = count(data.total);
  const selected = count(data.selected_count, 5);
  const omitted = count(data.omitted_count);
  const observed = count(data.observation_count, 8192);
  check(total === selected + omitted && total <= observed);
  const reviewedAt = stamp(data.reviewed_at);
  const snapshot = parseSnapshot(data.snapshot, reviewedAt, observed);
  const warnings = list(data.warnings, 32).map(code => {
    check(typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code));
    return code;
  });
  check(warnings.includes('PRODUCER_COMPLETENESS_UNKNOWN') && warnings.every((code, i) => !i || code > warnings[i - 1]));
  const arms = parseArms(data.arms);
  const combined = arms[3];
  const excluded = count(data.excluded_peers, 256 - Math.max(combined.pool, observed ? 1 : 0));
  check(observed + excluded <= 8192);
  const items = list(data.items, 20).map(row => parseItem(row, snapshot.state === 'READY', combined.selected));
  const offset = (page - 1) * 20;
  check(items.length === Math.min(20, Math.max(0, total - offset)));
  check(items.every((row, i) => (offset + i < selected) === (row.reason !== 'BUDGET_LIMIT')));
  const result = { page, total, selected, omitted, observed, excluded, reviewedAt, snapshot, warnings, arms, items };
  checkEvidence(result, [[page, items]]);
  return result;
}

export type DiscoveryPage = ReturnType<typeof parseDiscoveryQueue>;
type Summary = Omit<DiscoveryPage, 'page' | 'items'>;

function checkPools({ arms, selected, total, snapshot }: Summary, items: Item[], hasFirst: boolean) {
  const [rules, behavior, ioc, combined] = arms;
  // Rule-only selections can be outside the list. Account for unobserved
  // pages without treating those rows as absent or fetching them implicitly.
  const selectedRuleOnly = combined.selected.length - selected;
  check(selectedRuleOnly >= 0 && selectedRuleOnly <= combined.pool - total);
  check(combined.gained.length <= selected);
  const seen = new Set(items.map(row => row.ip));
  check(seen.size === items.length);
  const visibleRules = items.filter(row => row.rule !== null);
  const ruleOverlaps = total - (combined.pool - rules.pool);
  const omittedRules = visibleRules.filter(row => row.reason === 'BUDGET_LIMIT');
  check(selected - combined.gained.length + omittedRules.length <= ruleOverlaps);
  check(new Set([...rules.selected, ...visibleRules.map(row => row.ip)]).size <= rules.pool);

  const gains = new Set(arms.flatMap(arm => arm.gained));
  check(visibleRules.every(row => !gains.has(row.ip)));
  if (hasFirst) check(combined.gained.every(ip => seen.has(ip)));
  const extra = items.filter(row => row.rule === null);
  for (const row of extra) {
    check(!rules.selected.includes(row.ip));
    check(row.behavior !== null || !behavior.selected.includes(row.ip));
    check(row.kinds.length || !ioc.selected.includes(row.ip));
  }
  const unseen = combined.pool - rules.pool - extra.length;
  check(unseen >= 0 && unseen <= total - items.length);
  const unseenBehavior = behavior.pool - rules.pool - additionsFor(behavior, extra).length;
  const unseenIOC = ioc.pool - rules.pool - additionsFor(ioc, extra).length;
  check(unseenBehavior <= unseen && unseenIOC <= unseen && unseenBehavior + unseenIOC >= unseen);
  check(snapshot.state === 'READY' || ioc.pool === rules.pool);

  // Gains are always rule-free. Even before their pages arrive, they must
  // fit the remaining capacities, including the overlap of the two lanes.
  const forced = reservationTiers(arms);
  for (const row of extra) if (forced.has(row.ip)) check(row.priority === forced.get(row.ip));
  const pending = [...gains].filter(ip => !seen.has(ip));
  const pendingBehavior = pending.filter(ip => behavior.gained.includes(ip) || forced.get(ip) === 'BOTH');
  const pendingIOC = pending.filter(ip => ioc.gained.includes(ip) || forced.get(ip) === 'BOTH');
  check(pending.length <= unseen);
  check(pendingBehavior.length <= unseenBehavior && pendingIOC.length <= unseenIOC);
  check(pendingBehavior.filter(ip => pendingIOC.includes(ip)).length <= unseenBehavior + unseenIOC - unseen);
  check(pending.filter(ip => forced.get(ip) === 'BEHAVIOR').length <= unseen - unseenIOC);
  check(pending.filter(ip => forced.get(ip) === 'IOC').length <= unseen - unseenBehavior);
  return { visibleRules, extra, pending, forced, unseen, unseenIOC, unseenBehavior, unseenRules: ruleOverlaps - visibleRules.length };
}

function reservationTiers(arms: Arm[]) {
  const [rules, behavior, ioc, combined] = arms;
  // Subtract the common rule lane before computing the intersection.
  // These counts fix the tier of each combined reservation even on a tail.
  const both = behavior.pool + ioc.pool - combined.pool - rules.pool;
  const reserved = combined.selected.slice(0, Math.min(2, combined.pool - rules.pool));
  const forced = new Map<string, Item['priority']>();
  reserved.forEach((ip, i) => {
    const priority = i < both ? 'BOTH' : i < ioc.pool - rules.pool ? 'IOC' : 'BEHAVIOR';
    forced.set(ip, priority);

    if (priority !== 'BOTH') {
      // Any higher-tier peers have already been reserved; take the first
      // remaining candidate in the corresponding single-lane prefix.
      const arm = priority === 'IOC' ? ioc : behavior;
      check(ip === arm.selected.find(other => !reserved.slice(0, i).includes(other)));
    }
  });
  // Any BOTH peer among the two best behavior additions necessarily wins
  // a combined reservation, and the relative order is shared.
  let shared = 0;
  for (const ip of behavior.selected.slice(0, Math.min(2, behavior.pool - rules.pool))) {
    if (forced.get(ip) === 'BOTH') check(ip === reserved[shared++]);
    else {
      check(forced.get(ip) !== 'IOC');
      forced.set(ip, 'BEHAVIOR');
    }
  }
  return forced;
}

type Gap = { start: number; end: number; size: number; previous?: Item; next?: Item };
type Pools = ReturnType<typeof checkPools>;
type Eligibility = ReturnType<typeof checkArms>;
type Layout = { seats: Map<string, number>; limits: (RankedBound | undefined)[] };
type Demand = { counts: number[]; masks: number[] };
const tiers = [tier.BOTH, tier.IOC, tier.BEHAVIOR];

function omittedGaps(selected: number, slots: (Item | undefined)[]) {
  const gaps: Gap[] = [];
  let previous: Item | undefined, size = 0;
  for (let i = selected; i <= slots.length; i++) {
    const next = slots[i];
    if (!next && i < slots.length) { size++; continue; }
    const start = previous ? tier[previous.priority] : tier.BOTH;
    const end = next ? tier[next.priority] : tier.BEHAVIOR;
    if (size) gaps.push({ start, end, size, previous, next });
    previous = next;
    size = 0;
  }
  // Bound the mask table before allocating it, even on direct history use.
  check(gaps.length <= 7);
  return gaps;
}

// An inverted canonical tie needs a full integer point. Display order never
// uses the private spelling used to rank a rule, even on an overlap.
function below(ip: string, bound?: RankedBound) {
  // At the cutoff's own identity there is no room for a predecessor
  // that must also strictly follow that cutoff.
  return bound ? bound.score - Number(ip <= bound.key) : 100;
}

function seatScore(ip: string, t: number, gap: Gap, cutoff?: RankedBound) {
  if (gap.start > t || gap.end < t) return -1;
  const before = gap.start === t ? gap.previous : undefined;
  const after = gap.end === t ? gap.next : undefined;
  if (t === tier.IOC) return (!before || before.ip < ip) && (!after || ip < after.ip) ? 0 : -1;
  const ceiling = before ? below(ip, { score: before.behavior ?? 0, key: before.ip }) : 100;
  const floor = after ? (after.behavior ?? 0) + Number(after.ip <= ip) : 0;
  const score = Math.min(ceiling, below(ip, cutoff));
  return score >= floor ? score : -1;
}

// A page is observed in full or not at all. Thirteen pages have at most
// seven disjoint positive gaps. A mask denotes alternatives, not copies.
function gapMask(gaps: Gap[], accepts: (gap: Gap) => boolean) {
  return gaps.reduce((mask, gap, i) => accepts(gap) ? mask | (1 << i) : mask, 0);
}

// The BEHAVIOR prefix precedes every other behavior addition. Any remaining
// BOTH reservations then precede all other BOTH additions. Only the omitted
// members of the first prefix need seats here; selected rows sort separately.
function behaviorPlacements(gaps: Gap[], arms: Arm[], { extra, pending, forced }: Pools) {
  const [rules, behavior, , combined] = arms;
  const reserved = behavior.selected.slice(0, Math.min(2, behavior.pool - rules.pool));
  const both = combined.gained.filter(ip => forced.get(ip) === 'BOTH');
  const order = [...new Set([...reserved, ...both])];
  const visible = new Map(extra.map(row => [row.ip, row.behavior]));
  const layouts: Layout[] = [];
  const seats = new Map<string, number>();
  // For a fixed seat, the strongest possible reservation gives every
  // successor the most room. Only two reservations can need a gap.
  function place(i: number, last?: RankedBound, solo?: RankedBound) {
    const key = order[i];
    if (i === order.length) {
      const limits = [last, undefined, solo];
      if (extra.every(row => row.behavior === null || order.includes(row.ip)
        || row.behavior <= below(row.ip, limits[tier[row.priority]]))) {
        layouts.push({ seats: new Map(seats), limits });
      }
      return;
    }
    function advance(score: number) {
      if (score < 0 || score > below(key, last)) return;
      const bound = { score, key };
      place(i + 1, bound, reserved.includes(key) ? bound : solo);
    }
    if (!pending.includes(key) || combined.gained.includes(key)) {
      advance(visible.get(key) ?? below(key, last));
      return;
    }
    gaps.forEach((gap, j) => {
      seats.set(key, 1 << j);
      advance(seatScore(key, tier.BEHAVIOR, gap, last));
      seats.delete(key);
    });
  }
  place(0);
  return layouts;
}

// A known gain must belong to its own lane. Joining the other lane must
// not put it ahead of that lane's winners. Only the IOC prefix is itself
// ordered by literal; the behavior prefix is ordered by score.
function gainTiers(ip: string, arms: Arm[], pools: Pools, layout: Layout, eligible: Eligibility) {
  const forced = pools.forced.get(ip);
  if (forced) return [tier[forced]];
  const [, behavior, ioc] = arms;
  const hit = ioc.gained.includes(ip), scored = behavior.gained.includes(ip);
  const canHit = hit || eligible.ioc.has(ip);
  const canScore = scored || eligible.behavior.has(ip);
  return tiers.filter(t => {
    if (t === tier.IOC) return !scored && canHit;
    if (!canScore || below(ip, layout.limits[t]) < 0) return false;
    return t === tier.BOTH ? canHit : !hit;
  });
}

// Selected rows use their own partition, never an omitted seat. Merge
// identical states after each name: three flexible selected gains give at
// most ten splits; each remaining lane winner has at most two tier choices.
function additionDemands(gaps: Gap[], arms: Arm[], pools: Pools, layout: Layout, eligible: Eligibility) {
  const { unseen, unseenBehavior, unseenIOC, pending } = pools;
  const counts = [unseenIOC + unseenBehavior - unseen, unseen - unseenBehavior, unseen - unseenIOC];
  let states: Demand[] = [{ counts, masks: [] }];
  for (const ip of pending) {
    const next = new Map<string, Demand>();
    const selected = arms[3].gained.includes(ip);
    for (const t of gainTiers(ip, arms, pools, layout, eligible)) {
      const mask = selected ? 0 : layout.seats.get(ip) ?? gapMask(gaps, gap => seatScore(ip, t, gap, layout.limits[t]) >= 0);
      if (!selected && !mask) continue;
      for (const state of states) {
        if (!state.counts[t]) continue;
        const remaining = [...state.counts];
        remaining[t]--;
        const masks = selected ? state.masks : [...state.masks, mask].sort();
        next.set(`${remaining}:${masks}`, { counts: remaining, masks });
      }
    }
    states = [...next.values()];
  }
  return states;
}

// Each zero/nonzero pattern has exactly one canonical compression (the
// first longest run of at least two zeros). H is a nonzero hex word, M
// excludes ffff where that word would require a dotted mapped tail instead.
function ipv6Pattern(mask: number) {
  const words: string[] = Array.from({ length: 8 }, (_, i) => mask & (1 << i) ? 'H' : '0');
  if ((mask & 63) === 32) words[5] = 'M';
  let run = 0, longest = 1, end = 0;
  words.forEach((word, i) => {
    run = word === '0' ? run + 1 : 0;
    if (run > longest) { longest = run; end = i + 1; }
  });
  if (!end) return words.join(':');
  return words.slice(0, end - longest).join(':') + '::' + words.slice(end).join(':');
}

const dotted = 'D.D.D.D', mapped = `::ffff:${dotted}`;
const canonicalPatterns = [dotted, mapped, ...Array.from({ length: 256 }, (_, i) => ipv6Pattern(i))];

function nextDigits(token: string, word: string) {
  if (token === 'M' && word === 'fff') return '0123456789abcde';
  if (token !== 'D') return word.length === 4 ? '' : '0123456789abcdef'.slice(word ? 0 : 1);
  if (word === '0' || word.length === 3 || Number(word) > 25) return '';
  return word === '25' ? '012345' : '0123456789';
}

function wordCount(token: string, word: string) {
  if (token !== 'D') {
    // All completions of length zero through four minus the current width.
    return (16 ** (5 - word.length) - 1) / 15 - Number(token === 'M' && 'ffff'.startsWith(word));
  }
  if (word === '0') return 1;
  let count = 1;
  for (const scale of [10, 100]) {
    count += Math.max(0, Math.min(scale, 256 - Number(word) * scale));
  }
  return count;
}

function branchCount(pattern: string, word: string, limit: number) {
  const tail = word ? pattern.slice(1) : pattern;
  const suffix = /[HM]|D.*D/.test(tail) ? limit : tail.includes('D') ? 256 : 1;
  return Math.min(limit, suffix * (word ? wordCount(pattern[0], word) : 1));
}

type NumericRange = [number, number];

// A partially written field has one numeric interval per possible width.
// Only the current field can be partial; all later fields are unrestricted.
function fieldRanges(field: string, radix: number): NumericRange[] {
  if (!/[HD]$/.test(field)) {
    const n = parseInt(field, radix);
    return [[n, n]];
  }
  const digits = field.slice(0, -1);
  const max = radix === 16 ? 65535 : 255;
  if (!digits) return [[Number(radix === 16), max]];
  if (digits === '0') return [[0, 0]];
  const n = parseInt(digits, radix), ranges: NumericRange[] = [];
  for (let scale = 1; n * scale <= max; scale *= radix) {
    ranges.push([n * scale, Math.min(max, (n + 1) * scale - 1)]);
  }
  return ranges;
}

// Numeric and lexical order agree within a fixed width. Include the colon
// when comparing two hex words of different widths (e.g. 1: versus 10:).
function lastField(low: number, high: number, radix: number, separator = '') {
  let best = '';
  for (let power = radix; power <= 65536; power *= radix) {
    const n = Math.min(high, power - 1);
    if (n >= low) best = laterKey(best, n.toString(radix) + separator);
    if (n === high) break;
  }
  return best;
}

function dottedPair(field: string) {
  let best = '';
  for (const [low, high] of fieldRanges(field, 16)) {
    const first = lastField(low >> 8, high >> 8, 10);
    const base = Number(first) * 256;
    const second = lastField(Math.max(0, low - base), Math.min(255, high - base), 10);
    best = laterKey(best, `${first}.${second}`);
  }
  return best;
}

function mappedWord(first: string, second: string, separator: string) {
  let best = '';
  for (const [a, b] of fieldRanges(first, 10)) {
    // If the first byte varies the second spans 0..255, so the combined
    // word also occupies a contiguous interval, not a Cartesian search.
    for (const [c, d] of fieldRanges(second, 10)) {
      const word = lastField(a * 256 + c, b * 256 + d, 16, separator);
      best = laterKey(best, word === '0' ? '0000' : word);
    }
  }
  return best;
}

function lastMapped(pattern: string) {
  const fields = pattern.slice('::ffff:'.length).split('.');
  const decimal = fields.map(field => fieldRanges(field, 10)
    .reduce((best, [a, b]) => laterKey(best, lastField(a, b, 10)), '')).join('.');
  const hex = mappedWord(fields[0], fields[1], ':') + mappedWord(fields[2], fields[3], '');
  return '::ffff:' + laterKey(decimal, hex);
}

// At the first zero, ':' beats every spelling beginning with '0'. Skip
// the whole run to expose a nonzero word, but leave the longest suffix
// for trailing zeros: '0:' beats '00:' and a final '0000' beats '0'.
function lastCompression(words: string[]) {
  const first = words.indexOf('0');
  if (first < 0) return words.join(':');
  let end = first + 1;
  while (words[end] === '0') end++;
  if (end === words.length) end = first + 1;
  const suffix = words.slice(end);
  if (suffix.at(-1) === '0') suffix[suffix.length - 1] = '0000';
  return words.slice(0, first).join(':') + '::' + suffix.join(':');
}

// Greatest attainable private rank key for an entire canonical branch,
// including the singleton case used to subtract occupied identities.
function lastPrivate(pattern: string) {
  if (!pattern.includes(':')) return pattern;
  if (pattern.includes('.')) return lastMapped(pattern);
  const [head, tail] = pattern.split('::');
  const left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const words = [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
  // Lowercase, unpadded nonzero words are latest. A remaining 'f' also
  // beats the separator; only the mapped exclusion can reduce that digit.
  const hex = words.map(word => word.replace(/[HM]$/, marker => {
    const rest = 'f'.repeat(5 - word.length);
    return marker === 'M' && /^f*M$/.test(word) ? rest.slice(1) + 'e' : rest;
  }));
  const latest = lastCompression(hex);
  // A zero seventh word already offers '0:' or compression before '0.'.
  if (words[6] === '0') return latest;
  const pair = `${dottedPair(words[6])}.${dottedPair(words[7])}`;
  return laterKey(latest, lastCompression([...hex.slice(0, 6), pair]));
}

// Count only to the seat budget plus occupied identities. Descend along
// clipped prefixes only. Away from the two display boundaries every branch
// surviving lastPrivate has a witness, so at most limit witness paths are
// needed even when only a few private spellings can lose the tie.
function canonicalCount(lower: string, upper: string, limit: number, ruleFloor: string) {
  let count = 0, start = lower, floor = '';
  const outside = (prefix: string) => prefix >= upper || (prefix < start && !start.startsWith(prefix));
  function visit(prefix: string, pattern: string, word = ''): void {
    if (count >= limit || outside(prefix)) return;
    const token = pattern[0];
    if (token && !'DHM'.includes(token)) return visit(prefix + token, pattern.slice(1));
    const uncertain = floor !== '' && prefix <= floor;
    if (uncertain && lastPrivate(prefix + pattern) <= floor) return;
    if (!pattern) { count += Number(prefix > start); return; }
    if (!uncertain && prefix > start && !upper.startsWith(prefix)) {
      count += branchCount(pattern, word, limit - count);
      return;
    }
    if (word) visit(prefix, pattern.slice(1));
    for (const digit of nextDigits(token, word)) visit(prefix + digit, pattern, word + digit);
  }
  // A shared prefix through the first dot excludes every other family.
  const dot = lower.indexOf('.');
  const patterns = dot >= 0 && upper.startsWith(lower.slice(0, dot + 1))
    ? [lower.startsWith('::ffff:') ? mapped : dotted] : canonicalPatterns;
  for (const pattern of patterns) {
    start = pattern === dotted ? laterKey(lower, ruleFloor) : lower;
    floor = pattern === dotted ? '' : ruleFloor;
    if (start < upper) visit('', pattern);
    if (count >= limit) return limit;
  }
  return count;
}

function availableKeys(slots: (Item | undefined)[], arms: Arm[], seats: number, ruleFloor: string) {
  const used = new Set(arms.flatMap(arm => arm.selected));
  for (const row of slots) if (row) used.add(row.ip);
  const cache = new Map<string, number>();
  return (lower: string, upper: string, rulesOnly = false) => {
    const floor = rulesOnly ? ruleFloor : '';
    const pair = `${lower}|${upper}|${floor}`;
    const known = cache.get(pair);
    if (known !== undefined) return known;
    let taken = 0;
    for (const ip of used) if (ip > lower && ip < upper && (!floor || lastPrivate(ip) > floor)) taken++;
    const count = canonicalCount(lower, upper, seats + taken, floor) - taken;
    cache.set(pair, count);
    return count;
  };
}

type Interval = [string, string];
const laterKey = (a: string, b: string) => a > b ? a : b;

// All ranges are open. A spare integer score frees both display bounds;
// adjacent scores give the union of a suffix and a prefix, not a fixed tie.
function scoredRanges(lower: string, upper: string, before?: Item, after?: Item, cutoff?: RankedBound): Interval[] {
  const floor = after?.behavior ?? 0;
  const ceiling = Math.min(cutoff?.score ?? 100, before?.behavior ?? 100);
  if (ceiling < floor) return [];
  if (ceiling > floor + 1) return [[lower, '~']];
  let tie = lower;
  if (before?.behavior === ceiling) tie = laterKey(tie, before.ip);
  if (cutoff?.score === ceiling) tie = laterKey(tie, cutoff.key);
  return ceiling === floor ? [[tie, upper]] : [[tie, '~'], [lower, upper]];
}

function seatRanges(gap: Gap, t: number, lower = '', cutoff?: RankedBound): Interval[] {
  if (gap.start > t || gap.end < t) return [];
  const before = gap.start === t ? gap.previous : undefined;
  const after = gap.end === t ? gap.next : undefined;
  const upper = after?.ip ?? '~';
  if (t === tier.IOC) return [[laterKey(lower, before?.ip ?? ''), upper]];
  return scoredRanges(lower, upper, before, after, cutoff);
}

// Partition at known (therefore unavailable) identities. Count each free
// literal once even if it could occupy several gaps at different scores.
function outsideRoom(additions: Interval[][], rules: Interval[][], count: ReturnType<typeof availableKeys>) {
  const keys = [...new Set([...additions, ...rules].flat(2))].sort();
  const room = Array<number>(1 << additions.length).fill(0);
  for (let i = 1; i < keys.length; i++) {
    const low = keys[i - 1], high = keys[i];
    const mask = (ranges: Interval[][]) => ranges.reduce((m, row, j) =>
      row.some(([a, b]) => a <= low && high <= b) ? m | (1 << j) : m, 0);
    const added = mask(additions), ranked = mask(rules);
    if (!added && !ranked) continue;
    const all = added ? count(low, high) : 0;
    const losing = ranked ? count(low, high, true) : 0;
    for (let s = 0; s < room.length; s++) {
      if (added & ~s) room[s] += all;
      else if (ranked & ~s) room[s] += losing;
    }
  }
  return room;
}

// A displaced name may be indispensable in a tight interval even when
// unnamed rules suffice by count. Try each name once, or leave it rule-only.
function ruleDemands(gaps: Gap[], arms: Arm[], pools: Pools, omittedRules: number) {
  const displayed = new Set(pools.visibleRules.map(row => row.ip));
  const hidden = arms[3].displaced.filter(ip => !displayed.has(ip));
  const unnamed = arms[0].pool - new Set([...arms[0].selected, ...displayed]).size;
  const needed = Math.max(0, omittedRules - unnamed);
  let states: Demand[] = [{ counts: [0, 0, 0], masks: [] }];
  hidden.forEach((ip, i) => {
    const next = new Map<string, Demand>();
    const options = tiers.map(t => gapMask(gaps, gap => seatScore(ip, t, gap) >= 0));
    for (const state of states) {
      if (state.masks.length + hidden.length - i > needed) next.set(`${state.counts}:${state.masks}`, state);
      if (state.masks.length === omittedRules) continue;
      for (const t of tiers) {
        if (!options[t]) continue;
        const counts = [...state.counts];
        counts[t]++;
        const masks = [...state.masks, options[t]].sort();
        next.set(`${counts}:${masks}`, { counts, masks });
      }
    }
    states = [...next.values()];
  });
  return states.filter(state => state.masks.length >= needed);
}

// Hall's capacity test over at most 128 gap masks, not permutations of
// peers. Sum each demand into every set containing ALL its possible seats.
function confined(gaps: Gap[], demand: Demand) {
  const sums = Array<number>(1 << gaps.length).fill(0);
  for (const mask of demand.masks) sums[mask]++;
  for (let bit = 1; bit < sums.length; bit <<= 1) {
    for (let mask = 0; mask < sums.length; mask++) if (mask & bit) sums[mask] += sums[mask ^ bit];
  }
  return sums;
}

// A rule and an addition in the same tier can face different cutoffs.
// Pair each permitted set of rule tiers with all eight addition subsets;
// their union may use a given canonical identity only once.
function seatLimits(gaps: Gap[], floors: string[], layout: Layout, available: ReturnType<typeof availableKeys>) {
  const additions = gaps.map(gap => tiers.map(t => seatRanges(gap, t, floors[t], layout.limits[t])));
  const rules = gaps.map(gap => tiers.map(t => seatRanges(gap, t)));
  function cuts(allowed: number[]) {
    const ranked = rules.map(row => allowed.flatMap(t => row[t]));
    const choices = [];
    for (let mask = 0; mask < 8; mask++) {
      const included = tiers.filter(t => mask & (1 << t));
      const ranges = additions.map(row => included.flatMap(t => row[t]));
      choices.push({ included, room: outsideRoom(ranges, ranked, available) });
    }
    return choices;
  }
  return {
    additions: cuts([]), all: cuts(tiers),
    withoutBoth: cuts([tier.IOC, tier.BEHAVIOR]), withoutSolo: cuts([tier.BOTH, tier.IOC]),
    withoutHits: cuts([tier.BEHAVIOR]),
  };
}

// Count the demand that cannot fit outside each subset of gaps. For the
// rule cuts a negative value denotes spare keys for anonymous rules.
function pressures(gaps: Gap[], state: Demand, limits: ReturnType<typeof seatLimits>) {
  const named = confined(gaps, state);
  function bound(cuts: typeof limits.all) {
    const result = named.map(() => -Infinity);
    for (const { included, room } of cuts) {
      const n = included.reduce((sum, t) => sum + state.counts[t], 0);
      room.forEach((available, i) => { result[i] = Math.max(result[i], n - available); });
    }
    return result;
  }
  return {
    named, additions: bound(limits.additions), all: bound(limits.all),
    both: bound(limits.withoutBoth), solo: bound(limits.withoutSolo), hits: bound(limits.withoutHits),
  };
}

function ruleCost(capacity: number[], demand: ReturnType<typeof pressures>, rules: number[], counts: number[], spare: number, unseen: number) {
  const all = capacity.length - 1;
  const free = capacity[all] - demand.named[all] - demand.additions[all] - rules[all];
  let both = 0, solo = 0, hits = 0;
  for (let mask = 0; mask <= all; mask++) {
    const left = capacity[mask] - demand.named[mask] - rules[mask];
    if (left < demand.additions[mask] || left < free + demand.all[mask]) return Infinity;
    // Any deficit when a rule tier is forbidden outside this mask must
    // be paid by rules of that tier (possibly in several shared gaps).
    both = Math.max(both, free + demand.both[mask] - left);
    solo = Math.max(solo, free + demand.solo[mask] - left);
    hits = Math.max(hits, free + demand.hits[mask] - left);
  }
  // A rule confined to BOTH or IOC needs a real in-window row even if
  // enough observations remain to support a behavior-only profile.
  if (hits + counts[tier.BOTH] + counts[tier.IOC] > spare) return Infinity;
  both += counts[tier.BOTH];
  solo += counts[tier.BEHAVIOR];
  // BOTH uses a window observation AND a behavior profile. Include any
  // hidden selected rule overlaps when charging the remaining window.
  return both + Math.max(solo, unseen - spare);
}

function checkTierGaps(facts: Summary, slots: (Item | undefined)[], pools: Pools, spare: number, eligible: Eligibility) {
  const gaps = omittedGaps(facts.selected, slots);
  const capacity = Array.from({ length: 1 << gaps.length }, (_, mask) =>
    gaps.reduce((sum, gap, i) => sum + ((mask & (1 << i)) ? gap.size : 0), 0));
  const seats = capacity[capacity.length - 1];
  const available = availableKeys(slots, facts.arms, seats, eligible.ruleFloor);
  const omittedGains = pools.unseen - facts.arms[3].gained.filter(ip => pools.pending.includes(ip)).length;
  const omittedRules = seats - omittedGains;
  const rules = ruleDemands(gaps, facts.arms, pools, omittedRules)
    .map(state => ({ counts: state.counts, sums: confined(gaps, state) }));
  let minimum = Infinity;
  for (const layout of behaviorPlacements(gaps, facts.arms, pools)) {
    const limits = seatLimits(gaps, eligible.floors, layout, available);
    for (const state of additionDemands(gaps, facts.arms, pools, layout, eligible)) {
      const added = pressures(gaps, state, limits);
      for (const { counts, sums } of rules) {
        minimum = Math.min(minimum, ruleCost(capacity, added, sums, counts, spare, pools.unseenRules));
        if (minimum === 0) return minimum;
      }
    }
  }
  check(Number.isFinite(minimum));
  return minimum;
}

function checkArms(arms: Arm[], items: Item[], pools: Pools) {
  const [rules, behavior, ioc, combined] = arms;
  const { visibleRules, extra, pending, unseen, forced } = pools;
  // If all additions have the same evidence tier, the corresponding arm
  // and COMBINED use identical reservation and ranking criteria.
  if (behavior.pool === rules.pool) {
    check(combined.selected.every((ip, i) => ip === ioc.selected[i]));
  } else if (ioc.pool === rules.pool || (behavior.pool === combined.pool && ioc.pool === combined.pool)) {
    check(combined.selected.every((ip, i) => ip === behavior.selected[i]));
  }
  const rankings = arms.map(arm => {
    const retained = arm.selected.filter(ip => rules.selected.includes(ip));
    check(retained.every((ip, i) => ip === rules.selected[i]));
    const eligible = additionsFor(arm, extra);
    const additions = new Set([...arm.gained, ...eligible.map(row => row.ip)]);
    for (const [ip, priority] of forced) {
      if (arm === behavior || arm === ioc) {
        if (priority === 'BOTH' || priority === arm.name) additions.add(ip);
        else check(!additions.has(ip));
      }
    }
    // When every unseen addition belongs to this arm (always true for
    // COMBINED), gains from other arms are also known eligible peers.
    if (arm.pool - rules.pool - eligible.length === unseen) pending.forEach(ip => additions.add(ip));
    const reserved = checkReservations(arm, rules, eligible, additions);
    if (arm === combined) {
      check(items.every(row => reserved.includes(row.ip) === (row.reason === 'DISCOVERY_RESERVED')));
    }
    reserved.forEach(ip => additions.delete(ip));
    const ranked = arm.selected.slice(reserved.length);
    return { ranked, additions };
  });
  const cutoffs = checkRanked(rules.selected, visibleRules, rankings);
  // Every anonymous rule lost in every arm, including RULE itself. The
  // reserved additions were removed before those comparisons took place.
  const ruleFloor = cutoffs.reduce(laterKey, '');
  const [, behaviorKey, iocKey, combinedKey] = cutoffs;
  // IOC orders reservations by literal too. An anonymous addition must
  // lose to the applicable cutoffs in every lane it joins.
  const hits = laterKey(iocKey, ioc.gained.at(-1) ?? '');
  const floors = [laterKey(hits, behaviorKey), hits, behaviorKey].map(key => laterKey(key, combinedKey));

  // An optional lane membership adds one zero-ranked loser to its
  // cutoff. These constraints combine by maximum, so test each name
  // once per lane, not each layout. Reuse the private-spelling solver.
  function possibleLosers(index: number) {
    const arm = arms[index], ranking = rankings[index];
    return new Set(pending.filter(ip => {
      if (forced.has(ip) || arm.gained.includes(ip)) return false;
      if (arm === ioc && ip < (ioc.gained.at(-1) ?? '')) return false;
      if (ranking.additions.has(ip) || !ranking.ranked.length) return true;
      const trial = rankings.slice();
      trial[index] = { ranked: ranking.ranked, additions: new Set([...ranking.additions, ip]) };
      try {
        checkRanked(rules.selected, visibleRules, trial);
        return true;
      } catch (error) {
        if (error instanceof ApiError && error.code === 'REVIEW_INVALID') return false;
        throw error;
      }
    }));
  }
  return { behavior: possibleLosers(1), ioc: possibleLosers(2), floors, ruleFloor };
}

function domainCapacity(hits: Item[]) {
  // IPs cannot be shared. Different peers can reuse all the same labels,
  // but a mixed hit needs at least one of each kind and its full total.
  let ips = 0, domains = 0, certs = 0, largest = 0;
  for (const row of hits) {
    const ip = Number(row.kinds.includes('IP'));
    const labels = row.distinct - ip;
    const domain = row.kinds.includes('DOMAIN'), cert = row.kinds.includes('CERT_SHA256');
    ips += ip;
    largest = Math.max(largest, labels);
    if (domain) domains = Math.max(domains, cert ? 1 : labels);
    if (cert) certs = Math.max(certs, domain ? 1 : labels);
  }
  check(ips + Math.max(largest, domains + certs) <= 2048);
  return 2048 - ips - certs;
}

function profileTicks({ snapshot, reviewedAt }: Summary, measured: number) {
  if (!measured || snapshot.state !== 'READY') return 8;
  // Each measured peer needs eight distinct outbound datetime ticks.
  // Subtract whole milliseconds first, then restore the microsecond tails.
  const start = instant(snapshot.approved), end = instant(reviewedAt);
  const ms = Date.parse(end.slice(0, 23) + 'Z') - Date.parse(start.slice(0, 23) + 'Z');
  const ticks = Math.min(8, 1 + Math.min(ms, 2) * 1000 + Number(end.slice(23, 26)) - Number(start.slice(23, 26)));
  check(snapshot.outside >= measured * (8 - ticks));
  return ticks;
}

type ProfileBudget = {
  profiles: number; separate: number; dualExtra: number | null;
  measured: number; measuredExtra: number;
};

function requiresCohort(warnings: string[]) {
  // A clock or timestamp warning comes from a profile. If its service
  // were too small to qualify, that warning would also be present.
  return warnings.includes('INSUFFICIENT_FEATURE_COHORT') ||
    (!warnings.includes('INSUFFICIENT_SERVICE_COHORT') &&
      (warnings.includes('CAPTURE_CLOCK_UNOBSERVED') || warnings.includes('INSUFFICIENT_DISTINCT_TIMESTAMPS')));
}

function measuredProfiles(cohort: number, timed: number, aggregate: boolean, deficient: boolean, gap: boolean) {
  // Measurements precede scoring. A complete baseline needs eight measured
  // peers even if a quality veto or the scores leave no timing winner.
  if (!deficient && (!aggregate || !gap)) return cohort;
  return timed || (cohort && !gap) ? Math.max(8, timed) : 0;
}

function profileBudgets(warnings: string[], cohort: number, timed: number): [ProfileBudget, ProfileBudget?] {
  const aggregate = warnings.includes('AGGREGATED_FLOW_TIMING_UNAVAILABLE');
  const deficient = warnings.includes('INSUFFICIENT_DISTINCT_TIMESTAMPS');
  const separate = Number(warnings.includes('INSUFFICIENT_SERVICE_COHORT'));
  const featureGap = warnings.includes('INSUFFICIENT_FEATURE_COHORT');
  const measured = measuredProfiles(cohort, timed, aggregate, deficient, featureGap);
  const packets = measured + Number(deficient);
  // Without a short service every aggregate reaches baseline selection,
  // where it necessarily lacks recurrence, even if no aggregate wins.
  if (aggregate && !separate) {
    check(featureGap);
    // Sample type partitions the services. Even a timestamp-deficient
    // packet requires a full packet cohort distinct from the aggregates.
    const qualified = 8 + (packets ? Math.max(8, packets) : 0);
    const dualExtra = packets ? Number(measured > 0 && deficient) : null;
    return [{ profiles: Math.max(cohort, qualified), separate, dualExtra, measured, measuredExtra: 0 }];
  }
  if (aggregate && separate && featureGap && !deficient && timed) {
    // Either an aggregate cohort qualifies alongside the measured packets
    // and a small service, or every winner must be a measured packet. Put
    // the lower reference count first for the shared window check.
    return [
      { profiles: Math.max(cohort, measured + 8) + separate, separate, dualExtra: separate, measured, measuredExtra: 0 },
      { profiles: cohort + separate, separate, dualExtra: null, measured: cohort, measuredExtra: 0 },
    ];
  }
  // A short service can itself supply either profile warning, but not a
  // measured reference. Its rows can still carry labels for that peer.
  const profiles = Math.max(
    cohort + separate,
    packets + Number(aggregate),
    Number(warnings.includes('CAPTURE_CLOCK_UNOBSERVED')),
  );
  const measuredExtra = !aggregate && !deficient ? separate : 0;
  return [{ profiles, separate, dualExtra: null, measured, measuredExtra }];
}

// Count one name or incoming certificate per row, but let an IP share it.
const directLabels = (row: Item) => row.distinct - Number(row.kinds.includes('IP'));

// Index each state by distinct references used, then nonwinning profiles
// spent. A winning stream may be its own reference. An optional peer's
// reference instead costs one additional qualifying profile.
function coverPeer(costs: number[][], labels: number, base: number, ticks: number, references: number, extraCredit: number) {
  const next = costs.map(row => row.map(() => Infinity));
  costs.forEach((row, used) => row.forEach((cost, paid) => {
    if (!Number.isFinite(cost)) return;
    function assign(ref: number) {
      const target = next[used + ref];
      let residual = labels - (ref ? ticks : base);
      for (let slots = paid + (base ? 0 : ref); slots < target.length; slots++) {
        target[slots] = Math.min(target[slots], cost + Math.max(0, residual));
        if (residual <= 0) break;
        residual -= extraCredit;
      }
    }
    assign(0);
    if (used < references) assign(1);
  }));
  return next;
}

function profileDemands(items: Item[], peers: number, required: number, common: number) {
  const availableDomains = domainCapacity(items);
  let certificates = 0, unlabeled = peers - required, hidden = required;
  const fixed: number[] = [], flexible: number[] = [], optional: number[] = [];
  for (const row of items) {
    const labels = directLabels(row);
    // A mixed hit needs at least one certificate. Every label that cannot
    // fit in the remaining domain keys also needs a separate inbound row.
    const inbound = row.kinds.includes('CERT_SHA256')
      ? row.kinds.includes('DOMAIN') ? Math.max(1, labels - availableDomains) : labels
      : 0;
    certificates += inbound;
    if (row.behavior !== null) {
      hidden--;
      (row.timing ? fixed : flexible).push(labels - inbound);
    } else if (labels) {
      unlabeled--;
      optional.push(labels - inbound);
    }
  }
  // Even a peer covered by a common row remains eligible as a reference.
  for (let i = 0; i < unlabeled; i++) optional.push(Number(i >= common));
  for (let i = 0; i < hidden; i++) flexible.push(0);
  return { fixed, flexible, optional, certificates };
}

type ProfileDemands = ReturnType<typeof profileDemands>;

// At most 9 x 9 x 2 remaining counts. Each peer may fill one place in
// each service. One deficient or small profile can repeat a measured peer.
function dualCost(costs: number[][][], demand: number, ticks: number, timed: boolean, winner: boolean, small: boolean) {
  const next = costs.map(rows => rows.map(row => row.map(() => Infinity)));
  costs.forEach((rows, packets) => rows.forEach((row, aggregates) => row.forEach((cost, extras) => {
    if (!Number.isFinite(cost)) return;
    for (let p = 0; p <= Math.min(packets, Number(!timed)); p++) {
      for (let a = 0; a <= Math.min(aggregates, 1); a++) {
        for (let e = 0; e <= extras; e++) {
          const credit = (Number(timed) + p) * ticks + (a + e) * 8;
          // A small service may carry labels, but unlike a deficient stream
          // in a qualifying service, it cannot supply a winning profile.
          const covered = timed || p || a || (e && !small);
          const residual = Math.max(winner && !covered ? 8 : 0, demand - credit);
          const target = next[packets - p][aggregates - a];
          target[extras - e] = Math.min(target[extras - e], cost + residual);
        }
      }
    }
  })));
  return next;
}

function dualRows({ fixed, flexible, optional }: ProfileDemands, ticks: number, extra: number, small: boolean) {
  const packets = Math.max(8, fixed.length);
  const pending = packets - fixed.length;
  let costs = Array.from({ length: pending + 1 }, () =>
    Array.from({ length: 9 }, () => Array<number>(extra + 1).fill(Infinity)));
  costs[pending][8][extra] = (packets + 8 + extra) * 8;
  for (const labels of fixed) costs = dualCost(costs, labels, ticks, true, true, small);
  for (const labels of flexible) costs = dualCost(costs, labels, ticks, false, true, small);
  for (const labels of optional) costs = dualCost(costs, labels, ticks, false, false, small);
  return costs[0][0][0];
}

function uncoveredRows(demands: ProfileDemands, required: number, cohort: number, ticks: number,
  { profiles, separate, dualExtra, measured, measuredExtra }: ProfileBudget) {
  const { optional, certificates } = demands;
  const allFixed = ticks === 8 || (measured === cohort && cohort === profiles - separate);
  const fixed = allFixed ? demands.fixed.concat(demands.flexible) : demands.fixed;
  const flexible = allFixed ? [] : demands.flexible;
  const references = (allFixed ? cohort : measured) - fixed.length;
  const spare = profiles - required;
  const extraCredit = measuredExtra ? ticks : 8;
  // A separate profile may cover labels on any peer, but cannot buy an
  // optional peer a reference in the required cohort at this floor.
  const qualifying = spare - separate;
  let costs = Array.from({ length: references + 1 }, () => Array<number>(spare + 1).fill(Infinity));
  costs[0][0] = 0;
  for (const labels of fixed) costs = coverPeer(costs, labels, ticks, ticks, 0, extraCredit);
  for (const labels of optional) costs = coverPeer(costs, labels, 0, ticks, Math.min(references, qualifying), extraCredit);
  for (const labels of flexible) costs = coverPeer(costs, labels, 8, ticks, references, extraCredit);
  // These are bounds on the same rows. The caller already charges the profiles.
  const dual = dualExtra === null ? 0 : dualRows(demands, ticks, dualExtra, Boolean(separate)) - profiles * 8;
  return certificates + Math.max(dual, Math.min(...costs[references]));
}

function minimumProfileRows(facts: Summary, demands: ProfileDemands, behavior: number, cohort: number) {
  const [base, packetOnly] = profileBudgets(facts.warnings, cohort, demands.fixed.length);
  const ticks = profileTicks(facts, base.measured + base.measuredExtra);
  // A short stream can itself present a certificate, even with no outbound rows.
  const short = Number(facts.warnings.includes('INSUFFICIENT_STREAM_SAMPLES'));
  function rows(budget: ProfileBudget) {
    const remaining = uncoveredRows(demands, behavior, cohort, ticks, budget);
    return budget.profiles * 8 + Math.max(remaining, short);
  }
  // Never pair one population's outside requirement with another's row cost.
  const minimum = rows(base);
  if (!packetOnly || facts.snapshot.outside < packetOnly.measured * (8 - ticks)) return minimum;
  return Math.min(minimum, rows(packetOnly));
}

function checkCoverage(facts: Summary, items: Item[], pools: Pools, slots: (Item | undefined)[], eligible: Eligibility) {
  const { observed, snapshot, excluded, arms, warnings } = facts;
  const inWindow = items.filter(row => row.kinds.length)
    .reduce((total, row) => total + Math.max(1, directLabels(row)), pools.unseenIOC);
  check(inWindow + snapshot.outside <= observed);
  // Unseen rule overlaps need behavior if no matching row is available.
  const spare = snapshot.state === 'READY' ? observed - snapshot.outside - inWindow : 0;
  const mandatory = pools.unseenBehavior + checkTierGaps(facts, slots, pools, spare, eligible);
  const behavior = items.filter(row => row.behavior !== null).length + mandatory;
  const cohort = behavior || requiresCohort(warnings) ? Math.max(8, behavior) : 0;
  const peers = Math.max(arms[3].pool, cohort, Number(observed > 0));
  check(excluded + peers <= 256);
  const common = Number(warnings.includes('COMMON_SERVICES_EXCLUDED'));
  const demands = profileDemands(items, peers, behavior, common);
  check(common + minimumProfileRows(facts, demands, behavior, cohort) <= observed);
}

function checkEvidence(facts: Summary, pages: [number, Item[]][]) {
  if (facts.warnings.includes('TRUSTED_PEERS_EXCLUDED')) check(facts.excluded > 0);
  if (facts.warnings.includes('SUPPRESSED_CONTROL_OR_RETRY_ROWS')) {
    // A dropped row can belong to a retained peer or explain an exclusion.
    check(facts.observed + facts.excluded > 0 && facts.observed < 8192);
  }
  const slots = Array<Item | undefined>(facts.total).fill(undefined);
  for (const [page, rows] of pages) rows.forEach((row, i) => { slots[(page - 1) * 20 + i] = row; });
  const items = slots.filter(row => row !== undefined);
  if (facts.warnings.includes('SOURCE_PARTIAL') || facts.warnings.includes('CAPTURE_CLOCK_UNCERTAINTY')) {
    check(items.every(row => !row.timing));
  }
  if (facts.warnings.includes('PCAP_ORIGINAL_UNAVAILABLE')) {
    check(items.every(row => row.kinds.every(kind => kind === 'IP')));
  }
  checkDisplayOrder(items);
  const pools = checkPools(facts, items, pages.some(([page]) => page === 1));
  const eligible = checkArms(facts.arms, items, pools);
  checkCoverage(facts, items, pools, slots, eligible);
}

// Compare only the validated, fixed-key projection. Keep one summary and at
// most 13 page receipts (256 peers) for this mounted job and owner, not raw JSON.
export function reviewHistory() {
  let summary: string | undefined;
  const pages = new Map<number, string>();
  return ({ page, items, ...facts }: DiscoveryPage) => {
    const header = JSON.stringify(facts);
    const rows = JSON.stringify(items);
    check(summary === undefined || summary === header);
    if (pages.has(page)) {
      check(pages.get(page) === rows);
      return;
    }
    // Stage in page order, keeping gaps unknown. Commit only after checking
    // the combined evidence, so a rejected page never occupies its slot.
    const staged = new Map(pages).set(page, rows);
    checkEvidence(facts, [...staged].map(([index, receipt]) => [index, JSON.parse(receipt) as Item[]]));
    summary = header;
    pages.set(page, rows);
  };
}

// api.boundedRequest uses a larger, fixed byte limit. Reuse the account and
// streaming boundaries here with the manual review limit, without a body clone.
export async function requestDiscoveryQueue(jobId: string, method: 'GET' | 'POST', page = 1, signal?: AbortSignal) {
  checkJob(jobId);
  check(count(page, 13) > 0 && (method === 'GET' || (method === 'POST' && page === 1)));
  const authority = captureAuthentication();
  check(!signal?.aborted && hasAuthentication(authority) && hasRole('ANALYST'));
  const path = `/api/v1/analysis-jobs/${encodeURIComponent(jobId)}/discovery-queue`;
  let response: Response;
  try {
    response = await fetch(method === 'GET' ? `${path}?page=${page}` : path, {
      method, signal, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      headers: authenticationHeaders(authority, { accept: 'application/json' }),
    });
  } catch {
    throw new ApiError('Review request failed.', 0, 'REVIEW_UNAVAILABLE');
  }
  invalidateAuthentication(response.status, authority, signal);
  if (response.status !== 200 || !currentAuthentication(authority, signal)) {
    // Status alone is authoritative here. Never hydrate or reflect an error body.
    void response.body?.cancel().catch(() => {});
    if (response.ok) invalid();
    throw new ApiError('Review request failed.', response.status);
  }
  const body = await readBoundedJSON(response, 65536).catch(invalid);
  check(currentAuthentication(authority, signal));
  return parseDiscoveryQueue(body, jobId, page);
}
