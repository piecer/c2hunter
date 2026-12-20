import type { QueryClient, QueryFunctionContext, QueryKey } from '@tanstack/react-query';
import type { Job } from './analysis';
import type { Candidate } from './candidate';

// The cache emits one fetch for a whole retry cycle. The query function runs
// once per attempt, including after a pause. Notify only mounted observers of
// this client, without changing cache keys, response objects or abort behavior.
type AttemptListener = (key: QueryKey) => void;
const attempts = new WeakMap<QueryClient, Set<AttemptListener>>();

export function onCandidateAttempt(client: QueryClient, listen: AttemptListener) {
  const listeners = attempts.get(client) ?? new Set<AttemptListener>();
  attempts.set(client, listeners);
  listeners.add(listen);
  return () => { listeners.delete(listen); };
}

export function candidateQuery<T>(read: (context: QueryFunctionContext) => Promise<T>) {
  return (context: QueryFunctionContext) => {
    attempts.get(context.client)?.forEach(listen => listen(context.queryKey));
    return read(context);
  };
}

// A projection can rule out a class of answers. A validated peer guide can
// require an exact IP fact, never its flow's recommendations or label.
export type PublicationAnswer = { known: boolean; identity: string; retained?: boolean };
type Requirement = Partial<PublicationAnswer>;
export type Revoke = (requirement?: Requirement, revision?: number, lostMember?: boolean) => void;
export type Observation = { revision: number; required?: Requirement; confirmed?: boolean };

// Intersect constraints on the *older* read, including while its response is
// held. Keep the most specific one; conflicting constraints retire the read
// permanently, even if a later response would bring the same fact back (ABA).
export function constrain(read: Observation, next: Requirement) {
  const prior = read.required;
  for (const key of ['known', 'identity', 'retained'] as const) {
    if (prior?.[key] !== undefined && next[key] !== undefined && prior[key] !== next[key]) return false;
  }
  read.required = {
    known: next.known ?? prior?.known, identity: next.identity ?? prior?.identity, retained: next.retained ?? prior?.retained,
  };
  return true;
}

// Current list length alone is not the original selection. A detail can
// cover the entire selection only for a verified one-winner job.
export function selectionSize(job?: Job) {
  const selection = job?.candidate_selection;
  if (!job || !selection || !['COMPLETED', 'PARTIALLY_COMPLETED'].includes(job.status)) return;
  const policy = job.analysis;
  const minimum = policy?.minimum_candidate_score;
  if (!policy || (policy.module !== undefined && policy.module !== 'c2') ||
      (policy.c2_policy_version !== undefined && policy.c2_policy_version !== 'legacy' && policy.c2_policy_version !== 'service-v1') ||
      typeof minimum !== 'number' || !Number.isInteger(minimum) || minimum < 0 || minimum > 100) return;
  const { limit, eligible_count: eligible, selected_count: selected, omitted_count: omitted, truncated } = selection;
  if (!Number.isSafeInteger(limit) || limit <= 0 || limit !== policy.max_candidates ||
      !Number.isSafeInteger(eligible) || selected !== Math.min(eligible, limit) || selected <= 0 ||
      omitted !== eligible - selected || truncated !== (omitted > 0) || job.candidate_count !== selected) return;
  return selected;
}

function verifiedMember(row: Publication, jobId: string, stamp?: bigint) {
  return row.job_id === jobId && typeof row.id === 'string' && !!row.id && !!row.candidate_ip &&
    (row.excluded === undefined || typeof row.excluded === 'boolean') &&
    (row.updated_at === undefined || stamp !== undefined) &&
    Number.isInteger(row.score) && row.score >= 0 && row.score <= 100 &&
    (row.candidate_kind === 'C2' || row.candidate_kind === 'COMMUNICATION_STATUS');
}

// One contradiction rules out a known selection. The converse requires a
// complete set of verifiable members: an edited service C2 score with no
// baseline is neither a contradiction nor evidence of a return.
function selectionEvidence(row: Publication, minimum: unknown, bindC2: boolean, savedScore?: number) {
  const operational = row.candidate_kind === 'COMMUNICATION_STATUS';
  const originalScore = operational ? 0 : savedScore;
  const bound = operational || bindC2;
  const belowMinimum = row.candidate_kind === 'C2' && typeof minimum === 'number' && row.score < minimum;
  const mismatch = belowMinimum || (bound && originalScore !== undefined && row.score !== originalScore);
  return { operational, belowMinimum, mismatch, needsScore: bound && originalScore === undefined };
}

export type Publication = Candidate & { excluded?: boolean; updated_at?: string };
type Projection = { queue: boolean; rows: Publication[]; complete: boolean };
type Policy = { jobId: string; service: boolean; checkScores: boolean; minimum: unknown; selected?: number };
type Fact = {
  member: string; score: number; excluded: boolean; belowMinimum: boolean; stamp?: bigint;
  revision: number; confirmedAt: number;
};

// Compare unscoped IPv6 literals only. Never rewrite a row, displayed IP or request.
export function peerKey(ip: string) {
  if (ip.length <= 45 && ip.includes(':') && /^[a-fA-F0-9:.]+$/.test(ip)) {
    try { return new URL(`http://[${ip}]/`).hostname.slice(1, -1); } catch { /* Keep opaque legacy text distinct. */ }
  }
  return ip;
}

// Date.parse alone collapses distinct producer instants to milliseconds.
export function instant(value?: string) {
  if (typeof value !== 'string') return;
  const parts = value.match(/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:[.,](\d{1,9}))?(Z|[+-]\d\d:\d\d)$/);
  if (!parts) return;
  const millis = Date.parse(parts[1] + parts[3]);
  if (Number.isFinite(millis)) return BigInt(millis) * 1_000_000n + BigInt((parts[2] ?? '').padEnd(9, '0'));
}

function compareFact(latest: Fact | undefined, next: Fact) {
  if (!latest) return 'first';
  // Request order breaks ties between competing values, not between two
  // observations of the same fact. A preview may finish ahead of a full
  // queue with an identical row or a timestamp-only update. Count that row
  // in the queue's own snapshot without rolling back the preview's stamp.
  const same = latest.member === next.member && latest.excluded === next.excluded && latest.score === next.score;
  if (same) return next.stamp !== undefined && (latest.stamp === undefined || next.stamp > latest.stamp) ? 'touch' : 'same';
  // For the same candidate, a pristine row precedes every stamped edit.
  // The earlier request can sample later, including across the first edit.
  if (latest.member === next.member && latest.stamp !== next.stamp) {
    if (next.stamp === undefined) return 'stale';
    if (latest.stamp === undefined) return 'change';
  }
  if (latest.stamp !== undefined && next.stamp !== undefined && latest.stamp !== next.stamp) {
    return next.stamp < latest.stamp ? 'stale' : 'change';
  }
  return latest.revision > next.revision ? 'stale' : 'change';
}

// One mounted job, not one history per flow. A full read can await original
// scores; a partial read can contradict it but cannot complete it by union.
export class PublicationLedger {
  readonly listeners = new Map<Revoke, string>();
  private readonly facts = new Map<string, Fact>();
  private readonly originals = new Map<string, number>();
  private pending?: { revision: number; missing: Set<string> };
  sequence = 0;

  constructor(readonly jobId?: string) {}

  reset() {
    this.facts.clear();
    this.originals.clear();
    this.pending = undefined;
  }

  bind(peer: string, score: number) {
    if (this.originals.has(peer)) return;
    this.originals.set(peer, score);
    const fact = this.facts.get(peer);
    if (!fact) return;
    // Date evidence by the successful read, not delivery of a held guide.
    if (fact.score !== score) {
      this.pending = undefined;
      this.listeners.forEach((_, revoke) => revoke({ known: false }, fact.confirmedAt));
    } else if (this.pending?.missing.delete(peer) && !this.pending.missing.size) {
      const { revision } = this.pending;
      this.pending = undefined;
      this.listeners.forEach((_, revoke) => revoke({ known: true }, revision));
    }
  }

  observe(projection: Projection, prior: Set<string> | undefined, policy: Policy,
    revision: number, request: boolean, seed: boolean) {
    const { jobId, service, checkScores, minimum, selected } = policy;
    const present = new Set<string>(), changed = new Set<string>(), missing = new Set<string>();
    const membership = new Map<string, boolean>(), directMismatch = new Set<string>();
    let jobChanged = false, lostMember = false, mismatch = false, edited = false;
    let exhaustive = projection.complete;
    let consistent = selected === projection.rows.length;
    for (const row of projection.rows) {
      if (typeof row.candidate_ip !== 'string') { exhaustive = false; continue; }
      const peer = peerKey(row.candidate_ip);
      const latest = this.facts.get(peer);
      const member = JSON.stringify([row.id, row.candidate_kind]);
      const stamp = instant(row.updated_at);
      const verified = verifiedMember(row, jobId, stamp);
      if (!verified) exhaustive = false;
      // A pristine sample is historical evidence even if an edit overtook
      // it. Bind it to the same winner before comparing mutable facts. As
      // with a winner guide, only an independent observation of the edit
      // can date a contradiction; delivery of the original cannot.
      if (verified && checkScores && row.candidate_kind === 'C2' && row.updated_at === undefined &&
          (!latest || latest.member === member)) this.bind(peer, row.score);
      const evidence = selectionEvidence(row, minimum, checkScores, this.originals.get(peer));
      const next: Fact = {
        member, score: row.score, excluded: row.excluded === true,
        belowMinimum: evidence.belowMinimum, revision, confirmedAt: revision, stamp,
      };
      present.add(peer);
      const change = compareFact(latest, next);
      // A superseded value cannot validate the selection. It does not erase
      // evidence of another peer's absence from this unfiltered page.
      if (change === 'stale') { consistent = false; continue; }
      if (verified) membership.set(peer, !next.excluded);
      if (next.excluded || evidence.mismatch || (latest && (latest.member !== next.member || latest.excluded))) consistent = false;
      if (evidence.needsScore) missing.add(peer);

      // A successful attempt can reconfirm the same value. A cached detail
      // replay cannot. Never move edit order forward on identical delivery.
      if (next.stamp !== undefined && (change !== 'same' || projection.queue || request)) edited = true;
      if (evidence.mismatch) mismatch = true;
      if (change === 'same') {
        if (latest && request) latest.confirmedAt = Math.max(latest.confirmedAt, revision);
        continue;
      }
      if (change === 'touch' && latest) next.confirmedAt = Math.max(latest.confirmedAt, revision);
      this.facts.set(peer, next);
      // A timestamp alone is not a new score or a new member. Keep the
      // complete proof and its original date even across another peer's touch.
      if (change === 'touch') continue;
      if (!latest) {
        // Learning the first row is not an edit. Directly observed score
        // contradictions still fence a matching peer even at cold mount.
        if (evidence.mismatch) directMismatch.add(peer);
        continue;
      }
      this.pending = undefined;
      if ((checkScores && (latest.member !== next.member || (!evidence.operational && latest.score !== row.score))) ||
          latest.belowMinimum !== next.belowMinimum) jobChanged = true;
      changed.add(peer);
    }
    if (projection.queue) {
      // Losing a previously displayed row has no stamp. Preserve the fence
      // on pending reads, but do not infer deletion versus exclusion.
      for (const peer of prior ?? []) {
        const previous = this.facts.get(peer);
        if (!present.has(peer) && previous && !previous.excluded) {
          lostMember = true;
          changed.add(peer);
        }
      }
    }
    if (lostMember) this.pending = undefined;
    exhaustive &&= present.size === projection.rows.length;
    const complete = exhaustive && consistent && edited && this.facts.size === selected;
    if (complete && (!this.pending || revision >= this.pending.revision)) {
      this.pending = missing.size ? { revision, missing } : undefined;
    }
    if (!seed) this.listeners.forEach((peer, revoke) => {
      if (jobChanged || changed.has(peer)) { revoke(); return; }
      if (lostMember) revoke(service && !mismatch ? { known: true } : undefined, undefined, true);
      else if (directMismatch.has(peer)) revoke({ known: false });
      else if (mismatch) revoke({ known: false }, revision);
      else if (complete && !missing.size) revoke({ known: true }, revision);
      // Retention and original selection are independent. A complete visible
      // queue can disprove RETAINED even when it has fewer rows than selected.
      // Neither an incomplete page nor a preview can disprove an absent peer.
      const retained = projection.queue && exhaustive && !present.has(peer) ? false : membership.get(peer);
      if (retained !== undefined) revoke({ retained }, revision);
    });
    return present;
  }
}
