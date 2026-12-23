import { useCallback, useLayoutEffect, useMemo, useReducer, useRef, useState } from 'react';
import { type Query, type QueryClient, type QueryKey, useQueryClient } from '@tanstack/react-query';
import type { Job } from './analysis';
import { captureAuthentication } from './authentication';
import type { Candidate } from './candidate';
import { items, type Page } from './listData';
import {
  constrain, instant, type Observation, onCandidateAttempt, peerKey, type Publication,
  type PublicationAnswer, PublicationLedger, type Revoke, selectionSize,
} from './publicationObservations';

type ReviewScope = { protocol: string; direction: string; service_port?: number | null };
export type FlowLabel = {
  id: string; job_id?: string; flow_id?: string; verdict: 'C2' | 'BENIGN' | 'UNKNOWN';
  confidence: 'CONFIRMED' | 'HIGH' | 'MEDIUM'; note: string; created_at: string;
  created_by?: string; review_source?: string; dataset_id?: string;
  flow_snapshot?: ReviewScope & { timestamp: string; sensor_id?: string; payload_hash?: string };
  development_sample?: {
    schema: string; approval: string; split: string; revision: string;
    signature: ReviewScope & { version: number; payload_hash: string } | null;
  };
};
type LabeledFlow = { flow_id: string; job_id: string; external_ip?: string; current_label?: FlowLabel | null; current_label_unresolved?: boolean };
export type GuidanceSource = { label: string; createdAt?: string };

function candidateRows(query: Query, jobId: string, status: string | undefined, epoch: number) {
  const { queryKey: key, state: { data } } = query;
  if (!data) return;
  if (key[0] === 'job-candidates' || key[0] === 'job-ai-known-candidates') {
    if (key[1] !== jobId || (status && key.at(-1) !== status)) return;
    const page = data as Page<Publication>;
    if (page.page !== undefined && page.page !== (key[0] === 'job-candidates' ? key[2] : 1)) return;
    const rows = items(page);
    if (rows.some(row => row.job_id !== undefined && row.job_id !== jobId)) return;
    return { queue: true, rows, complete: Array.isArray(page.items) && page.page === 1 && page.total === rows.length &&
      typeof page.page_size === 'number' && Number.isSafeInteger(page.page_size) && page.page_size > 0 && page.page_size >= rows.length };
  }
  if (key[0] !== 'candidate' && key[0] !== 'candidate-queue-preview') return;
  if (key[0] === 'candidate-queue-preview' && (key[1] !== epoch || (key[2] !== null && key[2] !== jobId))) return;
  const detail = data as Publication;
  if (detail.job_id !== jobId || detail.id !== key.at(-1)) return;
  return { queue: false, rows: [detail], complete: true };
}

// One job's compact observations per mounted panel, not per flow.
export function usePublicationChanges(jobId?: string, job?: Job) {
  const client = useQueryClient();
  const publications = useMemo(() => new PublicationLedger(jobId), [jobId]);
  const status = job?.status;
  const service = job?.analysis?.c2_policy_version === 'service-v1';
  const checkScores = !job || service;
  const minimum = job?.analysis?.minimum_candidate_score;
  const selected = job?.id === jobId ? selectionSize(job) : undefined;
  useLayoutEffect(() => {
    publications.reset();
    if (!jobId) return;
    const cache = client.getQueryCache();
    const projections = new WeakMap<Query, Set<string>>();
    const started = new WeakMap<QueryKey, { revision: number; request: boolean }>();
    const start = (key: QueryKey, request = true) => started.set(key, { revision: ++publications.sequence, request });
    const epoch = captureAuthentication().epoch;
    const observe = (query: Query, revision: number, request = false, seed = false) => {
      const projection = candidateRows(query, jobId, status, epoch);
      if (!projection) return;
      const policy = { jobId, service, checkScores, minimum, selected };
      const present = publications.observe(projection, projections.get(query), policy, revision, request, seed);
      projections.set(query, present);
    };
    // A route can start with a warm cache. Seed what is still available,
    // without dating those observations as new requests.
    const initial = cache.getAll().filter(query => candidateRows(query, jobId, status, epoch));
    initial.sort((a, b) => a.state.dataUpdatedAt - b.state.dataUpdatedAt).forEach(query => observe(query, 0, false, true));
    const stopAttempts = onCandidateAttempt(client, start);
    const unsubscribe = cache.subscribe(event => {
      if (event.type !== 'updated') return;
      // Keep fetch as the fallback for other cache writers. Each actual read
      // supersedes it using the Query's own key object, not a serialized key.
      const { query, action } = event;
      if (action.type === 'fetch') start(query.queryKey, false);
      if (action.type === 'success') {
        const attempt = started.get(query.queryKey);
        observe(query, action.manual ? ++publications.sequence : attempt?.revision ?? 0, !action.manual && attempt?.request);
      }
      if (action.type === 'setState' && 'data' in action.state) observe(query, ++publications.sequence);
    });
    return () => { unsubscribe(); stopAttempts(); };
  }, [client, jobId, status, service, checkScores, minimum, selected, publications]);
  return publications;
}

function labelSource(label?: FlowLabel | null, unresolved = false): GuidanceSource {
  return { label: JSON.stringify([unresolved, label?.verdict, label?.id, label?.created_at]), createdAt: label?.created_at };
}

function belongsTo(flow: LabeledFlow, label = flow.current_label) {
  return (label?.job_id === undefined || label.job_id === flow.job_id) && (label?.flow_id === undefined || label.flow_id === flow.flow_id);
}

function flowPage(query: Query, jobId: string, epoch: number) {
  const key = query.queryKey;
  return (key[0] === 'job-flows' || key[0] === 'candidate-flows') && key[1] === jobId &&
    (query.meta?.flowEpoch === undefined || query.meta.flowEpoch === epoch);
}

function matchesPage(query: Query) {
  const page = query.state.data as Page<LabeledFlow> | undefined;
  return !!page && (page.page === undefined || page.page === query.queryKey.at(-1));
}

// Share only the label on matching, already-present rows. Never copy membership,
// refresh a page's age, clear invalidation/errors, or resolve a tie on the client.
function syncLabels(client: QueryClient, jobId: string, epoch: number, rows: LabeledFlow[], source?: Query, seed = false) {
  const pages = client.getQueryCache().findAll({ predicate: q => flowPage(q, jobId, epoch) && matchesPage(q) });
  if (source && pages.length === 1) return;
  const latest = new Map(rows.filter(row => row.job_id === jobId && belongsTo(row)).map(row => [row.flow_id, row]));
  const data = (query: Query) => query.state.data as Page<LabeledFlow>;
  for (const query of pages) {
    if (query === source) continue;
    for (const row of items(data(query))) {
      const current = latest.get(row.flow_id);
      if (!current || row.job_id !== jobId || !belongsTo(row) || current.current_label_unresolved) continue;
      // An authoritative list can report a conflict, but a receipt or a
      // cached page cannot establish that an existing conflict was resolved.
      if (row.current_label_unresolved && (!source || seed)) latest.set(row.flow_id, row);
      const at = instant(row.current_label?.created_at), prior = instant(current.current_label?.created_at);
      if (at !== undefined && (prior !== undefined ? at > prior : seed && !current.current_label)) latest.set(row.flow_id, row);
    }
  }
  for (const query of pages) {
    const page = data(query);
    let changed = false;
    const updated = items(page).map(row => {
      const next = latest.get(row.flow_id);
      if (!next || next === row || row.job_id !== jobId || !belongsTo(row)) return row;
      if (next.current_label_unresolved && !row.current_label_unresolved) {
        changed = true;
        return { ...row, current_label: null, current_label_unresolved: true };
      }
      const at = instant(next.current_label?.created_at), prior = instant(row.current_label?.created_at);
      if (at === undefined || (row.current_label && (prior === undefined || prior >= at))) return row;
      if (!source && !row.current_label) return row;
      changed = true;
      const copy = { ...row, current_label: next.current_label };
      delete copy.current_label_unresolved;
      return copy;
    });
    if (changed) query.setState({ data: Array.isArray(page) ? updated : { ...page, items: updated } });
  }
}

export function useFlowLabelPages(jobId: string | undefined, pageHash: string) {
  const client = useQueryClient();
  const epoch = captureAuthentication().epoch;
  const [, refresh] = useReducer((n: number) => n + 1, 0);
  useLayoutEffect(() => {
    if (!jobId) return;
    const cache = client.getQueryCache();
    const merge = (query: Query, seed = false) => {
      if (!matchesPage(query) || !flowPage(query, jobId, epoch) || captureAuthentication().epoch !== epoch) return;
      syncLabels(client, jobId, epoch, items(query.state.data as Page<LabeledFlow>), query, seed);
    };
    const cached = cache.get(pageHash);
    if (cached) {
      // The observer switches keys in a passive effect. A corrected warm
      // destination must render before paint even if it has no observer yet.
      const previous = cached.state.data;
      merge(cached, true);
      if (cached.state.data !== previous) refresh();
    }
    return cache.subscribe(event => {
      if (event.type === 'updated' && event.action.type === 'success' && event.query.queryHash === pageHash) merge(event.query);
    });
  }, [client, epoch, jobId, pageHash]);
  return epoch;
}

export function refreshFlowLabels(client: QueryClient, flow: LabeledFlow, saved: FlowLabel, epoch: number) {
  const filters = { predicate: (query: Query) => flowPage(query, flow.job_id, epoch) };
  // Invalidation alone reuses an in-flight cold read that predates the POST.
  // Cancel those reads, never mutations, before the usual active refetch.
  void client.cancelQueries({ predicate: query => filters.predicate(query) && query.state.fetchStatus !== 'idle' });
  if (belongsTo(flow, saved)) syncLabels(client, flow.job_id, epoch, [{ job_id: flow.job_id, flow_id: flow.flow_id, current_label: saved }]);
  void client.invalidateQueries(filters);
}

// Only guidance is disposable. Revoke at cache acceptance, before React can
// batch away a transition or a captured callback can start another operation.
export function useGuidanceSource(flow: LabeledFlow, pageHash: string, publications: ReturnType<typeof usePublicationChanges>, candidate?: Candidate) {
  const client = useQueryClient();
  const { job_id, flow_id } = flow;
  const peer = peerKey(flow.external_ip ?? candidate?.candidate_ip ?? '');
  const { label, createdAt } = labelSource(flow.current_label, flow.current_label_unresolved);
  const [source, setSource] = useState<GuidanceSource>({ label, createdAt });
  const latest = useRef(source);
  const publication = useRef<Observation | undefined>(undefined);
  const accept = useCallback((next: GuidanceSource, force = false) => {
    if (force || next.label !== latest.current.label) {
      publication.current = undefined;
      latest.current = next;
      setSource(latest.current);
    }
    return latest.current;
  }, []);
  const beginPublication = () => { publication.current = { revision: ++publications.sequence }; };
  const confirmPublication = (owner: GuidanceSource, observation: PublicationAnswer, publishedScore?: number | null) => {
    const read = publication.current;
    if (!read || owner !== latest.current || publications.jobId !== job_id) return;
    if (!constrain(read, observation)) {
      accept({ ...owner }, true);
      return;
    }
    read.confirmed = true;
    // Warm lists may never have seen a pristine row. Only a validated winner
    // can supply its original score, not a miss or the simulated rescore.
    if (typeof publishedScore === 'number') publications.bind(peer, publishedScore);
    if (publication.current !== read) return;
    publications.listeners.forEach((other, revoke) => {
      if (other === peer) revoke(observation, read.revision);
    });
  };
  const acceptSave = (saved: FlowLabel) => {
    if (!belongsTo(flow, saved)) return;
    const current = instant(latest.current.createdAt), posted = instant(saved.created_at);
    if (current !== undefined && posted !== undefined && current > posted) return;
    return accept(labelSource(saved), true);
  };
  useLayoutEffect(() => {
    // Row layout runs before the panel reconciles an already-settled filter.
    // Do not revoke a newer guide during that intermediate render.
    const current = instant(latest.current.createdAt), incoming = instant(createdAt);
    if (current !== undefined && incoming !== undefined && incoming < current) return;
    accept({ label, createdAt });
  }, [accept, label, createdAt]);
  useLayoutEffect(() => {
    if (publications.jobId !== job_id) return;
    const revoke: Revoke = (required, revision, lostMember) => {
      const read = publication.current;
      if (revision !== undefined && (!read || read.revision >= revision)) return;
      // Unstamped member loss still fences pending reads immediately. For
      // ordered evidence a pending answer must satisfy every newer constraint.
      if (!required || !read || (lostMember && !read.confirmed) || !constrain(read, required)) {
        accept({ ...latest.current }, true);
      }
    };
    publications.listeners.set(revoke, peer);
    return () => { publications.listeners.delete(revoke); };
  }, [accept, job_id, peer, publications]);
  useLayoutEffect(() => client.getQueryCache().subscribe(event => {
    // The producer resolves verdicts, including ties and sub-ms instants.
    // Another filter/page's late response is not a revision of this source.
    if (event.type !== 'updated' || event.query.queryHash !== pageHash) return;
    if (event.action.type !== 'success' && !(event.action.type === 'setState' && 'data' in event.action.state)) return;
    const row = items(event.query.state.data as Page<LabeledFlow> | undefined).find(item => item.flow_id === flow_id && item.job_id === job_id);
    if (!row) return;
    const next = labelSource(row.current_label, row.current_label_unresolved);
    // An unchanged unreviewed snapshot does not supersede a successful first C2 save.
    if (next.label !== label || row.current_label || row.current_label_unresolved) accept(next);
  }), [accept, client, flow_id, job_id, label, pageHash]);
  return { source, latest, beginPublication, confirmPublication, acceptSave, matches: source.label === label };
}
