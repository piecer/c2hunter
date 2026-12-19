import type { Job } from './analysis';

const version = 'c2-observation-v1';
const maxObservedRows = 4096;
const maxBurstsPerAggregate = 128;
const counters = [
  'rows', 'legacy', 'packet', 'aggregate', 'complete', 'sampled', 'unsupported', 'limited',
  'payload_packets', 'retained_packets', 'bursts', 'headers', 'incomplete', 'opaque',
  'dns_queries', 'dns_responses', 'http_requests', 'http_responses', 'tls_clients', 'tls_servers',
] as const;

export type C2Observations = { version: typeof version } & Record<typeof counters[number], number>;

function field(source: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(source, key);
  return descriptor?.enumerable && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
}

function validBursts(s: C2Observations, positive: number) {
  const omitted = s.payload_packets - s.retained_packets;
  if (s.sampled === 0 ? omitted !== 0 : omitted < s.sampled) return false;
  if (s.bursts > s.retained_packets || (s.bursts === 0) !== (s.retained_packets === 0)) return false;
  // Complete positive rows each retain a burst. A sampled prefix can be empty.
  if (s.bursts < positive - s.sampled) return false;
  const aggregates = Math.min(positive, s.aggregate);
  const requiredPackets = positive - aggregates;
  if (s.bursts > requiredPackets + maxBurstsPerAggregate * aggregates) return false;
  // If only single-packet rows can have bursts, none can hold multiple packets.
  return s.bursts > requiredPackets || s.retained_packets === requiredPackets;
}

function validTotals(s: C2Observations) {
  const attached = s.rows - s.legacy;
  if (attached <= 0 || attached > maxObservedRows || attached !== s.packet + s.aggregate) return false;
  const known = s.complete + s.sampled;
  if (s.sampled > s.aggregate || attached !== known + s.unsupported + s.limited) return false;
  const positive = s.headers + s.incomplete + s.opaque;
  if (positive > known || positive > s.payload_packets || positive < s.sampled) return false;
  if ((positive === 0) !== (s.payload_packets === 0)) return false;
  return s.headers === s.dns_queries + s.dns_responses + s.http_requests + s.http_responses + s.tls_clients + s.tls_servers
    && validBursts(s, positive);
}

export function parseC2Observations(value: unknown): C2Observations | null {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) return null;
    if (field(value, 'version') !== version) return null;
    const summary = { version } as C2Observations;
    for (const key of counters) {
      const n = field(value, key);
      if (!count(n)) return null;
      summary[key] = n;
    }
    return Reflect.ownKeys(value).length === counters.length + 1 && validTotals(summary) ? summary : null;
  } catch {
    // Unreadable descriptors must not break the rest of the job detail.
    return null;
  }
}

/** Only an absent field means a legacy result. A present but unverified summary is null. */
export function readC2Observations(job: Job): C2Observations | null | undefined {
  if (!('c2_observations' in job)) return undefined;
  const summary = parseC2Observations(field(job, 'c2_observations'));
  if (!summary || ('flow_count' in job && field(job, 'flow_count') !== summary.rows)) return null;
  if ('packet_count' in job) {
    const packets = field(job, 'packet_count');
    // A legacy total above MAX_SAFE_INTEGER may be rounded, but still exceeds every
    // safe summary counter. Use it only for these bounds, never as an exact count.
    if (typeof packets !== 'number' || !Number.isInteger(packets)
      || packets < summary.rows || packets < summary.payload_packets) return null;
  }
  return summary;
}