import { expect, it, vi } from 'vitest';
import { parseC2Observations, readC2Observations } from '../src/c2Observations';
import { boundaryViolations, runtimeImports, source } from './phase2FeatureBoundary';

const zero = {
  version: 'c2-observation-v1', rows: 1, legacy: 0, packet: 1, aggregate: 0,
  complete: 1, sampled: 0, unsupported: 0, limited: 0,
  payload_packets: 0, retained_packets: 0, bursts: 0, headers: 0, incomplete: 0, opaque: 0,
  dns_queries: 0, dns_responses: 0, http_requests: 0, http_responses: 0, tls_clients: 0, tls_servers: 0,
};
const aggregate = { ...zero, packet: 0, aggregate: 1, payload_packets: 4, retained_packets: 4, bursts: 2, opaque: 1 };
const sample = { ...aggregate, sampled: 1, complete: 0, retained_packets: 0, bursts: 0 };

it('keeps decoding independent of the UI and borrows the existing detail transport and providers', () => {
  const decoder = source('c2Observations.ts');
  expect(runtimeImports(decoder)).toHaveLength(0);
  expect(boundaryViolations(decoder)).toEqual([]);
  expect(boundaryViolations(source('C2ObservationSummary.tsx'))).toEqual([]);
});

it('distinguishes omission from undefined, hidden, accessor and inherited job fields without running hooks', () => {
  const job = { id: 'selected', name: 'Selected run', status: 'COMPLETED' };
  const getter = vi.fn(() => zero);
  expect(readC2Observations(job)).toBeUndefined();
  expect(readC2Observations({ ...job, c2_observations: zero })).toStrictEqual(zero);
  for (const invalid of [
    { ...job, c2_observations: undefined }, { ...job, c2_observations: null },
    Object.defineProperty({ ...job }, 'c2_observations', { value: zero }),
    Object.defineProperty({ ...job }, 'c2_observations', { enumerable: true, get: getter }),
    Object.assign(Object.create({ c2_observations: zero }), job),
  ]) expect(readC2Observations(invalid)).toBeNull();
  expect(getter).not.toHaveBeenCalled();
});

it('bounds all rows by the parent packet count, even missing and zero-payload aggregate rows', () => {
  const summary = { ...zero, rows: 2, legacy: 1, packet: 0, aggregate: 1 };
  const job = { id: 'selected', name: 'Selected run', status: 'COMPLETED', flow_count: 2, c2_observations: summary };
  expect(readC2Observations(job)).toStrictEqual(summary);
  expect(readC2Observations({ ...job, packet_count: 2 })).toStrictEqual(summary);
  for (const packet_count of [0, 1, -1, 2.5, Infinity, NaN]) {
    expect(readC2Observations({ ...job, packet_count })).toBeNull();
  }
  const getter = vi.fn(() => 2);
  expect(readC2Observations(Object.defineProperty(job, 'packet_count', { enumerable: true, get: getter }))).toBeNull();
  expect(getter).not.toHaveBeenCalled();
});

it('uses a large legacy parent only as a bound and returns only exact observation counters', () => {
  const summary = { ...aggregate, rows: 2, legacy: 1 };
  const job = { id: 'selected', name: 'Selected run', status: 'COMPLETED', flow_count: 2, c2_observations: summary };
  for (const total of ['9007199254740991', '9007199254740992', '9007199254740993']) {
    const parent = JSON.parse(`{"packet_count":${total}}`);
    expect(readC2Observations({ ...job, ...parent })).toStrictEqual(summary);
    const unsafe = { ...summary, payload_packets: 2 ** 53, retained_packets: 2 ** 53 };
    expect(readC2Observations({ ...job, ...parent, c2_observations: unsafe })).toBeNull();
  }
  for (const token of ['null', 'true', '"9007199254740992"', '1e999']) {
    expect(readC2Observations({ ...job, ...JSON.parse(`{"packet_count":${token}}`) })).toBeNull();
  }
});

it('admits detached summaries at the row, packet and burst limits, including empty sampled prefixes', () => {
  for (const value of [
    zero, aggregate, sample, { ...sample, retained_packets: 3, bursts: 2 },
    { ...zero, payload_packets: 1, retained_packets: 1, bursts: 1, incomplete: 1 },
    { ...zero, rows: 4097, legacy: 1, packet: 4096, complete: 4096 },
    { ...zero, rows: Number.MAX_SAFE_INTEGER, legacy: Number.MAX_SAFE_INTEGER - 1 },
    { ...aggregate, bursts: 128, payload_packets: Number.MAX_SAFE_INTEGER, retained_packets: Number.MAX_SAFE_INTEGER },
    { ...zero, rows: 2, packet: 2, complete: 0, unsupported: 1, limited: 1 },
  ]) {
    const result = parseC2Observations(Object.freeze(value));
    expect(result).toStrictEqual(value);
    expect(result).not.toBe(value);
  }
});

it('requires exactly the version and safe unsigned primitive counters without invoking object hooks', () => {
  const getter = vi.fn(() => 1);
  const cyclic = { ...zero, packet: {} as unknown };
  cyclic.packet = cyclic;
  const revoked = Proxy.revocable(zero, {});
  revoked.revoke();
  for (const value of [
    undefined, null, [], [zero], true, 1, 'c2-observation-v1', {}, cyclic,
    { ...zero, version: 'c2-observation-v2' }, { ...zero, version: ['c2-observation-v1'] },
    { ...zero, raw: 'not displayed' }, { ...zero, [Symbol()]: true },
    Object.create(zero), Object.assign(Object.create({ extra: 1 }), zero),
    Object.defineProperty({ ...zero }, 'toJSON', { value: getter }),
    Object.defineProperty({ ...zero }, 'packet', { enumerable: false }),
    Object.defineProperty({ ...zero }, 'version', { enumerable: true, get: getter }),
    Object.defineProperty({ ...zero }, 'packet', { enumerable: true, get: getter }),
    new Proxy(zero, { ownKeys() { throw new Error('unreadable'); } }), revoked.proxy,
  ]) expect(parseC2Observations(value)).toBeNull();
  for (const key of Object.keys(zero)) {
    const partial: Record<string, unknown> = { ...zero };
    delete partial[key];
    expect(parseC2Observations(partial)).toBeNull();
    for (const invalid of [undefined, null, false, -1, -0, NaN, Infinity, 0.5, 2 ** 53, '0', [0], { valueOf: getter }]) {
      expect(parseC2Observations({ ...zero, [key]: invalid })).toBeNull();
    }
  }
  expect(getter).not.toHaveBeenCalled();
});

it('rejects mismatched row origins, states and excess attached rows without capping unobserved rows', () => {
  for (const change of [
    { rows: 2 }, { rows: 0 }, { packet: 0, complete: 0, legacy: 1 }, { complete: 0 }, { unsupported: 1 },
    { rows: 4097, packet: 1, aggregate: 4096, complete: 4097 },
    { rows: 4097, packet: 4097, complete: 4097 }, { rows: 4097, packet: 0, aggregate: 4097, complete: 4097 },
  ]) expect(parseC2Observations({ ...zero, ...change }), JSON.stringify(change)).toBeNull();
});

it('requires valid retained prefixes, complete-row bursts and packet versus aggregate bounds', () => {
  for (const value of [
    { ...aggregate, retained_packets: 5 }, { ...aggregate, retained_packets: 3 }, { ...aggregate, bursts: 0 },
    { ...aggregate, bursts: 5 }, { ...sample, bursts: 1 }, { ...sample, retained_packets: 1 },
    { ...sample, packet: 1, aggregate: 0 }, { ...sample, retained_packets: 4, bursts: 1 },
    { ...sample, rows: 2, aggregate: 2, sampled: 2, opaque: 2, retained_packets: 3, bursts: 1 },
    { ...aggregate, rows: 3, aggregate: 3, complete: 3, opaque: 3 },
    { ...aggregate, packet: 1, aggregate: 0, bursts: 1 },
    { ...aggregate, bursts: 129, payload_packets: 129, retained_packets: 129 },
    { ...aggregate, rows: 2, packet: 1, complete: 2, opaque: 2, bursts: 130, payload_packets: 130, retained_packets: 130 },
    { ...sample, rows: 2, packet: 1, complete: 1, opaque: 2, bursts: 1, retained_packets: 2 },
  ]) expect(parseC2Observations(value), JSON.stringify(value)).toBeNull();
});

it('ties parser and protocol counts to rows with known positive payloads only', () => {
  const headers = { ...zero, rows: 6, packet: 6, complete: 6, payload_packets: 6, retained_packets: 6, bursts: 6,
    headers: 6, dns_queries: 1, dns_responses: 1, http_requests: 1, http_responses: 1, tls_clients: 1, tls_servers: 1 };
  expect(parseC2Observations(headers)).toStrictEqual(headers);
  for (const value of [
    { ...headers, tls_servers: 0 }, { ...headers, http_requests: 2 }, { ...headers, headers: 5 },
    { ...zero, incomplete: 1 }, { ...aggregate, opaque: 0 }, { ...aggregate, incomplete: 1 },
    { ...aggregate, complete: 0, unsupported: 1 }, { ...aggregate, complete: 0, limited: 1 },
    { ...zero, rows: 2, packet: 2, complete: 2, payload_packets: 1, retained_packets: 1, bursts: 1, opaque: 2 },
    { ...sample, rows: 2, aggregate: 2, sampled: 2 },
  ]) expect(parseC2Observations(value), JSON.stringify(value)).toBeNull();
});
