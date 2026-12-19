import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { parseC2Observations } from '../src/c2Observations';

const python = process.env.C2HUNTER_TEST_PYTHON ?? resolve('../.venv/bin/python');
const bytes = execFileSync(python, ['-B', 'tests/c2_observation_fixture.py'], {
  encoding: 'utf8', timeout: 150_000,
});
const results = JSON.parse(bytes) as Array<{ c2_observations: unknown }>;

it('accepts the actual worker and published JSON for Go and PCAP without merging their units', () => {
  expect(results).toHaveLength(4);
  const decoded = results.map(({ c2_observations: value }) => {
    const summary = parseC2Observations(value);
    expect(summary).not.toBeNull();
    expect(summary).toStrictEqual(value);
    return summary;
  });
  const [live, liveDetail, offline, offlineDetail] = decoded;
  expect(live).toStrictEqual(liveDetail);
  expect(offline).toStrictEqual(offlineDetail);
  for (const report of [live, offline]) {
    expect(report).toMatchObject({
      version: 'c2-observation-v1', legacy: 0, limited: 0, unsupported: 1, payload_packets: 13,
      dns_queries: 1, dns_responses: 1, tls_clients: 1, tls_servers: 1, http_responses: 1,
    });
    expect(parseC2Observations({ ...report, rows: 0 })).toBeNull();
    expect(parseC2Observations({ ...report, payload_packets: true })).toBeNull();
    expect(parseC2Observations({ ...report, headers: 0 })).toBeNull();
  }
  expect(live).toMatchObject({
    rows: 11, aggregate: 11, packet: 0, sampled: 1, retained_packets: 11, bursts: 10,
    headers: 7, http_requests: 2, incomplete: 1, opaque: 1,
  });
  expect(offline).toMatchObject({
    rows: 17, aggregate: 0, packet: 17, sampled: 0, retained_packets: 13, bursts: 13,
    headers: 8, http_requests: 3, incomplete: 4, opaque: 1,
  });
});
