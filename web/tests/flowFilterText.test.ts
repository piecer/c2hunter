import { describe, expect, it } from 'vitest';
import {
  defaultFlowFilters, newFlowFilter, serializedFlowFilter, parseFlowFilterText, serializeFlowFilterText,
  type FlowFilterSet,
} from '../src/flowFilterText';

describe('existing flow filter draft helpers', () => {
  it('creates independent blank drafts and payload-only defaults', () => {
    const blank = { candidateIp: '', direction: '', protocol: '', port: '', sourcePort: '', destinationPort: '', payloadOnly: false };
    expect(newFlowFilter()).toEqual(blank);
    expect(defaultFlowFilters()).toEqual({ include: [{ ...blank, payloadOnly: true }], exclude: [] });
    const first = defaultFlowFilters();
    first.include[0].port = '80';
    expect(defaultFlowFilters().include[0].port).toBe('');
  });

  it('preserves the existing request conversion including trimming and zero ports', () => {
    expect(serializedFlowFilter(newFlowFilter())).toEqual({});
    expect(serializedFlowFilter({
      candidateIp: ' 2001:DB8::1/64 ', direction: 'OUTBOUND', protocol: ' tcp ',
      port: '0', sourcePort: '65535', destinationPort: '443', payloadOnly: true,
    })).toEqual({
      candidate_ip: '2001:DB8::1/64', direction: 'OUTBOUND', protocol: 'tcp',
      port: 0, source_port: 65535, destination_port: 443, has_payload: true,
    });
  });
});

const documentText = (include: unknown[] = [], exclude: unknown[] = []) => JSON.stringify({ version: 1, include, exclude });

describe('closed text contract', () => {
  it.each([
    null, true, 1, 'filters', [], {},
    { include: [], exclude: [] },
    { version: 2, include: [], exclude: [] },
    { version: '1', include: [], exclude: [] },
    { version: true, include: [], exclude: [] },
    { version: 1, exclude: [] },
    { version: 1, include: [] },
    { version: 1, include: [], exclude: [], extra: true },
  ])('rejects invalid document shape: %j', value => {
    expect(() => parseFlowFilterText(JSON.stringify(value))).toThrow(/document|version|include|exclude|extra/i);
  });

  it.each(['', '{', '{} trailing', 'null trailing', '{"version":1,}'])('explains malformed JSON: %j', text => {
    expect(() => parseFlowFilterText(text)).toThrow(/JSON/i);
  });

  describe.each(['include', 'exclude'] as const)('%s groups', side => {
    it.each([null, {}, 'array', 1, true])('rejects non-array lists: %j', value => {
      expect(() => parseFlowFilterText(JSON.stringify({ version: 1, include: [], exclude: [], [side]: value }))).toThrow(new RegExp(`${side}.*array`, 'i'));
    });

    it.each([null, [], true, 0, 'group', {}, { typo: 80 }, { port: 80, extra: true }, { candidateIp: '192.0.2.1' }])('rejects invalid group shapes without dropping them: %j', value => {
      const groups = { include: [], exclude: [], [side]: [value] };
      expect(() => parseFlowFilterText(JSON.stringify({ version: 1, ...groups }))).toThrow(new RegExp(`${side}\\[0\\]`));
    });

    it.each([
      ['direction', 'inbound'], ['direction', 'SIDEWAYS'], ['direction', ''], ['direction', null], ['direction', 1],
      ['protocol', ''], ['protocol', '   '], ['protocol', 'x'.repeat(33)], ['protocol', null], ['protocol', 6],
      ['port', '0'], ['port', -1], ['port', 65536], ['port', 1.5], ['port', null], ['port', true],
      ['source_port', -1], ['source_port', '80'], ['source_port', null],
      ['destination_port', 65536], ['destination_port', false], ['destination_port', {}],
      ['has_payload', false], ['has_payload', null], ['has_payload', 'true'], ['has_payload', 1],
      ['candidate_ip', null], ['candidate_ip', 123], ['candidate_ip', {}], ['candidate_ip', ''],
    ])('rejects %s=%j even beside a valid predicate', (field, value) => {
      const groups = { include: [], exclude: [], [side]: [{ protocol: 'TCP', [field]: value }] };
      expect(() => parseFlowFilterText(JSON.stringify({ version: 1, ...groups }))).toThrow(new RegExp(`${side}\\[0\\]\\.${field}`));
    });
  });

  it.each(['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL', 'UNKNOWN'])('accepts exact direction %s', direction => {
    expect(parseFlowFilterText(documentText([{ direction }])).include[0].direction).toBe(direction);
  });

  it('accepts maximum protocol length and port bounds for every port field', () => {
    expect(parseFlowFilterText(documentText([{ protocol: 'x'.repeat(32), port: 65535, source_port: 0, destination_port: 65535 }])).include[0]).toEqual({
      ...newFlowFilter(), protocol: 'x'.repeat(32), port: '65535', sourcePort: '0', destinationPort: '65535',
    });
  });
});

describe('IP literal and CIDR validation', () => {
  it.each([
    '0.0.0.0', '255.255.255.255', '192.0.2.1', '192.0.2.17/24', '0.0.0.0/0', '192.0.2.1/32',
    '::', '::1', '2001:db8::', '2001:0DB8:0000::AbCd/64', '::/0', '::1/128',
    '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', '1::2:3:4:5:6:7', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    '::ffff:192.0.2.1', '::192.0.2.1/96', '1:2:3:4:5:6:192.0.2.1', '1:2:3:4:5::192.0.2.1',
  ])('preserves exact valid literal %s', candidate_ip => {
    const filters = parseFlowFilterText(documentText([{ candidate_ip }]));
    expect(filters.include[0].candidateIp).toBe(candidate_ip);
    expect(JSON.parse(serializeFlowFilterText(filters)).include).toEqual([{ candidate_ip }]);
  });

  it.each([
    'example.com', 'localhost', '127.1', '1234', '1.2.3', '1.2.3.4.5', '256.1.2.3', '-1.2.3.4',
    '01.2.3.4', '0x7f.0.0.1', '1.2.3.4:80', ' 192.0.2.1', '192.0.2.1 ', '192.0.2.1\n',
    '192.0.2.1/33', '192.0.2.1/-1', '192.0.2.1/+1', '192.0.2.1/1.5', '192.0.2.1/',
    '192.0.2.1/24/1', '192.0.2.1/255.255.255.0', '192.0.2.1/ 24', '192.0.2.1/0000',
    ':', ':::', '1:::2', '1::2::3', ':1:2:3:4:5:6:7', '1:2:3:4:5:6:7:', '1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8::', '1::2:3:4:5:6:7:8',
    '12345::', 'gggg::1', '[::1]', '[::1]:80', 'fe80::1%eth0', '::1/129', '::1/-1', '::1/',
    '::1/64/1', '::ffff:256.1.2.3', '::ffff:192.00.2.1', '::192.0.2.1:1',
    '1:2:3:4:5:192.0.2.1', '1:2:3:4:5:6::192.0.2.1', '::ffff:127.1', '2001:db8::1\n',
  ])('rejects invalid IP/CIDR without widening: %j', candidate_ip => {
    expect(() => parseFlowFilterText(documentText([], [{ protocol: 'TCP' }, { candidate_ip }]))).toThrow(/exclude\[1\]\.candidate_ip.*IPv4.*IPv6/);
  });
});

describe('ambiguous JSON keys', () => {
  it.each([
    ['{"version":2,"version":1,"include":[],"exclude":[]}', /document\.version.*duplicate/i],
    ['{"version":1,"include":[{"port":80}],"include":[],"exclude":[]}', /document\.include.*duplicate/i],
    ['{"version":1,"include":[],"exclude":[{"has_payload":false,"has_payload":true}]}', /exclude\[0\]\.has_payload.*duplicate/i],
    ['{"version":1,"include":[{"port":80,"po\\u0072t":0}],"exclude":[]}', /include\[0\]\.port.*duplicate/i],
  ])('rejects overwritten predicates in %s', (text, error) => {
    expect(() => parseFlowFilterText(text as string)).toThrow(error as RegExp);
  });

  it('allows repeated keys across distinct groups and punctuation inside protocol strings', () => {
    const text = documentText([{ protocol: 'a"b\\c{}[],:', port: 0 }, { port: 80 }], [{ port: 443 }]);
    expect(JSON.parse(serializeFlowFilterText(parseFlowFilterText(text)))).toEqual(JSON.parse(text));
  });
});

describe('bounded codec admission', () => {
  it('accepts exactly 32768 characters including JSON whitespace', () => {
    const text = documentText().padEnd(32768, ' ');
    expect(parseFlowFilterText(text)).toEqual({ include: [], exclude: [] });
  });

  it('rejects 32769 characters before parsing', () => {
    expect(() => parseFlowFilterText(documentText().padEnd(32769, ' '))).toThrow(/32768.*characters/);
    expect(() => parseFlowFilterText('x'.repeat(32769))).toThrow(/32768.*characters/);
  });

  it.each([null, {}, 1, true])('rejects non-text inputs with an English error: %j', value => {
    expect(() => parseFlowFilterText(value as unknown as string)).toThrow(/text.*string/i);
  });

  it('accepts 20 groups on each side independently', () => {
    const groups = Array.from({ length: 20 }, (_, port) => ({ port }));
    const filters = parseFlowFilterText(documentText(groups, groups));
    expect(filters.include).toHaveLength(20);
    expect(filters.exclude).toHaveLength(20);
    expect(JSON.parse(serializeFlowFilterText(filters))).toEqual({ version: 1, include: groups, exclude: groups });
  });

  it.each(['include', 'exclude'] as const)('rejects 21 %s groups in either direction', side => {
    const groups = Array.from({ length: 21 }, () => ({ port: 0 }));
    expect(() => parseFlowFilterText(JSON.stringify({ version: 1, include: [], exclude: [], [side]: groups }))).toThrow(new RegExp(`${side}.*20`));
    expect(() => serializeFlowFilterText({ include: [], exclude: [], [side]: groups.map(() => newFlowFilter(true)) })).toThrow(new RegExp(`${side}.*20`));
  });
});

describe('draft serialization validation', () => {
  it.each([
    ['candidateIp', 'hostname', 'candidate_ip'], ['candidateIp', '2001:::1', 'candidate_ip'],
    ['direction', 'sideways', 'direction'], ['protocol', 'x'.repeat(33), 'protocol'],
    ['port', '-1', 'port'], ['port', '65536', 'port'], ['port', '1.2', 'port'],
    ['port', 'NaN', 'port'], ['port', 'Infinity', 'port'], ['port', ' ', 'port'],
    ['port', '0x10', 'port'], ['port', '1e2', 'port'],
    ['sourcePort', '1.2', 'source_port'], ['destinationPort', 'abc', 'destination_port'],
    ['payloadOnly', 'true', 'payloadOnly'], ['payloadOnly', null, 'payloadOnly'],
    ['port', 0, 'port'], ['candidateIp', null, 'candidateIp'], ['protocol', {}, 'protocol'],
  ])('rejects invalid populated draft %s=%j', (field, value, apiField) => {
    const invalid = { ...newFlowFilter(), protocol: 'TCP', [field]: value };
    expect(() => serializeFlowFilterText({ include: [newFlowFilter()], exclude: [newFlowFilter(), invalid] } as FlowFilterSet)).toThrow(new RegExp(`exclude\\[1\\]\\.${apiField}`));
  });

  it('rejects unknown draft keys rather than losing predicates', () => {
    expect(() => serializeFlowFilterText({ include: [{ ...newFlowFilter(), typo: '80' }], exclude: [] } as unknown as FlowFilterSet)).toThrow(/include\[0\]\.typo/);
  });
});

describe('flow filter text round trips', () => {
  it('round trips every predicate in ordered include/exclude groups as pretty versioned JSON', () => {
    const filters: FlowFilterSet = {
      include: [{ candidateIp: '2001:0DB8:0000::AbCd/64', direction: 'OUTBOUND', protocol: 'tcp', port: '0', sourcePort: '65535', destinationPort: '443', payloadOnly: true }],
      exclude: [{ ...newFlowFilter(), candidateIp: '192.0.2.17/24' }, { ...newFlowFilter(), direction: 'UNKNOWN' }],
    };
    const text = serializeFlowFilterText(filters);
    expect(text).toBe(JSON.stringify({ version: 1,
      include: [{ candidate_ip: '2001:0DB8:0000::AbCd/64', direction: 'OUTBOUND', protocol: 'tcp', port: 0, source_port: 65535, destination_port: 443, has_payload: true }],
      exclude: [{ candidate_ip: '192.0.2.17/24' }, { direction: 'UNKNOWN' }],
    }, null, 2));
    expect(parseFlowFilterText(text)).toEqual(filters);
    expect(serializeFlowFilterText(parseFlowFilterText(text))).toBe(text);
  });

  it('preserves explicit all-flows empty arrays rather than restoring defaults', () => {
    expect(parseFlowFilterText(documentText())).toEqual({ include: [], exclude: [] });
    expect(JSON.parse(serializeFlowFilterText({ include: [], exclude: [] }))).toEqual({ version: 1, include: [], exclude: [] });
  });

  it('omits blank drafts on serialization while retaining payload-only and zero-port groups', () => {
    expect(JSON.parse(serializeFlowFilterText({
      include: [newFlowFilter(), newFlowFilter(true), { ...newFlowFilter(), port: '0' }],
      exclude: [newFlowFilter(), { ...newFlowFilter(), protocol: ' udp ' }],
    }))).toEqual({ version: 1, include: [{ has_payload: true }, { port: 0 }], exclude: [{ protocol: 'udp' }] });
  });
});
