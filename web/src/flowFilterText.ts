export type FlowFilterDraft = { candidateIp: string; direction: string; protocol: string; port: string; sourcePort: string; destinationPort: string; payloadOnly: boolean };

export type FlowFilterSet = { include: FlowFilterDraft[]; exclude: FlowFilterDraft[] };

export const newFlowFilter = (payloadOnly = false): FlowFilterDraft => ({ candidateIp: '', direction: '', protocol: '', port: '', sourcePort: '', destinationPort: '', payloadOnly });

export const defaultFlowFilters = (): FlowFilterSet => ({ include: [newFlowFilter(true)], exclude: [] });

const maxTextLength = 32768;
const maxGroups = 20;

export function serializeFlowFilterText(filters: FlowFilterSet): string {
  const groups = (drafts: FlowFilterDraft[], side: string) => {
    groupArray(drafts, side);
    return drafts.flatMap((draft, index) => {
      const path = `${side}[${index}]`;
      const item = objectAt(draft, path);
      const blank = newFlowFilter();
      closedKeys(item, Object.keys(blank), path);
      for (const [key, defaultValue] of Object.entries(blank)) {
        if (typeof item[key] !== typeof defaultValue) throw new Error(`${path}.${key} must be a ${typeof defaultValue}`);
      }
      for (const [key, apiKey] of [['port', 'port'], ['sourcePort', 'source_port'], ['destinationPort', 'destination_port']] as const) {
        if (draft[key] !== '' && !/^[0-9]+$/.test(draft[key])) throw new Error(`${path}.${apiKey} must be an integer between 0 and 65535`);
      }
      const predicate = serializedFlowFilter(draft);
      // Blank builder rows are placeholders, unlike explicit JSON groups.
      return Object.keys(predicate).length ? [validatePredicate(predicate, path)] : [];
    });
  };
  const text = JSON.stringify({ version: 1, include: groups(filters.include, 'include'), exclude: groups(filters.exclude, 'exclude') }, null, 2);
  if (text.length > maxTextLength) throw new Error(`Filter text must be at most ${maxTextLength} characters`);
  return text;
}

function groupArray(value: unknown, side: string): asserts value is unknown[] {
  if (!Array.isArray(value)) throw new Error(`${side} must be an array`);
  if (value.length > maxGroups) throw new Error(`${side} must contain at most ${maxGroups} groups`);
}

const predicateKeys = ['candidate_ip', 'direction', 'protocol', 'port', 'source_port', 'destination_port', 'has_payload'];
const directions = ['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL', 'UNKNOWN'];

function objectAt(value: unknown, path: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${path} must be an object`);
  }
  return value as Record<string, unknown>;
}

function closedKeys(value: Record<string, unknown>, allowed: string[], path: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) throw new Error(`${path}.${key}: unknown field`);
  }
}

function validIPv4(address: string): boolean {
  const octets = address.split('.');
  return octets.length === 4 && octets.every(octet => /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255);
}

function validIPv6(address: string): boolean {
  // An embedded IPv4 tail occupies two 16-bit groups, never an interior group.
  if (address.includes('.')) {
    const lastColon = address.lastIndexOf(':');
    if (lastColon < 0 || !validIPv4(address.slice(lastColon + 1))) return false;
    address = `${address.slice(0, lastColon)}:0:0`;
  }
  const halves = address.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap(half => half === '' ? [] : half.split(':'));
  if (!groups.every(group => /^[0-9a-fA-F]{1,4}$/.test(group))) return false;
  return halves.length === 2 ? groups.length < 8 : groups.length === 8;
}

function validCandidateIp(value: string): boolean {
  if (!value || /[^0-9a-fA-F:./]/.test(value)) return false;
  const parts = value.split('/');
  if (parts.length > 2) return false;
  const [address, prefix] = parts;
  const ipv6 = address.includes(':');
  if (!(ipv6 ? validIPv6(address) : validIPv4(address))) return false;
  return prefix === undefined || (/^[0-9]{1,3}$/.test(prefix) && Number(prefix) <= (ipv6 ? 128 : 32));
}

function validatePredicate(value: unknown, path: string): Record<string, unknown> {
  const item = objectAt(value, path);
  closedKeys(item, predicateKeys, path);
  if (!Object.keys(item).length) throw new Error(`${path} must contain at least one predicate; empty groups are not allowed`);
  for (const [key, value] of Object.entries(item)) {
    const field = `${path}.${key}`;
    if (key === 'has_payload') {
      if (value !== true) throw new Error(`${field} must be true; false is not supported by the filter builder`);
    } else if (key === 'direction') {
      if (typeof value !== 'string' || !directions.includes(value)) throw new Error(`${field} must be INBOUND, OUTBOUND, BIDIRECTIONAL or UNKNOWN`);
    } else if (key === 'protocol') {
      if (typeof value !== 'string' || !value.trim() || value.length > 32) throw new Error(`${field} must be a nonempty string of at most 32 characters`);
    } else if (key === 'candidate_ip') {
      if (typeof value !== 'string' || !validCandidateIp(value)) throw new Error(`${field} must be an IPv4 or IPv6 address or CIDR`);
    } else if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 65535) {
      throw new Error(`${field} must be an integer between 0 and 65535`);
    }
  }
  return item;
}

// JSON.parse accepts duplicate keys with last-write-wins semantics. Check the
// bounded, already syntax-validated text before any overwritten predicate is used.
function rejectDuplicateKeys(text: string): void {
  const tokens = text.match(/"(?:\\.|[^"\\])*"|[{}[\],:]/g) ?? [];
  const stack: { path: string; keys: Set<string> | null; key: string; index: number }[] = [];
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    const parent = stack[stack.length - 1];
    if (token === '{' || token === '[') {
      const path = !parent ? 'document' : parent.keys ? `${parent.path}.${parent.key}` : `${parent.path}[${parent.index}]`;
      stack.push({ path, keys: token === '{' ? new Set() : null, key: '', index: 0 });
    } else if (token === '}' || token === ']') {
      stack.pop();
    } else if (token === ',' && parent && !parent.keys) {
      parent.index++;
    } else if (token.startsWith('"') && tokens[index + 1] === ':' && parent?.keys) {
      const key: string = JSON.parse(token);
      if (parent.keys.has(key)) throw new Error(`${parent.path}.${key}: duplicate JSON field is not allowed`);
      parent.keys.add(key);
      parent.key = key;
    }
  }
}

export function parseFlowFilterText(text: string): FlowFilterSet {
  if (typeof text !== 'string') throw new Error('Filter text must be a string');
  if (text.length > maxTextLength) throw new Error(`Filter text must be at most ${maxTextLength} characters`);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('Invalid JSON: expected a versioned flow filter document');
  }
  rejectDuplicateKeys(text);
  const document = objectAt(value, 'document');
  closedKeys(document, ['version', 'include', 'exclude'], 'document');
  if (document.version !== 1) throw new Error('document.version must be 1');
  const groups = (value: unknown, side: string): FlowFilterDraft[] => {
    groupArray(value, side);
    return value.map((value, index) => {
      const item = validatePredicate(value, `${side}[${index}]`);
      return {
        candidateIp: (item.candidate_ip ?? '') as string,
        direction: (item.direction ?? '') as string,
        protocol: (item.protocol ?? '') as string,
        port: item.port === undefined ? '' : String(item.port),
        sourcePort: item.source_port === undefined ? '' : String(item.source_port),
        destinationPort: item.destination_port === undefined ? '' : String(item.destination_port),
        payloadOnly: item.has_payload === true,
      };
    });
  };
  return { include: groups(document.include, 'include'), exclude: groups(document.exclude, 'exclude') };
}

export function serializedFlowFilter(filter: FlowFilterDraft) {
  return Object.fromEntries(Object.entries({ candidate_ip: filter.candidateIp.trim(), direction: filter.direction, protocol: filter.protocol.trim(), port: filter.port ? Number(filter.port) : undefined, source_port: filter.sourcePort ? Number(filter.sourcePort) : undefined, destination_port: filter.destinationPort ? Number(filter.destinationPort) : undefined, has_payload: filter.payloadOnly || undefined }).filter(([, value]) => value !== '' && value !== undefined));
}
