import { parseFlowFilterText } from './flowFilterText';

export type FlowFilterPreset = { name: string; text: string };
export const flowPresetKey = (scope: string) => `c2hunter-flow-presets-v1:${scope}`;

export function readFlowPresets(scope: string): FlowFilterPreset[] {
  const raw = localStorage.getItem(flowPresetKey(scope));
  if (raw === null) return [];
  if (raw.length > 2_000_000) throw new Error('Saved filter data is too large.');
  const value: unknown = JSON.parse(raw);
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid saved filter data.');
  const record = value as Record<string, unknown>;
  if (record.version !== 1 || Object.keys(record).some(key => !['version', 'presets'].includes(key)) || !Array.isArray(record.presets) || record.presets.length > 30) throw new Error('Invalid saved filter data.');
  const names = new Set<string>();
  return record.presets.map((entry: unknown) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new Error('Invalid saved preset.');
    const preset = entry as Record<string, unknown>;
    if (Object.keys(preset).some(key => !['name', 'text'].includes(key)) || typeof preset.name !== 'string' || !preset.name.trim() || preset.name.length > 80 || typeof preset.text !== 'string' || names.has(preset.name)) throw new Error('Invalid saved preset.');
    parseFlowFilterText(preset.text);
    names.add(preset.name);
    return { name: preset.name, text: preset.text };
  });
}

export function writeFlowPresets(scope: string, presets: FlowFilterPreset[]) {
  const key = flowPresetKey(scope);
  const encoded = JSON.stringify({ version: 1, presets });
  localStorage.setItem(key, encoded);
  if (localStorage.getItem(key) !== encoded) throw new Error('Saved filters could not be verified.');
}
