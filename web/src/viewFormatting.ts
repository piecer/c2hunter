import type { PcapExportLifecycleResult } from './pcapExportLifecycle';

export const fmt = (value?: string) => value ? new Date(value).toLocaleString() : 'Not reported';

export const formatBytes = (value?: number) => {
  if (value === undefined) return 'Unknown size';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
};

export const humanize = (value: unknown) => String(value ?? '').replace(/_/g, ' ').replace(/\b\w/g, letter => letter.toUpperCase());

export const formatValue = (value: unknown): string => {
  if (value === null || value === undefined || value === '') return 'Not reported';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return Number.isInteger(value) ? value.toLocaleString() : value.toFixed(3).replace(/0+$/, '').replace(/\.$/, '');
  if (Array.isArray(value)) return value.length ? value.map(formatValue).join(', ') : 'None';
  if (typeof value === 'object') {
    const fields = Object.entries(value).map(([key, nested]) => `${humanize(key)}: ${formatValue(nested)}`);
    return fields.length ? fields.join(' · ') : 'None';
  }
  return String(value);
};

type PcapExportResult = PcapExportLifecycleResult;

const pcapTruncationReasonLabels: Record<string, string> = {
  OUTPUT_BYTE_LIMIT: 'output byte limit reached',
  SOURCE_BYTE_LIMIT: 'source scan byte limit reached',
  SOURCE_PACKET_LIMIT: 'source scan packet limit reached',
};

export const pcapDownloadNotice = (exported: PcapExportResult, label: 'filtered capture' | 'candidate PCAP') => {
  const matchedPackets = exported.matched_packet_count ?? 0;
  const exportedPackets = exported.exported_packet_count ?? matchedPackets;
  if (!exported.truncated) {
    const title = label === 'filtered capture' ? 'Filtered capture' : 'Candidate PCAP';
    return `${title} downloaded (${exportedPackets} packets).`;
  }
  const reasons = (exported.truncation_reasons ?? []).map(reason => pcapTruncationReasonLabels[reason] ?? reason).join(', ');
  const sourceOmission = exported.omitted_source_capture_count
    ? `, ${exported.omitted_source_capture_count} source capture(s) omitted`
    : '';
  return `Partial ${label} downloaded (${exportedPackets} of ${matchedPackets} matched packets; ${reasons || 'configured limit reached'}${sourceOmission}).`;
};
