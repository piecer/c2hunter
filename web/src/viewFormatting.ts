export const fmt = (value?: string) => value ? new Date(value).toLocaleString() : 'Not reported';

export const formatBytes = (value?: number) => {
  if (value === undefined) return 'Unknown size';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
};
