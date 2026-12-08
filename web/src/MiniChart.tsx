export default function MiniChart({ values, label }: { values: number[]; label: string }) {
  const max = Math.max(...values, 1); const points = values.map((v, i) => `${i * (300 / Math.max(1, values.length - 1))},${100 - v / max * 90}`).join(' ');
  return <svg className="chart" viewBox="0 0 300 110" role="img" aria-label={label}><title>{label}</title><polyline points={points} fill="none" stroke="currentColor" strokeWidth="3"/><line x1="0" y1="100" x2="300" y2="100" /></svg>;
}
