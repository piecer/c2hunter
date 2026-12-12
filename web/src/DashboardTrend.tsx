type Bucket = { hour: string; count: number };

// Hourly bins are UTC boundaries, including the partially elapsed current hour.
function hourLabel(hour: string) {
  const date = new Date(hour);
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(5, 16).replace('T', ' ') : hour;
}

export default function DashboardTrend({ buckets }: { buckets: Bucket[] }) {
  if (!buckets.length) return <p className="muted">시간별 집계가 없습니다.</p>;
  const peak = Math.max(...buckets.map(bucket => bucket.count));
  const points = buckets.map(({ count }, index) => {
    const x = buckets.length === 1 ? 50 : index * 100 / (buckets.length - 1);
    return `${x},${100 - count * 100 / (peak || 1)}`;
  });
  return <div className="dashboard-trend">
    <div className="trend-scale">시간당 최대 <strong>{peak.toLocaleString()}건</strong><span>UTC · 첫 관측 기준</span></div>
    <svg role="img" aria-label="최근 24시간 시간별 신규 후보" viewBox="0 0 100 100" preserveAspectRatio="none">
      <defs><linearGradient id="trend-area" x1="0" y1="0" x2="0" y2="1">
        <stop stopColor="currentColor" stopOpacity=".35"/><stop offset="1" stopColor="currentColor" stopOpacity=".02"/>
      </linearGradient></defs>
      {buckets.length === 1 ? <path d={`M49,${peak ? 0 : 100}h2`} stroke="currentColor" strokeWidth="3" vectorEffect="non-scaling-stroke"/> : <>
        <polygon points={`0,100 ${points.join(' ')} 100,100`} fill="url(#trend-area)"/>
        <polyline points={points.join(' ')} fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke"/>
      </>}
    </svg>
    <div className="trend-scale">
      <time dateTime={buckets[0].hour}>{hourLabel(buckets[0].hour)}</time>
      {buckets.length > 1 && <time dateTime={buckets[buckets.length - 1].hour}>{hourLabel(buckets[buckets.length - 1].hour)}</time>}
    </div>
    <details>
      <summary>시간별 수치 보기</summary>
      <table aria-label="시간별 신규 후보 수">
        <thead><tr><th>시작 시각 (UTC)</th><th>신규 후보</th></tr></thead>
        <tbody>{buckets.map(({ hour, count }) => <tr key={hour}>
          <td><time dateTime={hour}>{hourLabel(hour)}</time></td><td>{count.toLocaleString()}</td>
        </tr>)}</tbody>
      </table>
    </details>
  </div>;
}
