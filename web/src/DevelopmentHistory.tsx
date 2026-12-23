import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from './api';
import { captureAuthentication, currentAuthentication } from './authentication';
import { instant } from './publicationObservations';
import { useReportLanguage } from './reportLanguageContext';
import type { FlowLabel } from './useGuidanceSource';
import './developmentHistory.css';

type Source = { jobId: string; dataset: string };
type Revision = FlowLabel & {
  flow_snapshot: { sensor_id?: string; timestamp: string; payload_hash?: string };
  development_sample: NonNullable<FlowLabel['development_sample']>;
};
// The producer limits one approval to 40 KiB; leave space for the page envelope.
const pageSize = 5;

function verifiedRevision(row: Revision, source: Source) {
  const sample = row?.development_sample;
  const flow = row?.flow_snapshot;
  if (typeof source.dataset !== 'string' || !source.dataset.trim() ||
    row?.job_id !== source.jobId || row.dataset_id !== source.dataset ||
    typeof row.id !== 'string' || !row.id.trim() ||
    typeof row.flow_id !== 'string' || !/^[a-f0-9]{24}$/.test(row.flow_id) ||
    row.review_source !== 'ACCOUNT' || typeof row.created_by !== 'string' || !/^user:.+/.test(row.created_by) ||
    instant(row.created_at) === undefined || instant(flow?.timestamp) === undefined ||
    (flow.sensor_id !== undefined && typeof flow.sensor_id !== 'string') ||
    typeof row.note !== 'string' || !row.note.trim() || row.confidence !== 'CONFIRMED' ||
    (row.verdict !== 'C2' && row.verdict !== 'BENIGN') || sample?.schema !== 'flow-feedback-v1' ||
    sample.split !== 'DEVELOPMENT' || typeof sample.revision !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revision)) return false;
  if (sample.approval === 'LABEL') return sample.signature === null;
  return row.verdict === 'C2' && sample.approval === 'LABEL_AND_SIGNATURE' && sample.signature?.version === 1 &&
    typeof flow.protocol === 'string' && typeof flow.direction === 'string' &&
    sample.signature.protocol === flow.protocol && sample.signature.direction === flow.direction &&
    sample.signature.service_port === flow.service_port &&
    typeof flow.payload_hash === 'string' && /^[a-fA-F0-9]{64}$/.test(flow.payload_hash) && sample.signature.payload_hash === flow.payload_hash;
}

function HistoryPage({ source }: { source: Source }) {
  const ko = useReportLanguage() === 'ko';
  const t = (en: string, korean: string) => ko ? korean : en;
  const [page, setPage] = useState(1);
  const owner = captureAuthentication();
  const query = useQuery({
    queryKey: ['development-history', source.jobId, owner.epoch, source.dataset, page],
    retry: false, gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!currentAuthentication(owner, signal)) throw new Error('Review retired');
      const path = `/analysis-jobs/${encodeURIComponent(source.jobId)}/flow-labels?development_only=true&page=${page}&page_size=${pageSize}`;
      const data = await api.boundedRequest(path, { signal }) as { page: number; page_size: number; total: number; items: Revision[] };
      if (!currentAuthentication(owner, signal) || data?.page !== page || data.page_size !== pageSize ||
        !Number.isSafeInteger(data.total) || data.total < 0 || !Array.isArray(data.items) ||
        data.items.length !== Math.min(pageSize, data.total - (page - 1) * pageSize) ||
        !data.items.every(row => verifiedRevision(row, source)) ||
        new Set(data.items.map(row => row.development_sample.revision)).size !== data.items.length) {
        throw new Error('Invalid review history');
      }
      return data;
    },
  });
  if (query.isPaused) return <p role="status">{t('Approval history refresh paused.', '승인 기록 조회가 일시 중지되었습니다.')}</p>;
  if (query.isPending || query.isFetching) return <p role="status">{t('Reading approvals…', '승인 기록 조회 중…')}</p>;
  if (query.isError) return <p role="alert">{t('Approval history could not be verified.', '승인 기록을 확인할 수 없습니다.')}</p>;
  const { items, total } = query.data;
  return <>
    <p>{t('Historical approvals only. Later reviews may disagree. Not current verdicts or evaluation truth.', '과거 승인 이력입니다. 후속 검토와 다를 수 있으며 현재 판정이나 평가 정답이 아닙니다.')}</p>
    <p>{t('Dataset', '데이터셋')} · {source.dataset}</p>
    <ol start={(page - 1) * pageSize + 1}>{items.map(row => <li key={row.development_sample.revision}>
      <strong>{row.verdict}</strong> · {row.created_by} · {row.created_at}
      <p>{row.note}</p>
      <div>Flow {row.flow_id} · {row.flow_snapshot.sensor_id ?? t('Sensor not recorded', '센서 미기록')} · {row.flow_snapshot.timestamp}</div>
      {row.development_sample.signature && <div>{t('Offline signature', '오프라인 서명')} v1 · {row.development_sample.signature.payload_hash}</div>}
      <small>{t('Revision', '버전')} · <code>{row.development_sample.revision}</code></small>
    </li>)}</ol>
    <div className="pagination"><span role="status">{t('Revisions', '승인 기록')} {total ? (page - 1) * pageSize + 1 : 0}–{Math.min(page * pageSize, total)} / {total}</span>
      <button type="button" disabled={page === 1} onClick={() => setPage(page - 1)}>{t('Previous revisions', '이전 기록')}</button>
      <button type="button" disabled={page * pageSize >= total} onClick={() => setPage(page + 1)}>{t('Next revisions', '다음 기록')}</button>
    </div>
  </>;
}

export default function DevelopmentHistory(source: Source) {
  const [open, setOpen] = useState(false);
  const title = useReportLanguage() === 'ko' ? '개발용 자료 승인 이력' : 'Approved development history';
  return <section className="development-history" aria-label={title}>
    <button type="button" className="secondary" aria-expanded={open} onClick={() => setOpen(!open)}>{title}</button>
    {open && <HistoryPage source={source}/>}
  </section>;
}
