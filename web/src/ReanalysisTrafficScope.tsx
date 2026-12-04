import { Link } from 'react-router-dom';
import { useReportLanguage } from './reportLanguageContext';
import { readTrafficSelection, type TrafficReanalysisJob } from './reanalysisTrafficSelection';
import './reanalysisTraffic.css';

export default function ReanalysisTrafficScope({ job, work = false }: { job: TrafficReanalysisJob; work?: boolean }) {
  const selection = readTrafficSelection(job);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  if (selection === null) return <p role="alert" aria-label={t('Traffic selection unavailable', '트래픽 선택 확인 불가')}>{t('Saved traffic selection could not be verified. Coverage is unknown; source-dependent reanalysis is unavailable.', '저장된 트래픽 선택을 검증할 수 없습니다. 범위를 확인할 수 없으며 원본 의존 재분석을 사용할 수 없습니다.')}</p>;
  if (!selection) return null;
  return <section className="panel compact traffic-selection-scope" aria-label={work ? t('Work traffic scope', '작업 트래픽 범위') : t('Reanalysis traffic scope', '재분석 트래픽 범위')}>
    <h3>{t('Reanalysis traffic scope', '재분석 트래픽 범위')}</h3>
    <p>{selection.selected_flow_count} / {selection.source_flow_count} {t('flows', 'flow')} · {selection.selected_packet_count} / {selection.source_packet_count} {t('packets (selected / original)', '패킷 (선택 / 원본)')}</p>
    <p className="record-id"><Link to={`/analyses/${encodeURIComponent(selection.source_job_id)}`}>{t('Original traffic source', '원본 트래픽 작업')}: {selection.source_job_id}</Link></p>
    <p className="record-id">Dataset: {selection.source_dataset_id}</p>
    <p>{t('Include', '포함')}: {selection.include_filters.length ? selection.include_filters.map(group => JSON.stringify(group)).join(' OR ') : t('All', '전체')}</p>
    <p>{t('Exclude', '제외')}: {selection.exclude_filters.length ? selection.exclude_filters.map(group => JSON.stringify(group)).join(' OR ') : t('None', '없음')}</p>
    <p>{t('Selection does not change original capture limits, BPF, skipped packets or drop warnings. Uncaptured traffic cannot be restored.', '선택은 원본 캡처 제한, BPF, 건너뛴 패킷과 드롭 경고를 변경하지 않습니다. 수집되지 않은 트래픽은 복원할 수 없습니다.')}</p>
  </section>;
}
