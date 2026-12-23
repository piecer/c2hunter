import { useReportLanguage } from './reportLanguageContext';
import type { FlowLabel } from './useGuidanceSource';

type Props = {
  value: string; onChange: (value: string) => void; canApprove: boolean;
  signature: boolean; pending: boolean; verdict: FlowLabel['verdict'];
};

export default function DevelopmentApproval({ value, onChange, canApprove, signature, pending, verdict }: Props) {
  const ko = useReportLanguage() === 'ko';
  const t = (en: string, korean: string) => ko ? korean : en;
  if (verdict === 'UNKNOWN') return <p>{t('Uncertain: retain your reason only. This is not a benign verdict or a reference label.', '판정 보류: 사유만 기록합니다. 정상 판정이나 정답 라벨이 아닙니다.')}</p>;
  return <div className="development-approval">
    <label>{t('Development corpus', '개발용 검토 자료')}
      <select disabled={!canApprove || pending} value={value} onChange={event => onChange(event.target.value)}>
        <option value="OFF">{t('No development approval', '개발용 편입 승인 안 함')}</option>
        <option value="LABEL">{t('Approve this reviewed label', '이 판정을 검토하고 편입 승인')}</option>
        {signature && <option value="LABEL_AND_SIGNATURE">{t('Approve label and exact fingerprint', '판정과 정확 일치 서명을 검토하고 편입 승인')}</option>}
      </select>
    </label>
    {verdict === 'C2' && value === 'OFF' && <p>{t('Your choice for Create payload signature still applies to future detection.', '개발용 편입을 승인하지 않아도 Create payload signature 설정은 그대로 적용됩니다.')}</p>}
    <p className="muted">{t('A named analyst must confirm the evidence. Development only: no active rule, automatic training or final evaluation.', '개인 계정의 분석가가 근거를 확인하고 CONFIRMED를 선택해야 합니다. 개발 전용으로 탐지 규칙 활성화·자동 학습·최종 평가에 사용하지 않습니다.')}</p>
  </div>;
}
