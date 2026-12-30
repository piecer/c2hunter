import { useState } from 'react';
import { signatureWeightDefaults, type PayloadSignature, type SignatureWeightKey } from './payloadSignature';
import { useReportLanguage } from './reportLanguageContext';

const tiers: { key: SignatureWeightKey; ko: string; en: string }[] = [
  { key: 'exact_match_weight', ko: '포트 + 페이로드 일치', en: 'Port and payload' },
  { key: 'payload_only_weight', ko: '페이로드만 일치', en: 'Payload only' },
  { key: 'simhash_weight', ko: 'SimHash 유사', en: 'SimHash similarity' },
  { key: 'prefix_only_weight', ko: '접두부만 일치', en: 'Prefix only' },
];

export function SignatureWeightSummary({ signature }: { signature: PayloadSignature }) {
  const language = useReportLanguage();
  return <small lang={language}>{tiers.map(({ key, ...label }) =>
    `${label[language]} ×${signature[key] ?? signatureWeightDefaults[key]}`).join(' · ')}</small>;
}

function WeightField({ tier, initial }: { tier: typeof tiers[number]; initial: number }) {
  const language = useReportLanguage();
  const [draft, setDraft] = useState(String(initial));
  const value = Number(draft);
  const valid = draft !== '' && Number.isFinite(value) && value >= 0 && value <= 1;
  const points = Math.round(value * 80 * 100) / 100;
  const disabled = language === 'ko' ? '미적용' : 'Off';
  return <label>{tier[language]}
    <input name={tier.key} type="number" min="0" max="1" step="any" required value={draft}
      aria-label={tier[language]} onChange={event => setDraft(event.target.value)} />
    <small aria-live="polite">{!valid ? '0 – 1' : value === 0 ? disabled : `${points}${language === 'ko' ? '점' : ' pts'}`}</small>
  </label>;
}

export function SignatureWeightFields({ signature }: { signature: PayloadSignature }) {
  const language = useReportLanguage();
  const [reset, setReset] = useState(0);
  return <fieldset lang={language}>
    <legend>{language === 'ko' ? '서명 일치 가중치' : 'Signature match weights'}</legend>
    <p className="muted">{language === 'ko'
      ? '0~1 사이 배율을 입력하세요. 0은 해당 판정을 끕니다. 점수는 감점 및 분석별 가중치 적용 전 기준입니다.'
      : 'Set a multiplier from 0 to 1. Zero disables that match. Points are shown before deductions and run weights.'}</p>
    <div className="grid" key={reset}>{tiers.map(tier => <WeightField key={tier.key} tier={tier}
      initial={reset ? signatureWeightDefaults[tier.key] : signature[tier.key] ?? signatureWeightDefaults[tier.key]} />)}</div>
    <p className="muted">{language === 'ko'
      ? '구조가 유사할 때 SimHash와 접두부가 모두 일치하면 SimHash 배율만 사용합니다. 같은 서명으로 여러 흐름이 일치해도 가장 높은 배율을 한 번만 반영합니다.'
      : 'If both similarity checks pass, only the SimHash weight applies. Repeated hits for a signature use its highest active weight once.'}</p>
    <div className="actions"><button type="button" className="secondary" onClick={() => setReset(n => n + 1)}>
      {language === 'ko' ? '기본 배율 복원' : 'Restore default weights'}
    </button></div>
  </fieldset>;
}
