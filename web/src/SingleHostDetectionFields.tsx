import { useId } from 'react';

export default function SingleHostDetectionFields({ checked, onChange }: { checked?: boolean; onChange?: (enabled: boolean) => void }) {
  const helpId = useId();
  return <>
    <label className="check"><input type="checkbox" name="single_host_detection_enabled" aria-describedby={helpId} checked={checked} onChange={onChange ? event => onChange(event.currentTarget.checked) : undefined}/>Single-host detection (단일 호스트 탐지)</label>
    <div id={helpId} className="muted">
      <p>Off by default. Uses the existing composite beacon checks for periodic, small and stable traffic, checking each internal host independently even on shared external peers. Benign keepalives can cause false positives. Minimum internal hosts defines the multi-host criteria, not a global C2 gate; it stays at least 2. Port 443 receives no detection bonus.</p>
      <p>기본값은 사용 안 함입니다. 주기적·소량·안정적인 통신에 기존 복합 비콘 조건을 적용하며, 공유 외부 피어도 내부 호스트별로 독립 검사합니다. 정상 keepalive로 인한 오탐 가능성이 있습니다. 최소 내부 호스트는 다중 호스트 기준이며 전체 C2 탐지의 필수 조건이 아니고, 최솟값 2를 유지합니다. 443 포트에 탐지 가점을 주지 않습니다.</p>
    </div>
  </>;
}
