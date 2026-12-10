import { useId } from 'react';

export default function TargetIpField({ value, onChange }: { value?: string; onChange?: (value: string) => void }) {
  const helpId = useId();
  return <>
    <label>Target IP (분석 대상 IP)<input name="target_ip" type="text" autoComplete="off" spellCheck={false} aria-describedby={helpId} value={value} onChange={onChange ? event => onChange(event.currentTarget.value) : undefined}/></label>
    <div id={helpId} className="muted">
      <p>Optional exact IPv4 or IPv6 address, not a hostname, CIDR or zone ID. Matches either endpoint in both directions within retained traffic. Blank removes only the target IP restriction, not existing traffic selection; it cannot recover uncaptured packets.</p>
      <p>선택 항목: 정확한 IPv4 또는 IPv6 주소 한 개만 입력하세요. 호스트명, CIDR, zone ID는 사용할 수 없습니다. 보존된 트래픽에서 양방향의 어느 끝점과도 일치합니다. 비우면 대상 IP 제한만 해제하며 기존 트래픽 선택은 유지됩니다. 수집되지 않은 패킷은 복구하지 않습니다.</p>
      <p>Check Single-host detection separately for host-local beacons. Setting a target does not enable it or lower thresholds. Ports 80 and 443 are neither exempt from detection nor given a detection bonus; normal periodic traffic can still cause false positives.</p>
      <p>호스트별 비콘을 검사하려면 단일 호스트 탐지 옵션을 별도로 선택하세요. 대상 지정은 탐지 옵션이나 임계값을 변경하지 않습니다. 80·443 포트는 탐지 면제 대상이 아니며 가점도 없습니다. 정상 주기 통신도 오탐을 일으킬 수 있습니다.</p>
    </div>
  </>;
}
