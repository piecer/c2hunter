# C2Hunter 탐지 로직

## 1. 분석 계약

초기 MVP는 규칙·통계 기반이며 detector는 독립 모듈이다.

```python
class Detector:
    name: str
    version: str
    def analyze(self, context: AnalysisContext) -> list[Evidence]: ...
```

`AnalysisContext`는 dataset/time range, selected sensors, internal CIDRs, normalized Flow/event query, clock offsets, profile parameters, allowlist snapshot을 제공한다. `Evidence`는 candidate IP, type, detector/version, raw metric, 0 이상 contribution, 설명, 관련 host/sensor/time, 신뢰도·warning을 포함한다. detector는 최종 점수를 직접 덮어쓰지 않는다.

### 분석별 후보 선정 상한

`analysis.max_candidates`는 분석 한 번에서 저장할 최대 후보 수다. 기본값은 **100개**이며
**1~10,000의 정수**만 허용한다. 일반 분석과 PCAP 업로드의 고급 설정에서 지정할 수 있다.
재분석 API의 `max_candidates`를 생략하면 원본 설정을 상속하고, 지정하면 새 작업에만
적용한다. 옵션이 없는 구버전 대기 작업에는 기본값을 적용하지만 기존 저장 결과는 삭제하지 않는다.

Allowlist와 점수 정책을 적용한 뒤 `(-score, candidate_ip)` 순으로 상위 N개를 선정한다.
점수 기준의 예외인 `COMMUNICATION_STATUS`도 총 후보 수 상한에는 포함한다. 상세 traffic
집계·후보 직렬화·저장·자동 등록/TI 조회 전에 제한하며, Controller는 구버전 worker가
상한보다 많은 결과를 반환하더라도 저장된 작업 설정을 기준으로 다시 제한한다.

작업의 `candidate_selection`에는 `limit`, `eligible_count`, `selected_count`,
`omitted_count`, `truncated`가 기록된다. 상한으로 제외된 후보가 있으면 UI에 표시하지만,
정상적으로 완료된 분석을 실행 실패로 바꾸지는 않는다. 원본 flow와 관측 증거는 유지한다.
이 옵션은 탐지 계산량 전체나 별도 AI/BEHAVIOR 검토 풀을 제한하는 옵션이 아니다.

### 특정 IP 한 개 분석 / target IP

새 C2 분석의 `analysis.target_ip`에 IPv4 또는 IPv6 주소 한 개를 지정하면 해당 주소가
송신 또는 수신 끝점인 트래픽만 탐지·점수 계산에 사용한다. LIVE/HISTORICAL,
staged PCAP 업로드와 legacy PCAP query에서 지원한다. 호스트명, CIDR, zone ID,
빈 문자열은 허용하지 않으며 IPv6 주소 표기는 정규화한다. 포트는 제한하지 않는다.

- UI의 `Target IP (분석 대상 IP)`는 선택 항목이다. 단일 호스트 비콘 탐지를 원하면
  `Single-host detection (단일 호스트 탐지)`도 별도로 선택한다. 대상 IP 지정 자체는
  탐지 임계값을 낮추거나 다중 호스트 근거를 만들어내지 않는다.
- 재분석 요청의 최상위 `target_ip`를 생략하면 부모 설정을 상속한다. 다른 주소로
  교체할 수 있고, 명시적 `null`은 대상 제한만 해제한다. 기존 `traffic_selection`이
  있다면 그 입력과의 교집합에 적용되며, 대상 해제는 해당 필터를 초기화하지 않는다.
- 원본 raw 기록·PCAP·수집 범위/누락 경고는 보존한다. 표시된 작업 flow/packet 합계는
  보존 데이터 전체이며 대상에 일치한 분석 입력 수를 뜻하지 않는다. 내부 IP를 지정하면
  그 호스트가 접촉한 여러 외부 피어가 후보로 나올 수 있다.
- 일치하는 데이터가 없으면 빈 입력/후보 0개가 된다. 이는 해당 IP가 안전하다는 뜻이
  아니다. 주소, 수집 범위, 기존 필터와 단일 호스트 옵션을 함께 확인해야 한다.
- 다른 모듈에서는 주소 지정을 거절한다. 초기 요청의 비어 있는 대상은 기존 직렬화
  기본값을 바꾸지 않는다. 같은 요청 키로 다른 대상을 지정하면 충돌로 거절한다.
- 대상 선택은 캡처 BPF를 바꾸거나 수집하지 않은 트래픽을 복구하지 않는다.
- 일반 Flow 조회는 보존된 원본을 유지한다. API에서 탐지 범위와 같은 입력만 조회하려면
  `GET /api/v1/analysis-jobs/{job_id}/flows?analysis_scope=true`를 사용한다. 이후의
  `candidate_ip` 등 조회 필터는 선택된 범위 안에 적용하며 원본 기록은 변경하지 않는다.

### C2 재분석 입력 선택 / reanalysis traffic selection

`POST /api/v1/analysis-jobs/{job_id}/reanalyze`의 선택적 `traffic_selection`은
**보존된 C2 raw Flow/packet 기록에서 새 detector 입력을 선택**한다. Flow 표의 현재
페이지나 표시용 projection을 분석하지 않으며, PCAP 재수집·임의 BPF 실행이 아니다.
DDoS/network 분석 및 공유 `analysis` 설정에는 이 옵션을 추가하지 않는다.

```json
{
  "idempotency_key": "new-reanalysis-request",
  "traffic_selection": {
    "include_filters": [{"candidate_ip": "10.0.0.0/24", "protocol": "TCP", "port": 443}],
    "exclude_filters": [{"candidate_ip": "10.0.0.9"}]
  }
}
```

- 기존 Flow review와 같은 endpoint IP/IPv4·IPv6 CIDR, protocol, service `port`,
  `source_port`, `destination_port`, `direction`, `has_payload` 조건을 사용한다.
  그룹 내부는 AND, include 그룹 사이는 OR이며 exclude 일치는 항상 우선한다.
  Endpoint는 양쪽 주소를 검사하고 service port는 요청·응답 방향을 모두 유지한다.
- Include/exclude는 각각 최대 20개 그룹이다. 원시 목록 크기를 모든 member 검증 전에
  제한한다. Port는 JSON 정수, payload 조건은 JSON boolean이어야 한다.
  빈/알 수 없는 그룹과 명시적 `null`은 거절한다. 저장 criteria에는 정규화된 활성 필드만 둔다.
- 생략하면 부모의 입력과 선택 metadata를 그대로 상속한다. 한 번도 선택하지 않은
  legacy 부모의 생략 동작은 변경하지 않는다. 명시적 criteria는 이미 좁혀진 부모가 아니라
  metadata의 **원래 전체 보존 작업 한 개**를 대상으로 교체한다. `{}` 또는 두 빈 목록은
  그 전체 보존 입력으로 복원한다. 캡처 당시 누락된 traffic까지 복원하지는 않는다.
- 선택된 부모의 상속은 원본 root가 삭제돼도 부모의 자체 raw snapshot으로 가능하다.
  교체/복원에는 동일 dataset/C2 module의 미선택 원본 작업이 남아 있어야 한다.
  조상 chain을 탐색하거나 필터된 부모를 전체 입력으로 취급하지 않는다.
- Public/stored `traffic_selection`은 `version: reanalysis-traffic-selection-v1`,
  `source_job_id`, `source_dataset_id`, `include_filters`, `exclude_filters`,
  `source_flow_count`, `selected_flow_count`, `source_packet_count`, `selected_packet_count`만
  포함한다. Flow 수는 선택된 raw 기록 수, packet 수는 그 기록의 관측 packet 합계다.
  선택 count는 원본 count를 넘지 않으며, 상속 시 부모의 실제 raw 수/packet 합계와
  엄격한 정수 metadata를 검증한다. 잘못된 metadata는 legacy로 fallback하지 않는다.
  새 scope의 네 count는 Web과 같은 JSON-safe 정수 상한 **9,007,199,254,740,991**을
  지키며 source job/dataset ID는 각각 최대 512 UTF-16 단위다. 정규화된 endpoint와
  protocol도 Web과 같은 각각 128/32 UTF-16 단위 상한을 적용한다.
  상한을 넘는 source/saved scope는
  할당 전에 `REANALYSIS_SELECTION_SOURCE_UNAVAILABLE`로 거절하고 반올림·clamp하지 않는다.
  이 제한으로 기존 Flow/capture admission이나 미선택 생략 동작을 변경하지 않는다.
- 부모는 변경하지 않는다. `dataset_id`는 원래 provenance이고, **자식 job ID가 선택된
  raw 기록을 소유**한다. TCP/TLS/payload/packet evidence를 유지하며 worker/inline 모두
  같은 snapshot을 소비한다. Capture BPF, cap/drop/skip/partial 경고와 원래 source coverage는
  별도로 보존한다. 입력을 좁혀도 coverage가 완전해지거나 single-host 탐지가 자동 활성화되지 않는다.

선택 source는 `COMPLETED` 또는 `PARTIALLY_COMPLETED`여야 한다. 미완료 source는
409 `REANALYSIS_SELECTION_SOURCE_NOT_FINAL`, 원본 누락·불일치·손상은
409 `REANALYSIS_SELECTION_SOURCE_UNAVAILABLE`, 일치하는 raw 기록이 없으면
422 `REANALYSIS_NO_MATCHING_TRAFFIC`으로 **할당/예약/queue 전에** 거절한다.
비-C2 명시적 선택은 422 `INVALID_REANALYSIS_TRAFFIC_SELECTION`이다.

새 C2 재분석은 선택 생략도 포함해 route/parent/정규화된 요청과 inherit-versus-replace
의도를 private `reanalysis_request_binding`으로 묶는다. 동일 retry는 source가 삭제돼도
기존 winner를 먼저 반환하고, filter/override/parent/route가 달라지면
409 `REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT`이다. 모든 생성 route의 early replay와
예약 race loser에 같은 검사를 적용한다. 기존 unbound 요청은 수정하지 않으며 새 명시적
선택으로 legacy winner를 채택할 수 없다. DDoS의 기존 생략 요청 hash는 유지한다.
인증 lifecycle 예약은 repository winner lock/transaction 안의 `before_create` callback에서만
수행하므로 idempotency loser에는 별도 auth job link/lifecycle event가 생기지 않는다.

## 2. 전처리

1. **범위 제한**: job의 시간·센서 범위에서 저장한 Flow snapshot을 정규화하고 분석 조건으로 제한한다. 일반 C2 경로는 Flow 목록을 메모리에 구성하며 end-to-end streaming query가 아니다.
2. **IP 역할 분류**: configurable internal CIDR에 포함된 endpoint를 내부로 본다. 사설·공인 대역 모두 허용한다. 양쪽/어느 쪽도 불명확하면 confidence를 낮추고 임의 추정하지 않는다.
3. **방향 정규화**: sensor direction을 우선하며 `UNKNOWN`은 그대로 유지한다. 명령-공격 detector는 확정 방향만 강한 근거로 사용한다.
4. **시계 상태와 보정 경계**: heartbeat 시계 차이에 따른 센서 `DEGRADED` 평가는 구현되어 있다. 다만 일반 Controller/worker C2 분석 경로는 heartbeat offset을 detector context에 전달하지 않는다. 명시적 clock-offset context의 보정·경고를 일반 분석의 자동 보장으로 해석하지 않는다.
5. **중복 제거 경계**: canonical packet과 sensor observation을 분리하는 `deduplicate_observations()` helper는 있으나 일반 Controller/worker C2 분석 경로에서 호출하지 않는다. 해당 경로의 packet-level deduplication은 보장하지 않는다.
6. **후보 universe**: 내부↔외부 Flow의 외부 IP를 후보로 만든다. internal/allowlist 명시 제외 대상은 suppression 통계만 남긴다.
7. **TCP 세션 gate**: TCP는 내부 endpoint의 `SYN && !ACK` 시작 또는 handshake/양방향 ACK·Payload로 성립한 세션만 일반 detector 입력에 포함한다. inbound SYN/ACK/NULL scan과 RST 응답만 존재하는 연결은 후보 입력에서 제외한다. 외부가 시작한 짧은 no-payload full-connect가 다수 내부 host로 확산되면 connect scan으로 추가 억제한다. 동일 5-tuple의 주기적 outbound SYN-only 재시도는 일반 C2 evidence와 분리해 통신 상태 evidence로 보존한다. 구버전 Flow처럼 TCP flag metadata가 없는 기록은 기본적으로 호환 모드로 유지한다.
8. **time bucket/feature**: 외부 IP·내부 host·sensor·protocol/port별 count/bytes/size/fingerprint 시계열을 bounded bucket으로 집계한다.

## 3. Detector

### 3.1 COMMON_DESTINATION (최대 20)

외부 IP별로 고유 내부 IP 수, 연결 수, 센서 수, 지속 시간, host당 평균 연결 수, 공통 port 비율, 공통 payload fingerprint 비율을 계산한다.

- `minimum_distinct_clients` 미만이면 이 detector는 Evidence를 생성하지 않는다.
- 최소 고유 내부 host 수를 충족하면 기본 contribution 20을 부여한다. 반복·port/fingerprint
  비율과 duration은 설명용 지표이며 현재 contribution 계수가 아니다.
- 단일 host만 관찰되면 최대 -20 감점 대상이다.
- DNS/NTP/CDN/cloud/업무 서버는 후처리 감점 또는 제외한다.

Evidence metrics: distinct hosts, connections, sensors, duration, connections/host, dominant port ratio, fingerprint ratio.

### 3.1.1 TCP_SESSION_QUALITY (최대 15, 단독 후보 생성 금지)

TCP flag를 단순 ACK 총계가 아니라 `SYN-only`, `SYN+ACK`, `ACK without SYN/RST`로 나눠 저장한다.

- 내부→외부 `SYN && !ACK`: 내부에서 시작한 연결로 최대 5점
- `SYN → SYN+ACK → ACK`, 양방향 ACK 또는 양방향 Payload/ACK: 성립 세션으로 최대 10점
- `RST+ACK`는 ACK-only로 세지 않는다.
- 외부→다수 내부 host의 SYN-only 흐름과 내부 RST 응답만 존재하면 scanning으로 제외한다.
- 외부 시작 세션이 ACK까지 완료돼도 payload 없이 4 packet 이하로 끝나는 연결이 기본 8개 이상 내부 host에 80% 이상 확산되면 full-connect scan으로 억제한다.

이 evidence는 다른 detector가 이미 지지하는 Candidate에만 결합하며 정상 outbound TCP 연결 자체로 후보를 만들지 않는다.

### 3.1.2 TCP 통신 재시도 상태 (C2 contribution 0)

Sensor는 동일 방향 5-tuple에서 SYN-only packet의 flow-start 상대 offset과 TCP initial sequence를
최대 16개 보존한다. PCAP packet-level 분석도 packet timestamp와 TCP sequence를 같은 계약으로
변환한다. 기본 detector는 동일 sequence의 최소 4회 SYN 전송(3 interval), 500~120,000ms
범위에서 최소 interval을 기준으로 최대 8배까지의 비감소 정수 배수와 250ms 또는 20% 중 큰 tolerance를
허용한다. 따라서 2초 고정 재전송과 2/4/6초 backoff를 인식하지만 source port나 initial
sequence가 바뀐 별도 application connect는 하나의 retransmission episode로 합치지 않는다.
Interval 최소·최대 경계는 microsecond 원값으로 먼저 검사하며 millisecond 반올림으로 경계를
통과시키지 않는다.
같은 sequence가 나중에 재사용되어 cadence가 reset되더라도 이미 완성된 유효 retry prefix는
보존하고 이후 구간을 새 cadence segment로 평가한다.
다른 sequence가 같은 tuple의 retry 관측 사이에 나타나면 기존 sequence train도 그 경계에서
분할해 중간 application attempt의 응답을 앞선 retry에 귀속하지 않는다.
Episode 뒤 grace window 안에서 다른 initial sequence의 새 outbound SYN이 시작되면 그 시각에서
이전 episode의 response correlation을 종료해 후속 연결 결과가 과거 retry 결과를 바꾸지 않게 한다.
다른 sequence가 episode 마지막 SYN과 동일 timestamp에 있어도 새 attempt 경계로 처리한다.
같은 Sensor aggregate에 이전 retry와 새 sequence가 함께 있으면 aggregate-level ACK/Payload 결과를
이전 episode에 귀속하지 않고 response timing을 approximate로 표시한다.
별도 response aggregate도 새 sequence 경계에 걸쳐 있으면 내부 flag 시각을 확정할 수 없으므로
그 aggregate의 ACK/SYN-ACK/RST/Payload를 이전 episode outcome에 사용하지 않는다.
새 sequence가 없어도 aggregate가 response deadline 뒤까지 이어지면 deadline 이후일 수 있는
ACK/RST/Payload를 outcome에 사용하지 않고 response timing을 approximate로 표시한다.
분석 시 connection당 최대 4,096 observations, 64 episodes와 4,096 response rows만 처리하고
candidate당 최대 64개, analysis 전체 최대 512개의 retry evidence만 생성하며 evidence 하나에는
최대 15개 interval을 노출한다. 예산 초과, legacy metadata 누락 또는 truncated
telemetry는 기존 C2 입력을
제거하지 않는 fail-open으로 처리한다. 분석 예산 초과는 score 0의
`TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE` operational evidence로 명시한다.
정확히 64개/512개인 경우는 complete이며 다음 evidence가 실제로 초과할 때만 마지막 상세 항목을
bounded incomplete marker로 교체한다.
Response row 예산이 잘리면 bounded prefix에서 관찰된 응답은 보존하고
`response_correlation_truncated` warning으로 나머지 상관분석의 불완전성을 표시한다. Sensor
aggregate는 시작 시각뿐 아니라 duration이 retry episode와 겹치는지도 확인한다.

- SYN-ACK 뒤 ACK 또는 양방향 ACK/Payload: outcome `ESTABLISHED_OBSERVED`
- SYN-ACK만 관측: outcome `PEER_RESPONSE_OBSERVED`
- inbound RST: outcome `REFUSED_OR_RESET_OBSERVED`
- outbound ACK만 관측: outcome `LOCAL_ACK_OBSERVED`; peer 응답을 직접 관측한 것으로 간주하지 않음
- 완료 신호 미관측: outcome `NO_COMPLETION_OBSERVED`; 통신 불가를 확정하지 않음

Operational evidence는 C2 점수와 detector weight에 영향을 주지 않고 `candidate_kind`를
`COMMUNICATION_STATUS`로 표시한다. 최소 C2 score가 높아도 통신 상태 후보는 유지한다.
Minimum score 우회는 순수 `COMMUNICATION_STATUS`에만 적용하고 mixed `C2` candidate는 일반
threshold를 그대로 적용한다.
Mixed candidate에서도 operational evidence의 host, sensor, metrics는 C2 감점·가점 계산에
사용하지 않으며 전체 관측 표시에만 보존한다.
같은 peer에 별도의 payload/UDP/성립 TCP 근거가 있으면 해당 근거는 그대로 C2 분석에 사용한다.
운영 후보만으로 AI의 `SUSPICIOUS`/`LIKELY_C2` verdict를 허용하지 않으며 자동 TI enrichment나
MISP management registration 대상으로도 사용하지 않는다.
Analyst가 수동 TI lookup을 실행해도 그 결과가 operational candidate를 자동 MISP export,
`CONFIRMED_C2` verdict 또는 response action으로 전환하지 않는다.

### 3.2 PERIODIC_BEACON (최대 15)

TCP 자격·control flood 억제를 통과한 event를 내부 host, sensor, protocol, 외부 service port,
방향별 시간열로 나눈 뒤 timestamp를 정렬해 inter-arrival time을 계산한다.
재접속마다 바뀌는 client ephemeral port는 시간열을 나누지 않는다.
최소 표본은 각 시간열에서 요청의 `periodicity_min_samples`(기본 5)를 만족해야 한다.
UNKNOWN/BIDIRECTIONAL 기록도 내부망 기준으로 식별한 송신·수신 측을 분리하고,
명시적 방향 기록과는 별도 시간열로 유지한다.

이 분리는 443에서도 요청 30초 간격에 응답 +1초가 추가됐을 때 간격을 1초·29초로
혼합하여 비콘 근거가 사라지는 문제를 방지한다. 443 자체에 추가 점수를 주지는 않는다.
원본 양방향 기록은 그대로 유지하며 TCP 세션 품질 등 다른 detector에서도 사용한다.
CV가 낮고 독립 event가 많은 시간열을 우선하며, 동률은 표본 수와 시간열 식별자 순서로 결정한다.
선택한 주기와 일치하는 regular 시간열만 evidence의 표본·크기·sensor 집계에 포함하고,
host는 중복 없이 센다. 여러 시간열이 있어도 후보당 evidence는 하나이며 최대 15점이다.
주기 일치 판정은 표시용 반올림 전의 실제 간격으로 수행한다.

packet 단위 TCP에서는 handshake·ACK와 여러 data packet이 한 번의 통신에 섞일 수 있다.
원래 시간열이 비주기적일 때만, TCP flag가 관측되고 각 기록이 packet 1개·duration 0인
시간열에 한해 gap 크기 차이로 burst를 한 번 분할한다. 최대 burst 길이는 2초이며,
burst 사이 idle은 최대 burst 길이의 5배 이상이어야 한다. 각 event에 payload가 있어야
하고 독립 event 수가 최소 표본 조건을 만족해야 한다. 주기가 잘 나오도록 여러 분할을
탐색하지 않는다. 길거나 겹치거나 구분이 불확실한 burst는 이 보완 경로에서 제외한다.
`sample_count`는 실제 관측 행 수, `event_count`는 주기 계산의 독립 event 수다.
event에 포함된 control/data 기록은 크기·내용·packet 수 계산에서 버리지 않는다.

계산값:
- mean/std inter-arrival, coefficient of variation(CV)
- 반복 횟수, duration, lag autocorrelation
- packet-size CV/반복성
- host별 dominant period와 sensor 집합

평균 간격 대비 jitter가 ±10~30%인 패턴을 허용한다. 단일 host regularity, 여러 host의 period 일치율, 장기 지속성, size 유사성, multi-sensor 재현성을 결합한다. 완전 고정 간격만 탐지하도록 equality 비교하지 않는다.

Evidence metrics: sample count, period, jitter/CV, autocorrelation, size similarity, matching hosts/sensors.

### 3.2.1 SINGLE_HOST_BEACON (최대 35)

기존 다중-host 중심 탐지의 사각지대를 보완한다. 한 내부 host만 관찰되더라도 최소 5개
방향별 시간열의 표본, interval CV ≤0.30, event당 평균 packet count ≤10을 만족하고 동일 Payload hash 비율이
60% 이상이거나 packet-size CV가 0.20 이하이면 복합 beacon evidence를 만든다.
이 evidence가 있는 단일 host 감점은 -10으로 완화한다. 따라서 낮은 점수까지 표시하는
hunting 설정에서는 단일 감염 초기 단계도 검토할 수 있다.

packet 단위 시간열이 위의 보수적인 burst 분할을 통과한 경우에는 추가로 event 간
전체 byte 합계와 payload 길이 합계의 CV를 검사한다. 두 CV가 모두 0.20 이하이면
동일 Payload hash/packet-size 조건을 보완할 수 있다. 작은 ACK와 큰 data packet이
매번 같은 형태로 반복돼도 개별 packet 크기가 다르다는 이유만으로 놓치지 않기 위함이다.
평균값이 0이거나 관측이 부족한 경우 안정성 근거로 사용하지 않으며, 기존 event당
packet 제한과 주기·TCP·대용량 정책을 유지한다. 일반 집계 Flow의 의미는 바꾸지 않는다.
원래 `size_coefficient_of_variation`은 그대로 두고, event의 전체 byte와 payload CV는
각각 `event_size_coefficient_of_variation`, `event_payload_coefficient_of_variation`으로
별도 기록한다. 이는 포트 80/443의 예외 처리가 아니라 모든 포트에 같은 기준을 적용한다.

각 시간열에서 주기와 Payload/크기 조건을 함께 확인하고, 위 우선순위로 통과한 하나만
선택한다. 응답 burst나 다른 service의 크기를 해당 시간열의 통계에 섞지 않으며,
여러 시간열이 통과해도 최대 35점은 중복 가산하지 않는다.
주기 비콘 detector의 의미 버전은 `1.3.0`, 단일 호스트 복합 비콘은 `1.5.0`이다. TCP gate, allowlist, 최소 후보 점수와
`max_candidates`는 그대로 적용한다. 기존 완료 결과는 자동 갱신하지 않으므로 새 로직을
적용하려면 재분석해야 한다.

규칙적인 정상 HTTPS polling도 같은 주기·크기 패턴을 보이면 후보가 될 수 있다.
비콘 점수는 악성 확정이 아니라 조사 우선순위다. 정상 서비스의 명시적 allowlist와
도메인·인증서·Payload 등 추가 근거를 함께 확인하며, 포트 443만으로 정상 또는 악성을
판정하지 않는다.

Evidence metrics: sample/event count, period/CV, payload stability, size CV, average packets per event, sensors.

#### 작업 내부의 반복 통신 비교 (오프라인 진단 전용)

`c2hunter_controller.beacon_shadow.compare_job(job)`은 이미 승인된 `service-v1` C2 작업의
전체 스냅샷을 입력받는다. 한 번의 기존 평가에서 저장된 예외 목록·정책 시각·최소 점수와
후보 상한을 사용한다. 반환값의 `order.baseline`은 그 조건으로 다시 계산한 선택이지,
최초 게시 이력이나 분석가의 현재 판정이 아니다. `cadence_only`는 주기만 쓴 대조,
`shape_only`는 크기·응답까지 확인한 대조다. `order.comparison`은 여기에 별도의
분석가 확인 근거까지 요구한다. 어느 비교도 실제 탐지기, 저장 점수,
게시 순위나 기본 설정에 반영하지 않는다. 작업 간 이력도 조회하지 않는다.

- `job-beacon-v1`은 peer·내부 호스트·센서·프로토콜·서비스 포트별로 TCP 억제 후의
  수치 관측을 사용한다. 같은 방향과 클라이언트 포트에서 실제 burst 간 공백이 50ms
  이하면 먼저 합친다. 행이 나뉜 시각이나 패킷 수를 독립 표본으로 쓰지 않는다.
  `observed_count`는 알려진 양방향 원시 burst 수, `retained_count`는 병합 전 보존 수다.
  합계 128개를 넘으면 해당 stream을 비우며, 잘린 앞부분을 평가하지 않는다.
- 종료 시점 기준 15분·1시간·24시간 창마다 실제 관측 가능한 길이, 유효 송신 수,
  응답 수, 클라이언트 포트 수, 간격 및 방향별 크기의 중앙값·중앙절대편차를 제공한다.
  포트 수가 연결 수를 증명하지는 않는다. 창별 표본이 `max(5, periodicity_min_samples)`
  미만이면 `INSUFFICIENT_SAMPLES`이며 판정은 `None`이다. 후보 주기는 창마다 최대 5개,
  간격은 최대 4배까지 비교한다. 표본 수, 응답 수, 짧은 창 순으로 한 창만 선택한다.
- 요청이 끝난 뒤 2초 안에 시작해 같은 클라이언트의 다음 요청 전에 끝난 유일한
  응답만 센다. 방향별 크기와 응답까지 일정해도 정상 polling과 구별되지 않을 수 있다.
  수집 손실·시계 미확인·누락·불완전 표본·모호한 응답은 관련 판정이나 비교를 제한한다.
  숫자를 온전히 관측했지만 상위 프로토콜 헤더만 해석하지 못한 경우와 구분한다.
- 전체 적격 목록에서 연속한 같은 점수의 C2 후보만 비교한 뒤 저장된 상한을 적용한다.
  기존 주기·단일 호스트 근거가 있거나 실제 승자와 동일한 단일 범위·시간을 입증할 수
  없으면 추가 우선순위를 주지 않는다. 추가 점수는 0이다. `matched_scopes`는 해당
  형태 조건을 충족한 범위이며 선택 결과나 악성 확정 건수가 아니다.
- `order.comparison`은 저장 당시 서명 목록의 고정값이 검증되고 동일 범위의 승자에
  양의 가중치와 기여를 가진 분석가 승인 `EXACT` 일치가 남은 경우에만 동점을 조정한다.
  이 근거가 없는 형태 일치는 `POLLING_PRIORITY_WITHHELD`로 남기며 후보를 제거하지 않는다.
  동일 작업 안에서만 부모 수치와 관측 문자열이 모두 같은 해석을 최대 128건 재사용한다.
  각 행의 관측량·시간 한도는 독립 적용하며 창별 실제 관측 길이도 보존한다.

`controller/tests/test_beacon_validation.py`는 합성 관측의 주소 순서를 맞바꾸어 Worker
기준과 비교한다. 형태만으로는 정상 polling도 똑같이 순위가 오른다. 독립 근거가 없으면
구별 불가능한 대조군 양쪽의 추가 상승을 함께 보류한다. 실제 오탐률을 측정한 결과가 아니다.

#### 단일 호스트 기준 탐지 옵션

`analysis.single_host_detection_enabled`는 기본값이 `false`인 선택 옵션이다.
LIVE/HISTORICAL 생성과 PCAP 업로드의 C2 고급 설정에서 켜거나, 완료된 데이터셋을
재분석할 때 변경할 수 있다. JSON API는 실제 boolean만 허용한다. 재분석에서 생략하면
원본 설정을 상속하고, 명시적인 `false`는 해제한다. 기존 완료 결과와 원본 관측은 바꾸지 않는다.

- 기본값에서는 한 외부 IP에 내부 호스트가 하나인 경우에만 복합 비콘을 검사한다.
  켜면 같은 외부 IP에 다른 호스트가 접속해도 호스트별 방향·sensor·protocol·service port
  시간열의 주기/저용량/Payload 또는 크기 조건을 독립적으로 검사한다.
- 표본을 여러 호스트에서 모아 최소 표본을 채우지 않으며, 여러 호스트가 조건을 통과해도
  후보당 최상위 복합 비콘 하나만 보존하고 기존 35점 상한을 유지한다.
- 복합 비콘이 확인된 단일 호스트 후보에 한해서 기존 -10점 감점을 제외한다.
  `SINGLE_HOST_HUNTING_MODE` 0점 조정으로 이 정책을 기록한다. 복합 비콘이 없는
  단일 호스트 근거에는 기존 -20점 감점을 유지한다. TCP 품질·주기 근거가 있는
  단방향 443 회귀 시나리오는 기본 45점, 옵션 사용 시 55점으로 최소 50점 기준을 통과한다.
- `minimum_distinct_clients`는 여전히 다중 호스트 탐지기의 기준이며 최소 2를 유지한다.
  이를 1로 낮추거나 포트 443에 가산점을 주지 않는다. allowlist, TCP gate와 제어 패킷
  플러드 억제, 최소 점수, 가중치, 후보 수 제한, 대용량 감점/상한도 유지한다.

옵션으로 생성한 복합 비콘에는 `detection_scope=HOST`, `internal_host`, `service_port`와
`single_host_hunting_mode`, `benign_periodic_traffic_possible` 경고를 보존한다.
정상 HTTPS polling/keepalive도 통과할 수 있으므로 악성 확정이나 TLS 복호화 결과가 아니다.
정상 트래픽 비교와 추가 근거 검토가 필요하다.

### 3.2.2 ANALYST_PAYLOAD_SIGNATURE (최대 80)

분석가가 `C2`로 라벨링한 Flow에서 승인한 Payload signature를 새 분석 시점에 snapshot해
적용한다. protocol과 direction은 필수 조건이며, 외부 서비스 포트는 일치 강도를 결정한다.

- 등록 포트 조건을 만족하고 서명이 첫 번째 또는 마지막 non-empty Payload SHA-256과 같으면
  `EXACT`: 기본 contribution 80, confidence 1.0, action `alert`.
  Evidence의 `matched_payload_position`에 `FIRST`/`LAST`를 기록한다. Structural 특징은 첫 Payload 기준이다.
  분석가가 확인한 동일 payload의 재관찰이므로 단일-host/표본 부족 감점을 적용하지 않는다.
- 등록 포트가 다르거나 관측되지 않아도 첫 번째 또는 마지막 전체 해시가 같으면
  `PAYLOAD_ONLY`: 기본 80 × 0.2 = 16점, confidence 0.2, action `monitor`. 이 모드가 여러 건이면
  최대 기여도 하나만 반영하며 감점은 유지한다. 포트만 일치하거나 다른 포트에서 구조만 비슷하면 0점이다.
- 등록 포트 조건을 만족하면서 전체 해시는 다르지만 (접두부 또는 64-bit SimHash), 길이, entropy 조건을 만족하면
  `STRUCTURAL`: 기본 contribution 60, confidence 0.7, action `monitor`. 단일-host 감점은 유지한다.

서명 편집에서 정확 일치·페이로드만 일치·SimHash 유사·접두부만 일치 배율을 각각 0~1로 설정한다.
구조 유사 두 조건을 모두 충족하면 SimHash 배율만 쓴다. 0은 해당 판정을 비활성화한다.
한 상대 IP와 같은 서명에는 가장 높은 배율 한 종류만 적용한다. 유형 상한 뒤에 실행별 탐지 가중치를 적용한다.

원문 Payload는 signature에 저장하지 않는다. Evidence에는 signature ID/version, match mode,
길이·entropy 차이, SimHash Hamming distance와 적용 threshold를 보존한다. 완료된 분석에는
새 signature를 소급 적용하지 않고 reanalysis를 생성한다. 상세 계약과 안전 경계는
[분석가 주도 탐지 명세](human-guided-detection.md)를 따른다.

### 3.3 SYNCHRONIZED_COMMUNICATION (최대 15)

외부 IP별 접속을 configurable window(기본 2초)로 묶는다. 한 window의 distinct host 수와 sensor 수를 세고 같은 패턴이 반복되는 횟수를 계산한다. 한 번의 우연한 burst보다 반복 cluster에 높은 점수를 준다. clock tolerance를 window에 반영하되 skew warning이 있으면 confidence를 낮춘다.

Evidence metrics: window seconds, synchronized hosts, event count, repetition count, sensors, observed spread.

### 3.4 COMMAND_ATTACK_CORRELATION (최대 25)

명시적 `INBOUND`/`OUTBOUND` 방향을 사용하는 packet-count 상관 탐지다. 기본 `legacy` 동작은 다음과 같다.

1. 같은 송신 후보의 `INBOUND` 관측이 최소 내부 host 수를 충족하면 가장 이른 시각을 seed로 사용한다.
2. seed 후 고정 1~30초 안에 같은 host들이 후보 외의 목적지로 보낸 `OUTBOUND` 관측을 모은다.
3. 가장 많은 관측 행을 가진 target IP/port/protocol 조합의 packet 수를 계산한다. Baseline은
   seed 직전 30초 동안 같은 host들이 그 target IP로 보낸 packet 수다.
4. `attack_packets / max(1, baseline_packets) >= 3`이고 target IP에 통신한 host 수가
   최소 기준을 충족하면 기본 contribution 25를 부여한다.

`legacy`는 요청의 `command_correlation_window_seconds` 대신 위 고정 창을 쓴다.
`service-v1`의 명령 근거(`2.0.0`)는 동일 송신 IP·프로토콜·서비스 포트의 각 수신 시각부터
1초 이내에 관측한 호스트별 첫 명령을 사용한다. 호스트 자신의 명령 기준 `[1,W]`초 효과와
`[-W,0)`초 기준선을 같은 대상 IP·포트·프로토콜 및 실제 참여 호스트로 비교한다. W는 요청값
(기본 10, 최대 30)이다. 최소 호스트 수와 3배 증가를 만족하는 대상 가운데 참여 호스트 수,
증가 비율, 패킷 수, 이른 시작 시각, 서비스·대상 순으로 IP당 근거 하나만 채택한다.
시작 시각은 IP당 128개, 작업당 2,048개, 대상은 구간당 2,048개, 누적 방문 예산은 131,072다.
초과하면 일부만 채점하지 않고 기존 명령 탐지로 돌아간다. 명령 자체를 해독하거나 인과를 입증하지 않는다.

Evidence metrics: `command_size`, `affected_hosts`, `increase_ratio`, `attack_target`,
`target_port`, `target_protocol`, `sample_count`.

### 3.5 LOW_VOLUME_PERSISTENCE_RARITY (최대 5)

최소 내부 host 수, 관측 timestamp 범위 300초 이상, 관측 행당 평균 packet 수 10 이하를
모두 충족하면 기본 5점을 부여한다. 설명용 `rarity`는 `1 / max(1, candidate_count)`이며,
현재 contacting-host 모집단이나 destination-frequency baseline을 사용하지 않는다.

### 3.6 PROTOCOL_PAYLOAD_SIMILARITY (최대 10)

최소 내부 host 수를 충족한 외부 후보에서 `(protocol, 외부 service port, 첫 payload hash,
TLS fingerprint, certificate fingerprint, domain, packet-size tuple)`의 dominant 비율을 계산한다.
비율이 0.6 이상이고 고유 domain 수가 `max(3, host 수)` 이하이면 `10 × 비율`을 부여한다.
HTTP URI 구조, DNS query/TXT 크기, request/response 비율은 현재 비교 특징에 포함하지 않는다.

### 3.7 MULTI_SENSOR_CONTEXT (최대 10)

같은 외부 후보에 대해 최소 내부 host 수를 각각 관찰한 센서가 2개 이상이면 기본 10점을
부여한다. 현재 fingerprint/domain/time-bucket 상관이나 ±2초 일치 검사는 수행하지 않는다.
Timestamp tolerance는 설명용 metric이며 독립 관찰이나 mirror dedup을 입증하는 gate가 아니다.

### 3.8 ML_POPULATION_ANOMALY (기본 비활성, 최대 5)

같은 분석에 포함된 외부 Candidate 모집단을 기준으로 interval CV, packet-size CV,
payload/port/TLS fingerprint 안정성, domain diversity ratio를 비교한다. 외부 ML
dependency나 model file 없이 median/MAD 기반 robust z-score를 계산한다.

일반적인 양방향 이상치가 아니라 C2에 부합하는 방향만 양의 신호로 사용한다.

- interval/packet-size CV가 모집단보다 낮음
- payload/port/TLS fingerprint 안정성이 모집단보다 높음
- domain diversity ratio가 모집단보다 낮음

기본값은 `ml_anomaly_enabled=false`, 최소 Candidate 모집단 30, 거리 threshold 3.5,
최소 2개 방향성 feature다. 단독 C2 판정기가 아니라 최대 5점의 보조 evidence이며,
기본적으로 다른 detector가 이미 근거를 만든 Candidate에만 결합한다. 규칙 근거가 없는
anomaly-only Candidate까지 생성하려면 `ml_anomaly_allow_standalone=true`를 별도로
설정해야 하며 hunting/실험 용도로 취급한다.

### 3.9 독립 DDoS 공격 트래픽 분석

`analysis.module=ddos_attack`은 위 C2 detector/score와 별개로 실행한다. target별 절대 traffic량,
관찰 source 분산, TCP flag 또는 UDP/ICMP 형태, 적격 baseline을 결합해 SYN/ACK/RST, UDP,
ICMP, possible reflection/amplification 및 multi-vector flood를 분류한다. baseline이 없으면 positive
finding은 최대 `POSSIBLE`이며 단일-source 고용량 traffic은 DDoS로 확정하지 않는다.

Packet evidence에서만 peak bucket을 계산하고 집계 Flow는 duration 기반 평균률만 제공한다. 결과의
목적은 공격자 동기가 아니라 connection state, bandwidth, packet processing 등 방어 자원 고갈 가설이다.
상세 threshold, bounds, 대응 code와 제한은 [DDoS 공격 트래픽 분석](ddos-attack-analysis.md)을 따른다.

## 4. 점수 모델

기본 양의 contribution 상한:

| Evidence | 최대 |
|---|---:|
| COMMON_DESTINATION | 20 |
| TCP_SESSION_QUALITY | 15 |
| TCP_COMMUNICATION_ATTEMPT_PATTERN | 0 (operational) |
| TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE | 0 (operational) |
| PERIODIC_BEACON | 15 |
| SINGLE_HOST_BEACON | 35 |
| ANALYST_PAYLOAD_SIGNATURE | 80 |
| NON_WELL_KNOWN_PORT | 25 |
| SYNCHRONIZED_COMMUNICATION | 15 |
| COMMAND_ATTACK_CORRELATION | 25 |
| MULTI_SENSOR_CONTEXT | 10 |
| PROTOCOL_PAYLOAD_SIMILARITY | 10 |
| LOW_VOLUME_PERSISTENCE_RARITY | 5 |
| ML_POPULATION_ANOMALY | 5 |

감점/제외:

| 조건 | 처리 |
|---|---:|
| 명시적 allowlist IP/CIDR/domain/fingerprint match | 후보 제외, suppression 통계 기록 |
| DNS/NTP 공용 인프라 | 최대 -30 |
| CDN/대형 cloud 공유 IP | 최대 -20 |
| 내부 업무 서버 | 최대 -40 (TBD, 아직 구현되지 않음) |
| 단일 내부 host | 최대 -20 (`SINGLE_HOST_BEACON`은 -10, analyst exact는 미적용) |
| 표본 부족 | 최대 -20 |
| 대용량 endpoint (byte/packet threshold 이상) | 기본 -30, `high_volume_penalty`로 0~100 설정 (`HIGH_VOLUME`); analyst EXACT 제외 |
| 대용량 TCP session (양방향 5-tuple + idle timeout) | 기본 LOW 상한 20 (`HIGH_VOLUME_TCP_SESSION`) |

기본값은 `score = clamp(0, 100, sum(capped contributions) + sum(adjustments))`로 계산한다. 실행별 detector weight는 type별 기본 cap을 적용한 contribution에 곱하고 최대 `2 × cap`까지 허용하므로, `0.0–1.0` 감쇠뿐 아니라 `1.0–2.0` 증폭도 유효하다. 최종 점수는 항상 100으로 clamp하며 weight와 조정 점수를 run에 snapshot한다.

전체 Candidate 조회는 분석별 원본 Candidate와 근거를 삭제하지 않으면서 동일 `candidate_ip`를 한 행으로 묶는다. 가장 최근 `last_seen` 발생을 대표 행으로 사용하고 `occurrence_count`와 `duplicate_count`로 반복 탐지 횟수를 표시한다. 분석 작업 상세에서는 해당 분석의 원본 Candidate를 그대로 제공하므로 개별 실행의 점수와 근거를 계속 추적할 수 있다.

TCP 대용량 판정은 센서별 내부 endpoint와 외부 후보 endpoint의 동일 양방향 5-tuple을
기본 60초의 configurable idle timeout으로 sessionize한다. 같은 5-tuple도 idle timeout을 넘겨
재사용하면 별도 session으로 분리된다. 집계 Flow에 완전한 FIN 정보가 없어 모든 TCP 종료 경계를
복원하지는 못한다. 기본 임계값은 session당 50 MiB 또는 100,000 packet이며 어느 한 임계값 이상이면
기존 감점 적용 후 점수를 20 이하로 제한한다. 각 임계값을 `0`으로 설정하면 해당 조건을
비활성화할 수 있다. 분석가가 payload signature를 `EXACT`로 확인한 경우에는 이 상한보다
명시적 확인을 우선한다.

Detector weight preset은 모든 detector의 완전한 weight map으로 저장한다. 하나의 preset만 system default일 수 있으며 새 sensor 분석이나 PCAP 업로드에서 weight를 생략하면 해당 default를 job snapshot에 복사한다. 요청이 weight를 명시하면 preset보다 우선한다. Reanalysis는 원 job의 snapshot을 기본으로 유지하고, analyst가 저장 preset을 선택하거나 weight를 수정했을 때만 override한다. 이후 preset 변경이나 삭제는 이미 생성된 job의 계산 재현성에 영향을 주지 않는다.

Severity는 `0–39 LOW`, `40–59 MEDIUM`, `60–79 HIGH`, `80–100 CRITICAL`이다. 후보 최소 점수는 반환 필터이지 원 evidence 삭제 기준이 아니다. 단, TCP 통신 상태 evidence는 C2 점수 필터와 독립적으로 보존한다.

## 5. 오탐 제어와 설명 가능성

- allowlist는 IP, CIDR, domain suffix, TLS/certificate fingerprint 및 만료를 지원한다.
  도메인은 전체 이름 또는 레이블 경계에서만 일치한다. CDN 신뢰는 모든 기여 행에 유효하고
  공통 접미사를 가진 도메인이 있어야 한다. 잘못된 기존 접미사는 매칭하지 않는다.
- `service-v1`에서 만료 기준은 작업 생성 시각이다. IP/CIDR은 전체 IP에 적용한다. 도메인과
  지문 예외는 실제 기여 행에 적용하고 별도 서비스의 근거를 자동 허용하지 않는다. 서비스는 외부
  IP·TCP/UDP·외부 포트로 구분하며, 같은 서비스의 대용량 트래픽은 감점에 포함한다. 서비스가
  불명확한 근거는 전체 IP 트래픽으로 평가한다. C2 후보를 통신 상태보다 우선하고 같은 IP의
  서비스별 점수를 합치지 않는다. 기존 최소 점수와 상한은 이 선택 후 적용한다.
- 강화된 채점은 입력 8,192행, IP당 서비스 8개, 작업당 2,048개, 근거 8,192개, 기여 연결
  131,072개, 정책 128개까지다. 한도 초과 시 기존 IP 단위 채점과 범위 경고를 사용한다.
  이때 재시도 근거의 개수 제한도 기존 입력 순서로 적용하며, 서비스별 추가 인덱스를 만들지 않는다.
  최초 선정 기록은 2,048개 IP 또는 근거 8,192개를 넘으면 부분 목록 대신 건수와 경고를 남긴다.
- `service-v1`은 사용자 정의 탐지기의 후보 IP와 내부 호스트 IP도 주소 값으로 비교한다.
  같은 IPv6 주소의 다른 표기는 한 후보로 모으고, 같은 주소의 트래픽 감점과 예외를 적용한다.
  내부 호스트 하나를 축약형과 전체 표기로 관측해도 두 호스트로 세지 않는다. 이 규칙은 기존
  IP 단위 채점으로 돌아갈 때도 유지하며 원본 근거를 바꾸지 않는다.
  검증 어댑터를 거치지 않고 Python에서 근거를 직접 넘기면 주소 변환을 위해
  복사해야 하는 서로 다른 근거 객체를 16,384개로 제한한다. 같은 객체의 반복 참조는 한 번만
  세며, 한도 초과 시 일부만 채점하지 않고 `ValueError`로 거부한다.
- 같은 작업의 별도 shadow 비교는 포트 53/123과 표본 부족 스트림을 제외한 뒤 IP당 최대 8개를
  비교한다. 프로토콜·포트·관측 단위별로 각 특징의 IP별 중앙값을 사용하고 서로 다른 IP가 8개
  미만이면 그 특징을 채우지 않는다. 시계 불확실성 반영 후 IP당 한 스트림만 남긴다. 과거 기준선과
  규칙 점수는 바꾸지 않는다. 정상 polling도 상대적 이상치가 될 수 있다.
- 공용 DNS/NTP 분류는 protocol/port만으로 확정하지 않고 operator policy와 metadata를 함께 사용한다.
- CDN은 Host/SNI 다양성과 cloud policy를 활용한다.
- 모든 감점 및 제외 match도 rule version, 지표, 이유를 저장한다.
- 결과는 관련 host, sensor, 시간, detector/version, 입력 지표, contribution, confidence/warning, 관련 PCAP과 attack target을 제공한다.
- 데이터 손실, 일부 센서 실패, clock skew, PCAP 만료를 결과 warning에 포함한다.

### 단일 캡처의 오프라인 프로토콜 진단 (`protocol-review-v1`)

`c2hunter_analysis.protocol_behavior.analyze_protocol_capture`는 별도로 호출하는
Python 함수다. 탐지기 등록, 점수, 후보, 게시, API, 저장, 전송 기본값은 바꾸지 않는다.
`supported=True`는 반복 형태가 관측됐다는 뜻이다. 정상 업데이트·CDN도 같은 결과를
낼 수 있어 `BENIGN_REPETITION_POSSIBLE`을 표시한다. `False`는 관측한 표본이 조건에
맞지 않았다는 뜻이지 안전 판정이 아니다. `None`은 관측 부족 또는 판단 보류다.

```python
from c2hunter_analysis.protocol_behavior import analyze_protocol_capture

review = analyze_protocol_capture(
    content,  # 한 인터페이스에서 확보한 원본 bytes
    sensor_id=sensor_id,
    internal_networks=tuple(internal_cidrs),
    as_of=snapshot_time,  # 시간대가 있는 정책 기준 시각
    allowlist=tuple(entries),  # 당시 AllowlistEntry 목록
    source_complete=None,
)
```

- 단일 센서·인터페이스와 수집 완전성은 호출자가 확인한다. PCAP 자체가 증명하지 않는다.
  `source_complete`가 명시적 `True`가 아니면 관측값은 보존하되 일치·불일치 판정을 모두
  보류한다. `review.streams`별 `scope`는 센서·내부 호스트·상대 IP·전송 프로토콜·상대
  포트다. `evidence.signals`의 `ordinals`는 원본의 0부터 시작하는 최초 송신 데이터
  패킷 번호다. `samples`와 `span_us`는 양 끝을 포함한 60초 구간 중 표본이 가장 많은
  첫 구간을 나타낸다. `dict(signal.metrics)["total_samples"]`는 그 그룹 전체 표본 수다.
  관측 신호에는 이름·경로·UA 원문, 본문, 응답 주소 목록, 원문 해시를 남기지 않는다.
- 마이크로초 classic PCAP 2.4, 태그 없는 Ethernet, 기본 IPv4/IPv6 및 TCP/UDP만 대상으로
  한다. 캡처 1 MiB, 전체 4,096패킷, 상대 IP 256개, IP당 8개·전체 2,048개 스트림,
  스트림당 양방향 제어 포함 128패킷, TCP 튜플 1,024개, 초기 SYN 256개, 정책·내부망
  각각 128개 이하로 제한한다. 잘림·시간 역전·지원하지 않는 프레이밍·전체 한도 위반은
  부분 결과 대신 `ValueError`로 거부한다. 내부↔내부 등 범위 밖 패킷은 별도 집계한다.
  프레임 길이 확인은 체크섬이나 캡처 무손실 증명이 아니다.
- `service-v1` 기본 연결 검증과 제어 행 억제를 전체 범위에 먼저 적용한다. IP/CIDR은
  상대 전체, 이름 예외는 그룹화 전 질의 또는 연결에만 적용한다. 활성 TLS·인증서 지문
  정책과 비교할 수 없으면 TLS 판정을 보류한다. `excluded_packets`는 IP 단위 제외 건수,
  `evidence.excluded`는 제외한 질의 또는 연결 수다. `unavailable`에는 응답이 없지만
  송신 정보가 남은 표본도 포함되므로 표본 수와 더하지 않는다. 경고는 `review.warnings`에 모인다.
- DNS는 UDP/53의 단일 IN 질문과 동일한 클라이언트 포트·ID·이름·유형의 역방향 응답
  데이터그램 하나를 짝짓는다. 재사용·중복은 보류한다. A/AAAA/TXT와 NOERROR/NXDOMAIN의
  제한된 형식만 처리한다. 권한·추가 섹션, 복잡한 압축 등은 미지원이다. 응답 RR은 최대
  64개이며 TTL은 IP TTL이 아니다. RR이 없으면 TTL은 미상이다. 세 레이블 이상에서만
  맨 왼쪽을 뺀 문자열로 묶으며 등록 도메인·소유권을 추정하지 않는다. `TRUSTED_DNS`는
  리졸버 역할만 표시한다. 리졸버 IP 자체를 의심 대상으로 내보내지 않는다.
  최소 5건 모두 응답이 있어야 한다. 길이 24 이상이고 엔트로피 3.5비트 이상인 레이블 중
  같은 질의에 NXDOMAIN이 반환된 고유 레이블 수 또는 비어 있지 않은 TXT가 반환된 고유
  레이블 수가 전체 질의의 80% 이상일 때만 형태 일치다. 반복 질의, 다른 이름의 응답,
  두 응답 유형의 합산으로 기준을 채우지 않는다. 관측 건수와 미응답 경고는 별도로 보존한다.
- TCP는 최초 송신 SYN과 후속 송신 ACK가 관측된 튜플별로 첫 메시지만 비교한다. 포트로
  프로토콜을 단정하지 않는다. 순서가 연속된 첫 송신 구간만 최대 16 KiB, 유휴 10초까지
  처리한다. 재사용·중복·누락·종료 경계를 넘어 붙이지 않는다. HTTP/1.1 origin-form의
  Host와 메서드·경로 깊이·처음 8개 구간 유형·UA 범주, 또는 TLS의 첫 ClientHello에서
  관측한 SNI·확장 구조·ALPN 제안 형태를 비교한다. TLS 레코드는 최대 16개, 암호군 256개,
  확장 128개, ALPN 항목 32개다. 이 형태는 JA3/JA4나 기기 식별자가 아니다. ECH 표식이
  있으면 이름으로 묶지 않는다. 협상 결과·암호화된 본문·DoH 질의·프로세스는 추정하지 않는다.
  이름과 프로토콜이 같은 5개 이상 튜플 중 80% 이상이 최빈 형태, 후속 역방향 데이터,
  두 방향별 중앙값의 ±20% 범위를 함께 만족해야 한다. 크기는 첫 헤더/인사에 소비된 바이트와
  첫 역방향 페이로드의 바이트다. 양 프로토콜 모두 지연은 0초 초과 10초 이하다. TCP 시작점은
  첫 메시지 완성 시각이며 역방향 데이터는 애플리케이션 응답의 증명이 아니다.

`controller/tests/test_protocol_capture_replay.py`는 같은 입력을 Go 오프라인 리더·집계·배치
인코딩/디코딩·전송 본문 검증과 Python 패킷 분석에 넣는다. 양쪽에 있는 카운트·방향·시간·
첫 헤더만 비교한다. `c2-observation-v1`의 `COMPLETE`도 개별 DNS 거래나 TCP 재조립의
완전성을 보장하지 않는다. 이 시험은 디스크 재개방이나 실제 LIVE 실행이 아니다.

비교 대상은 자체 구현과 기존 Zeek JSON 로그 두 가지다. 자체 구현은 이 저장소의 Apache-2.0
코드로 별도 데몬이 필요 없지만 원본 재해석 비용과 위의 형식 제한이 있다. Zeek 로그는
수집 설정·필드 누락·문자열 잘림·시간 및 연결 식별자 정합성을 별도 관리해야 한다. Book of Zeek
9.0.2의 `DNS::Info`에는 선택적 `trans_id`, `query`, `qtype`, `rcode`, `rtt`, `TTLs`가
있으나 개별 패킷의 경계를 대신하지 못한다. `HTTP::Info`의 본문 길이는 로컬 헤더 길이와
다르고 `SSL::Info.next_protocol`은 서버 선택으로 클라이언트 제안과 다르다. Zeek의
`COPYING`은 세 조건의 BSD 계열이며 파일별 고지는 별도다. Zeek 코드를 포함하지 않는다.
승인된 동일 입력의 로그가 없어 실제 가져오기, 두 방식 간 성능 및 관측률 비교는 미검증이다.

### 승인 이력과 서비스별 비교 (`service-history-v1`, 오프라인 진단 전용)

`c2hunter_controller.service_history.compare_service_history`는 대상 작업에 관측된 서비스만
비교한다. 예를 들어 한 호스트가 같은 이름으로 다른 IP에 접속했다면 IP 기준선이 `MISSING`이어도
서비스 이력과 비교할 수 있다. 반대로 여러 이름이 IP나 인증서를 공유해도 합치지 않는다.
이 결과는 사후 비교다. 당시의 실시간 탐지 결과가 아니며, 이력이 있거나 없다는 이유로 정상으로
판정하거나 기존 점수를 낮추지 않는다. 자동 승인, 저장, 외부 조회, AI 호출이나 운영 경로 변경은 없다.

호출자는 동일한 권한과 일관된 읽기 시점에서 대상 `COMPARISON`과 지정 세대의 모든 `APPROVAL`
스냅샷을 확보하고 버전을 명시해야 한다. 클라이언트가 보낸 주장만으로 실행하지 않는다. 기존 범위,
리비전, 세대, 승인 영수증, 품질 검토와 재계산한 창을 대조한다. 특징 지문만으로는 이름과 정확한
크기를 확인할 수 없어 전체 원본 바인딩도 검증한다. 중복된 과거 자료와 시계 오차 범위가 겹치는
과거 자료는 함께 허용하지 않는다. 대상과 같은 원본·데이터셋·재분석 계보·특징 관측, 미래나
대상과 겹칠 수 있는 자료는 비교에서 제외한다. 대상 품질이 부적합해도 원본·승인 검증과 누적
프로필 한도를 적용하되 서비스 비교는 하지 않는다.

- 식별자는 논리 센서, 내부 호스트와 식별 기간(`host_epoch`), TCP/UDP, 서비스 포트, 직접 관측한
  발신 도메인 전체의 정규형이다. 기존 적격 프로필, 작업 전체의 통신 자격, 해당 작업 종료 시점의
  저장된 예외 정책을 적용한다. `analysis.target_ip`로 좁힌 탐지 결과의 재현이 아니라 승인된 범위에
  보존된 작업 전체를 비교한다. TCP는 `service-v1` 기본 자격과 작업별 저장된 TCP 조건을 모두
  만족해야 한다. 방향·길이가 명확한 단일 패킷의 페이로드만 사용한다. 집계 흐름을 요청으로
  분해하거나 다른 이름 또는 종료·재시작한 TCP 연결의 응답을 앞선 요청에 붙이지 않는다. 포트가
  빠진 TCP 제어 패킷도 관련될 수 있는 연결의 응답과 간격을 해석할 때 고려한다.
- 업로드 PCAP의 패킷별 이름은 헤더 중간에서 잘린 접두어일 수 있다. 원본의 첫 TCP 연결에서
  최초 발신 데이터 패킷 하나에 HTTP/1.1 요청 헤더 전체가 있고 `Host`가 저장된 이름과 일치할
  때만 식별자로 쓴다. 서비스 비교 단계에서 원본이 없으면 `PCAP_NAMES_UNVERIFIED`를 표시하고
  해당 작업의 서비스 식별을 보류한다. 센서 기록의 이름에는 이 PCAP 전용 조건을 적용하지 않는다.
- 첫 `Host`를 확인해도 패킷 전체가 그 서비스에 속한다고 단정하지 않는다. 예를 들어 두 도메인의
  요청이 한 패킷에 있으면 첫 이름과 발신 시각·상대 IP는 남기되, 두 번째 요청이 예외 대상인지와
  관계없이 불확실한 바이트와 응답을 첫 이름에 더하지 않는다. 이 경우 해당 서비스의 주기·크기와
  과거 대비 변화량도 계산하지 않는다. 측정하지 않은 전송량은 0이 아니라 미확인이다.
  `Transfer-Encoding` 없이 본문과 길이 필드가 모두 없거나, 단 하나의 `Content-Length`(십진수
  1~5자리)가 첫 패킷의 헤더 뒤 바이트 수와 정확히 맞아야 한다. 그 외에는 `AMBIGUOUS_HTTP_PAYLOAD`를
  표시한다. 본문 안에서 요청처럼 보이는 문자열을 찾거나 두 번째 서비스 이름을 추정하지 않는다.
- 선택적 DNS 근거는 `EVALUATION` 원본 해시와 패킷 순서·시각·방향·크기가 맞는 같은 캡처에서만
  얻는다. 유일하게 대응하는 UDP/53 질의와 직접 A/AAAA 응답(지연 0초 초과, 10초 이하)이 필요하다.
  같은 호스트·이름·IP의 발신이 응답보다 늦고 TTL 만료나 무효화보다 이른 경우만 보강한다. DNS만으로
  서비스를 만들지 않는다. 내부 호스트가 DNS 서버인 경우를 포함해 양쪽 중 한 포트라도 53이면
  서비스 관측에서 제외한다. 응답 서버와 시각, TTL, 유효 구간 끝, 발신 시각을 작업별로 보존한다.
  `dns_matches`는 보고한 서비스의 발신만 세며 겹치는 시간창 때문에 같은 발신을 중복 계산하지 않는다.
- 대상 종료 시점 기준 15분·1시간·24시간 창에 작업별 표본, 포함 구간과 공백을 표시한다. S05의
  50ms 병합과 응답 대응은 작업·상대 IP·클라이언트별로 분리한다. `covered_us`와 `gaps`는 해당
  서비스를 관측한 작업의 시간 범위만 나타내며, 전체 승인 캡처의 범위가 아니다. 작업 사이를 하나의
  주기로 이어 붙이지 않는다. `first_seen_us`는 보존된 관측 중 첫 발신이지 도메인 등록일이 아니다.
  `new_peers`는 보존된 관측과의 차집합이다. `STALE`·`INSUFFICIENT`에도 표시하지만 새로운
  서비스라는 판정은 아니다. `MISSING`·`INCOMPATIBLE`이면 `None`이다.
- `Change.new_peer_same_metrics`는 새 IP가 있는 `READY`에서 각 전체 작업에 요청 5건 이상과
  모든 요청의 대응 응답이 있고 비교 가능한 경우에만 제공한다. 기간 길이, IP 수·전환, 관측 폭,
  양방향 건수·바이트, 요청·응답 수, 간격·크기의 중앙값과 편차가 **각 과거 작업과 모두**
  동일하면 `True`다. 새 IP가 없거나 자료가 부족하면 `None`이다. 전체 작업 중 하나라도
  수집 완전성 미확인 외에 추가 경고가 있으면 다른 서비스의 DNS 제외 경고라도 비교를 보류한다.
  이는 요약값 비교이지 정상 판정이나 DNS 소유권 검증이 아니다. 원본 경고·차이·점수는 유지한다.
- `READY`는 같은 서비스의 측정 가능한 과거 작업이 3개 이상이고 첫 시작부터 마지막 종료까지
  하루 이상이며, 마지막 종료가 대상 시작 기준 7일 이내라는 뜻이다. 이때만 전체 대상 작업과
  과거 작업별 값의 중앙값 차이(요청·응답 수, IP 수·전환, 관측 시간 폭, 간격, 송신 바이트 비율,
  요청·응답 크기)를 구한다. 자료가 없는 지표는 비워 둔다. 예를 들어 한 작업이라도 대응된 응답이
  없으면 응답 수의 차이를 계산하지 않는다. `MISSING`, `STALE`, `INSUFFICIENT`,
  `INCOMPATIBLE`을 구분하며 수집 완전성은 항상 미확인이다. `measured=False`일 때 인정한 이벤트
  수가 0이어도 통신이 없었다는 뜻은 아니다. 주기성 등급이나 탐지율 개선을 주장하지 않는다.

이미 확보된 입력에 대해 과거 16개와 대상 1개, 누적 원시 프로필 128개·흐름 4,096행, 대상 후보
2,048개, 바인딩 원본·해시·후보·요청·범위의 compact UTF-8 표현과 세대 및 캡처 합계 4 MiB,
캡처당 1 MiB를 제한한다. 5초의 단조 시계 제한은 단계 경계에서 확인하며 DB 조회나 강제 중단을
보장하지 않는다. 작업별 상대 IP당 스트림 8개, 스트림당 원시 128행, 서비스 128개, 서비스당
이벤트 128개가 한도다. 양방향 UDP/53의 응답 레코드 선언은 메시지당 64개, 캡처당 4,096개, 호스트·이름별
관계는 128개까지다. 한도 초과 시 임의의 앞부분으로 대체하지 않는다. 작업들을 합쳐 한 서비스의
이벤트가 128개를 넘으면 관측량은 남기되 `EVENT_LIMIT`을 표시하고 해당 행동 비교를 보류한다.

### 수동 조사 목록 (`manual-review-v1`)

완료된 C2 작업에서 분석가가 별도로 요청할 때만 계산한다. 기존 규칙의 선정 결과를 바꾸거나
이력 비교를 실행하지 않는다. 모델 호출, 외부 TI 조회, MISP 전송, 자동 차단·확정은 없다.
미적중, 미조회, 관측 누락, 만료는 정상이라는 뜻이 아니다. 결과 단위는 외부 IP다. 같은 IP에
여러 서비스가 있어도 서비스별 탐지 성공이나 감염 호스트 수로 환산할 수 없다.

1. 보존된 원본과 작업 생성 당시의 대상·센서·기간·내부망·허용 정책을 사용한다. 전체 관측에서
   예산과 제어 패킷·재시도 억제를 먼저 확인하고, 신뢰 대상, 예외 처리한 행, 삭제·제외된 후보와
   확인 가능한 `COMMUNICATION_STATUS` 대상은 조사에서 제외한다. 후보로 선정되지 않은 IP라도
   허용된 관측이면 비교한다. 원래 선택 내역이 불명확한 잘린 legacy 작업은 거부한다.
   작업 완료 후 허용 목록에 추가하면 표시 후보 수가 줄어도 원래 선정 수는 바뀌지 않는다.
   이후 수동으로 제외한 후보는 표시 수에 남을 수 있다. legacy 수동 검토에서는 최초 선정 행이
   모두 남아 있고 제외 기록으로 차이를 설명할 수 있을 때만 남은 후보를 비교한다.
   legacy 작업은 최초 점수를 별도로 보존하지 않는다. 제외되지 않은 규칙 후보에 수정 이력이 있어
   원래 점수를 확인할 수 없으면, 변경된 점수로 순위를 계산하지 않고 검토 생성을 거부한다.
   두 정책 모두 후보를 제외하기 전에 저장된 선정 내역을 검증한다. 제외한 후보라도 수정된 점수가
   작업 당시 최소 점수보다 낮으면 최초 검토 요청은 `409 REVIEW_INVALID`로 거부된다.
   대상 필터를 적용하기 전에 작업이 실제로 분석한 흐름 수·패킷 수와 관측 요약을 대조한다.
   인라인 작업에 `capture.max_packets` 적용 전 원본이 남아 있으면 저장된 제한과 절단 내역이
   일치할 때만 해당 절단을 재현한다. 재분석의 `traffic_selection`에 기록된 수량은 이번 작업의
   패킷 제한을 적용하기 전 보존 입력 기준이다. 원본의 수집 손실은 경고로 유지하되, 이번 작업이
   실제 분석한 행만 검토한다. 제외된 행이나 경계 행에서 지운 이름·인증서는 근거가 아니다.
   한도가 집계 행 중간에 걸리면, 절단 전 원본으로 그 행 전체가 ACK와 페이로드가 없는
   송신 TCP 제어 패킷임을 확인할 수 있을 때만 이 정보를 억제 판단에 쓴다. 이때도 패킷 수는
   남은 분량만 센다. 예를 들어 센서의 `tcp_syn_only_count`는 RST가 켜진 패킷을 포함하지 않아
   RST 수와 합쳐 전체를 설명할 수 있다. 일반 SYN·FIN·RST 수는 한 패킷에서 겹칠 수 있어
   단순 합산하지 않는다. 절단된 행만 남아 있으면 사라진 플래그를 추정하지 않는다.
   같은 IP의 다른 UDP·수신 행이나 ACK·페이로드가 있는 행까지 일괄 제외하지 않는다.
   절단되지 않은 행에서 `transport_payload_packet_count`가 양수이거나, 유효한 페이로드 엔트로피
   또는 출력 가능 문자 비율이 양수이면 길이가 없어도 그 행을 제어 전용으로 보지 않는다.
   이 측정값만으로 지운 도메인·인증서를 복원하지 않는다. 페이로드 패킷 수가 명시적으로 0이면
   해당 행의 이름·인증서를 근거로 쓰지 않는다. 재시도·허용 목록·대상 필터는 별도로 적용한다.
   늦게 도착한 자료로 LIVE 작업을 다시 분석한 경우에는 저장된 갱신 요청과 부모·자식의 전달
   기록을 대조한다. 같은 수집 범위에서 검증한 레코드가 늘었는지 확인할 수 없는 데이터셋 변경은
   거부한다. 데이터셋이 그대로인 경우에도 협상된 전달 기록의 손실 내역과 완료 상태가 일치해야
   하며, 보존된 행은 저장된 수집 범위에 속해야 한다. 같은 작업 계보의 손실·시계 이상은 유지한다.
2. 외부 IP는 숫자 주소로 비교한다. 도메인은 기존 레이블 정규화 후 전체 이름으로만 비교한다.
   하위 도메인, DNS 질문, 역방향 행, 주소 공유에서 이름을 추론하지 않는다. 직접 송신한 TCP의
   관측 이름만 사용한다. 인증서는 외부 상대가 직접 제시한 것으로 확인되는 TCP 수신 행의
   명시적 SHA-256만 인정한다. 수동 검토에서는 64자리 16진수 인증서 지문의 대소문자를 구분하지
   않고 예외를 먼저 적용한다. 같은 IP의 다른 행은 별도로 판단한다. 내부가 제시한 인증서나
   TLS hello 지문은 상대의 인증서가 아니다. 센서의 `HEADER` 표시는 첫 페이로드만 설명한다.
   같은 집계 행에 이후 패킷의 인증서가 남아 있어도 첫 관측과의 관계를 확인할 수 없으므로
   해당 지문은 예외 처리에만 쓰고 인증서 일치 근거로 세지 않는다.
   페이로드를 담은 패킷 수가 명시적으로 0이면 그 행의 이름·인증서를 일치 근거로 쓰지 않는다.
   수량을 기록하지 않은 경우와 0인 경우를 구별하며, 예외 목록은 근거를 제외하기 전에 적용한다.
   원본을 함께 검증하지 않는 업로드 및 그 재분석에서는 이름·인증서를 보류하고 경고한다.
3. 로컬 목록이 검토 시각에 유효하고 `approved_at ≤ 관측 시각 ≤ reviewed_at < expires_at`인
   행만 일치로 센다. 저장된 관측 시각에 나노초 단위가 남아 있으면 이 비교에도 반영한다.
   검토 시각과 정확히 같은 행은 포함하지만 1나노초라도 늦은 행은 제외한다.
   뒤늦게 승인된 목록은 과거 관측의 실시간 근거로 쓰지 않는다. `outside_count`는
   `READY`에서 이 조건 밖인 행 수다. 다른 상태에서는 비교하지 않으므로 응답의 고정값 0을
   관측 결과로 표시하지 않는다. 재조회 시 유효성은 최초 검토 시점 기준이다.
4. 같은 IP에서 반복된 관측과 여러 제공처의 복제본은 정규화한 `(종류, 값)`당 한 번만 센다.
   `distinct`는 지표 수일 뿐 독립 투표 수가 아니다. IP·도메인·인증서는 지표 근거군 하나다.
   행동은 기존 작업 내 서비스별 비교에서 가장 뚜렷한 스트림을 사용한다. 명시적 집계 행은
   패킷 한 건이라도 패킷 주기로 쓰지 않는다. 알려진 수집 불완전·시계 이상은 순위 계산 전에
   주기 근거를 제외한다. 시각 표본과 특성별 비교 대상의 부족 여부는 제외 전 자료로 판단한다.
   주기 비교에는 외부 IP가 서로 다른 8개 이상의 스트림이 필요하며, 각 스트림에 서로 다른
   송신 시각이 최소 8개 있어야 한다. 승인 기간이 짧으면 그 시각 중 일부만 도메인 일치의
   근거가 될 수 있다. 집계 스트림은 같은 IP의 도메인 일치를 설명할 수 있지만, 그 행을
   주기 표본으로 세거나 다른 IP의 도메인 일치에 다시 쓸 수 없다.
   프로토콜과 포트가 같아도 패킷 스트림과 집계 스트림은 따로 비교한다. 어느 한 집단이라도
   외부 IP가 8개 미만이면 `INSUFFICIENT_SERVICE_COHORT`를 남기고 그 집단은 채점하지 않는다.
   집계 집단에 외부 IP가 8개 이상이면 주기를 비교할 수 없어 `INSUFFICIENT_FEATURE_COHORT`를 남긴다.
   두 경고는 후보 선정 여부와 무관하다. 경고만으로 어떤 IP가 집계 스트림에서 선정됐는지 알 수 없다.
   저장 결과와 화면의 관측 수를 확인할 때도 각 비교 집단 안에서 서로 다른 IP를 센다. 같은 IP가
   패킷과 집계 양쪽에 속할 수 있지만 한 집단에서 두 IP 몫을 대신할 수는 없다. 주기 점수를 받은
   후보가 없더라도 비교에 필요했던 서로 다른 송신 시각은 승인 기간 안팎의 관측 수와 맞아야 한다.
   집계 스트림이 소규모 서비스에만 속하면 행동 후보는 모두 패킷 스트림에서 나온다. 반면
   패킷과 집계 집단이 모두 비교 기준을 충족하는데 서비스 표본 부족 경고도 있다면, 두 집단 외에
   별도의 소규모 서비스가 있어야 한다. 전체 관측 수, 기간 밖 관측 수와 IP별 일치 근거는
   이 중 한 가지 구성에서 동시에 성립해야 하며 서로 다른 구성의 최솟값을 섞지 않는다.
   `timing`은 행동 근거의 일부이지 추가 점수가 아니다. `behavior_score`는
   이 비교의 정수 반올림이고 `rule_score`는 해당 IP가 규칙 후보일 때만 표시하는 기존 점수다.
5. `RULE`은 조사 범위에 남은 규칙 후보만, `BEHAVIOR`와 `IOC`는 여기에 각각 행동 또는 지표
   후보를, `COMBINED`는 모두를 더한다. 같은 총 5자리 안에서 기존 shadow 선택기가 신규 대상에
   최대 두 자리를 예약한다. 결합 시 예약 우선순위는 양쪽 근거 → 지표 → 행동, 동률은 행동 점수
   내림차순과 표준 IP 문자열 순이다. 나머지는 기존 순위 규칙으로 채운다. 저장된 규칙 후보의
   동점 순서는 원래 IP 문자열로 정하고, 같은 주소의 병합과 결과 표시에만 표준 표기를 쓴다.
   재조회에서는 공개된 주소와 점수로 가능한 순서인지 검사한다. 원래 IPv6 표기에 따라
   달라질 수 있는 순서를 표준 표기의 순서로 강제하지 않으며, 비공개 점수를 추정해 표시하지 않는다.
   `gained`는 규칙만 쓸 때보다 새로 들어온 대상, `displaced`는 그 대신 빠진 대상이다.
   이 교체 비용은 실제 탐지율·오탐률이 아니다. 검토 목록은 선정 대상과 예산 밖 대상을 나눠 각 그룹을
   근거 우선순위로 정렬하므로 비교별 `selected`의 순서와 다를 수 있다.

입력은 최대 8,192행, 외부 IP 256개, IP당 8개·작업당 2,048개 스트림이다. 원시 흐름 8 MiB,
개별 행 64 KiB, 보존 후보 4 MiB, 계보 최대 16개, 메타데이터 각 256 KiB로 제한한다.
최초 조회와 저장 직전 재확인 때마다 메타데이터·흐름·후보를 읽으면서 Python 객체 크기를
누적해 사본당 24 MiB로 제한한다. 이는 프로세스 전체나 DB 엔진의 메모리 상한이 아니다.
초과 시 앞부분을 대표 표본으로 사용하지 않는다. 승인된 장기 검증이나
교정이 끝난 악성 확률이 아니다. [요청과 로컬 목록 설정](external-api-reference.md#수동-조사-목록).

## 6. 합성 시나리오의 판정 oracle

| 시나리오 | 필수 판정 |
|---|---|
| A: 50 hosts, 30초±3초 beacon | score ≥60, `PERIODIC_BEACON`, host=50 |
| B: 100 hosts, command 후 1~3초 UDP burst, 2 sensors | score ≥80, `COMMAND_ATTACK_CORRELATION`, `MULTI_SENSOR_CONTEXT`, target 식별 |
| C: benign DNS/NTP | HIGH/CRITICAL 아님, 공용 서비스 감점 evidence |
| D: CDN, 다양한 Host/SNI | 공통 목적지만으로 HIGH 아님 |
| E: sensor duplicate | logical packet count dedup, sensor observations=2 |
| F: 3초 clock skew | sensor DEGRADED, 결과 warning/confidence 저하 |
| G: Sensor B 중단 | `PARTIALLY_COMPLETED`, Sensor A 분석, 손실/실패 표시 |

고정 seed를 사용하고 외부 인터넷이나 실제 C2에 연결하지 않는다.

## 7. 단위·성능 검증

각 detector는 경계값, 정상 음성, 작은 표본, jitter/skew, 중복, IPv4/IPv6를 독립 테스트한다. 필수 단위 대상은 방향, internal IP, flow key/timeout, dedup, beacon, synchronization, command correlation, score, allowlist, time correction, retention, export filter와 API validation이다. Detector coverage는 90% 이상이다.

100만 패킷은 chunk/streaming으로 ingestion→flow→모든 detector→저장까지 수행한다. peak RSS와 단계별 시간을 측정하고 `artifacts/benchmark-1m.json`, `.md`에 기록한다. OOM/데이터 손실 없음은 필수이고 기준 시스템 180초/Controller RSS 8GB 미만은 목표 및 병목 보고 대상이다.
