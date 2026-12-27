# 공개 자료로 측정한 C2 후보 선정 기준선

2026-12-26 KST · 대상 `c5ca2de326187f0088c87211363a325f198801fb` · **탐색 평가, 운영 검증 아님**

후속 [원인 연구와 독립 검증 설계](research.md)에서 CTU 양성 상대 8개 중 7개는 연결 시도만, 1개는 양방향 데이터 교환까지 관측됐음을 확인했다. 모두 미선정이었다. **공개 라벨 기준 점수는 그대로 보존한다.** 연결 시도와 명령 수행은 같은 의미가 아니다.

[새 자료에서의 비교 결과](validation.md): CTU-13에서 조사 순위를 개선한 방법이 다른 IoT-23 캡처에서는 기존 양성을 밀어냈다. 두 자료에서 모두 채택 기준을 통과한 방법이 없어 제품 기본값은 바꾸지 않았다.

[패킷과 연결 요약 대조](paired.md): 두 양성 상대에서 연결 유지 신호와 응답이 적격 패킷의 약 92%를 차지했다. 정상 통신도 집계 구간에 따라 후보가 됐다. 시간 정보를 보존하는 것과 악성 통신을 구별하는 것은 별개다.

[전체 패킷과 데이터 포함 패킷의 주기 비교](dual.md): 별도 정상 대조에서 데이터가 실린 패킷만 보면 52건이 새롭게 규칙적으로 보였다. 이 중 42건은 기존 C2 후보에 없었다. 단독 승격은 기각했고 1시간 이상 장기 대조는 관측 시간 부족으로 평가하지 못했다.

[같은 시간과 조사량에서의 장기 통신 대조](duration.md): 2시간 단위로 분석하면 일부 양성 상대의 분류가 바뀌었지만 조사량을 맞췄을 때 새로 발견한 양성 상대는 없었다. 결과를 제한 없이 합치면 정상 라벨 상대가 두 파일 합계 15건 늘었다.

[TCP 연결 내부와 전환 간격 비교](episode.md): 추가 CESNET 원본 25개 중 17개를 판정할 수 있었고 13개가 C2 후보로 선정됐다. 미선정 4개에는 TCP 세션 품질 근거만 있었다. 별도 정상 시나리오에서도 78건에 주된 근거 없이 세션 품질 근거가 있어 단독 승격은 보류했다.

[관측량을 맞춘 세션 품질 대조](exposure.md): 미선정 4건의 패킷 수와 통신 지속 시간 범위를 동시에 만족한 정상 대조는 78건 중 없었다. 첫 20개 또는 100개 패킷만 보면 네 건에서 나타난 행동 특성 조합이 모두 정상 시나리오에도 있었다. 관측 조건과 악성 행동의 영향을 분리하지 못해 점수는 바꾸지 않았다.

[단말별 이력과 연결 재사용 비교](history.md): 정상 라벨 장치 42개의 서비스 관계 126개는 자기 이력에서 모두 반복됐다. 같은 역할의 다른 장치 이력을 대신 쓰면 TCP 대조 546건 중 270건이 신규로 바뀌었다. 기존 양성 파일 4개에서도 두 번째 시간의 TCP 관측은 전부 기존 연결의 연장이었다. 처음 봤다는 이유만으로 승격하거나 반복됐다는 이유만으로 제외하지 않는다.

원본 5개에서 판정 가능한 양성 상대 10개 중 1개만 선정됐다. 반대로 통제된 TQH-C2 연결 요약에서는 57개 중 54개가 선정됐지만 정상 대조 상대도 2,141개 중 1,433개가 선정됐다. 두 모집단을 합치거나 어느 한쪽의 결과를 제품의 탐지율로 인용하지 않는다. 이 자료는 이미 열람했으므로 새 방법의 최종 시험에 사용할 수 없다.

## 무엇을 셌나

- `default`: 당시 `AnalysisParameters()` 그대로, legacy 규칙, 최소 점수 0, 후보 100개, 사이트별 예외·사용자 서명·AI 판정 없음. `host`는 단일 호스트 옵션만 켠 비교다. 파일별 후보 순위는 `COMMUNICATION_STATUS`의 자리도 유지하며 `C2` 유형만 적중으로 센다. [후보 정렬](../../analysis/src/c2hunter_analysis/candidate_selection.py)과 [워커](../../sensor/worker/src/c2hunter_worker/analysis.py)를 사용했다.
- 단위는 **캡처 또는 실험 조건 × 외부 상대 IP**다. 라벨이 일치하는 상대만 양성 또는 정상으로 분류한다. 혼합·미라벨·배경 및 원본에서 로그와 연결되지 않는 추가 서비스가 확인된 상대는 미판정이다. 정찰 등 다른 공격은 별도다. 정상 선정률은 이 대조 집합의 FP/정상 수로, 시간당 오탐이나 전체 운영 트래픽의 오탐률이 아니다.
- 서비스는 캡처·호스트·상대·프로토콜·서비스 포트 및 관측 시간으로 구분한다. `strict_pos`는 [legacy 귀속기](../../controller/src/c2hunter_controller/c2_evaluation_matching.py)가 근거의 호스트·서비스와 시간 범위를 유일하게 연결한 건수다. 일반적인 IP 단위 근거를 자동으로 서비스 적중으로 확장하지 않는다.

## P0 원본 5개

| 입력 | 캡처 패킷 | 분석 행 | C2 후보 | 양성 선정 | 정상 선정 | 미판정 후보 |
|---|---:|---:|---:|---:|---:|---:|
| CTU malware-2 | 750,882 | 438,641 | 2 | 0/8 | 1/3 | 1 |
| CTU benign-user-traffic-1 | 75,356 | 70,085 | 57 | — | 2/51 | 55 |
| CESNET 12-u7_4 · Mirai | 548 | 548 | 1 | 보류 | — | 1 |
| CESNET 13-u8_4 · Hailbot | 4,300 | 4,300 | 1 | 1/1 | — | 0 |
| CESNET 30-u11_8 · Gafgyt | 298 | 298 | 0 | 0/1 | — | 0 |
| 합계 | 831,384 | 513,872 | 61 | 1/10 | 3/54 | 57 |

- 61개 중 57개가 미판정이므로 판정 가능한 4개만의 정밀도 1/4을 전체 정밀도로 해석하지 않는다. 상위 5칸 내 적중은 1/10, 엄격 서비스 귀속은 0/11이다. 상한 탈락은 없었다.
- CTU `Malicious` + `CC` 8,320행은 9개 서비스에 해당한다. 혼합 주소 1개를 포함해도 C2 연관 상대는 0/9였다. 정상 사용자 파일의 `Background` 31,837행은 정상으로 간주하지 않았다. 원본에서 생략된 패킷의 대부분은 ARP였다. CESNET `12-u7_4`는 공식 상대 주소와 원본이 달라 보류했다.

## 확장·회귀 결과

| 시험 | 작업 | 양성 선정 | 상위 5칸 적중 | 정상 선정 | 기타 공격 후보 |
|---|---:|---:|---:|---:|---:|
| TQH A · TLS 요약 | 12 | 12/12 | 12/12 | 526/817 | 0 |
| TQH B · QUIC 요약 | 12 | 12/12 | 3/12 | 465/682 | 0 |
| TQH C · HTTP 요약 | 12 | 18/21 | 18/21 | — | 6 |
| TQH D · HTTP/2 요약 | 12 | 12/12 | 12/12 | 442/642 | 0 |
| TQH 요약 소계 | 48 | 54/57 | 45/57 | 1,433/2,141 | 6 |
| TQH C · 원본 비교 | 12 | 18/21 | 18/21 | — | 6 |
| CESNET 4-u7, 9-u0_0 · 원본 | 2 | 2/2 | 2/2 | — | 0 |
| CTU 스캔 · 원본 | 3 | — | — | — | 0 |

- TQH는 공개 실험의 피해 호스트와 정상 트래픽 생성기를 내부로 고정했다. C군은 외부 정상 상대 분모가 없다. `—`는 0%가 아니다. 전체 요약 152,765행 중 `malicious_c2`는 27,130행이다. TP/(TP+FP)는 54/1,487이며 기타 공격 6건은 별도다. 48개 조건은 독립 캠페인 48개가 아니다. A·B·D 원본은 실행하지 않았다.
- `host` 비교 86개 입력에서 C2 후보 수·양성 선정 수·정상 선정 수·상위 5칸 양성 수는 같았다. TQH 요약의 엄격 귀속은 기본 0/1,473, 옵션 9/1,473이었다. 주소 재현율 변화와 구별한다.
- IoT-23 기존 검증의 양성 서비스 3개(상대 2개)는 요약에서 모두 미선정이었다. 42-1은 파서가 거부한 마지막 불완전 레코드 61바이트를 제외했고, 44-1은 파일 크기 초과 및 마지막 헤더 절단으로 완전한 TCP 패킷만 사용했다. 이 진단에서도 C2 적중은 없었고 44-1의 통신상태는 적중으로 세지 않았다. 정상 4-1의 원본은 3/13, 요약은 2/13 정상 상대가 선정됐다.
- 60-1은 선두 64 MiB의 완전한 881,511패킷에서 양성 상대 1/1을 선정했다. 별도 연결 요약은 양방향 패킷 수가 모두 0인 행을 제외한 624행만 사용했다. 전체 혼합 부하 검증이 아니다.
- `HOLD` 3건은 진단용이다. CTU malware-1은 명시 CC가 없고 CESNET 27-u12_7, 25-u9_7은 계수 차이가 있었다. UNSW `TPLinkSmartPlug`, `RingDoorBell`, `AwairAirQuality`는 원본과 흐름 자료 접근 거부(HTTP 401)로 미측정이다.

## 검산과 출처

[baseline.csv](baseline.csv)는 68개 목록 중 실행한 65개 항목의 87개 입력(원본 26, 제한 캡처 3, 요약 58)과 설정별 173개 결과다. `records`는 분석 행, `skipped_packets`는 파서가 제외한 패킷이다. `top5`와 `top5_fp`는 각각 상위 5칸의 양성·정상 수다. 입력·설정을 섞어 합산하지 않는다. 각 행은 `c2 = tp + fp + unknown_hits + other_hits`를 만족한다. 다음은 저장소 루트에서 재집계하는 예다.

```sh
python3 - <<'PY'
import csv
with open('docs/c2-evaluation/baseline.csv', encoding='utf-8') as f:
    rows = [r for r in csv.DictReader(f) if r['preset'] == 'default']
for name, group in [('P0', [r for r in rows if r['priority']=='P0' and r['input']=='pcap']),
                    ('TQH', [r for r in rows if r['dataset'].startswith('TQH') and r['input']=='flow'])]:
    print(name, {k: sum(int(r[k]) for r in group) for k in
                 ('positive','tp','top5','benign','fp','c2','unknown_hits','other_hits','omitted')})
PY
```

측정은 동일 소스·입력으로 두 번 실행해 경과 시간 외 결과가 일치했다. P0는 격리한 실제 앱에서 업로드 → `Worker.run` → SQLite 재연결 → API 조회 71건으로 대조했다. 대규모 연결 요약은 워커 함수에 직접 전달했다. 별도의 [오프라인 평가 CLI](../../testdata/c2-evaluation/README.md)나 운영 환경의 파일 수용성까지 검증한 것은 아니다.

이 문서와 후속 연구의 집계는 다음 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 자료를 선별·변환해 C2Hunter로 측정한 결과다. 원 저자의 성능 평가가 아니다.

- [CTU-IDSEVAL-6 v1](https://doi.org/10.5281/zenodo.21027042) — Garcia, Sebastian; Valeros, Veronica; Alya, Gomaa.
- [CESNET-CC25 PCAP](https://doi.org/10.5281/zenodo.16752462) — D. Oškera, J. Koumar, A. Pokorná, K. Jeřábek, T. Čejka. 관련 논문: *Botnet Detection Through Periodic Patterns in Command-and-Control Network Traffic*, CNSM 2025.
- [TQH-C2 v1.2.5](https://doi.org/10.5281/zenodo.23905375) — Deokjo Jeon, DongGue Park.
- [IoT-23 v1.0.0](https://doi.org/10.5281/zenodo.4743746) — Sebastian Garcia, Agustin Parmisano, Maria Jose Erquiaga.

[입력 지문](inputs.sha256)은 당시 로컬 파일을 식별한다. `iot60.head64`는 선두 구간, `description.txt`는 CESNET 배포표 원문, `frozen/observed-span--default.json`은 이전 IoT-23 요약이다.

원본 패킷·주소·세션 기록은 Git에 넣지 않는다. 로컬 성적서 묶음 `artifacts/c2-evaluation/external-benchmark-c5ca2de/`가 있다면 `python3 -B artifacts/c2-evaluation/external-benchmark-c5ca2de/verify.py`로 표와 영수증을 대조할 수 있다. Git만으로 가능한 것은 수치 검산이지 원본 재실행이 아니다. 당시 `receipts.json`의 SHA-256은 `2efbe6b582e04517148fc4da98f3ab55ff965f3af796678e74a59158aacb2652`다.
