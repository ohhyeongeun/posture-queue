# Posture Queue

[![tests](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml/badge.svg)](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml) · MIT · Python 3.10+

AWS Security Hub 경보와 계정·단말 점검표를 읽어 **오늘 먼저 확인할 항목과 담당 팀**을 정리합니다. 표준 라이브러리만 사용하며 네트워크 연결이나 클라우드 자격 증명이 필요 없습니다.

## 1분 데모

~~~sh
git clone https://github.com/ohhyeongeun/posture-queue.git
cd posture-queue
python posture.py examples/after.json --previous examples/before.json --html report.html
~~~

브라우저에서 report.html을 엽니다. 지정한 출력 파일은 덮어씁니다. [완성된 예시 보고서](https://github.com/ohhyeongeun/posture-queue/releases/download/v0.1.0/report.html)도 내려받을 수 있습니다.

| 가상 점검 결과 | 이전 | 현재 |
| --- | ---: | ---: |
| 관리자 MFA 미등록 | 1 | 0 |
| SSO 미전환 | 1 | 1 |
| 단말 EDR 및 패치 점검 항목 | 2 | 0 |
| AWS HIGH 경보 | 1 | 1 |
| 합계 | 5 | 2 |

AWS 경보 수는 같지만 alert-17이 사라지고 alert-18이 생겼습니다. SRE는 신규 경보를 먼저 검토하고 Identity 팀은 지속된 SSO 전환 건을 추적합니다. 이전 항목 4건은 원본과 수집 범위를 대조한 뒤 종료 여부를 결정합니다. 이 수치는 합성 데이터로 재현한 시나리오입니다.

## 데이터 준비

[입력 예시](examples/before.json)처럼 동일한 범위와 시점의 자료를 한 JSON 객체에 넣습니다. 세 배열 모두 필수이며 빈 배열도 허용합니다. 수집 실패 시 빈 배열로 대체하면 비교 결과가 왜곡됩니다.

* iam — 사용자별 고유 id 문자열과 admin, mfa, sso 불리언. 사람이 사용하는 계정만 포함합니다.
* devices — 단말별 고유 id 문자열, edr 불리언과 마지막 패치 이후 경과 일수 patch_age_days(0 이상의 정수).
* Findings — Security Hub 내보내기에서 ProductArn, Id, Severity.Label을 사용합니다. RecordState가 ARCHIVED이거나 Workflow.Status가 RESOLVED 또는 SUPPRESSED이면 제외합니다. 상태가 없으면 검토 대상으로 포함합니다. 모든 페이지를 합쳐 입력하세요.

계정과 단말은 영역·ID·규칙으로, AWS는 ProductArn과 Id로 비교합니다. 중복 AWS 경보는 가장 높은 우선순위를 유지합니다. 우선순위가 바뀌어도 키가 같으면 지속으로 분류합니다. 이전 파일을 생략하면 현재 항목을 기준으로 표시합니다.

## 운영 기준

| 순위 | 예시 정책 |
| --- | --- |
| P0 | 관리자 MFA 미등록, CRITICAL |
| P1 | 일반 사용자 MFA 미등록, EDR 미작동, HIGH |
| P2 | SSO 미전환, 패치 경과 30일 초과, MEDIUM |
| P3 | LOW, INFORMATIONAL |

조직별 기준은 posture.py의 inspect_snapshot에서 조정합니다. 자산 중요도나 예외 승인은 별도로 검토하세요. 원본 설정을 직접 검사하거나 변경하지 않습니다. 실데이터와 보고서에는 식별자가 포함되므로 비공개로 보관하세요.

## 자동화와 기여

~~~sh
python posture.py examples/after.json --fail-on 1 > queue.json
python -m unittest -v
~~~

HTML 옵션을 생략하면 JSON으로 현재 목록(queue), 미관측 목록(absent), 원본 건수(counts)를 출력합니다. 위 예제는 P0 또는 P1이 있어 종료 코드 1을 반환합니다. 정상은 0, 입력 오류는 2입니다. 규칙 변경 PR에는 합성 데이터로 경계값 테스트를 추가해 주세요.
