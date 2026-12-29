# Posture Queue

[![tests](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml/badge.svg)](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml) · MIT · Python 3.10+ · [한국어 운영 가이드](docs/aws.md)

**AWS Security Hub CSPM 경보, IAM 콘솔 사용자 MFA 등록 여부, 단말 점검표를 한 번에 검토합니다.** 조치 순서를 정하고 이전 점검과 비교해 신규·지속·미관측 항목과 우선순위 변화를 표시합니다. AWS 설정은 변경하지 않습니다.

![가상 데이터로 만든 조치 목록](docs/report.png)

## 1분 데모

아래 명령은 가상 데이터와 Python 표준 라이브러리만 사용합니다. 브라우저에서 report.html을 열어 담당 팀과 순위를 선택하거나 리소스 ID를 검색하세요.

~~~sh
git clone https://github.com/ohhyeongeun/posture-queue.git
cd posture-queue
python posture.py examples/aws-after.json --previous examples/aws-before.json --html report.html
~~~

[예시 HTML 다운로드](https://github.com/ohhyeongeun/posture-queue/releases/download/v0.2.0/report.html) · [이전 입력](examples/aws-before.json) · [현재 입력](examples/aws-after.json)

가상 시나리오에서 현재 항목은 4건입니다. 신규는 1건이지만, 먼저 검토할 항목은 P1에서 P0으로 올라간 **기존 경보**입니다. 이전에 보였던 2건은 원본 데이터와 대조할 수 있도록 미관측으로 표시합니다. 이 숫자는 운영 성과를 나타내지 않습니다.

## AWS에서 수집하기

가상환경에서 설치하세요. 아래 명령의 계정 ID와 프로필명은 예시입니다. 사전에 [권한 정책과 인증 절차](docs/aws.md)를 확인하세요.

~~~sh
python -m pip install ".[aws]"
aws sso login --profile audit-reader
posture-queue --aws --profile audit-reader --account-id 123456789012 --region ap-northeast-2 --service both --save-snapshot first.json --html first.html
~~~

이후 동일한 범위로 다시 수집합니다. 다음 명령은 HTML과 JSON을 함께 저장하고 P0 또는 P1이 있으면 종료 코드 1을 반환합니다.

~~~sh
posture-queue --aws --profile audit-reader --account-id 123456789012 --region ap-northeast-2 --service both --previous first.json --save-snapshot second.json --html second.html --json-out queue.json --fail-on 1
~~~

| 옵션 | 동작 |
| --- | --- |
| `--service securityhub` | 기본값. 지정한 계정과 리전의 Security Hub CSPM GetFindings(ASFF) 조회 |
| `--service iam` | IAM 콘솔 사용자의 MFA 등록 여부만 점검. STS 호출에 사용할 리전 하나 지정 |
| `--service both` | 두 수집기를 함께 실행. IAM은 계정당 한 번 순회 |
| `--region ap-northeast-2 --region us-east-1` | 지정한 리전을 각각 조회. 한 리전이라도 실패하면 수집 중단 |
| `--devices examples/devices.json` | 조직에서 내보낸 [단말 점검표](examples/devices.json)를 AWS 결과에 추가 |
| `--save-snapshot FILE` | 다음 점검에서 `--previous`로 사용할 정규화된 원본 저장 |
| `--json-out FILE` | 조치 목록 저장. HTML과 JSON 파일을 모두 생략하면 표준 출력으로 JSON 반환 |

## 우선순위

| 순위 | 기본 기준 |
| --- | --- |
| P0 | CRITICAL, 오프라인 점검표에서 명시된 관리자 MFA 미등록 |
| P1 | HIGH, 심각도 라벨 누락(UNRATED), 그 외 MFA 미등록, EDR 미작동 |
| P2 | MEDIUM, 오프라인 점검표의 SSO 미전환, 마지막 패치 후 30일 초과 |
| P3 | LOW, INFORMATIONAL |

AWS 모드에서는 관리자 권한이나 SSO 상태를 추론하지 않습니다. 단말은 파일 입력만 지원합니다. 자동 조치와 실시간 감시는 수행하지 않습니다. v0.2.0은 합성 데이터와 AWS SDK 모의 응답으로 검증했습니다. 도입 전 테스트 계정에서 [검수 절차](docs/aws.md#검수-절차)를 진행하세요.

## 오프라인 호환성

저장한 스냅샷은 SDK가 없는 환경에서도 다시 분석할 수 있습니다. 기존 v0.1 입력도 계속 지원합니다.

~~~sh
python posture.py examples/after.json --previous examples/before.json --html local.html
~~~

- `iam` 배열에는 고유 문자열 id와 admin, mfa, sso 불리언을 넣습니다. 사람이 사용하는 계정이 대상입니다.
- `devices` 배열에는 고유 문자열 id, edr 불리언, 0 이상의 정수 patch_age_days를 넣습니다.
- `Findings` 배열에는 ASFF의 ProductArn과 Id가 필요합니다. Severity.Label이 없으면 UNRATED로 분류합니다. 여러 계정이나 리전을 합치려면 AwsAccountId와 Region을 일관되게 포함하세요.
- 세 배열은 모두 필요합니다. 수집 실패를 빈 배열로 대체하면 비교가 왜곡됩니다. AWS 수집 스냅샷은 동일한 메타데이터 형식의 이전 파일과만 비교됩니다.

## 개발과 검증

~~~sh
python -m pip install ".[aws]"
python -m unittest -v
~~~

테스트는 더미 자격 증명과 botocore Stubber, HTTP 전송 모의를 사용합니다. 실제 AWS 계정이 필요 없습니다. GitHub Actions는 Windows와 Ubuntu에서 오프라인 실행과 설치된 CLI를 확인합니다. 오프라인 기능만 테스트하려면 `python -m unittest test_posture`를 실행하세요.

실제 보고서와 로그는 공개 이슈에 올리지 마세요. 재현에는 식별자와 리소스 이름을 모두 바꾼 가상 데이터를 사용하세요. [MIT License](LICENSE)
