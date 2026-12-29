# Posture Queue

[![tests](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml/badge.svg)](https://github.com/ohhyeongeun/posture-queue/actions/workflows/tests.yml) · MIT · Python 3.10+ · [패치 설치일 설정](docs/patches.md) · [Intune·Defender 운영 가이드](docs/endpoints.md) · [AWS 운영 가이드](docs/aws.md)

**Microsoft Intune과 Defender for Endpoint에서 단말 상태를 자동 수집하고 AWS Security Hub CSPM 경보, IAM 콘솔 MFA와 함께 검토합니다.** 조치 순서를 정하고 이전 점검과 비교해 신규·지속·미관측 항목과 우선순위 변화를 표시합니다. 원본 서비스의 설정은 변경하지 않습니다.

![가상 데이터로 만든 조치 목록](docs/endpoint.png)

## 1분 데모

아래 명령은 가상 데이터와 Python 표준 라이브러리만 사용합니다. 브라우저에서 report.html을 열어 담당 팀과 순위를 선택하거나 리소스 ID를 검색하세요.

~~~sh
git clone https://github.com/ohhyeongeun/posture-queue.git
cd posture-queue
python posture.py examples/endpoint-after.json --previous examples/endpoint-before.json --html report.html
~~~

[예시 HTML 다운로드](https://github.com/ohhyeongeun/posture-queue/releases/download/v0.3.0/endpoint-report.html) · [이전 입력](examples/endpoint-before.json) · [현재 입력](examples/endpoint-after.json)

가상 시나리오의 Intune 3건과 Defender 2건 중 2쌍이 연결됩니다. 같은 Mac의 정책 미준수는 지속되고, 센서 데이터가 끊겨 새 항목이 하나 생겼습니다. 대응 기록이 없는 Windows 장치는 별도 확인 대상으로 표시됩니다.

## 단말 자동 수집

[Entra 앱 등록과 읽기 권한 설정](docs/endpoints.md)을 먼저 진행하세요. 실행 환경에서 `AZURE_CLIENT_ID`와 `AZURE_CLIENT_SECRET`을 공급하고 아래 예시 GUID를 조직의 테넌트 ID로 바꿉니다.

~~~sh
python -m pip install ".[endpoint]"
posture-queue --endpoint both --tenant-id 11111111-1111-1111-1111-111111111111 --history private/fleet --every-minutes 60 --fail-on 1
~~~

| 옵션 | 동작 |
| --- | --- |
| `--endpoint intune` | 정책 준수, 암호화, 마지막 동기화 점검 |
| `--endpoint defender` | 온보딩, 센서 상태, 마지막 전체 보고 점검 |
| `--endpoint both` | 두 목록 조회 및 Entra 장치 ID 일대일 연결 |
| `--history DIR` | 직전 성공 기록과 비교하고 실행별 HTML, JSON, 스냅샷 저장 |
| `--every-minutes 60` | 첫 실행 후 프로세스가 살아 있는 동안 60분 간격으로 반복. 생략하면 1회 실행 |

AWS와 함께 수집하려면 `python -m pip install ".[aws,endpoint]"`로 설치하고 [통합 실행 예시](docs/endpoints.md#aws와-한-번에-보고하기)를 사용하세요. `--devices` 파일 입력과 Microsoft 수집은 동시에 쓸 수 없습니다.

## OS 패치 경과일 자동 수집

현재 수집 옵션에 Windows는 `--windows-workspace-id`, Mac은 `--macos-attribute-id`를 추가하세요. 두 옵션은 독립적으로 사용합니다. [권한과 데이터 원본 준비](docs/patches.md)가 필요하며, 처음 활성화할 때는 새 이력 폴더를 지정하세요.

- Windows Update for Business의 품질 업데이트 설치 시각을 Azure Monitor Logs에서 읽습니다. Entra 장치 ID로 Intune 또는 Defender 장치에 연결합니다.
- macOS는 관리자가 Intune에 등록한 [사용자 지정 특성](scripts/macos-last-update.sh)의 결과를 Microsoft Graph 베타 API로 읽습니다.
- 경과일은 수집 시각 기준으로 계산합니다. 30일을 초과하면 PATCH, 기록이 없거나 신뢰하기 어려우면 PATCH_DATA로 분리합니다. 최신 패치 준수 여부는 별도로 확인하세요.

~~~sh
python posture.py examples/patches.json --html patch-report.html
~~~

[가상 데이터로 만든 패치 보고서](https://github.com/ohhyeongeun/posture-queue/releases/download/v0.4.0/patch-report.html)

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
| P1 | HIGH, 심각도 라벨 누락(UNRATED), 그 외 MFA 미등록, Intune 미준수·암호화 미적용, Defender 센서 통신 장애·데이터 없음, 파일의 EDR 미작동 |
| P2 | MEDIUM, 오프라인 점검표의 SSO 미전환, OS 패치 설치 후 30일 초과 또는 설치 기록 확인 필요, 보고 지연·상태 미확인·장치 연결 검토 |
| P3 | LOW, INFORMATIONAL |

AWS 모드에서는 관리자 권한이나 SSO 상태를 추론하지 않습니다. 단말의 마지막 보고 시각으로 패치 일자를 추정하지 않습니다. 자동 조치는 수행하지 않습니다. v0.4.0은 합성 데이터와 모의 API 응답으로 검증했습니다. 도입 전 테스트 계정에서 [검수 절차](docs/aws.md#검수-절차)를 진행하세요.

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
python -m pip install ".[aws,endpoint]"
python -m unittest -v
~~~

테스트는 더미 자격 증명과 botocore Stubber, HTTP 전송 모의를 사용합니다. 실제 AWS 계정이나 Microsoft 테넌트가 필요 없습니다. GitHub Actions는 Windows와 Ubuntu에서 오프라인 실행과 설치된 CLI를 확인합니다. 오프라인 기능만 테스트하려면 `python -m unittest test_posture`를 실행하세요.

실제 보고서와 로그는 공개 이슈에 올리지 마세요. 재현에는 식별자와 리소스 이름을 모두 바꾼 가상 데이터를 사용하세요. [MIT License](LICENSE)
