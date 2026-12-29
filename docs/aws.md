# AWS 운영 가이드

## 범위와 권한

한 번에 하나의 상용 AWS 계정을 조회합니다. 동일 계정에서 여러 리전을 지정할 수 있습니다. 여러 계정을 운영한다면 프로필·예상 계정 ID·출력 디렉터리를 계정별로 분리하세요.

| 사용 모드 | 필요한 작업 | 호출 방식 |
| --- | --- | --- |
| 공통 | [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) | 수집 전 실제 호출 계정과 예상 계정 일치 확인. 별도 Allow 불필요 |
| securityhub | [securityhub:GetFindings](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html) | 활성화된 Security Hub CSPM에서 계정, 리전, ACTIVE 조건으로 100건씩 전체 페이지 조회 |
| iam | [iam:ListUsers](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListUsers.html), [iam:GetLoginProfile](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetLoginProfile.html), [iam:ListMFADevices](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListMFADevices.html) | 사용자 목록을 순회하고 콘솔 로그인 프로필이 있는 사용자에 한해 MFA 장치 목록 확인 |

[읽기 전용 정책 예시](reader-policy.json)는 서울 리전과 예시 계정의 both 모드용입니다. 관리자와 다음 항목을 검토하세요.

1. 사용자 ARN 안의 예시 계정 ID를 대상 계정으로 바꾸고, RequestedRegion을 허용할 리전 목록으로 수정합니다.
2. securityhub만 조회하면 IAM 문장 두 개를 제거합니다. iam만 조회하면 ReadFindings 문장을 제거합니다.
3. 정책을 별도 읽기 전용 역할 또는 권한 세트에 적용합니다. 기존 권한과 조직 정책도 확인합니다. 도구는 권한을 생성하거나 서비스를 활성화하지 않습니다.
4. Security Hub 관리자 계정은 구성원 경보에 대한 API 접근권을 가질 수 있습니다. 도구의 계정·리전 필터는 조회 범위를 줄이지만 IAM 권한 경계를 대체하지 않습니다. [Security Hub 권한 참조](https://docs.aws.amazon.com/service-authorization/latest/reference/list_securityhub.html)와 [IAM 권한 참조](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)를 확인하세요.

## 설치와 인증

저장소 루트에서 Python 3.10 이상으로 가상환경을 준비합니다.

~~~sh
python -m venv .venv
~~~

PowerShell에서는 `.\.venv\Scripts\Activate.ps1`, Bash에서는 `source .venv/bin/activate`로 활성화합니다. 이후 다음 명령을 실행합니다.

~~~sh
python -m pip install ".[aws]"
posture-queue --help
~~~

AWS CLI v2로 IAM Identity Center 프로필을 처음 구성할 경우 `aws configure sso --profile audit-reader`를 실행합니다. 조직에서 제공하는 로그인 정보와 읽기 전용 역할을 사용합니다.

~~~sh
aws sso login --profile audit-reader
aws sts get-caller-identity --profile audit-reader --region ap-northeast-2 --query Account --output text
~~~

예상 계정 ID는 조직의 승인된 계정 목록과 대조하세요. 계정 검사를 유지하려면 위 명령의 반환값을 자동으로 `--account-id`에 넘기지 마세요. 키나 세션 토큰을 인수·코드·이슈에 넣지 않습니다. `--profile` 생략 시 [Boto3 기본 인증 체인](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html)을 사용합니다. 예약 작업에는 기간이 짧은 역할 자격 증명을 제공하는 실행 환경을 권장합니다. 프로필은 신뢰하는 로컬 설정만 사용하세요.

## 검수 절차

실제 계정과 조직 정책에 따른 API 동작은 배포 전 별도로 검증하세요. 제한된 테스트 계정과 접근이 통제된 출력 폴더를 사용합니다. 아래의 123456789012와 audit-reader는 예시입니다.

~~~sh
mkdir private
posture-queue --aws --profile audit-reader --account-id 123456789012 --region ap-northeast-2 --service both --save-snapshot private/day1.json --html private/day1.html --json-out private/queue1.json
~~~

1. 보고서 상단 계정과 리전, 수집 시간을 확인합니다. 미수집 영역은 JSON에서 null입니다.
2. Security Hub CSPM의 같은 계정과 리전에서 ACTIVE 경보를 대조합니다. ARCHIVED, RESOLVED, SUPPRESSED, PASSED 및 Sample이 참인 항목은 제외합니다. NOTIFIED는 유지합니다. 경보 제목과 리소스 ID를 표본 확인합니다.
3. IAM 콘솔 사용자를 표본 확인합니다. GetLoginProfile의 NoSuchEntity는 비밀번호가 없거나 조회 중 삭제된 경우로 보고 제외합니다. MFA는 장치 등록 여부만 확인하며 실제 인증 강제 여부, 루트 사용자, 연동 IdP, Identity Center 사용자는 점검하지 않습니다.
4. 같은 범위로 아래 비교를 실행합니다. JSON의 queue와 absent를 살펴보고 경보의 신규·지속·미관측 상태를 대조합니다. 기준 파일은 그대로 둡니다.

~~~sh
posture-queue --aws --profile audit-reader --account-id 123456789012 --region ap-northeast-2 --service both --previous private/day1.json --save-snapshot private/day2.json --html private/day2.html --json-out private/queue2.json --fail-on 1
~~~

5. 저장된 파일로 로컬에서 같은 결과가 나오는지 확인합니다. 이 명령은 AWS에 연결하지 않습니다.

~~~sh
posture-queue private/day2.json --previous private/day1.json --json-out private/replay.json
~~~

## 비교와 데이터 관리

- Security Hub CSPM의 ASFF GetFindings를 지원합니다. GetFindingsV2의 OCSF 입력은 지원하지 않습니다. 홈 리전 집계가 설정되어 있어도 명시한 원본 리전만 요청합니다. 여러 리전은 `--region`을 반복합니다.
- 계정·리전 집합·서비스 모드·단말 파일 포함 여부·스키마가 같아야 비교됩니다. 단말 목록의 출처나 완전성은 운영자가 확인해야 합니다. 조회 도중 원본이 바뀔 수 있으며 수집 시각은 완료 시점(UTC)입니다.
- 경보는 계정, 리전, ProductArn, Id가 같으면 가장 높은 순위를 유지합니다. AWS 경보 입력 수는 제외 규칙 적용 후 중복 병합 전 건수입니다. IAM은 AWS UserId로, 단말은 id로 비교합니다. 우선순위가 달라지면 previous_priority를 제공합니다.
- 수집 스냅샷은 경보 ID, 제품 ARN, 계정, 리전, 제목, 갱신 시간, 심각도, 리소스 ID와 선택한 IAM·단말 정보를 포함합니다. 원본 설명·태그·장치 일련번호는 저장하지 않습니다. 보고서와 표준 출력에도 민감한 식별자가 남을 수 있습니다.
- 조직의 보관 정책에 따라 암호화된 저장소와 제한된 디렉터리 권한을 사용하세요. 공개 GitHub Actions 로그, 아티팩트, 메신저에 실제 데이터를 올리지 마세요. 같은 파일로 동시에 출력하지 마세요. 파일별로 임시 파일을 쓴 뒤 교체하며, 여러 파일의 교체가 단일 트랜잭션으로 묶이지는 않습니다.
- 순차 수집하며 전체 결과를 메모리에 유지합니다. IAM은 사용자마다 프로필 조회, 콘솔 사용자마다 추가 MFA 조회가 발생합니다. 대규모 계정은 실행 시간과 메모리를 측정한 뒤 주기를 정하세요. 연결 5초, 읽기 30초, SDK 표준 재시도는 최초 요청 포함 최대 5회입니다.

## 장애 대응과 자동화

| 종료 코드 또는 메시지 | 확인 사항 |
| --- | --- |
| 0 | 수집·분석 완료. 임계값을 지정하지 않으면 경보가 있어도 0 |
| 1 | 결과 저장 완료. 현재 항목 중 하나 이상이 지정한 우선순위 이상. `--fail-on 1`은 P0·P1을 포함 |
| 2 | 입력, 인증, API 또는 파일 오류. 기존 정상 기준을 유지하고 이번 실행의 결과를 폐기 |
| account mismatch | 승인한 계정과 프로필, 역할 확인. 예상 ID를 임의 변경하지 않음 |
| AccessDenied 또는 InvalidAccessException | 메시지에 나온 작업의 역할·리전·조직 정책과 Security Hub CSPM 활성 상태 확인 |
| NoCredentialsError / ProfileNotFound / SSO 세션 오류 | 실행 주체의 프로필 및 SSO 로그인 갱신 확인 |
| snapshot scope mismatch | 동일한 수집 조건을 사용하거나 새 범위로 별도 기준 생성 |

예약 실행에서는 0과 1을 모두 수집 성공으로 처리하고 조치 경보와 수집 실패 알림을 구분합니다. 각 실행에 새 출력 경로를 할당합니다. 예상치 못한 건수 급감은 미관측 항목과 수집 범위를 조사한 뒤 다음 기준으로 승인하세요. 서비스 호출이나 검증 단계가 실패하면 결과 파일을 쓰지 않습니다.
