# Intune과 Defender for Endpoint 자동 수집

Posture Queue는 Microsoft 상용 클라우드의 장치 목록을 읽어 단말별로 검토할 항목을 정리합니다. 장치에 에이전트를 설치하거나 격리, 동기화, 설정 변경을 요청하지 않습니다. 실행할 때마다 새 인증 토큰을 받아 전체 목록을 순차 조회합니다.

## 1. 실행 환경 준비

Python 3.10 이상에서 저장소를 복제한 후 가상환경을 만듭니다. 다음은 PowerShell 예시입니다.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[endpoint]"
.\.venv\Scripts\posture-queue.exe --help
~~~

AWS와 함께 사용하려면 설치 옵션을 `".[aws,endpoint]"`로 바꾸세요. Bash에서는 `.venv/bin/activate`를 불러온 뒤 같은 pip 명령을 사용하면 됩니다. 아래 명령은 가상환경을 활성화했거나 해당 경로의 실행 파일을 사용하는 것으로 가정합니다. 예시 테넌트와 계정 번호는 모두 가상 값입니다.

## 2. 읽기 전용 애플리케이션

조직의 Entra 관리자와 대상 테넌트의 서비스 라이선스 및 조회 범위를 확인하세요. 단일 테넌트 앱을 등록하고, 사용할 서비스의 **애플리케이션 권한**에만 관리자 동의를 부여합니다. 사용자 위임 로그인은 사용하지 않습니다.

| 모드 | API와 호출 | 애플리케이션 권한 |
| --- | --- | --- |
| intune | [Microsoft Graph managedDevices](https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0) | Microsoft Graph → `DeviceManagementManagedDevices.Read.All` |
| defender | [Defender for Endpoint List machines](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines) | WindowsDefenderATP → `Machine.Read.All` |
| both | 같은 앱으로 두 목록 조회 | 위 두 권한 |

- Intune에는 테넌트의 활성 Intune 라이선스가 필요합니다. Defender는 해당 서비스가 제공하는 보존 기간 내의 장치 목록만 조회합니다. 두 서비스 모두에 없는 장치는 발견할 수 없습니다.
- [Microsoft Entra client credentials](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) 방식으로 테넌트별 토큰을 요청합니다. Graph에는 `https://graph.microsoft.com/.default`를 사용합니다. Defender 호출 주소는 `api.security.microsoft.com`이며, [Microsoft의 앱 인증 지침](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp)에 따라 토큰 범위는 `https://api.securitycenter.microsoft.com/.default`를 사용합니다.
- 실행 환경에 `AZURE_CLIENT_ID`(애플리케이션 GUID)와 `AZURE_CLIENT_SECRET`(비밀 값)을 주입하세요. `--tenant-id`에는 디렉터리 GUID가 들어갑니다. 공용 로그인 경로, 개인 계정, 정부·중국 클라우드, 인증서 및 관리 ID는 이 버전에서 지원하지 않습니다.
- 장기 실행 시 조직의 비밀 관리 시스템에서 별도 실행 계정에만 값을 전달하세요. 명령줄, 소스, 저장소, 예약 작업 인수에 비밀을 넣지 마세요. 비밀을 교체하면 실행 프로세스도 재시작하세요.
- 방화벽에서 `login.microsoftonline.com`, `graph.microsoft.com`, `api.security.microsoft.com` 중 사용하는 호스트로 나가는 HTTPS를 허용해야 합니다. 클라이언트는 자동 리디렉션과 환경 프록시를 사용하지 않습니다. 페이지 링크는 동일한 HTTPS 호스트와 API 경로 안에서만 따라갑니다.

### PowerShell에서 한 번 시험하기

활성화한 가상환경에서 새 PowerShell 세션을 사용하세요. 아래 예시는 현재 프로세스에서만 변수를 설정하고 실행 후 제거합니다. 비밀은 화면에 표시되지 않지만 실행 중에는 프로세스 환경에 일반 문자열로 존재합니다.

~~~powershell
$tenant = Read-Host "Tenant ID"
$env:AZURE_CLIENT_ID = Read-Host "Client ID"
$secret = Read-Host "Client secret" -AsSecureString
try {
    $env:AZURE_CLIENT_SECRET = [System.Net.NetworkCredential]::new("", $secret).Password
    posture-queue --endpoint both --tenant-id $tenant --history private/pilot
    Write-Output "Exit code $LASTEXITCODE"
} finally {
    Remove-Item Env:AZURE_CLIENT_SECRET, Env:AZURE_CLIENT_ID -ErrorAction SilentlyContinue
    $secret.Dispose()
}
~~~

## 3. 반복 수집

실행 계정에 위 환경 변수가 준비된 상태에서 실행합니다. 첫 회는 즉시 수집하고, 이후 각 실행이 끝난 시점부터 60분을 기다립니다.

~~~sh
posture-queue --endpoint both --tenant-id 11111111-1111-1111-1111-111111111111 --history private/fleet --every-minutes 60 --fail-on 1
~~~

- `--every-minutes`는 5~10080분을 허용합니다. 프로세스가 실행되는 동안만 반복하며 Ctrl+C로 중지합니다. 서비스나 예약 작업을 설치하지 않습니다. 재부팅 후 상시 실행하려면 운영 환경의 프로세스 관리자를 사용하세요.
- Windows 작업 스케줄러나 cron에서 호출한다면 `--every-minutes`를 빼고 절대 경로를 사용합니다. 동일한 폴더에 동시에 쓰는 작업이 없도록 설정하세요. 외부 스케줄러와 내장 반복을 중복 사용하지 마세요.
- 한 번 실행하면 종료 코드는 정상 0, 지정 순위 이상 발견 1, 수집·검증·파일 오류 2입니다. 반복 모드에서는 매회 UTC 시간과 상태를 표준 오류에 출력하며 다음 주기에 다시 시도합니다. 인증 오류가 지속되면 운영자가 조치해야 합니다.
- `--history`는 실행 시각(UTC)을 이름으로 사용해 `.html`, `.queue.json`, `.snapshot.json`을 저장합니다. 마지막에 저장된 스냅샷만 다음 실행의 비교 기준으로 사용합니다. 임계값에 도달해도 수집이 완료된 기준은 유지됩니다. 파일별로 교체하므로 저장 오류 뒤 스냅샷 없이 남은 보고서는 폐기하세요.
- 테넌트, 앱, 수집 서비스, AWS 계정 및 리전 조합별로 전용 폴더를 사용하세요. `--history`는 `--previous`, `--save-snapshot`, `--json-out`, `--html`과 함께 쓸 수 없습니다. 소스가 변하면 새 폴더에서 시작하세요. 이전 기준이 잘못된 경우에는 원인을 확인한 후 검증된 파일로 별도 폴더를 초기화하세요.

### AWS와 한 번에 보고하기

[읽기 전용 AWS 역할](aws.md)도 설정해야 합니다. Microsoft 서비스 선택은 `--endpoint`, AWS 서비스 선택은 `--service`입니다. 어느 한 수집기가 실패해도 이번 결과를 저장하지 않습니다. 수집 일정을 독립적으로 운영하려면 서로 다른 폴더에 별도 명령을 실행하세요.

~~~sh
posture-queue --aws --account-id 123456789012 --region ap-northeast-2 --service both --endpoint both --tenant-id 11111111-1111-1111-1111-111111111111 --history private/combined
~~~

## 4. 판단 기준

- [Intune managedDevice](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0)에서 정책 미준수나 암호화 미적용이 보고되면 P1, 판정 유예·누락·충돌이면 P2로 분류합니다. 플랫폼별 보고 방식에 따라 실제 장치 상태를 확인하세요.
- [Defender machine](https://learn.microsoft.com/en-us/defender-endpoint/api/machine)에서 온보딩된 장치의 센서 데이터 없음 또는 통신 장애는 P1입니다. 비활성·알 수 없음·등록 검토 대상은 P2입니다. 미등록 장치에 대해 센서 고장을 추정하지 않습니다.
- 마지막 Intune 동기화 또는 Defender 전체 보고가 수집 시점보다 7일 넘게 오래되거나, 누락되거나, 5분 넘게 미래라면 P2입니다. 이 임계값은 프로젝트 기본값입니다. 마지막 보고 시각은 패치 설치 시각이 아닙니다. 실제 설치일을 수집하려면 [패치 원본 연결](patches.md)을 추가하세요. 옵션을 사용하지 않으면 기존 파일 입력에서만 패치 경과일을 평가합니다.
- 두 서비스를 함께 수집할 때 유효한 Entra 장치 GUID가 양쪽에 정확히 한 번씩 있는 경우만 연결합니다. Windows·macOS Intune 장치의 대응 기록이 불명확하면 MDE_LINK(P2)로 분류합니다. 이름으로 연결하지 않습니다. 한쪽에만 있는 기록도 유지합니다.
- 단말 그룹 수는 두 원본 행 수를 합쳐 일대일 연결 수를 뺀 값입니다. 중복 등록과 누락 때문에 실제 물리 장치 수와 다를 수 있습니다. 비교 키는 원본 서비스와 그 서비스의 장치 ID, 규칙입니다. 이름 변경은 이어서 추적하며 재등록으로 ID가 바뀌면 새 항목으로 처리합니다.
- HTML과 JSON에는 장치 이름, ID 및 상태 정보가 남습니다. 토큰, 비밀 값, 사용자 이메일, IP 주소, 원본 응답 전체를 저장하지 않습니다. 보호된 저장소에서 조직의 보존·폐기 일정을 따르세요. 파일을 자동으로 삭제하지 않습니다.

## 5. 오류와 검수

| 상황 | 동작 및 확인 항목 |
| --- | --- |
| 401·403 | 테넌트, 앱 ID, 비밀 만료, 관리자 동의, 서비스 라이선스, Defender 토큰 범위를 확인합니다. |
| 404·빈 전체 목록 | Defender에는 최근 장치가 없을 수 있습니다. 누락으로 인한 대량 미관측 처리를 방지하기 위해 수집 오류로 처리합니다. |
| 429·일시적 장애 | [Retry-After](https://learn.microsoft.com/en-us/graph/throttling)의 초 단위 지연을 반영합니다. 120초 초과 또는 해석 불가 시 실행을 중단합니다. 요청마다 최대 4회 시도합니다. |
| 페이지 반복·중복 ID | 기준을 바꾸지 않고 중단합니다. [Graph 다음 페이지](https://learn.microsoft.com/en-us/graph/paging)와 Defender의 $top·$skip을 사용합니다. 페이지 상한은 서비스별 10,000입니다. |
| 데이터 급감 | API가 비어 있지 않은 일부 기록만 반환한 경우를 모두 판별할 수는 없습니다. 수집 권한과 범위, 보존 기간을 확인하고 이전 미관측 항목을 검토하세요. |

공개 예제와 CI는 합성 데이터로 검증합니다. 실제 배포 전 테스트 테넌트에서 각 서비스의 건수와 표본 장치의 ID·상태를 관리 화면과 대조하세요. 동일한 범위로 다시 실행해 기준 파일과 신규·미관측 항목을 확인한 뒤 반복 수집을 시작하세요.
