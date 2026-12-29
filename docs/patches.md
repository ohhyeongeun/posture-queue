# OS 패치 설치 경과일 수집

Posture Queue v0.4.0은 Microsoft 장치 목록에 OS 업데이트 설치 기록을 연결합니다. [기본 앱 등록, 인증과 권한](endpoints.md)을 먼저 설정하세요. 기존 Microsoft 앱의 환경 변수 `AZURE_CLIENT_ID`와 `AZURE_CLIENT_SECRET`을 사용합니다. 설치 기록 조회를 켜려면 다음 옵션 중 하나 이상을 선택합니다.

| 옵션 | 함께 쓰는 모드 | 사전 준비 |
| --- | --- | --- |
| `--windows-workspace-id` | `--endpoint intune`, `defender` 또는 `both` | Windows Update for Business 보고서가 연결된 Log Analytics 작업 영역 GUID |
| `--macos-attribute-id` | `--endpoint intune` 또는 `both` | Intune에서 아래 스크립트를 할당한 사용자 지정 특성 프로필 GUID |

도구는 보고서를 읽기만 합니다. 테넌트 등록, 에이전트 설치, 원격 스크립트 배포, 패치 실행을 자동으로 수행하지 않습니다. 운영 적용 전에 테스트 테넌트에서 확인하세요.

## Windows

1. [Windows Update for Business 보고서](https://learn.microsoft.com/en-us/windows/deployment/update/wufb-reports-enable)를 설정하고 대상 Windows 클라이언트가 보고하는지 확인합니다. Windows Server는 수집 대상에서 제외합니다. [지원 범위와 보고 지연](https://learn.microsoft.com/en-us/windows/deployment/update/wufb-reports-faq)을 확인하세요.
2. 해당 작업 영역의 **Workspace ID**를 사용합니다. 구독 ID, Entra 테넌트 ID, Azure 리소스 경로와 구분하세요. 앱 서비스 주체에 해당 작업 영역에서 UCClientUpdateStatus 테이블을 조회할 수 있는 Azure RBAC 권한을 부여하세요. Microsoft의 [인증 예시](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api)는 작업 영역 Reader 역할을 사용합니다. 조직에서는 [테이블별 접근 제어](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access)를 우선 검토하세요. Microsoft Graph 장치 조회 권한만으로는 작업 영역을 조회할 수 없습니다.
3. `api.loganalytics.azure.com` HTTPS 접근이 필요합니다. 앱은 별도 토큰 범위 `https://api.loganalytics.azure.com/.default`로 인증하고 [Logs Query API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format)에 고정된 조회 쿼리를 보냅니다. Graph나 Defender 토큰을 재사용하지 않습니다.
4. 작업 영역의 Logs 화면에서 아래와 같이 표본을 확인하세요. 테넌트 GUID를 교체합니다. 최근 90일에 생성된 보고서를 대상으로 하며 실제 보존 기간이 더 짧을 수 있습니다. 조회량과 실행 주기에 따라 비용이 발생할 수 있습니다.

~~~kusto
UCClientUpdateStatus
| where TimeGenerated > ago(90d)
| where AzureADTenantId =~ "11111111-1111-1111-1111-111111111111"
| where UpdateCategory =~ "WindowsQualityUpdate"
| project AzureADDeviceId, TargetKBNumber, UpdateInstalledTime, TimeGenerated
| order by UpdateInstalledTime desc
| take 10
~~~

수집기는 장치별 가장 최근 [UpdateInstalledTime](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/ucclientupdatestatus)과 KB 번호를 읽습니다. TimeGenerated는 같은 설치 건이 마지막으로 보고된 시각입니다. 설치일이 없으면 릴리스 날짜나 마지막 통신일로 대체하지 않습니다. Entra ID가 중복되면 해당 기기의 판정을 보류합니다. Intune과 Defender 양쪽에 일대일로 연결되는 장치는 Intune 행에 한 번만 기록합니다.

~~~sh
posture-queue --endpoint both --tenant-id 11111111-1111-1111-1111-111111111111 --windows-workspace-id 33333333-3333-3333-3333-333333333333 --history private/windows-pilot
~~~

## macOS

Intune 장치 목록만으로는 OS 설치일을 확인할 수 없어 별도 특성을 사용합니다. Microsoft Graph **베타** 경로이므로 API 변경에 영향을 받을 수 있습니다.

1. [macos-last-update.sh](../scripts/macos-last-update.sh)를 검토한 뒤 테스트 Mac에서 `/bin/bash scripts/macos-last-update.sh`로 출력과 실제 OS 업데이트 기록을 비교합니다. macOS의 기본 plutil과 awk로 [InstallHistory.plist의 설치 이력](https://www.macforensics.app/en/artifacts/install-history)을 읽습니다. 앱 목록 전체를 전송하지 않습니다.
2. Intune 관리 센터의 [macOS용 사용자 지정 특성](https://learn.microsoft.com/en-us/intune/device-management/tools/run-shell-scripts-macos#custom-attributes-for-macos)에서 **String** 형식으로 프로필을 생성한 뒤 이 스크립트를 테스트 장치 그룹에 할당합니다. 신뢰하는 관리자가 검토한 파일만 사용하세요. 해당 특성 프로필의 GUID를 기록해 둡니다.
3. 장치 상태 보고에 `PQPATCH1|2026-01-06T05:00:00Z` 형식의 문자열 또는 `PQPATCH1|unknown`이 나타나는지 확인하세요. 마지막으로 기록된 macOS 버전 업데이트, Security Update 또는 Rapid Security Response 이름과 날짜를 이용합니다. 지역별 이름, 설치 이력 누락·삭제, Apple의 형식 변경에 따라 감지하지 못할 수 있습니다. 특정 보안 수정의 설치 여부나 현재 OS 버전을 증명하지 않습니다.
4. Entra 앱에 Microsoft Graph 애플리케이션 권한 `DeviceManagementScripts.Read.All`을 추가하고 관리자 동의를 받습니다. 이 권한은 스크립트 정보를 폭넓게 읽을 수 있으므로 조직에서 허용한 앱에만 부여하세요. [deviceRunStates 조회](https://learn.microsoft.com/en-us/graph/api/intune-devices-devicemanagementscriptdevicestate-list?view=graph-rest-beta)를 사용해 성공한 [실행 결과](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-devicemanagementscriptdevicestate?view=graph-rest-beta)의 설치 시각만 취합니다. 확장된 managedDevice.id로 Intune 기록을 찾습니다. 실행 결과 중 예상 형식 외의 문자열이나 스크립트 오류 원문은 저장하지 않습니다.

~~~sh
posture-queue --endpoint intune --tenant-id 11111111-1111-1111-1111-111111111111 --macos-attribute-id 44444444-4444-4444-4444-444444444444 --history private/mac-pilot
~~~

## 두 원본을 함께 자동 수집

프로젝트 루트의 가상환경에서 `python -m pip install ".[endpoint]"`로 설치하세요. 아래 GUID는 모두 예시입니다. 두 원본의 조회 범위를 검수한 뒤 새 폴더로 시작하세요.

~~~sh
posture-queue --endpoint both --tenant-id 11111111-1111-1111-1111-111111111111 --windows-workspace-id 33333333-3333-3333-3333-333333333333 --macos-attribute-id 44444444-4444-4444-4444-444444444444 --history private/os-updates --every-minutes 480 --fail-on 2
~~~

- 첫 실행은 즉시 진행됩니다. 프로세스가 실행되는 동안 수집이 끝날 때마다 480분을 기다립니다. 단발 실행이나 외부 스케줄러에서는 `--every-minutes`를 빼세요. API 조회 빈도를 높여도 단말의 보고 주기가 변경되지는 않습니다.
- v0.3 스냅샷은 그대로 열 수 있습니다. 설치 기록 수집 추가·제거, 작업 영역 변경, 사용자 지정 특성 변경은 모두 새 비교 범위입니다. 이전 폴더에 이어 쓰면 범위 불일치 오류가 발생합니다.
- 결과 JSON의 `patches` 목록에는 기준 이내 장치도 포함됩니다. `installed_at`은 마지막으로 확인된 설치 시각, `observed_at`은 원본이 해당 결과를 보고한 시각, `patch_age_days`는 스냅샷 수집 시각까지 지난 만 24시간 단위의 일수입니다. 오늘 다시 열어도 같은 결과를 얻습니다.
- 만 31일 이상이면 P2 PATCH입니다. 근거가 7일 넘게 오래되면 이전 기록에서 계산한 경과일을 참고용으로 표시하고 P2 PATCH_DATA로 분류합니다. 누락·실패·중복 ID·시각 역전은 경과일이 null입니다. 이 규칙은 운영팀의 검토 기준이며 최신 보안 업데이트 준수 판정과 다릅니다.
- 403, 빈 API 전체 응답, Graph의 장치 연결 정보 누락, 중복 행, Azure Monitor의 [부분 오류](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/response-format)가 발생하면 수집을 중단하고 이전 기준을 보존합니다. 일부 장치만 이력이 없다면 개별 확인 항목을 만듭니다. 모든 장치가 확인 필요로 나온다면 테넌트, 앱 권한, 프로필 할당, 보존 기간, Entra ID를 먼저 확인하세요.

## 인증 없이 검증하기

~~~sh
python posture.py examples/patches.json --html patch-report.html --json-out patch-queue.json
~~~

가상 데이터에서 Windows 45일, macOS 4일, 장치 ID 미확인 1건을 확인할 수 있습니다. 공개 테스트는 모의 API 응답과 합성 설치 기록을 사용합니다.
