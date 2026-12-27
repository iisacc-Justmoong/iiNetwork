# Windows IPv6 scope 검증

## Windows x64 설치와 헤더 호환성

`SDK`를 포함하는 디렉터리의 PowerShell에서 `.\SDK\Windows\Install.ps1 --only iiNetwork`를 실행한다. `--plan`을 추가하면 현재 소스 버전과 선행 모듈을 확인할 수 있다. [설치 안내](../../Windows/README.md)에 도구와 외부 의존성 준비 방법이 있다.

Windows의 `min`과 `max`가 먼저 정의된 환경에서도 공개 헤더를 각각 포함할 수 있어야 한다. 표준 라이브러리와 의존 SDK를 포함하는 구간에서 충돌하는 매크로를 잠시 해제한 뒤 호출자의 정의를 복원한다. 헤더별 컴파일 검사에서 처음 포함하는 헤더와 순서에 따라 충돌이 숨겨지는 경우를 확인한다.

빌드 트리와 설치본의 주소 검사 프로그램은 Windows IP Helper의 `if_indextoname`과 `if_nametoindex`를 직접 호출한다. 각각 `iphlpapi`를 비공개로 링크해 루프백 인덱스와 이름이 양방향으로 일치하는지 검사한다. 일반 공유 라이브러리 소비자는 `iiNetwork::iiNetwork`를 링크하면 된다.

## 주소와 네이티브 인터페이스

이름으로 지정한 IPv6 scope는 Windows IP Helper의 `if_nametoindex`로 실제 인터페이스
인덱스에 대응한다. 해당 선언을 소유한 `iphlpapi.h`를 Address 구현에서 직접 포함한다.
Iphlpapi 링크는 기존 Windows 타깃 설정을 사용하며 public API에 OS 타입을 노출하지 않는다. IPv4 멀티캐스트 인터페이스 조회는 Windows COM의 `interface` 매크로와 충돌하지 않는 로컬 이름을 사용한다. MinGW 공유 빌드는 정적 iiSDKCore의 기호를 iiNetwork DLL에서 재노출하지 않으며 공개 네트워크 API의 내보내기는 유지한다.
[Microsoft의 선언·링크 계약](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-if_nametoindex)을 따른다.

`iiNetwork.interfaces.address`는 실제 loopback의 인덱스와 OS 이름 변환을 사용하여
이름 scope와 숫자 scope가 같은 주소·scope 값을 만드는지 확인한다. 존재하지 않는
이름은 계속 거절한다. 외부 서버나 실제 네트워크 구성을 변경하지 않는다.

Windows ROOT 인증서 저장소를 여는 예약 인자는 정수 핸들 형식
`HCRYPTPROV_LEGACY`의 0을 사용한다. 포인터 nullptr와 혼동하여 MSVC 컴파일이
실패하지 않게 하며, 기본 TLS 클라이언트 context 생성으로 실제 시스템 신뢰
초기화 경로도 검사한다. 인증서를 추가하거나 시스템 저장소를 수정하지 않는다.

AF_UNIX의 Windows 파일 항목은 reparse point이므로 일반 파일처럼 따라가는
`std::filesystem::exists`가 `ERROR_CANT_ACCESS_FILE`을 반환할 수 있다. IPC 검사는
`GetFileAttributesW`로 항목 존재를 확인하고, 실제 소켓 왕복·소유 항목 정리·교체된
사용자 파일 보존을 그대로 검증한다.

HTTP graceful shutdown 검사는 500ms 유예 안에 이미 수락한 요청의 나머지 본문과
응답을 완료한다. Windows에서 수 초가 걸릴 수 있는 별도 연결의 거절 알림은 그 뒤
확인한다. 종료 시 새 연결 거절, 진행 중 응답 보존, 유예 만료 강제 종료 조건은 유지한다.

---
수정: Codex (GPT-6) · 2026-12-27 13:53 KST · Windows 헤더의 매크로 보존과 IP Helper를 직접 사용하는 테스트의 링크 범위를 기록한다.

## 작성·변경 기록

- 변경: Codex | 2026-12-27T13:53:28+09:00 | Windows 헤더의 매크로 보존과 IP Helper를 직접 사용하는 테스트의 링크 범위를 기록한다.
