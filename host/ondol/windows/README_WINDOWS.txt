Ondol (온돌) - Windows용 휴대판
================================

폴더 하나에 든 작은 격리 컴퓨터입니다. 수상한 PDF, 그림, ZIP을 인터넷이 없는 일회용 기계 안에서 열고,
눈에 보이는 모습만 옮긴 안전한 사본을 만들어 줍니다.

설치하지 않습니다. 관리자 권한도 필요 없습니다. 64비트 Windows 11에서 쓰도록 만들었습니다.


1. 바로 쓰기
------------

  1) ZIP을 아무 폴더에나 모두 풉니다. (ZIP 안에서 바로 열면 안 됩니다)
  2) ondol.exe를 두 번 누릅니다. 창이 열립니다. 명령으로는 이렇게 엽니다.

         .\ondol.exe drop --ui

  3) 수상한 파일을 창에 끌어다 놓습니다. 쪽을 넘겨 보고, "안전 파일로 저장(PDF/PNG)"을 누르면
     원본 옆에 "이름 (안전).pdf"나 "이름 (안전).png"가 생깁니다. 원본은 건드리지 않습니다.

이 프로그램에는 아직 코드 서명이 없습니다. 그래서 처음 열 때 Windows가 "Windows의 PC 보호"라는 파란 창을
띄울 수 있습니다. 받은 곳을 믿을 때만 "추가 정보"를 눌러 실행하세요.


2. 가상화도 QEMU도 필요 없습니다
--------------------------------

BIOS의 가상화(VT-x, SVM)가 꺼져 있어도 되고, 다른 프로그램을 받을 필요도 없습니다. ondol.exe 안의 내장 엔진이
격리 기계를 보통 프로그램처럼 돌립니다.

"Windows 하이퍼바이저 플랫폼"이 켜진 PC에서는 QEMU를 넣으면 더 빨라질 수 있습니다. QEMU는 이 묶음에 들어 있지
않은 남의 프로그램(GPL)이고, 원할 때만 아래 명령으로 받습니다. 190 MiB쯤을 받아 이 폴더의 runtime\qemu에 풀고,
적혀 있는 해시와 다르면 쓰지 않습니다.

    powershell -ExecutionPolicy Bypass -File setup-qemu-portable.ps1

지금 무엇으로 도는지는 이 명령이 있는 그대로 말해 줍니다.

    .\ondol.exe doctor


3. 명령으로 쓰기
----------------

    .\ondol.exe quarantine 받은파일.pdf --out 안전.pdf     창 없이 안전한 사본 만들기
    .\ondol.exe shell                                      작은 리눅스 셸 (python3, git, sqlite3, tcc가 있음)
    .\ondol.exe run -- uname -a                            명령 하나만 돌리기
    .\ondol.exe up --mount C:\작업                         그 폴더만 /mnt/host에 보이게 켜기
    .\ondol.exe snap 이름                                  지금의 파일을 남기기
    .\ondol.exe rewind 이름                                그때로 되돌리기
    .\ondol.exe help                                       모든 명령

어디서나 "ondol"이라고만 쳐서 쓰고 싶으면 등록합니다. 이 사용자의 PATH와 Windows Terminal의 메뉴에만 적습니다.

    .\ondol.exe install
    .\ondol.exe uninstall                                  등록한 것을 처음대로 되돌리기


4. 이 PC에서 되는지 확인하기
----------------------------

보안 장치가 이 Windows에서 정말로 막는지 스스로 공격해 보는 시험입니다. 몇 분 걸리고, 시험하는 동안 창이 저절로
열리고 닫힙니다. 관리자 권한이 아닌 보통 PowerShell에서 돌려 주세요. 아무것도 내려받지 않습니다.

    powershell -ExecutionPolicy Bypass -File verify_windows_g17w.ps1

마지막 줄이 "G17-W PASS"이면 된 것입니다. 기록은 g17w-report.txt에 남습니다. g17w_attack.exe는 이 시험에 쓰는
프로그램이고, 이 폴더와 시험용 폴더 밖은 건드리지 않습니다. 지워도 Ondol을 쓰는 데는 지장이 없습니다.


5. 어디에 무엇이 있나
---------------------

    ondol.exe             프로그램
    kernel\, data\        격리 기계의 커널과 파일. data\main.img가 셸에서 만든 자료
    state\                켜져 있는 동안만 쓰는 것
    runtime\qemu\         QEMU를 받았을 때만

이 폴더 밖에는 아무것도 쓰지 않습니다(install로 등록한 것과, 부탁받은 사본만 예외). 다른 PC로 옮기려면
"ondol.exe down"으로 끄고 폴더를 통째로 옮기면 됩니다. 지우려면 uninstall을 하고 폴더를 지우세요.


6. 알아 둘 것
-------------

  - 안전한 사본은 그림입니다. 글자를 긁거나 검색할 수 없고, 링크와 입력 칸은 동작하지 않습니다.
  - 32 MiB가 넘는 파일은 열지 않습니다. 10초 안에 못 열거나 메모리를 너무 쓰는 파일은 막고 기계를 버립니다.
  - 파일을 여는 격리 기계가 뚫리더라도 그것을 돌리는 프로세스는 낮은 권한이고 다른 프로그램을 띄울 수 없습니다.
    그래도 세상에 완벽한 격리는 없습니다. 아주 위험한 것을 알고 다룬다면 따로 떼어 놓은 PC를 쓰세요.
  - Ondol은 여러 공개 소스를 씁니다. 저마다의 라이선스 글은 격리 기계 안에 있습니다.

        .\ondol.exe run -- ls /usr/share/licenses
