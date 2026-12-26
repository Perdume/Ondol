# G17-W: what only a real Windows 11 can answer (docs/CONTRACT_V5.md, 7).
#
#     powershell -ExecutionPolicy Bypass -File verify_windows_g17w.ps1
#
# All the tests are in g17w_attack.exe; this script gets QEMU if there is none, runs them, and keeps what they said in
# g17w-report.txt.  Without administrator rights.  Exit status: 0 PASS, 1 FAIL, 2 could not begin, 3 INCOMPLETE.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$report = Join-Path $here 'g17w-report.txt'
$lines = New-Object System.Collections.Generic.List[string]

function Say([string]$text) {
    Write-Host $text
    $lines.Add($text)
}

function Finish([string]$verdict, [int]$code) {
    Say ''
    Say "G17-W $verdict"
    [IO.File]::WriteAllLines($report, $lines, (New-Object System.Text.UTF8Encoding $true))
    Write-Host "기록: $report"
    exit $code
}

$build = [Environment]::OSVersion.Version.Build
Say ("G17-W  {0:yyyy-MM-dd HH:mm:ss zzz}  Windows 빌드 {1}, PowerShell {2}" -f (Get-Date), $build, $PSVersionTable.PSVersion)
if (-not [Environment]::Is64BitOperatingSystem) { Say '64비트 Windows가 아닙니다.'; Finish 'CANNOT RUN' 2 }
foreach ($name in 'ondol.exe', 'g17w_attack.exe', 'kernel\ondol.elf', 'data\base.img') {
    $path = Join-Path $here $name
    if (-not (Test-Path -LiteralPath $path)) { Say "$name 이(가) 없습니다. 압축을 모두 풀었는지 봐 주세요."; Finish 'CANNOT RUN' 2 }
    Say ("{0}  {1}" -f (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(), $name)
}
$qemu = Join-Path $here 'runtime\qemu\qemu-system-x86_64.exe'
if (-not (Test-Path -LiteralPath $qemu) -and -not (Get-Command 'qemu-system-x86_64.exe' -ErrorAction SilentlyContinue)) {
    Say 'QEMU가 없어서 setup-qemu-portable.ps1을 먼저 돌립니다.'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here 'setup-qemu-portable.ps1')
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $qemu)) { Say 'QEMU를 준비하지 못했습니다.'; Finish 'CANNOT RUN' 2 }
}
# A native program that writes to its error stream is no error of this script.
$ErrorActionPreference = 'Continue'
& (Join-Path $here 'g17w_attack.exe') | ForEach-Object { Say $_ }
$code = $LASTEXITCODE
switch ($code) {
    0 {
        if ($build -lt 22000) { Say '모두 통과했지만 Windows 11(빌드 22000 이상)이 아닙니다.'; Finish 'INCOMPLETE' 3 }
        Finish 'PASS' 0
    }
    2 { Finish 'CANNOT RUN' 2 }
    3 { Finish 'INCOMPLETE' 3 }
    default { Finish "FAIL ($code)" 1 }
}
