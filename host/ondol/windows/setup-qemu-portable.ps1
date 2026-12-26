# QEMU를 이 폴더의 runtime\qemu에 넣는다. 없어도 Ondol은 된다.
#
#     powershell -ExecutionPolicy Bypass -File setup-qemu-portable.ps1 [-From 폴더]
#
# Ondol은 QEMU도 가상화도 없이 내장 엔진으로 돈다. "Windows 하이퍼바이저 플랫폼"이 켜진 PC에서는 QEMU가 있으면 그
# 가속을 써서 더 빠르다. 꺼진 PC에서는 넣어도 내장 엔진을 그대로 쓴다.
#
# 관리자 권한은 필요 없다. 쓰는 곳은 이 폴더의 runtime뿐이고, 아무것도 설치하거나 등록하지 않는다. 지우려면 runtime을 지운다.
# 받는 것은 아래의 둘이고, 적힌 SHA-256과 다르면 열지 않고 지운다. -From에는 미리 받아 둔 두 파일이 있는 폴더를 적는다.
param([string]$From = '')

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$runtime = Join-Path $here 'runtime'
$place = Join-Path $runtime 'qemu'
$work = Join-Path $runtime 'setup'
$new = Join-Path $work 'qemu'

$version = '11.2.0'
# QEMU 누리집이 Windows용으로 안내하는 묶음. 같은 자리에 있는 .sha512와도 견주어 보고 적었다.
$qemu = @{
    Name = 'qemu-w64-setup-20261218.exe'
    Url  = 'https://qemu.weilnetz.de/w64/2026/qemu-w64-setup-20261218.exe'
    Hash = '43314f79211c787b33cbee2647fd7dadeb95d805643c34613279663177a1e64a'
    MiB  = 190
}
# 위의 묶음은 설치 프로그램이다. 돌리면 관리자 권한을 달라고 하므로, 돌리지 않고 7-Zip으로 풀기만 한다.
$zip = @{
    Name = '7z2606-x64.msi'
    Url  = 'https://www.7-zip.org/a/7z2606-x64.msi'
    Hash = '6dc822569e777d9a3ecd5ffcbc22b55600af87e6c5d9810a64e8566cf5a4af9f'
    MiB  = 2
}

function Stop-Here([string]$why) {
    Write-Host "넣지 못했습니다: $why"
    Write-Host 'Ondol은 QEMU 없이도 그대로 됩니다.'
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    exit 1
}

function Get-Checked($what) {
    $file = Join-Path $work $what.Name
    if ($From) {
        Copy-Item -LiteralPath (Join-Path $From $what.Name) -Destination $file
    } else {
        Write-Host ("받는 중: {0} ({1} MiB)" -f $what.Url, $what.MiB)
        $web = New-Object System.Net.WebClient
        if ($web.Proxy) { $web.Proxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials }
        try { $web.DownloadFile($what.Url, $file) } finally { $web.Dispose() }
    }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $what.Hash) {
        throw ("{0}의 SHA-256이 적힌 것과 다릅니다. 열지 않고 지웠습니다." -f $what.Name)
    }
    return $file
}

function Get-QemuVersion([string]$folder) {
    $exe = Join-Path $folder 'qemu-system-x86_64.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    if ("$(& $exe --version)" -match 'version ([0-9.]+)') { return $Matches[1] }
    return $null
}

if ((Get-QemuVersion $place) -eq $version) {
    Write-Host "QEMU $version 이(가) 이미 있습니다: $place"
    exit 0
}
try {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    New-Item -ItemType Directory -Path $new -Force | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $msi = Get-Checked $zip
    $setup = Get-Checked $qemu

    # /a는 안에 든 파일을 폴더에 풀기만 한다. 설치도 등록도 아니다.
    Write-Host '푸는 중'
    $tools = Join-Path $work '7zip'
    $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/a `"$msi`" /qn TARGETDIR=`"$tools`"" -Wait -PassThru
    $seven = Join-Path $tools 'Files\7-Zip\7z.exe'
    if ($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $seven)) { throw "7-Zip을 풀 수 없습니다(msiexec $($p.ExitCode))." }

    # 필요한 것만: x86-64의 QEMU 하나, 라이브러리, 펌웨어, 라이선스.
    & $seven x -y -bso0 -bsp0 "-o$new" $setup 'qemu-system-x86_64.exe' '*.dll' 'COPYING*' 'VERSION' 'share\*.bin' 'share\*.rom'
    if ($LASTEXITCODE -ne 0) { throw "QEMU를 풀 수 없습니다(7z $LASTEXITCODE)." }
    $got = Get-QemuVersion $new
    if ($got -ne $version) { throw "푼 QEMU가 돌지 않습니다($got)." }

    # Windows는 쓰이고 있는 폴더의 이름을 바꿔 주지 않는다. 그때는 옛것이 성한 채로 끝난다.
    if (Test-Path -LiteralPath $place) { Move-Item -LiteralPath $place -Destination (Join-Path $work 'old') }
    Move-Item -LiteralPath $new -Destination $place
    Remove-Item -LiteralPath $work -Recurse -Force
} catch {
    Stop-Here $_.Exception.Message
}
Write-Host "QEMU $version 을(를) 넣었습니다: $place"
$ondol = Join-Path $here 'ondol.exe'
if (Test-Path -LiteralPath $ondol) {
    $ErrorActionPreference = 'Continue'
    & $ondol doctor
}
exit 0
