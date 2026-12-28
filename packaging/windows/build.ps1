param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [switch]$UnsignedTest
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..\..')
if (-not $UnsignedTest) {
    if ($env:LASTGASP_UPDATE_KEY -notmatch '^[0-9a-fA-F]{64}$' -or
        $env:LASTGASP_CERT_THUMBPRINT -notmatch '^[0-9a-fA-F]{40}$') {
        throw 'Supply the public update key and a code signing certificate thumbprint.'
    }
    $signTool = (Get-Command signtool.exe).Source
    $signArgs = "sign /sha1 $env:LASTGASP_CERT_THUMBPRINT /fd SHA256 /tr http://timestamp.digicert.com /td SHA256"
}
$compiler = Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'
if (-not (Test-Path $compiler)) {
    $compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
}
$env:GOARCH = 'amd64'
$env:GOOS = 'windows'
New-Item -ItemType Directory -Force -Path dist | Out-Null
$flags = "-s -w -X github.com/lanpus/lastgasp/internal/version.Version=v$Version -X github.com/lanpus/lastgasp/internal/update.PublicKey=$env:LASTGASP_UPDATE_KEY"
go build -trimpath -ldflags $flags -o dist/lastgasp.exe ./cmd/lastgasp
if ($LASTEXITCODE) { throw 'Recorder build failed' }
go -C desktop build -trimpath -tags production -ldflags '-s -w -H windowsgui' -o ../dist/lastgasp-desktop.exe .
if ($LASTEXITCODE) { throw 'Desktop build failed' }
$options = @("/DVersion=$Version")
if (-not $UnsignedTest) {
    foreach ($file in 'dist/lastgasp.exe', 'dist/lastgasp-desktop.exe') {
        & $signTool ($signArgs -split ' ') $file
        if ($LASTEXITCODE) { throw "Signing failed for $file" }
    }
    $options += '/DSigned'
    $options += '/Slastgasp=$q' + $signTool + '$q ' + $signArgs + ' $f'
}
& $compiler @options packaging/windows/lastgasp.iss
if ($LASTEXITCODE) { throw 'Installer build failed' }
$installer = "dist/lastgasp-$Version-windows-amd64.exe"
if (-not $UnsignedTest -and (Get-AuthenticodeSignature $installer).Status -ne 'Valid') {
    throw 'Installer signature verification failed'
}
