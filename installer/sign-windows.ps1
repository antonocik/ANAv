[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string[]] $Path,

  [Parameter(Mandatory = $true)]
  [string] $PfxBase64,

  [Parameter(Mandatory = $true)]
  [string] $PfxPassword,

  [string] $TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

function Resolve-SignTool {
  $candidates = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending
  if ($candidates) { return $candidates[0].FullName }

  $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($command) { return $command.Source }

  throw "signtool.exe was not found. Install the Windows SDK or add signtool.exe to PATH."
}

$signTool = Resolve-SignTool
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$pfxPath = Join-Path $tempRoot "anav-signing-$([guid]::NewGuid().ToString('N')).pfx"

try {
  [IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($PfxBase64))

  $files = @()
  foreach ($item in $Path) {
    $matched = Get-ChildItem -Path $item -File -ErrorAction Stop
    if (-not $matched) { throw "No file matched: $item" }
    $files += $matched
  }

  foreach ($file in $files) {
    Write-Host "Signing $($file.FullName)"
    & $signTool sign /fd SHA256 /td SHA256 /tr $TimestampUrl /f $pfxPath /p $PfxPassword $file.FullName
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $($file.FullName)" }

    & $signTool verify /pa /v $file.FullName
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $($file.FullName)" }
  }
} finally {
  if (Test-Path $pfxPath) { Remove-Item $pfxPath -Force }
}
