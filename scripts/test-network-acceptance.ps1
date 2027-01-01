#requires -Version 7.2
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Приёмка на отдельной тестовой Windows с настроенным профилем и доступом к консоли.
    Устанавливает кандидат, проверяет реальный туннель, DNS и WFP, оставляет службу отключённой от VPN.
#>
param(
    [Parameter(Mandatory)][string]$LabComputer,
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$Cli,
    [string]$CodeSigningThumbprint,
    [switch]$ManifestOnly,
    [string]$Manifest,
    [Parameter(Mandatory)][guid]$ProfileId,
    [Parameter(Mandatory)][ipaddress]$ProbeAddress,
    [ValidateRange(1,65535)][int]$ProbePort = 443,
    [Parameter(Mandatory)][string]$DnsName,
    [Parameter(Mandatory)][string]$Report
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'release-checks.ps1')
. (Join-Path $PSScriptRoot 'network-probes.ps1')
if ($LabComputer -ne $env:COMPUTERNAME -or !$LabComputer) { throw 'Имя разрешённого стенда не совпадает с компьютером.' }
if ($ProbeAddress.AddressFamily -ne 'InterNetwork' -or [ipaddress]::IsLoopback($ProbeAddress)) { throw 'Нужен внешний контрольный IPv4.' }
if (Test-Path -LiteralPath $Report) { throw 'Для нового прогона укажите новый путь отчёта.' }
$Msi = (Resolve-Path -LiteralPath $Msi).ProviderPath
$Cli = (Resolve-Path -LiteralPath $Cli).ProviderPath
if ([IO.Path]::GetFileName($Msi) -notmatch '^SplitVpn-(\d+\.\d+\.\d+)\.msi$') { throw 'Не распознано имя установщика.' }
$version = $Matches[1]
$signer = Get-SplitVpnReleaseSigner $CodeSigningThumbprint -ManifestOnly:$ManifestOnly
if (!$ManifestOnly) { Assert-SplitVpnSignature $Msi $CodeSigningThumbprint }
if ([IO.Path]::GetFileName($Cli) -ne 'splitvpn-cli.exe') { throw 'Нужна утилита splitvpn-cli.exe из сборки кандидата.' }
foreach ($file in Get-SplitVpnCliBinaries) {
    $path = Join-Path (Split-Path -Parent $Cli) $file
    if (!$ManifestOnly) { Assert-SplitVpnSignature $path $CodeSigningThumbprint }
    if (((Get-Item -LiteralPath $path).VersionInfo.ProductVersion -split '\+')[0] -ne $version) { throw "Другая версия $file." }
}
$hash = (Get-FileHash -LiteralPath $Msi).Hash
if ($ManifestOnly) {
    if (!$Manifest) { throw 'Укажите подписанный манифест кандидата через -Manifest.' }
    $Manifest = (Resolve-Path -LiteralPath $Manifest).ProviderPath
    & $Cli release-verify --manifest $Manifest --signature "$Manifest.sig" --package $Msi
    if ($LASTEXITCODE -or (Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json).version -ne $version) {
        throw 'Не подтверждены подпись манифеста, версия или хеш MSI.'
    }
}
$before = Invoke-SplitVpnClient @('status','--json')
if ($before.intent -ne 'Off' -or $before.protectionActive -or $before.emergencyOff) { throw 'Отключите VPN на стенде перед обновлением.' }
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$install = Start-Process -FilePath $msiexec -ArgumentList @('/i', ('"' + $Msi + '"'), '/qn','/norestart') -WindowStyle Hidden -Wait -PassThru
if ($install.ExitCode -ne 0) { throw "Установка не завершена, код $($install.ExitCode)." }
foreach ($file in Get-SplitVpnBinaries) {
    $path = Join-Path $env:ProgramFiles "SplitVpn/$file"
    if (!$ManifestOnly) { Assert-SplitVpnSignature $path $CodeSigningThumbprint }
    if (((Get-Item -LiteralPath $path).VersionInfo.ProductVersion -split '\+')[0] -ne $version) { throw "Другая версия $file." }
}
$checks = Invoke-SplitVpnNetworkChecks
$checks.installed = $true
if ((Get-FileHash -LiteralPath $Msi).Hash -ne $hash) { throw 'Установщик изменился в процессе проверки.' }
[ordered]@{ schema = 1; computer = $env:COMPUTERNAME; version = $version; sha256 = $hash
    signer = $signer; checks = $checks; finishedUtc = [DateTimeOffset]::UtcNow.ToString('o')
} | ConvertTo-Json | Out-File -LiteralPath $Report -Encoding utf8NoBOM -NoClobber
Write-Host "Приёмка SplitVpn $version завершена. Отчёт сохранён в $Report."
