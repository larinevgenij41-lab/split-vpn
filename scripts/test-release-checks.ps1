# Проверки логики выпуска без запуска службы, смены сети и доступа к закрытым ключам.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'release-checks.ps1')
. (Join-Path $PSScriptRoot 'network-probes.ps1')

function Assert-SplitVpnRejection([scriptblock]$Action, [string]$Text) {
    try { & $Action } catch {
        if ($_.Exception.Message -notlike "*$Text*") { throw }
        return
    }
    throw "Проверка не отклонила ошибочные данные ($Text)."
}

$ProbeAddress = [ipaddress]'192.0.2.3'
$ProfileId = [guid]::NewGuid()
$DnsName = 'probe.example'
$script:mode = 'Off'
$script:failure = ''
$script:dials = 0
function Invoke-SplitVpnClient([string[]]$Arguments) {
    switch ($Arguments[0]) {
        'status' {
            $online = $script:mode -eq 'Connected'
            $tunnel = @{ profileId = $ProfileId; state = $script:mode; adapterName = 'tun'; isAnchor = $true
                vpnAddress = if ($online) { '10.0.0.2' } else { $null } }
            return @{ intent = $script:mode; protectionActive = $script:mode -ne 'Off'; emergencyOff = $false
                protectionSuspended = $false; state = if ($online) { 'Connected' } else { 'Disconnected' }
                ipv6Restricted = $true; dnsViaProvider = $false; tunnels = @($tunnel) }
        }
        'connect' { $script:dials++; $script:mode = 'Connected' }
        'disconnect' { $script:mode = if ($Arguments -contains '--keep-protection') { 'Protected' } else { 'Off' } }
        'wfp-groups' {
            $hasFilters = $script:mode -ne 'Off' -and $script:failure -ne 'wfp'
            return @{ total = 10 * [int]$hasFilters; persistent = 2 * [int]$hasFilters }
        }
        'check' {
            $actual = if ($script:failure -eq 'route') { 'Wi-Fi' } else { 'tun' }
            return @{ items = @(@{ address = '192.0.2.3'; expectedInterface = 'tun'; actualInterface = $actual
                blocked = $script:mode -eq 'Protected'; decision = 'Vpn' }) }
        }
        default { throw 'Неизвестная команда сценария.' }
    }
}
function Test-SplitVpnProbe {
    if ($script:failure -eq 'reconnect' -and $script:dials -eq 2 -and $script:mode -eq 'Connected') { return $false }
    return $script:mode -ne 'Protected' -or $script:failure -eq 'leak'
}
function Resolve-DnsName {
    if ($script:failure -eq 'dns') { throw 'Сбой проверки DNS' }
    return @{ Type = 'A'; IPAddress = '192.0.2.3' }
}
function Get-SplitVpnAdapterDns {
    if ($script:failure -eq 'restore' -and $script:dials -eq 2) { return @{ '1/2' = '127.0.0.1' } }
    return @{ '1/2' = '192.0.2.1' }
}

$checks = Invoke-SplitVpnNetworkChecks
if ($script:dials -ne 2 -or $script:mode -ne 'Off') { throw 'Не проверено повторное подключение.' }
$checks.installed = $true
$hash = 'a' * 64
$thumbprint = 'b' * 40
Assert-SplitVpnRejection { Get-SplitVpnReleaseSigner '' } 'режим подписи'
Assert-SplitVpnRejection { Get-SplitVpnReleaseSigner $thumbprint -ManifestOnly } 'режим подписи'
Assert-SplitVpnRejection { Get-SplitVpnReleaseSigner 'manifest-only' } 'режим подписи'
$sample = @{ schema = 1; version = '1.0.1'; computer = 'simulated-lab'; signer = $thumbprint; sha256 = $hash; checks = $checks }
$report = $sample | ConvertTo-Json | ConvertFrom-Json
Assert-SplitVpnAcceptance $report $hash '1.0.1' (Get-SplitVpnReleaseSigner $thumbprint)
$report.signer = 'manifest-only'
Assert-SplitVpnAcceptance $report $hash '1.0.1' (Get-SplitVpnReleaseSigner -ManifestOnly)
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.1' $thumbprint } 'стенда'
$report.signer = $thumbprint
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report ('f' * 64) '1.0.1' $thumbprint } 'стенда'
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.2' $thumbprint } 'стенда'
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.1' ('d' * 40) } 'стенда'
foreach ($step in $checks.Keys) {
    $report.checks.$step = 'false'
    Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.1' $thumbprint } $step
    $report.checks.$step = $true
}
$report.computer = $env:COMPUTERNAME
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.1' $thumbprint } 'стенда'
# Локальный отчёт принимается только явно и не ослабляет остальные требования.
Assert-SplitVpnAcceptance $report $hash '1.0.1' $thumbprint -AllowLocal
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report ('f' * 64) '1.0.1' $thumbprint -AllowLocal } 'стенда'
$report.checks.dns = $false
Assert-SplitVpnRejection { Assert-SplitVpnAcceptance $report $hash '1.0.1' $thumbprint -AllowLocal } 'dns'
$report.checks.dns = $true
foreach ($test in @{ wfp='фильтров'; route='Контрольный адрес'; dns='Сбой проверки DNS'; leak='не заблокирован'; reconnect='нет связи'; restore='список DNS' }.GetEnumerator()) {
    $script:dials = 0
    $script:failure = $test.Key
    Assert-SplitVpnRejection { Invoke-SplitVpnNetworkChecks } $test.Value
    if ($script:mode -ne 'Off') { throw "Не было очистки после $($test.Key)." }
}
Assert-SplitVpnRejection { Assert-SplitVpnSignature $PSCommandPath $thumbprint } 'подпись Authenticode'
Write-Host 'Проверки сценария приёмки и отказа в публикации пройдены.'
