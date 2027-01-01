# Выполняется только на подготовленном стенде. Управление службой через штатный CLI.
function Invoke-SplitVpnClient([string[]]$Arguments) {
    $result = & $Cli @Arguments
    if ($LASTEXITCODE) { throw "Ошибка команды $($Arguments[0]), код $LASTEXITCODE." }
    if ($Arguments[0] -in 'status','check','wfp-groups') { $result | ConvertFrom-Json }
}

function Wait-SplitVpnState([string]$Intent) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Invoke-SplitVpnClient @('status','--json')
        if ($status.emergencyOff -or $status.protectionSuspended) { throw 'Защита приостановлена.' }
        if ($status.intent -eq $Intent) {
            if ($Intent -eq 'Off' -and !$status.protectionActive -and $status.state -eq 'Disconnected') { return $status }
            if ($Intent -eq 'Connected' -and $status.protectionActive -and $status.state -eq 'Connected') { return $status }
            if ($Intent -eq 'Protected' -and $status.protectionActive -and
                !@($status.tunnels | Where-Object { $_.vpnAddress }).Count) { return $status }
        }
        Start-Sleep -Seconds 1
    } while ($watch.Elapsed.TotalSeconds -lt 120)
    throw "Служба не перешла в режим $Intent за две минуты."
}

function Test-SplitVpnProbe {
    $tcp = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $tcp.ConnectAsync($ProbeAddress, $ProbePort).WaitAsync([TimeSpan]::FromSeconds(6)).GetAwaiter().GetResult() | Out-Null
        return $tcp.Connected
    }
    catch [Net.Sockets.SocketException] {
        # Отказ удалённого порта не доказывает блокировку. Принимаем только местный запрет.
        if ($_.Exception.SocketErrorCode -ne 'AccessDenied') { throw }
        return $false
    }
    finally { $tcp.Dispose() }
}

function Assert-SplitVpnConnected {
    $state = Wait-SplitVpnState 'Connected'
    $tunnels = @($state.tunnels | Where-Object { $_.profileId -eq $ProfileId -and $_.state -eq 'Connected' -and $_.isAnchor })
    if ($tunnels.Count -ne 1 -or !$tunnels[0].vpnAddress -or !$tunnels[0].adapterName) { throw 'Не подключён заданный опорный профиль.' }
    if (!$state.ipv6Restricted -or $state.dnsViaProvider) { throw 'Нет ограничения IPv6 или разрешён прямой DNS.' }
    $filters = Invoke-SplitVpnClient @('wfp-groups')
    if ($filters.persistent -lt 1 -or $filters.total -le $filters.persistent) { throw 'Нет базовых или рабочих фильтров WFP.' }
    $result = Invoke-SplitVpnClient @('check',$ProbeAddress.ToString(),'--json')
    $item = $result.items[0]
    if ($result.items.Count -ne 1 -or $item.address -ne $ProbeAddress.ToString() -or $item.decision -ne 'Vpn' -or
        $item.blocked -or $item.expectedInterface -ne $tunnels[0].adapterName -or $item.actualInterface -ne $item.expectedInterface) {
        throw 'Контрольный адрес не обслуживается заданным VPN.'
    }
    if (!(Test-SplitVpnProbe)) { throw 'Через туннель нет связи с контрольным узлом.' }
    $records = Resolve-DnsName -Name $DnsName -Type A -Server 127.0.0.1 -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop
    if (!@($records | Where-Object { $_.Type -eq 'A' -and $_.IPAddress }).Count) { throw 'Посредник DNS не вернул адрес.' }
}

function Get-SplitVpnAdapterDns {
    # Виртуальный адаптер туннеля появляется в процессе проверки. Сверяем только исходные интерфейсы.
    $settings = @{}
    foreach ($adapter in Get-DnsClientServerAddress -ErrorAction Stop) {
        $settings["$($adapter.InterfaceIndex)/$($adapter.AddressFamily)"] = $adapter.ServerAddresses -join ','
    }
    if (!$settings.Count) { throw 'Не удалось прочитать DNS стенда.' }
    return $settings
}

function Invoke-SplitVpnNetworkChecks {
    $checks = [ordered]@{}
    $initial = Invoke-SplitVpnClient @('status','--json')
    if ($initial.intent -ne 'Off' -or $initial.protectionActive -or $initial.emergencyOff -or
        (Invoke-SplitVpnClient @('wfp-groups')).total -ne 0) { throw 'Перед приёмкой нужен отключённый стенд без фильтров SplitVpn.' }
    if (!(Test-SplitVpnProbe)) { throw 'Контрольный узел недоступен до подключения.' }
    $beforeDns = Get-SplitVpnAdapterDns
    $checks.baseline = $true
    try {
        Invoke-SplitVpnClient @('connect')
        Assert-SplitVpnConnected
        $checks.connected = $checks.route = $checks.dns = $checks.wfp = $true
        Invoke-SplitVpnClient @('disconnect','--keep-protection')
        $null = Wait-SplitVpnState 'Protected'
        $filters = Invoke-SplitVpnClient @('wfp-groups')
        $route = Invoke-SplitVpnClient @('check',$ProbeAddress.ToString(),'--json')
        if ($filters.persistent -lt 1 -or !$route.items[0].blocked -or (Test-SplitVpnProbe)) {
            throw 'После отключения туннеля трафик не заблокирован.'
        }
        $checks.blocked = $true
        Invoke-SplitVpnClient @('connect')
        Assert-SplitVpnConnected
        $checks.reconnected = $true
    }
    finally {
        Invoke-SplitVpnClient @('disconnect')
        $null = Wait-SplitVpnState 'Off'
        if ((Invoke-SplitVpnClient @('wfp-groups')).total -ne 0 -or !(Test-SplitVpnProbe)) {
            throw 'Не подтверждено восстановление прямой связи и снятие фильтров.'
        }
        $afterDns = Get-SplitVpnAdapterDns
        foreach ($key in $beforeDns.Keys) {
            if (!$afterDns.ContainsKey($key) -or $afterDns[$key] -ne $beforeDns[$key]) {
                throw 'После отключения изменился список DNS исходного адаптера.'
            }
        }
    }
    $checks.restored = $true
    return $checks
}
