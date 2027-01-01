# Общие проверки кандидата, стенда и публикации. Закрытый ключ не экспортируется.
function Assert-SplitVpnSignature([string]$Path, [string]$Thumbprint) {
    if ($Thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Нужен отпечаток сертификата подписи кода из хранилища Windows.' }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or
        $sig.SignerCertificate.Thumbprint -ne $Thumbprint -or !$sig.TimeStamperCertificate) {
        throw "Не подтверждены издатель, подпись Authenticode или метка времени у $Path."
    }
}

function Protect-SplitVpnFiles([string[]]$Paths, [string]$Thumbprint, [string]$TimestampUrl) {
    if ($Thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Неверный отпечаток сертификата подписи кода.' }
    $uri = [uri]$TimestampUrl
    if (!$uri.IsAbsoluteUri -or $uri.Scheme -notin 'http','https' -or $uri.UserInfo) { throw 'Нужен URL службы меток времени RFC 3161.' }
    $store = @()
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint" -ErrorAction SilentlyContinue
    if (!$cert) {
        $store = @('/sm')
        $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction SilentlyContinue
    }
    if (!$cert -or !$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or
        '1.3.6.1.5.5.7.3.3' -notin @($cert.EnhancedKeyUsageList.ObjectId)) {
        throw 'В Windows нет действующего сертификата подписи кода с доступным закрытым ключом.'
    }
    $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $tool = Get-ChildItem -Path "$sdk\*\x64\signtool.exe" -File |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
    if (!$tool -or (Get-AuthenticodeSignature -LiteralPath $tool.FullName).Status -ne 'Valid') {
        throw 'Не найден доверенный SignTool из Windows SDK.'
    }
    foreach ($path in $Paths) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Нет файла $path." }
        & $tool.FullName sign /s My @store /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $path
        if ($LASTEXITCODE) { throw "SignTool не подписал $path." }
        Assert-SplitVpnSignature $path $Thumbprint
    }
}

function Get-SplitVpnBinaries {
    'SplitVpn.exe','SplitVpn.Service.exe','SplitVpn.OpenConnect.exe',
    'SplitVpn.dll','SplitVpn.Service.dll','SplitVpn.OpenConnect.dll','SplitVpn.Core.dll','SplitVpn.Windows.dll'
}

function Get-SplitVpnCliBinaries {
    'splitvpn-cli.exe','splitvpn-cli.dll','SplitVpn.Core.dll','SplitVpn.Windows.dll'
}

function Get-SplitVpnReleaseSigner([string]$Thumbprint, [switch]$ManifestOnly) {
    if ($ManifestOnly -and !$Thumbprint) { return 'manifest-only' }
    if (!$ManifestOnly -and $Thumbprint -match '^[0-9A-Fa-f]{40}$') { return $Thumbprint }
    throw 'Выберите один режим подписи: -CodeSigningThumbprint с отпечатком сертификата или -ManifestOnly.'
}

# -AllowLocal: отчёт с машины сборки. Остальные требования те же: этот же MSI, версия, издатель и все шаги.
function Assert-SplitVpnAcceptance($Report, [string]$Hash, [string]$Version, [string]$Signer, [switch]$AllowLocal) {
    if ($Report.schema -ne 1 -or $Report.sha256 -isnot [string] -or $Report.sha256 -ne $Hash -or
        $Report.version -isnot [string] -or $Report.version -ne $Version -or
        $Report.signer -isnot [string] -or $Report.signer -ne $Signer -or
        $Report.computer -isnot [string] -or [string]::IsNullOrWhiteSpace($Report.computer) -or
        (!$AllowLocal -and $Report.computer -eq $env:COMPUTERNAME)) {
        throw 'Нужен отчёт отдельного стенда для этой версии, подписи и контрольной суммы MSI.'
    }
    foreach ($step in 'installed','baseline','connected','dns','route','wfp','blocked','reconnected','restored') {
        if ($Report.checks.$step -isnot [bool] -or !$Report.checks.$step) { throw "Не пройдена сетевая проверка $step." }
    }
}
