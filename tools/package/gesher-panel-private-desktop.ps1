# Copyright (C) 2026 The Gesher Authors; SPDX-License-Identifier: Apache-2.0
# The installed private runtime (gesher-app.exe): its device status, the commands that change
# its desktop settings, and the local cache of its settings and App Info requests the panel reads.
# Dot-sourced by gesher-control-panel.ps1, so it shares the panel's script scope.

$script:PrivateDesktop = Test-Path -LiteralPath (Join-Path $here 'gesher-app.exe') -PathType Leaf
if ($script:PrivateDesktop) {
    $script:DesktopCache = Join-Path $script:PublicShellRoot 'desktop'
    $script:AppWindowsFile = Join-Path $script:DesktopCache 'app-windows.properties'
    $script:ProxyFile = Join-Path $script:DesktopCache 'proxy.properties'
    $script:CameraFile = Join-Path $script:DesktopCache 'camera.properties'
    $script:PcStorageFile = Join-Path $script:DesktopCache 'pc-storage.properties'
    $script:PanelRequestsDir = Join-Path $script:DesktopCache 'requests'
    $script:PanelResultsDir = Join-Path $script:DesktopCache 'legacy-results'
    $script:PanelShowingFile = Join-Path $script:DesktopCache 'showing'
    $script:PanelRequestFile = Join-Path $script:DesktopCache 'legacy-request'
}
function Invoke-PrivateDesktopCommand([string[]] $Arguments) {
    $result = & (Join-Path $here 'gesher-app.exe') @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Private desktop command failed ($LASTEXITCODE)" }
    return $result
}
$script:PrivateMicrogLoaded = $null
# Automatic refreshes must not hold the WPF thread while the operator VM starts.
# Explicit setting changes still read back synchronously and discard any older snapshot.
function Sync-PrivateDesktopState([switch] $Background, $Snapshot) {
    if (-not $script:PrivateDesktop) { return }
    if (-not $Background -and $script:DesktopRead) {
        $script:DesktopRead.Discard = $true
    }
    if ($Background -and $script:DesktopRead) { return }
    if (-not $Background) { $script:PrivateMicrogLoaded = $null }
    $status = if ($Snapshot) { $Snapshot.Status } else { Get-PrivateDeviceStatus }
    if ($status -eq 'stopped') { $script:PrivateMicrogLoaded = $null; return }
    if ($status -ne 'ready') { $script:PrivateMicrogLoaded = $false; return }
    if ($Background) {
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $here 'gesher-app.exe'), 'desktop-state')
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        try { $child = [Diagnostics.Process]::Start($info) }
        catch { Write-PanelLog "desktop state: $($_.Exception.Message)"; return }
        $script:DesktopRead = @{ Process=$child; Output=$child.StandardOutput.ReadToEndAsync()
            ErrorText=$child.StandardError.ReadToEndAsync(); Discard=$false }
        return
    }
    try { Set-PanelDesktopRecords @(Invoke-PrivateDesktopCommand @('desktop-state')) }
    catch { Write-PanelLog "desktop state: $($_.Exception.Message)" }
}
function Complete-PanelDesktopRead {
    $job = $script:DesktopRead
    if (!$job -or !$job.Process.HasExited -or !$job.Output.IsCompleted -or !$job.ErrorText.IsCompleted) { return }
    $script:DesktopRead = $null
    try {
        if ($job.Discard -or $job.Process.ExitCode -ne 0 -or $job.Output.IsFaulted) { return }
        $old = $script:PrivateMicrogLoaded
        Set-PanelDesktopRecords ($job.Output.Result -split '\r?\n')
        if ($old -ne $script:PrivateMicrogLoaded) { Request-PanelMetadataRefresh }
    } finally { $job.Process.Dispose() }
}
function Set-PanelDesktopRecords([string[]] $records) {
    $script:PrivateMicrogLoaded = $false
    try {
        [void][IO.Directory]::CreateDirectory($script:PanelRequestsDir)
        foreach ($record in $records) {
            $fields = $record -split "`t", 2
            if ($fields.Count -ne 2) { continue }
            $name = $fields[0]
            if ($name -ceq 'microg') {
                $script:PrivateMicrogLoaded = $fields[1] -ceq 'MQ=='
                continue
            }
            if ($name -in @('camera.properties', 'pc-storage.properties', 'app-windows.properties', 'proxy.properties')) {
                $path = Join-Path $script:DesktopCache $name
            } elseif ($name -cmatch '\Arequest/([0-9]{19}-(?:host-)?[0-9a-f]{32}\.request)\z') {
                $path = Join-Path $script:PanelRequestsDir $Matches[1]
            } else { continue }
            $bytes = [Convert]::FromBase64String($fields[1])
            $same = (Test-Path -LiteralPath $path) -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq $fields[1]
            if (-not $same) {
                $temp = $path + '.native-cache.tmp'
                [IO.File]::WriteAllBytes($temp, $bytes)
                Move-Item -LiteralPath $temp -Destination $path -Force
            }
        }
    } catch { Write-PanelLog "desktop state: $($_.Exception.Message)" }
}
function Get-PrivateDeviceStatus {
    $native = Join-Path $here 'gesher-app.exe'
    if (-not (Test-Path -LiteralPath $native -PathType Leaf)) { return $null }
    try {
        $reply = (& $native status 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $reply -in @('ready', 'stopped')) { return $reply }
    } catch { }
    return $null
}
