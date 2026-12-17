# Copyright (C) 2026 The Gesher Authors; SPDX-License-Identifier: Apache-2.0
# Right-click actions for installed apps; reuses existing guarded App info and uninstall handlers.
# Dot-source after OnAppDetails and OnAppUninstall have been defined.

# Preparation runs the selected application's own code. Never infer consent from
# a hover, recent usage or an installed-app scan. One selection per desktop.
function Get-PanelWarmApp {
    if (!$script:PrivateDesktop -or !$script:DesktopCache) { return }
    $file = Join-Path $script:DesktopCache 'prepare-on-open.txt'
    if ([IO.File]::Exists($file)) {
        try {
            $name = [IO.File]::ReadAllText($file)
            if ($name -cmatch '\A[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+\z') { return $name }
        } catch { Write-PanelLog "Reading launch preference: $_" }
    }
}

function Start-PanelWarmApp([string] $name) {
    if (!$script:PrivateDesktop -or !$script:ViewState.Device -or $script:IsBusy -or
        $name -cnotmatch '\A[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+\z') { return }
    $item = $script:ViewState.AppItems | Where-Object { $_.Package -ceq $name } | Select-Object -First 1
    if (!$item -or $item.LaunchVisibility -ne [Windows.Visibility]::Visible) { return }
    try {
        if ($script:WarmProcess) {
            if (!$script:WarmProcess.HasExited) { return }
            $script:WarmProcess.Dispose()
            $script:WarmProcess = $null
        }
        $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $here 'gesher-app.exe'), "launch $name --prewarm --detach")
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.WorkingDirectory = $here
        $script:WarmProcess = [Diagnostics.Process]::Start($info)
    } catch { Write-PanelLog "Preparing app: $_" }
}

if ($script:PrivateDesktop -and $window) {
    $window.Add_ContentRendered({
        if ($script:WarmChecked) { return }
        $script:WarmChecked = $true
        try { Start-PanelWarmApp (Get-PanelWarmApp) } catch { Write-PanelLog "Preparing app: $_" }
    })
}

function Show-GesherAppContextMenu([System.Windows.FrameworkElement] $target, [string] $package) {
    if ($script:IsBusy -or $script:ShowingAppInfo -or -not $target) { return }
    if ($package -notmatch '^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$') { return }
    # Only packages belonging to installed app records can trigger destructive actions.
    if (-not @($script:ViewState.AppItems | Where-Object { $_.Package -eq $package }).Count) { return }

    $menu = [System.Windows.Controls.ContextMenu]::new()
    $menu.Style = $window.FindResource('GesherAppContextMenu')
    $menu.FlowDirection = $window.FlowDirection
    $menu.PlacementTarget = $target
    $menu.Placement = [System.Windows.Controls.Primitives.PlacementMode]::MousePoint

    $info = [System.Windows.Controls.MenuItem]::new()
    $info.Style = $window.FindResource('GesherAppContextMenuItem')
    $info.Header = Get-GesherText 'cp_btn_app_info'
    $info.Tag = $package
    $info.Add_Click({
        param($sender, $event)
        $event.Handled = $true
        & $script:OnAppDetails ([string]$sender.Tag)
    })

    $remove = [System.Windows.Controls.MenuItem]::new()
    $remove.Style = $window.FindResource('GesherAppContextMenuItem')
    $remove.Header = Get-GesherText 'cp_btn_uninstall'
    $remove.Tag = $package
    $remove.Add_Click({
        param($sender, $event)
        $event.Handled = $true
        & $script:OnAppUninstall ([string]$sender.Tag)
    })

    [void]$menu.Items.Add($info)
    $item = $script:ViewState.AppItems | Where-Object { $_.Package -ceq $package } | Select-Object -First 1
    if ($script:PrivateDesktop -and $script:DesktopCache -and $item -and
        $item.LaunchVisibility -eq [Windows.Visibility]::Visible) {
        $warm = [System.Windows.Controls.MenuItem]::new()
        $warm.Style = $window.FindResource('GesherAppContextMenuItem')
        $warm.Tag = $package
        $chosen = (Get-PanelWarmApp) -ceq $package
        $warm.Header = if ($chosen) {
            if ($isHe) { 'ביטול הכנה מראש' } else { 'Stop preparing on panel open' }
        } elseif ($isHe) { 'הכנה מראש בפתיחת הלוח' } else { 'Prepare when the panel opens' }
        $warm.ToolTip = if ($isHe) {
            'הכנה מריצה אפליקציה אחת ברקע כשהמכשיר פועל. בחירה חדשה מחליפה את הקודמת.'
        } else { 'Runs one app in the background while the device is running. Replaces any previous choice.' }
        $warm.Add_Click({
            param($sender, $event)
            $event.Handled = $true
            $name = [string]$sender.Tag
            $file = Join-Path $script:DesktopCache 'prepare-on-open.txt'
            try {
                if ((Get-PanelWarmApp) -ceq $name) {
                    [IO.File]::Delete($file)
                } else {
                    [void][IO.Directory]::CreateDirectory($script:DesktopCache)
                    [IO.File]::WriteAllText($file, $name)
                    Start-PanelWarmApp $name
                }
            } catch { Write-PanelLog "Saving launch preference: $_" }
        })
        [void]$menu.Items.Add($warm)
    }
    [void]$menu.Items.Add($remove)
    $menu.IsOpen = $true
}

function Find-GesherContextApp([System.Windows.DependencyObject] $source,
        [System.Windows.DependencyObject] $boundary, [bool] $launcher) {
    $node = $source
    while ($node -and $node -ne $boundary) {
        if ($launcher) {
            if ($node -is [System.Windows.Controls.Button] -and $node.Tag) { return $node }
        } elseif ($node -is [System.Windows.FrameworkElement] -and $node.DataContext) {
            if ($node.DataContext.PSObject.Properties['Package']) { return $node }
        }
        $parent = $null
        try { $parent = [System.Windows.Media.VisualTreeHelper]::GetParent($node) } catch { }
        if (-not $parent) {
            try { $parent = [System.Windows.LogicalTreeHelper]::GetParent($node) } catch { }
        }
        $node = $parent
    }
    return $null
}

# Native (original) installed-app list. No changes to existing left-click actions.
$appsList.AddHandler([System.Windows.UIElement]::PreviewMouseRightButtonUpEvent,
    [System.Windows.Input.MouseButtonEventHandler]{
        param($sender, $event)
        $element = Find-GesherContextApp $event.OriginalSource $appsList $false
        if (-not $element) { return }
        $package = [string]$element.DataContext.Package
        if ($package -notmatch '^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$') { return }
        Show-GesherAppContextMenu $element $package
        $event.Handled = $true
    }, $true)

# Android-style home launcher. The synthetic Settings icon is excluded.
$launcher = $window.FindName('AndroidHomeApps')
if ($launcher) {
    $launcher.AddHandler([System.Windows.UIElement]::PreviewMouseRightButtonUpEvent,
        [System.Windows.Input.MouseButtonEventHandler]{
            param($sender, $event)
            $tile = Find-GesherContextApp $event.OriginalSource $sender $true
            if (-not $tile) { return }
            $package = [string]$tile.Tag
            if ($package -eq '__gesher_settings__') { return }
            if ($package -notmatch '^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$') { return }
            Show-GesherAppContextMenu $tile $package
            $event.Handled = $true
        }, $true)
}
