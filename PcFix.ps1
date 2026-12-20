<#
.SYNOPSIS
  Debloator 2000: scan, back up and debloat NVIDIA / Microsoft extras. Every change is backed up and can be undone.
.EXAMPLE
  .\PcFix.ps1                                   # scan only, changes nothing
  .\PcFix.ps1 -Apply -DryRun                    # show what -Apply would change
  .\PcFix.ps1 -Apply                            # back up, then apply the recommended set
  .\PcFix.ps1 -Apply -Pick                      # tick the tweaks you want in a window
  .\PcFix.ps1 -Apply -Skip ms-widgets,app-todos -Include app-msteams
  .\PcFix.ps1 -Restore                          # undo the latest backup
  .\PcFix.ps1 -Restore -BackupPath <folder>     # undo a specific backup
  .\PcFix.ps1 -SelfTest                         # check backup/restore logic on a throwaway key
  .\PcFix.ps1 -Writes -Seconds 120              # exactly which files reach your SSD and whose they are (admin, changes nothing)
  .\PcFix.ps1 -Block ssd-1a2b3c4d               # stop writes to a log file the check found; undo with -Undo ssd-1a2b3c4d
  .\PcFix.ps1 -Undo ms-copilot,start-discord      # put single changes back, from the newest backup that holds them
  .\PcFix.ps1 -Compare                          # before/after of the last apply: boot time, writes, CPU, RAM, startup apps (changes nothing)
  .\PcFix.ps1 -CheckUpdate                      # is there a newer version on GitHub? -Update installs it
  -Json makes any mode print one '@@JSON@@{...}' line for PcFixHud; -Only a,b applies exactly those ids
#>
[CmdletBinding()]
param(
  [switch]$Apply, [switch]$Pick, [string[]]$Skip = @(), [string[]]$Include = @(),
  [switch]$DryRun, [switch]$Restore, [string]$BackupPath, [switch]$SelfTest, [string]$Caller,
  [switch]$Writes, [int]$Seconds = 60, [switch]$Json, [string[]]$Only = @(), [switch]$Compare, [string[]]$Undo = @(), [switch]$TurnedOff, [string[]]$Block = @(), [switch]$CheckUpdate, [switch]$Update
)
$ErrorActionPreference = 'Stop'
$Skip = @($Skip -split ',' | ? { $_ }); $Include = @($Include -split ',' | ? { $_ }); $Only = @($Only -split ',' | ? { $_ }); $Undo = @($Undo -split ',' | ? { $_ }); $Block = @($Block -split ',' | ? { $_ })  # -File passes "a,b" as one string
$BackupRoot = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PcFix-Backups'
$SsdRoot = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PcFix-SsdGuard'  # apart from PcFix-Backups, so 'Restore last backup' still means your last apply
$SvcStart = @{ Automatic = 2; Manual = 3; Disabled = 4 }; $SvcName = @{ 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }

# ---------- change primitives: Reg (Value $null = delete), Svc, Task, Appx, Lock (nobody may write this file) ----------
function RegV($Path, $Name, $Value, $Type = 'DWord') { @{ T = 'Reg'; Path = $Path; Name = $Name; Value = $Value; Type = $Type } }

function Get-LockRule { New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'), 'WriteData, AppendData', 'Deny') }
function Test-Lock($path) {
  if (-not (Test-Path -LiteralPath $path)) { return $false }
  [bool]([IO.File]::GetAccessControl($path, 'Access').GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | ? { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -eq 'S-1-1-0' -and ($_.FileSystemRights -band 6) -eq 6 })
}

function Get-State($c) {
  switch ($c.T) {
    'Lock' { @{ Locked = (Test-Lock $c.Path) } }
    'Reg' {
      $k = Get-Item -LiteralPath $c.Path -ErrorAction SilentlyContinue
      if ($k -and $k.GetValueNames() -contains $c.Name) {
        @{ Exists = $true; Value = $k.GetValue($c.Name, $null, 'DoNotExpandEnvironmentNames'); Type = "$($k.GetValueKind($c.Name))" }
      } else { @{ Exists = $false } }
    }
    'Svc' {
      $p = "HKLM:\SYSTEM\CurrentControlSet\Services\$($c.Name)"
      if (Test-Path $p) { $i = Get-ItemProperty $p; @{ Exists = $true; Start = $i.Start; Delayed = $i.DelayedAutostart } } else { @{ Exists = $false } }
    }
    'Task' { @{ Tasks = @(Get-ScheduledTask -TaskName $c.Name -ErrorAction SilentlyContinue | % { @{ Path = $_.TaskPath; Name = $_.TaskName; Disabled = ("$($_.State)" -eq 'Disabled') } }) } }
    'Appx' { $p = Get-AppxPackage -Name $c.Name | Select -First 1; @{ Exists = [bool]$p; Location = $p.InstallLocation } }
  }
}

function Test-Done($c, $s) {
  switch ($c.T) {
    'Lock' { return $s.Locked }
    'Reg' {
      if ($null -eq $c.Value) { return -not $s.Exists }
      if ($c.Value -is [byte[]]) { return $s.Exists -and $s.Value[0] -eq $c.Value[0] }  # StartupApproved: first byte is the on/off flag
      return $s.Exists -and "$($s.Value)" -eq "$($c.Value)"
    }
    'Svc' { return -not $s.Exists -or $s.Start -eq $SvcStart[$c.Start] }
    'Task' { return @($s.Tasks | ? { -not $_.Disabled }).Count -eq 0 }
    'Appx' { return -not $s.Exists }
  }
}

function Set-Change($c) {
  switch ($c.T) {
    'Lock' { $a = [IO.File]::GetAccessControl($c.Path, 'Access'); $a.AddAccessRule((Get-LockRule)); [IO.File]::SetAccessControl($c.Path, $a) }
    'Reg' {
      if ($null -eq $c.Value) { Remove-ItemProperty -LiteralPath $c.Path -Name $c.Name -ErrorAction SilentlyContinue; return }
      if (-not (Test-Path -LiteralPath $c.Path)) { New-Item -Path $c.Path -Force | Out-Null }
      New-ItemProperty -LiteralPath $c.Path -Name $c.Name -Value $c.Value -PropertyType $c.Type -Force | Out-Null
    }
    'Svc' {
      if (-not (Get-Service $c.Name -ErrorAction SilentlyContinue)) { return }
      Set-Service -Name $c.Name -StartupType $c.Start
      if ($c.Start -eq 'Disabled') { Stop-Service -Name $c.Name -Force -ErrorAction SilentlyContinue }
    }
    'Task' { Get-ScheduledTask -TaskName $c.Name -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null }
    'Appx' { Get-AppxPackage -Name $c.Name | Remove-AppxPackage }
  }
}

function Undo-Change($c, $s) {
  switch ($c.T) {
    'Lock' {
      if ($s.Locked -or -not (Test-Path -LiteralPath $c.Path)) { return }
      $a = [IO.File]::GetAccessControl($c.Path, 'Access'); [void]$a.RemoveAccessRule((Get-LockRule)); [IO.File]::SetAccessControl($c.Path, $a)
    }
    'Reg' {
      if (-not $s.Exists) { Remove-ItemProperty -LiteralPath $c.Path -Name $c.Name -ErrorAction SilentlyContinue; return }
      if (-not (Test-Path -LiteralPath $c.Path)) { New-Item -Path $c.Path -Force | Out-Null }
      $v = if ($s.Type -eq 'Binary') { [byte[]]@($s.Value) } elseif ($s.Type -eq 'MultiString') { [string[]]@($s.Value) } else { $s.Value }
      New-ItemProperty -LiteralPath $c.Path -Name $c.Name -Value $v -PropertyType $s.Type -Force | Out-Null
    }
    'Svc' {
      if (-not $s.Exists) { return }
      Set-Service -Name $c.Name -StartupType $SvcName[[int]$s.Start]
      if ($null -ne $s.Delayed) { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($c.Name)" DelayedAutostart ([int]$s.Delayed) }
    }
    'Task' { foreach ($t in @($s.Tasks)) { if (-not $t.Disabled) { Enable-ScheduledTask -TaskPath $t.Path -TaskName $t.Name | Out-Null } } }
    'Appx' {
      if (-not $s.Exists -or (Get-AppxPackage -Name $c.Name)) { return }
      $m = if ($s.Location) { Join-Path $s.Location 'AppxManifest.xml' }
      if ($m -and (Test-Path $m)) { Add-AppxPackage -Register $m -DisableDevelopmentMode }
      else { throw "Windows no longer has its files. Reinstall $($c.Name) from the Microsoft Store." }
    }
  }
}

# Windows PowerShell 5.1 hands a JSON array down the pipeline as ONE object; unroll it.
function Read-Backup($file) { @((Get-Content $file -Raw | ConvertFrom-Json) | % { $_ }) }
function Get-Stamp { Get-Date -Format 'yyyy-MM-dd_HHmmss' }
function Get-LastBackup {  # newest complete backup that was not restored yet; a folder without state.json is a crashed run
  Get-ChildItem $BackupRoot -Directory -ErrorAction SilentlyContinue | ? { (Test-Path "$($_.FullName)\state.json") -and -not (Test-Path "$($_.FullName)\restored.txt") } | Sort Name | Select -Last 1
}
function Get-Undone { $h = @{}; $f = Join-Path $BackupRoot 'undone.json'; if (Test-Path $f) { (Get-Content $f -Raw | ConvertFrom-Json).PSObject.Properties | % { $h[$_.Name] = $_.Value } }; $h }
function Set-Undone([string[]]$ids) {
  $h = Get-Undone; $now = Get-Stamp; $ids | % { $h[$_] = $now }
  [void](New-Item $BackupRoot -ItemType Directory -Force); $h | ConvertTo-Json | Set-Content (Join-Path $BackupRoot 'undone.json') -Encoding UTF8
}
# id -> entries to undo. A change applied twice is in two backups; only the OLDEST since its last undo holds your original setting.
function Get-Applied {
  $map = @{}; $undone = Get-Undone; $seen = @{}
  foreach ($d in (Get-ChildItem $BackupRoot, $SsdRoot -Directory -ErrorAction SilentlyContinue | Sort Name)) {
    if (-not (Test-Path "$($d.FullName)\state.json") -or (Test-Path "$($d.FullName)\restored.txt")) { continue }
    foreach ($e in (Read-Backup "$($d.FullName)\state.json")) {
      if ($undone[$e.Id] -and $d.Name -le $undone[$e.Id]) { continue }
      if (-not $map[$e.Id]) { $map[$e.Id] = @{ at = $d.Name; entries = @() } }
      $map[$e.Id].at = $d.Name
      $key = "$($e.Id)|$($e.Change.T)|$($e.Change.Path)|$($e.Change.Name)"
      if (-not $seen[$key]) { $seen[$key] = $true; $map[$e.Id].entries += $e }
    }
  }
  $map
}
# one marked line; the HUD ignores everything else. PS 5.1 writes a missing value as {}, which the HUD would take for a real object: make it null.
function Out-Json($o) { Write-Output ('@@JSON@@' + ((ConvertTo-Json -InputObject $o -Depth 8 -Compress) -replace '(?<!\\)":\{\}', '":null')) }

# ---------- live update: your files against the newest version on GitHub ----------
$UpdateApi = 'https://api.github.com/repos/D-monized/debloator-2000'
$UpdateRaw = 'https://raw.githubusercontent.com/D-monized/debloator-2000'
function Get-BlobSha([byte[]]$b, [bool]$isText) {  # the same fingerprint git uses, so a damaged or incomplete download is always caught
  if ($isText) { $l = [Text.Encoding]::GetEncoding(28591); $b = $l.GetBytes($l.GetString($b).Replace("`r`n", "`n")) }
  $head = [Text.Encoding]::ASCII.GetBytes("blob $($b.Length)`0"); $sha = [Security.Cryptography.SHA1]::Create()
  ([BitConverter]::ToString($sha.ComputeHash([byte[]]($head + $b))) -replace '-').ToLower()
}
function Test-TextFile([string]$name) { $name -notmatch '\.(ico|png)$' }
function Get-Update {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $h = @{ 'User-Agent' = 'Debloator-2000' }
  try {  # GitHub caches answers for a minute; without a unique address a just-published version could look older than yours
    $c = Invoke-RestMethod "$UpdateApi/commits/main?fresh=$([guid]::NewGuid().ToString('N'))" -Headers $h -TimeoutSec 15
    $tree = Invoke-RestMethod "$UpdateApi/git/trees/$($c.sha)" -Headers $h -TimeoutSec 15
  } catch { throw "Could not reach GitHub to check for updates. $($_.Exception.Message)" }
  $files = @($tree.tree | ? { $_.type -eq 'blob' -and $_.path -match '^[A-Za-z0-9][\w .-]*\.(ps1|html|cmd|ico|png)$' })  # app files in the top folder only
  if (@($files | ? { $_.path -in 'PcFix.ps1', 'PcFixHud.ps1', 'hud.html' }).Count -ne 3) { throw 'The version on GitHub is incomplete. Nothing was changed.' }
  $changed = @($files | ? { $p = Join-Path $PSScriptRoot $_.path; -not (Test-Path -LiteralPath $p) -or (Get-BlobSha ([IO.File]::ReadAllBytes($p)) (Test-TextFile $_.path)) -ne $_.sha })
  @{ sha = $c.sha; message = ($c.commit.message -split "`n")[0].Trim(); date = "$($c.commit.committer.date)"; files = $files; changed = $changed; dev = (Test-Path (Join-Path $PSScriptRoot '.git')) }
}
function Install-Update($u) {  # download everything, check it, and only then replace files; the old ones are kept in previous-version
  $new = Join-Path $PSScriptRoot 'update-new'; $old = Join-Path $PSScriptRoot 'previous-version'
  Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue; [void](New-Item $new -ItemType Directory)
  try {
    $web = New-Object Net.WebClient
    foreach ($f in $u.files) {
      $web.Headers['User-Agent'] = 'Debloator-2000'
      $b = $web.DownloadData("$UpdateRaw/$($u.sha)/$([Uri]::EscapeDataString($f.path))")
      if ((Get-BlobSha $b $false) -ne $f.sha) { throw "$($f.path) did not download correctly." }
      if ($f.path -like '*.cmd') { $l = [Text.Encoding]::GetEncoding(28591); $b = $l.GetBytes(($l.GetString($b) -replace "`r?`n", "`r`n")) }
      [IO.File]::WriteAllBytes((Join-Path $new $f.path), $b)
    }
    foreach ($f in (Get-ChildItem $new -Filter *.ps1)) { $e = $null; [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$e); if (@($e).Count) { throw "$($f.Name) has errors." } }
    $t = & powershell -NoProfile -ExecutionPolicy Bypass -File "$new\PcFix.ps1" -SelfTest 2>&1 | % { "$_" }
    if ($LASTEXITCODE -or -not ($t -match 'Self-test passed')) { throw 'The new version failed its own self-test.' }
    Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue; [void](New-Item $old -ItemType Directory)
    foreach ($f in $u.files) { $p = Join-Path $PSScriptRoot $f.path; if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p $old } }
    $done = @()
    try { foreach ($f in $u.files) { Copy-Item -LiteralPath (Join-Path $new $f.path) $PSScriptRoot -Force; $done += $f.path } }
    catch {  # put back exactly the files that were replaced; the one that failed was never changed
      $m = $_.Exception.Message; $stuck = @()
      foreach ($n in $done) { $o = Join-Path $old $n; try { if (Test-Path -LiteralPath $o) { Copy-Item -LiteralPath $o $PSScriptRoot -Force } else { Remove-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Force } } catch { $stuck += $n } }
      if ($stuck) { throw "The update stopped halfway and these files could not be put back: $($stuck -join ', '). Copy them from the previous-version folder. $m" }
      throw "The update could not replace a file, so the old version was put back. $m"
    }
  } finally { Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---------- what Debloator 2000 knows about ----------
# Real app name + company. Store apps: fixed list (a removed app can't be asked). Startup: read from the program file.
$AppNames = @{
  'Microsoft.BingWeather' = 'MSN Weather'; 'Microsoft.BingNews' = 'Microsoft News'; 'Microsoft.GetHelp' = 'Get Help'
  'Microsoft.MicrosoftSolitaireCollection' = 'Microsoft Solitaire Collection'; 'Clipchamp.Clipchamp' = 'Clipchamp video editor'
  'Microsoft.Todos' = 'Microsoft To Do'; 'Microsoft.WindowsFeedbackHub' = 'Feedback Hub'; 'Microsoft.PowerAutomateDesktop' = 'Power Automate'
  'Microsoft.Windows.DevHome' = 'Dev Home'; 'MicrosoftCorporationII.MicrosoftFamily' = 'Microsoft Family Safety'; 'Microsoft.Edge.GameAssist' = 'Edge Game Assist'
  'Microsoft.Copilot' = 'Microsoft Copilot'; 'Microsoft.MicrosoftOfficeHub' = 'Microsoft 365 (Office) hub'; 'MSTeams' = 'Microsoft Teams'
  'Microsoft.OutlookForWindows' = 'Outlook (new)'; 'Microsoft.YourPhone' = 'Phone Link'; 'MicrosoftCorporationII.QuickAssist' = 'Quick Assist'
  'Microsoft.ZuneMusic' = 'Media Player'; 'Microsoft.XboxGamingOverlay' = 'Xbox Game Bar'
}
$KnownStartup = @{  # entries whose program file is gone or has no details
  '^MTPW$' = @('MiniTool Partition Wizard (update checker)', 'MiniTool Software'); '^MicrosoftEdgeAutoLaunch' = @('Microsoft Edge', 'Microsoft Corporation')
  '^HelloNexus$' = @('HYTE Nexus (case / cooler control)', 'HYTE'); '^AdobeBridge$' = @('Adobe Bridge', 'Adobe Inc.'); '^Adobe CCXProcess$' = @('Adobe Creative Cloud Experience', 'Adobe Inc.')
}
$Advice = @(  # first match wins: id pattern, verdict (safe / call / keep), why
  @('^start-(discord|steam|riotclient|overwolf|adobe)', 'safe', 'Opens normally when you need it. Faster sign-in, less memory used.'),
  @('^start-(corsair|hellonexus)', 'keep', 'Keep it if it controls your fans, cooling or lighting.'),
  @('^start-unikey', 'keep', 'Keep it if you type Vietnamese.'),
  @('^start-wallpaper', 'call', 'Your animated wallpaper will not start by itself.'),
  @('^start-', 'call', 'Turn it off if you do not need it right after sign-in.'),
  @('^app-', 'call', 'Remove it only if you never use it. You may have to reinstall it from the Microsoft Store.'),
  @('^nv-ssdlog$', 'keep', 'Leave it unless the SSD check shows nvlog.nvlgstg writing a lot.'),
  @('^nv-update-task$', 'call', 'You would have to look for new drivers yourself.'),
  @('^ms-widgets$', 'keep', 'Windows blocks this one. Use Settings > Personalization > Taskbar > Widgets.')
)
function Get-Advice($t) {
  $a = $Advice | ? { $t.Id -match $_[0] } | Select -First 1
  if ($a) { @{ verdict = $a[1]; why = $a[2] } } elseif ($t.Rec) { @{ verdict = 'safe'; why = 'Recommended for most PCs.' } } else { @{ verdict = 'call'; why = '' } }
}
function Get-StartupWho([string]$name, [string]$cmd) {
  foreach ($re in $KnownStartup.Keys) { if ($name -match $re) { return $KnownStartup[$re] } }
  $cmd = [Environment]::ExpandEnvironmentVariables("$cmd")
  $exe = if ($cmd -match '^"([^"]+)"') { $Matches[1] } else { ($cmd -split ' (?=[-/])')[0] }
  if ($exe -and (Test-Path -LiteralPath $exe)) {
    $vi = (Get-Item -LiteralPath $exe).VersionInfo
    $app = @($vi.ProductName, $vi.FileDescription, $name) | ? { $_ -and $_ -notmatch '^(Update|Microsoft.*Operating System)$' } | Select -First 1
    return @($app, $(if ($vi.CompanyName) { $vi.CompanyName } else { 'unknown' }))
  }
  @($name, 'unknown')
}

function Get-Tweaks {
  $isInsider = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability' -ErrorAction SilentlyContinue).BranchName
  $pol = 'HKLM:\SOFTWARE\Policies\Microsoft'; $upol = 'HKCU:\Software\Policies\Microsoft'
  $cdm = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
  $adv = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
  $nv = 'HKLM:\SOFTWARE\NVIDIA Corporation'
  $nvd = 'HKLM:\SYSTEM\CurrentControlSet\Services\NVDisplay.ContainerLocalSystem\Parameters\LocalSystem'

  $list = @(
    @{ Id = 'nv-telemetry'; Cat = 'NVIDIA'; Rec = $true; What = 'Opt out of NVIDIA telemetry'; Risk = 'None known'
       Changes = @((RegV "$nv\NvControlPanel2\Client" OptInOrOutPreference 0), (RegV "$nv\Global\FTS" EnableRID44231 0), (RegV "$nv\Global\FTS" EnableRID64640 0), (RegV "$nv\Global\FTS" EnableRID66610 0)) }
    @{ Id = 'nv-frameview'; Cat = 'NVIDIA'; Rec = $true; What = 'Disable FrameView SDK service (reported cause of constant idle SSD log writes, Dec 2026)'
       Risk = 'NVIDIA App performance overlay / FPS stats stop working'; Changes = @(@{ T = 'Svc'; Name = 'FvSvc'; Start = 'Disabled' }) }
    if (Test-Path "$nvd\NvTopps") {  # plugin file is _nvtopps.dll; the setting sits in a key named after it
      @{ Id = 'nv-ssdlog'; Cat = 'NVIDIA'; Rec = $false; What = 'Stop the NVIDIA driver plugin behind the Nov 2026 SSD write bug (nvlog.nvlgstg)'
         Risk = 'Found by users, not an official NVIDIA fix; what else the plugin does is not documented. Only worth it if the SSD check shows this file writing. A driver update can reset it'
         Changes = @((RegV "$nvd\_nvtopps" DisableLoad 1)) }
    }
    @{ Id = 'nv-update-task'; Cat = 'NVIDIA'; Rec = $false; What = 'Stop the daily NVIDIA driver update check'
       Risk = 'No new-driver notices; check for drivers yourself'; Changes = @(@{ T = 'Task'; Name = 'NvDriverUpdateCheckDaily*' }) }
    @{ Id = 'ms-telemetry'; Cat = 'Microsoft'; Rec = -not $isInsider; What = 'Minimum Windows telemetry, no feedback nags, push-routing service off'
       Risk = $(if ($isInsider) { 'You are on Windows Insider: Insider builds need optional diagnostic data, this can stop Insider updates' } else { 'Home edition treats 0 as Required (basic)' })
       Changes = @((RegV "$pol\Windows\DataCollection" AllowTelemetry 0), (RegV "$pol\Windows\DataCollection" DoNotShowFeedbackNotifications 1),
                   @{ T = 'Svc'; Name = 'DiagTrack'; Start = 'Disabled' }, @{ T = 'Svc'; Name = 'dmwappushservice'; Start = 'Disabled' }) }
    @{ Id = 'ms-recall'; Cat = 'Microsoft'; Rec = $true; What = 'Turn off Recall (screen snapshots)'; Risk = 'None unless you use Recall'
       Changes = @((RegV "$pol\Windows\WindowsAI" DisableAIDataAnalysis 1), (RegV "$pol\Windows\WindowsAI" AllowRecallEnablement 0), (RegV "$upol\Windows\WindowsAI" DisableAIDataAnalysis 1)) }
    @{ Id = 'ms-copilot'; Cat = 'Microsoft'; Rec = $true; What = 'Turn off Windows Copilot'; Risk = 'Copilot key / taskbar Copilot will not open'
       Changes = @((RegV "$upol\Windows\WindowsCopilot" TurnOffWindowsCopilot 1), (RegV "$pol\Windows\WindowsCopilot" TurnOffWindowsCopilot 1)) }
    @{ Id = 'ms-ads'; Cat = 'Microsoft'; Rec = $true; What = 'No ads, suggestions, auto-installed apps or Start recommendations'; Risk = 'None'
       Changes = @('SubscribedContent-338388Enabled', 'SubscribedContent-338389Enabled', 'SubscribedContent-353694Enabled', 'SubscribedContent-353696Enabled',
                   'SubscribedContent-310093Enabled', 'SystemPaneSuggestionsEnabled', 'SilentInstalledAppsEnabled', 'SoftLandingEnabled' | % { RegV $cdm $_ 0 }) +
                 @((RegV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' TailoredExperiencesWithDiagnosticDataEnabled 0),
                   (RegV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' Enabled 0),
                   (RegV $adv Start_IrisRecommendations 0), (RegV $adv ShowSyncProviderNotifications 0)) }
    @{ Id = 'ms-widgets'; Cat = 'Microsoft'; Rec = $false; What = 'Turn off Widgets / news feed (Windows may block this: then use Settings > Personalization > Taskbar > Widgets)'; Risk = 'Taskbar weather + widgets board go away'
       Changes = @((RegV "$pol\Dsh" AllowNewsAndInterests 0)) }
    @{ Id = 'ms-bing'; Cat = 'Microsoft'; Rec = $true; What = 'No Bing web results in Start search'; Risk = 'Start search shows local results only'
       Changes = @((RegV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' BingSearchEnabled 0), (RegV "$upol\Windows\Explorer" DisableSearchBoxSuggestions 1)) }
    @{ Id = 'ms-edge-bg'; Cat = 'Microsoft'; Rec = $true; What = 'Stop Edge preloading / running in background'; Risk = 'Edge opens a bit slower'
       Changes = @((RegV "$pol\Edge" StartupBoostEnabled 0), (RegV "$pol\Edge" BackgroundModeEnabled 0)) }
    @{ Id = 'ms-maps'; Cat = 'Microsoft'; Rec = $true; What = 'Maps download service to manual'; Risk = 'None (starts when Maps needs it)'
       Changes = @(@{ T = 'Svc'; Name = 'MapsBroker'; Start = 'Manual' }) }
  )

  # Preinstalled apps: only offered when installed. Rec = removed by default.
  $apps = [ordered]@{
    'Microsoft.BingWeather' = $true; 'Microsoft.BingNews' = $true; 'Microsoft.GetHelp' = $true; 'Microsoft.MicrosoftSolitaireCollection' = $true
    'Clipchamp.Clipchamp' = $true; 'Microsoft.Todos' = $true; 'Microsoft.WindowsFeedbackHub' = $true; 'Microsoft.PowerAutomateDesktop' = $true
    'Microsoft.Windows.DevHome' = $true; 'MicrosoftCorporationII.MicrosoftFamily' = $true; 'Microsoft.Edge.GameAssist' = $true
    'Microsoft.Copilot' = $true; 'Microsoft.MicrosoftOfficeHub' = $true
    'MSTeams' = $false; 'Microsoft.OutlookForWindows' = $false; 'Microsoft.YourPhone' = $false; 'MicrosoftCorporationII.QuickAssist' = $false
    'Microsoft.ZuneMusic' = $false; 'Microsoft.XboxGamingOverlay' = $false
  }
  $risk = @{ 'Microsoft.YourPhone' = 'Phone Link stops working'; 'Microsoft.ZuneMusic' = 'Removes Media Player (default music app)'
             'Microsoft.XboxGamingOverlay' = 'Removes Game Bar (Win+G, some game capture)'; 'MSTeams' = 'Removes Teams (personal)'
             'Microsoft.OutlookForWindows' = 'Removes new Outlook'; 'MicrosoftCorporationII.QuickAssist' = 'Removes remote help tool' }
  $installed = @{}; Get-AppxPackage | % { $installed[$_.Name] = $true }  # one lookup instead of one per app
  foreach ($n in $apps.Keys) {
    if (-not $installed[$n]) { continue }
    $list += @{ Id = 'app-' + ($n -split '\.')[-1].ToLower(); Cat = 'Apps'; Rec = $apps[$n]; What = "Remove $n"; App = $AppNames[$n]; Co = 'Microsoft Corporation'
                Risk = $(if ($risk[$n]) { $risk[$n] } else { 'Can reinstall from Microsoft Store' }); Changes = @(@{ T = 'Appx'; Name = $n }) }
  }

  # Startup programs: disabled the same way Task Manager does (entry kept, flag flipped). Rec only for known junk.
  $off = [byte[]](3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
  $sa = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
  $runKeys = @(@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', "HKCU:\$sa\Run"),
               @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', "HKLM:\$sa\Run"),
               @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', "HKLM:\$sa\Run32"))
  foreach ($rk in $runKeys) {
    $k = Get-Item $rk[0] -ErrorAction SilentlyContinue; if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) {
      if (-not $n -or $n -match 'SecurityHealth|Defender|Vanguard|RtkAud') { continue }  # security, anti-cheat, audio: never offered
      $s = $n.ToLower() -replace '[^a-z0-9]', ''
      $list += @{ Id = 'start-' + $s.Substring(0, [Math]::Min(24, $s.Length)); Cat = 'Startup'
                  Rec = $n -match '^MicrosoftEdgeAutoLaunch|^MTPW$|^Adobe Acrobat Synchronizer$|^AdobeBridge$'
                  What = "Don't start '$n' at sign-in"; App = ($w = Get-StartupWho $n $k.GetValue($n))[0]; Co = $w[1]; Risk = 'App still works, just opens when you open it'; Changes = @(RegV $rk[1] $n $off 'Binary') }
    }
  }
  # shortcut: Startup *folder* shortcuts and the SYSTEM account's Run key are not managed; use Task Manager > Startup apps for those.

  if (-not (Test-Path $nv)) { $list = @($list | ? { $_.Cat -ne 'NVIDIA' }) }  # no NVIDIA software on this PC
  foreach ($t in $list) {
    if (-not $t.Co) { $t.Co = $(if ($t.Cat -eq 'NVIDIA') { 'NVIDIA Corporation' } else { 'Microsoft Corporation' }); $t.App = $(if ($t.Cat -eq 'NVIDIA') { 'NVIDIA drivers / NVIDIA App' } else { 'Windows' }) }
    if ($t.Cat -eq 'Apps') { $t.Status = 'To do'; [pscustomobject]$t; continue }  # only installed apps are listed, so none is removed yet
    $states = @($t.Changes | % { Get-State $_ }); $done = 0
    for ($i = 0; $i -lt $t.Changes.Count; $i++) { if (Test-Done $t.Changes[$i] $states[$i]) { $done++ } }
    $t.Status = if ($done -eq $t.Changes.Count) { 'Done' } elseif ($done) { 'Partial' } else { 'To do' }
    [pscustomobject]$t
  }
}

# ---------- SSD guard: whose file is it, and may it be blocked ----------
$Writers = @(  # first match wins: path pattern, app, company, kind (system and security are never blocked)
  @('^\(unnamed\)$', 'Unknown (file closed too early to name)', '', 'system'),
  @('^[A-Z]:\\(\$|System Volume Information)', 'Windows file system and restore points', 'Microsoft', 'system'),
  @('\\Malwarebytes', 'Malwarebytes', 'Malwarebytes', 'security'), @('Kaspersky', 'Kaspersky leftovers', 'Kaspersky', 'security'), @('\\Windows Defender', 'Windows Defender', 'Microsoft', 'security'),
  @('NVIDIA', 'NVIDIA driver / NVIDIA App', 'NVIDIA', 'app'), @('\\discord\\', 'Discord', 'Discord Inc.', 'app'), @('\\Microsoft\\Edge', 'Microsoft Edge (and its extensions)', 'Microsoft', 'app'),
  @('\\(\.claude|Claude[^\\]*|Temp\\claude)(\\|\.|$)', 'Claude', 'Anthropic', 'app'), @('\\\.codex\\', 'Codex', 'OpenAI', 'app'), @('\\(Adobe|CreativeCloud)', 'Adobe', 'Adobe Inc.', 'app'),
  @('\\Corsair', 'iCUE', 'Corsair', 'app'), @('\\Nexus\\', 'HYTE Nexus', 'HYTE', 'app'), @('\\Overwolf', 'Overwolf', 'Overwolf Ltd.', 'app'), @('\\(Riot Games|RiotClient)', 'Riot Client', 'Riot Games', 'app'),
  @('\\Steam(\\|$)', 'Steam', 'Valve', 'app'), @('WhatsApp', 'WhatsApp', 'Meta', 'app'), @('IObit', 'IObit', 'IObit', 'app'), @('\\Tailscale', 'Tailscale', 'Tailscale Inc.', 'app'),
  @('^[A-Z]:\\(Windows|ProgramData\\(Microsoft|USO))|\\ntuser\.dat|\\AppData\\Local\\(Microsoft|Packages\\Microsoft)|pagefile|swapfile|hiberfil', 'Windows', 'Microsoft', 'system')
)
$KnownBugs = @(  # published reports, checked Dec 2026
  @('nvtopps\\.*(nvlog|\.db3)', 'Known bug: NVIDIA drivers 621.14/621.24 rewrote this file nonstop. NVIDIA fixed it in 621.35/621.40; some users still see it.'),
  @('NVIDIA App\\.*\.log', 'Reported Dec 2026: NVIDIA App keeps logging while idle. Uninstalling NVIDIA App stops it; the driver keeps working.'),
  @('\\\.codex\\logs_', 'Known bug (June 2026): Codex wrote huge trace logs. Update Codex.'),
  @('CreativeCloud\\.*ACC\.log', 'Adobe says this log can grow very large and is safe to delete.')
)
function Get-Writer([string]$path) {
  $w = $Writers | ? { $path -match $_[0] } | Select -First 1
  if ($w) { return @{ app = $w[1]; co = $w[2]; kind = $w[3] } }
  if ($path -match '\\Temp(\\[^\\]+)?$') { return @{ app = 'Temporary files'; co = ''; kind = 'app' } }
  $n = if ($path -match '\\(?:AppData\\(?:LocalLow|Local|Roaming)(?:\\Temp|\\Packages|\\Programs)?|ProgramData|Program Files(?: \(x86\))?)\\([^\\]+)') { $Matches[1] } elseif ($path -match '^([A-Z]:\\[^\\]+)') { $Matches[1] } else { $path }
  @{ app = $n; co = 'unknown'; kind = 'app' }
}
# Only plain app logs. Databases also use .log files (000123.log): blocking those would corrupt the app's data.
function Test-Blockable([string]$path) {
  if ($path -notmatch '^[A-Z]:\\(ProgramData|Users\\[^\\]+\\AppData)\\' -or $path -match '\\\.\.?(\\|$)') { return $false }
  if ($path -notmatch '\.(log\d*|nvlgstg)$' -or $path -match '\\\d+\.log$|leveldb|IndexedDB|Local Storage|Session Storage|Extension Settings|Sync Data') { return $false }
  if ((Get-Writer $path).kind -ne 'app') { return $false }
  for ($i = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue; $i; $i = if ($i -is [IO.FileInfo]) { $i.Directory } else { $i.Parent }) {
    if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }  # a link could point an admin change at another file
  }
  Test-Path -LiteralPath $path -PathType Leaf
}
function Get-BlockId([string]$path) { 'ssd-' + ([BitConverter]::ToString([Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLower()))) -replace '-').Substring(0, 8).ToLower() }

# tracerpt CSV -> bytes per file, in time order: Windows reuses a file's id once it is closed, so a name only holds from create to delete.
function Read-Trace([IO.TextReader]$r) {
  $names = @{}; $wait = @{}; $out = @{}
  while ($null -ne ($l = $r.ReadLine())) {
    if ($l -match '^\s*DiskIo, +Write,') { $f = $l -split ', *'; $wait[$f[24].Trim()] += [long]$f[21] }
    elseif ($l -match '^\s*FileIo, *(\w+),.*?(0x[0-9A-Fa-f]{16}), +"([^"]+)"') {
      $type = $Matches[1]; $k = $Matches[2]; $n = $Matches[3]
      $owner = if ($type -eq 'FileCreate') { if ($names[$k]) { $names[$k] } else { '(unnamed)' } } else { $n }  # create starts a new file; delete and rundown name the current one
      if ($wait[$k]) { $out[$owner] += $wait[$k]; $wait.Remove($k) }
      if ($type -eq 'FileDelete') { $names.Remove($k) } else { $names[$k] = $n }
    }
  }
  foreach ($k in $wait.Keys) { $n = if ($names[$k]) { $names[$k] } else { '(unnamed)' }; $out[$n] += $wait[$k] }
  $out
}
function Measure-Writes([int]$sec) {  # Windows' own kernel trace: real bytes reaching the drives, by file
  $dir = Join-Path $env:TEMP ('pcfix-' + [guid]::NewGuid().ToString('N')); [void](New-Item $dir -ItemType Directory)
  try {
    $msg = & logman.exe start 'NT Kernel Logger' -p 'Windows Kernel Trace' '(disk,file)' -o "$dir\t.etl" -ets -bs 256 -nb 64 256
    if ($LASTEXITCODE) { throw "Windows disk trace could not start; another tracing tool may be using it. $($msg -join ' ')" }
    try { Start-Sleep $sec } finally { & logman.exe stop 'NT Kernel Logger' -ets | Out-Null }
    & tracerpt.exe "$dir\t.etl" -o "$dir\t.csv" -of CSV -y | Out-Null
    $r = New-Object IO.StreamReader "$dir\t.csv"; try { $raw = Read-Trace $r } finally { $r.Close() }
  } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not ('PcFixDos' -as [type])) { Add-Type 'using System.Runtime.InteropServices; using System.Text; public static class PcFixDos { [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint QueryDosDevice(string d, StringBuilder t, int n); }' }
  $vol = @{}; foreach ($d in [IO.DriveInfo]::GetDrives()) { $sb = New-Object Text.StringBuilder 260; if ([PcFixDos]::QueryDosDevice($d.Name.Substring(0, 2), $sb, 260)) { $vol["$sb"] = $d.Name.Substring(0, 2) } }
  $files = @{}
  foreach ($k in $raw.Keys) {
    if ($k -like "*$(Split-Path $dir -Leaf)*") { continue }  # Debloator 2000's own trace file
    $path = if ($k -match '^(\\Device\\[^\\]+)(.*)$' -and $vol[$Matches[1]]) { $vol[$Matches[1]] + $Matches[2] } else { $k }
    $files[$path] += $raw[$k]
  }
  $files
}

function Get-Notes {
  $n = @()
  $nvApp = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue | ? DisplayName -match '^NVIDIA App'
  if ($nvApp) {
    $n += "NVIDIA App is installed. In it: Settings > Features > turn off 'Game Filters and Photo Mode' (known cause of up to 15% FPS loss)."
    $n += "If you don't use the NVIDIA overlay/ShadowPlay/recording, uninstalling 'NVIDIA App' stops its background log writes; the driver keeps working."
  }
  if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability' -ErrorAction SilentlyContinue).BranchName) {
    $n += 'This PC is on a Windows Insider build. Insider needs optional diagnostic data, so ms-telemetry is not applied unless you -Include it.'
  }
  if (Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -ErrorAction SilentlyContinue | % { $_.PSObject.Properties.Value } | ? { "$_" -match '\\Downloads\\' }) {
    $n += 'A startup program runs from your Downloads folder. Move it to Program Files so a stray download cannot replace it.'
  }
  $n
}
function Show-Notes { $n = @(Get-Notes); if ($n) { Write-Host "`nNotes (not changed automatically):" -ForegroundColor Cyan; $n | % { Write-Host " - $_" } } }

# ---------- self-test: backup -> apply -> JSON round trip -> undo must restore the original ----------
if ($SelfTest) {
  $p = 'HKCU:\Software\PcFixSelfTest'; Remove-Item $p -Recurse -ErrorAction SilentlyContinue; New-Item $p | Out-Null
  New-ItemProperty $p Existing -Value 5 -PropertyType DWord | Out-Null
  New-ItemProperty $p Bin -Value ([byte[]](2, 0, 0)) -PropertyType Binary | Out-Null
  $cs = @((RegV $p New 1), (RegV $p Existing 1), (RegV $p Bin ([byte[]](3, 0, 0)) 'Binary'), (RegV $p Existing2 $null))
  $tmp = Join-Path $env:TEMP 'pcfix-selftest.json'
  @($cs | % { @{ Change = $_; State = Get-State $_ } }) | ConvertTo-Json -Depth 6 | Set-Content $tmp -Encoding UTF8
  $saved = Read-Backup $tmp; Remove-Item $tmp
  if ($saved.Count -ne $cs.Count) { throw "backup read back $($saved.Count) entries, expected $($cs.Count)" }
  $cs | % { Set-Change $_ }
  $cs | % { if (-not (Test-Done $_ (Get-State $_))) { throw "apply failed: $($_.Name)" } }
  foreach ($e in $saved) { Undo-Change $e.Change $e.State }
  $k = Get-Item $p
  if ($k.GetValueNames() -contains 'New') { throw 'undo did not delete New' }
  if ($k.GetValue('Existing') -ne 5) { throw 'undo did not restore Existing' }
  if ("$($k.GetValue('Bin'))" -ne '2 0 0' -or "$($k.GetValueKind('Bin'))" -ne 'Binary') { throw 'undo did not restore Bin' }
  Remove-Item $p -Recurse
  # undo bookkeeping, on throwaway backup folders
  $keep = $BackupRoot, $SsdRoot; $BackupRoot = Join-Path $env:TEMP ('pcfix-st-' + [guid]::NewGuid().ToString('N')); $SsdRoot = "$BackupRoot-ssd"
  try {
    $mk = { param($n, $v) [void](New-Item "$BackupRoot\$n" -ItemType Directory -Force); if ($null -ne $v) { ConvertTo-Json -InputObject @(@{ Id = 'x'; Change = (RegV 'HKCU:\a' b 1); State = @{ Exists = $true; Value = $v; Type = 'DWord' } }) -Depth 6 | Set-Content "$BackupRoot\$n\state.json" -Encoding UTF8 } }
    & $mk '2001-01-01_000000' 5; & $mk '2001-01-02_000000' 1; & $mk '2001-01-03_000000' $null
    $e = @((Get-Applied)['x'].entries); if ($e.Count -ne 1 -or $e[0].State.Value -ne 5) { throw 'undo would not restore the original value after applying twice' }
    if ((Get-LastBackup).Name -ne '2001-01-02_000000') { throw 'an unfinished backup was used' }
    Set-Undone 'x'; if ((Get-Applied)['x']) { throw 'an undone change is still listed' }
    & $mk '2999-01-01_000000' 7; if (@((Get-Applied)['x'].entries)[0].State.Value -ne 7) { throw 'a change applied again after undo is missing' }
    'x' | Set-Content "$BackupRoot\2999-01-01_000000\restored.txt"; if ((Get-Applied)['x'] -or (Get-LastBackup).Name -ne '2001-01-02_000000') { throw 'a restored backup is still in use' }
  } finally { Remove-Item $BackupRoot -Recurse -Force -ErrorAction SilentlyContinue; $BackupRoot, $SsdRoot = $keep }
  # a missing value must reach the HUD as null, never as an empty object
  $j = Out-Json @{ gone = $(if ($false) { 1 }); rows = @([pscustomobject]@{ note = $(if ($false) { 1 }) }); s = '":{}' }
  $o = $j.Substring(8) | ConvertFrom-Json; if ($null -ne $o.gone -or $null -ne $o.rows[0].note -or $o.s -ne '":{}') { throw "missing values are not null: $j" }
  $hi = [Text.Encoding]::ASCII.GetBytes("hello`n"); $win = [Text.Encoding]::ASCII.GetBytes("hello`r`n")
  if ((Get-BlobSha $hi $false) -ne 'ce013625030ba8dba906f756967f9e9ca394464a' -or (Get-BlobSha $win $true) -ne (Get-BlobSha $hi $false) -or (Get-BlobSha $win $false) -eq (Get-BlobSha $hi $false)) { throw 'update fingerprints are wrong' }
  # SSD guard: lock really stops writes and undo really allows them again
  $f = Join-Path $env:TEMP 'pcfix-selftest.log'; 'x' | Set-Content $f; $c = @{ T = 'Lock'; Path = $f }; $s = Get-State $c; Set-Change $c
  if (-not (Test-Done $c (Get-State $c))) { throw 'lock not detected' }
  $wrote = try { [IO.File]::AppendAllText($f, 'y'); $true } catch { $false }
  Undo-Change $c $s; if ($wrote) { throw 'locked file was still writable' }
  if (Test-Lock $f) { throw 'unlock failed' }; [IO.File]::AppendAllText($f, 'y')
  if (-not (Test-Blockable $f)) { throw 'plain log should be blockable' }; Remove-Item $f
  foreach ($bad in '000123.log', 'a.db', 'a.sqlite') { $f = Join-Path $env:TEMP $bad; 'x' | Set-Content $f; $r = Test-Blockable $f; Remove-Item $f; if ($r) { throw "must not be blockable: $bad" } }
  if (Test-Blockable "$env:windir\WindowsUpdate.log") { throw 'Windows files must not be blockable' }
  $h = ' 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, , , {0}, , 1, 0, 0,'
  $t = Read-Trace (New-Object IO.StringReader ("  DiskIo,  Write,$h 0, 0x1, 4096, 1, 9, 0xFFFF9B03CD4BF180, 0x2, 1, 5`n  DiskIo,  Write,$h 0, 0x1, 1000, 1, 9, 0xFFFF9B03CD4BF180, 0x2, 1, 5`n  DiskIo,   Read,$h 0, 0x1, 7, 1, 9, 0xFFFF9B03CD4BF180, 0x2, 1, 5`n  FileIo, FileRundown,$h 0xFFFF9B03CD4BF180, `"\Device\V3\a, b.log`""))
  if ($t.Count -ne 1 -or $t['\Device\V3\a, b.log'] -ne 5096) { throw 'trace parsing is wrong' }
  $o = '0xFFFF9B03CD4BF180'  # same id used by two files in turn
  $t = Read-Trace (New-Object IO.StringReader (@("  FileIo, FileCreate,$h $o, `"\old`"", "  DiskIo,  Write,$h 0, 0x1, 10, 1, 9, $o, 0x2, 1, 5", "  FileIo, FileDelete,$h $o, `"\old`"", "  FileIo, FileCreate,$h $o, `"\new`"", "  DiskIo,  Write,$h 0, 0x1, 700, 1, 9, $o, 0x2, 1, 5", "  FileIo, FileRundown,$h $o, `"\new`"") -join "`n"))
  if ($t['\old'] -ne 10 -or $t['\new'] -ne 700) { throw 'writes were credited to the wrong file' }
  Write-Host 'Self-test passed.' -ForegroundColor Green
  return
}

if ($CheckUpdate -or $Update) {
  try {
    $u = Get-Update; $n = $u.changed.Count
    $res = @{ available = ($n -gt 0 -and -not $u.dev); dev = $u.dev; message = $u.message; date = $u.date; version = $u.sha.Substring(0, 7); updated = $false }
    if ($Update -and $n) {
      if ($u.dev) { throw 'This is the folder the app is built in, so it is not replaced from GitHub.' }
      Install-Update $u; $res.updated = $true; $res.available = $false
    }
  } catch { if ($Json) { Out-Json @{ error = $_.Exception.Message }; return }; throw }
  if ($Json) { Out-Json $res } elseif ($res.updated) { Write-Host "Updated to $($res.version): $($res.message)" -ForegroundColor Green } elseif ($res.available) { Write-Host "New version $($res.version): $($res.message). Run with -Update to install it." } else { Write-Host 'You have the newest version.' }
  return
}

# ---------- SSD write check: read-only ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (($Writes -or $Block) -and -not $isAdmin) { $m = 'The SSD check needs administrator rights.'; if ($Json) { Out-Json @{ error = $m }; return }; throw $m }
$SsdLast = Join-Path $SsdRoot 'last-check.json'
if ($Writes) {
  $Seconds = [Math]::Min(600, [Math]::Max(5, $Seconds))
  if (-not $Json) { Write-Host "Recording real disk writes for $Seconds s..." }
  $files = Measure-Writes $Seconds
  $day = { param($b) [math]::Round($b * 86400 / $Seconds / 1GB, 1) }
  $total = ($files.Values | Measure-Object -Sum).Sum
  $top = @($files.Keys | % { $w = Get-Writer $_; [pscustomobject]@{ path = $_; bytes = $files[$_]; app = $w.app; co = $w.co; kind = $w.kind } } | Group-Object app | % {
    $g = @($_.Group | Sort bytes -Desc); $sum = ($g | Measure-Object bytes -Sum).Sum; $gb = & $day $sum
    $cand = $g | ? { $gb -ge 1 -and $_.bytes -ge $sum * 0.2 -and (Test-Blockable $_.path) } | Select -First 1  # only a log that causes a real share of the app's writes
    $bug = $KnownBugs | ? { $re = $_[0]; $g | ? { $_.path -match $re } } | Select -First 1
    [pscustomobject]@{ app = $_.Name; co = $g[0].co; kind = $g[0].kind; mb = [math]::Round($sum / 1MB, 2); gbDay = $gb
      level = $(if ($gb -ge 20) { 'HIGH' } elseif ($gb -ge 5) { 'WATCH' } else { 'OK' }); file = $g[0].path; note = $(if ($bug) { $bug[1] })
      blockId = $(if ($cand) { Get-BlockId $cand.path }); blockPath = $(if ($cand) { $cand.path }); blocked = $(if ($cand) { Test-Lock $cand.path } else { $false }) }
  } | Sort mb -Desc)
  [void](New-Item $SsdRoot -ItemType Directory -Force)
  ConvertTo-Json -InputObject @($top | ? blockId | % { @{ id = $_.blockId; path = $_.blockPath; app = $_.app } }) | Set-Content $SsdLast -Encoding UTF8
  $facts = @()
  $nvv = (Get-CimInstance Win32_VideoController | ? Name -match 'NVIDIA' | Select -First 1).DriverVersion -replace '\D'
  if ($nvv.Length -ge 5) {
    $nvn = [int]$nvv.Substring($nvv.Length - 5); $v = '{0}.{1:00}' -f [math]::Floor($nvn / 100), ($nvn % 100)
    $facts += if ($nvn -ge 62114 -and $nvn -lt 62140) { "NVIDIA driver $v is in the range with the SSD write bug. Update to 621.40 or newer, then check again." }
              elseif ($nvn -ge 62140) { "NVIDIA driver $v includes NVIDIA's fix, but some users still report writes. Trust the numbers below." }
              else { "NVIDIA driver $v is older than the versions reported with the SSD write bug (621.14 and 621.24)." }
  }
  $drv = @(Get-PhysicalDisk | % { $r = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    @{ name = $_.FriendlyName; type = "$($_.MediaType)"; health = "$($_.HealthStatus)"; wear = $r.Wear; temp = $r.Temperature } })
  if ($Json) { Out-Json @{ seconds = $Seconds; mbps = [math]::Round($total / $Seconds / 1MB, 2); gbPerDay = & $day $total; drives = $drv; facts = $facts; top = @($top | Select -First 12) }; return }
  Write-Host ("`n{0:N1} MB reached your drives = about {1} GB/day if it went on all day" -f ($total / 1MB), (& $day $total)) -ForegroundColor Cyan
  $top | Select -First 15 | Format-Table level, app, co, mb, gbDay, blockId, file -AutoSize | Out-String -Width 220 | Write-Host
  $facts + @($top | ? note | % { "$($_.app): $($_.note)" }) | % { Write-Host " - $_" }
  $drv | % { Write-Host "$($_.name): $($_.health), $($_.wear)% worn, $($_.temp) C" }
  return
}
if ($Block) {  # only files the last check found, and the rules are checked again here
  $known = @(if (Test-Path $SsdLast) { Read-Backup $SsdLast }); $entries = @()
  $res = foreach ($id in $Block) {
    $f = $known | ? { $_.id -eq $id } | Select -First 1
    if (-not $f -or (Get-BlockId $f.path) -ne $id -or -not (Test-Blockable $f.path)) { @{ id = $id; ok = $false; error = 'Not a log file that can be blocked safely. Run the SSD check again.' }; continue }
    $c = @{ T = 'Lock'; Path = $f.path; App = $f.app }
    $entries += @{ Id = $id; Change = $c; State = (Get-State $c) }
    @{ id = $id; ok = $true; path = $f.path }
  }
  if ($entries) {
    $dir = Join-Path $SsdRoot (Get-Stamp); [void](New-Item $dir -ItemType Directory -Force)
    ConvertTo-Json -InputObject $entries -Depth 6 | Set-Content "$dir\state.json" -Encoding UTF8  # backup first
    foreach ($e in $entries) { try { Set-Change $e.Change } catch { $x = $res | ? { $_.id -eq $e.Id }; $x.ok = $false; $x.error = $_.Exception.Message } }
  }
  if ($Json) { Out-Json @{ results = @($res) } } else { $res | % { Write-Host "$($_.id): $(if ($_.ok) { "blocked $($_.path)" } else { $_.error })" } }
  return
}

# ---------- before/after ----------
function Get-BootTimes {  # Windows' own boot timing; the log is admin-only, so non-admin gets none
  try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100 } -MaxEvents 30 -ErrorAction Stop | % {
      $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | % { $d[$_.Name] = $_.'#text' }
      @{ at = $_.TimeCreated; desktop = [math]::Round([int]$d.MainPathBootTime / 1000, 1); total = [math]::Round([int]$d.BootTime / 1000, 1) } }
  } catch { @() }
}
function Get-Snapshot([int]$sec, $t) {
  $c = (Get-Counter '\PhysicalDisk(_Total)\Disk Write Bytes/sec', '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples $sec).CounterSamples
  $os = Get-CimInstance Win32_OperatingSystem
  @{ at = (Get-Date).ToString('s'); seconds = $sec
     diskMBps = [math]::Round(($c | ? Path -like '*disk write bytes/sec' | Measure-Object CookedValue -Average).Average / 1MB, 2)
     cpuPct = [math]::Round(($c | ? Path -like '*% processor time' | Measure-Object CookedValue -Average).Average, 1)
     ramGB = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2)
     processes = @(Get-Process).Count; services = @(Get-Service | ? Status -eq Running).Count
     startupOn = @($t | ? { $_.Cat -eq 'Startup' -and $_.Status -ne 'Done' }).Count
     bloatApps = @($t | ? { $_.Cat -eq 'Apps' -and $_.Status -ne 'Done' }).Count }
}
function Get-Median($xs) { $v = @($xs | Sort); if ($v.Count) { $v[[int][math]::Floor(($v.Count - 1) / 2)] } }

if ($Compare) {
  $sec = if ($PSBoundParameters.ContainsKey('Seconds')) { $Seconds } else { 15 }
  $dir = if ($BackupPath) { $BackupPath } else { (Get-LastBackup).FullName }
  if (-not $dir -or -not (Test-Path "$dir\state.json")) { $m = 'No apply to compare yet: run -Apply first.'; if ($Json) { Out-Json @{ error = $m }; return }; throw $m }
  $applied = [datetime]::ParseExact((Split-Path $dir -Leaf), 'yyyy-MM-dd_HHmmss', $null)
  $entries = Read-Backup "$dir\state.json"
  $t = @(Get-Tweaks); $what = @{}; $st = @{}; $t | % { $what[$_.Id] = $_.What; $st[$_.Id] = $_.Status }
  $changed = @($entries | Group-Object Id | % { $e = $_.Group[0]
    @{ id = $_.Name; done = $(-not $st[$_.Name] -or $st[$_.Name] -eq 'Done'); what = $(if ($what[$_.Name]) { $what[$_.Name] } elseif ($e.Change.T -eq 'Appx') { "Removed $($e.Change.Name)" } else { $_.Name }) } })
  if (-not $Json) { Write-Host "Measuring now for $sec s (close heavy apps for a fair compare)..." }
  $after = Get-Snapshot $sec $t
  $after | ConvertTo-Json | Set-Content "$dir\after.json" -Encoding UTF8
  $before = if (Test-Path "$dir\before.json") { Get-Content "$dir\before.json" -Raw | ConvertFrom-Json }
  if (-not $before) {  # first runs had no before-snapshot: rebuild what the backup proves, leave the rest unknown
    $before = @{ at = $null; startupOn = $after.startupOn + @($changed | ? { $_.id -like 'start-*' }).Count
                 bloatApps = $after.bloatApps + @($changed | ? { $_.id -like 'app-*' }).Count }
  }
  $boots = @(Get-BootTimes); $bb = @($boots | ? { $_.at -lt $applied }); $ba = @($boots | ? { $_.at -gt $applied })
  $rows = @(
    ,@('Boot to desktop', 's', (Get-Median ($bb | % { $_.desktop })), (Get-Median ($ba | % { $_.desktop })))
    ,@('Boot until fully ready', 's', (Get-Median ($bb | % { $_.total })), (Get-Median ($ba | % { $_.total })))
    ,@('Startup apps on', '', $before.startupOn, $after.startupOn)
    ,@('Removable apps installed', '', $before.bloatApps, $after.bloatApps)
    ,@('Disk writes', 'MB/s', $before.diskMBps, $after.diskMBps)
    ,@('CPU use', '%', $before.cpuPct, $after.cpuPct)
    ,@('RAM in use', 'GB', $before.ramGB, $after.ramGB)
    ,@('Running processes', '', $before.processes, $after.processes)
    ,@('Running services', '', $before.services, $after.services)
  ) | % {
    # PS 5.1 serializes an empty pipeline result as {}, so every missing value is set to a real $null
    $b = $_[2]; $a = $_[3]; if ($null -eq $b) { $b = $null }; if ($null -eq $a) { $a = $null }; $pct = $null; $delta = $null
    if ($null -ne $b -and $null -ne $a) { $delta = [math]::Round($a - $b, 2); if ($b -ne 0) { $pct = [math]::Round(($b - $a) / $b * 100, 1) } }  # + = better (all lower-is-better)
    @{ name = $_[0]; unit = $_[1]; before = $b; after = $a; delta = $delta; improvedPct = $pct }
  }
  $res = @{ applied = $applied.ToString('s'); beforeAt = $before.at; afterAt = $after.at; seconds = $sec; changed = $changed; rows = $rows
            bootsBefore = $bb.Count; bootsAfter = $ba.Count; admin = $isAdmin; lastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s') }
  if ($Json) { Out-Json $res; return }
  Write-Host "`nApplied $($res.applied)  |  before measured $(if ($res.beforeAt) { $res.beforeAt } else { 'not recorded (first run)' })  |  after measured $($res.afterAt)" -ForegroundColor Cyan
  $rows | % { [pscustomobject]@{ Metric = $_.name; Before = $(if ($null -ne $_.before) { "$($_.before) $($_.unit)" } else { '-' }); After = $(if ($null -ne $_.after) { "$($_.after) $($_.unit)" } else { '-' })
              'Better by' = $(if ($null -ne $_.improvedPct) { "$($_.improvedPct)%" } else { '-' }) } } | Format-Table -AutoSize | Out-String | Write-Host
  if (-not $ba.Count) { Write-Host 'Boot time after: restart the PC once, then compare again.' -ForegroundColor Yellow }
  if (-not $isAdmin) { Write-Host 'Boot times need an admin PowerShell (Windows keeps that log admin-only).' -ForegroundColor Yellow }
  Write-Host "Changed ($($changed.Count)):"; $changed | % { Write-Host ("  {0}  {1}" -f $(if ($_.done) { "ok      " } else { "NOT SET " }), $_.what) }
  return
}

# ---------- elevate for Apply / Restore (keeps the same user so HKCU and app changes hit you, not another account) ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (($Apply -and -not $DryRun) -or $Restore -or $Undo) {
  if ($Json -and -not $isAdmin) { Out-Json @{ error = 'Debloator 2000 needs administrator rights for this.' }; return }
  if ($Caller -and $Caller -ne $env:USERNAME) { throw "Elevated as '$env:USERNAME' but started by '$Caller'. Run Debloator 2000 from an administrator account so changes apply to the right user." }
  if (-not $isAdmin) {
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"", '-Caller', "`"$env:USERNAME`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
      if ($kv.Value -is [switch]) { if ($kv.Value) { $a += "-$($kv.Key)" } } else { $a += "-$($kv.Key)", "`"$(@($kv.Value) -join ',')`"" }
    }
    Write-Host 'Asking for administrator rights...'; Start-Process powershell -Verb RunAs -ArgumentList $a; return
  }
}

# ---------- undo single changes ----------
if ($Undo) {
  $map = Get-Applied
  $res = foreach ($id in $Undo) {
    if (-not $map[$id]) { @{ id = $id; ok = $false; error = 'No Debloator 2000 backup holds this change (it was already off before Debloator 2000).' }; continue }
    $es = @($map[$id].entries); [array]::Reverse($es)
    try { $es | % { Undo-Change $_.Change $_.State }; Write-Host "  undone  $id"; @{ id = $id; ok = $true } }
    catch { Write-Warning "  $id`: $($_.Exception.Message)"; @{ id = $id; ok = $false; error = $_.Exception.Message } }
  }
  $good = @($res | ? { $_.ok } | % { $_.id }); if ($good) { Set-Undone $good }
  if ($Json) { Out-Json @{ results = @($res) }; return }
  Write-Host 'Done. Restart the PC (or sign out) so these take effect.' -ForegroundColor Green
  return
}

# ---------- restore ----------
if ($Restore) {
  $dir = if ($BackupPath) { $BackupPath } else { (Get-LastBackup).FullName }
  if (-not $dir -or -not (Test-Path "$dir\state.json")) { if ($Json) { Out-Json @{ error = "No backup found in $BackupRoot" }; return }; throw "No backup found in $BackupRoot" }
  $entries = Read-Backup "$dir\state.json"; [array]::Reverse($entries)
  Write-Host "Restoring from $dir ..."
  $res = foreach ($e in $entries) {
    try { Undo-Change $e.Change $e.State; Write-Host "  restored  $($e.Id)"; @{ id = $e.Id; ok = $true } }
    catch { Write-Warning "  $($e.Id): $($_.Exception.Message)"; @{ id = $e.Id; ok = $false; error = $_.Exception.Message } }
  }
  if (-not @($res | ? { -not $_.ok -and $_.id -notlike 'app-*' }).Count) { Get-Stamp | Set-Content "$dir\restored.txt" }  # apps only the Store can bring back do not keep it open
  if ($Json) { Out-Json @{ backup = $dir; results = @($res) }; return }
  Write-Host 'Done. Restart the PC so every setting takes effect.' -ForegroundColor Green
  return
}

# ---------- scan ----------
function Get-TurnedOff($tweaks) {  # everything that is off now: Debloator 2000's changes (undoable) and ones already off before Debloator 2000
  $map = Get-Applied; $byId = @{}; $tweaks | % { $byId[$_.Id] = $_ }
  foreach ($id in $map.Keys) {
    if ($id -like 'ssd-*') { $c = $map[$id].entries[0].Change; if (Test-Lock $c.Path) { @{ id = $id; cat = 'SSD'; undo = $true; at = $map[$id].at; app = $c.App; co = (Get-Writer $c.Path).co; what = "Writes blocked: $($c.Path)"; status = 'Done' } }; continue }
    $t = $byId[$id]; $c = $map[$id].entries[0].Change
    $cat = if ($t) { $t.Cat } else { switch -Regex ($id) { '^app-' { 'Apps' } '^start-' { 'Startup' } '^nv-' { 'NVIDIA' } default { 'Microsoft' } } }
    $who = if ($t) { @($t.App, $t.Co) } elseif ($c.T -eq 'Appx') { @($(if ($AppNames[$c.Name]) { $AppNames[$c.Name] } else { $c.Name }), 'Microsoft Corporation') } elseif ($id -like 'start-*') { Get-StartupWho $c.Name '' } elseif ($id -like 'nv-*') { @('NVIDIA drivers / NVIDIA App', 'NVIDIA Corporation') } else { @('Windows', 'Microsoft Corporation') }
    @{ id = $id; cat = $cat; undo = $true; at = $map[$id].at; app = $who[0]; co = $who[1]
       what = $(if ($t) { $t.What } elseif ($c.T -eq 'Appx') { "Remove $($c.Name)" } elseif ($id -like 'start-*') { "Don't start '$($c.Name)' at sign-in" } else { $id })
       status = $(if ($t) { $t.Status } else { 'Done' }) }  # an app missing from the scan is still removed
  }
  $tweaks | ? { $_.Status -eq 'Done' -and -not $map[$_.Id] } | % { @{ id = $_.Id; cat = $_.Cat; undo = $false; at = $null; what = $_.What; app = $_.App; co = $_.Co; status = 'Done' } }
}

$tweaks = @(Get-Tweaks)
if ($TurnedOff) { if ($Json) { Out-Json @{ turnedOff = @(Get-TurnedOff $tweaks) } } else { Get-TurnedOff $tweaks | % { [pscustomobject]$_ } | Format-Table cat, id, what, status, at -AutoSize | Out-String -Width 200 | Write-Host }; return }
if ($Json -and -not $Apply) {
  $last = Get-LastBackup
  Out-Json @{
    admin = $isAdmin; notes = @(Get-Notes)
    gpu = (Get-CimInstance Win32_VideoController | Sort { $_.Name -notmatch 'NVIDIA|GeForce|AMD|Radeon|Intel' } | Select -First 1).Name;  # real graphics card before virtual displays
    os = (Get-CimInstance Win32_OperatingSystem).Caption
    drives = @(Get-PhysicalDisk | % { @{ name = $_.FriendlyName; type = "$($_.MediaType)"; health = "$($_.HealthStatus)" } })
    lastBackup = $(if ($last) { @{ name = $last.Name; path = $last.FullName; changes = @(Read-Backup "$($last.FullName)\state.json").Count } })
    tweaks = @($tweaks | % { @{ id = $_.Id; cat = $_.Cat; rec = [bool]$_.Rec; what = $_.What; app = $_.App; co = $_.Co; risk = $_.Risk; status = $_.Status; advice = (Get-Advice $_) } })
    turnedOff = @(Get-TurnedOff $tweaks)
  }
  return
}
if (-not $Json) { $tweaks | Sort Cat, Id | Format-Table @{ n = 'Id'; e = { $_.Id } }, Status, @{ n = 'Rec'; e = { if ($_.Rec) { 'yes' } else { '-' } } }, What, Risk -Wrap -AutoSize | Out-String -Width 220 | Write-Host
Show-Notes }
if (-not $Apply) { Write-Host "`nNothing changed. Run with -Apply -DryRun to preview, -Apply to fix (Rec = in the default set)." -ForegroundColor Yellow; return }

# ---------- choose ----------
$known = $tweaks.Id
foreach ($id in $Skip + $Include) { if ($known -notcontains $id) { Write-Warning "Unknown id '$id' (see the Id column)." } }
$todo = $tweaks | ? Status -ne 'Done'
$sel = if ($Only) { $todo | ? { $Only -contains $_.Id } } elseif ($Pick) {
  $todo | Select Id, Cat, Rec, What, Risk | Out-GridView -Title 'Debloator 2000: select tweaks to apply (Ctrl+click for several), then OK' -PassThru | % { $p = $_.Id; $todo | ? Id -eq $p }
} else { $todo | ? { ($_.Rec -or $Include -contains $_.Id) -and $Skip -notcontains $_.Id } }
$sel = @($sel)
if (-not $sel.Count) { if ($Json) { Out-Json @{ results = @(); note = 'Nothing to apply.' } } else { Write-Host 'Nothing to apply.' }; return }
Write-Host "`nWill apply:" -ForegroundColor Cyan; $sel | % { Write-Host "  $($_.Id)  $($_.What)" }
if ($DryRun) { Write-Host "`nDry run: nothing changed." -ForegroundColor Yellow; return }

# ---------- back up, then apply ----------
$dir = Join-Path $BackupRoot (Get-Stamp); New-Item $dir -ItemType Directory -Force | Out-Null
$rp = $true
try { Checkpoint-Computer -Description 'Debloator 2000 before changes' -RestorePointType MODIFY_SETTINGS; Write-Host 'System restore point created.' }
catch { $rp = $false; Write-Warning "No restore point ($($_.Exception.Message)). Debloator 2000's own backup still covers every change." }
$backup = @(foreach ($t in $sel) { foreach ($c in $t.Changes) { @{ Id = $t.Id; Change = $c; State = Get-State $c } } })
$backup | ConvertTo-Json -Depth 6 | Set-Content "$dir\state.json" -Encoding UTF8  # written before any change, so a crash mid-way is still undoable
Write-Host "Backup saved: $dir"
try { if (-not $Json) { Write-Host 'Measuring the before-state for 15 s (for -Compare later)...' }; Get-Snapshot 15 $tweaks | ConvertTo-Json | Set-Content "$dir\before.json" -Encoding UTF8 }
catch { Write-Warning "No before-snapshot ($($_.Exception.Message)); -Compare will show fewer numbers." }

$res = foreach ($t in $sel) {
  try { $t.Changes | % { Set-Change $_ }; Write-Host "  ok      $($t.Id)" -ForegroundColor Green; @{ id = $t.Id; ok = $true } }
  catch { Write-Warning "  failed  $($t.Id): $($_.Exception.Message)"; @{ id = $t.Id; ok = $false; error = $_.Exception.Message } }
}
if ($Json) { Out-Json @{ backup = $dir; restorePoint = $rp; results = @($res) }; return }
Write-Host "`nDone. Restart the PC. To undo everything: .\PcFix.ps1 -Restore" -ForegroundColor Green
