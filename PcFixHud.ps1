<#
.SYNOPSIS
  Debloator 2000: opens the Debloator 2000 dashboard in an app window and keeps a Debloator 2000 icon in the tray. Asks for admin once.
  Closing the window leaves Debloator 2000 in the tray; click the icon to reopen, right-click > Quit to stop.
  Everything stays on this PC: a server on 127.0.0.1 with a one-time secret, closed when you quit.
.EXAMPLE
  .\PcFixHud.ps1
  .\PcFixHud.ps1 -NoBrowser    # print the URL instead of opening a window (testing)
#>
param([switch]$NoBrowser, [switch]$NoElevate, [string]$Caller)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$pcfix = Join-Path $here 'PcFix.ps1'
$guard = Join-Path $env:USERPROFILE '.claude\hooks\repo-guard.ps1'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
  Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Caller', "`"$env:USERNAME`""
  return
}
# a different admin account would change ITS settings and apps, not yours
if ($Caller -and $Caller -ne $env:USERNAME) {
  Add-Type -AssemblyName PresentationFramework
  [void][Windows.MessageBox]::Show("Admin rights came from '$env:USERNAME', but you are '$Caller'. Start Debloator 2000 from an administrator account so changes apply to you.", 'Debloator 2000')
  return
}

# one Debloator 2000 at a time: a new launch asks the running one to quit, so you always get the newest version
$quitEvt = $null
if (-not $NoElevate) {  # test copies never touch your real Debloator 2000
  $quitEvt = [Threading.EventWaitHandle]::new($false, 'AutoReset', 'Local\PcFixHud.Quit')
  $running = [Threading.Mutex]::new($false, 'Local\PcFixHud.Running')
  $mine = try { $running.WaitOne(0) } catch [Threading.AbandonedMutexException] { $true }
  if (-not $mine) {
    [void]$quitEvt.Set()
    $mine = try { $running.WaitOne(15000) } catch [Threading.AbandonedMutexException] { $true }
    if (-not $mine) { Add-Type -AssemblyName PresentationFramework; [void][Windows.MessageBox]::Show('An older Debloator 2000 is still running and did not close. Right-click its tray icon > Quit Debloator 2000, then open Debloator 2000 again.', 'Debloator 2000'); return }
  }
}

# free loopback port + one-time secret; Host check blocks DNS-rebinding, the header blocks other sites' requests
# same port every launch, so the window keeps your saved switch choices; a random one only if it is taken
# (a plain port probe misses ports another HttpListener holds, so try the real listener and fall back)
$port = 47821
try { $http = [Net.HttpListener]::new(); $http.Prefixes.Add("http://127.0.0.1:$port/"); $http.Start() }
catch {
  $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
  $http = [Net.HttpListener]::new(); $http.Prefixes.Add("http://127.0.0.1:$port/"); $http.Start()
}
$token = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$hostOk = "127.0.0.1:$port"
$url = "http://127.0.0.1:$port/?t=$token"

$state = [hashtable]::Synchronized(@{ quit = $false })
$server = {
$ErrorActionPreference = 'Stop'
function Send($ctx, [int]$code, [string]$body, [string]$type = 'application/json') {
  $b = [Text.Encoding]::UTF8.GetBytes($body)
  $r = $ctx.Response; $r.KeepAlive = $false; $r.StatusCode = $code; $r.ContentType = "$type; charset=utf-8"
  $r.Headers['Cache-Control'] = 'no-store'; $r.Headers['X-Content-Type-Options'] = 'nosniff'
  $r.OutputStream.Write($b, 0, $b.Length); $r.Close()
}
function Err($msg) { ConvertTo-Json -InputObject @{ error = "$msg" } -Compress }

# run Debloator 2000 (or repo-guard) as a child and return its JSON line
function Run-Json([string]$file, [string[]]$argList) {
  $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $file @argList 2>&1 | % { "$_" }
  $line = $out | ? { $_ -like '@@JSON@@*' } | Select -Last 1
  if ($line) { return $line.Substring(8) }
  return (Err ("Debloator 2000 gave no result. " + (($out | Select -Last 3) -join ' ')))
}

while (-not $state.quit -and $http.IsListening) {
  try { $ctx = $http.GetContext() } catch { break }  # Stop() from the tray ends the wait
  try {
    $req = $ctx.Request
    if ($req.Headers['Host'] -ne $hostOk) { Send $ctx 403 (Err 'bad host'); continue }
    $path = $req.Url.AbsolutePath

    if ($path -eq '/' -and $req.HttpMethod -eq 'GET') {
      if ($req.QueryString['t'] -ne $token) { Send $ctx 403 'Open the HUD from PcFixHud.ps1.' 'text/plain'; continue }
      $html = [IO.File]::ReadAllText((Join-Path $here 'hud.html')).Replace('__TOKEN__', $token)
      Send $ctx 200 $html 'text/html'; continue
    }
    if ($req.Headers['X-PcFix-Token'] -ne $token -or $req.HttpMethod -ne 'POST') { Send $ctx 403 (Err 'forbidden'); continue }
    $body = (New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)).ReadToEnd()
    $in = if ($body) { $body | ConvertFrom-Json } else { $null }

    switch ($path) {
      '/api/scan' { Send $ctx 200 (Run-Json $pcfix @('-Json')) }
      '/api/apply' {
        $ids = @($in.ids | ? { "$_" -match '^[a-z0-9-]{1,64}$' })  # only plain tweak ids reach the command line
        if (-not $ids.Count) { Send $ctx 400 (Err 'nothing selected'); break }
        Send $ctx 200 (Run-Json $pcfix @('-Json', '-Apply', '-Only', ($ids -join ',')))
      }
      '/api/undo' {
        $ids = @($in.ids | ? { "$_" -match '^[a-z0-9-]{1,64}$' })
        if (-not $ids.Count) { Send $ctx 400 (Err 'nothing selected'); break }
        Send $ctx 200 (Run-Json $pcfix @('-Json', '-Undo', ($ids -join ',')))
      }
      '/api/block' {
        $ids = @($in.ids | ? { "$_" -match '^ssd-[a-f0-9]{8}$' })
        if (-not $ids.Count) { Send $ctx 400 (Err 'nothing selected'); break }
        Send $ctx 200 (Run-Json $pcfix @('-Json', '-Block', ($ids -join ',')))
      }
      '/api/turnedoff' { Send $ctx 200 (Run-Json $pcfix @('-Json', '-TurnedOff')) }
      '/api/compare' { Send $ctx 200 (Run-Json $pcfix @('-Json', '-Compare')) }
      '/api/restore' { Send $ctx 200 (Run-Json $pcfix @('-Json', '-Restore')) }
      '/api/writes' {
        $sec = [Math]::Min(120, [Math]::Max(10, [int]$in.seconds))
        Send $ctx 200 (Run-Json $pcfix @('-Json', '-Writes', '-Seconds', "$sec"))
      }
      '/api/repo' {
        $dir = "$($in.dir)"
        if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { Send $ctx 400 (Err 'folder not found'); break }
        if (-not (Test-Path $guard)) { Send $ctx 400 (Err 'repo-guard.ps1 not found'); break }
        $raw = (& powershell -NoProfile -ExecutionPolicy Bypass -File $guard -Dir $dir 2>$null) -join ''
        $findings = if ($raw) { @((($raw | ConvertFrom-Json).hookSpecificOutput.additionalContext -split "`n") | ? { $_ -like '- *' } | % { $_.Substring(2) }) } else { @() }
        Send $ctx 200 (ConvertTo-Json -InputObject @{ dir = $dir; findings = @($findings) } -Compress)  # @(): an if-assignment unrolls a 1-item array
      }
      '/api/checkupdate' { Send $ctx 200 (Run-Json $pcfix @('-Json', '-CheckUpdate')) }
      '/api/update' {
        $out = Run-Json $pcfix @('-Json', '-Update'); Send $ctx 200 $out
        if (($out | ConvertFrom-Json).updated) { Start-Process powershell -WindowStyle Hidden -ArgumentList $relaunch; $state.quit = $true }  # already admin, so no second prompt
      }
      '/api/quit' { Send $ctx 200 '{"ok":true}'; $state.quit = $true }
      default { Send $ctx 404 (Err 'not found') }
    }
  } catch {
    try { Send $ctx 500 (Err $_.Exception.Message) } catch { }
  }
}
}
$relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"") + $(if ($NoElevate) { '-NoElevate', '-NoBrowser' } else { '-Caller', "`"$env:USERNAME`"" })
$rs = [runspacefactory]::CreateRunspace(); $rs.Open()
foreach ($v in 'http', 'hostOk', 'token', 'here', 'pcfix', 'guard', 'state', 'relaunch') { $rs.SessionStateProxy.SetVariable($v, (Get-Variable $v -ValueOnly)) }
$ps = [powershell]::Create().AddScript($server.ToString()); $ps.Runspace = $rs; [void]$ps.BeginInvoke()

function Open-Hud {
  $edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | ? { Test-Path $_ } | Select -First 1
  if ($edge) { Start-Process $edge "--app=$url --window-size=1440,1000" } else { Start-Process $url }
}

# ---------- tray icon: Debloator 2000 lives here while it runs in the background ----------
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$tray = New-Object Windows.Forms.NotifyIcon
$tray.Icon = New-Object Drawing.Icon (Join-Path $here 'pcfix.ico'), ([Windows.Forms.SystemInformation]::SmallIconSize)
$tray.Text = 'Debloator 2000'
$menu = New-Object Windows.Forms.ContextMenuStrip
$mOpen = $menu.Items.Add('Open Debloator 2000'); $mOpen.Font = New-Object Drawing.Font($mOpen.Font, [Drawing.FontStyle]::Bold)
$mOpen.add_Click({ Open-Hud })
[void]$menu.Items.Add('-')
$mQuit = $menu.Items.Add('Quit Debloator 2000'); $mQuit.add_Click({ $state.quit = $true })
$tray.ContextMenuStrip = $menu
$tray.add_MouseClick({ param($s, $e) if ($e.Button -eq [Windows.Forms.MouseButtons]::Left) { Open-Hud } })
$tray.Visible = $true
$timer = New-Object Windows.Forms.Timer; $timer.Interval = 400
$timer.add_Tick({  # quit from the tray or from the HUD's Quit button
  if ($quitEvt -and $quitEvt.WaitOne(0)) { $state.quit = $true }  # a newer Debloator 2000 was opened
  if (-not $state.quit) { return }
  $timer.Stop(); $tray.Visible = $false; $tray.Dispose(); try { $http.Stop() } catch { }
  [Windows.Forms.Application]::ExitThread()
})
$timer.Start()

# SSD watch: the disk counter averages everything written since the last look, so this costs nothing and writes nothing
$disk = try { New-Object Diagnostics.PerformanceCounter 'PhysicalDisk', 'Disk Write Bytes/sec', '_Total'; } catch { $null }
if ($disk) {
  [void]$disk.NextValue(); $script:hot = 0
  $watch = New-Object Windows.Forms.Timer; $watch.Interval = 600000  # 10 min
  $watch.add_Tick({
    try { $gb = $disk.NextValue() * 86400 / 1GB } catch { return }
    if ($gb -lt 100) { $script:hot = 0; return }
    $script:hot++
    if ($script:hot -eq 3) {  # 30 min in a row; once per episode
      $tray.ShowBalloonTip(15000, 'Something keeps writing to your SSD', ("About {0:N0} GB a day for 30 minutes. If you are not downloading or recording, open Debloator 2000 and press Check SSD writes." -f $gb), [Windows.Forms.ToolTipIcon]::Warning)
    }
  })
  $watch.Start()
}

if ($NoBrowser) { Write-Output "HUD_URL=$url" }
else {
  Open-Hud
  $tray.ShowBalloonTip(4000, 'Debloator 2000 is running', 'Close the window anytime. Debloator 2000 stays in the tray: click its icon to reopen, right-click > Quit to stop.', [Windows.Forms.ToolTipIcon]::None)
}
[Windows.Forms.Application]::Run()
$ps.Dispose(); $rs.Close()
