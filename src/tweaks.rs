//! What can be changed, and how to read, apply and undo each change.
use crate::sys::{self, Res};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

// The JSON shape is shared with the PowerShell version, so its backups can still be undone.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "T", rename_all_fields = "PascalCase")]
pub enum Change {
    Reg { path: String, name: String, value: Value, r#type: String },
    Svc { name: String, start: String },
    Task { name: String },
    Appx { name: String },
    Lock { path: String, #[serde(default)] app: String },
}
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default, rename_all = "PascalCase")]
pub struct State {
    #[serde(skip_serializing_if = "Option::is_none")] pub exists: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")] pub value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")] pub r#type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub start: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")] pub delayed: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")] pub tasks: Option<Vec<TaskState>>,
    #[serde(skip_serializing_if = "Option::is_none")] pub location: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")] pub locked: Option<bool>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct TaskState { pub path: String, pub name: String, pub disabled: bool }

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Verdict { Safe, Call, Keep }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status { ToDo, Partial, Done }
#[derive(Clone, Debug)]
pub struct Tweak {
    pub id: String, pub cat: &'static str, pub rec: bool, pub what: String, pub risk: String, pub app: String, pub co: String,
    pub changes: Vec<Change>, pub status: Status, pub verdict: Verdict, pub why: &'static str,
}

/// The slow facts, read in one PowerShell call instead of one per app.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Info { pub apps: HashMap<String, Option<String>>, pub tasks: Vec<TaskState>, pub gpu: String, pub nv: String, pub os: String }
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Drive { pub name: String, pub health: String, pub wear: Option<f64>, pub temp: Option<f64> }

const NV_TASK: &str = "NvDriverUpdateCheckDaily*";
pub fn ask<T: serde::de::DeserializeOwned>(script: &str, vars: &[(&str, &str)]) -> Res<T> { serde_json::from_str(&sys::ps(script, vars)?).map_err(|e| format!("Windows gave an unexpected answer about this PC: {e}")) }
pub fn read_info() -> Res<Info> {
    let tasks = std::thread::spawn(|| ask::<Vec<TaskState>>(r#"$t = @(Get-ScheduledTask -TaskName $env:T -ErrorAction SilentlyContinue | % { @{ Path = $_.TaskPath; Name = $_.TaskName; Disabled = ("$($_.State)" -eq 'Disabled') } }); ConvertTo-Json -Compress -InputObject $t"#, &[("T", NV_TASK)]));
    let mut info: Info = ask(r#"
      $a = @{}; Get-AppxPackage | % { $a[$_.Name] = "$($_.InstallLocation)" }
      $g = @(Get-CimInstance Win32_VideoController | Sort { $_.Name -notmatch 'NVIDIA|GeForce|AMD|Radeon|Intel' })
      $n = $g | ? Name -match 'NVIDIA' | Select -First 1
      ConvertTo-Json -Compress -Depth 4 @{ apps = $a; gpu = "$($g[0].Name)"; nv = "$($n.DriverVersion)"; os = "$((Get-CimInstance Win32_OperatingSystem).Caption)" }"#, &[])?;
    info.tasks = tasks.join().map_err(|_| "Could not read the scheduled tasks.")??;
    Ok(info)
}
/// Windows can take 10 seconds for this, so nothing else waits for it.
pub fn read_drives() -> Res<Vec<Drive>> {
    ask(r#"$d = @(Get-PhysicalDisk | % { $r = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; @{ name = "$($_.FriendlyName)"; health = "$($_.HealthStatus)"; wear = $r.Wear; temp = $r.Temperature } }); ConvertTo-Json -Compress -InputObject $d"#, &[])
}

impl Change {
    pub fn state(&self, info: &Info) -> Res<State> {
        Ok(match self {
            Change::Reg { path, name, .. } => match sys::reg_read(path, name)? {
                Some((t, v)) => State { exists: Some(true), value: Some(v), r#type: Some(t), ..Default::default() },
                None => State { exists: Some(false), ..Default::default() },
            },
            Change::Svc { name, .. } => {
                let p = service(name);
                match sys::reg_read(&p, "Start")? {
                    Some((_, v)) => State { exists: Some(true), start: v.as_u64().map(|x| x as u32), delayed: sys::reg_read(&p, "DelayedAutostart")?.map(|x| x.1), ..Default::default() },
                    None => State { exists: Some(false), ..Default::default() },
                }
            }
            Change::Task { .. } => State { tasks: Some(info.tasks.clone()), ..Default::default() }, // NV_TASK is the only task change, and read_info reads exactly it
            Change::Appx { name } => State { exists: Some(info.apps.contains_key(name)), location: info.apps.get(name).cloned().flatten().map(Value::from), ..Default::default() },
            Change::Lock { path, .. } => State { locked: Some(sys::is_locked(path)), ..Default::default() },
        })
    }
    pub fn done(&self, s: &State) -> bool {
        let exists = s.exists == Some(true);
        match self {
            // Startup on/off flag: only the first byte counts, as in Task Manager
            Change::Reg { value: Value::Array(a), .. } => exists && s.value.as_ref().and_then(|v| v.get(0)) == a.first(),
            Change::Reg { value: Value::Null, .. } => !exists,
            Change::Reg { value, .. } => exists && s.value.as_ref() == Some(value),
            Change::Svc { start, .. } => !exists || s.start == start_code(start),
            Change::Task { .. } => s.tasks.iter().flatten().all(|t| t.disabled),
            Change::Appx { .. } => !exists,
            Change::Lock { .. } => s.locked == Some(true),
        }
    }
    pub fn apply(&self) -> Res<()> {
        match self {
            Change::Reg { path, name, value: Value::Null, .. } => sys::reg_delete(path, name),
            Change::Reg { path, name, value, r#type } => sys::reg_write(path, name, r#type, value),
            Change::Svc { name, start } => {
                if sys::reg_open(&service(name)).is_none() { return Ok(()) }
                set_start(name, start_code(start).ok_or("bad service setting")?, false)?;
                if start == "Disabled" { let _ = sys::run("sc.exe", &["stop", name]); } // already stopped is fine
                Ok(())
            }
            Change::Task { name } => sys::ps("Get-ScheduledTask -TaskName $env:N -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null", &[("N", name)]).map(drop),
            Change::Appx { name } => sys::ps("Get-AppxPackage -Name $env:N | Remove-AppxPackage", &[("N", name)]).map(drop),
            Change::Lock { path, .. } => sys::lock(path),
        }
    }
    pub fn undo(&self, s: &State) -> Res<()> {
        match self {
            Change::Reg { path, name, .. } => match (s.exists, &s.r#type, &s.value) {
                (Some(true), Some(t), Some(v)) => sys::reg_write(path, name, t, v),
                (Some(false), ..) => sys::reg_delete(path, name),
                _ => Err("the backup entry is incomplete".into()),
            },
            Change::Svc { name, .. } => match (s.exists, s.start) {
                (Some(true), Some(n)) => {
                    set_start(name, n, s.delayed.as_ref().and_then(Value::as_i64) == Some(1))?;
                    match &s.delayed { // sc.exe resets this flag for anything but automatic start
                        Some(v) if v.is_i64() => sys::reg_write(&service(name), "DelayedAutostart", "DWord", v),
                        _ => sys::reg_delete(&service(name), "DelayedAutostart"),
                    }
                }
                _ => Ok(()),
            },
            Change::Task { .. } => s.tasks.iter().flatten().filter(|t| !t.disabled)
                .try_for_each(|t| sys::ps("Enable-ScheduledTask -TaskPath $env:P -TaskName $env:N | Out-Null", &[("P", &t.path), ("N", &t.name)]).map(drop)),
            Change::Appx { name } => {
                if s.exists != Some(true) { return Ok(()) }
                let loc = s.location.as_ref().and_then(Value::as_str).unwrap_or("");
                sys::ps(r#"if (-not (Get-AppxPackage -Name $env:N)) {
                  $m = if ($env:L) { Join-Path $env:L 'AppxManifest.xml' }
                  if ($m -and (Test-Path -LiteralPath $m)) { Add-AppxPackage -Register $m -DisableDevelopmentMode } else { throw "Windows no longer has its files. Reinstall $env:N from the Microsoft Store." } }"#, &[("N", name), ("L", loc)]).map(drop)
            }
            Change::Lock { path, .. } => if s.locked == Some(true) || !std::path::Path::new(path).exists() { Ok(()) } else { sys::unlock(path) },
        }
    }
    fn name(&self) -> &str { match self { Change::Reg { name, .. } | Change::Svc { name, .. } | Change::Task { name } | Change::Appx { name } => name, Change::Lock { path, .. } => path } }
    /// two backup entries with the same key are about the same setting
    pub fn key(&self) -> String {
        let (kind, path) = match self { Change::Reg { path, .. } => ("reg", path.as_str()), Change::Svc { .. } => ("svc", ""), Change::Task { .. } => ("task", ""), Change::Appx { .. } => ("appx", ""), Change::Lock { .. } => ("lock", "") };
        format!("{kind}|{path}|{}", self.name()).to_lowercase()
    }
}
fn service(name: &str) -> String { format!("HKLM:\\SYSTEM\\CurrentControlSet\\Services\\{name}") }
fn start_code(s: &str) -> Option<u32> { match s { "Automatic" => Some(2), "Manual" => Some(3), "Disabled" => Some(4), _ => None } }
fn set_start(name: &str, code: u32, delayed: bool) -> Res<()> {
    let mode = match code { 2 if delayed => "delayed-auto", 2 => "auto", 3 => "demand", 4 => "disabled", _ => return Err(format!("cannot set start type {code}")) };
    sys::run("sc.exe", &["config", name, "start=", mode]).map(drop)
}

pub fn re(p: &str) -> Regex { RegexBuilder::new(p).case_insensitive(true).build().expect("built-in pattern") }

const APPS: &[(&str, bool, &str, &str)] = &[ // package, recommended, name, what you lose
    ("Microsoft.BingWeather", true, "MSN Weather", ""), ("Microsoft.BingNews", true, "Microsoft News", ""), ("Microsoft.GetHelp", true, "Get Help", ""),
    ("Microsoft.MicrosoftSolitaireCollection", true, "Microsoft Solitaire Collection", ""), ("Clipchamp.Clipchamp", true, "Clipchamp video editor", ""),
    ("Microsoft.Todos", true, "Microsoft To Do", ""), ("Microsoft.WindowsFeedbackHub", true, "Feedback Hub", ""), ("Microsoft.PowerAutomateDesktop", true, "Power Automate", ""),
    ("Microsoft.Windows.DevHome", true, "Dev Home", ""), ("MicrosoftCorporationII.MicrosoftFamily", true, "Microsoft Family Safety", ""), ("Microsoft.Edge.GameAssist", true, "Edge Game Assist", ""),
    ("Microsoft.Copilot", true, "Microsoft Copilot", ""), ("Microsoft.MicrosoftOfficeHub", true, "Microsoft 365 (Office) hub", ""),
    ("Microsoft.M365Companions", true, "Microsoft 365 companions (People, Files, Calendar)", "Microsoft retired these in December 2026, so they cannot be reinstalled"),
    ("MSTeams", false, "Microsoft Teams", "Removes Teams (personal)"), ("Microsoft.OutlookForWindows", false, "Outlook (new)", "Removes new Outlook"),
    ("Microsoft.YourPhone", false, "Phone Link", "Phone Link stops working"), ("MicrosoftCorporationII.QuickAssist", false, "Quick Assist", "Removes remote help tool"),
    ("Microsoft.ZuneMusic", false, "Media Player", "Removes Media Player (default music app)"), ("Microsoft.XboxGamingOverlay", false, "Xbox Game Bar", "Removes Game Bar (Win+G, some game capture)"),
];
const ADVICE: &[(&str, Verdict, &str)] = &[ // first match wins
    ("^start-(discord|steam|riotclient|overwolf|adobe)", Verdict::Safe, "Opens normally when you need it. Faster sign-in, less memory used."),
    ("^start-(corsair|hellonexus)", Verdict::Keep, "Keep it if it controls your fans, cooling or lighting."),
    ("^start-unikey", Verdict::Keep, "Keep it if you type Vietnamese."),
    ("^start-wallpaper", Verdict::Call, "Your animated wallpaper will not start by itself."),
    ("^start-", Verdict::Call, "Turn it off if you do not need it right after sign-in."),
    ("^app-", Verdict::Call, "Remove it only if you never use it. You may have to reinstall it from the Microsoft Store."),
    ("^nv-ssdlog$", Verdict::Keep, "Leave it unless the SSD check shows nvlog.nvlgstg writing a lot."),
    ("^nv-update-task$", Verdict::Call, "You would have to look for new drivers yourself."),
    ("^ms-edge-sleep$", Verdict::Safe, "Frees memory, so Windows writes less of it to your SSD. Edge waits 2 hours by default."),
    ("^(ms-edge|chrome)-ai$", Verdict::Call, "Frees the space if the model is on this PC and stops it from downloading again."),
    ("^ms-widgets$", Verdict::Keep, "Windows blocks this one. Use Settings > Personalization > Taskbar > Widgets."),
];
const KNOWN_STARTUP: &[(&str, &str, &str)] = &[ // entries whose program file is gone or has no useful details
    ("^MTPW$", "MiniTool Partition Wizard (update checker)", "MiniTool Software"), ("^MicrosoftEdgeAutoLaunch", "Microsoft Edge", "Microsoft Corporation"),
    ("^HelloNexus$", "HYTE Nexus (case / cooler control)", "HYTE"), ("^AdobeBridge$", "Adobe Bridge", "Adobe Inc."), ("^Adobe CCXProcess$", "Adobe Creative Cloud Experience", "Adobe Inc."),
];
fn startup_who(name: &str, cmd: &str) -> (String, String) {
    if let Some(k) = KNOWN_STARTUP.iter().find(|k| re(k.0).is_match(name)) { return (k.1.into(), k.2.into()) }
    let cmd = sys::expand(cmd);
    let exe = match cmd.strip_prefix('"') { Some(r) => r.split('"').next().unwrap_or(""), None => re(" [-/]").splitn(&cmd, 2).next().unwrap_or("") };
    let Some((product, desc, co)) = sys::file_info(exe) else { return (name.into(), "unknown".into()) };
    let generic = re("^(Update|Microsoft.*Operating System)$");
    ([product, desc].into_iter().find(|s| !s.is_empty() && !generic.is_match(s)).unwrap_or(name.into()), if co.is_empty() { "unknown".into() } else { co })
}

fn reg(path: &str, name: &str, v: impl Into<Value>) -> Change {
    let value = v.into();
    Change::Reg { path: path.into(), name: name.into(), r#type: if value.is_array() { "Binary" } else { "DWord" }.into(), value }
}
fn svc(name: &str, start: &str) -> Change { Change::Svc { name: name.into(), start: start.into() } }
fn insider() -> bool { sys::reg_str("HKLM:\\SOFTWARE\\Microsoft\\WindowsSelfHost\\Applicability", "BranchName").is_some_and(|s| !s.is_empty()) }

struct List(Vec<Tweak>);
impl List {
    fn add(&mut self, id: &str, cat: &'static str, rec: bool, what: &str, risk: &str, who: (&str, &str), changes: Vec<Change>) {
        self.0.push(Tweak { id: id.into(), cat, rec, what: what.into(), risk: risk.into(), app: who.0.into(), co: who.1.into(), changes, status: Status::ToDo, verdict: Verdict::Call, why: "" });
    }
}
const NV: (&str, &str) = ("NVIDIA drivers / NVIDIA App", "NVIDIA Corporation");
const MS: (&str, &str) = ("Windows", "Microsoft Corporation");
const CHROME: (&str, &str) = ("Google Chrome", "Google LLC");

pub fn all(info: &Info) -> Res<Vec<Tweak>> {
    let insider = insider();
    let (pol, upol) = ("HKLM:\\SOFTWARE\\Policies\\Microsoft", "HKCU:\\Software\\Policies\\Microsoft");
    let cv = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion";
    let (cdm, adv) = (format!("{cv}\\ContentDeliveryManager"), format!("{cv}\\Explorer\\Advanced"));
    let nv = "HKLM:\\SOFTWARE\\NVIDIA Corporation";
    let nvd = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NVDisplay.ContainerLocalSystem\\Parameters\\LocalSystem";
    let mut l = List(vec![]);

    if sys::reg_open(nv).is_some() {
        let fts = format!("{nv}\\Global\\FTS");
        l.add("nv-telemetry", "NVIDIA", true, "Opt out of NVIDIA telemetry", "None known", NV,
            vec![reg(&format!("{nv}\\NvControlPanel2\\Client"), "OptInOrOutPreference", 0), reg(&fts, "EnableRID44231", 0), reg(&fts, "EnableRID64640", 0), reg(&fts, "EnableRID66610", 0)]);
        l.add("nv-frameview", "NVIDIA", true, "Disable FrameView SDK service (reported cause of constant idle SSD log writes, Dec 2026)", "NVIDIA App performance overlay / FPS stats stop working", NV, vec![svc("FvSvc", "Disabled")]);
        if sys::reg_open(&format!("{nvd}\\NvTopps")).is_some() { // the plugin file is _nvtopps.dll; its setting sits in a key named after the file
            l.add("nv-ssdlog", "NVIDIA", false, "Stop the NVIDIA driver plugin behind the Nov 2026 SSD write bug (nvlog.nvlgstg)",
                "Found by users, not an official NVIDIA fix; what else the plugin does is not documented. Only worth it if the SSD check shows this file writing. A driver update can reset it", NV, vec![reg(&format!("{nvd}\\_nvtopps"), "DisableLoad", 1)]);
        }
        l.add("nv-update-task", "NVIDIA", false, "Stop the daily NVIDIA driver update check", "No new-driver notices; check for drivers yourself", NV, vec![Change::Task { name: NV_TASK.into() }]);
    }
    let (dc, ai) = (format!("{pol}\\Windows\\DataCollection"), format!("{pol}\\Windows\\WindowsAI"));
    l.add("ms-telemetry", "Microsoft", !insider, "Minimum Windows telemetry, no feedback nags, push-routing service off",
        if insider { "You are on Windows Insider: Insider builds need optional diagnostic data, this can stop Insider updates" } else { "Home edition treats 0 as Required (basic)" }, MS,
        vec![reg(&dc, "AllowTelemetry", 0), reg(&dc, "DoNotShowFeedbackNotifications", 1), svc("DiagTrack", "Disabled"), svc("dmwappushservice", "Disabled")]);
    l.add("ms-recall", "Microsoft", true, "Turn off Recall (screen snapshots)", "None unless you use Recall", MS,
        vec![reg(&ai, "DisableAIDataAnalysis", 1), reg(&ai, "AllowRecallEnablement", 0), reg(&format!("{upol}\\Windows\\WindowsAI"), "DisableAIDataAnalysis", 1)]);
    l.add("ms-copilot", "Microsoft", true, "Turn off Windows Copilot", "Copilot key / taskbar Copilot will not open", MS,
        vec![reg(&format!("{upol}\\Windows\\WindowsCopilot"), "TurnOffWindowsCopilot", 1), reg(&format!("{pol}\\Windows\\WindowsCopilot"), "TurnOffWindowsCopilot", 1)]);
    let mut ads: Vec<Change> = ["SubscribedContent-338388Enabled", "SubscribedContent-338389Enabled", "SubscribedContent-353694Enabled", "SubscribedContent-353696Enabled", "SubscribedContent-310093Enabled",
        "SystemPaneSuggestionsEnabled", "SilentInstalledAppsEnabled", "SoftLandingEnabled"].iter().map(|n| reg(&cdm, n, 0)).collect();
    ads.extend([reg(&format!("{cv}\\Privacy"), "TailoredExperiencesWithDiagnosticDataEnabled", 0), reg(&format!("{cv}\\AdvertisingInfo"), "Enabled", 0), reg(&adv, "Start_IrisRecommendations", 0), reg(&adv, "ShowSyncProviderNotifications", 0)]);
    l.add("ms-ads", "Microsoft", true, "No ads, suggestions, auto-installed apps or Start recommendations", "None", MS, ads);
    l.add("ms-widgets", "Microsoft", false, "Turn off Widgets / news feed", "Taskbar weather + widgets board go away", MS, vec![reg(&format!("{pol}\\Dsh"), "AllowNewsAndInterests", 0)]); // Windows' UCPD driver denies this even to admins (26H2)
    l.add("ms-bing", "Microsoft", true, "No Bing web results in Start search", "Start search shows local results only", MS, vec![reg(&format!("{cv}\\Search"), "BingSearchEnabled", 0), reg(&format!("{upol}\\Windows\\Explorer"), "DisableSearchBoxSuggestions", 1)]);
    l.add("ms-edge-bg", "Microsoft", true, "Stop Edge preloading / running in background", "Edge opens a bit slower", MS, vec![reg(&format!("{pol}\\Edge"), "StartupBoostEnabled", 0), reg(&format!("{pol}\\Edge"), "BackgroundModeEnabled", 0)]);
    l.add(crate::breakdown::SLEEP, "Microsoft", false, "Put unused Edge tabs to sleep after 15 minutes", "A sleeping tab wakes up when you click it; some pages may reload", MS, vec![reg(&format!("{pol}\\Edge"), "SleepingTabsEnabled", 1), reg(&format!("{pol}\\Edge"), "SleepingTabsTimeout", 900)]);
    let (ai_off, ai_risk) = ("GenAILocalFoundationalModelSettings", "Browser and website features that use the local model stop working, which can include scam detection. The browser may say it is managed by your organization");
    l.add("ms-edge-ai", "Microsoft", false, "Stop Edge downloading AI models to this PC, and delete them", ai_risk, ("Microsoft Edge", "Microsoft Corporation"), vec![reg(&format!("{pol}\\Edge"), ai_off, 1)]);
    if ["HKLM", "HKCU"].iter().any(|h| sys::reg_open(&format!("{h}:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe")).is_some()) {
        l.add("chrome-ai", "Apps", false, "Stop Chrome downloading AI models to this PC (about 4 GB), and delete them", ai_risk, CHROME, vec![reg("HKLM:\\SOFTWARE\\Policies\\Google\\Chrome", ai_off, 1)]);
    }
    l.add("ms-maps", "Microsoft", true, "Maps download service to manual", "None (starts when Maps needs it)", MS, vec![svc("MapsBroker", "Manual")]);

    for (pkg, rec, name, risk) in APPS.iter().filter(|a| info.apps.contains_key(a.0)) { // only offered when installed
        l.add(&format!("app-{}", pkg.rsplit('.').next().unwrap_or(pkg).to_lowercase()), "Apps", *rec, &format!("Remove {name}"), if risk.is_empty() { "Can reinstall from Microsoft Store" } else { risk },
            (name, "Microsoft Corporation"), vec![Change::Appx { name: pkg.to_string() }]);
    }
    // Startup programs: switched off the way Task Manager does it (entry kept, flag flipped).
    // shortcut: Startup-folder shortcuts and the SYSTEM account's Run key are not listed; Task Manager > Startup apps shows those.
    let (never, junk) = (re("SecurityHealth|Defender|Vanguard|RtkAud"), re("^MicrosoftEdgeAutoLaunch|^MTPW$|^Adobe Acrobat Synchronizer$|^AdobeBridge$"));
    let sa = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved";
    for (run, flag) in [("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", format!("HKCU:\\{sa}\\Run")), ("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", format!("HKLM:\\{sa}\\Run")),
        ("HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", format!("HKLM:\\{sa}\\Run32"))] {
        let Some(k) = sys::reg_open(run) else { continue };
        for n in k.enum_values().flatten().map(|v| v.0).filter(|n| !n.is_empty() && !never.is_match(n)) { // security, anti-cheat, audio: never offered
            let slug: String = n.to_lowercase().chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).take(24).collect();
            let who = startup_who(&n, &k.get_value::<String, _>(&n).unwrap_or_default());
            l.add(&format!("start-{slug}"), "Startup", junk.is_match(&n), &format!("Don't start '{n}' at sign-in"), "App still works, just opens when you open it", (&who.0, &who.1),
                vec![reg(&flag, &n, json!([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))]);
        }
    }
    let advice: Vec<_> = ADVICE.iter().map(|a| (re(a.0), a.1, a.2)).collect();
    for t in &mut l.0 {
        let mut done = 0;
        for c in &t.changes { if c.done(&c.state(info)?) { done += 1 } }
        t.status = if done == t.changes.len() { Status::Done } else if done > 0 { Status::Partial } else { Status::ToDo };
        (t.verdict, t.why) = advice.iter().find(|a| a.0.is_match(&t.id)).map(|a| (a.1, a.2)).unwrap_or(if t.rec { (Verdict::Safe, "Recommended for most PCs.") } else { (Verdict::Call, "") });
    }
    Ok(l.0)
}

/// (category, what, app, company) for a backed-up change that is no longer in the list: a removed app or a gone startup entry.
pub fn describe(id: &str, c: &Change) -> (&'static str, String, String, String) {
    let n = c.name();
    let who = |cat, w: (&str, &str)| (cat, id.to_string(), w.0.to_string(), w.1.to_string());
    match c {
        Change::Appx { .. } => { let name = APPS.iter().find(|a| a.0 == n).map_or(n, |a| a.2); ("Apps", format!("Remove {name}"), name.into(), "Microsoft Corporation".into()) }
        _ if id.starts_with("start-") => { let w = startup_who(n, ""); ("Startup", format!("Don't start '{n}' at sign-in"), w.0, w.1) }
        _ if id.starts_with("nv-") => who("NVIDIA", NV),
        _ if id == "chrome-ai" => who("Apps", CHROME),
        _ => who("Microsoft", MS),
    }
}

pub fn notes() -> Vec<String> {
    let mut n = vec![];
    let un = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    if sys::reg_open(un).is_some_and(|k| k.enum_keys().flatten().any(|s| sys::reg_str(&format!("{un}\\{s}"), "DisplayName").is_some_and(|d| d.starts_with("NVIDIA App")))) {
        n.push("NVIDIA App is installed. In it: Settings > Features > turn off 'Game Filters and Photo Mode' (known cause of up to 15% FPS loss).".into());
        n.push("If you don't use the NVIDIA overlay/ShadowPlay/recording, uninstalling 'NVIDIA App' stops its background log writes; the driver keeps working.".into());
    }
    if insider() { n.push("This PC is on a Windows Insider build. Insider needs optional diagnostic data, so the telemetry change is not recommended here.".into()) }
    if sys::reg_open("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run").is_some_and(|k| k.enum_values().flatten().any(|v| k.get_value::<String, _>(&v.0).is_ok_and(|c| c.to_lowercase().contains("\\downloads\\")))) {
        n.push("A startup program runs from your Downloads folder. Move it to Program Files so a stray download cannot replace it.".into());
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_powershell_backup_entries() {
        let c: Change = serde_json::from_str(r#"{"Path":"HKCU:\\a","T":"Reg","Name":"b","Value":[3,0],"Type":"Binary"}"#).unwrap();
        let s: State = serde_json::from_str(r#"{"Type":"Binary","Value":[2,0],"Exists":true}"#).unwrap();
        assert!(!c.done(&s));
        assert!(c.done(&State { value: Some(json!([3, 9])), ..s }));
        let s: State = serde_json::from_str(r#"{"Start":3,"Delayed":null,"Exists":true}"#).unwrap();
        assert!(svc("x", "Manual").done(&s) && !svc("x", "Disabled").done(&s));
        assert_eq!(serde_json::to_value(svc("x", "Manual")).unwrap(), json!({"T": "Svc", "Name": "x", "Start": "Manual"}));
    }
    /// needs admin: really changes one unused service and the NVIDIA update task, then puts both back
    #[test]
    #[ignore]
    fn admin_service_and_task_changes_can_be_undone() {
        let info = read_info().unwrap();
        for c in [svc("MapsBroker", "Disabled"), Change::Task { name: NV_TASK.into() }] {
            let before = c.state(&info).unwrap();
            let applied = c.apply();
            let during = c.done(&c.state(&read_info().unwrap()).unwrap());
            let undone = c.undo(&before);
            let after = c.state(&read_info().unwrap()).unwrap();
            println!("{c:?}\n  before {before:?}\n  after  {after:?}");
            assert!(applied.is_ok() && during && undone.is_ok(), "{applied:?} {during} {undone:?}");
            assert_eq!(before, after);
        }
    }
    #[test]
    fn every_built_in_pattern_compiles() { for p in ADVICE.iter().map(|a| a.0).chain(KNOWN_STARTUP.iter().map(|a| a.0)) { re(p); } }
}
