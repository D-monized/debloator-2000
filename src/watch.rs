//! Looks for problems with the PC in the background. Only reads, never changes anything.
use crate::{
    backup::{Store, read_json, write_json},
    ssd, sys::{self, Res, wide},
    tray,
    tweaks::{self, Drive, ask},
};
use std::{collections::{BTreeMap, BTreeSet}, ptr::null_mut, sync::atomic::Ordering::SeqCst, time::Duration};
use windows_sys::Win32::{Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW}, System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX}};

/// `key` stays the same while the same problem lasts, so it is reported once.
#[derive(Clone, Debug, PartialEq)]
pub struct Issue { pub key: String, pub title: String, pub help: String }
fn issue(key: impl Into<String>, title: impl Into<String>, help: &str) -> Issue { Issue { key: key.into(), title: title.into(), help: help.into() } }

fn drive_health(d: &[Drive]) -> Vec<Issue> {
    let mut v = vec![];
    for d in d {
        if !d.health.is_empty() && d.health != "Healthy" { v.push(issue(format!("health:{}", d.name), format!("Windows reports {} as {}", d.name, d.health.to_lowercase()), "Back up your files now; the drive may be failing.")) }
        if let Some(w) = d.wear.filter(|w| *w >= 80.) { v.push(issue(format!("wear:{}", d.name), format!("{} is {w:.0}% worn", d.name), "Plan to replace it and keep a backup.")) }
        if let Some(t) = d.temp.filter(|t| *t >= 70.) { v.push(issue(format!("hot:{}", d.name), format!("{} is hot: {t:.0} °C", d.name), "Check the airflow around the drive.")) }
    }
    v
}
fn space() -> Vec<(String, u64, u64)> { // (drive, free, total) for built-in drives
    sys::volumes().into_iter().filter_map(|(_, d)| {
        let root = wide(&format!("{d}\\"));
        let (mut free, mut total) = (0u64, 0u64);
        (unsafe { GetDriveTypeW(root.as_ptr()) == 3 && GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, null_mut()) != 0 }).then_some((d, free, total))
    }).collect()
}
fn full(v: &[(String, u64, u64)]) -> Vec<Issue> {
    const GB: u64 = 1 << 30;
    v.iter().filter(|(_, free, total)| *total > 20 * GB && (*free < 10 * GB || free * 20 < *total)) // under 10 GB or 5%; tiny partitions do not count
        .map(|(d, free, _)| issue(format!("full:{d}"), format!("Drive {d} is almost full: {} GB left", free / GB), "Delete or move files. Windows updates and games can fail without free space.")).collect()
}
fn memory() -> Option<Issue> { // RAM plus page file: when this runs out, apps crash
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) } != 0 && m.ullTotalPageFile > 0;
    (ok && m.ullAvailPageFile * 20 < m.ullTotalPageFile).then(|| issue("memory", "Windows is almost out of memory", "Close programs you don't need, or restart the PC."))
}

const DAY: &str = "TimeCreated[timediff(@SystemTime) <= 86400000]";
fn events(log: &str, what: &str) -> Res<String> { sys::run("wevtutil.exe", &["qe", log, &format!("/q:*[System[({what}) and {DAY}]]"), "/c:200", "/rd:true", "/f:xml"]) }
fn attr<'a>(e: &'a str, start: &str) -> Option<&'a str> { e.split_once(start).and_then(|x| x.1.split(['\'', '<']).next()) }

fn system_events(xml: &str) -> Vec<Issue> {
    let (mut v, mut stops, mut disk, mut hw) = (vec![], vec![], 0, 0);
    for e in xml.split("</Event>").filter(|e| e.contains("<Event ")) {
        match attr(e, "Provider Name='").unwrap_or("") {
            "Microsoft-Windows-Kernel-Power" => stops.push(attr(e, "SystemTime='").unwrap_or("")),
            "Microsoft-Windows-WHEA-Logger" => hw += 1,
            _ => disk += 1,
        }
    }
    // newest first, so the key changes when it happens again
    if let Some(last) = stops.first() { v.push(issue(format!("stop:{last}"), format!("The PC shut down unexpectedly ({} in the last 24 hours)", stops.len()), "A crash, a power cut or holding the power button. If it keeps happening, check temperatures, the power supply and drivers.")) }
    if disk > 0 { v.push(issue("disk-errors", format!("Windows logged disk errors ({disk} in the last 24 hours)"), "Back up your files, then check the drive: right-click it > Properties > Tools > Check.")) }
    if hw > 0 { v.push(issue("hardware", format!("Windows logged serious hardware errors ({hw} in the last 24 hours)"), "Undo any overclock and check temperatures.")) }
    v
}
fn app_crashes(xml: &str) -> Vec<Issue> {
    let mut n = BTreeMap::<&str, BTreeSet<String>>::new(); // Windows can log one crash twice, so count processes, not events
    for (i, e) in xml.split("</Event>").enumerate() { if let Some(a) = attr(e, "<Data Name='AppName'>").or_else(|| attr(e, "<EventData><Data>")).filter(|a| !a.is_empty()) {
        let id = attr(e, "<Data Name='ProcessId'>").map_or(format!("event {i}"), |p| format!("{p} {}", attr(e, "<Data Name='ProcessCreationTime'>").unwrap_or("")));
        n.entry(a).or_default().insert(id);
    } }
    n.into_iter().map(|(a, ids)| (a, ids.len())).filter(|x| x.1 >= 3).map(|(a, c)| issue(format!("crash:{a}"), format!("{a} keeps crashing ({c} times in the last 24 hours)"), "Update or reinstall that program.")).collect()
}
fn antivirus(states: &[u32]) -> Option<Issue> { // 0x1000 = protection on; an empty list means Windows did not say
    (!states.is_empty() && states.iter().all(|s| s & 0x1000 == 0)).then(|| issue("antivirus", "No antivirus protection is on", "Open Windows Security > Virus & threat protection and turn it on."))
}
/// uninstall key -> (name, version, when this app noticed a new version; empty if it did not)
type Versions = BTreeMap<String, (String, String, String)>;
const WINDOWS: &str = "Microsoft Windows";
fn installed() -> Versions {
    let mut v = Versions::new();
    let nt = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    if let (Some(b), Some(u)) = (sys::reg_str(nt, "CurrentBuild"), sys::reg_open(nt).and_then(|k| k.get_value::<u32, _>("UBR").ok())) { v.insert(WINDOWS.into(), (WINDOWS.into(), format!("{b}.{u}"), String::new())); }
    for root in ["HKLM:\\SOFTWARE", "HKLM:\\SOFTWARE\\WOW6432Node", "HKCU:\\Software"] {
        let un = format!("{root}\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
        for s in sys::reg_open(&un).iter().flat_map(|k| k.enum_keys().flatten()) {
            let get = |n| sys::reg_str(&format!("{un}\\{s}"), n);
            if let (Some(n), Some(ver)) = (get("DisplayName"), get("DisplayVersion")) { v.insert(s, (n, ver, String::new())); }
        }
    }
    v
}
fn note_updates(old: &Versions, mut now: Versions, at: &str) -> Versions {
    for (k, v) in &mut now { if let Some(o) = old.get(k) { v.2 = if o.1 == v.1 { o.2.clone() } else { at.into() } } }
    now
}
/// Programs of the same company updated since `from`. It says what happened before, not what caused it.
fn updated(v: &Versions, co: &str, from: &str) -> String {
    let Some(co) = co.split_whitespace().next() else { return String::new() };
    let mut n: Vec<&str> = v.values().filter(|x| x.2.as_str() >= from && !x.2.is_empty() && x.0.contains(co)).map(|x| x.0.as_str()).collect();
    n.sort_by_key(|n| *n != WINDOWS);
    n.dedup();
    n.truncate(2);
    if n.is_empty() { String::new() } else { format!(", after an update of {}", n.join(" and ")) }
}
/// ids that were off at an earlier check and are on now; each is reported once
fn turned_on(was_off: &mut BTreeSet<String>, now: &[(&str, bool)]) -> Vec<String> {
    now.iter().filter(|(id, off)| if *off { was_off.insert(id.to_string()); false } else { was_off.remove(*id) }).map(|x| x.0.to_string()).collect()
}
const ON_AGAIN: &str = "Turned on again: ";
fn came_back(store: &Store) -> Res<(Vec<Issue>, String)> {
    let info = tweaks::read_info()?;
    let all = tweaks::all(&info)?;
    let file = store.main.join("versions.json");
    let old: Versions = read_json(&file).unwrap_or_default();
    let versions = note_updates(&old, installed(), &sys::stamp());
    if versions != old { let _ = write_json(&file, &versions); }
    let from = (chrono::Local::now() - chrono::Duration::days(2)).format("%Y-%m-%d_%H%M%S").to_string();

    // without admin rights Windows may hide tasks, and a hidden task looks like one that is off
    let sure = |t: &&tweaks::Tweak| !info.tasks.is_empty() || !t.changes.iter().any(|c| matches!(c, tweaks::Change::Task { .. }));
    let now: Vec<_> = all.iter().filter(sure).map(|t| (t.id.as_str(), t.status == tweaks::Status::Done)).collect();
    let mut was_off = store.was_off();
    let on = turned_on(&mut was_off, &now);
    if !tray::CHANGING.load(SeqCst) { store.set_was_off(&was_off) }

    let mut back: Vec<_> = store.off_list(&all)?.into_iter().filter(|o| o.undo && !o.off).map(|o| (o.id, o.what, o.co)).collect(); // changes made with this app
    for t in all.iter().filter(|t| on.contains(&t.id)) { if !back.iter().any(|b| b.0 == t.id) { back.push((t.id.clone(), t.what.clone(), t.co.clone())) } }
    let back = back.into_iter().filter(|b| b.0 != "ms-widgets") // Windows never lets that one stick, so it did not "come back"
        .map(|(id, what, co)| issue(format!("back:{id}"), format!("{ON_AGAIN}\"{what}\"{}", updated(&versions, &co, &from)), "Press Scan my PC and apply it again if you still want it off.")).collect();
    Ok((back, info.nv))
}
/// (title, text) for things that are on again; what to do comes first, because Windows cuts long pop-ups
fn on_again(v: &[Issue]) -> (String, String) {
    let list = v.iter().map(|i| format!("• {}", i.title.trim_start_matches(ON_AGAIN))).collect::<Vec<_>>().join("\n");
    let (title, it) = if v.len() == 1 { ("Something was turned on again".to_string(), "it") } else { (format!("{} things were turned on again", v.len()), "them") };
    (title, format!("Open Debloator 2000, press Scan my PC and turn {it} off again. No longer applied:\n{list}"))
}

/// Parts that cannot be read are skipped, so one failing part does not hide the rest.
pub fn check(store: &Store) -> Vec<Issue> {
    let mut v = drive_health(&tweaks::read_drives().unwrap_or_default());
    v.extend(full(&space()));
    v.extend(memory());
    v.extend(events("System", "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='disk'] and EventID=7) or (Provider[@Name='Ntfs' or @Name='Microsoft-Windows-Ntfs'] and EventID=55) or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=1 or EventID=18 or EventID=20))").map(|x| system_events(&x)).unwrap_or_default());
    v.extend(events("Application", "Provider[@Name='Application Error'] and EventID=1000").map(|x| app_crashes(&x)).unwrap_or_default());
    v.extend(antivirus(&ask::<Vec<u32>>("$s = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | % { $_.productState }); ConvertTo-Json -Compress -InputObject $s", &[]).unwrap_or_default()));
    if let Ok((back, nv)) = came_back(store) {
        v.extend(back);
        v.extend(ssd::driver_fact(&nv).filter(|f| f.contains("in the range with")).map(|f| issue("nvidia", f, "")));
    }
    v
}

/// what is new since the last look; solved problems are forgotten, so they are reported again if they return
fn fresh(seen: &mut BTreeSet<String>, now: &[Issue]) -> Vec<Issue> {
    let new = now.iter().filter(|i| !seen.contains(&i.key)).cloned().collect();
    *seen = now.iter().map(|i| i.key.clone()).collect();
    new
}
/// Runs until the app ends: right away, then every 30 minutes.
pub fn run(store: &Store, mut show: impl FnMut(Vec<Issue>)) -> ! {
    let file = store.main.join("issues-seen.json"); // so a restart does not repeat old news
    let mut seen: BTreeSet<String> = read_json(&file).unwrap_or_default();
    loop {
        if !tray::CHANGING.load(SeqCst) { // half-applied changes would look like problems
            let now = check(store);
            let before = seen.clone();
            let new = fresh(&mut seen, &now);
            if seen != before { let _ = write_json(&file, &seen); }
            let (back, new): (Vec<_>, Vec<_>) = new.into_iter().partition(|i| i.key.starts_with("back:"));
            if !back.is_empty() { let (title, text) = on_again(&back); tray::notify(&title, &text, true) }
            match new.as_slice() { [] => {} [i] => tray::notify(&i.title, if i.help.is_empty() { "Open Debloator 2000 for details." } else { &i.help }, true), v => tray::notify(&format!("{} problems found on this PC", v.len()), &v.iter().map(|i| i.title.as_str()).collect::<Vec<_>>().join("\n"), true) }
            show(now);
        }
        std::thread::sleep(Duration::from_secs(1800));
    }
}

// ---------- start with Windows: only the background check, without admin rights ----------
const RUN: &str = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const NAME: &str = "Debloator 2000";
pub fn autostart() -> bool { sys::reg_str(RUN, NAME).is_some() }
pub fn set_autostart(on: bool) -> Res<()> {
    sys::reg_delete("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", NAME)?; // an old "off" from Task Manager would win
    if !on { return sys::reg_delete(RUN, NAME) }
    let exe = std::env::current_exe().map_err(sys::text)?;
    sys::reg_write(RUN, NAME, "String", &format!("\"{}\" --background", exe.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn keys(v: Vec<Issue>) -> Vec<String> { v.into_iter().map(|i| i.key).collect() }

    #[test]
    fn finds_drive_problems() {
        let d = |h: &str, w, t| Drive { name: "A".into(), health: h.into(), wear: Some(w), temp: Some(t) };
        assert!(drive_health(&[d("Healthy", 5., 45.), Drive::default()]).is_empty());
        assert_eq!(keys(drive_health(&[d("Warning", 91., 75.)])), ["health:A", "wear:A", "hot:A"]);
        const GB: u64 = 1 << 30;
        assert_eq!(keys(full(&[("C:".into(), 300 * GB, 1400 * GB), ("D:".into(), 9 * GB, 100 * GB), ("E:".into(), 40 * GB, 1000 * GB), ("R:".into(), GB / 10, GB)])), ["full:D:", "full:E:"]);
        assert!(space().iter().any(|s| s.0 == "C:" && s.2 > 0));
    }
    #[test]
    fn reads_windows_event_logs() {
        let e = |p: &str, t: &str| format!("<Event xmlns='x'><System><Provider Name='{p}' Guid='g'/><EventID>1</EventID><TimeCreated SystemTime='{t}'/></System></Event>\r\n");
        let x = [e("Microsoft-Windows-Kernel-Power", "T2"), e("disk", "T1"), e("Microsoft-Windows-Kernel-Power", "T0"), e("Microsoft-Windows-WHEA-Logger", "T")].concat();
        let v = system_events(&x);
        assert!(v[0].title.contains("(2 in"));
        assert_eq!(keys(v), ["stop:T2", "disk-errors", "hardware"]);
        assert!(system_events("").is_empty());
        let c = |n: &str| format!("<Event ><EventData><Data Name='AppName'>{n}</Data><Data Name='AppVersion'>1</Data></EventData></Event>");
        assert_eq!(keys(app_crashes(&[c("a.exe").repeat(3), c("b.exe").repeat(2), "<Event ><EventData><Data>old.exe</Data></EventData></Event>".repeat(4)].concat())), ["crash:a.exe", "crash:old.exe"]);
        let p = |id: u32| format!("<Event ><EventData><Data Name='AppName'>a.exe</Data><Data Name='ProcessId'>{id}</Data><Data Name='ProcessCreationTime'>1</Data></EventData></Event>");
        assert!(app_crashes(&[p(1), p(1), p(2), p(2)].concat()).is_empty(), "two crashes, each logged twice");
        assert!(app_crashes(&[p(1), p(1), p(2), p(3)].concat())[0].title.contains("(3 times"));
        for log in ["System", "Application"] { events(log, "EventID=1").expect("the event query must be valid"); }
    }
    #[test]
    fn says_what_was_turned_on_again_and_what_was_updated() {
        let mut off = BTreeSet::new();
        assert!(turned_on(&mut off, &[("a", true), ("b", false)]).is_empty(), "the first look only learns");
        assert_eq!(turned_on(&mut off, &[("a", false), ("b", false)]), ["a"]);
        assert!(turned_on(&mut off, &[("a", false), ("b", false)]).is_empty(), "reported once");

        let v = |list: &[(&str, &str)]| -> Versions { list.iter().map(|(n, x)| (n.to_string(), (n.to_string(), x.to_string(), String::new()))).collect() };
        let first = note_updates(&Versions::new(), v(&[("Microsoft Edge", "1"), (WINDOWS, "1"), ("Discord", "1")]), "2026-01-01");
        assert_eq!(updated(&first, "Microsoft Corporation", "2025"), "");
        let second = note_updates(&first, v(&[("Microsoft Edge", "2"), (WINDOWS, "2"), ("Discord", "1")]), "2026-01-02");
        assert_eq!(updated(&second, "Microsoft Corporation", "2026-01-02"), ", after an update of Microsoft Windows and Microsoft Edge");
        assert_eq!((updated(&second, "Discord Inc.", "2025"), updated(&second, "Microsoft Corporation", "2026-01-03")), (String::new(), String::new()));
        assert_eq!(note_updates(&second, v(&[("Microsoft Edge", "2")]), "2026-01-09")["Microsoft Edge"].2, "2026-01-02");
        assert!(installed().contains_key(WINDOWS));

        let i = |w: &str| issue("back:x", format!("{ON_AGAIN}\"{w}\""), "");
        assert_eq!(on_again(&[i("A")]).0, "Something was turned on again");
        let (t, x) = on_again(&[i("A"), i("B")]);
        assert!(t.starts_with("2 things") && x.ends_with("applied:\n• \"A\"\n• \"B\""));
    }
    #[test]
    fn antivirus_is_only_a_problem_when_all_are_off() {
        assert!(antivirus(&[]).is_none() && antivirus(&[0x40000, 0x61100]).is_none());
        assert!(antivirus(&[0x40000, 0x60100]).is_some());
    }
    #[test]
    fn a_problem_is_reported_once_until_it_is_solved() {
        let (a, b, mut seen) = (issue("a", "", ""), issue("b", "", ""), BTreeSet::new());
        assert_eq!(fresh(&mut seen, std::slice::from_ref(&a)).len(), 1);
        assert_eq!(fresh(&mut seen, &[a.clone(), b.clone()]), [b]);
        assert!(fresh(&mut seen, &[]).is_empty());
        assert_eq!(fresh(&mut seen, std::slice::from_ref(&a)), [a]);
    }
    /// prints what the check finds on this PC
    #[test]
    #[ignore]
    fn show_real_check() { let t = std::time::Instant::now(); for i in check(&Store::user()) { println!("{i:?}") } println!("took {:?}", t.elapsed()); }
}
