//! SSD guard: which files really reach the drives, whose they are, and blocking plain log files.
use crate::{
    backup::{Outcome, Store},
    breakdown::{self, Memory, Part},
    sys::{self, Res, text},
    tweaks::{Change, Drive, Info, re, read_drives, read_info},
};
use std::{collections::HashMap, fs, io::{BufRead, BufReader}, os::windows::fs::MetadataExt, path::Path, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { App, System, Security } // only App files may ever be blocked
use Kind::*;
type Rules<T> = LazyLock<Vec<(regex::Regex, T)>>;

static WRITERS: Rules<(&str, &str, Kind)> = LazyLock::new(|| [ // first match wins
    (r"^\(unnamed\)$", "Unknown (file closed too early to name)", "", System),
    (r"\\(pagefile|swapfile)\.sys$", "Windows page file (memory overflow)", "Microsoft", System),
    (r"^[A-Z]:\\(\$|System Volume Information)", "Windows file system and restore points", "Microsoft", System),
    (r"\\Malwarebytes", "Malwarebytes", "Malwarebytes", Security), ("Kaspersky", "Kaspersky leftovers", "Kaspersky", Security), (r"\\Windows Defender", "Windows Defender", "Microsoft", Security),
    ("NVIDIA", "NVIDIA driver / NVIDIA App", "NVIDIA", App), (r"\\discord\\", "Discord", "Discord Inc.", App), (r"\\Microsoft\\Edge", "Microsoft Edge (and its extensions)", "Microsoft", App),
    (r"\\(\.claude|Claude[^\\]*|Temp\\claude)(\\|\.|$)", "Claude", "Anthropic", App), (r"\\\.codex\\", "Codex", "OpenAI", App), (r"\\(Adobe|CreativeCloud)", "Adobe", "Adobe Inc.", App),
    (r"\\Corsair", "iCUE", "Corsair", App), (r"\\Nexus\\", "HYTE Nexus", "HYTE", App), (r"\\Overwolf", "Overwolf", "Overwolf Ltd.", App), (r"\\(Riot Games|RiotClient)", "Riot Client", "Riot Games", App),
    (r"\\Steam(\\|$)", "Steam", "Valve", App), ("WhatsApp", "WhatsApp", "Meta", App), ("IObit", "IObit", "IObit", App), (r"\\Tailscale", "Tailscale", "Tailscale Inc.", App),
    (r"^[A-Z]:\\(Windows|ProgramData\\(Microsoft|USO))|\\ntuser\.dat|\\AppData\\Local\\(Microsoft|Packages\\Microsoft)|hiberfil", "Windows", "Microsoft", System),
    (r"\\Temp(\\[^\\]+)?$", "Temporary files", "", App),
].iter().map(|r| (re(r.0), (r.1, r.2, r.3))).collect());
static BUGS: Rules<&str> = LazyLock::new(|| [ // published reports, checked Dec 2026
    (r"\\(pagefile|swapfile)\.sys$", "Your memory is so full that Windows moves data to the drive. Don't switch the page file off; free up memory instead (see the breakdown)."),
    (r"nvtopps\\.*(nvlog|\.db3)", "Known bug: NVIDIA drivers 621.14/621.24 rewrote this file nonstop. NVIDIA fixed it in 621.35/621.40; some users still see it."),
    (r"NVIDIA App\\.*\.log", "Reported Dec 2026: NVIDIA App keeps logging while idle. Uninstalling NVIDIA App stops it; the driver keeps working."),
    (r"\\\.codex\\logs_", "Known bug (June 2026): Codex wrote huge trace logs. Update Codex."),
    (r"CreativeCloud\\.*ACC\.log", "Adobe says this log can grow very large and is safe to delete."),
].iter().map(|r| (re(r.0), r.1)).collect());
static OWNER: LazyLock<regex::Regex> = LazyLock::new(|| re(r"\\(?:AppData\\(?:LocalLow|Local|Roaming)(?:\\Temp|\\Packages|\\Programs)?|ProgramData|Program Files(?: \(x86\))?)\\([^\\]+)"));
static LOG_PLACE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"^[A-Z]:\\(ProgramData|Users\\[^\\]+\\AppData)\\.*\.(log\d*|nvlgstg)$"));
static NOT_A_LOG: LazyLock<regex::Regex> = LazyLock::new(|| re(r"\\\.\.?(\\|$)|\\\d+\.log$|leveldb|IndexedDB|Local Storage|Session Storage|Extension Settings|Sync Data"));

/// (app, company, kind)
pub fn writer(path: &str) -> (String, String, Kind) {
    if let Some((_, w)) = WRITERS.iter().find(|r| r.0.is_match(path)) { return (w.0.into(), w.1.into(), w.2) }
    let name = OWNER.captures(path).map(|c| c[1].to_string()).unwrap_or_else(|| path.splitn(3, '\\').take(2).collect::<Vec<_>>().join("\\"));
    (name, "unknown".into(), App)
}

/// Only plain app logs. Databases also use .log files (000123.log): blocking those would corrupt the app's data.
pub fn blockable(path: &str) -> bool {
    if !LOG_PLACE.is_match(path) || NOT_A_LOG.is_match(path) || writer(path).2 != App { return false }
    // a link anywhere on the way could point an admin change at another file
    Path::new(path).is_file() && Path::new(path).ancestors().all(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 == 0))
}
pub fn block_id(path: &str) -> String { // FNV-1a, only has to tell files apart
    format!("ssd-{:016x}", path.to_lowercase().bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)))
}

/// tracerpt CSV -> bytes per file, in time order: Windows reuses a file's id once it is closed, so a name only holds from create to delete.
fn parse_trace(r: impl BufRead) -> HashMap<String, u64> {
    let name = regex::Regex::new(r#"^\s*FileIo, *(\w+),.*?(0x[0-9A-Fa-f]{16}), +"([^"]+)""#).expect("built-in pattern");
    let (mut names, mut wait, mut out) = (HashMap::<String, String>::new(), HashMap::<String, u64>::new(), HashMap::<String, u64>::new());
    let unnamed = || "(unnamed)".to_string();
    for line in r.split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line);
        let l = line.trim_start();
        if l.starts_with("DiskIo,") {
            let f: Vec<&str> = l.split(',').map(str::trim).collect();
            if f.len() > 24 && f[1] == "Write" { *wait.entry(f[24].to_string()).or_default() += f[21].parse::<u64>().unwrap_or(0) }
        } else if let Some(c) = l.starts_with("FileIo,").then(|| name.captures(l)).flatten() {
            let (kind, id, file) = (&c[1], c[2].to_string(), c[3].to_string());
            // create starts a new file, so earlier writes belong to the previous name; delete and rundown name the current one
            let owner = if kind == "FileCreate" { names.get(&id).cloned().unwrap_or_else(unnamed) } else { file.clone() };
            if let Some(n) = wait.remove(&id) { *out.entry(owner).or_default() += n }
            if kind == "FileDelete" { names.remove(&id); } else { names.insert(id, file); }
        }
    }
    for (id, n) in wait { *out.entry(names.get(&id).cloned().unwrap_or_else(unnamed)).or_default() += n }
    out
}

/// Windows' own kernel trace: real bytes reaching the drives, by file.
fn record(seconds: u64) -> Res<HashMap<String, u64>> {
    struct Dir(std::path::PathBuf);
    impl Drop for Dir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    let tag = format!("debloator-trace-{}-{}", std::process::id(), sys::stamp());
    let dir = Dir(std::env::temp_dir().join(&tag));
    fs::create_dir(&dir.0).map_err(text)?;
    let (etl, csv) = (dir.0.join("t.etl").to_string_lossy().into_owned(), dir.0.join("t.csv").to_string_lossy().into_owned());
    sys::run("logman.exe", &["start", "NT Kernel Logger", "-p", "Windows Kernel Trace", "(disk,file)", "-o", &etl, "-ets", "-bs", "256", "-nb", "64", "256"])
        .map_err(|e| format!("Windows' disk trace could not start; another tracing tool may be using it. {e}"))?;
    let waited = sys::pause(seconds);
    sys::run("logman.exe", &["stop", "NT Kernel Logger", "-ets"])?; // always, or Windows would keep recording
    waited?;
    sys::run("tracerpt.exe", &[&etl, "-o", &csv, "-of", "CSV", "-y"])?;
    let raw = parse_trace(BufReader::new(fs::File::open(&csv).map_err(text)?));
    let vol = sys::volumes();
    let mut out = HashMap::new();
    for (f, n) in raw.into_iter().filter(|(f, _)| !f.contains(&tag)) { // not our own recording
        let path = vol.iter().find_map(|(dev, letter)| f.strip_prefix(dev.as_str()).filter(|r| r.is_empty() || r.starts_with('\\')).map(|r| format!("{letter}{r}"))).unwrap_or(f);
        *out.entry(path).or_default() += n;
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level { Ok, Watch, High }
#[derive(Clone, Debug)]
pub struct Writer { pub app: String, pub co: String, pub kind: Kind, pub mb: f64, pub gb_day: f64, pub level: Level, pub file: String, pub note: Option<&'static str>, pub block: Option<String>, pub blocked: bool, pub parts: Vec<Part> }
pub struct Report { pub mbps: f64, pub gb_day: f64, pub fact: Option<String>, pub drives: Vec<Drive>, pub top: Vec<Writer> }

fn summarize(files: HashMap<String, u64>, seconds: u64, memory: &[Memory]) -> (f64, Vec<Writer>) {
    let day = |b: u64| b as f64 * 86400. / seconds as f64 / 1073741824.;
    let total = day(files.values().sum());
    let mut apps: HashMap<String, (String, Kind, Vec<(String, u64)>)> = HashMap::new();
    for (f, n) in files { let (app, co, kind) = writer(&f); apps.entry(app).or_insert((co, kind, vec![])).2.push((f, n)) }
    let mut top: Vec<Writer> = apps.into_iter().map(|(app, (co, kind, mut v))| {
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let sum: u64 = v.iter().map(|x| x.1).sum();
        let gb_day = day(sum);
        // only offer a log that causes a real share of the app's writes
        let block = v.iter().find(|x| gb_day >= 1. && x.1 * 5 >= sum && blockable(&x.0)).map(|x| x.0.clone());
        Writer { app, co, kind, mb: sum as f64 / 1048576., gb_day, level: if gb_day >= 20. { Level::High } else if gb_day >= 5. { Level::Watch } else { Level::Ok },
            note: BUGS.iter().find(|b| v.iter().any(|x| b.0.is_match(&x.0))).map(|b| b.1), blocked: block.as_deref().is_some_and(sys::is_locked), block, parts: breakdown::parts(&v, seconds, memory), file: v.swap_remove(0).0 }
    }).collect();
    top.sort_by(|a, b| b.mb.total_cmp(&a.mb));
    (total, top)
}

pub fn driver_fact(raw: &str) -> Option<String> {
    let d: String = raw.chars().filter(char::is_ascii_digit).collect();
    let n: u32 = d.get(d.len().checked_sub(5)?..)?.parse().ok()?;
    let v = format!("NVIDIA driver {}.{:02}", n / 100, n % 100);
    Some(match n {
        62114..62140 => format!("{v} is in the range with the SSD write bug. Update to 621.40 or newer, then check again."),
        62140.. => format!("{v} includes NVIDIA's fix, but some users still report writes. Trust the numbers below."),
        _ => format!("{v} is older than the versions reported with the SSD write bug (621.14 and 621.24)."),
    })
}

pub fn check(seconds: u64) -> Res<Report> {
    let files = record(seconds)?; // first, so reading the PC's details does not count as writes
    let bytes: u64 = files.values().sum();
    sys::check_stop()?;
    let (gb_day, top) = summarize(files, seconds, &breakdown::memory().unwrap_or_default());
    let info = read_info()?;
    Ok(Report { mbps: bytes as f64 / seconds as f64 / 1048576., gb_day, fact: driver_fact(&info.nv), drives: read_drives().unwrap_or_default(), top })
}

pub fn block(store: &Store, path: &str, app: &str) -> Res<Outcome> {
    if !blockable(path) { return Err("This is not a log file that can be blocked safely. Run the SSD check again.".into()) }
    let (id, c) = (block_id(path), Change::Lock { path: path.into(), app: app.into() });
    store.save(&store.ssd, &[(id.clone(), c.clone())], &Info::default())?;
    Ok(Outcome { id, error: c.apply().err() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::Temp;
    use std::time::Duration;

    const HEAD: &str = " 0, 0, 0, 0, 0, 0, 0x0000000000000000, 0, 0, 0, , , {0}, , 1, 0, 0,";
    fn io(id: &str, n: u32) -> String { format!("  DiskIo,  Write,{HEAD} 0, 0x1, {n}, 1, 9, {id}, 0x2, 1, 5\r\n") }
    fn file(kind: &str, id: &str, f: &str) -> String { format!("  FileIo, {kind},{HEAD} {id}, \"{f}\"\r\n") }
    const A: &str = "0xFFFF9B03CD4BF180";

    #[test]
    fn writes_go_to_the_right_file_even_when_ids_are_reused() {
        let s = [file("FileCreate", A, r"\old"), io(A, 10), file("FileDelete", A, r"\old"), file("FileCreate", A, r"\new, b.log"), io(A, 700), io("0xFFFF9B03CD4BF999", 3), file("FileRundown", A, r"\new, b.log")].concat();
        let t = parse_trace(s.as_bytes());
        assert_eq!((t[r"\old"], t[r"\new, b.log"], t["(unnamed)"], t.len()), (10, 700, 3, 3));
        let t = parse_trace([io(A, 5), file("FileRundown", A, r"\late")].concat().as_bytes());
        assert_eq!(t[r"\late"], 5);
    }
    #[test]
    fn only_plain_app_logs_can_be_blocked() {
        let d = std::env::temp_dir().join(format!("debloator-blockable-{}", std::process::id()));
        fs::create_dir_all(d.join("leveldb")).unwrap();
        let ok = |n: &str| { let p = d.join(n); fs::write(&p, "x").unwrap(); blockable(p.to_str().unwrap()) };
        assert!(ok("app.log") && ok("app.log1"));
        assert!(!ok("000123.log") && !ok("a.db") && !ok("a.sqlite") && !ok("leveldb/a.log"));
        assert!(!blockable(d.join("missing.log").to_str().unwrap()));
        fs::remove_dir_all(&d).unwrap();
        for p in [r"C:\Windows\WindowsUpdate.log", r"C:\ProgramData\Malwarebytes\x.log", r"C:\ProgramData\x\..\..\Windows\a.log", r"C:\ProgramData\Microsoft\Windows\a.log"] { assert!(!blockable(p), "{p}") }
    }
    #[test]
    fn names_the_owner() {
        let w = |p: &str| writer(p).0;
        assert_eq!(w(r"C:\ProgramData\NVIDIA Corporation\nvtopps\nct\nvlog.nvlgstg"), "NVIDIA driver / NVIDIA App");
        assert_eq!(w(r"C:\Users\a\AppData\Roaming\Some App\x.db"), "Some App");
        assert_eq!(w(r"C:\Users\a\AppData\Local\Temp\x.tmp"), "Temporary files");
        assert_eq!(w(r"D:\Games\x\y"), r"D:\Games");
        assert_eq!(w(r"C:\$Mft"), "Windows file system and restore points");
    }
    #[test]
    fn knows_the_bad_drivers() {
        assert!(driver_fact("32.0.16.2124").unwrap().contains("621.24 is in the range"));
        assert!(driver_fact("32.0.16.2147").unwrap().contains("621.47 includes"));
        assert!(driver_fact("32.0.16.1664").unwrap().contains("616.64 is older"));
        assert!(driver_fact("").is_none());
    }
    #[test]
    fn rates_are_per_day() {
        let (t, v) = summarize(HashMap::from([(r"C:\ProgramData\Foo\a.db".into(), 60 << 20), (r"C:\ProgramData\Foo\b.db".into(), 1 << 20)]), 60, &[]);
        assert_eq!((v.len(), v[0].file.as_str(), v[0].level), (1, r"C:\ProgramData\Foo\a.db", Level::High));
        assert!((t - 61. * 1440. / 1024.).abs() < 0.01 && v[0].block.is_none());
    }

    /// replays a saved recording: TRACE_CSV=path, 120 seconds
    #[test]
    #[ignore]
    fn show_breakdown() {
        let vol = sys::volumes();
        let files = parse_trace(BufReader::new(fs::File::open(std::env::var("TRACE_CSV").unwrap()).unwrap())).into_iter()
            .map(|(f, n)| (vol.iter().find_map(|(d, l)| f.strip_prefix(d.as_str()).map(|r| format!("{l}{r}"))).unwrap_or(f), n)).collect();
        for w in summarize(files, 120, &breakdown::memory().unwrap()).1.iter().take(4) {
            println!("{:?} {} {:.1} MB {:.0} GB/day", w.level, w.app, w.mb, w.gb_day);
            for p in &w.parts { println!("    {} | {} | {:?}", p.name, p.size, p.fix) }
        }
    }
    /// needs admin: stopping the check must also stop Windows' recording
    #[test]
    #[ignore]
    fn admin_stopping_ends_the_recording() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = flag.clone();
        let j = std::thread::spawn(move || { sys::stop_with(f); check(60).err() });
        let on = || sys::run("logman.exe", &["query", "NT Kernel Logger", "-ets"]).is_ok();
        let t = std::time::Instant::now();
        while !on() { assert!(t.elapsed().as_secs() < 20, "recording never started"); std::thread::sleep(Duration::from_millis(50)) }
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(j.join().unwrap().as_deref(), Some(sys::STOPPED));
        println!("stopped after {:?}", t.elapsed());
        assert!(!on() && t.elapsed().as_secs() < 15);
    }
    /// needs admin: a known 40 MB must be measured, blocked for real, listed, and allowed again
    #[test]
    #[ignore]
    fn admin_measures_blocks_and_unblocks_a_known_writer() {
        use std::io::Write;
        let dir = Path::new(&std::env::var("ProgramData").unwrap()).join("DebloatorTestApp");
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("noisy.log");
        let f2 = f.clone();
        let j = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            let mut h = fs::File::create(&f2).unwrap();
            for _ in 0..40 { h.write_all(&vec![7u8; 1 << 20]).unwrap(); h.sync_data().unwrap(); std::thread::sleep(Duration::from_millis(50)) }
        });
        let r = check(20);
        j.join().unwrap();
        let r = r.unwrap();
        for w in &r.top { println!("{:?} {} | {:.2} MB | {} | block {:?}", w.level, w.app, w.mb, w.file, w.block) }
        println!("{:?} {:?}", r.fact, r.drives);
        let w = r.top.iter().find(|w| w.app == "DebloatorTestApp").expect("writer not found");
        let path = w.block.clone().expect("not offered for blocking");
        let t = Temp::new("admin");
        assert!(block(&t.0, &path, &w.app).unwrap().error.is_none());
        let wrote = fs::OpenOptions::new().append(true).open(&f).is_ok();
        let off = t.0.off_list(&[]).unwrap();
        let undo = t.0.undo(&[block_id(&path)]).unwrap();
        let again = fs::OpenOptions::new().append(true).open(&f).is_ok();
        fs::remove_dir_all(&dir).unwrap();
        assert!((w.mb - 40.).abs() < 2., "measured {} MB", w.mb);
        assert!(!wrote, "admin could write a blocked file");
        assert!(off.len() == 1 && off[0].cat == "SSD" && undo[0].error.is_none() && again);
        assert!(r.drives.iter().any(|d| d.wear.is_some()), "no wear reading as admin");
    }
}
