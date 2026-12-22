//! Backups, apply, undo, restore and before/after. Same folders and files as the PowerShell version.
use crate::{
    sys::{self, Res, Snapshot, text},
    tweaks::{self, Change, Info, State, Status, Tweak},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::{BTreeSet, BTreeMap, HashSet}, fs, path::{Path, PathBuf}};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Entry { pub id: String, pub change: Change, pub state: State }
pub struct Applied { pub at: String, pub entries: Vec<Entry> }
pub struct Outcome { pub id: String, pub error: Option<String> }
#[derive(Clone, Debug)]
pub struct OffItem { pub id: String, pub cat: &'static str, pub undo: bool, pub at: String, pub what: String, pub app: String, pub co: String, pub off: bool }
#[derive(Clone, Debug)]
pub struct LastBackup { pub name: String, pub dir: PathBuf, pub changes: usize }

/// `ssd` is apart from `main`, so "Restore last backup" always means your last apply.
#[derive(Clone)]
pub struct Store { pub main: PathBuf, pub ssd: PathBuf }

pub fn read_json<T: DeserializeOwned>(p: &Path) -> Res<T> {
    let s = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(s.trim_start_matches('\u{feff}')).map_err(|e| format!("{}: {e}", p.display()))
}
/// Written next to the target and moved into place, so a crash never leaves half a file. The BOM lets PowerShell 5.1 read it too.
pub fn write_json(p: &Path, v: &impl Serialize) -> Res<()> {
    fs::create_dir_all(p.parent().ok_or("bad path")?).map_err(text)?;
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, format!("\u{feff}{}", serde_json::to_string_pretty(v).map_err(text)?)).map_err(text)?;
    fs::rename(&tmp, p).map_err(text)
}
fn read_entries(dir: &Path) -> Res<Vec<Entry>> { // PowerShell wrote a lone change as an object, not a list
    #[derive(Deserialize)] #[serde(untagged)] enum OneOrMany { Many(Vec<Entry>), One(Entry) }
    Ok(match read_json(&dir.join("state.json"))? { OneOrMany::Many(v) => v, OneOrMany::One(e) => vec![e] })
}

impl Store {
    pub fn user() -> Self { let d = sys::documents(); Store { main: d.join("PcFix-Backups"), ssd: d.join("PcFix-SsdGuard") } }

    /// complete and not yet restored, oldest first; a folder without state.json is a crashed run
    fn dirs(root: &Path) -> Vec<(String, PathBuf)> {
        let mut v: Vec<_> = fs::read_dir(root).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .filter(|(_, p)| p.join("state.json").is_file() && !p.join("restored.txt").exists()).collect();
        v.sort();
        v
    }
    pub fn last(&self) -> Option<LastBackup> {
        Self::dirs(&self.main).into_iter().rev().find_map(|(name, dir)| read_entries(&dir).ok().map(|e| LastBackup { name, changes: e.len(), dir }))
    }
    fn undone(&self) -> Res<BTreeMap<String, String>> { let f = self.main.join("undone.json"); if f.exists() { read_json(&f) } else { Ok(BTreeMap::new()) } }

    /// What to undo per id. A change applied twice is in two backups; only the OLDEST since its last undo holds your original setting.
    pub fn applied(&self) -> Res<BTreeMap<String, Applied>> {
        let undone = self.undone()?;
        let (mut map, mut seen) = (BTreeMap::<String, Applied>::new(), HashSet::new());
        let mut dirs = Self::dirs(&self.main);
        dirs.extend(Self::dirs(&self.ssd));
        dirs.sort();
        for (name, dir) in dirs {
            let Ok(entries) = read_entries(&dir) else { continue }; // one damaged backup must not hide the others
            for e in entries.into_iter().filter(|e| undone.get(&e.id).is_none_or(|u| name > *u)) {
                let a = map.entry(e.id.clone()).or_insert_with(|| Applied { at: name.clone(), entries: vec![] });
                a.at = name.clone();
                if seen.insert(format!("{}|{}", e.id, e.change.key())) { a.entries.push(e) }
            }
        }
        Ok(map)
    }

    /// ids seen off by the background check, so it notices when one is on again
    pub fn was_off(&self) -> BTreeSet<String> { read_json(&self.main.join("was-off.json")).unwrap_or_default() }
    pub fn set_was_off(&self, v: &BTreeSet<String>) { if *v != self.was_off() { let _ = write_json(&self.main.join("was-off.json"), v); } }
    /// what you turn back on yourself is not news
    fn forget(&self, done: &[Outcome]) { let mut v = self.was_off(); for o in done.iter().filter(|o| o.error.is_none()) { v.remove(&o.id); } self.set_was_off(&v) }

    pub fn undo(&self, ids: &[String]) -> Res<Vec<Outcome>> {
        let map = self.applied()?;
        let mut undone = self.undone()?;
        let out: Vec<_> = ids.iter().map(|id| {
            let r = match map.get(id) {
                Some(a) => a.entries.iter().rev().try_for_each(|e| e.change.undo(&e.state)),
                None => Err("no backup holds this change (it was already off before)".into()),
            };
            if r.is_ok() { undone.insert(id.clone(), sys::stamp()); }
            Outcome { id: id.clone(), error: r.err() }
        }).collect();
        write_json(&self.main.join("undone.json"), &undone)?;
        self.forget(&out);
        Ok(out)
    }

    /// the backup id that holds the block of this file; the PowerShell version used shorter ids
    pub fn lock_id(&self, file: &str) -> Res<String> {
        self.applied()?.into_iter().find(|(_, a)| a.entries.iter().any(|e| matches!(&e.change, Change::Lock { path, .. } if path.eq_ignore_ascii_case(file)))).map(|x| x.0).ok_or("No backup holds this block.".into())
    }

    pub fn restore(&self) -> Res<Vec<Outcome>> {
        let last = self.last().ok_or("There is no backup to restore.")?;
        let out: Vec<_> = read_entries(&last.dir)?.iter().rev().map(|e| Outcome { id: e.id.clone(), error: e.change.undo(&e.state).err() }).collect();
        self.forget(&out);
        // apps that only the Store can bring back do not keep the backup open
        if out.iter().all(|o| o.error.is_none() || o.id.starts_with("app-")) { fs::write(last.dir.join("restored.txt"), sys::stamp()).map_err(text)? }
        Ok(out)
    }

    /// Saves the current state of every change first; nothing is touched if that fails.
    pub fn save(&self, root: &Path, changes: &[(String, Change)], info: &Info) -> Res<PathBuf> {
        let entries = changes.iter().map(|(id, c)| Ok(Entry { id: id.clone(), change: c.clone(), state: c.state(info)? })).collect::<Res<Vec<_>>>()?;
        let dir = root.join(sys::stamp());
        if dir.exists() { return Err("A backup was made this very second. Try again.".into()) }
        write_json(&dir.join("state.json"), &entries)?;
        Ok(dir)
    }

    pub fn apply(&self, ids: &[String], say: &dyn Fn(&str)) -> Res<(Vec<Outcome>, bool)> {
        say("Reading the current settings");
        let info = tweaks::read_info()?; // fresh, so the backup holds what is true right now
        let all = tweaks::all(&info)?;
        let todo: Vec<&Tweak> = all.iter().filter(|t| t.status != Status::Done && ids.contains(&t.id)).collect();
        if todo.is_empty() { return Ok((vec![], false)) }
        say("Creating a Windows restore point");
        let point = sys::ps("$WarningPreference='Stop'; Checkpoint-Computer -Description 'Debloator 2000 before changes' -RestorePointType MODIFY_SETTINGS", &[]).is_ok();
        say("Backing up");
        let changes: Vec<_> = todo.iter().flat_map(|t| t.changes.iter().map(|c| (t.id.clone(), c.clone()))).collect();
        let dir = self.save(&self.main, &changes, &info)?;
        say("Measuring the before state for 15 seconds");
        let (s, b) = counts(&all);
        let _ = sys::snapshot(15, s, b).and_then(|x| write_json(&dir.join("before.json"), &x)); // only Before/After needs it
        let out = todo.iter().map(|t| { say(&format!("Applying: {}", t.what)); Outcome { id: t.id.clone(), error: t.changes.iter().try_for_each(Change::apply).err() } }).collect();
        Ok((out, point))
    }

    /// everything that is off now: our changes (undoable), then ones that were already off before
    pub fn off_list(&self, all: &[Tweak]) -> Res<Vec<OffItem>> {
        let map = self.applied()?;
        let mut v = vec![];
        for (id, a) in &map {
            let Some(first) = a.entries.first() else { continue };
            if let Change::Lock { path, app } = &first.change {
                if sys::is_locked(path) { v.push(OffItem { id: id.clone(), cat: "SSD", undo: true, at: a.at.clone(), what: format!("Writes blocked: {path}"), app: app.clone(), co: crate::ssd::writer(path).1, off: true }) }
                continue;
            }
            v.push(match all.iter().find(|t| t.id == *id) {
                Some(t) => OffItem { id: id.clone(), cat: t.cat, undo: true, at: a.at.clone(), what: t.what.clone(), app: t.app.clone(), co: t.co.clone(), off: t.status == Status::Done },
                None => { let (cat, what, app, co) = tweaks::describe(id, &first.change); OffItem { id: id.clone(), cat, undo: true, at: a.at.clone(), what, app, co, off: true } } // an app missing from the list is removed
            });
        }
        v.extend(all.iter().filter(|t| t.status == Status::Done && !map.contains_key(&t.id))
            .map(|t| OffItem { id: t.id.clone(), cat: t.cat, undo: false, at: String::new(), what: t.what.clone(), app: t.app.clone(), co: t.co.clone(), off: true }));
        let rank = |c: &str| ["NVIDIA", "Microsoft", "Apps", "Startup", "SSD"].iter().position(|x| *x == c);
        v.sort_by(|a, b| rank(a.cat).cmp(&rank(b.cat)).then_with(|| a.what.cmp(&b.what)));
        Ok(v)
    }

    pub fn compare(&self) -> Res<Compare> {
        let last = self.last().ok_or("Nothing to compare yet: apply a change first.")?;
        let applied = chrono::NaiveDateTime::parse_from_str(&last.name, "%Y-%m-%d_%H%M%S").map_err(|_| "The last backup folder was renamed.")?;
        let all = tweaks::all(&tweaks::read_info()?)?;
        let mut changed: Vec<(String, bool)> = vec![];
        let (mut seen, mut apps, mut startups) = (HashSet::new(), 0., 0.);
        for e in read_entries(&last.dir)? {
            if !seen.insert(e.id.clone()) { continue }
            if e.id.starts_with("app-") { apps += 1. }
            if e.id.starts_with("start-") { startups += 1. }
            changed.push(match all.iter().find(|t| t.id == e.id) { Some(t) => (t.what.clone(), t.status == Status::Done), None => (tweaks::describe(&e.id, &e.change).1, true) });
        }
        let (s, b) = counts(&all);
        let after = sys::snapshot(15, s, b)?;
        // the very first runs saved no before-measurement: rebuild what the backup proves, leave the rest unknown
        let before: Snapshot = read_json(&last.dir.join("before.json"))
            .unwrap_or_else(|_| Snapshot { startup_on: after.startup_on.map(|x| x + startups), bloat_apps: after.bloat_apps.map(|x| x + apps), ..Default::default() });
        let boots = boot_times();
        let median = |f: &dyn Fn(&Boot) -> bool, g: &dyn Fn(&Boot) -> f64| { let mut v: Vec<f64> = boots.iter().filter(|b| f(b)).map(g).collect(); v.sort_by(f64::total_cmp); (!v.is_empty()).then(|| v[(v.len() - 1) / 2]) };
        let (old, new): (&dyn Fn(&Boot) -> bool, &dyn Fn(&Boot) -> bool) = (&|b| b.at < applied, &|b| b.at > applied);
        let rows = vec![
            Row::new("Boot to desktop", "s", median(old, &|b| b.desktop), median(new, &|b| b.desktop)),
            Row::new("Boot until fully ready", "s", median(old, &|b| b.total), median(new, &|b| b.total)),
            Row::new("Startup apps on", "", before.startup_on, after.startup_on),
            Row::new("Removable apps installed", "", before.bloat_apps, after.bloat_apps),
            Row::new("Disk writes", "MB/s", before.disk_mbps, after.disk_mbps),
            Row::new("CPU use", "%", before.cpu_pct, after.cpu_pct),
            Row::new("RAM in use", "GB", before.ram_gb, after.ram_gb),
            Row::new("Running processes", "", before.processes, after.processes),
            Row::new("Running services", "", before.services, after.services),
        ];
        Ok(Compare { applied: last.name, before_at: before.at, rows, changed })
    }
}
fn counts(all: &[Tweak]) -> (usize, usize) { let n = |c: &str| all.iter().filter(|t| t.cat == c && t.status != Status::Done).count(); (n("Startup"), n("Apps")) }

pub struct Compare { pub applied: String, pub before_at: Option<String>, pub rows: Vec<Row>, pub changed: Vec<(String, bool)> }
/// `better` is in percent; for every row, lower is better.
pub struct Row { pub name: &'static str, pub unit: &'static str, pub before: Option<f64>, pub after: Option<f64>, pub better: Option<f64> }
impl Row {
    fn new(name: &'static str, unit: &'static str, before: Option<f64>, after: Option<f64>) -> Self {
        let better = before.zip(after).filter(|(b, _)| *b != 0.).map(|(b, a)| sys::round((b - a) / b * 100., 1));
        Row { name, unit, before, after, better }
    }
}

struct Boot { at: chrono::NaiveDateTime, desktop: f64, total: f64 }
fn boot_times() -> Vec<Boot> { // Windows' own boot log; admin-only, so it may be empty
    sys::run("wevtutil.exe", &["qe", "Microsoft-Windows-Diagnostics-Performance/Operational", "/q:*[System[(EventID=100)]]", "/c:30", "/rd:true", "/f:xml"]).map(|x| parse_boots(&x)).unwrap_or_default()
}
fn parse_boots(xml: &str) -> Vec<Boot> {
    xml.split("</Event>").filter_map(|e| {
        let between = |a: &str, b: char| e.split_once(a).and_then(|x| x.1.split(b).next()).map(str::to_string);
        let sec = |n: &str| between(&format!("Name='{n}'>"), '<').and_then(|v| v.parse::<f64>().ok()).map(|ms| sys::round(ms / 1000., 1));
        let at = chrono::DateTime::parse_from_rfc3339(&between("SystemTime='", '\'')?).ok()?.with_timezone(&chrono::Local).naive_local();
        Some(Boot { at, desktop: sec("MainPathBootTime")?, total: sec("BootTime")? })
    }).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    pub struct Temp(pub Store);
    impl Temp { pub fn new(n: &str) -> Self { let d = std::env::temp_dir().join(format!("debloator-{n}-{}", std::process::id())); let _ = fs::remove_dir_all(&d); Temp(Store { main: d.join("main"), ssd: d.join("ssd") }) } }
    impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(self.0.main.parent().unwrap()); } }
    fn put(s: &Store, name: &str, v: Option<i64>) {
        let d = s.main.join(name);
        fs::create_dir_all(&d).unwrap();
        if let Some(v) = v { fs::write(d.join("state.json"), json!({"Id": "x", "Change": {"T": "Reg", "Path": "HKCU:\\a", "Name": "b", "Value": 1, "Type": "DWord"}, "State": {"Exists": true, "Value": v, "Type": "DWord"}}).to_string()).unwrap() }
    }
    fn original(s: &Store) -> Option<i64> { s.applied().unwrap().get("x").map(|a| { assert_eq!(a.entries.len(), 1); a.entries[0].state.value.as_ref().unwrap().as_i64().unwrap() }) }

    #[test]
    fn undo_goes_back_to_the_original_value() {
        let t = Temp::new("undo"); let s = &t.0;
        put(s, "2001-01-01_000000", Some(5)); put(s, "2001-01-02_000000", Some(1)); put(s, "2001-01-03_000000", None);
        assert_eq!(original(s), Some(5), "applying twice must not lose the original");
        assert_eq!(s.last().unwrap().name, "2001-01-02_000000", "an unfinished backup must be skipped");
        write_json(&s.main.join("undone.json"), &json!({"x": "2001-01-02_000000"})).unwrap();
        assert_eq!(original(s), None, "undone changes must leave the list");
        put(s, "2001-01-05_000000", Some(7));
        assert_eq!(original(s), Some(7));
        fs::write(s.main.join("2001-01-05_000000/restored.txt"), "x").unwrap();
        assert_eq!(original(s), None);
        assert_eq!(s.last().unwrap().name, "2001-01-02_000000");
    }

    #[test]
    fn a_new_pc_without_backups_works() {
        let t = Temp::new("fresh"); let s = &t.0;
        assert!(s.last().is_none() && s.applied().unwrap().is_empty() && s.off_list(&[]).unwrap().is_empty());
        assert!(s.restore().is_err() && s.compare().is_err() && s.undo(&["x".into()]).unwrap()[0].error.is_some());
    }
    #[test]
    fn damaged_backup_does_not_hide_the_others() {
        let t = Temp::new("damaged"); let s = &t.0;
        put(s, "2001-01-01_000000", Some(5)); put(s, "2001-01-02_000000", None);
        fs::write(s.main.join("2001-01-02_000000/state.json"), "{ half").unwrap();
        assert_eq!(original(s), Some(5));
        assert_eq!(s.last().unwrap().name, "2001-01-01_000000");
    }

    #[test]
    fn a_real_change_is_saved_applied_undone_and_restored() {
        let t = Temp::new("real"); let s = &t.0;
        let p = "HKCU:\\Software\\Debloator2000Real";
        let get = |n: &str| sys::reg_read(p, n).unwrap().map(|x| x.1);
        sys::reg_write(p, "old", "DWord", &json!(5)).unwrap();
        let ch = |n: &str| ("x".to_string(), Change::Reg { path: p.into(), name: n.into(), value: json!(1), r#type: "DWord".into() });
        let cs = [ch("old"), ch("new")];
        let go = || { let d = s.save(&s.main, &cs, &Info::default()).unwrap(); for c in &cs { c.1.apply().unwrap() } d };
        go();
        assert_eq!((get("old"), get("new")), (Some(json!(1)), Some(json!(1))));
        assert!(s.undo(&["x".into()]).unwrap()[0].error.is_none());
        assert_eq!((get("old"), get("new")), (Some(json!(5)), None));
        assert!(s.applied().unwrap().is_empty());
        assert!(s.undo(&["x".into()]).unwrap()[0].error.is_some(), "nothing left to undo");
        while s.main.join(sys::stamp()).exists() || s.undone().unwrap()["x"] == sys::stamp() { std::thread::sleep(std::time::Duration::from_millis(50)) }
        go();
        assert!(s.restore().unwrap().iter().all(|o| o.error.is_none()));
        assert_eq!((get("old"), get("new")), (Some(json!(5)), None));
        sys::reg_delete(p, "old").unwrap();
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey("Software\\Debloator2000Real").unwrap();
    }

    #[test]
    fn reads_boot_log() {
        let x = "<Event><System><TimeCreated SystemTime='2026-12-15T04:00:00.1234567Z'/></System><EventData><Data Name='BootTime'>45678</Data><Data Name='MainPathBootTime'>12340</Data></EventData></Event>";
        let b = parse_boots(x);
        assert_eq!((b.len(), b[0].desktop, b[0].total), (1, 12.3, 45.7));
    }
    /// compares with the PowerShell version: prints what this PC's scan finds, changes nothing
    #[test]
    #[ignore]
    fn dump_scan() {
        let all = tweaks::all(&tweaks::read_info().unwrap()).unwrap();
        for t in &all { println!("T|{}|{}|{:?}|{}|{}|{}|{:?}", t.id, t.cat, t.status, t.rec, t.app, t.co, t.verdict) }
        let s = Store::user();
        for o in s.off_list(&all).unwrap() { println!("O|{}|{}|{}|{}|{}", o.id, o.undo, o.at, o.app, o.off) }
        let l = s.last().unwrap();
        println!("L|{}|{}", l.name, l.changes);
    }
    #[test]
    fn percent_is_positive_when_lower() { assert_eq!((Row::new("", "", Some(13.), Some(10.)).better, Row::new("", "", Some(0.), Some(1.)).better, Row::new("", "", None, Some(1.)).better), (Some(23.1), None, None)); }
}
