//! Thin wrappers over Windows: commands, registry, services, file locks, counters.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{ffi::c_void, io, os::windows::process::CommandExt, path::PathBuf, process::Command, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Com::CoTaskMemFree, Environment::ExpandEnvironmentStringsW, Performance::*, Services::*, SystemInformation::*},
    UI::Shell::*,
};
use winreg::{RegKey, RegValue, enums::*};

pub type Res<T> = Result<T, String>;
pub fn text(e: impl std::fmt::Display) -> String { e.to_string() }
pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }
pub fn unwide(b: &[u16]) -> String { String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]) }
pub fn stamp() -> String { chrono::Local::now().format("%Y-%m-%d_%H%M%S").to_string() }
pub fn is_admin() -> bool { unsafe { IsUserAnAdmin() != 0 } }

/// Starts this program again as admin; false if you chose No.
pub fn elevate() -> bool {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let args = format!("--caller \"{}\"", std::env::var("USERNAME").unwrap_or_default());
    unsafe { ShellExecuteW(null_mut(), wide("runas").as_ptr(), wide(&exe).as_ptr(), wide(&args).as_ptr(), std::ptr::null(), 1) as isize > 32 }
}

// ---------- stopping a job: the worker thread carries its own flag and looks at it while it waits ----------
pub const STOPPED: &str = "Stopped. Nothing was changed.";
thread_local!(static STOP: std::cell::RefCell<std::sync::Arc<std::sync::atomic::AtomicBool>> = std::cell::RefCell::default());
pub fn stop_with(flag: std::sync::Arc<std::sync::atomic::AtomicBool>) { STOP.set(flag) }
pub fn check_stop() -> Res<()> { if STOP.with_borrow(|f| f.load(std::sync::atomic::Ordering::SeqCst)) { Err(STOPPED.into()) } else { Ok(()) } }
pub fn pause(seconds: u64) -> Res<()> {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    while std::time::Instant::now() < end { check_stop()?; std::thread::sleep(std::time::Duration::from_millis(50)) }
    check_stop()
}

pub fn documents() -> PathBuf {
    unsafe {
        let mut p = null_mut();
        let ok = SHGetKnownFolderPath(&FOLDERID_Documents, 0, null_mut(), &mut p) == 0 && !p.is_null();
        let dir = ok.then(|| { let n = (0..).take_while(|i| *p.add(*i) != 0).count(); String::from_utf16_lossy(std::slice::from_raw_parts(p, n)) });
        CoTaskMemFree(p as *const c_void);
        dir.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default()).join("Documents"))
    }
}

pub fn system32(exe: &str) -> String { format!("{}\\System32\\{exe}", std::env::var("SystemRoot").unwrap_or("C:\\Windows".into())) }
fn hidden(exe: &str) -> Command { let mut c = Command::new(system32(exe)); c.creation_flags(0x0800_0000); c } // no console window

pub fn run(exe: &str, args: &[&str]) -> Res<String> {
    let o = hidden(exe).args(args).output().map_err(text)?;
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() { Ok(out) } else { Err(format!("{exe} failed: {out} {}", String::from_utf8_lossy(&o.stderr).trim())) }
}

/// For the few things Windows only offers through PowerShell (Store apps, scheduled tasks, restore points, drive health).
/// Values go in as environment variables, never pasted into the script.
pub fn ps(script: &str, vars: &[(&str, &str)]) -> Res<String> {
    let full = format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=New-Object Text.UTF8Encoding $false; try {{ {script} }} catch {{ [Console]::Error.Write($_.Exception.Message); exit 1 }}");
    let o = hidden("WindowsPowerShell\\v1.0\\powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full])
        .envs(vars.iter().copied()).output().map_err(text)?;
    if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).trim().to_string()) }
    else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

// ---------- registry, with PowerShell-style paths (HKLM:\...) so old backups stay readable ----------
fn split(path: &str) -> Res<(RegKey, &str)> {
    let (root, sub) = path.split_once(":\\").ok_or("bad registry path")?;
    Ok((RegKey::predef(match root { "HKLM" => HKEY_LOCAL_MACHINE, "HKCU" => HKEY_CURRENT_USER, _ => return Err(format!("unknown registry root {root}")) }), sub))
}
pub fn reg_open(path: &str) -> Option<RegKey> { let (r, s) = split(path).ok()?; r.open_subkey(s).ok() }
pub fn reg_str(path: &str, name: &str) -> Option<String> { reg_open(path)?.get_value(name).ok() }

pub fn reg_read(path: &str, name: &str) -> Res<Option<(String, Value)>> {
    let Some(k) = reg_open(path) else { return Ok(None) };
    let v = match k.get_raw_value(name) { Ok(v) => v, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None), Err(e) => return Err(text(e)) };
    let b = &v.bytes;
    let units = || b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>();
    Ok(Some(match v.vtype {
        REG_DWORD => ("DWord".into(), i32::from_le_bytes(b.get(..4).and_then(|x| x.try_into().ok()).ok_or("bad number")?).into()),
        REG_QWORD => ("QWord".into(), i64::from_le_bytes(b.get(..8).and_then(|x| x.try_into().ok()).ok_or("bad number")?).into()),
        REG_SZ => ("String".into(), unwide(&units()).into()),
        REG_EXPAND_SZ => ("ExpandString".into(), unwide(&units()).into()),
        REG_MULTI_SZ => ("MultiString".into(), String::from_utf16_lossy(&units()).split('\0').filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>().into()),
        REG_BINARY => ("Binary".into(), b.to_vec().into()),
        _ => return Err("this registry type is not supported".into()),
    }))
}

pub fn reg_write(path: &str, name: &str, kind: &str, v: &Value) -> Res<()> {
    let bad = || format!("bad value for {name}");
    let sz = |s: &str| wide(s).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
    let (bytes, vtype) = match kind {
        "DWord" => ((v.as_i64().ok_or_else(bad)? as u32).to_le_bytes().to_vec(), REG_DWORD),
        "QWord" => (v.as_i64().ok_or_else(bad)?.to_le_bytes().to_vec(), REG_QWORD),
        "String" => (sz(v.as_str().ok_or_else(bad)?), REG_SZ),
        "ExpandString" => (sz(v.as_str().ok_or_else(bad)?), REG_EXPAND_SZ),
        "MultiString" => {
            let list: Vec<&str> = match v { Value::Array(a) => a.iter().filter_map(Value::as_str).collect(), _ => v.as_str().into_iter().collect() };
            (sz(&list.iter().map(|s| format!("{s}\0")).collect::<String>()), REG_MULTI_SZ)
        }
        "Binary" => {
            let one = |x: &Value| x.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or_else(bad);
            (match v { Value::Array(a) => a.iter().map(one).collect::<Res<Vec<u8>>>()?, x => vec![one(x)?] }, REG_BINARY)
        }
        _ => return Err(format!("unknown registry type {kind}")),
    };
    let (root, sub) = split(path)?;
    let (k, _) = root.create_subkey_with_flags(sub, KEY_READ | KEY_WRITE).map_err(text)?;
    k.set_raw_value(name, &RegValue { bytes: bytes.into(), vtype }).map_err(text)
}
pub fn reg_delete(path: &str, name: &str) -> Res<()> {
    let (root, sub) = split(path)?;
    match root.open_subkey_with_flags(sub, KEY_READ | KEY_WRITE).and_then(|k| k.delete_value(name)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(text(e)),
        _ => Ok(()),
    }
}

// ---------- file locks: a "nobody may write" rule on one file ----------
const LOCK: u32 = 6; // FILE_WRITE_DATA | FILE_APPEND_DATA
struct Dacl { sd: PSECURITY_DESCRIPTOR, acl: *mut ACL }
impl Drop for Dacl { fn drop(&mut self) { unsafe { LocalFree(self.sd as _); } } }
fn win(code: u32) -> Res<()> { if code == 0 { Ok(()) } else { Err(text(io::Error::from_raw_os_error(code as i32))) } }
fn dacl(path: &str) -> Res<Dacl> {
    let mut d = Dacl { sd: null_mut(), acl: null_mut() };
    win(unsafe { GetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut d.acl, null_mut(), &mut d.sd) })?;
    Ok(d)
}
#[repr(align(4))]
struct Sid([u8; 68]);
fn everyone() -> Sid { let (mut sid, mut n) = (Sid([0; 68]), 68u32); unsafe { CreateWellKnownSid(WinWorldSid, null_mut(), sid.0.as_mut_ptr() as _, &mut n); } sid }
/// Index of our own deny rule: exactly Everyone, exactly write + append, set on the file itself.
fn lock_rule(d: &Dacl) -> Option<u32> {
    if d.acl.is_null() { return None }
    let mut sid = everyone();
    unsafe {
        (0..(*d.acl).AceCount as u32).find(|i| {
            let mut p: *mut c_void = null_mut();
            if GetAce(d.acl, *i, &mut p) == 0 { return false }
            let a = p as *const ACCESS_DENIED_ACE; // type 1 = deny, flag 0x10 = inherited
            (*a).Header.AceType == 1 && (*a).Header.AceFlags & 0x10 == 0 && (*a).Mask == LOCK && EqualSid(&raw const (*a).SidStart as _, sid.0.as_mut_ptr() as _) != 0
        })
    }
}
pub fn is_locked(path: &str) -> bool { dacl(path).is_ok_and(|d| lock_rule(&d).is_some()) }
fn set_dacl(path: &str, acl: *const ACL) -> Res<()> { win(unsafe { SetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), acl, null_mut()) }) }
pub fn lock(path: &str) -> Res<()> {
    let d = dacl(path)?;
    if d.acl.is_null() { return Err("this file has no access rules to extend".into()) }
    if lock_rule(&d).is_some() { return Ok(()) }
    let mut sid = everyone();
    unsafe {
        let ea = EXPLICIT_ACCESS_W { grfAccessPermissions: LOCK, grfAccessMode: DENY_ACCESS, grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W { pMultipleTrustee: null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: sid.0.as_mut_ptr() as _ } };
        let mut acl = null_mut();
        win(SetEntriesInAclW(1, &ea, d.acl, &mut acl))?;
        let r = set_dacl(path, acl);
        LocalFree(acl as _);
        r
    }
}
pub fn unlock(path: &str) -> Res<()> {
    let d = dacl(path)?;
    let Some(i) = lock_rule(&d) else { return Ok(()) };
    if unsafe { DeleteAce(d.acl, i) } == 0 { return Err(text(io::Error::last_os_error())) }
    set_dacl(path, d.acl)
}

// ---------- program details ----------
pub fn expand(s: &str) -> String {
    let mut b = vec![0u16; 8192];
    let n = unsafe { ExpandEnvironmentStringsW(wide(s).as_ptr(), b.as_mut_ptr(), b.len() as u32) };
    if n == 0 || n as usize > b.len() { s.into() } else { unwide(&b) }
}
/// (product, description, company) from a program file
pub fn file_info(path: &str) -> Option<(String, String, String)> {
    unsafe {
        let p = wide(path);
        let n = GetFileVersionInfoSizeW(p.as_ptr(), null_mut());
        if n == 0 { return None }
        let mut buf = vec![0u32; n as usize / 4 + 1];
        if GetFileVersionInfoW(p.as_ptr(), 0, n, buf.as_mut_ptr() as _) == 0 { return None }
        let get = |key: &str| -> Option<(*const u16, u32)> {
            let (mut v, mut len) = (null_mut(), 0u32);
            (VerQueryValueW(buf.as_ptr() as _, wide(key).as_ptr(), &mut v, &mut len) != 0 && len > 0).then_some((v as *const u16, len))
        };
        let (t, tl) = get("\\VarFileInfo\\Translation")?;
        if tl < 4 { return None }
        let lang = format!("{:04x}{:04x}", *t, *t.add(1));
        let s = |f: &str| get(&format!("\\StringFileInfo\\{lang}\\{f}")).map(|(p, l)| unwide(std::slice::from_raw_parts(p, l as usize)).trim().to_string()).unwrap_or_default();
        Some((s("ProductName"), s("FileDescription"), s("CompanyName")))
    }
}
/// ("\Device\HarddiskVolume3", "C:") for every drive letter
pub fn volumes() -> Vec<(String, String)> {
    (b'A'..=b'Z').filter_map(|c| {
        let d = format!("{}:", c as char);
        let mut b = [0u16; 512];
        (unsafe { QueryDosDeviceW(wide(&d).as_ptr(), b.as_mut_ptr(), 512) } != 0).then(|| (unwide(&b), d))
    }).collect()
}

// ---------- performance counters (these English names work on every Windows language) ----------
pub struct Counters { query: PDH_HQUERY, items: Vec<PDH_HCOUNTER> }
impl Counters {
    pub fn new(paths: &[&str]) -> Res<Self> {
        let mut c = Counters { query: null_mut(), items: vec![] };
        unsafe {
            if PdhOpenQueryW(null_mut(), 0, &mut c.query) != 0 { return Err("Windows performance counters are not available".into()) }
            for p in paths {
                let mut h = null_mut();
                if PdhAddEnglishCounterW(c.query, wide(p).as_ptr(), 0, &mut h) != 0 { return Err(format!("counter {p} is not available")) }
                c.items.push(h);
            }
            PdhCollectQueryData(c.query);
        }
        Ok(c)
    }
    /// averages since the last call
    pub fn read(&self) -> Vec<Option<f64>> {
        unsafe {
            PdhCollectQueryData(self.query);
            self.items.iter().map(|h| {
                let mut v: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
                (PdhGetFormattedCounterValue(*h, PDH_FMT_DOUBLE, null_mut(), &mut v) == 0).then(|| v.Anonymous.doubleValue)
            }).collect()
        }
    }
}
impl Drop for Counters { fn drop(&mut self) { if !self.query.is_null() { unsafe { PdhCloseQuery(self.query); } } } }
pub const DISK_WRITES: &str = "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec";

fn running_services() -> Option<u32> {
    unsafe {
        let m = OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_ENUMERATE_SERVICE);
        if m.is_null() { return None }
        let (mut need, mut n, mut resume) = (0u32, 0u32, 0u32);
        EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, null_mut(), 0, &mut need, &mut n, &mut resume, null_mut());
        let mut b = vec![0u64; need as usize / 8 + 1024];
        resume = 0;
        let ok = EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, b.as_mut_ptr() as _, (b.len() * 8) as u32, &mut need, &mut n, &mut resume, null_mut());
        CloseServiceHandle(m);
        (ok != 0).then_some(n)
    }
}

/// One before/after measurement. Field names match the backups the PowerShell version wrote.
#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct Snapshot {
    pub at: Option<String>,
    pub seconds: u64,
    #[serde(rename = "diskMBps")] pub disk_mbps: Option<f64>,
    pub cpu_pct: Option<f64>,
    #[serde(rename = "ramGB")] pub ram_gb: Option<f64>,
    pub processes: Option<f64>,
    pub services: Option<f64>,
    pub startup_on: Option<f64>,
    pub bloat_apps: Option<f64>,
}
pub fn round(v: f64, d: i32) -> f64 { (v * 10f64.powi(d)).round() / 10f64.powi(d) }
pub fn snapshot(seconds: u64, startup_on: usize, bloat_apps: usize) -> Res<Snapshot> {
    let c = Counters::new(&[DISK_WRITES, "\\Processor(_Total)\\% Processor Time", "\\System\\Processes"]).ok();
    pause(seconds)?;
    let v = c.map(|c| c.read()).unwrap_or(vec![None; 3]);
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    let mem = unsafe { GlobalMemoryStatusEx(&mut m) } != 0;
    Ok(Snapshot {
        at: Some(chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()), seconds,
        disk_mbps: v[0].map(|x| round(x / 1048576., 2)), cpu_pct: v[1].map(|x| round(x, 1)), processes: v[2],
        ram_gb: mem.then(|| round((m.ullTotalPhys - m.ullAvailPhys) as f64 / 1073741824., 2)),
        services: running_services().map(f64::from), startup_on: Some(startup_on as f64), bloat_apps: Some(bloat_apps as f64),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registry_values_survive_a_round_trip() {
        let p = "HKCU:\\Software\\Debloator2000Test";
        for (kind, v) in [("DWord", json!(5)), ("DWord", json!(-1)), ("QWord", json!(1i64 << 40)), ("String", json!("h\u{e9}llo")), ("ExpandString", json!("%TEMP%\\x")),
            ("MultiString", json!(["a", "b"])), ("Binary", json!([2, 0, 255]))] {
            reg_write(p, "v", kind, &v).unwrap();
            assert_eq!(reg_read(p, "v").unwrap(), Some((kind.to_string(), v)));
        }
        reg_delete(p, "v").unwrap();
        reg_delete(p, "v").unwrap(); // deleting twice is fine
        assert_eq!(reg_read(p, "v").unwrap(), None);
        assert!(reg_write(p, "v", "Binary", &json!([999])).is_err());
        RegKey::predef(HKEY_CURRENT_USER).delete_subkey("Software\\Debloator2000Test").unwrap();
    }

    #[test]
    fn lock_stops_writes_and_unlock_allows_them() {
        let f = std::env::temp_dir().join(format!("debloator-lock-{}.log", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        let p = f.to_str().unwrap();
        assert!(!is_locked(p));
        lock(p).unwrap();
        lock(p).unwrap();
        let wrote = std::fs::OpenOptions::new().append(true).open(&f).is_ok();
        let read = std::fs::read_to_string(&f);
        let locked = is_locked(p);
        unlock(p).unwrap();
        assert!(locked && !wrote, "locked file was writable");
        assert_eq!(read.unwrap(), "x");
        assert!(!is_locked(p));
        std::fs::write(&f, "y").unwrap();
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn a_stopped_job_ends_at_once() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = flag.clone();
        let t = std::time::Instant::now();
        let j = std::thread::spawn(move || { stop_with(f); snapshot(30, 0, 0).unwrap_err() });
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(j.join().unwrap(), STOPPED);
        assert!(t.elapsed().as_secs() < 5 && check_stop().is_ok(), "only the stopped thread may end");
    }
    #[test]
    fn counters_and_memory_are_read() {
        let s = snapshot(1, 0, 0).unwrap();
        assert!(s.disk_mbps.is_some() && s.cpu_pct.is_some() && s.processes.unwrap() > 10. && s.services.unwrap() > 10. && s.ram_gb.unwrap() > 0.5, "{s:?}");
    }
}
