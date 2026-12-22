//! Tray icon on its own thread: reopen, quit, and the background SSD warning. Works while the window is hidden.
use crate::{backup::{Store, read_json, write_json}, breakdown::{Group, amount}, ssd, sys::{self, Counters, DISK_WRITES, wide}, tweaks::re};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    ptr::{null, null_mut},
    sync::{Mutex, OnceLock, atomic::{AtomicBool, AtomicIsize, Ordering::SeqCst}},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{LibraryLoader::GetModuleHandleW, Threading::WaitForSingleObject},
    UI::{Shell::*, WindowsAndMessaging::*},
};

static CTX: OnceLock<egui::Context> = OnceLock::new();
static QUIT_EVENT: AtomicIsize = AtomicIsize::new(0);
static LEAVING: AtomicBool = AtomicBool::new(false);
/// true while settings are being changed: quitting then would stop halfway
pub static CHANGING: AtomicBool = AtomicBool::new(false);
/// the notification button; "Still working" ignores it because it answers your own click
pub static NOTIFY: AtomicBool = AtomicBool::new(true);
const WM_TRAY: u32 = WM_APP + 1;
const WM_LEAVE: u32 = WM_APP + 2;
static WINDOW: AtomicIsize = AtomicIsize::new(0); // the tray's own hidden window
static APP: AtomicIsize = AtomicIsize::new(0); // the app's window

pub fn running() -> bool { WINDOW.load(SeqCst) != 0 }
/// asks for a clean exit; waits until running changes are done
pub fn quit() { LEAVING.store(true, SeqCst); let w = WINDOW.load(SeqCst); if w != 0 { unsafe { PostMessageW(w as HWND, WM_LEAVE, 0, 0); } } else { std::process::exit(0) } }

/// Straight through Windows: egui does not act on messages while its window is hidden.
fn show() {
    let w = APP.load(SeqCst) as HWND;
    if w.is_null() { std::thread::spawn(sys::elevate); return } // background mode has no window: the full app replaces it
    unsafe { ShowWindow(w, if IsIconic(w) != 0 { SW_RESTORE } else { SW_SHOW }); SetForegroundWindow(w); }
    if let Some(c) = CTX.get() { c.request_repaint() }
}
pub fn hide() { unsafe { ShowWindow(APP.load(SeqCst) as HWND, SW_HIDE); } }

struct Watch { disk: Option<Counters>, hot: Vec<f64>, ticks: u32, taskbar: u32 }
thread_local!(static WATCH: RefCell<Watch> = const { RefCell::new(Watch { disk: None, hot: vec![], ticks: 0, taskbar: 0 }) });

fn data(h: HWND) -> NOTIFYICONDATAW { let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() }; d.cbSize = size_of::<NOTIFYICONDATAW>() as u32; d.hWnd = h; d.uID = 1; d }
fn put(to: &mut [u16], s: &str) { let w = wide(s); let n = w.len().min(to.len()); to[..n].copy_from_slice(&w[..n]); to[to.len() - 1] = 0; }
fn add(h: HWND) {
    unsafe {
        let mut d = data(h);
        d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = LoadImageW(GetModuleHandleW(null()), 1 as _, IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED) as _; // icon 1 is built into the exe
        put(&mut d.szTip, "Debloator 2000");
        Shell_NotifyIconW(NIM_ADD, &d);
    }
}
fn balloon(h: HWND, title: &str, text: &str, warn: bool) {
    let mut d = data(h);
    d.uFlags = NIF_INFO;
    d.dwInfoFlags = if warn { NIIF_WARNING } else { NIIF_NONE };
    put(&mut d.szInfoTitle, title);
    put(&mut d.szInfo, text);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d); }
}

pub fn in_front() -> bool { let w = APP.load(SeqCst); w != 0 && unsafe { GetForegroundWindow() } as isize == w }
/// A Windows pop-up, if they are switched on.
pub fn popup(title: &str, text: &str, warn: bool) {
    for _ in 0..50 { if running() { break } std::thread::sleep(std::time::Duration::from_millis(100)) } // the icon may still be starting
    if NOTIFY.load(SeqCst) && running() { balloon(WINDOW.load(SeqCst) as HWND, title, text, warn) }
}

/// What the bell in the app shows; kept even when pop-ups are off.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Note { pub at: String, pub title: String, pub text: String, #[serde(default)] pub warn: bool, #[serde(default)] pub read: bool, #[serde(default)] pub groups: Vec<Group> }
static NOTES: Mutex<Vec<Note>> = Mutex::new(vec![]); // newest first
fn notes_file() -> std::path::PathBuf { Store::user().main.join("notifications.json") }
fn lock() -> std::sync::MutexGuard<'static, Vec<Note>> { NOTES.lock().unwrap_or_else(|e| e.into_inner()) }
pub fn load_notes() { *lock() = tidy(read_json(&notes_file()).unwrap_or_default()) }
/// Drops old "new version" notes (the app checks again when it opens). Versions before 2.0.3 turned 10 minutes (title) and 20 seconds (the rest) into "GB a day": shows what was measured.
fn tidy(mut v: Vec<Note>) -> Vec<Note> {
    let (title, part, rate) = (re(r"about (\d+) GB a day"), re(r"([\d.]+ MB) · [\d.]+ GB/day"), re(r"(\d+) GB/day"));
    let of_day = |c: &regex::Captures, share: f64| amount(c[1].parse::<f64>().unwrap_or(0.) * 1073741824. / share);
    let short = |s: &str| rate.replace_all(&part.replace_all(s, "$1 in 20 s"), |c: &regex::Captures| format!("{} in 20 s", of_day(c, 4320.))).into_owned();
    v.retain(|n| ![&n.title, &n.text].iter().any(|s| s.starts_with("New version available")));
    for n in v.iter_mut().filter(|n| title.is_match(&n.title)) {
        n.title = title.replace(&n.title, |c: &regex::Captures| format!("about {} in 10 minutes", of_day(c, 144.))).into_owned();
        n.text = short(&n.text);
        for g in &mut n.groups { g.size = short(&g.size); for p in &mut g.parts { p.size = short(&p.size) } }
    }
    v
}
pub fn notes() -> Vec<Note> { lock().clone() }
pub fn unread() -> usize { lock().iter().filter(|n| !n.read).count() }
/// marks everything as read, or empties the list
pub fn seen(clear: bool) { let mut v = lock(); if clear { v.clear() } else { v.iter_mut().for_each(|n| n.read = true) } let _ = write_json(&notes_file(), &*v); }
fn remember(v: &mut Vec<Note>, n: Note) { v.insert(0, n); v.truncate(50) }
/// Saves it in the app's list and shows the pop-up.
pub fn notify(title: &str, text: &str, warn: bool) { notify_with(title, text, warn, vec![]) }
fn notify_with(title: &str, text: &str, warn: bool, groups: Vec<Group>) {
    { let mut v = lock(); remember(&mut v, Note { at: sys::stamp(), title: title.into(), text: text.into(), warn, read: false, groups }); let _ = write_json(&notes_file(), &*v); }
    if let Some(c) = CTX.get() { c.request_repaint() }
    popup(title, text, warn)
}

/// Says who it is: records the real writes for 20 seconds (needs admin). `bytes` is what the past hour really wrote.
fn explain(bytes: f64) {
    let top = (sys::is_admin() && !CHANGING.swap(true, SeqCst)).then(|| { let r = ssd::check(20); CHANGING.store(false, SeqCst); r }).and_then(Result::ok).map(|r| r.top).unwrap_or_default();
    let who = top.iter().take(3).map(|w| format!("{} {}", w.app, amount(w.mb * 1048576.))).collect::<Vec<_>>().join(", ");
    let text = if who.is_empty() { "If you are not downloading or recording, press Check SSD writes in the app to see who it is.".into() } else { format!("Busiest in the last 20 seconds: {who}. Open the app for the full breakdown.") };
    let groups = top.into_iter().take(4).map(|w| Group { size: format!("{} in 20 s", amount(w.mb * 1048576.)), name: w.app, parts: w.parts }).collect();
    notify_with(&format!("Heavy SSD writing: {} in the last hour", amount(bytes)), &text, true, groups);
}

/// Gets the average speed of every 10 minutes. A full hour, each part above 700 MB: gives the bytes written, once per episode.
fn heavy(hot: &mut Vec<f64>, bytes_per_second: f64) -> Option<f64> {
    let bytes = bytes_per_second * 600.;
    if bytes < 700. * 1048576. { hot.clear(); return None }
    hot.push(bytes);
    (hot.len() == 6).then(|| hot.iter().sum())
}

fn tick(h: HWND) {
    let ev = QUIT_EVENT.load(SeqCst);
    if ev != 0 && unsafe { WaitForSingleObject(ev as HANDLE, 0) } == WAIT_OBJECT_0 { LEAVING.store(true, SeqCst) } // a newer copy was opened
    if LEAVING.load(SeqCst) && !CHANGING.load(SeqCst) { unsafe { Shell_NotifyIconW(NIM_DELETE, &data(h)); } std::process::exit(0) }
    let bytes = WATCH.with_borrow_mut(|w| {
        w.ticks += 1;
        if w.ticks < 1200 { return None } // every 10 minutes
        w.ticks = 0;
        let v = w.disk.as_ref()?.read().first().copied().flatten()?;
        heavy(&mut w.hot, v)
    });
    if let Some(b) = bytes { std::thread::spawn(move || explain(b)); }
}

unsafe extern "system" fn handle(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => tick(h),
        WM_LEAVE => {
            LEAVING.store(true, SeqCst);
            if CHANGING.load(SeqCst) { balloon(h, "Still working", "Debloator 2000 closes by itself when the changes are finished.", false) }
            tick(h)
        }
        WM_TRAY => match l as u32 & 0xffff {
            WM_LBUTTONUP | NIN_BALLOONUSERCLICK => show(), // the icon, or a pop-up
            WM_RBUTTONUP => unsafe {
                let m = CreatePopupMenu();
                AppendMenuW(m, MF_STRING, 1, wide("Open Debloator 2000").as_ptr());
                AppendMenuW(m, MF_SEPARATOR, 0, null());
                AppendMenuW(m, MF_STRING, 2, wide("Quit Debloator 2000").as_ptr());
                SetMenuDefaultItem(m, 1, 0);
                let mut p = POINT { x: 0, y: 0 };
                GetCursorPos(&mut p);
                SetForegroundWindow(h); // or the menu stays open when you click elsewhere
                let pick = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY, p.x, p.y, 0, h, null());
                DestroyMenu(m);
                match pick { 1 => show(), 2 => quit(), _ => {} }
            },
            _ => {}
        },
        _ if msg != 0 && WATCH.try_with(|w| w.try_borrow().is_ok_and(|w| w.taskbar == msg)).unwrap_or(false) => add(h), // Explorer restarted
        _ => return unsafe { DefWindowProcW(h, msg, w, l) },
    }
    0
}

/// `ctx` and `app` are missing in background mode
pub fn start(ctx: Option<egui::Context>, app: isize, quit_event: isize) {
    APP.store(app, SeqCst);
    if let Some(c) = ctx { let _ = CTX.set(c); }
    QUIT_EVENT.store(quit_event, SeqCst);
    std::thread::spawn(|| unsafe {
        let (class, inst) = (wide("Debloator2000Tray"), GetModuleHandleW(null()));
        let mut c: WNDCLASSW = std::mem::zeroed();
        c.lpfnWndProc = Some(handle);
        c.hInstance = inst;
        c.lpszClassName = class.as_ptr();
        RegisterClassW(&c);
        let h = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), inst, null());
        if h.is_null() { return } // no tray: closing the window then really closes the app
        WATCH.with_borrow_mut(|w| { w.disk = Counters::new(&[DISK_WRITES]).ok(); w.taskbar = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) });
        ChangeWindowMessageFilterEx(h, WATCH.with_borrow(|w| w.taskbar), MSGFLT_ALLOW, null_mut()); // Explorer is not admin, we are
        add(h);
        WINDOW.store(h as isize, SeqCst);
        if APP.load(SeqCst) != 0 && NOTIFY.load(SeqCst) { balloon(h, "Debloator 2000 is running", "Close the window anytime. It stays in the tray: click the icon to reopen, right-click > Quit to stop.", false) }
        SetTimer(h, 1, 500, None);
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 { TranslateMessage(&m); DispatchMessageW(&m); }
    });
}

pub fn message(text: &str) { unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), wide("Debloator 2000").as_ptr(), MB_OK | MB_ICONINFORMATION); } }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::unwide;
    #[test]
    fn warns_once_after_a_full_hour_with_the_real_amount() {
        let mut hot = vec![];
        let gb = 1073741824.;
        let v: Vec<_> = [1., 1., 0., 1., 1., 1., 1., 1., 2., 1.].iter().map(|n| heavy(&mut hot, n * gb / 600.).map(|b| (b / gb).round())).collect();
        assert_eq!(v, [None, None, None, None, None, None, None, None, Some(7.), None]);
    }
    #[test]
    fn old_notes_show_what_was_measured() {
        let n = |title: &str, text: &str| Note { at: String::new(), title: title.into(), text: text.into(), warn: true, read: false, groups: vec![] };
        let mut old = n("Heavy SSD writing: about 521 GB a day", "Busiest now: Edge 80 GB/day, Claude 50 GB/day.");
        old.groups = vec![Group { name: "Edge".into(), size: "80 GB/day".into(), parts: vec![crate::breakdown::Part { name: "x".into(), size: "18.6 MB · 78.5 GB/day".into(), tip: String::new(), fix: None }] }];
        let v = tidy(vec![old, n("Debloator 2000", "New version available: v2.0.0."), n("New version available: v2.0.0", ""), n("a.exe keeps crashing", "")]);
        assert_eq!((v.len(), v[0].title.as_str(), v[0].text.as_str()), (2, "Heavy SSD writing: about 3.6 GB in 10 minutes", "Busiest now: Edge 19.0 MB in 20 s, Claude 11.9 MB in 20 s."));
        assert_eq!((v[0].groups[0].size.as_str(), v[0].groups[0].parts[0].size.as_str()), ("19.0 MB in 20 s", "18.6 MB in 20 s"));
        assert_eq!(tidy(v.clone()), v);
    }
    #[test]
    fn keeps_the_newest_notifications() {
        let mut v = vec![];
        for i in 0..60 { remember(&mut v, Note { at: String::new(), title: i.to_string(), text: String::new(), warn: false, read: false, groups: vec![] }) }
        assert_eq!((v.len(), v[0].title.as_str(), v[49].title.as_str()), (50, "59", "10"));
    }
    #[test]
    fn long_text_is_cut_safely() { let mut b = [1u16; 4]; put(&mut b, "abcdef"); assert_eq!(unwide(&b), "abc"); }
}
