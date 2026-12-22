#![windows_subsystem = "windows"]
//! Debloator 2000: finds and switches off Windows bloat, and shows what writes to your SSD.
mod backup;
mod breakdown;
mod ssd;
mod sys;
mod tray;
mod tweaks;
mod ui;
mod update;
mod watch;

use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::ptr::null;
use windows_sys::Win32::{Foundation::*, System::Threading::*};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--check") { // the updater runs this on a new version before installing it
        std::process::exit(tweaks::read_info().and_then(|i| tweaks::all(&i)).is_ok_and(|t| !t.is_empty()) as i32 ^ 1)
    }
    let user = std::env::var("USERNAME").unwrap_or_default();
    let view_only = has("--no-admin"); // for testing the window: never elevates and never replaces your running copy
    let background = has("--background"); // started by Windows: tray icon and problem check only, no window, no admin
    if !sys::is_admin() && !view_only && !background {
        if !sys::elevate() { tray::message("Debloator 2000 needs administrator rights to read and change Windows settings. Open it again and choose Yes.") }
        return;
    }
    // a different admin account would change ITS settings and apps, not yours
    if let Some(c) = args.iter().position(|a| a == "--caller").and_then(|i| args.get(i + 1)).filter(|c| !c.eq_ignore_ascii_case(&user)) {
        return tray::message(&format!("Admin rights came from '{user}', but you are '{c}'. Start Debloator 2000 from an administrator account so changes apply to you."));
    }
    let mut quit = 0;
    if !view_only {
        // one copy at a time: a new launch asks the running one to quit. Same names as the PowerShell version, so it replaces that one too.
        unsafe {
            let ev = CreateEventW(null(), 0, 0, sys::wide("Local\\PcFixHud.Quit").as_ptr());
            let m = CreateMutexW(null(), 0, sys::wide("Local\\PcFixHud.Running").as_ptr());
            let mine = |ms| matches!(WaitForSingleObject(m, ms), WAIT_OBJECT_0 | WAIT_ABANDONED);
            if !mine(0) {
                if background { return } // the full app is open and already checks
                SetEvent(ev);
                if !mine(15000) { ResetEvent(ev); return tray::message("Debloator 2000 is already open and still working. Wait until it is finished, or right-click its tray icon > Quit Debloator 2000.") }
            }
            quit = ev as isize;
        }
        if let Ok(e) = std::env::current_exe() { let _ = std::fs::remove_file(e.with_extension("old.exe")); } // left over from the last update
    }
    let store = backup::Store::user();
    tray::NOTIFY.store(ui::choices(&store).get(ui::NOTIFICATIONS).copied().unwrap_or(true), std::sync::atomic::Ordering::SeqCst);
    tray::load_notes();
    if !view_only { // after an update, say once what changed
        let (file, now) = (store.main.join("version-seen.json"), env!("CARGO_PKG_VERSION"));
        let seen: Option<String> = backup::read_json(&file).ok();
        if seen.as_deref() != Some(now) && backup::write_json(&file, &now).is_ok() {
            std::thread::spawn(move || tray::notify(&format!("What's new in v{now}"), &update::list(&update::whats_new(seen.as_deref())), false));
        }
    }
    if background {
        tray::start(None, 0, quit);
        let mut told = String::new(); // once per version until the next sign-in
        watch::run(&store, |_| if let Ok(Some(u)) = update::check() && u.version != told {
            let (title, text) = u.news();
            tray::notify(&title, &text, false);
            told = u.version;
        })
    }
    if watch::autostart() && !view_only { let _ = watch::set_autostart(true); } // the program may have been moved
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../pcfix-192.png")).unwrap_or_default();
    let opt = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_title("Debloator 2000").with_inner_size([1280., 900.]).with_min_inner_size([980., 560.]).with_icon(icon), ..Default::default() };
    let r = eframe::run_native("Debloator 2000", opt, Box::new(move |cc| {
        if let Ok(RawWindowHandle::Win32(h)) = cc.window_handle().map(|h| h.as_raw()) { tray::start(Some(cc.egui_ctx.clone()), h.hwnd.get(), quit) }
        Ok(Box::new(ui::App::new(&cc.egui_ctx)))
    }));
    if let Err(e) = r { tray::message(&format!("The window could not be opened: {e}")) }
}
