//! The window. All slow work runs on a worker thread and reports back through a channel.
use crate::{
    backup::{self, Compare, LastBackup, OffItem, Outcome, Store},
    breakdown::{Fix, Part, amount},
    ssd::{self, Kind, Level, Report},
    sys::{self, Res},
    tray,
    tweaks::{self, Drive, Status, Tweak, Verdict},
    update::{self, Update},
    watch::{self, Issue},
};
use eframe::egui::{self, Align, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, RichText, Sense, Stroke, StrokeKind, Ui, vec2};
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    time::Instant,
    sync::{Arc, atomic::{AtomicBool, Ordering::SeqCst}, mpsc::{Receiver, Sender, channel}},
};

const BG: Color32 = Color32::from_rgb(0x0A, 0x0E, 0x13);
const PANEL: Color32 = Color32::from_rgb(0x0F, 0x15, 0x1C);
const LINE: Color32 = Color32::from_rgb(0x1C, 0x27, 0x33);
const LINE2: Color32 = Color32::from_rgb(0x2A, 0x3A, 0x4A);
const TEXT: Color32 = Color32::from_rgb(0xE6, 0xED, 0xF3);
const MUTED: Color32 = Color32::from_rgb(0x8B, 0x9B, 0xAD);
const SOFT: Color32 = Color32::from_rgb(0xA9, 0xB6, 0xC4);
const CYAN: Color32 = Color32::from_rgb(0x39, 0xD0, 0xF0);
const CYAN_BG: Color32 = Color32::from_rgb(0x0E, 0x3A, 0x46);
const AMBER: Color32 = Color32::from_rgb(0xFF, 0xB0, 0x20);
const RED: Color32 = Color32::from_rgb(0xFF, 0x6B, 0x6B);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab { Can, Cat(&'static str), Off }
const TABS: [(Tab, &str); 6] = [(Tab::Can, "Can apply"), (Tab::Cat("NVIDIA"), "Chinese spy slop (NVIDIA)"), (Tab::Cat("Microsoft"), "Microslop"), (Tab::Cat("Apps"), "Apps"), (Tab::Cat("Startup"), "Startup"), (Tab::Off, "Turned off")];
fn cat_label(c: &'static str) -> &'static str { TABS.iter().find(|t| t.0 == Tab::Cat(c)).map_or(c, |t| t.1) }

struct Data { tweaks: Vec<Tweak>, off: Vec<OffItem>, notes: Vec<String>, last: Option<LastBackup>, sys: String }
enum Msg {
    Say(String),
    Off(Res<Vec<OffItem>>),
    Drives(Res<Vec<Drive>>),
    Scan(Res<Data>),
    Changed { text: String, bad: bool, data: Option<Data> },
    Ssd(Res<Report>),
    Lock { path: String, blocked: bool, result: Res<()>, off: Option<Vec<OffItem>> },
    Compare(Res<Compare>),
    Update { result: Res<Option<Update>>, quiet: bool },
    Installed(Res<()>),
    Repo(Res<Vec<String>>),
    Issues { list: Vec<Issue>, job: bool },
}
/// saved next to the tweak choices
pub const NOTIFICATIONS: &str = "notifications";
pub fn choices(s: &Store) -> BTreeMap<String, bool> { backup::read_json(&s.main.join("choices.json")).unwrap_or_default() }
enum Ask { Apply, Restore, Undo(OffItem), Block { path: String, app: String, blocked: bool }, Update }

pub struct App {
    store: Store, tx: Sender<(u64, Msg)>, rx: Receiver<(u64, Msg)>, ctx: egui::Context,
    busy: bool, status: String, bad: bool, tab: Tab, ask: Option<Ask>,
    data: Option<Data>, off: Option<Vec<OffItem>>, picked: HashSet<String>, choices: BTreeMap<String, bool>, issues: Option<(String, Vec<Issue>)>, autostart: bool, show_notes: bool,
    bike: egui::TextureHandle, run: u64, started: Option<(String, Instant, Option<Arc<AtomicBool>>)>, times: BTreeMap<String, f32>, // number, name, start and stop flag of the running job; seconds each kind took last time
    drives: Option<Vec<Drive>>, ssd: Option<Report>, cmp: Option<Compare>, update: Option<Update>, repo_dir: String, repo: Option<Vec<String>>, guard: Option<PathBuf>,
}

fn load(store: &Store) -> Res<Data> {
    let info = tweaks::read_info()?;
    let tweaks = tweaks::all(&info)?;
    Ok(Data { off: store.off_list(&tweaks)?, notes: tweaks::notes(), last: store.last(),
        sys: [info.gpu.as_str(), &info.os, if sys::is_admin() { "Admin" } else { "Not admin" }].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · "), tweaks })
}
fn failures(o: &[Outcome]) -> String { o.iter().filter_map(|o| o.error.as_ref().map(|e| format!("{} ({e})", o.id))).collect::<Vec<_>>().join("; ") }
fn count(n: usize, what: &str) -> String { format!("{n} {what}{}", if n == 1 { "" } else { "s" }) }
fn when(stamp: &str) -> String { chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d_%H%M%S").map(|d| d.format("%-d %b %Y, %H:%M").to_string()).unwrap_or_else(|_| stamp.into()) }

impl App {
    pub fn new(ctx: &egui::Context) -> Self {
        theme(ctx);
        let (tx, rx) = channel();
        let store = Store::user();
        let guard = std::env::var("USERPROFILE").ok().map(|h| PathBuf::from(h).join(".claude\\hooks\\repo-guard.ps1")).filter(|p| p.is_file());
        let app = App { choices: choices(&store), issues: None, autostart: watch::autostart(), show_notes: false, bike: bike(ctx), run: 0, started: None, times: backup::read_json(&store.main.join("job-times.json")).unwrap_or_default(), store, tx, rx, ctx: ctx.clone(), busy: false, status: "Loading what is turned off…".into(), bad: false, tab: Tab::Off, ask: None,
            data: None, off: None, picked: HashSet::new(), drives: None, ssd: None, cmp: None, update: None, repo_dir: String::new(), repo: None, guard };
        app.spawn(0, Arc::default(), false, |s, _| Msg::Off(load(&s).map(|d| d.off))); // from the backups, no scan needed
        let (tx, ctx, store) = (app.tx.clone(), app.ctx.clone(), app.store.clone());
        std::thread::spawn(move || watch::run(&store, move |list| { let _ = tx.send((0, Msg::Issues { list, job: false })); let _ = tx.send((0, Msg::Update { result: update::check(), quiet: true })); ctx.request_repaint() }));
        app.spawn(0, Arc::default(), false, |_, _| Msg::Drives(tweaks::read_drives()));
        app.spawn(0, Arc::default(), false, |_, _| Msg::Update { result: update::check(), quiet: true });
        app
    }

    /// `run` 0 is for background work; messages of a job that was stopped carry an old number and are ignored
    fn spawn(&self, run: u64, stop: Arc<AtomicBool>, changing: bool, f: impl FnOnce(Store, &dyn Fn(&str)) -> Msg + Send + 'static) {
        let (tx, ctx, store) = (self.tx.clone(), self.ctx.clone(), self.store.clone());
        if changing { tray::CHANGING.store(true, SeqCst) }
        std::thread::spawn(move || {
            sys::stop_with(stop);
            let say = |s: &str| { let _ = tx.send((run, Msg::Say(format!("{s}…")))); ctx.request_repaint(); };
            let m = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(store, &say)))
                .unwrap_or_else(|_| Msg::Changed { text: "Something went wrong inside the app. Scan again to see the current state.".into(), bad: true, data: None });
            if changing { tray::CHANGING.store(false, SeqCst) }
            let _ = tx.send((run, m));
            ctx.request_repaint();
        });
    }
    /// one visible job at a time; `changing` jobs also hold back quitting
    fn job(&mut self, label: &str, changing: bool, f: impl FnOnce(Store, &dyn Fn(&str)) -> Msg + Send + 'static) {
        if self.busy { return }
        self.busy = true;
        self.run += 1;
        let stop = Arc::<AtomicBool>::default();
        let can_stop = !changing || label.starts_with("Recording"); // half-applied changes are worse than waiting; the SSD check only reads
        self.started = Some((label.into(), Instant::now(), can_stop.then(|| stop.clone())));
        self.say(format!("{label}…"), false);
        self.spawn(self.run, stop, changing, f);
    }
    fn stop(&mut self) {
        let Some((_, _, Some(flag))) = &self.started else { return };
        flag.store(true, SeqCst);
        if tray::CHANGING.load(SeqCst) { return self.say("Stopping…", false) } // the recording has to be switched off first
        self.run += 1; // it only reads, so let it run out and ignore what it says
        (self.busy, self.started) = (false, None);
        self.say(sys::STOPPED, false)
    }
    fn say(&mut self, s: impl Into<String>, bad: bool) { self.status = s.into(); self.bad = bad; }
    fn open(&self) -> impl Iterator<Item = &Tweak> { self.data.iter().flat_map(|d| &d.tweaks).filter(|t| t.status != Status::Done) }
    fn take(&mut self, d: Data) {
        self.picked = d.tweaks.iter().filter(|t| t.status != Status::Done && *self.choices.get(&t.id).unwrap_or(&t.rec)).map(|t| t.id.clone()).collect();
        self.off = Some(d.off.clone());
        self.data = Some(d);
    }
    fn choose(&mut self, ids: Vec<(String, bool)>) {
        for (id, on) in ids { if on { self.picked.insert(id.clone()); } else { self.picked.remove(&id); } self.choices.insert(id, on); }
        if let Err(e) = backup::write_json(&self.store.main.join("choices.json"), &self.choices) { self.say(format!("Could not save your choices: {e}"), true) }
    }

    fn receive(&mut self, m: Msg) {
        let finished = !matches!(m, Msg::Say(_) | Msg::Off(_) | Msg::Drives(_) | Msg::Issues { job: false, .. } | Msg::Update { quiet: true, .. });
        let stopped = matches!(&self.started, Some((_, _, Some(f))) if f.load(SeqCst));
        let news = !stopped && finished && !matches!(m, Msg::Update { result: Ok(Some(_)), .. }); // a new version sends its own, with the changes
        if finished { self.busy = false }
        match m {
            Msg::Say(s) => self.say(s, false),
            Msg::Off(r) => {
                if self.off.is_some() { return } // a scan was faster
                match r {
                    Ok(v) => { if !self.busy { self.say(format!("{} things are turned off (see the Turned off tab). Press Scan my PC to look for more to fix.", v.len()), false) } self.off = Some(v) }
                    Err(e) => if !self.busy { self.say(format!("Could not load what is turned off: {e}"), true) },
                }
            }
            Msg::Issues { list, job } => {
                if job { self.say(if list.is_empty() { "No problems found on this PC.".into() } else { format!("{} found on this PC. See PC Health.", count(list.len(), "problem")) }, !list.is_empty()) }
                self.issues = Some((chrono::Local::now().format("%H:%M").to_string(), list))
            }
            Msg::Drives(r) => self.drives = Some(r.unwrap_or_default()),
            Msg::Scan(Ok(d)) => { self.take(d); self.tab = Tab::Can; let n = self.open().count(); self.say(format!("Scan done. {n} things you can change are listed in the Can apply tab."), false) }
            Msg::Changed { text, bad, data } => { if let Some(d) = data { self.take(d) } self.say(text, bad) }
            Msg::Ssd(Ok(r)) => {
                if !r.drives.is_empty() { self.drives = Some(r.drives.clone()) }
                let hi: Vec<_> = r.top.iter().filter(|w| w.level == Level::High).map(|w| w.app.clone()).collect();
                self.ssd = Some(r);
                if hi.is_empty() { self.say("No program is writing a worrying amount right now.", false) } else { self.say(format!("Writing a lot right now: {}. Check again later to see if it keeps going.", hi.join(", ")), true) }
            }
            Msg::Lock { path, blocked, result, off } => {
                if let Some(v) = off { self.off = Some(v) }
                match result {
                    Ok(()) => {
                        for w in self.ssd.iter_mut().flat_map(|r| &mut r.top).filter(|w| w.block.as_deref() == Some(&path)) { w.blocked = blocked }
                        self.say(if blocked { "Blocked. Restart that app (or the PC) so it lets go of the file, then check again." } else { "Unblocked." }, false)
                    }
                    Err(e) => self.say(e, true),
                }
            }
            Msg::Compare(Ok(c)) => {
                let best = c.rows.iter().filter(|r| r.better.is_some_and(|b| b > 0.)).max_by(|a, b| a.better.partial_cmp(&b.better).unwrap_or(std::cmp::Ordering::Equal));
                let s = if c.changed.iter().all(|x| !x.1) { "Nothing from the last apply took effect, so any difference here is normal variation.".into() } else { best.map_or("Compared. No measurable gain yet.".into(), |r| format!("Biggest gain: {} {}% better.", r.name.to_lowercase(), r.better.unwrap_or(0.))) };
                self.cmp = Some(c);
                self.say(s, false)
            }
            Msg::Update { result, quiet } => match result {
                Ok(u) => {
                    if let Some(u) = &u {
                        if quiet && self.update.as_ref().is_some_and(|x| x.version == u.version) { return } // already told
                        let (title, text) = u.news();
                        std::thread::spawn(move || tray::notify(&title, &text, false));
                        if !self.busy { self.say(format!("New version available: {}. Press Update now to see what changed and install it.", u.title), false) }
                    } else if !quiet { self.say("You have the newest version.", false) }
                    self.update = u;
                }
                Err(e) => if !quiet { self.say(e, true) }, // being offline at start is fine
            },
            Msg::Installed(Ok(())) => { self.say("Updated. Debloator 2000 is opening again…", false); if let Err(e) = relaunch() { self.say(format!("Updated, but it could not reopen by itself. Start it again. {e}"), true) } else { tray::quit() } }
            Msg::Repo(Ok(v)) => { self.say(if v.is_empty() { "That folder is clean.".to_string() } else { format!("{} things to look at in that folder.", v.len()) }, !v.is_empty()); self.repo = Some(v) }
            Msg::Scan(Err(e)) | Msg::Ssd(Err(e)) | Msg::Compare(Err(e)) | Msg::Installed(Err(e)) | Msg::Repo(Err(e)) => { let bad = e != sys::STOPPED; self.say(e, bad) }
        }
        if finished && let Some((job, t, _)) = self.started.take() && !self.bad && !stopped { // a failed job says nothing about the normal time
            self.times.insert(job, t.elapsed().as_secs_f32());
            let _ = backup::write_json(&self.store.main.join("job-times.json"), &self.times);
        }
        if news && !tray::in_front() { let (s, bad) = (self.status.clone(), self.bad); std::thread::spawn(move || tray::notify("Debloator 2000", &s, bad)); }
    }

    fn scan(&mut self) { self.job("Scanning your PC", false, |s, _| Msg::Scan(load(&s))) }
    fn confirmed(&mut self, a: Ask) {
        match a {
            Ask::Apply => {
                let ids: Vec<String> = self.open().filter(|t| self.picked.contains(&t.id)).map(|t| t.id.clone()).collect();
                self.job("Backing up and applying", true, move |s, say| match s.apply(&ids, say) {
                    Ok((o, point)) => {
                        let f = failures(&o);
                        let n = o.iter().filter(|x| x.error.is_none()).count();
                        let text = if !f.is_empty() { format!("{n} applied, {} failed: {f}", o.len() - n) } else if o.is_empty() { "Nothing left to apply.".into() }
                            else { format!("Applied {}. Backup saved{}. Restart the PC to finish.", count(n, "change"), if point { " with a restore point" } else { " (no restore point: Windows allows one a day)" }) };
                        Msg::Changed { text, bad: !f.is_empty(), data: load(&s).ok() }
                    }
                    Err(e) => Msg::Changed { text: e, bad: true, data: None },
                })
            }
            Ask::Restore => self.job("Restoring", true, |s, _| match s.restore() {
                Ok(o) => { let f = failures(&o); Msg::Changed { text: if f.is_empty() { format!("Restored {}. Restart the PC.", count(o.len(), "setting")) } else { format!("Some settings were not restored: {f}") }, bad: !f.is_empty(), data: load(&s).ok() } }
                Err(e) => Msg::Changed { text: e, bad: true, data: None },
            }),
            Ask::Undo(t) => {
                self.choose(vec![(t.id.clone(), false)]); // keep it from being applied again by default
                self.job("Undoing", true, move |s, _| match s.undo(std::slice::from_ref(&t.id)) {
                    Ok(o) => { let f = failures(&o); Msg::Changed { text: if f.is_empty() { format!("Turned back on: {}. Restart or sign out to finish.", t.app) } else { format!("Could not undo {f}") }, bad: !f.is_empty(), data: load(&s).ok() } }
                    Err(e) => Msg::Changed { text: e, bad: true, data: None },
                })
            }
            Ask::Block { path, app, blocked } => self.job(if blocked { "Unblocking" } else { "Blocking" }, true, move |s, _| {
                let r = if blocked { s.lock_id(&path).and_then(|id| s.undo(&[id])).map(|mut o| o.remove(0)) } else { ssd::block(&s, &path, &app) };
                let result = r.and_then(|o| o.error.map_or(Ok(()), Err));
                Msg::Lock { blocked: !blocked, path, result, off: load(&s).ok().map(|d| d.off) }
            }),
            Ask::Update => if let Some(u) = self.update.clone() { self.job("Downloading and checking the new version", true, move |_, _| Msg::Installed(update::install(&u))) },
        }
    }

    // ---------- panels ----------
    fn header(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            let wide = ui.available_width() > 1180.;
            ui.horizontal(|ui| {
                logo(ui);
                ui.add_space(6.);
                ui.vertical(|ui| {
                    ui.add_space(2.);
                    ui.label(bold("DEBLOATOR 2000", 21.));
                    ui.label(mono(&self.data.as_ref().map_or("NOT SCANNED YET".into(), |d| d.sys.to_uppercase()), 11., MUTED));
                });
                if wide { ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.actions(ui)); }
            });
            if !wide { ui.allocate_ui_with_layout(vec2(ui.available_width(), 36.), Layout::right_to_left(Align::Center), |ui| self.actions(ui)); }
        });
    }
    fn actions(&mut self, ui: &mut Ui) {
        let idle = !self.busy;
        if button(ui, "Quit", Look::Plain, true) { tray::quit() }
        let new = tray::unread();
        let r = ui.add(egui::Button::new(bold(&if new > 0 { format!("🔔 {new}") } else { "🔔".into() }, 14.).color(if new > 0 { AMBER } else { TEXT })).fill(if self.show_notes { CYAN_BG } else { PANEL }).stroke(Stroke::new(1., if new > 0 { AMBER } else { LINE2 })).corner_radius(8).min_size(vec2(44., 36.)));
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, format!("Notifications, {new} new")));
        if r.on_hover_text("Notifications").clicked() {
            self.show_notes = !self.show_notes;
            if !self.show_notes { tray::seen(false) } // the new ones stay marked while the list is open
        }
        let has = self.update.is_some();
        if button(ui, if has { "Update now" } else { "Check for updates" }, if has { Look::Primary } else { Look::Plain }, idle) {
            if has { self.ask = Some(Ask::Update) } else { self.job("Checking GitHub for a new version", false, |_, _| Msg::Update { result: update::check(), quiet: false }) }
        }
        let n = self.open().filter(|t| self.picked.contains(&t.id)).count();
        let label = if self.data.is_some() { format!("Back up + apply {n}") } else { "Back up + apply".into() };
        if button(ui, &label, if self.data.is_some() { Look::Primary } else { Look::Plain }, idle && n > 0) { self.ask = Some(Ask::Apply) }
        if self.data.as_ref().is_some_and(|d| d.last.is_some()) && button(ui, "Restore last backup", Look::Warn, idle) { self.ask = Some(Ask::Restore) }
        if button(ui, if self.data.is_some() { "Rescan" } else { "Scan my PC" }, if self.data.is_some() { Look::Plain } else { Look::Primary }, idle) { self.scan() }
    }
    fn fix(&mut self, ctx: &egui::Context, f: Fix) {
        match f {
            Fix::CopyAddress(a) => { self.say(format!("Copied {a}. Paste it into your browser's address bar: there you can turn the extension off or remove it."), false); ctx.copy_text(a) }
            Fix::Tweak(id) => {
                if self.data.as_ref().is_some_and(|d| d.tweaks.iter().any(|t| t.id == id && t.status == Status::Done)) { return self.say("This is already on. You can undo it in the Turned off tab.", false) }
                self.choose(vec![(id, true)]);
                if self.data.is_none() { self.scan() } else { self.tab = Tab::Can; self.say("Selected in the Can apply tab. Press Back up + apply to switch it on.", false) }
            }
        }
    }
    fn notes_panel(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            let list = tray::notes();
            ui.horizontal(|ui| {
                ui.label(bold("NOTIFICATIONS", 16.));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, "Close list", Look::Plain, true) { self.show_notes = false; tray::seen(false) }
                    if button(ui, "Clear all", Look::Plain, !list.is_empty()) { tray::seen(true) }
                    let on = tray::NOTIFY.load(SeqCst);
                    if button(ui, if on { "Windows pop-ups: on" } else { "Windows pop-ups: off" }, if on { Look::Active } else { Look::Plain }, true) {
                        tray::NOTIFY.store(!on, SeqCst);
                        self.say(if on { "Pop-ups are off. Notifications still appear in this list." } else { "Pop-ups are on, and a test was sent. If you don't see it, check Windows Settings > System > Notifications." }, false);
                        self.choose(vec![(NOTIFICATIONS.into(), !on)]);
                        if !on { std::thread::spawn(|| tray::popup("Notifications are on", "Debloator 2000 tells you here about new problems and finished jobs.", false)); }
                    }
                });
            });
            if list.is_empty() { ui.label(RichText::new("Nothing yet. Problems, heavy SSD writing and finished jobs show up here.").color(MUTED)); return }
            let w = widths(ui, &[0.18, 0.82]);
            let mut fix = None;
            egui::ScrollArea::vertical().max_height(460.).show(ui, |ui| for (k, n) in list.iter().enumerate() {
                row(ui, &w, |ui, i| if i == 0 { ui.label(mono(&when(&n.at), 12., if n.read { MUTED } else { CYAN })); } else {
                    ui.label(bold(&n.title, 14.).color(if n.warn { AMBER } else { TEXT }));
                    ui.label(RichText::new(&n.text).color(SOFT));
                    if !n.groups.is_empty() { drop_down(ui, ("note", list.len() - k), "Full breakdown and fixes", false, |ui| for g in &n.groups {
                        drop_down(ui, &g.name, &format!("{} · {}", g.name, g.size), true, |ui| fix = parts_table(ui, &g.parts).or(fix.take()));
                    }); }
                });
            });
            if let Some(f) = fix { self.fix(ui.ctx(), f) }
        });
    }
    fn health(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(bold("PC HEALTH · problems found by itself", 16.));
                    ui.label(small(&self.issues.as_ref().map_or("Checking your PC in the background…".into(), |i| format!("Last checked {}. Checks again every 30 minutes, also from the tray.", i.0))));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| if button(ui, "Check now", Look::Plain, !self.busy) { self.job("Looking for problems", false, |s, _| Msg::Issues { list: watch::check(&s), job: true }) });
            });
            match &self.issues {
                Some((_, v)) if v.is_empty() => note(ui, "OK", CYAN, "No problems found."),
                Some((_, v)) => for i in v { note(ui, "ISSUE", AMBER, &format!("{}. {}", i.title.trim_end_matches('.'), i.help)) },
                None => {}
            }
            ui.horizontal(|ui| {
                let on = self.autostart;
                if switch(ui, on, true, if on { "ON" } else { "OFF" }, "Start with Windows") { match watch::set_autostart(!on) { Ok(()) => self.autostart = !on, Err(e) => self.say(format!("Could not change this: {e}"), true) } }
                ui.label(small("Start with Windows: keeps checking from the tray after sign-in, without admin rights."));
            });
        });
    }
    fn tiles(&mut self, ui: &mut Ui) {
        let drives = self.drives.clone().unwrap_or_default();
        let (picked, open) = (self.open().filter(|t| self.picked.contains(&t.id)).count(), self.open().count());
        let gap = ui.spacing().item_spacing.x;
        let w = (ui.available_width() - 3. * gap) / 4.;
        ui.horizontal_top(|ui| {
            tile(ui, w, "SSD WRITES", &self.ssd.as_ref().map_or("—".into(), |r| amount(r.bytes as f64)), TEXT, |ui| {
                if let Some(r) = &self.ssd { ui.label(small(&format!("written during the {} s check", r.seconds))); }
                if button(ui, "Check SSD writes (60 s)", Look::Plain, !self.busy) { self.job("Recording every disk write for 60 seconds. Use your PC normally", true, |_, _| Msg::Ssd(ssd::check(60))) }
            });
            let ok = drives.iter().filter(|d| d.health == "Healthy").count();
            tile(ui, w, "DRIVES", &if drives.is_empty() { "—".into() } else { format!("{ok}/{} healthy", drives.len()) }, if ok == drives.len() { TEXT } else { RED }, |ui| for d in &drives {
                let wear = d.wear.map(|x| format!(", {x:.0}% worn")).unwrap_or_default();
                let temp = d.temp.filter(|t| *t > 0.).map(|x| format!(", {x:.0} °C")).unwrap_or_default();
                ui.label(small(&format!("{}{wear}{temp}", d.name)));
            });
            tile(ui, w, "TWEAKS SELECTED", &if self.data.is_some() { format!("{picked} of {open}") } else { "—".into() }, CYAN, |ui| { ui.label(small("Every change is backed up first")); });
            let last = self.data.as_ref().and_then(|d| d.last.as_ref());
            let (big, sub) = match (&self.data, last) { (None, _) => ("—".into(), String::new()), (_, None) => ("None yet".into(), "Made automatically before every apply".into()), (_, Some(l)) => (when(&l.name), format!("{} saved", count(l.changes, "setting"))) };
            tile(ui, w, "LAST BACKUP", &big, TEXT, |ui| { ui.label(small(&sub)); });
        });
    }
    fn ssd_panel(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            ui.label(bold("SSD GUARD · who writes to your drives", 16.));
            ui.label(small("Real bytes reaching the drives, file by file. This is a short sample: a download or an update makes it high for a moment. Only plain log files can be blocked; databases, Windows and security software cannot."));
            let Some(r) = &self.ssd else { ui.label(RichText::new("Press Check SSD writes.").color(MUTED)); return };
            if let Some(f) = &r.fact { note(ui, "FACT", CYAN, f) }
            let w = widths(ui, &[0.10, 0.61, 0.13, 0.16]);
            heads(ui, &w, &["LEVEL", "APP AND BUSIEST FILE", "WRITTEN", "BLOCK"]);
            let (mut ask, mut fix, idle) = (None, None, !self.busy);
            for x in r.top.iter().take(12) {
                row(ui, &w, |ui, i| match i {
                    0 => { let (t, c) = match x.level { Level::High => ("BUSY", AMBER), Level::Watch => ("SOME", TEXT), Level::Ok => ("LOW", CYAN) }; chip(ui, t, c) }
                    1 => {
                        ui.label(bold(&if x.co.is_empty() { x.app.clone() } else { format!("{} — {}", x.app, x.co) }, 14.));
                        ui.label(mono(&x.file, 11., MUTED));
                        if let Some(n) = x.note { ui.label(RichText::new(n).color(AMBER).size(13.)); }
                    }
                    2 => { ui.label(mono(&amount(x.mb * 1048576.), 13., TEXT)); }
                    _ => match (&x.block, x.kind) {
                        (Some(p), _) => if button(ui, if x.blocked { "Unblock" } else { "Block log" }, Look::Plain, idle) { ask = Some(Ask::Block { path: p.clone(), app: x.app.clone(), blocked: x.blocked }) },
                        (_, k) => { ui.label(small(match k { Kind::System => "Windows", Kind::Security => "Security: keep", Kind::App => "No safe log to block" })); }
                    },
                });
                if !x.parts.is_empty() { drop_down(ui, ("ssd", &x.app), &format!("Breakdown and fixes: {}", x.app), false, |ui| fix = parts_table(ui, &x.parts).or(fix.take())); }
            }
            if ask.is_some() { self.ask = ask }
            if let Some(f) = fix { self.fix(ui.ctx(), f) }
        });
    }
    fn compare_panel(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(bold("BEFORE / AFTER", 16.));
                    ui.label(small(&self.cmp.as_ref().map_or("Compare your PC now with how it was before the last apply.".into(), |c| format!("Applied {}{}", when(&c.applied), if c.before_at.is_some() { "" } else { " · some values were not recorded before" }))));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| if button(ui, "Compare now (15 s)", Look::Plain, !self.busy) { self.job("Measuring your PC for 15 seconds to compare", false, |s, _| Msg::Compare(s.compare())) });
            });
            let Some(c) = &self.cmp else { return };
            let w = widths(ui, &[0.34, 0.2, 0.2, 0.26]);
            heads(ui, &w, &["METRIC", "BEFORE", "AFTER", "CHANGE"]);
            for x in &c.rows {
                let val = |v: Option<f64>| v.map_or("—".to_string(), |v| format!("{v} {}", x.unit));
                row(ui, &w, |ui, i| match i {
                    0 => { ui.label(bold(x.name, 14.)); }
                    1 => { ui.label(mono(&val(x.before), 13., TEXT)); }
                    2 => { ui.label(mono(&if x.after.is_none() && x.unit == "s" { "restart to measure".into() } else { val(x.after) }, 13., TEXT)); }
                    _ => { let (t, c) = match x.better { None => ("—".into(), MUTED), Some(0.) => ("no change".into(), MUTED), Some(b) if b > 0. => (format!("▼ {b}% better"), CYAN), Some(b) => (format!("▲ {}% worse", -b), AMBER) }; ui.label(RichText::new(t).color(c)); }
                });
            }
            let ok = c.changed.iter().filter(|x| x.1).count();
            drop_down(ui, "changed", &format!("What changed: {} changes, {ok} took effect", c.changed.len()), false, |ui| for (t, ok) in &c.changed { ui.label(RichText::new(format!("{} {t}", if *ok { "✔" } else { "✖" })).color(if *ok { SOFT } else { AMBER })); });
            ui.label(small("Disk writes and CPU are a 15 s sample: close heavy apps for a fair compare."));
        });
    }
    fn tweaks_panel(&mut self, ui: &mut Ui) {
        panel(ui, |ui| {
            ui.label(bold("TWEAKS · switch off anything that affects you", 16.));
            ui.horizontal_wrapped(|ui| for (t, name) in TABS {
                let n = match t { Tab::Off => self.off.as_ref().map(Vec::len), Tab::Can => self.data.as_ref().map(|_| self.open().count()), Tab::Cat(c) => self.data.as_ref().map(|d| d.tweaks.iter().filter(|t| t.cat == c).count()) };
                if button(ui, &n.map_or(name.into(), |n| format!("{name} {n}")), if self.tab == t { Look::Active } else { Look::Plain }, true) { self.tab = t }
            });
            if self.tab == Tab::Off { return self.off_table(ui) }
            let Some(d) = &self.data else { ui.label(RichText::new("Press Scan my PC to see what can still be changed here.").color(MUTED)); return };
            let can = self.tab == Tab::Can;
            let idle = !self.busy;
            let mut set: Vec<(String, bool)> = vec![];
            if can {
                ui.horizontal_wrapped(|ui| {
                    if button(ui, "Select only the safe ones", Look::Plain, idle) { set = self.open().map(|t| (t.id.clone(), t.verdict == Verdict::Safe)).collect() }
                    if button(ui, "Select none", Look::Plain, idle) { set = self.open().map(|t| (t.id.clone(), false)).collect() }
                    ui.label(small(&format!("{} selected. Nothing changes until you press Back up + apply and confirm.", self.open().filter(|t| self.picked.contains(&t.id)).count())));
                });
            }
            let mut list: Vec<&Tweak> = match self.tab { Tab::Cat(c) => d.tweaks.iter().filter(|t| t.cat == c).collect(), _ => self.open().collect() };
            if can { list.sort_by_key(|t| t.verdict) }
            if list.is_empty() { ui.label(RichText::new("Nothing left to change here.").color(MUTED)); }
            else {
                let w = widths(ui, &[0.12, 0.40, 0.33, 0.15]);
                heads(ui, &w, &["APPLY?", "CHANGE", if can { "ADVICE" } else { "IF IT AFFECTS YOU" }, if can { "VERDICT" } else { "STATUS" }]);
                table(ui, cat_of(self.tab), |ui| for t in list {
                    let done = t.status == Status::Done;
                    let on = done || self.picked.contains(&t.id);
                    row(ui, &w, |ui, i| match i {
                        0 => if switch(ui, on, idle && !done, if done { "DONE" } else if on { "YES" } else { "NO" }, &t.what) { set.push((t.id.clone(), !on)) },
                        1 => { ui.label(bold(&t.what, 14.)); ui.label(RichText::new(format!("{} — {}", t.app, t.co)).color(SOFT).size(13.)); ui.label(mono(&t.id, 11., MUTED)); }
                        2 => { ui.label(RichText::new(if can && !t.why.is_empty() { t.why } else { &t.risk }).color(SOFT)); }
                        _ if can => { let (s, c) = match t.verdict { Verdict::Safe => ("SAFE", CYAN), Verdict::Call => ("YOUR CALL", MUTED), Verdict::Keep => ("LEAVE IT", AMBER) }; chip(ui, s, c) }
                        _ => { let (s, c) = match t.status { Status::Done => ("DONE", CYAN), Status::Partial => ("PARTIAL", AMBER), Status::ToDo => ("TO DO", MUTED) }; chip(ui, s, c) }
                    });
                });
            }
            if !set.is_empty() { self.choose(set) }
        });
    }
    fn off_table(&mut self, ui: &mut Ui) {
        let Some(off) = &self.off else { ui.label(RichText::new("Loading what is turned off…").color(MUTED)); return };
        if off.is_empty() { ui.label(RichText::new("Nothing is turned off yet.").color(MUTED)); return }
        let w = widths(ui, &[0.12, 0.50, 0.22, 0.16]);
        heads(ui, &w, &["UNDO", "WHAT IS OFF", "CHANGED", "STATUS"]);
        let (mut ask, idle) = (None, !self.busy);
        table(ui, cat_of(Tab::Off), |ui| for t in off {
            row(ui, &w, |ui, i| match i {
                0 => if t.undo { if button(ui, "Undo", Look::Plain, idle) { ask = Some(Ask::Undo(t.clone())) } } else { ui.label(RichText::new("—").color(MUTED)); },
                1 => { ui.label(bold(&t.what, 14.)); ui.label(RichText::new(format!("{} — {}", t.app, t.co)).color(SOFT).size(13.)); ui.label(mono(&format!("{} · {}", cat_label(t.cat), t.id), 11., MUTED)); }
                2 => { ui.label(RichText::new(if t.at.is_empty() { "before this app (Task Manager)".into() } else { when(&t.at) }).color(SOFT)); }
                _ => chip(ui, if t.off { "OFF" } else { "NOT OFF" }, if t.off { CYAN } else { AMBER }),
            });
        });
        if ask.is_some() { self.ask = ask }
    }
    fn extras(&mut self, ui: &mut Ui) {
        if let Some(d) = &self.data && !d.notes.is_empty() { panel(ui, |ui| { ui.label(bold("NOTES", 16.)); for n in &d.notes { note(ui, "NOTE", AMBER, n) } }) }
        let Some(guard) = self.guard.clone() else { return }; // only on PCs that have the repo-guard script
        panel(ui, |ui| {
            ui.label(bold("REPO GUARD", 16.));
            let l = ui.label(small("Check a folder for Claude injection"));
            ui.horizontal(|ui| {
                let e = ui.add(egui::TextEdit::singleline(&mut self.repo_dir).hint_text("D:\\ai\\my-repo").desired_width(420.).margin(Margin::symmetric(10, 8))).labelled_by(l.id);
                let go = button(ui, "Check", Look::Plain, !self.busy && !self.repo_dir.trim().is_empty()) || (e.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.repo_dir.trim().is_empty());
                if go {
                    let dir = self.repo_dir.trim().to_string();
                    self.job("Checking that folder", false, move |_, _| Msg::Repo(repo_check(&guard, &dir)))
                }
            });
            match &self.repo { Some(v) if v.is_empty() => note(ui, "OK", CYAN, "Clean: nothing that runs code, reroutes usage or injects instructions."), Some(v) => for f in v { note(ui, "FLAG", AMBER, f) }, None => {} }
        });
    }

    fn dialog(&mut self, ctx: &egui::Context) {
        let Some(a) = &self.ask else { return };
        let (title, body, list, yes): (&str, String, Vec<String>, &str) = match a {
            Ask::Apply => ("Back up and apply these changes?", "A restore point and a backup are made first. Undo puts every setting back.".into(), self.open().filter(|t| self.picked.contains(&t.id)).map(|t| t.what.clone()).collect(), "Back up + apply"),
            Ask::Restore => ("Restore the last backup?", self.data.as_ref().and_then(|d| d.last.as_ref()).map(|l| format!("This puts back {} saved on {}.", count(l.changes, "setting"), when(&l.name))).unwrap_or_default(), vec![], "Restore"),
            Ask::Undo(t) => ("Turn this back on?", if t.id.starts_with("app-") { "Removed apps come back only if Windows still has their files; otherwise reinstall from the Microsoft Store.".into() } else { String::new() }, vec![t.what.clone()], "Turn back on"),
            Ask::Block { path, blocked: true, .. } => ("Let this log be written again?", String::new(), vec![path.clone()], "Unblock"),
            Ask::Block { path, .. } => ("Block writes to this log?", "Most apps carry on without their log, but some may complain or make a new one. You can unblock it here or in the Turned off tab.".into(), vec![path.clone()], "Block log"),
            Ask::Update => ("Install the new version from GitHub?", format!("{}\n\nThe app restarts by itself. Your backups and settings stay.\n\nWhat's changed:", self.update.as_ref().map(|u| format!("{} ({})", u.title, u.version)).unwrap_or_default()), self.update.as_ref().map(|u| u.notes.clone()).unwrap_or_default(), "Update now"),
        };
        let mut answer = None;
        let m = egui::Modal::new(egui::Id::unique("ask")).frame(Frame::new().fill(PANEL).stroke(Stroke::new(1., LINE2)).corner_radius(12).inner_margin(22)).show(ctx, |ui| {
            ui.set_width(520.);
            ui.label(bold(title, 18.));
            if !body.is_empty() { ui.label(RichText::new(body).color(MUTED)); }
            egui::ScrollArea::vertical().max_height(320.).show(ui, |ui| for l in &list { ui.label(format!("•  {l}")); });
            ui.add_space(8.);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, yes, Look::Primary, true) { answer = Some(true) }
                if button(ui, "Cancel", Look::Plain, true) { answer = Some(false) }
            });
        });
        if m.should_close() { answer = answer.or(Some(false)) }
        match answer { Some(true) => if let Some(a) = self.ask.take() { self.confirmed(a) }, Some(false) => self.ask = None, None => {} }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Ok((run, m)) = self.rx.try_recv() { if run == 0 || run == self.run { self.receive(m) } }
        if ctx.input(|i| i.viewport().close_requested()) {
            if tray::running() { // closing the window keeps the app in the tray
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                tray::hide();
            } else if tray::CHANGING.load(SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.say("Still working. Close the window when this is finished.", true);
            }
        }
    }
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default().frame(Frame::new().fill(BG)).show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                Frame::new().inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = vec2(14., 14.);
                    self.header(ui);
                    let c = if self.bad { RED } else { CYAN };
                    Frame::new().fill(PANEL).stroke(Stroke::new(1., c.gamma_multiply(0.5))).corner_radius(10).inner_margin(Margin::symmetric(18, 12)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| { if self.busy { ui.add(egui::Spinner::new().size(16.).color(CYAN)); } ui.add(egui::Label::new(RichText::new(&self.status).color(if self.bad { Color32::from_rgb(0xFF, 0xC4, 0xC4) } else { TEXT })).wrap()) });
                        let mut stop = false;
                        if let Some((job, t, flag)) = &self.started {
                            let (done, left) = progress(t.elapsed().as_secs_f32(), self.times.get(job).copied().unwrap_or_else(|| usual(job)));
                            ui.horizontal(|ui| {
                                ride(ui, &self.bike, done);
                                if let Some(f) = flag { stop = button(ui, "Stop", Look::Warn, !f.load(SeqCst)) }
                                ui.label(mono(&format!("{:.0}% · {left}", (done * 100.).floor()), 12., SOFT));
                            });
                        }
                        if stop { self.stop() }
                    });
                    if self.show_notes { self.notes_panel(ui) }
                    self.tweaks_panel(ui);
                    self.tiles(ui);
                    self.health(ui);
                    self.ssd_panel(ui);
                    self.compare_panel(ui);
                    self.extras(ui);
                });
            });
        });
        let ctx = ui.ctx().clone();
        self.dialog(&ctx);
    }
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] { BG.to_normalized_gamma_f32() }
}

/// seconds a job usually takes, until this PC's own time is known
fn usual(job: &str) -> f32 {
    [("Recording", 75.), ("Backing up", 45.), ("Downloading", 25.), ("Measuring", 22.), ("Looking for problems", 18.), ("Restoring", 12.), ("Undoing", 8.)].iter().find(|j| job.starts_with(j.0)).map_or(5., |j| j.1)
}
/// An estimate from time, so it stops at 99% until the job really ends.
fn progress(elapsed: f32, usual: f32) -> (f32, String) {
    let left = (usual - elapsed).ceil() as u32; // a negative number becomes 0
    ((elapsed / usual.max(0.5)).min(0.99), match left { 0 => "almost done".into(), s @ 1..=90 => format!("about {s} s left"), s => format!("about {} min left", s.div_ceil(60)) })
}

fn relaunch() -> Res<()> {
    let exe = std::env::current_exe().map_err(sys::text)?;
    std::process::Command::new(exe).args(std::env::args().skip(1)).spawn().map(drop).map_err(sys::text) // starts as admin too, so no second prompt
}
fn repo_check(guard: &std::path::Path, dir: &str) -> Res<Vec<String>> {
    if !std::path::Path::new(dir).is_dir() { return Err("That folder was not found.".into()) }
    let out = sys::ps("& $env:G -Dir $env:D", &[("G", &guard.to_string_lossy()), ("D", dir)])?;
    if out.is_empty() { return Ok(vec![]) }
    let v: serde_json::Value = serde_json::from_str(&out).map_err(|_| "repo-guard gave an unexpected answer.")?;
    Ok(v["hookSpecificOutput"]["additionalContext"].as_str().unwrap_or("").lines().filter_map(|l| l.strip_prefix("- ")).map(String::from).collect())
}

// ---------- widgets ----------
enum Look { Plain, Primary, Warn, Active }
fn bold(s: &str, size: f32) -> RichText { RichText::new(s).font(FontId::new(size, FontFamily::Name("bold".into()))).color(TEXT) }
fn mono(s: &str, size: f32, c: Color32) -> RichText { RichText::new(s).font(FontId::monospace(size)).color(c) }
fn small(s: &str) -> RichText { RichText::new(s).size(13.).color(MUTED) }
fn panel(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    Frame::new().fill(PANEL).stroke(Stroke::new(1., LINE)).corner_radius(12).inner_margin(Margin::symmetric(22, 18)).show(ui, |ui| { ui.set_width(ui.available_width()); ui.spacing_mut().item_spacing = vec2(10., 8.); f(ui) });
}
fn tile(ui: &mut Ui, w: f32, label: &str, big: &str, c: Color32, f: impl FnOnce(&mut Ui)) {
    Frame::new().fill(PANEL).stroke(Stroke::new(1., LINE)).corner_radius(12).inner_margin(18).show(ui, |ui| ui.vertical(|ui| {
        ui.set_width(w - 38.);
        ui.set_min_height(104.);
        ui.spacing_mut().item_spacing.y = 5.;
        ui.label(mono(label, 11., MUTED));
        ui.label(bold(big, 23.).color(c));
        f(ui)
    }));
}
fn button(ui: &mut Ui, s: &str, look: Look, enabled: bool) -> bool {
    let (fill, line, text) = match look { Look::Plain => (PANEL, LINE2, TEXT), Look::Primary => (CYAN, CYAN, BG), Look::Warn => (PANEL, AMBER.gamma_multiply(0.5), AMBER), Look::Active => (CYAN_BG, CYAN, TEXT) };
    ui.add_enabled(enabled, egui::Button::new(bold(s, 14.).color(text)).fill(fill).stroke(Stroke::new(1., line)).corner_radius(8).min_size(vec2(0., 36.))).clicked()
}
fn chip(ui: &mut Ui, s: &str, c: Color32) { Frame::new().stroke(Stroke::new(1., c)).corner_radius(5).inner_margin(Margin::symmetric(8, 3)).show(ui, |ui| ui.add(egui::Label::new(mono(s, 11., c)).extend())); }
fn note(ui: &mut Ui, tag: &str, c: Color32, s: &str) { ui.horizontal_top(|ui| { ui.label(mono(tag, 12., c)); ui.add(egui::Label::new(s).wrap()); }); }
fn switch(ui: &mut Ui, on: bool, enabled: bool, label: &str, what: &str) -> bool {
    ui.horizontal(|ui| {
        let (r, resp) = ui.allocate_exact_size(vec2(42., 24.), if enabled { Sense::click() } else { Sense::hover() });
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Switch, enabled, on, what));
        let dim = if enabled { 1. } else { 0.5 };
        let edge = if resp.has_focus() { TEXT } else if on { CYAN } else { LINE2 };
        ui.painter().rect(r, CornerRadius::same(12), if on { CYAN_BG } else { BG }, Stroke::new(1.5, edge.gamma_multiply(dim)), StrokeKind::Inside);
        ui.painter().circle_filled(egui::pos2(if on { r.right() - 12. } else { r.left() + 12. }, r.center().y), 8., (if on { CYAN } else { MUTED }).gamma_multiply(dim));
        ui.label(mono(label, 11., if on { CYAN } else { MUTED }));
        resp.clicked()
    }).inner
}
const GAP: f32 = 14.;
fn widths(ui: &Ui, parts: &[f32]) -> Vec<f32> { let w = ui.available_width() - GAP * (parts.len() - 1) as f32; parts.iter().map(|p| (p * w).floor()).collect() }
fn cells(ui: &mut Ui, w: &[f32], mut f: impl FnMut(&mut Ui, usize)) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = GAP;
        for (i, w) in w.iter().enumerate() {
            ui.allocate_ui_with_layout(vec2(*w, 0.), Layout::top_down(Align::Min), |ui| { ui.set_width(*w); ui.spacing_mut().item_spacing = vec2(8., 2.); ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap); f(ui, i) });
        }
    });
}
fn cat_of(t: Tab) -> &'static str { match t { Tab::Can => "can", Tab::Off => "off", Tab::Cat(c) => c } }
/// The list scrolls by itself, so the panels below stay within reach. Every tab keeps its own place.
fn table(ui: &mut Ui, id: &str, f: impl FnOnce(&mut Ui)) { egui::ScrollArea::vertical().id_salt(id).max_height(460.).auto_shrink([false, true]).show(ui, f); }
fn heads(ui: &mut Ui, w: &[f32], h: &[&str]) { ui.add_space(4.); cells(ui, w, |ui, i| { ui.label(mono(h[i], 11., MUTED)); }); }
fn row(ui: &mut Ui, w: &[f32], f: impl FnMut(&mut Ui, usize)) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
    ui.painter().rect_filled(r, 0, LINE);
    cells(ui, w, f);
}
/// egui's own CollapsingHeader ignores screen readers, so this is a plain button
fn drop_down(ui: &mut Ui, id: impl std::hash::Hash + std::fmt::Debug, label: &str, start_open: bool, f: impl FnOnce(&mut Ui)) {
    let id = ui.make_persistent_id(id);
    let mut open = ui.data(|d| d.get_temp(id)).unwrap_or(start_open);
    if ui.add(egui::Button::new(RichText::new(format!("{} {label}", if open { "▼" } else { "▶" })).color(CYAN)).frame(false)).clicked() { open = !open; ui.data_mut(|d| d.insert_temp(id, open)); }
    if open { ui.indent(id, f); }
}
fn parts_table(ui: &mut Ui, parts: &[Part]) -> Option<Fix> {
    let mut fix = None;
    let w = widths(ui, &[0.34, 0.20, 0.28, 0.18]);
    heads(ui, &w, &["WHAT", "HOW MUCH", "WHAT HELPS", "FIX"]);
    for p in parts {
        row(ui, &w, |ui, i| match i {
            0 => { ui.label(RichText::new(&p.name).color(TEXT)); }
            1 => { ui.label(mono(&p.size, 12., TEXT)); }
            2 => { ui.label(RichText::new(&p.tip).color(SOFT).size(13.)); }
            _ => if let Some(f) = &p.fix && button(ui, match f { Fix::CopyAddress(_) => "Copy its page", Fix::Tweak(_) => "Sleep tabs" }, Look::Plain, true) { fix = Some(f.clone()) },
        });
    }
    fix
}
fn bike(ctx: &egui::Context) -> egui::TextureHandle {
    let i = eframe::icon_data::from_png_bytes(include_bytes!("../assets/bike.png")).unwrap_or_default();
    let img = egui::ColorImage::from_rgba_unmultiplied([i.width as usize, i.height as usize], &i.rgba);
    ctx.load_texture("bike", img, egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear))) // mipmaps: it is drawn much smaller
}
/// Progress bar with the motorcycle's nose at the current point; it rides in from the left edge.
fn ride(ui: &mut Ui, bike: &egui::TextureHandle, done: f32) {
    const H: f32 = 52.;
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width() - 300., H + 7.), Sense::hover());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ProgressIndicator, true, "Progress"));
    let p = ui.painter().with_clip_rect(r);
    let nose = r.left() + r.width() * done;
    let bar = egui::Rect::from_min_max(egui::pos2(r.left(), r.bottom() - 8.), r.max);
    p.rect_filled(bar, 4, BG);
    p.rect_filled(bar.with_max_x(nose), 4, CYAN);
    let bump = (ui.input(|i| i.time) * 16.).sin() as f32 * 0.7; // engine shake
    // sheet of 25 frames, 5 per row, 4 pixels of padding around each; 10 a second, forward and back so it loops smoothly
    let (cols, frames, w, tall) = (5usize, 25usize, 250f32, 110f32);
    let k = (ui.input(|i| i.time) * 10.) as usize % (2 * frames - 2);
    let k = k.min(2 * frames - 2 - k);
    let at = egui::pos2((k % cols) as f32 * (w + 8.) + 4., (k / cols) as f32 * (tall + 8.) + 4.);
    let uv = egui::Rect::from_min_max((at.to_vec2() / bike.resolution_vec2()).to_pos2(), ((at.to_vec2() + vec2(w, tall)) / bike.resolution_vec2()).to_pos2());
    let size = vec2(H * w / tall, H);
    p.image(bike.id(), egui::Rect::from_min_size(egui::pos2(nose - size.x, r.top() + bump), size), uv, Color32::WHITE);
}
fn logo(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(38., 38.), Sense::hover());
    let at = |x: f32, y: f32| r.min + vec2(x, y) * (38. / 28.);
    let p = ui.painter();
    p.add(egui::Shape::convex_polygon([(14., 2.5), (24., 8.25), (24., 19.75), (14., 25.5), (4., 19.75), (4., 8.25)].iter().map(|q| at(q.0, q.1)).collect(), CYAN_BG, Stroke::new(2.6, CYAN)));
    p.add(egui::Shape::line(vec![at(9.4, 14.3), at(12.5, 17.4), at(18.7, 11.)], Stroke::new(3., TEXT)));
    p.circle(at(24., 8.25), 3.4, AMBER, Stroke::new(1.6, BG));
}

fn theme(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::default();
    let dir = format!("{}\\Fonts\\", std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()));
    let base = f.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    f.families.insert(FontFamily::Name("bold".into()), base); // always there, so a missing Windows font cannot crash the app
    for (file, fam) in [("segoeui.ttf", FontFamily::Proportional), ("seguisb.ttf", FontFamily::Name("bold".into())), ("consola.ttf", FontFamily::Monospace)] {
        if let Ok(b) = std::fs::read(format!("{dir}{file}")) {
            f.font_data.insert(file.into(), Arc::new(egui::FontData::from_owned(b)));
            f.families.entry(fam).or_default().insert(0, file.into());
        }
    }
    if let Ok(b) = std::fs::read(format!("{dir}seguisym.ttf")) { // has the bell
        f.font_data.insert("symbols".into(), Arc::new(egui::FontData::from_owned(b)));
        for v in f.families.values_mut() { v.insert(1.min(v.len()), "symbols".into()) }
    }
    ctx.set_fonts(f);
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|s| {
        s.visuals = egui::Visuals::dark();
        s.visuals.override_text_color = Some(TEXT);
        s.visuals.panel_fill = BG;
        s.visuals.extreme_bg_color = BG;
        s.visuals.selection.bg_fill = CYAN_BG;
        s.visuals.selection.stroke = Stroke::new(1., CYAN);
        s.visuals.widgets.inactive.bg_stroke = Stroke::new(1., LINE2);
        s.spacing.button_padding = vec2(16., 8.);
        for (k, f) in &mut s.text_styles { if matches!(k, egui::TextStyle::Body | egui::TextStyle::Button) { f.size = 14.5 } }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn progress_counts_up_and_never_claims_to_be_done() {
        assert_eq!(progress(0., 60.), (0., "about 60 s left".into()));
        assert_eq!(progress(45., 60.), (0.75, "about 15 s left".into()));
        assert_eq!(progress(0., 150.), (0., "about 3 min left".into()));
        assert_eq!(progress(500., 60.), (0.99, "almost done".into()));
        assert_eq!(progress(1., 0.), (0.99, "almost done".into()));
        assert_eq!((usual("Recording every disk write"), usual("Scanning your PC")), (75., 5.));
    }
}
