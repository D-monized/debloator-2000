//! Turns one app's written files into something readable: which extension, website or kind of data, and what helps.
use crate::{sys::Res, tweaks::{ask, re}};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, path::Path, sync::LazyLock};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Fix { CopyAddress(String), Tweak(String) }
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Part { pub name: String, pub size: String, pub tip: String, #[serde(default)] pub fix: Option<Fix> }
/// One app with its parts, as saved in a notification.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Group { pub name: String, pub size: String, pub parts: Vec<Part> }

#[derive(Deserialize, Clone, Debug)]
pub struct Memory { pub name: String, pub count: u32, pub gb: f64 }
pub fn memory() -> Res<Vec<Memory>> {
    ask("$m = @(Get-Process | Group-Object ProcessName | % { @{ name = $_.Name; count = $_.Count; gb = ($_.Group | Measure-Object PrivateMemorySize64 -Sum).Sum / 1GB } } | Sort { -$_.gb } | Select -First 6); ConvertTo-Json -Compress -InputObject $m", &[])
}

pub const SLEEP: &str = "ms-edge-sleep";
static PAGEFILE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"\\(pagefile|swapfile)\.sys$"));
static BROWSER: LazyLock<regex::Regex> = LazyLock::new(|| re(r"^(.*\\(Microsoft\\Edge|Google\\Chrome|BraveSoftware\\Brave-Browser)\\User Data\\[^\\]+)\\(.+)$"));
static BROWSER_FILE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"\\User Data\\[^\\]+$"));
const HOUSEKEEPING: (&str, &str) = ("Browser history, cookies and settings", "Normal browser housekeeping.");
static EXTENSION: LazyLock<regex::Regex> = LazyLock::new(|| re(r"(?:^|\\|chrome-extension_)([a-p]{32})(?:\\|_|$)"));
static SITE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"IndexedDB\\https?_([^_\\]+)_"));
static CACHE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"^(Cache|Code Cache|GPUCache|Service Worker|Shared Dictionary|Dawn\w*)\\"));
static STORAGE: LazyLock<regex::Regex> = LazyLock::new(|| re(r"^(Local Storage|Session Storage|WebStorage|IndexedDB)\\"));
static WINDOWS: LazyLock<Vec<(regex::Regex, &str, &str)>> = LazyLock::new(|| [
    (r"\\System Volume Information\\", "Restore points and file history", "Windows keeps old versions of changed files here, up to a size limit, then deletes the oldest. It writes more when other apps write a lot."),
    (r"^[A-Z]:\\\$", "File system bookkeeping", "Windows notes every file change here. It drops when the other apps write less."),
    (r"\\winevt\\|\\LogFiles\\|\\sru\\|^[A-Z]:\\Windows\\.*\.etl$", "Windows logs", "Normal Windows logging."),
    (r"\\config\\|ntuser\.dat|usrclass\.dat", "Windows registry", "Windows and apps saving their settings."),
].iter().map(|r| (re(r.0), r.1, r.2)).collect());

/// Name from the extension's own manifest; the id if it cannot be read (removed, or a broken file).
fn extension_name(profile: &str, id: &str) -> Option<String> {
    let dir = fs::read_dir(Path::new(profile).join("Extensions").join(id)).ok()?.flatten().map(|e| e.path()).filter(|p| p.join("manifest.json").is_file()).max()?;
    let json = |p: &Path| -> Option<serde_json::Value> { serde_json::from_str(fs::read_to_string(p).ok()?.trim_start_matches('\u{feff}')).ok() };
    let m = json(&dir.join("manifest.json"))?;
    let name = m["name"].as_str()?;
    let name = match name.strip_prefix("__MSG_").and_then(|n| n.strip_suffix("__")) {
        None => name.to_string(),
        Some(key) => [m["default_locale"].as_str().unwrap_or("en"), "en", "en_US"].iter().find_map(|l| { // keys are not case-sensitive
            json(&dir.join("_locales").join(l).join("messages.json"))?.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))?.1["message"].as_str().map(String::from) })?,
    };
    Some(name.trim().chars().take(70).collect())
}

/// (name, what helps, fix button)
fn explain(path: &str) -> (String, String, Option<Fix>) {
    let sleep = || Some(Fix::Tweak(SLEEP.into()));
    if let Some(c) = BROWSER.captures(path) {
        let (profile, edge, rest) = (&c[1], c[2].eq_ignore_ascii_case("Microsoft\\Edge"), &c[3]);
        if let Some(id) = EXTENSION.captures(rest).map(|e| e[1].to_lowercase()) {
            let tip = match id.as_str() {
                "bojobppfploabceghnmlahpoonbcbacn" => "It keeps rewriting its block lists. It protects you while browsing, so only turn it off if another blocker you trust, like uBlock Origin, is on.",
                "fiabciakcmgepblmdkmemdbbkilneeeh" => "It saves the state of your tabs all the time. Edge can put tabs to sleep by itself, so you could use that instead of this extension.",
                _ => "It keeps rewriting its saved data. If you don't need it, turn it off on its page.",
            };
            let name = extension_name(profile, &id).unwrap_or_else(|| id.clone());
            let scheme = if edge { "edge" } else { "chrome" };
            return (format!("Extension: {name}"), tip.into(), Some(Fix::CopyAddress(format!("{scheme}://extensions/?id={id}"))));
        }
        if let Some(s) = SITE.captures(rest) { return (format!("Website: {}", &s[1]), "This site saves data while it is open. Close its tabs when you are done.".into(), None) }
        if CACHE.is_match(rest) { return ("Web page cache (pages, images, video)".into(), "Normal browsing. Less when fewer tabs stay active, especially video and endless feeds.".into(), edge.then(sleep).flatten()) }
        if STORAGE.is_match(rest) { return ("Saved data of open websites".into(), "Websites in open tabs save this in the background. Sleeping tabs stop it.".into(), edge.then(sleep).flatten()) }
        return (HOUSEKEEPING.0.into(), HOUSEKEEPING.1.into(), None);
    }
    if BROWSER_FILE.is_match(path) { return (HOUSEKEEPING.0.into(), HOUSEKEEPING.1.into(), None) }
    if let Some(w) = WINDOWS.iter().find(|w| w.0.is_match(path)) { return (w.1.into(), w.2.into(), None) }
    (path.into(), String::new(), None)
}

/// Only what was measured: a short burst says nothing about a whole day.
pub fn size(bytes: u64, seconds: u64) -> String { format!("{} in {seconds} s", amount(bytes as f64)) }
pub fn amount(bytes: f64) -> String { if bytes >= 1073741824. { format!("{:.1} GB", bytes / 1073741824.) } else { format!("{:.1} MB", bytes / 1048576.) } }

pub fn parts(files: &[(String, u64)], seconds: u64, memory: &[Memory]) -> Vec<Part> {
    if files.first().is_some_and(|f| PAGEFILE.is_match(&f.0)) { // the file itself says nothing; what fills the memory does
        return memory.iter().map(|m| {
            let edge = m.name.eq_ignore_ascii_case("msedge");
            let many = if m.count > 1 { format!(" in {} processes", m.count) } else { String::new() };
            Part { name: if edge { "Microsoft Edge".into() } else { m.name.clone() }, size: format!("needs {:.1} GB{many}", m.gb), fix: edge.then(|| Fix::Tweak(SLEEP.into())),
                tip: if edge { "Close tabs you don't use, or let Edge put them to sleep after 15 minutes." } else { "Close it when you are not using it." }.into() }
        }).collect();
    }
    let mut map = HashMap::<String, (u64, String, Option<Fix>)>::new();
    for (f, n) in files { let (name, tip, fix) = explain(f); map.entry(name).or_insert((0, tip, fix)).0 += n }
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    let rest = v.split_off(v.len().min(8));
    let mut out: Vec<Part> = v.into_iter().map(|(name, (n, tip, fix))| Part { name, size: size(n, seconds), tip, fix }).collect();
    if !rest.is_empty() { out.push(Part { name: format!("Everything else ({} more)", rest.len()), size: size(rest.iter().map(|r| r.1.0).sum(), seconds), tip: String::new(), fix: None }) }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn names_extensions_sites_and_cache() {
        let root = std::env::temp_dir().join(format!("debloator-ext-{}", std::process::id()));
        let profile = root.join("Microsoft\\Edge\\User Data\\Default");
        let ext = profile.join("Extensions").join(ID).join("1.0_0");
        fs::create_dir_all(ext.join("_locales\\en")).unwrap();
        fs::write(ext.join("manifest.json"), "\u{feff}{\"name\":\"__MSG_appName__\",\"default_locale\":\"en\"}").unwrap();
        fs::write(ext.join("_locales\\en\\messages.json"), r#"{"APPNAME":{"message":"My Extension"}}"#).unwrap();
        let p = |s: &str| format!("{}\\{s}", profile.display());
        let files = [(p(&format!("IndexedDB\\chrome-extension_{ID}_0.indexeddb.blob\\1\\6e\\6eb2")), 60 << 20), (p(&format!("Local Extension Settings\\{ID}\\000003.log")), 40 << 20),
            (p("Cache\\Cache_Data\\data_3"), 30 << 20), (p("IndexedDB\\https_www.youtube.com_0.indexeddb.leveldb\\1.log"), 20 << 20), (p("History"), 1 << 20), (format!("{}\\Local State1.tmp", profile.parent().unwrap().display()), 1 << 20)];
        let v = parts(&files, 60, &[]);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(v.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Extension: My Extension", "Web page cache (pages, images, video)", "Website: www.youtube.com", "Browser history, cookies and settings"]);
        assert_eq!(v[0].size, "100.0 MB in 60 s");
        assert_eq!(size(3 << 30, 60), "3.0 GB in 60 s");
        assert_eq!(v[0].fix, Some(Fix::CopyAddress(format!("edge://extensions/?id={ID}"))));
        assert_eq!(parts(&files[..1], 60, &[])[0].name, format!("Extension: {ID}"), "a removed extension still shows its id");
    }
    #[test]
    fn page_file_shows_who_fills_the_memory() {
        let v = parts(&[(r"C:\pagefile.sys".into(), 1)], 60, &[Memory { name: "msedge".into(), count: 63, gb: 12.71 }, Memory { name: "Photoshop".into(), count: 1, gb: 3.6 }]);
        assert_eq!((v[0].size.as_str(), v[0].fix.is_some(), v[1].name.as_str(), v[1].size.as_str()), ("needs 12.7 GB in 63 processes", true, "Photoshop", "needs 3.6 GB"));
    }
    #[test]
    fn long_lists_are_summed_up() {
        let files: Vec<_> = (0..12).map(|i| (format!("C:\\ProgramData\\Foo\\{i}.db"), 1u64 << 20)).collect();
        let v = parts(&files, 60, &[]);
        assert_eq!((v.len(), v[8].name.as_str(), v[8].size.starts_with("4.0 MB")), (9, "Everything else (4 more)", true));
    }
}
