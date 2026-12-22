//! Live update from GitHub Releases. Nothing is replaced until the download matches GitHub's fingerprint and passes its own check.
use crate::sys::{self, Res, text};
use serde::Deserialize;
use std::{fs, path::Path};

const API: &str = "https://api.github.com/repos/D-monized/debloator-2000/releases/latest";
const ASSET: &str = "Debloator-2000.exe";

#[derive(Deserialize, Clone, Debug)]
struct Release { tag_name: String, #[serde(default)] name: Option<String>, #[serde(default)] body: Option<String>, assets: Vec<Asset> }
#[derive(Deserialize, Clone, Debug)]
struct Asset { name: String, browser_download_url: String, #[serde(default)] digest: Option<String> }
#[derive(Clone, Debug)]
pub struct Update { pub version: String, pub title: String, pub notes: Vec<String>, url: String, sha256: String }

fn version(s: &str) -> Option<Vec<u32>> { let v: Vec<u32> = s.trim_start_matches('v').split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?; (v.len() == 3).then_some(v) }

fn bullets(md: &str) -> Vec<String> { md.lines().filter_map(|l| l.strip_prefix("- ")).map(|l| l.replace("**", "").trim().to_string()).collect() }
pub fn list(notes: &[String]) -> String { notes.iter().map(|n| format!("• {n}")).collect::<Vec<_>>().join("\n") }
impl Update {
    pub fn news(&self) -> (String, String) {
        let changed = if self.notes.is_empty() { String::new() } else { format!("\nWhat's changed:\n{}", list(&self.notes)) };
        (format!("New version available: {}", self.title), format!("Open Debloator 2000 and press Update now to install it.{changed}"))
    }
}
/// The README entries added since version `seen`; only the newest one if that is not known.
fn since(readme: &str, seen: Option<&str>) -> Vec<String> {
    let seen = seen.and_then(version);
    readme.split("\n### ").skip(1).enumerate()
        .take_while(|(i, e)| *i == 0 || seen.as_ref().is_some_and(|s| e.split_whitespace().next().and_then(version).is_some_and(|v| v > *s)))
        .flat_map(|(_, e)| bullets(e)).collect()
}
pub fn whats_new(seen: Option<&str>) -> Vec<String> { since(include_str!("../README.md"), seen) }

fn newer(json: &str, mine: &str) -> Res<Option<Update>> {
    let r: Release = serde_json::from_str(json).map_err(|e| format!("GitHub sent an unexpected answer: {e}"))?;
    if version(&r.tag_name).zip(version(mine)).is_none_or(|(a, b)| a <= b) { return Ok(None) } // never goes back to an older version
    let a = r.assets.into_iter().find(|a| a.name == ASSET).ok_or("The new version on GitHub has no program file yet.")?;
    let sha = a.digest.as_deref().and_then(|d| d.strip_prefix("sha256:")).filter(|h| h.len() == 64).ok_or("The new version on GitHub has no fingerprint, so it cannot be checked.")?;
    if !a.browser_download_url.starts_with("https://github.com/D-monized/debloator-2000/") { return Err("The new version points to an unexpected address.".into()) }
    Ok(Some(Update { notes: bullets(r.body.as_deref().unwrap_or("")), title: r.name.filter(|n| !n.is_empty()).unwrap_or_else(|| r.tag_name.clone()), version: r.tag_name, sha256: sha.to_lowercase(), url: a.browser_download_url }))
}

pub fn check() -> Res<Option<Update>> {
    let url = format!("{API}?fresh={}", sys::stamp()); // GitHub caches answers for a minute
    let out = sys::run("curl.exe", &["-sSL", "--proto", "=https", "--max-time", "20", "-A", "Debloator-2000", "-w", "\n%{http_code}", &url]).map_err(|e| format!("Could not reach GitHub. {e}"))?;
    let (body, code) = out.rsplit_once('\n').unwrap_or(("", &out));
    match code.trim() { "200" => newer(body, env!("CARGO_PKG_VERSION")), "404" => Ok(None), c => Err(format!("GitHub answered with error {c}. Try again later.")) } // 404 = nothing released yet
}

/// Windows lets a running program be renamed but not overwritten, so the old one steps aside as .old.exe.
fn swap(exe: &Path, new: &Path, old: &Path) -> Res<()> {
    let _ = fs::remove_file(old);
    fs::rename(exe, old).map_err(|e| format!("Could not move the old version aside. {e}"))?;
    if let Err(e) = fs::rename(new, exe) { fs::rename(old, exe).map_err(text)?; return Err(format!("Could not install the new version, so the old one was put back. {e}")) }
    Ok(())
}
pub fn install(u: &Update) -> Res<()> {
    let exe = std::env::current_exe().map_err(text)?;
    let new = exe.with_extension("new.exe");
    let r = (|| {
        let p = new.to_string_lossy().into_owned();
        sys::run("curl.exe", &["-sSL", "--fail", "--proto", "=https", "--max-time", "300", "-A", "Debloator-2000", "-o", &p, &u.url]).map_err(|e| format!("The download failed. {e}"))?;
        let got = sys::ps("(Get-FileHash -LiteralPath $env:F -Algorithm SHA256).Hash", &[("F", &p)])?.to_lowercase();
        if got != u.sha256 { return Err("The download does not match GitHub's fingerprint. Nothing was changed.".into()) }
        if !std::process::Command::new(&new).arg("--check").status().map_err(text)?.success() { return Err("The new version failed its own check. Nothing was changed.".into()) }
        swap(&exe, &new, &exe.with_extension("old.exe"))
    })();
    let _ = fs::remove_file(&new);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    fn json(tag: &str, digest: &str, url: &str) -> String { format!(r#"{{"tag_name":"{tag}","name":"Hi","assets":[{{"name":"{ASSET}","browser_download_url":"{url}","digest":{digest}}}]}}"#) }
    const URL: &str = "https://github.com/D-monized/debloator-2000/releases/download/v2.1.0/Debloator-2000.exe";

    #[test]
    fn only_newer_complete_releases_count() {
        let good = format!("\"sha256:{}\"", "a".repeat(64));
        assert_eq!(newer(&json("v2.10.0", &good, URL), "2.9.0").unwrap().unwrap().version, "v2.10.0");
        for t in ["v2.9.0", "v2.8.9", "nightly", "v2"] { assert!(newer(&json(t, &good, URL), "2.9.0").unwrap().is_none(), "{t}") }
        assert!(newer(&json("v3.0.0", "null", URL), "2.9.0").is_err());
        assert!(newer(&json("v3.0.0", &good, "https://evil.example/x.exe"), "2.9.0").is_err());
        assert!(newer(r#"{"tag_name":"v3.0.0","assets":[]}"#, "2.9.0").is_err());
    }
    #[test]
    fn shows_what_changed() {
        let j = json("v2.1.0", &format!("\"sha256:{}\"", "a".repeat(64)), URL).replacen('{', r#"{"body":"- One **bold** fix\r\n- Two\r\n","#, 1);
        let u = newer(&j, "2.0.0").unwrap().unwrap();
        assert_eq!(u.notes, ["One bold fix", "Two"]);
        assert!(u.news().1.ends_with("What's changed:\n• One bold fix\n• Two"));
        let md = "# x\n\n### v2.0.2 (d)\n\n- c\n\n### v2.0.1 (d)\n\n- b\n\n### v2.0.0 (d)\n\n- a\n\n### v1 (d)\n\n- old\n\n## Download\n\n- no\n";
        assert_eq!((since(md, Some("2.0.0")), since(md, None)), (vec!["c".to_string(), "b".into()], vec!["c".to_string()]));
        assert!(!whats_new(None).is_empty() && include_str!("../README.md").contains(concat!("### v", env!("CARGO_PKG_VERSION"), " (")), "README needs an entry for this version");
    }
    #[test]
    fn a_failed_swap_puts_the_old_program_back() {
        let d = std::env::temp_dir().join(format!("debloator-swap-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (exe, new, old) = (d.join("a.exe"), d.join("a.new.exe"), d.join("a.old.exe"));
        fs::write(&exe, "1").unwrap();
        assert!(swap(&exe, &new, &old).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "1");
        fs::write(&new, "2").unwrap();
        swap(&exe, &new, &old).unwrap();
        assert_eq!((fs::read_to_string(&exe).unwrap(), fs::read_to_string(&old).unwrap()), ("2".into(), "1".into()));
        fs::remove_dir_all(&d).unwrap();
    }
}
