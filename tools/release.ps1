# Builds Debloator-2000.exe for a GitHub release and checks it. Publishes only with -Publish.
# Before a release: raise the version in Cargo.toml, add an entry under Updates in README.md, commit and push.
# -Summary goes in the title, because versions before 2.0.5 only show the title in their update notice.
param([switch]$Publish, [string]$Summary, [string]$Out = "$env:TEMP\debloator-release")
$ErrorActionPreference = 'Stop'; Set-Location (Split-Path $PSScriptRoot)
function Run { & $args[0] $args[1..99]; if ($LASTEXITCODE) { throw "$($args -join ' ') failed" } }
$version = [regex]::Match([IO.File]::ReadAllText("$PWD\Cargo.toml"), '(?m)^version = "(\d+\.\d+\.\d+)"').Groups[1].Value
# without the remap, every build path (with your Windows user name) ends up inside the program
$env:RUSTFLAGS = "-C target-feature=+crt-static --remap-path-prefix=$env:USERPROFILE=~ --remap-path-prefix=$PWD=."
Run cargo test --release --quiet
Run cargo build --release --quiet
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$PWD\target" }
[void](New-Item $Out -ItemType Directory -Force); $exe = "$Out\Debloator-2000.exe"; Copy-Item "$target\release\debloator-2000.exe" $exe -Force
$text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($exe))
foreach ($bad in $env:USERNAME, $env:COMPUTERNAME, 'VCRUNTIME140') { if ($text.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "The program contains '$bad'. Not publishing." } }
$p = Start-Process $exe '--check' -PassThru -Wait; if ($p.ExitCode) { throw 'The program failed its own check.' }
"v$version is ready: $exe"
if ($Publish) {
  if (git status --porcelain --untracked-files=no) { throw 'Commit your changes first.' }
  $readme = [IO.File]::ReadAllText("$PWD\README.md") -replace "`r`n", "`n"
  $notes = [regex]::Match($readme, '(?s)\n### [^\n]+\n\n(.+?)\n\n(?=##)').Groups[1].Value; if (-not $notes) { throw 'No entry under Updates in README.md.' }
  [IO.File]::WriteAllText("$Out\notes.md", $notes)
  Run gh release create "v$version" $exe --target (git rev-parse HEAD) --title "Debloator 2000 v$version$(if ($Summary) { ": $Summary" })" --notes-file "$Out\notes.md"
}
