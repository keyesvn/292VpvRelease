//! Build and stage the release tree.
//!
//! `dist/` layout must match what the Inno script (`installer/292VPN.iss`)
//! expects:
//!
//! ```text
//! dist/292vpn-svc.exe
//! dist/292vpnctl.exe
//! dist/292vpn-ui.exe
//! dist/vcruntime140*.dll     (app-local VC++ runtime, release only)
//! dist/msvcp140*.dll         (app-local VC++ runtime, release only)
//! dist/sing-box.exe
//! dist/wintun.dll
//! dist/libcronet.dll
//! dist/third_party_manifest.json
//! dist/update_sources.json
//! dist/tools/292VPN-VoiceProbe.exe
//! dist/tools/VoiceProbe.bat
//! ```

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;

/// Binaries the daemon and the installer need next to each other.
///
/// `292vpn-ui.exe` is a required member: the installer's `[Run]` entry points at
/// it, and the daemon's IPC allow-list (`paths::trusted_clients`) expects it in
/// the install directory. Staging it optionally would produce an installer that
/// installs a client nobody can start.
const SHIPPED_BINARIES: &[&str] = &["292vpn-svc", "292vpnctl", "292vpn-ui"];

/// Files the installer copies verbatim from `installer/` into `dist/`.
///
/// `update_sources.json` is the only place the manifest URLs and the trusted
/// signer thumbprint are written down, so the shipped copy is the same bytes
/// the repo carries rather than a value baked into the binary.
const INSTALLER_PAYLOAD: &[&str] = &["update_sources.json"];

/// Tools that stay on .NET in 2.x. `292VPN-VoiceProbe.exe` must keep its exact
/// process name because the generated routing rules match on it.
const LEGACY_TOOLS: &[&str] = &["292VPN-VoiceProbe.exe", "VoiceProbe.bat"];

/// Extra wrappers copied when present. The `.iss` marks them
/// `skipifsourcedoesntexist`, so a missing one is not an install failure.
const LEGACY_TOOLS_OPTIONAL: &[&str] = &["VoiceProbe-CallWatch.bat"];

/// Packages whose binaries ship. `xtask` is deliberately absent: it is the
/// process running this build, and Cargo cannot replace a mapped executable.
const BUILT_PACKAGES: &[&str] = &["vpn-svc", "vpn-ctl", "vpn-ui"];

pub fn cargo_build(root: &Path, release: bool) -> anyhow::Result<()> {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(root).args(["build"]);
    for package in BUILT_PACKAGES {
        cmd.args(["-p", package]);
    }
    cmd.arg("--bins");
    if release {
        cmd.arg("--release");
        // Hardening release binaries against static reverse engineering:
        // - remap source / cargo / user paths so no local filenames or crate
        //   paths leak into panic strings or debug directories
        // - disable PDB path emission (/DEBUG:NONE) and strip unused COMDATs
        //   (/OPT:REF /OPT:ICF)
        let mut flags = std::env::var("RUSTFLAGS").unwrap_or_default();
        let workspace = root.to_string_lossy();
        let mut extra = vec![
            format!("--remap-path-prefix={workspace}=."),
            "--remap-path-prefix=crates=src".to_string(),
            "-C".to_string(),
            "link-arg=/DEBUG:NONE".to_string(),
            "-C".to_string(),
            "link-arg=/OPT:REF".to_string(),
            "-C".to_string(),
            "link-arg=/OPT:ICF".to_string(),
        ];
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            extra.push(format!("--remap-path-prefix={home}=~"));
        }
        if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
            extra.push(format!("--remap-path-prefix={cargo_home}=/cargo"));
        }
        if !flags.is_empty() {
            flags.push(' ');
        }
        flags.push_str(&extra.join(" "));
        cmd.env("RUSTFLAGS", flags);
    }
    let status = cmd
        .status()
        .with_context(|| "chạy cargo build".to_string())?;
    if !status.success() {
        anyhow::bail!("cargo build thất bại (mã {:?})", status.code());
    }
    Ok(())
}

fn target_dir(root: &Path, release: bool) -> PathBuf {
    let profile = if release { "release" } else { "debug" };
    root.join("target").join(profile)
}

/// Copy the workspace binaries and the pinned third-party files into `dist/`,
/// then re-verify every hash. Returns the `dist` path.
pub fn stage_dist(root: &Path, release: bool) -> anyhow::Result<PathBuf> {
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist)?;

    let profile_dir = target_dir(root, release);
    let mut msvc_dlls: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for bin in SHIPPED_BINARIES {
        let src = profile_dir.join(format!("{bin}.exe"));
        if !src.is_file() {
            anyhow::bail!(
                "thiếu {} — chạy `cargo xtask build{}` trước",
                src.display(),
                if release { " --release" } else { "" }
            );
        }
        let staged = dist.join(format!("{bin}.exe"));
        std::fs::copy(&src, &staged).with_context(|| format!("copy {bin}.exe"))?;
        if release {
            for dll in vc_runtime_imports(&staged)? {
                msvc_dlls.insert(dll);
            }
        }
    }

    if release && !msvc_dlls.is_empty() {
        stage_vc_runtime(&dist, &msvc_dlls)?;
    }

    // Third-party payload: copy, then verify the copy so a truncated disk read
    // is caught here instead of at install time.
    let manifest = super::manifest::ThirdPartyManifest::load(root)?;
    for dep in &manifest.dependencies {
        let src = root.join(&dep.path);
        if !src.is_file() {
            anyhow::bail!(
                "thiếu {} — chạy `cargo xtask third-party --download`",
                src.display()
            );
        }
        let file_name = src
            .file_name()
            .context("đường dẫn third-party không có tên file")?;
        let dst = dist.join(file_name);
        if src != dst {
            std::fs::copy(&src, &dst)?;
        }
    }

    // The packaged manifest is byte-identical to the source of truth.
    std::fs::copy(
        root.join("third_party_manifest.json"),
        dist.join("third_party_manifest.json"),
    )?;

    // Update source config: shipped verbatim so the URLs and thumbprint have a
    // single definition in the repo.
    for name in INSTALLER_PAYLOAD {
        let src = root.join("installer").join(name);
        if !src.is_file() {
            anyhow::bail!("thiếu installer/{name} — file này phải nằm trong repo");
        }
        std::fs::copy(&src, dist.join(name))?;
    }

    // Legacy .NET tools. The exe comes from the build output, the .bat wrappers
    // live in the source directory, so each file is probed across both.
    let tools_dst = dist.join("tools");
    std::fs::create_dir_all(&tools_dst)?;
    for name in LEGACY_TOOLS {
        let src = find_legacy_tool(root, name).with_context(|| {
            format!(
                "thiếu {name} — build tools/voice-probe trong repo 292VPN trước, \
                 hoặc đặt VOICEPROBE_DIR trỏ tới thư mục chứa nó"
            )
        })?;
        std::fs::copy(&src, tools_dst.join(name))?;
    }
    for name in LEGACY_TOOLS_OPTIONAL {
        if let Some(src) = find_legacy_tool(root, name) {
            std::fs::copy(&src, tools_dst.join(name))?;
        }
    }

    for dep in &manifest.dependencies {
        let file_name = Path::new(&dep.path)
            .file_name()
            .context("đường dẫn third-party không có tên file")?;
        let staged = dist.join(file_name);
        let actual = super::manifest::sha256_file(&staged)?;
        if !actual.eq_ignore_ascii_case(&dep.sha256) {
            anyhow::bail!(
                "hash lệch sau khi stage {}: cần {}, có {}",
                staged.display(),
                dep.sha256,
                actual
            );
        }
    }

    Ok(dist)
}

/// DLLs that come from the VC++ Redistributable, not from Windows.
///
/// The UCRT (`api-ms-win-crt-*`, `ucrtbase.dll`) has shipped with Windows 10+
/// since 2015, so importing it is fine. Everything below is only present after
/// installing the Redistributable, and a clean client fails with
/// "VCRUNTIME140.dll was not found" before `main` runs.
const VC_REDIST_PREFIXES: &[&str] = &["vcruntime", "msvcp", "concrt", "vccorlib"];

fn is_vc_runtime(dll: &str) -> bool {
    let lower = dll.to_ascii_lowercase();
    VC_REDIST_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// VC++ Redistributable DLLs a PE imports directly.
fn vc_runtime_imports(exe: &Path) -> anyhow::Result<Vec<String>> {
    Ok(pe_imports(exe)?
        .into_iter()
        .filter(|dll| is_vc_runtime(dll))
        .collect())
}

/// Copy the imported runtime DLLs (and the DLLs they themselves import) next to
/// the executables.
///
/// App-local deployment is the documented alternative to installing the
/// Redistributable machine-wide, and it keeps the installer self-contained: the
/// app directory is searched before `System32`, so the shipped copies win even on
/// a machine with an older or broken Redistributable.
fn stage_vc_runtime(
    dist: &Path,
    wanted: &std::collections::BTreeSet<String>,
) -> anyhow::Result<()> {
    let source = vc_runtime_source()?;

    // `msvcp140.dll` imports `msvcp140_1`, `msvcp140_atomic_wait` and
    // `vcruntime140_1`, so the set has to be closed transitively or a different
    // DLL goes missing one indirection later.
    let mut pending: Vec<String> = wanted.iter().cloned().collect();
    let mut done: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    while let Some(dll) = pending.pop() {
        if !done.insert(dll.clone()) {
            continue;
        }
        let src = source.join(&dll);
        if !src.is_file() {
            anyhow::bail!(
                "thiếu {dll} trong {} — đặt VCRUNTIME_DIR trỏ tới thư mục \
                 `Microsoft.VC143.CRT` (x64) của Visual Studio",
                source.display()
            );
        }
        std::fs::copy(&src, dist.join(&dll))
            .with_context(|| format!("copy {dll} app-local"))?;
        println!("[OK] VC++ runtime app-local: {dll}");

        // A sibling the redist folder does not ship is a Windows component
        // (`api-ms-win-crt-*`), so only what the folder has is followed.
        for dep in vc_runtime_imports(&src).unwrap_or_default() {
            if !done.contains(&dep) && source.join(&dep).is_file() {
                pending.push(dep);
            }
        }
    }
    Ok(())
}

/// Directory holding the x64 `Microsoft.VC*.CRT` redistributables.
///
/// `VCRUNTIME_DIR` wins so CI can point at any toolchain; otherwise the newest
/// Visual Studio (Build Tools or full) is found with `vswhere`. Building the UI
/// links Skia, so any machine that can produce a release already has these DLLs
/// next to the linker that produced the binary.
fn vc_runtime_source() -> anyhow::Result<PathBuf> {
    if let Ok(explicit) = std::env::var("VCRUNTIME_DIR") {
        let dir = PathBuf::from(explicit);
        if dir.join("vcruntime140.dll").is_file() {
            return Ok(dir);
        }
        anyhow::bail!(
            "VCRUNTIME_DIR={} không chứa vcruntime140.dll (x64)",
            dir.display()
        );
    }

    let vswhere = [
        r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe",
        r"C:\Program Files\Microsoft Visual Studio\Installer\vswhere.exe",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file());

    let mut installations: Vec<PathBuf> = Vec::new();
    if let Some(vswhere) = vswhere {
        let output = Command::new(vswhere)
            .args(["-latest", "-products", "*", "-property", "installationPath"])
            .output()
            .with_context(|| "chạy vswhere")?;
        let found = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !found.is_empty() {
            installations.push(PathBuf::from(found));
        }
    }
    if let Ok(pf) = std::env::var("ProgramFiles(x86)") {
        installations.push(
            PathBuf::from(pf)
                .join("Microsoft Visual Studio")
                .join("2022")
                .join("BuildTools"),
        );
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for installation in installations {
        let redist = installation.join("VC").join("Redist").join("MSVC");
        let Ok(entries) = std::fs::read_dir(&redist) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for version in versions.into_iter().rev() {
            let Ok(crt) = std::fs::read_dir(version.join("x64")) else {
                continue;
            };
            for entry in crt.filter_map(Result::ok) {
                let dir = entry.path();
                let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                if name.starts_with("Microsoft.VC") && name.ends_with(".CRT") {
                    candidates.push(dir);
                }
            }
        }
    }

    candidates.sort();
    candidates
        .into_iter()
        .rev()
        .find(|dir| dir.join("vcruntime140.dll").is_file())
        .with_context(|| {
            "không tìm thấy VC++ Redistributable x64 — cài Visual Studio Build Tools \
             (workload Desktop C++) hoặc đặt VCRUNTIME_DIR"
                .to_string()
        })
}

/// DLL names in a PE's import directory.
///
/// Read straight from the file rather than with a resource tool, so the release
/// step has no dependency on `dumpbin` or a Visual Studio environment.
fn pe_imports(path: &Path) -> anyhow::Result<Vec<String>> {
    let b = std::fs::read(path).with_context(|| format!("đọc {}", path.display()))?;

    fn u16_at(b: &[u8], o: usize) -> anyhow::Result<u16> {
        b.get(o..o + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .context("PE bị cắt ngắn")
    }
    fn u32_at(b: &[u8], o: usize) -> anyhow::Result<u32> {
        b.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .context("PE bị cắt ngắn")
    }

    if b.get(0..2) != Some(b"MZ") {
        anyhow::bail!("không phải file PE");
    }
    let pe = u32_at(&b, 0x3c)? as usize;
    if b.get(pe..pe + 4) != Some(b"PE\0\0") {
        anyhow::bail!("thiếu chữ ký PE");
    }
    let sections = u16_at(&b, pe + 6)? as usize;
    let opt_size = u16_at(&b, pe + 20)? as usize;
    let opt = pe + 24;
    let dirs = match u16_at(&b, opt)? {
        0x20b => opt + 112,
        0x10b => opt + 96,
        other => anyhow::bail!("optional header lạ: {other:#x}"),
    };
    let import_rva = u32_at(&b, dirs + 8)?;
    if import_rva == 0 {
        return Ok(Vec::new());
    }

    let table = opt + opt_size;
    let to_offset = |rva: u32| -> anyhow::Result<usize> {
        for i in 0..sections {
            let s = table + i * 40;
            let vsize = u32_at(&b, s + 8)?;
            let va = u32_at(&b, s + 12)?;
            let raw_size = u32_at(&b, s + 16)?;
            let raw = u32_at(&b, s + 20)?;
            if rva >= va && rva < va.saturating_add(vsize.max(raw_size)) {
                return Ok((rva - va + raw) as usize);
            }
        }
        anyhow::bail!("RVA {rva:#x} nằm ngoài mọi section")
    };

    let mut names = Vec::new();
    let mut desc = to_offset(import_rva)?;
    loop {
        let original_thunk = u32_at(&b, desc)?;
        let name_rva = u32_at(&b, desc + 12)?;
        if original_thunk == 0 && name_rva == 0 {
            break;
        }
        let start = to_offset(name_rva)?;
        let end = b[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|n| start + n)
            .context("tên DLL không kết thúc")?;
        names.push(String::from_utf8_lossy(&b[start..end]).into_owned());
        desc += 20;
    }
    Ok(names)
}

/// Where the prebuilt .NET VoiceProbe lives.
///
/// `$VOICEPROBE_DIR` wins so CI can point at any checkout; otherwise the
/// sibling `292VPN` repo is used, which is where the tool is still built.
fn find_legacy_tool(root: &Path, name: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(dir) = std::env::var("VOICEPROBE_DIR") {
        dirs.push(PathBuf::from(dir));
    }
    if let Some(sibling) = root.parent() {
        let base = sibling.join("292VPN").join("tools").join("voice-probe");
        dirs.push(base.join("bin").join("Release").join("net48"));
        dirs.push(base);
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

/// Run `sing-box check` against every golden fixture, and against the configs
/// the Rust builder produces for those same cases.
///
/// Validating the v1 fixtures alone only proves the ground truth is well formed.
/// The configs we actually ship come from `vpn_core::singbox::build`, so those
/// are the ones that must load — and the only authority on that is sing-box.
pub fn check_golden_configs(root: &Path) -> anyhow::Result<()> {
    let fixtures = root
        .join("crates")
        .join("core")
        .join("tests")
        .join("golden");
    if !fixtures.is_dir() {
        println!("[!] chưa có {} — bỏ qua", fixtures.display());
        return Ok(());
    }

    let singbox = find_singbox(root);
    let Some(singbox) = singbox else {
        println!("[!] không tìm thấy sing-box.exe — bỏ qua kiểm tra");
        return Ok(());
    };

    let mut checked = 0usize;
    let mut failed = Vec::new();

    // 1. The recorded fixtures: v1's output plus the MIRAGE-X shapes the v1 builder never
    //    had. `cases.json` is the index, not a config.
    //
    // The v1 ones are checked for documentation, not correctness: some v1 outputs were never
    // loadable and KNOWN_INVALID_V1 records exactly which. `mirage-*` may never be exempt —
    // those are pinned to this repo's builder by `crates/core/tests/mirage_config.rs`, so a
    // fixture sing-box rejects means the config we ship is rejected.
    for entry in std::fs::read_dir(&fixtures)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem == "cases" {
            continue;
        }
        checked += 1;
        let ours = stem.starts_with("mirage-");
        if let Err(detail) = singbox_check(&singbox, &path) {
            if !ours && KNOWN_INVALID_V1.contains(&stem) {
                println!("[!] {stem}: v1 vốn không hợp lệ (đã ghi nhận) — {detail}");
            } else {
                failed.push(detail);
            }
        }
    }

    // 2. What the builder emits. Regenerated through the ignored dump test so
    //    the two lists cannot drift.
    let rust_dir = root.join("target").join("golden-rust");
    let status = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(root)
        .args([
            "test",
            "-p",
            "vpn-core",
            "--test",
            "golden",
            "--",
            "--ignored",
            "dump_rust_configs",
        ])
        .status()
        .context("chạy dump_rust_configs")?;
    if !status.success() {
        anyhow::bail!("không sinh được config Rust cho golden case");
    }

    for entry in std::fs::read_dir(&rust_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        checked += 1;
        if let Err(detail) = singbox_check(&singbox, &path) {
            failed.push(detail);
        }
    }

    if !failed.is_empty() {
        for line in &failed {
            eprintln!("[FAIL] {line}");
        }
        anyhow::bail!("{}/{} config không hợp lệ", failed.len(), checked);
    }
    println!("[OK] {checked} config hợp lệ");
    Ok(())
}

/// v1 outputs that sing-box rejects. `ss-all` ships a shadowsocks outbound with
/// no cipher because v1 never decoded SIP002 userinfo, so that profile could
/// never connect; the Rust builder emits a working one, which is why the
/// difference is normalised in the golden test and asserted directly instead.
const KNOWN_INVALID_V1: &[&str] = &["ss-all"];

fn singbox_check(singbox: &Path, config: &Path) -> Result<(), String> {
    let output = Command::new(singbox)
        .args(["check", "--config"])
        .arg(config)
        .output()
        .map_err(|e| format!("{}: không chạy được sing-box: {e}", config.display()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{}: {}",
        config.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn find_singbox(root: &Path) -> Option<PathBuf> {
    // `SINGBOX_PATH` lets CI point at a sing-box that is not in the repo, which
    // keeps this check usable before `third-party` has downloaded the pinned
    // binary.
    if let Ok(explicit) = std::env::var("SINGBOX_PATH") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let candidates = [
        root.join("dist").join("sing-box.exe"),
        root.join("tools").join("sing-box.exe"),
        root.join("target").join("third-party").join("sing-box.exe"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

/// Remove every network filter this product ever installed.
///
/// Delegates to the service binary so the user is running exactly the code
/// path the installer/uninstaller uses. This build installs none: the verb
/// exists for a machine upgrading from 1.5.x/2.0, where a fail-closed filter
/// set can outlive the binary that put it there.
pub fn purge_filters(root: &Path) -> anyhow::Result<()> {
    let candidates = [
        root.join("dist").join("292vpn-svc.exe"),
        target_dir(root, true).join("292vpn-svc.exe"),
        target_dir(root, false).join("292vpn-svc.exe"),
    ];
    let exe = candidates
        .into_iter()
        .find(|p| p.is_file())
        .context("không tìm thấy 292vpn-svc.exe — chạy `cargo xtask build` trước")?;

    let status = Command::new(&exe)
        .arg("--purge-filters")
        .status()
        .with_context(|| format!("chạy {} --purge-filters", exe.display()))?;
    if !status.success() {
        anyhow::bail!("--purge-filters trả về {:?}", status.code());
    }
    Ok(())
}

/// Run the end-to-end IPC smoke test.
///
/// The script starts its own `--console` daemon and drives every command of
/// `292vpnctl` with a hard timeout, so this is the only automated check that
/// exercises the real pipe, framing, handshake and error encoding. Unit tests
/// cannot: they never open a named pipe.
///
/// Refuses to run on a machine without the binaries rather than silently
/// passing — a green result here must mean something was actually tested.
pub fn smoke_ipc(root: &Path) -> anyhow::Result<()> {
    run_powershell_script(root, "smoke-ipc.ps1", &[])
}

/// Soak `cycles` connect/disconnect pairs, looking for leaked processes.
pub fn soak(root: &Path, cycles: u32) -> anyhow::Result<()> {
    run_powershell_script(root, "soak.ps1", &["-Cycles", &cycles.to_string()])
}

/// Soak the failover path: `cycles` real carrier deaths with the session moving to a standby.
///
/// A different test from [`soak`], not a variant of it. `soak.ps1` cycles connect/disconnect through
/// the daemon's pipe, which exercises the IPC surface and the process lifecycle but never opens two
/// carriers for one session — so it cannot say anything about a failover. This runs the in-process
/// harness in `mirage-client/tests/supervisor.rs`, which builds a real node on both carriers, kills
/// the QUIC endpoint mid-session, and requires the supervisor to move the session without losing a
/// stream.
///
/// The count goes in through `MX_FAILOVER_ROUNDS` rather than a command-line flag because a test
/// binary's arguments belong to libtest; an environment knob is the only channel that does not
/// fight `--nocapture`.
///
/// `cargo test` rather than the PowerShell script also means no machine-wide install is involved: a
/// box that already has 2.0 installed is fine here, unlike [`soak`].
pub fn soak_failover(root: &Path, rounds: u32) -> anyhow::Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .current_dir(root)
        .env("MX_FAILOVER_ROUNDS", rounds.max(1).to_string())
        .args([
            "test",
            "--release",
            "-p",
            "mirage-client",
            "--test",
            "supervisor",
            "--",
            "--nocapture",
        ]);
    let status = command.status().context("chạy test supervisor")?;
    if !status.success() {
        anyhow::bail!("failover soak trả về {:?}", status.code());
    }
    Ok(())
}

fn run_powershell_script(root: &Path, name: &str, args: &[&str]) -> anyhow::Result<()> {
    let script = root.join("tools").join(name);
    let ctl = target_dir(root, false).join("292vpnctl.exe");
    let svc = target_dir(root, false).join("292vpn-svc.exe");
    for (path, hint) in [
        (&script, "kho lưu trữ thiếu script"),
        (&ctl, "chạy `cargo xtask build` trước để có 292vpnctl.exe"),
        (&svc, "chạy `cargo xtask build` trước để có 292vpn-svc.exe"),
    ] {
        if !path.is_file() {
            anyhow::bail!("thiếu {} — {hint}", path.display());
        }
    }

    let mut command = Command::new("powershell.exe");
    command
        .arg("-NoProfile")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-File")
        .arg(&script)
        .args(args)
        .current_dir(root);
    let status = command
        .status()
        .with_context(|| format!("chạy {}", script.display()))?;
    if !status.success() {
        anyhow::bail!("{name} thất bại ({:?})", status.code());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_paths_are_distinct() {
        let root = Path::new(r"C:\repo");
        assert!(target_dir(root, true).ends_with(r"target\release"));
        assert!(target_dir(root, false).ends_with(r"target\debug"));
    }

    #[test]
    fn missing_singbox_is_not_fatal_to_discovery() {
        let root = std::env::temp_dir().join("xtask-no-singbox");
        assert!(find_singbox(&root).is_none());
    }

    #[test]
    fn vc_runtime_prefixes_match_import_names() {
        for dll in [
            "VCRUNTIME140.dll",
            "vcruntime140_1.dll",
            "MSVCP140.dll",
            "msvcp140_atomic_wait.dll",
            "concrt140.dll",
        ] {
            assert!(is_vc_runtime(dll), "{dll}");
        }
        for dll in [
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "ucrtbase.dll",
            "KERNEL32.dll",
            "wintun.dll",
        ] {
            assert!(!is_vc_runtime(dll), "{dll}");
        }
    }

    /// The running test binary is a real PE, so the import reader is exercised
    /// on actual linker output rather than a hand-built fixture.
    #[cfg(windows)]
    #[test]
    fn import_table_lists_kernel32() {
        let exe = std::env::current_exe().unwrap();
        let imports = pe_imports(&exe).unwrap();
        assert!(
            imports.iter().any(|d| d.eq_ignore_ascii_case("kernel32.dll")),
            "{imports:?}"
        );
    }

    #[test]
    fn non_pe_is_rejected() {
        let dir = std::env::temp_dir().join("xtask-not-pe");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.bin");
        std::fs::write(&path, b"not a pe file at all").unwrap();
        assert!(pe_imports(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
