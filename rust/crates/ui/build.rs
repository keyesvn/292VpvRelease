use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // `.slint` is compiled to Rust at build time: no parser, no markup file and
    // no reflection at runtime. Embed bundled Inter font files directly in the
    // binary so typography works identically on any Windows machine without
    // requiring Inter to be installed system-wide.
    let slint_cfg = slint_build::CompilerConfiguration::new()
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/app.slint", slint_cfg).expect("biên dịch ui/app.slint");

    // Windows defaults the main-thread stack to 1 MiB. In debug builds (and
    // whenever Slint generates a large `AppWindow` component tree), `AppWindow::new()`
    // constructs the whole component on the main thread stack before moving it
    // into `Rc`, easily overflowing 1 MiB. Reserve 8 MiB on Windows MSVC so both
    // debug and release builds start cleanly.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/STACK:8388608");
        embed_app_icon();
    }
}

/// Compile `ui/assets/icon.ico` into a Win32 `.res` file (resource id 1) and
/// pass it to the MSVC linker so `292vpn-ui.exe` carries the official 292VPN
/// icon in Explorer, taskbar, Alt+Tab, and `LoadImageW(resource_id = 1)`.
fn embed_app_icon() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest_dir.join("ui").join("assets").join("icon.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    if !ico.is_file() {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; 292vpn-ui.exe will not embed icon.ico resource");
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("app_icon.rc");
    let res_path = out_dir.join("app_icon.res");

    // Compile `ui/assets/icon.ico` into a `.res` file (resource id 1). In
    // release builds we also embed `ui/assets/app.manifest`
    // (`requireAdministrator`, RT_MANIFEST id 1) into `292vpn-ui.exe` so the
    // shipped binary always requests administrator privileges; debug builds
    // omit the UAC manifest so `cargo test` harness binaries can execute from
    // non-elevated developer shells.
    let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
    let manifest = manifest_dir.join("ui").join("assets").join("app.manifest");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");

    let mut rc_body = format!("1 ICON \"{ico_escaped}\"\r\n");
    if is_release && manifest.is_file() {
        let manifest_escaped = manifest.to_string_lossy().replace('\\', "\\\\");
        // Resource type 24 = RT_MANIFEST, resource id 1 = CREATEPROCESS_MANIFEST_RESOURCE_ID.
        rc_body.push_str(&format!("1 24 \"{manifest_escaped}\"\r\n"));
        // Disable MSVC's default auto-generated manifest on `292vpn-ui` so
        // link.exe does not collide with our embedded RT_MANIFEST resource.
        println!("cargo:rustc-link-arg-bin=292vpn-ui=/MANIFEST:NO");
    }
    std::fs::write(&rc_path, rc_body).expect("ghi app_icon.rc");

    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("chạy rc.exe");
    assert!(
        status.success(),
        "rc.exe biên dịch icon thất bại (mã {:?})",
        status.code()
    );

    println!("cargo:rustc-link-arg-bin=292vpn-ui={}", res_path.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RC_EXE") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }

    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(kits_bin)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    // Pick the newest SDK version first.
    versions.sort();
    versions.reverse();
    for ver in versions {
        let candidate = ver.join(arch).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
