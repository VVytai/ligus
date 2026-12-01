//! The harnesses' Linux builds for the Linux sandbox: `<data dir>/vm/tools`,
//! shared read-only into every VM turn at `/opt/ligus-tools`. A harness's
//! CLI is `tools/bin/<name>` (a relative symlink to its versioned dir, or
//! the binary itself).
//!
//! agy is installed from Google's own release manifest (the same one its
//! install script reads): the manifest's sha512 is checked against the
//! download before anything is unpacked. Other harnesses are added from a
//! Linux arm64 build you provide (`ligus sandbox vm tools add <cli> --from
//! <file>`).

use std::io::Read;
use std::path::{Path, PathBuf};

use ligus_core::ModelProviderKind;
use sha2::{Digest, Sha512};

/// agy's release manifest for Linux arm64 (glibc).
pub const AGY_MANIFEST_URL: &str = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_arm64.json";
/// Where agy's builds are served from; a manifest naming any other host is refused.
pub const AGY_DOWNLOAD_PREFIX: &str = "https://storage.googleapis.com/antigravity-public/";
const MAX_DOWNLOAD: u64 = 1 << 30;

/// The CLI name of a harness, as it is on `PATH`.
pub fn cli_name(kind: ModelProviderKind) -> Option<&'static str> {
    match kind {
        ModelProviderKind::Antigravity => Some("agy"),
        ModelProviderKind::ClaudeCode => Some("claude"),
        ModelProviderKind::Codex => Some("codex"),
        ModelProviderKind::Copilot => Some("copilot"),
        ModelProviderKind::Pi => Some("pi"),
        ModelProviderKind::Aider => Some("aider"),
        ModelProviderKind::Hermes => Some("hermes"),
        _ => None,
    }
}

/// Every harness CLI the sandbox knows.
pub fn cli_names() -> &'static [&'static str] {
    &["agy", "claude", "codex", "copilot", "pi", "aider", "hermes"]
}

pub fn kind_for(name: &str) -> Option<ModelProviderKind> {
    use ModelProviderKind as K;
    [K::Antigravity, K::ClaudeCode, K::Codex, K::Copilot, K::Pi, K::Aider, K::Hermes].into_iter().find(|k| cli_name(*k) == Some(name.trim()))
}

pub fn dir_in(vm_dir: &Path) -> PathBuf {
    vm_dir.join("tools")
}

/// The installed Linux build of `name`, if any.
pub fn installed_in(vm_dir: &Path, name: &str) -> Option<PathBuf> {
    let p = dir_in(vm_dir).join("bin").join(name);
    std::fs::metadata(&p).is_ok_and(|m| m.is_file()).then_some(p)
}

/// The guest path of `name`'s Linux build.
pub fn guest_program(name: &str) -> String {
    format!("{}/bin/{name}", super::spec::GUEST_TOOLS_DIR)
}

/// The version recorded at install, if any.
pub fn version_in(vm_dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir_in(vm_dir).join(name).join("VERSION")).ok().map(|s| s.trim().to_string())
}

fn place(vm_dir: &Path, name: &str, version: &str, binary: &[u8]) -> Result<PathBuf, String> {
    let io = |e: std::io::Error| format!("installing {name}: {e}");
    let tools = dir_in(vm_dir);
    let home = tools.join(name);
    let vdir = home.join(version);
    std::fs::create_dir_all(&vdir).map_err(io)?;
    let file = vdir.join(name);
    std::fs::write(&file, binary).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).map_err(io)?;
    }
    std::fs::write(home.join("VERSION"), version).map_err(io)?;
    let bin = tools.join("bin");
    std::fs::create_dir_all(&bin).map_err(io)?;
    let link = bin.join(name);
    let _ = std::fs::remove_file(&link);
    // Relative, so it resolves the same inside the guest.
    #[cfg(unix)]
    std::os::unix::fs::symlink(format!("../{name}/{version}/{name}"), &link).map_err(io)?;
    #[cfg(not(unix))]
    std::fs::copy(&file, &link).map_err(io)?;
    // Older versions go.
    if let Ok(rd) = std::fs::read_dir(&home) {
        for e in rd.flatten() {
            if e.path().is_dir() && e.file_name() != std::ffi::OsStr::new(version) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(file)
}

fn is_linux_arm64_elf(b: &[u8]) -> bool {
    // ELF, 64-bit, little-endian, e_machine = EM_AARCH64 (183).
    b.len() > 20 && &b[..4] == b"\x7fELF" && b[4] == 2 && b[5] == 1 && u16::from_le_bytes([b[18], b[19]]) == 183
}

/// Add a Linux arm64 build of `name` from a local file (an ELF binary).
pub fn add_from_file(vm_dir: &Path, name: &str, from: &Path, version: &str) -> Result<PathBuf, String> {
    if kind_for(name).is_none() {
        return Err(format!("unknown harness CLI {name:?} (one of agy, claude, codex, copilot, pi, aider, hermes)"));
    }
    if version.is_empty() || version.len() > 64 || !version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) || version.starts_with('.') {
        return Err(format!("bad version {version:?} (letters, digits, . - _)"));
    }
    let bytes = std::fs::read(from).map_err(|e| format!("{}: {e}", from.display()))?;
    if !is_linux_arm64_elf(&bytes) {
        return Err(format!("{} isn't a Linux arm64 (aarch64) executable", from.display()));
    }
    place(vm_dir, name, version, &bytes)
}

#[derive(serde::Deserialize)]
struct AgyManifest {
    version: String,
    url: String,
    sha512: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Unpack agy's binary (`antigravity`) from its release tarball.
fn agy_from_tarball(tgz: &[u8]) -> Result<Vec<u8>, String> {
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(tgz));
    for e in ar.entries().map_err(|e| e.to_string())? {
        let mut e = e.map_err(|e| e.to_string())?;
        let path = e.path().map_err(|e| e.to_string())?.into_owned();
        if path.file_name().is_some_and(|n| n == "antigravity") && e.header().entry_type().is_file() {
            if e.size() > MAX_DOWNLOAD {
                return Err("agy's binary is too large".into());
            }
            let mut out = Vec::with_capacity(e.size() as usize);
            e.read_to_end(&mut out).map_err(|e| e.to_string())?;
            return Ok(out);
        }
    }
    Err("agy's release archive has no `antigravity` binary".into())
}

/// Check a downloaded agy release against its manifest and unpack it.
pub fn verify_agy(manifest_json: &[u8], tgz: &[u8]) -> Result<(String, Vec<u8>), String> {
    let m: AgyManifest = serde_json::from_slice(manifest_json).map_err(|e| format!("agy's release manifest doesn't parse: {e}"))?;
    if !m.version.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') || m.version.is_empty() {
        return Err("agy's release manifest has a bad version".into());
    }
    if hex(&Sha512::digest(tgz)) != m.sha512.trim().to_ascii_lowercase() {
        return Err("agy's download doesn't match the sha512 in its release manifest: refusing it".into());
    }
    let bin = agy_from_tarball(tgz)?;
    if !is_linux_arm64_elf(&bin) {
        return Err("agy's download isn't a Linux arm64 executable".into());
    }
    Ok((m.version, bin))
}

/// Download and install agy's Linux arm64 build. Returns its version.
pub async fn install_agy(vm_dir: &Path, progress: super::image::Progress<'_>) -> Result<String, String> {
    let client = ligus_forge::http_client_builder().connect_timeout(std::time::Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let mbytes = client.get(AGY_MANIFEST_URL).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("agy's release manifest: {e}"))?.bytes().await.map_err(|e| e.to_string())?;
    let m: AgyManifest = serde_json::from_slice(&mbytes).map_err(|e| format!("agy's release manifest doesn't parse: {e}"))?;
    if !m.url.starts_with(AGY_DOWNLOAD_PREFIX) {
        return Err(format!("agy's release manifest points somewhere unexpected ({}): refusing it", m.url));
    }
    let resp = client.get(&m.url).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("agy download: {e}"))?;
    let total = resp.content_length().unwrap_or(0);
    let mut buf: Vec<u8> = Vec::with_capacity(total.min(MAX_DOWNLOAD) as usize);
    {
        use futures_util::StreamExt;
        let mut s = resp.bytes_stream();
        while let Some(chunk) = s.next().await {
            let chunk = chunk.map_err(|e| format!("agy download: {e}"))?;
            buf.extend_from_slice(&chunk);
            if buf.len() as u64 > MAX_DOWNLOAD {
                return Err("agy's download is too large".into());
            }
            progress(buf.len() as u64, total);
        }
    }
    let (version, bin) = verify_agy(&mbytes, &buf)?;
    place(vm_dir, "agy", &version, &bin)?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[18..20].copy_from_slice(&183u16.to_le_bytes());
        b
    }

    fn tgz(name: &str, body: &[u8]) -> Vec<u8> {
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        t.append_data(&mut h, name, body).unwrap();
        let tar = t.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn agy_download_must_match_its_manifest_hash() {
        let archive = tgz("antigravity", &elf());
        let good = format!("{{\"version\":\"1.5.21\",\"url\":\"{AGY_DOWNLOAD_PREFIX}x.tgz\",\"sha512\":\"{}\"}}", hex(&Sha512::digest(&archive)));
        let (v, bin) = verify_agy(good.as_bytes(), &archive).unwrap();
        assert_eq!((v.as_str(), bin.len()), ("1.5.21", 64));
        let mut tampered = archive.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 1;
        assert!(verify_agy(good.as_bytes(), &tampered).unwrap_err().contains("sha512"));
        let mac = tgz("antigravity", b"\xcf\xfa\xed\xfe not linux");
        let m = format!("{{\"version\":\"1\",\"url\":\"u\",\"sha512\":\"{}\"}}", hex(&Sha512::digest(&mac)));
        assert!(verify_agy(m.as_bytes(), &mac).unwrap_err().contains("Linux arm64"));
        let bad_version = format!("{{\"version\":\"../x\",\"url\":\"u\",\"sha512\":\"{}\"}}", hex(&Sha512::digest(&archive)));
        assert!(verify_agy(bad_version.as_bytes(), &archive).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn add_from_file_checks_the_binary_and_links_it() {
        let d = std::env::temp_dir().join(format!("ligus-vm-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("claude");
        std::fs::write(&f, elf()).unwrap();
        add_from_file(&d, "claude", &f, "2.1.0").unwrap();
        assert!(installed_in(&d, "claude").is_some());
        assert_eq!(version_in(&d, "claude").as_deref(), Some("2.1.0"));
        assert_eq!(std::fs::read_link(d.join("tools/bin/claude")).unwrap(), PathBuf::from("../claude/2.1.0/claude"));
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        assert!(add_from_file(&d, "claude", &f, "2").is_err());
        assert!(add_from_file(&d, "nope", &f, "2").is_err());
        std::fs::write(&f, elf()).unwrap();
        assert!(add_from_file(&d, "claude", &f, "../..").is_err(), "a version can't leave tools/");
        let _ = std::fs::remove_dir_all(&d);
    }
}
