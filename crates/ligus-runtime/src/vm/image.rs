//! The Linux sandbox's guest image: a signed, hash-pinned manifest per
//! Ligus release, downloaded on opt-in (never bundled in the app).
//!
//! The manifest (`ligus-vm-image-aarch64.json`) names exactly five files
//! with their SHA-256 and size: the kernel (`vmlinux`), the initramfs
//! (`initrd.img`, whose `/init` is `ligus-vm-init`), the read-only root
//! (`rootfs.erofs`), the guest's `ligus` (`runtime/ligus`, the release's
//! `aarch64-unknown-linux-musl` build) and the Mac helper
//! (`vmm/ligus-vmm`, signed ad hoc with the virtualization entitlement), for
//! a Ligus that doesn't carry one next to it. It is signed with Ed25519 by the
//! release key ([`RELEASE_KEYS`]); the detached signature is the base64 of
//! the 64 bytes, in `<manifest>.sig`. A manifest is accepted only when:
//! the signature verifies under a trusted key; its schema and arch match;
//! its `ligusVersion` is this build's (no rollback to an older image); it
//! names exactly those five files, each with a 64-hex SHA-256 and a size
//! under [`MAX_FILE_BYTES`]. Each file is hashed while it is copied or
//! downloaded into a staging dir and the install is swapped in only when
//! every file matches. A tampered or partial image is refused before boot.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "ligus.vm-image.v1";
pub const ARCH: &str = "aarch64";
pub const MANIFEST_NAME: &str = "ligus-vm-image-aarch64.json";
pub const SIG_SUFFIX: &str = ".sig";
pub const KERNEL: &str = "vmlinux";
pub const INITRD: &str = "initrd.img";
pub const ROOTFS: &str = "rootfs.erofs";
pub const RUNTIME: &str = "runtime/ligus";
pub const VMM: &str = "vmm/ligus-vmm";
pub const FILES: [&str; 5] = [KERNEL, INITRD, ROOTFS, RUNTIME, VMM];
pub const MAX_FILE_BYTES: u64 = 1 << 30;
const INSTALLED: &str = "installed.json";

/// The release image signing keys (Ed25519 public keys, hex). Release CI
/// signs each manifest with the matching private key, which only the
/// release workflow holds.
pub const RELEASE_KEYS: &[&str] = &[];

/// A development key, trusted by debug builds only
/// (`LIGUS_VM_IMAGE_DEV_PUBKEY`, hex), for images built by hand. Release
/// builds ignore it.
pub const DEV_KEY_ENV: &str = "LIGUS_VM_IMAGE_DEV_PUBKEY";

/// Where `ligus sandbox vm update` downloads from: the release's assets.
/// `LIGUS_VM_IMAGE_URL` (a base URL ending in `/`) overrides it, for a
/// mirror; the signature check is the same either way.
pub fn default_base_url() -> String {
    if let Ok(u) = ligus_core::names::var("LIGUS_VM_IMAGE_URL") {
        let u = u.trim();
        if !u.is_empty() {
            return if u.ends_with('/') { u.to_string() } else { format!("{u}/") };
        }
    }
    format!("https://github.com/langstroth-ai/ligus/releases/download/v{}/", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub schema: String,
    pub ligus_version: String,
    pub arch: String,
    /// The image's own version (date-based), for `status`.
    pub image_version: String,
    #[serde(default)]
    pub kernel_version: String,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    /// Where to download it (https), relative to the manifest's base URL
    /// when not absolute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl Manifest {
    pub fn file(&self, name: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.name == name)
    }
}

/// The trusted keys of this build.
pub fn trusted_keys() -> Vec<VerifyingKey> {
    let mut v: Vec<VerifyingKey> = RELEASE_KEYS.iter().filter_map(|h| parse_key(h)).collect();
    if cfg!(debug_assertions) {
        if let Some(k) = ligus_core::names::var(DEV_KEY_ENV).ok().and_then(|h| parse_key(&h)) {
            v.push(k);
        }
    }
    v
}

pub fn parse_key(hex: &str) -> Option<VerifyingKey> {
    let b = from_hex(hex.trim())?;
    VerifyingKey::from_bytes(&b.try_into().ok()?).ok()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Check `bytes` (a manifest) against `sig_text` (its `.sig`) and the rules
/// above. `expect_version` is this build's version (`None` only for a
/// manifest signed with the debug-only dev key).
pub fn verify_manifest(bytes: &[u8], sig_text: &str, keys: &[VerifyingKey], expect_version: Option<&str>) -> Result<Manifest, String> {
    if keys.is_empty() {
        return Err("this build of Ligus has no image signing key, so it can't verify a Linux sandbox image".into());
    }
    let sig = base64::engine::general_purpose::STANDARD.decode(sig_text.trim()).map_err(|_| "the image signature isn't base64".to_string())?;
    let sig = Signature::from_slice(&sig).map_err(|_| "the image signature has the wrong length".to_string())?;
    if !keys.iter().any(|k| k.verify_strict(bytes, &sig).is_ok()) {
        return Err("the image manifest's signature doesn't verify: refusing it".into());
    }
    let m: Manifest = serde_json::from_slice(bytes).map_err(|e| format!("the image manifest doesn't parse: {e}"))?;
    if m.schema != SCHEMA {
        return Err(format!("unknown image manifest schema {:?}", m.schema));
    }
    if m.arch != ARCH {
        return Err(format!("the image is for {:?}, not {ARCH}", m.arch));
    }
    if let Some(v) = expect_version {
        if m.ligus_version != v {
            return Err(format!("the image is for Ligus {}, not this Ligus ({v})", m.ligus_version));
        }
    }
    let mut names: Vec<&str> = m.files.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    let mut want = FILES.to_vec();
    want.sort_unstable();
    if names != want {
        return Err(format!("the image manifest must name exactly {FILES:?}"));
    }
    for f in &m.files {
        if !is_hex64(&f.sha256) {
            return Err(format!("{}: bad sha256", f.name));
        }
        if f.size == 0 || f.size > MAX_FILE_BYTES {
            return Err(format!("{}: bad size {}", f.name, f.size));
        }
        if let Some(u) = &f.url {
            if u.contains("://") && !u.starts_with("https://") {
                return Err(format!("{}: only https downloads", f.name));
            }
        }
    }
    Ok(m)
}

/// The version a manifest signed with these keys must carry: this build's,
/// unless the only key that verifies is the debug-only dev key.
fn expected_version(bytes: &[u8], sig_text: &str) -> Option<&'static str> {
    let release: Vec<VerifyingKey> = RELEASE_KEYS.iter().filter_map(|h| parse_key(h)).collect();
    let by_release = base64::engine::general_purpose::STANDARD
        .decode(sig_text.trim())
        .ok()
        .and_then(|s| Signature::from_slice(&s).ok())
        .is_some_and(|sig| release.iter().any(|k| k.verify_strict(bytes, &sig).is_ok()));
    (by_release || !cfg!(debug_assertions)).then_some(env!("CARGO_PKG_VERSION"))
}

/// Hash while copying `from` into `to`, at most `limit` bytes.
fn copy_hashing(mut from: impl Read, to: &Path, limit: u64) -> std::io::Result<(String, u64)> {
    if let Some(p) = to.parent() {
        std::fs::create_dir_all(p)?;
    }
    let mut out = std::fs::File::create(to)?;
    let mut h = Sha256::new();
    let mut n = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let r = from.read(&mut buf)?;
        if r == 0 {
            break;
        }
        n += r as u64;
        if n > limit {
            return Err(std::io::Error::other("file larger than the manifest says"));
        }
        h.update(&buf[..r]);
        out.write_all(&buf[..r])?;
    }
    out.sync_all()?;
    Ok((to_hex(&h.finalize()), n))
}

/// SHA-256 (hex) and length of a file.
pub fn hash_file(p: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut n = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let r = file.read(&mut buf)?;
        if r == 0 {
            break;
        }
        n += r as u64;
        h.update(&buf[..r]);
    }
    Ok((to_hex(&h.finalize()), n))
}

fn check(f: &FileEntry, got: (String, u64)) -> Result<(), String> {
    if got.1 != f.size || got.0 != f.sha256 {
        return Err(format!("{} doesn't match the signed manifest (sha256 {}, {} bytes): refusing the image", f.name, got.0, got.1));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InstalledRecord {
    manifest_sha256: String,
    files: Vec<(String, u64, i128)>,
}

fn mtime_ns(p: &Path) -> Option<i128> {
    let m = std::fs::metadata(p).ok()?;
    let t = m.modified().ok()?;
    Some(t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as i128).unwrap_or(0))
}

/// Swap a verified staging dir in as the image, and record it.
fn commit(staging: &Path, image_dir: &Path, manifest_bytes: &[u8], sig: &str, m: &Manifest) -> Result<(), String> {
    let io = |e: std::io::Error| format!("installing the image: {e}");
    std::fs::write(staging.join(MANIFEST_NAME), manifest_bytes).map_err(io)?;
    std::fs::write(staging.join(format!("{MANIFEST_NAME}{SIG_SUFFIX}")), sig).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for exe in [RUNTIME, VMM] {
            std::fs::set_permissions(staging.join(exe), std::fs::Permissions::from_mode(0o755)).map_err(io)?;
        }
        // A helper this process downloaded runs from here: never as a
        // quarantined download (its hash is what makes it trusted).
        #[cfg(target_os = "macos")]
        if let Ok(p) = std::ffi::CString::new(staging.join(VMM).as_os_str().as_encoded_bytes()) {
            unsafe { libc::removexattr(p.as_ptr(), c"com.apple.quarantine".as_ptr(), 0) };
        }
        for f in [KERNEL, INITRD, ROOTFS] {
            std::fs::set_permissions(staging.join(f), std::fs::Permissions::from_mode(0o644)).map_err(io)?;
        }
    }
    let files = m.files.iter().map(|f| (f.name.clone(), f.size, mtime_ns(&staging.join(&f.name)).unwrap_or(0))).collect();
    let rec = InstalledRecord { manifest_sha256: to_hex(&Sha256::digest(manifest_bytes)), files };
    std::fs::write(staging.join(INSTALLED), serde_json::to_vec_pretty(&rec).unwrap_or_default()).map_err(io)?;
    let old = image_dir.with_extension("old");
    let _ = std::fs::remove_dir_all(&old);
    if image_dir.exists() {
        std::fs::rename(image_dir, &old).map_err(io)?;
    }
    std::fs::rename(staging, image_dir).map_err(io)?;
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

fn staging_for(image_dir: &Path) -> Result<PathBuf, String> {
    let s = image_dir.with_extension("staging");
    let _ = std::fs::remove_dir_all(&s);
    std::fs::create_dir_all(&s).map_err(|e| format!("{}: {e}", s.display()))?;
    Ok(s)
}

/// Install from a local dir holding the manifest, its signature and the
/// five files (an image built by hand, or downloaded by other means).
pub fn install_from_dir(src: &Path, image_dir: &Path) -> Result<Manifest, String> {
    let mbytes = std::fs::read(src.join(MANIFEST_NAME)).map_err(|e| format!("{}: {e}", src.join(MANIFEST_NAME).display()))?;
    let sig = std::fs::read_to_string(src.join(format!("{MANIFEST_NAME}{SIG_SUFFIX}"))).map_err(|e| format!("the manifest's signature: {e}"))?;
    let m = verify_manifest(&mbytes, &sig, &trusted_keys(), expected_version(&mbytes, &sig))?;
    let staging = staging_for(image_dir)?;
    let r = (|| {
        for f in &m.files {
            let from = std::fs::File::open(src.join(&f.name)).map_err(|e| format!("{}: {e}", f.name))?;
            check(f, copy_hashing(from, &staging.join(&f.name), f.size).map_err(|e| format!("{}: {e}", f.name))?)?;
        }
        commit(&staging, image_dir, &mbytes, &sig, &m)
    })();
    if r.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    r.map(|_| m)
}

/// Progress of a download: (bytes so far, total bytes).
pub type Progress<'a> = &'a (dyn Fn(u64, u64) + Send + Sync);

/// Download the manifest from `base_url`, verify it, then each file (hashed
/// as it streams in), and install.
pub async fn download(base_url: &str, image_dir: &Path, progress: Progress<'_>) -> Result<Manifest, String> {
    let client = ligus_forge::http_client_builder().connect_timeout(std::time::Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let get = |url: String| {
        let c = client.clone();
        async move {
            let r = c.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("{url}: HTTP {}", r.status()));
            }
            Ok(r)
        }
    };
    // Small files, read with a cap (never a body a server says is huge).
    async fn small(r: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
        use futures_util::StreamExt;
        let mut out = Vec::new();
        let mut s = r.bytes_stream();
        while let Some(c) = s.next().await {
            let c = c.map_err(|e| e.to_string())?;
            if out.len() + c.len() > cap {
                return Err("the image manifest is too large".into());
            }
            out.extend_from_slice(&c);
        }
        Ok(out)
    }
    let mbytes = small(get(format!("{base_url}{MANIFEST_NAME}")).await?, 1 << 20).await?;
    let sig = String::from_utf8(small(get(format!("{base_url}{MANIFEST_NAME}{SIG_SUFFIX}")).await?, 4096).await?).map_err(|_| "the image signature isn't text".to_string())?;
    let m = verify_manifest(&mbytes, &sig, &trusted_keys(), expected_version(&mbytes, &sig))?;
    let total: u64 = m.files.iter().map(|f| f.size).sum();
    let staging = staging_for(image_dir)?;
    let mut done = 0u64;
    let r: Result<(), String> = async {
        use futures_util::StreamExt;
        for f in &m.files {
            let url = match &f.url {
                Some(u) if u.starts_with("https://") => u.clone(),
                Some(u) => format!("{base_url}{u}"),
                None => format!("{base_url}{}", f.name),
            };
            let resp = get(url).await?;
            let to = staging.join(&f.name);
            if let Some(p) = to.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let mut out = std::fs::File::create(&to).map_err(|e| e.to_string())?;
            let mut h = Sha256::new();
            let mut n = 0u64;
            let mut s = resp.bytes_stream();
            while let Some(chunk) = s.next().await {
                let chunk = chunk.map_err(|e| format!("{}: {e}", f.name))?;
                n += chunk.len() as u64;
                if n > f.size {
                    return Err(format!("{} is larger than the signed manifest says: refusing the image", f.name));
                }
                h.update(&chunk);
                out.write_all(&chunk).map_err(|e| e.to_string())?;
                done += chunk.len() as u64;
                progress(done, total);
            }
            out.sync_all().map_err(|e| e.to_string())?;
            check(f, (to_hex(&h.finalize()), n))?;
        }
        commit(&staging, image_dir, &mbytes, &sig, &m)
    }
    .await;
    if r.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    r.map(|_| m)
}

/// A verified, installed image.
#[derive(Debug, Clone)]
pub struct Installed {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

impl Installed {
    pub fn kernel(&self) -> PathBuf {
        self.dir.join(KERNEL)
    }
    pub fn initrd(&self) -> PathBuf {
        self.dir.join(INITRD)
    }
    pub fn rootfs(&self) -> PathBuf {
        self.dir.join(ROOTFS)
    }
    /// The dir shared read-only into the guest (holds only `ligus`).
    pub fn runtime_dir(&self) -> PathBuf {
        self.dir.join("runtime")
    }
    /// The image's own `ligus-vmm`.
    pub fn vmm(&self) -> PathBuf {
        self.dir.join(VMM)
    }
    /// The short form of the manifest hash, for `status`.
    pub fn id(&self) -> String {
        std::fs::read(self.dir.join(MANIFEST_NAME)).map(|b| to_hex(&Sha256::digest(&b))[..12].to_string()).unwrap_or_default()
    }
}

/// The installed image, checked cheaply (per turn): the record written at
/// install matches the manifest on disk and every file's size and mtime.
/// [`verify_installed`] re-checks the signature and every hash.
pub fn installed_in(image_dir: &Path) -> Result<Installed, String> {
    let rec: InstalledRecord = std::fs::read(image_dir.join(INSTALLED))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| "the Linux sandbox image isn't installed".to_string())?;
    let mbytes = std::fs::read(image_dir.join(MANIFEST_NAME)).map_err(|_| "the Linux sandbox image's manifest is missing".to_string())?;
    if to_hex(&Sha256::digest(&mbytes)) != rec.manifest_sha256 {
        return Err("the Linux sandbox image's manifest changed since it was verified".into());
    }
    let manifest: Manifest = serde_json::from_slice(&mbytes).map_err(|_| "the Linux sandbox image's manifest doesn't parse".to_string())?;
    for (name, size, mtime) in &rec.files {
        let p = image_dir.join(name);
        let ok = std::fs::metadata(&p).is_ok_and(|m| m.len() == *size) && mtime_ns(&p) == Some(*mtime);
        if !ok {
            return Err(format!("the Linux sandbox image's {name} changed since it was verified"));
        }
    }
    Ok(Installed { dir: image_dir.to_path_buf(), manifest })
}

/// Full check of the installed image: signature, version and every hash.
pub fn verify_installed(image_dir: &Path) -> Result<Installed, String> {
    let mbytes = std::fs::read(image_dir.join(MANIFEST_NAME)).map_err(|_| "the Linux sandbox image isn't installed".to_string())?;
    let sig = std::fs::read_to_string(image_dir.join(format!("{MANIFEST_NAME}{SIG_SUFFIX}"))).map_err(|_| "the image signature is missing".to_string())?;
    let m = verify_manifest(&mbytes, &sig, &trusted_keys(), expected_version(&mbytes, &sig))?;
    for f in &m.files {
        check(f, hash_file(&image_dir.join(&f.name)).map_err(|e| format!("{}: {e}", f.name))?)?;
    }
    installed_in(image_dir)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    pub(crate) fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    /// A signed test image in `dir` (tiny files).
    pub(crate) fn make_image(dir: &Path, version: &str, sk: &SigningKey) -> Manifest {
        std::fs::create_dir_all(dir.join("runtime")).unwrap();
        std::fs::create_dir_all(dir.join("vmm")).unwrap();
        let mut files = Vec::new();
        for name in FILES {
            let body = format!("contents of {name}");
            std::fs::write(dir.join(name), &body).unwrap();
            files.push(FileEntry { name: name.into(), sha256: to_hex(&Sha256::digest(body.as_bytes())), size: body.len() as u64, url: None });
        }
        let m = Manifest { schema: SCHEMA.into(), ligus_version: version.into(), arch: ARCH.into(), image_version: "test".into(), kernel_version: String::new(), files };
        let bytes = serde_json::to_vec_pretty(&m).unwrap();
        std::fs::write(dir.join(MANIFEST_NAME), &bytes).unwrap();
        let sig = base64::engine::general_purpose::STANDARD.encode(sk.sign(&bytes).to_bytes());
        std::fs::write(dir.join(format!("{MANIFEST_NAME}{SIG_SUFFIX}")), sig).unwrap();
        m
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ligus-vm-image-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn sig_of(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(format!("{MANIFEST_NAME}{SIG_SUFFIX}"))).unwrap()
    }

    #[test]
    fn a_signed_manifest_verifies_and_anything_else_is_refused() {
        let d = tmp("verify");
        let sk = key();
        make_image(&d, "9.9.9", &sk);
        let bytes = std::fs::read(d.join(MANIFEST_NAME)).unwrap();
        let keys = [sk.verifying_key()];
        assert!(verify_manifest(&bytes, &sig_of(&d), &keys, Some("9.9.9")).is_ok());
        // No key in this build: refused, never "unchecked".
        assert!(verify_manifest(&bytes, &sig_of(&d), &[], Some("9.9.9")).unwrap_err().contains("no image signing key"));
        // Another key.
        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert!(verify_manifest(&bytes, &sig_of(&d), &[other], Some("9.9.9")).unwrap_err().contains("signature"));
        // One flipped byte in the manifest.
        let mut bad = bytes.clone();
        let i = bad.iter().position(|b| *b == b'9').unwrap();
        bad[i] = b'8';
        assert!(verify_manifest(&bad, &sig_of(&d), &keys, Some("9.9.9")).is_err());
        // Rollback: a validly signed manifest for another version.
        assert!(verify_manifest(&bytes, &sig_of(&d), &keys, Some("10.0.0")).unwrap_err().contains("not this Ligus"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn manifests_must_name_exactly_the_four_files_safely() {
        let sk = key();
        let keys = [sk.verifying_key()];
        let base = Manifest {
            schema: SCHEMA.into(),
            ligus_version: "1".into(),
            arch: ARCH.into(),
            image_version: "t".into(),
            kernel_version: String::new(),
            files: FILES.iter().map(|n| FileEntry { name: (*n).into(), sha256: "a".repeat(64), size: 1, url: None }).collect(),
        };
        let sign = |m: &Manifest| {
            let b = serde_json::to_vec(m).unwrap();
            let s = base64::engine::general_purpose::STANDARD.encode(sk.sign(&b).to_bytes());
            verify_manifest(&b, &s, &keys, Some("1"))
        };
        assert!(sign(&base).is_ok());
        let mut m = base.clone();
        m.files[0].name = "../../evil".into();
        assert!(sign(&m).is_err(), "a path outside the image dir");
        let mut m = base.clone();
        m.files.push(FileEntry { name: "extra".into(), sha256: "a".repeat(64), size: 1, url: None });
        assert!(sign(&m).is_err(), "an extra file");
        let mut m = base.clone();
        m.files[1].url = Some("http://example.com/x".into());
        assert!(sign(&m).is_err(), "plain http");
        let mut m = base.clone();
        m.files[2].size = MAX_FILE_BYTES + 1;
        assert!(sign(&m).is_err(), "oversized");
        let mut m = base.clone();
        m.arch = "x86_64".into();
        assert!(sign(&m).is_err(), "wrong arch");
    }

    /// V-sec-7: a tampered image file is refused, and nothing is installed.
    #[test]
    fn install_refuses_a_tampered_file_and_detects_later_tampering() {
        let src = tmp("src");
        let dst = tmp("dst").join("image");
        let sk = key();
        make_image(&src, env!("CARGO_PKG_VERSION"), &sk);
        // SAFETY (test): the env var is read by trusted_keys() in this process.
        std::env::set_var(DEV_KEY_ENV, to_hex(sk.verifying_key().as_bytes()));
        std::fs::write(src.join(ROOTFS), "contents of rootfs.erofX").unwrap();
        let e = install_from_dir(&src, &dst).unwrap_err();
        assert!(e.contains("rootfs.erofs") && e.contains("refusing"), "{e}");
        assert!(!dst.exists(), "nothing installed");
        assert!(installed_in(&dst).is_err());
        std::fs::write(src.join(ROOTFS), "contents of rootfs.erofs").unwrap();
        install_from_dir(&src, &dst).unwrap();
        assert!(installed_in(&dst).is_ok());
        assert!(verify_installed(&dst).is_ok());
        // Changed after install: the cheap check catches the size, the full
        // check the hash.
        std::fs::write(dst.join(KERNEL), "contents of vmlinuX").unwrap();
        assert!(installed_in(&dst).is_err());
        assert!(verify_installed(&dst).is_err());
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(dst.parent().unwrap());
    }
}
