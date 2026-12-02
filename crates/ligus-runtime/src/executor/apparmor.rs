//! AppArmor's unprivileged-user-namespace restriction (Ubuntu 23.10+, 24.04)
//! and the fix for it: why bubblewrap can't create its namespaces here, and
//! the AppArmor profile for the `bwrap` binary that gives the bubblewrap tier
//! back.
//!
//! Everything here is pure (file contents, paths and stderr in, text out) so
//! the decision and the printed fix are tested without the host. Ligus only
//! ever *reads* `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` and
//! `/etc/apparmor.d`: it never writes a profile, loads one or runs `sudo`.

use std::path::{Path, PathBuf};

/// The sysctl that turns the restriction on (`1`).
pub const RESTRICT_SYSCTL: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Where AppArmor's profiles live.
pub const PROFILE_DIR: &str = "/etc/apparmor.d";

/// Where the docs explain the fix.
pub const DOCS: &str = "https://docs.langstroth.ai/operate/ops/linux-sandbox/#apparmor-profile";

/// What the bubblewrap tier gives an agent that the Landlock tier can't.
pub const UNLOCKS: &str = "The bubblewrap tier gives each turn its own private network namespace, so \"May run local servers\" works safely \
     (agents that need a 127.0.0.1 helper server); without it the Landlock tier keeps refusing local servers.";

/// The restriction is on: the sysctl reads `1`.
pub fn restricted(sysctl: Option<&str>) -> bool {
    sysctl.is_some_and(|v| v.trim() == "1")
}

/// bwrap's stderr says the kernel refused it a namespace (what it prints
/// under the AppArmor restriction: `setting up uid map: Permission denied`,
/// `loopback: Failed RTM_NEWADDR: Operation not permitted`, `No permissions
/// to create new namespace`).
pub fn denied(stderr: &str) -> bool {
    stderr.contains("Permission denied") || stderr.contains("Operation not permitted") || stderr.contains("No permissions to create")
}

/// The lines of an AppArmor profile that aren't comments.
fn rules(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty())
}

/// The file (of `profiles`: name and contents from [`PROFILE_DIR`]) holding
/// a profile that attaches to `bwrap` and allows `userns`, if any: Ubuntu
/// 24.10+'s `bwrap-userns-restrict`, Ligus's optional `ligus-bwrap`, or one
/// written from [`AppArmorFix::profile`].
pub fn existing_profile(bwrap: &Path, profiles: &[(String, String)]) -> Option<String> {
    let path = bwrap.to_string_lossy();
    profiles
        .iter()
        .filter(|(name, _)| !name.starts_with('.') && !name.ends_with(".dpkg-dist") && !name.ends_with(".dpkg-old"))
        .find(|(_, text)| {
            let attaches = rules(text).any(|l| l.contains(path.as_ref()) && l.contains('{'));
            let userns = rules(text).any(|l| {
                let l = l.trim_start_matches("allow ").trim_start_matches("audit ");
                l == "userns," || l.starts_with("userns ") || l.starts_with("userns create")
            });
            attaches && userns
        })
        .map(|(name, _)| name.clone())
}

/// Why bubblewrap failed, when the cause is the AppArmor restriction: `Some`
/// with the fix, else `None` (another cause).
pub fn diagnose(sysctl: Option<&str>, stderr: &str, bwrap: &Path, profiles: &[(String, String)]) -> Option<AppArmorFix> {
    (restricted(sysctl) && denied(stderr)).then(|| AppArmorFix { bwrap: bwrap.to_path_buf(), existing: existing_profile(bwrap, profiles) })
}

/// The fix for this host: a profile for the `bwrap` binary that grants
/// `userns`, or (one already exists) loading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppArmorFix {
    /// The bwrap binary, symlinks resolved (AppArmor attaches profiles by the
    /// real path).
    pub bwrap: PathBuf,
    /// A profile file in [`PROFILE_DIR`] that already grants bwrap `userns`
    /// but isn't in force (not loaded).
    pub existing: Option<String>,
}

impl AppArmorFix {
    /// The profile's file.
    pub fn file(&self) -> String {
        format!("{PROFILE_DIR}/{}", self.existing.as_deref().unwrap_or("bwrap"))
    }

    /// The bwrap path as an AppArmor attachment (quoted when it has spaces).
    fn attachment(&self) -> String {
        let p = self.bwrap.to_string_lossy();
        if p.chars().any(|c| c.is_whitespace()) {
            format!("\"{p}\"")
        } else {
            p.into_owned()
        }
    }

    /// The profile to write: Ubuntu 24.04's documented form for one binary
    /// that needs user namespaces. It attaches to the bwrap binary only and
    /// adds nothing but `userns` to what bwrap already may do.
    pub fn profile(&self) -> String {
        format!(
            "abi <abi/4.0>,\n\
             include <tunables/global>\n\
             \n\
             profile bwrap {} flags=(unconfined) {{\n  \
               userns,\n\
             \n  \
               # Site-specific additions and overrides. See local/README for details.\n  \
               include if exists <local/bwrap>\n\
             }}\n",
            self.attachment()
        )
    }

    /// The commands to run, in order (the person runs them; Ligus never does).
    pub fn commands(&self) -> Vec<String> {
        let file = self.file();
        let mut c = Vec::new();
        if self.existing.is_none() {
            c.push(format!("sudo tee {file} >/dev/null <<'EOF'\n{}EOF", self.profile()));
        }
        c.push(format!("sudo apparmor_parser -r {file}"));
        c
    }

    /// The sandbox status note that points at this fix.
    pub fn note(&self) -> String {
        format!("to restore the bubblewrap tier: {}", self.summary())
    }

    /// One line, for a `fix` field.
    pub fn summary(&self) -> String {
        match &self.existing {
            Some(_) => format!(
                "{} grants bwrap user namespaces but isn't loaded: run `sudo apparmor_parser -r {}`, then restart Ligus (ligus doctor --sandbox prints the steps; {DOCS})",
                self.file(),
                self.file()
            ),
            None => format!(
                "AppArmor blocks bubblewrap's user namespaces: add an AppArmor profile for {} that grants userns at {}, load it with `sudo apparmor_parser -r {}`, then restart Ligus (ligus doctor --sandbox prints it; {DOCS})",
                self.bwrap.display(),
                self.file(),
                self.file()
            ),
        }
    }

    /// The fix as people read it (ligus doctor, the desktop): why, the
    /// commands, the restart, and what it unlocks.
    pub fn render(&self) -> String {
        let mut out = String::new();
        match &self.existing {
            Some(_) => out.push_str(&format!(
                "AppArmor restricts unprivileged user namespaces here (kernel.apparmor_restrict_unprivileged_userns=1). {} grants bwrap user namespaces but isn't loaded. Load it:\n\n",
                self.file()
            )),
            None => out.push_str(&format!(
                "AppArmor restricts unprivileged user namespaces here (kernel.apparmor_restrict_unprivileged_userns=1) and no AppArmor profile lets {} create them. \
                 Add one for the bwrap binary only, and load it:\n\n",
                self.bwrap.display()
            )),
        }
        for c in self.commands() {
            out.push_str(&c);
            out.push('\n');
        }
        out.push_str("\nThen restart Ligus (the desktop, ligus serve or ligus worker) and check that `ligus doctor --sandbox` says bwrap. ");
        out.push_str(UNLOCKS);
        out.push_str(&format!("\nMore: {DOCS}\n"));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU_2410: &str = "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile bwrap /usr/bin/bwrap flags=(attach_disconnected,mediate_deleted) {\n  allow capability,\n  allow userns,\n  allow px /** -> bwrap//&unpriv_bwrap,\n}\n";

    fn bwrap() -> PathBuf {
        PathBuf::from("/usr/bin/bwrap")
    }

    #[test]
    fn restriction_and_denial_name_apparmor() {
        let fix = diagnose(Some("1\n"), "bwrap: setting up uid map: Permission denied\n", &bwrap(), &[]).expect("apparmor");
        assert_eq!(fix, AppArmorFix { bwrap: bwrap(), existing: None });
        assert!(diagnose(Some("1"), "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted", &bwrap(), &[]).is_some());
        assert!(diagnose(Some("1"), "bwrap: No permissions to create new namespace", &bwrap(), &[]).is_some());
    }

    #[test]
    fn other_causes_are_not_apparmor() {
        // Restriction off, or unreadable (no AppArmor): something else.
        assert!(diagnose(Some("0"), "bwrap: setting up uid map: Permission denied", &bwrap(), &[]).is_none());
        assert!(diagnose(None, "bwrap: setting up uid map: Permission denied", &bwrap(), &[]).is_none());
        // Restricted, but bwrap failed for another reason.
        assert!(diagnose(Some("1"), "bwrap: Creating new namespace failed: No space left on device", &bwrap(), &[]).is_none());
    }

    #[test]
    fn an_existing_bwrap_profile_is_found_and_only_loaded() {
        let profiles = vec![
            ("chrome".to_string(), "profile chrome /opt/google/chrome/chrome flags=(unconfined) {\n  userns,\n}\n".to_string()),
            ("bwrap-userns-restrict".to_string(), UBUNTU_2410.to_string()),
        ];
        assert_eq!(existing_profile(&bwrap(), &profiles).as_deref(), Some("bwrap-userns-restrict"));
        let fix = diagnose(Some("1"), "Permission denied", &bwrap(), &profiles).unwrap();
        assert_eq!(fix.commands(), vec!["sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict".to_string()]);
        assert!(fix.summary().contains("isn't loaded"), "{}", fix.summary());
        // A commented-out rule, another binary's profile or a backup copy
        // doesn't count.
        let commented = vec![("bwrap".to_string(), "# profile bwrap /usr/bin/bwrap {\n#  userns,\n# }\n".to_string())];
        assert_eq!(existing_profile(&bwrap(), &commented), None);
        let other = vec![("chrome".to_string(), profiles[0].1.clone())];
        assert_eq!(existing_profile(&bwrap(), &other), None);
        let backup = vec![("bwrap-userns-restrict.dpkg-old".to_string(), UBUNTU_2410.to_string())];
        assert_eq!(existing_profile(&bwrap(), &backup), None);
        // A profile for a different bwrap binary doesn't count either.
        assert_eq!(existing_profile(Path::new("/usr/local/bin/bwrap"), &profiles), None);
    }

    #[test]
    fn the_profile_names_the_bwrap_binary_and_only_grants_userns() {
        let fix = AppArmorFix { bwrap: PathBuf::from("/usr/local/bin/bwrap"), existing: None };
        let p = fix.profile();
        assert!(p.starts_with("abi <abi/4.0>,\ninclude <tunables/global>\n"), "{p}");
        assert!(p.contains("profile bwrap /usr/local/bin/bwrap flags=(unconfined) {\n  userns,\n"), "{p}");
        assert!(p.contains("include if exists <local/bwrap>\n}\n"), "{p}");
        // Scoped to that one binary: no glob attachment, no other rules.
        assert!(!p.contains('*'), "{p}");
        let rules: Vec<&str> = rules(&p).collect();
        assert_eq!(
            rules,
            vec![
                "abi <abi/4.0>,",
                "include <tunables/global>",
                "profile bwrap /usr/local/bin/bwrap flags=(unconfined) {",
                "userns,",
                "include if exists <local/bwrap>",
                "}"
            ]
        );
        // What we print is what detection then recognises.
        assert_eq!(existing_profile(&fix.bwrap, &[("bwrap".into(), p.clone())]).as_deref(), Some("bwrap"));
        // A path with a space is quoted.
        let spaced = AppArmorFix { bwrap: PathBuf::from("/opt/my tools/bwrap"), existing: None };
        assert!(spaced.profile().contains("profile bwrap \"/opt/my tools/bwrap\" flags=(unconfined) {"));
    }

    #[test]
    fn the_rendered_fix_writes_loads_restarts_and_says_what_it_unlocks() {
        let fix = AppArmorFix { bwrap: bwrap(), existing: None };
        let cmds = fix.commands();
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].starts_with("sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'\nabi <abi/4.0>,"), "{}", cmds[0]);
        assert!(cmds[0].ends_with("}\nEOF"), "{}", cmds[0]);
        assert_eq!(cmds[1], "sudo apparmor_parser -r /etc/apparmor.d/bwrap");
        let r = fix.render();
        assert!(r.contains("kernel.apparmor_restrict_unprivileged_userns=1"), "{r}");
        assert!(r.contains("restart Ligus"), "{r}");
        assert!(r.contains("private network namespace") && r.contains("May run local servers"), "{r}");
        assert!(r.contains(DOCS), "{r}");
        // Never the system-wide switch.
        assert!(!r.contains("=0") && !fix.summary().contains("=0"), "{r}");
        let s = fix.summary();
        assert!(s.contains("/usr/bin/bwrap") && s.contains("sudo apparmor_parser -r /etc/apparmor.d/bwrap") && !s.contains('\n'), "{s}");
    }
}
