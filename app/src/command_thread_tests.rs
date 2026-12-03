//! Commands that take the service lock run off the main thread.
//!
//! A write holds the service lock while it waits for a passkey. A
//! synchronous command runs on the main thread: if it takes that lock, the
//! window blocks, and so does the passkey dialog the write is waiting for,
//! until the wait times out. Such commands are `async` and use `off_main`.
//!
//! A source scan: a function "locks" if its body takes the service lock or
//! calls (by name, two levels deep) a top-level function that does. Names
//! are matched loosely, so a false alarm is possible; a miss through a
//! method or a closure is too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") && !p.file_name().unwrap().to_string_lossy().contains("test") {
            out.push(p);
        }
    }
}

/// The `{ … }` block starting at byte `open` (brace-matched).
fn block(src: &str, open: usize) -> &str {
    let mut depth = 0i32;
    for (i, c) in src[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    &src[open..]
}

/// Every identifier directly followed by `(`, except method calls.
fn called(body: &str) -> BTreeSet<String> {
    let b = body.as_bytes();
    let mut out = BTreeSet::new();
    for (i, &c) in b.iter().enumerate() {
        if c != b'(' {
            continue;
        }
        let mut s = i;
        while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
            s -= 1;
        }
        // A method call (`v.push(…)`) isn't a call of a top-level function.
        if s < i && (s == 0 || b[s - 1] != b'.') {
            out.insert(body[s..i].to_string());
        }
    }
    out
}

struct Func {
    name: String,
    file: PathBuf,
    line: usize,
    is_command: bool,
    is_async: bool,
    body: String,
}

fn functions(files: &[PathBuf]) -> Vec<Func> {
    let mut out = Vec::new();
    for f in files {
        let src = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = src.split_inclusive('\n').collect();
        let mut offset = 0;
        for (i, l) in lines.iter().enumerate() {
            let at = offset;
            offset += l.len();
            // Top-level functions only (commands are; a method's name, such
            // as `new` or `get`, would match far too much).
            let t = *l;
            if t.starts_with(char::is_whitespace) {
                continue;
            }
            let Some(p) = t.find("fn ") else { continue };
            let head = &t[..p];
            if !head.split_whitespace().all(|w| w == "pub" || w.starts_with("pub(") || w == "async" || w == "const" || w == "unsafe") {
                continue;
            }
            let name: String = t[p + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if name.is_empty() {
                continue;
            }
            let Some(open) = src[at..].find('{').map(|o| at + o) else { continue };
            if src[at..open].contains(';') {
                continue; // a declaration without a body
            }
            let mut j = i;
            let mut is_command = false;
            while j > 0 && lines[j - 1].trim_start().starts_with("#[") {
                j -= 1;
                is_command |= lines[j].trim_start().starts_with("#[tauri::command");
            }
            out.push(Func { name, file: f.clone(), line: i + 1, is_command, is_async: head.contains("async"), body: block(&src, open).to_string() });
        }
    }
    out
}

fn scan() -> Vec<Func> {
    let mut files = Vec::new();
    rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    functions(&files)
}

#[test]
fn no_synchronous_command_takes_the_service_lock() {
    let fns = scan();
    let mut calls: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut lockers: BTreeSet<&str> = BTreeSet::new();
    for f in &fns {
        if f.body.contains("service.lock") {
            lockers.insert(&f.name);
        }
        calls.entry(&f.name).or_default().extend(called(&f.body));
    }
    for _ in 0..2 {
        let more: Vec<&str> = calls.iter().filter(|(n, c)| !lockers.contains(*n) && c.iter().any(|x| lockers.contains(x.as_str()))).map(|(n, _)| *n).collect();
        lockers.extend(more);
    }
    let bad: Vec<String> = fns
        .iter()
        .filter(|f| f.is_command && !f.is_async)
        .filter(|f| f.body.contains("service.lock") || called(&f.body).iter().any(|c| lockers.contains(c.as_str())))
        .map(|f| format!("{}:{} {}", f.file.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap_or(&f.file).display(), f.line, f.name))
        .collect();
    assert!(bad.is_empty(), "synchronous commands that take the service lock (make them async with off_main): {bad:?}");
}

#[test]
fn the_scan_sees_commands_and_their_bodies() {
    let fns = scan();
    let la = fns.iter().find(|f| f.name == "list_approvals").expect("list_approvals is found");
    assert!(la.is_command && la.is_async);
    let sync = fns.iter().find(|f| f.name == "list_approvals_sync").expect("its body is found");
    assert!(sync.body.contains("service.lock"), "the scan reads whole bodies");
    assert!(fns.iter().filter(|f| f.is_command && !f.is_async).count() > 50, "the scan finds the synchronous commands");
}
