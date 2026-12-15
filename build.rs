fn main() {
    // `.git/HEAD` alone is not enough on a branch. Its contents are
    // `ref: refs/heads/main` and do not change when that branch moves, so a
    // `cargo build` after a `git pull` or a local commit kept embedding the
    // OLD hash and `--version` lied until something touched the file. Ask git
    // which ref HEAD points at and watch that file too. On a detached HEAD
    // (what CI checks out) HEAD holds the SHA itself, so the first line
    // already covers it.
    println!("cargo:rerun-if-changed=.git/HEAD");
    if let Some(ref_path) = resolve_head_ref() {
        println!("cargo:rerun-if-changed={ref_path}");
    }

    let git_hash = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "release".to_string());

    println!("cargo:rustc-env=ZTA_GIT_HASH={}", git_hash);
}

/// The file `.git/HEAD` refers to when it is a symref (e.g. `.git/refs/heads/main`),
/// or `None` when HEAD is detached or git is unavailable.
///
/// Best effort by design: a missing rerun hint costs a stale `--version`, but a
/// panic here breaks every build on a machine without git.
fn resolve_head_ref() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--symbolic-full-name", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let name = String::from_utf8(out.stdout).ok()?;
    let name = name.trim().to_string();
    // Detached HEAD: `rev-parse` prints nothing at all.
    if name.is_empty() {
        return None;
    }
    // `name` is like `refs/heads/main`. Watch the file inside `.git` when it
    // exists, rather than resolving the ref to a commit -- a commit hash goes
    // stale exactly the way HEAD did.
    let in_dot_git = format!(".git/{name}");
    if std::path::Path::new(&in_dot_git).exists() {
        return Some(in_dot_git);
    }
    // Packed refs: `.git/refs/...` may be absent while `.git/packed-refs` is not.
    if std::path::Path::new(".git/packed-refs").exists() {
        return Some(".git/packed-refs".to_string());
    }
    None
}
