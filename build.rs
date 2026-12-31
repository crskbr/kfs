use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn main() {
    println!("cargo:rerun-if-env-changed=PUDDLE_BUILD");
    println!("cargo:rerun-if-changed=build.rs");
    let build = std::env::var("PUDDLE_BUILD").ok().or_else(|| {
        // HEAD changes on checkout, the branch ref on commit. Resolve both for worktrees.
        if !std::path::Path::new(".git").exists() {
            return None;
        }
        // The reflog also catches a commit made when the branch ref was packed.
        let branch = git(&["symbolic-ref", "-q", "HEAD"]);
        for name in ["HEAD", "logs/HEAD"].into_iter().chain(branch.as_deref()) {
            let path = git(&["rev-parse", "--git-path", name])?;
            if std::path::Path::new(&path).exists() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
        git(&["log", "-1", "--format=%ct"])
    });
    println!("cargo:rustc-env=PUDDLE_BUILD={}", build.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0));
}
