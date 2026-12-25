mod config;
mod index;
mod layout;
mod rendezvous;
mod mount;
mod node;
mod supervisor;
mod swarm;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use config::{Config, Ticket, write_private};
use iroh::RelayMode;
use tokio::sync::watch;

/// A peer-to-peer pool of files, mounted as one volume.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Where this member keeps its identity and cache [default: ~/.kfs]
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Select only the public pool (start or status only)
    #[arg(long, global = true)]
    global: bool,
    /// Select a named private pool
    #[arg(long, global = true, conflicts_with = "global")]
    pool: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new pool
    Create { name: String },
    /// Join a pool using an invite from any member
    Join { ticket: String },
    /// Mount the public pool and every pool you belong to (runs until Ctrl-C)
    ///
    /// Pools created or joined while this runs are mounted automatically. Use
    /// --pool or --global to run a single pool instead.
    Start(StartArgs),
    /// List, create or delete a snapshot of the indexed pool
    Tag {
        /// Delete a tag created by this member
        #[arg(short, long, requires = "name")]
        delete: bool,
        name: Option<String>,
    },
    /// Show a read-only tag or return to writable HEAD
    Checkout { version: String },
    /// Print an invite (the pool must be running)
    Invite,
    /// Show peers and transfer totals
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Clone)]
struct StartArgs {
    /// Override the mount point of a single pool [default: ~/kfs/<pool>]
    #[arg(long)]
    mount: Option<PathBuf>,
    /// Take part without mounting anything
    #[arg(long, conflicts_with = "mount")]
    no_mount: bool,
    /// Name shown to other members; only used in the public pool with --global
    #[arg(long)]
    name: Option<String>,
    /// Disk space per pool for other members' files, e.g. 500M or 20G
    #[arg(long, default_value = "5G", value_parser = parse_size)]
    cache: u64,
    /// Copies to keep of every file across a private pool [default: 2]; the
    /// public pool keeps none unless this is combined with --global
    #[arg(long)]
    replicas: Option<usize>,
    /// "default", "none", or the URL of your own iroh relay
    #[arg(long, default_value = "default", value_parser = parse_relay)]
    relay: RelayMode,
    /// Do not use the local network or the DHT to find members; leaves out the public pool
    #[arg(long)]
    no_discovery: bool,
}

fn parse_relay(s: &str) -> Result<RelayMode, String> {
    Ok(match s {
        "default" => RelayMode::Default,
        "none" => RelayMode::Disabled,
        url => RelayMode::Custom(url.parse::<iroh::RelayUrl>().map_err(|e| format!("bad relay URL: {e}"))?.into()),
    })
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim().to_uppercase();
    let (num, mult) = match s.trim_end_matches('B').split_at(s.trim_end_matches('B').len().saturating_sub(1)) {
        (n, "K") => (n.to_string(), 1u64 << 10),
        (n, "M") => (n.to_string(), 1 << 20),
        (n, "G") => (n.to_string(), 1 << 30),
        (n, "T") => (n.to_string(), 1 << 40),
        (a, b) => (format!("{a}{b}"), 1),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("{s:?} is not a size like 500M or 20G"))
}

fn human(n: u64) -> String {
    let mut v = n as f64;
    for u in ["B", "KB", "MB", "GB"] {
        if v < 1024.0 {
            return if u == "B" { format!("{n} B") } else { format!("{v:.1} {u}") };
        }
        v /= 1024.0;
    }
    format!("{v:.1} TB")
}

fn read_status(home: &Path) -> Result<node::Status> {
    let raw = std::fs::read(home.join("status.json")).context("kfs is not running")?;
    let s: node::Status = serde_json::from_slice(&raw)?;
    if node::now_ms().saturating_sub(s.updated) > 10_000 {
        bail!("kfs is not running");
    }
    Ok(s)
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_env("KFS_LOG")
        .unwrap_or_else(|_| "error,kfs=info".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();

    let cli = Cli::parse();
    let user = std::env::home_dir().context("no home directory")?;
    let base = cli.home.unwrap_or_else(|| user.join(".kfs"));
    let global = cli.global;
    // Without a selection, start and status cover every pool.
    let all = !global && cli.pool.is_none();
    let home = if let Some(name) = &cli.pool {
        layout::validate(name)?;
        layout::private_home(&base, name)?
    } else if global {
        if !matches!(cli.cmd, Cmd::Start { .. } | Cmd::Status { .. }) {
            bail!("use `kfs start --global` or `kfs status --global`; no invite is needed");
        }
        layout::global_home(&base)
    } else {
        base.clone()
    };
    match cli.cmd {
        Cmd::Create { name } => {
            layout::validate(&name)?;
            let home = layout::new_home(&home, &name, cli.pool.as_deref())?;
            Config::init(&home, Ticket { name: name.clone(), secret: rand::random(), peers: vec![] })?;
            println!("Pool created. {}", next_step(&base, &name));
        }
        Cmd::Join { ticket } => {
            let t = Ticket::decode(&ticket)?;
            if t.is_global() {
                bail!("the public pool needs no invite; run `kfs start`");
            }
            layout::validate(&t.name)?;
            let home = layout::new_home(&home, &t.name, cli.pool.as_deref())?;
            let cfg = Config::init(&home, t)?;
            println!("Joined {:?}. {}", cfg.ticket.name, next_step(&base, &cfg.ticket.name));
        }
        Cmd::Tag { name, delete } => {
            node::tags::request(&home, if delete { "delete" } else { "tag" }, name.as_deref()).await?
        }
        Cmd::Checkout { version } => node::tags::request(&home, "checkout", Some(&version)).await?,
        Cmd::Invite => {
            // Tell "no private pool" apart from "not running".
            Config::load(&home)?;
            read_status(&home)?;
            println!("{}", std::fs::read_to_string(home.join("invite"))?);
        }
        Cmd::Status { json } => {
            if !all {
                let s = read_status(&home)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&s)?);
                } else {
                    print_status(&s);
                }
                return Ok(());
            }
            let mut homes = layout::private_homes(&base)?;
            homes.push(layout::global_home(&base));
            let running: Vec<_> = homes.iter().filter_map(|h| read_status(h).ok()).collect();
            if running.is_empty() {
                bail!("kfs is not running");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&running)?);
            } else {
                running.iter().for_each(print_status);
            }
        }
        Cmd::Start(args) => {
            if all && args.mount.is_some() {
                bail!("--mount applies to one pool; add --pool <name> or --global");
            }
            let stop = stop_signal()?;
            println!("Press Ctrl-C to stop.");
            if all {
                supervisor::run(base, user, args, stop).await?;
            } else {
                start_pool(&home, &user, global, args, stop).await?;
            }
        }
    }
    Ok(())
}

fn next_step(base: &Path, name: &str) -> String {
    if supervisor::running(base) {
        "The running kfs will mount it in a few seconds.".into()
    } else {
        format!("Run `kfs start` to mount all your pools, or `kfs start --pool {name:?}` for just this one.")
    }
}

fn print_status(s: &node::Status) {
    println!("Pool {:?}: {} files", s.pool, s.files);
    println!("Publishing {} files", s.shared);
    println!("Holding {} of {} for the pool", human(s.cached), human(s.cache_limit));
    for p in &s.peers {
        let state = if p.online { "online " } else { "offline" };
        println!("  {state} {} ({}): shares {} files, sent you {}", p.name, p.id, p.files, human(p.downloaded));
    }
}

/// Becomes true on Ctrl-C or SIGTERM.
fn stop_signal() -> Result<watch::Receiver<bool>> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut int, mut term) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            _ = int.recv() => {}
            _ = term.recv() => {}
        }
        tx.send_replace(true);
    });
    Ok(rx)
}

/// Run one pool until told to stop.
async fn start_pool(home: &Path, user: &Path, global: bool, args: StartArgs, stop: watch::Receiver<bool>) -> Result<()> {
    if global && args.no_discovery {
        bail!("the global pool requires discovery");
    }
    let cfg = if global && !home.join("config.json").try_exists()? {
        Config::init(home, Ticket::global())?
    } else {
        Config::load(home)?
    };
    if cfg.ticket.is_global() != global {
        bail!("pool type mismatch; check --home and --global");
    }
    let replicas = args.replicas.unwrap_or(if global { 0 } else { 2 });
    if !global {
        layout::validate(&cfg.ticket.name)?;
    }
    let share = layout::files(home)?;
    let mount = if args.no_mount {
        None
    } else {
        let path = args.mount.unwrap_or_else(|| layout::mount_root(user).join(&cfg.ticket.name));
        let dir = resolve(&path)?;
        if dir.starts_with(&share) || share.starts_with(&dir) || dir.is_symlink() {
            bail!("invalid mount point {}", path.display());
        }
        Some(dir)
    };
    let mut name = args.name.or_else(|| if global { None } else { std::env::var("USER").ok() }).unwrap_or_else(|| "anonymous".into());
    while name.len() > 64 {
        name.pop();
    }
    if global {
        eprintln!("Public pool: anyone can read files copied here. Opened files may be cached and served.");
    }
    let pool = cfg.ticket.name.clone();
    let set = node::Settings {
        home: home.to_owned(),
        share,
        name,
        cache: args.cache,
        replicas,
        relay: args.relay,
        no_discovery: args.no_discovery,
    };
    run(cfg, set, mount, &pool, stop).await
}

/// Canonicalize a path that may not exist, or may be a dead mount.
fn resolve(p: &Path) -> Result<PathBuf> {
    let p = std::path::absolute(p)?;
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else { bail!("bad mount point") };
    std::fs::create_dir_all(parent)?;
    Ok(parent.canonicalize()?.join(name))
}

async fn run(cfg: Config, set: node::Settings, mount: Option<PathBuf>, pool: &str, mut stop: watch::Receiver<bool>) -> Result<()> {
    let home = set.home.clone();
    let (core, router) = node::start(cfg, set).await?;
    let mut mounted = None;
    let result = async {
        if let Some(dir) = &mount {
            mounted = Some(mount::mount(core.clone(), dir).await?);
            println!("Pool {pool:?} is mounted at {}", dir.display());
        }
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = stop.wait_for(|s| *s) => break,
                _ = tick.tick() => {
                    write_private(&home.join("status.json"), &serde_json::to_vec(&core.status())?)?;
                    if !core.is_global() {
                        write_private(&home.join("invite"), core.invite().as_bytes())?;
                    }
                }
            }
        }
        anyhow::Ok(())
    }
    .await;
    // Unmount while the server still answers, or the kernel would hang on it.
    if let Some(m) = mounted
        && let Err(e) = m.unmount().await
    {
        eprintln!("{e:#}");
    }
    core.save_peers();
    std::fs::remove_file(home.join("status.json")).ok();
    router.shutdown().await.ok();
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn sizes() {
        assert_eq!(super::parse_size("500M"), Ok(500 << 20));
        assert_eq!(super::parse_size("2gb"), Ok(2 << 30));
        assert_eq!(super::parse_size("42"), Ok(42));
        assert!(super::parse_size("lots").is_err());
        assert!(super::parse_size("").is_err());
    }
}
