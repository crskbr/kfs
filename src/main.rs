// SPDX-License-Identifier: MPL-2.0
mod config;
mod crypto;
mod enroll;
mod gate;
mod index;
mod layout;
mod leave;
mod members;
mod mount;
mod node;
mod report;
mod settings;
mod share;
mod supervisor;
mod swarm;
mod wire;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use config::{Config, Ticket, write_private};
use index::Keep;
use iroh::{RelayMode, SecretKey};
use members::{Log, Role};
use node::control::{Request, request};
use serde_json::Value;
use tokio::sync::watch;

/// A peer-to-peer pool of files, encrypted and mounted as one folder.
#[derive(Parser)]
#[command(version, after_help = "Mozilla Public License 2.0. Source code: https://github.com/crskbr/kfs")]
struct Cli {
    /// Where this device keeps its identity and encrypted data [default: ~/.kfs]
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Select a named pool
    #[arg(long, global = true)]
    pool: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new pool and print its recovery code
    ///
    /// Write the code down and keep it offline. It is the only way back in if you lose
    /// every admin device, and anyone who has it controls the pool.
    Create {
        name: String,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Join a pool using an invite from an admin
    Join {
        ticket: String,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
    },
    /// Get back into a pool with its recovery code, as an admin
    ///
    /// One device of the pool must be online. Run `kfs address` there and pass its output
    /// to --from. The code is read from standard input.
    Recover {
        #[arg(long)]
        from: String,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
        #[arg(long, default_value = "default", value_parser = parse_relay, hide = true)]
        relay: RelayMode,
        #[command(flatten)]
        discovery: node::Discovery,
    },
    /// Mount every pool you belong to (runs until Ctrl-C)
    ///
    /// Pools created or joined while this runs are mounted automatically. Use
    /// --pool to run a single pool instead.
    Start(StartArgs),
    /// List, create or delete a snapshot of the pool
    Tag {
        /// Delete a snapshot
        #[arg(short, long, requires = "name")]
        delete: bool,
        name: Option<String>,
    },
    /// Show a snapshot read-only, or return to the live pool with HEAD
    Checkout { version: String },
    /// List older versions of a file, or what was changed and deleted in a folder
    ///
    /// Replaced and deleted versions are kept for 90 days, or as `kfs set --history` says.
    History {
        /// A path inside the pool, e.g. photos/cat.jpg [default: the whole pool]
        #[arg(default_value = "")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Check complete encrypted copies on this device without fetching or repairing files
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Show which devices hold a file, whether a storage device has it, and its versions
    ///
    /// For a folder, counts the files in it that are on a storage device and lists the rest.
    Info {
        /// A path inside the pool, or the full path of something in a mounted pool
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Keep a file or folder offline here, or list marked paths and progress
    Keep {
        /// A pool path, a full mounted path, or . for the whole pool
        path: Option<String>,
        #[arg(long, requires = "path")]
        stop: bool,
        #[arg(long)]
        json: bool,
    },
    /// Make a link to one file, for somebody outside the pool to download with `kfs get`
    ///
    /// The link is for the version shown now. Later edits are not shared. Send it over
    /// something private: whoever has it can download the file until it expires. With no
    /// path, lists the links made on this device that still work.
    Share {
        /// A path inside the pool, or the full path of something in a mounted pool
        path: Option<String>,
        /// Days until it expires, 1 to 30
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Stop a link made on this device, by the id `kfs share` lists
        #[arg(long, value_name = "ID", conflicts_with = "path")]
        cancel: Option<String>,
        #[arg(long, conflicts_with = "cancel")]
        json: bool,
    },
    /// Download the file a link is for
    ///
    /// Needs no pool. A file that is there already is never replaced.
    Get {
        link: String,
        /// The folder to put it in, or a name for it [default: the current folder]
        #[arg(long)]
        to: Option<PathBuf>,
        #[arg(long, default_value = "default", value_parser = parse_relay)]
        relay: RelayMode,
        #[command(flatten)]
        discovery: node::Discovery,
    },
    /// Bring back an older version of a file, or every deleted file in a folder
    Restore {
        /// A path inside the pool
        path: String,
        /// Which version, as listed by `kfs history` [default: the latest one replaced]
        version: Option<String>,
    },
    /// Show how many files were deleted on this device lately, bring them back, or allow more
    ///
    /// After a quarter of the pool (at least 100 files, at most 1000) is deleted on this
    /// device within 10 minutes, no more can be until you choose `undo` or `allow`.
    Deletes {
        #[command(subcommand)]
        answer: Option<Answer>,
    },
    /// Print an invite for one device (admins only)
    ///
    /// Send it over something private: whoever has it can join until it is used or expires.
    Invite {
        /// admin, editor, reader, or storage, which holds encrypted copies it cannot read
        #[arg(long, default_value = "editor")]
        role: Role,
        /// How many devices may join with it
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// Days until it expires
        #[arg(long, default_value_t = 7)]
        days: u32,
    },
    /// Print where to find this pool, for `kfs recover --from` (lets nobody in by itself)
    Address,
    /// List the devices in a pool
    Members {
        #[arg(long)]
        json: bool,
    },
    /// Remove a device from a pool and change the pool's key
    Remove {
        /// Its name or id, as listed by `kfs members`
        device: String,
        /// Use the recovery code, read from standard input, to remove any device
        #[arg(long)]
        recovery: bool,
    },
    /// List every pool you belong to, running or not
    Pools {
        #[arg(long)]
        json: bool,
    },
    /// Show peers and transfer totals
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show or change a pool's settings; a running pool applies them within seconds
    ///
    /// With no options, prints the current values. --cache and --replicas are for this
    /// device, and one given to `kfs start` takes precedence until that kfs stops.
    /// --history is for the whole pool.
    Set {
        /// Disk space for other members' files, e.g. 500M or 20G [default: 5G]
        #[arg(long, value_parser = parse_size)]
        cache: Option<u64>,
        /// Copies to keep of every file across the pool [default: 2, storage devices: all].
        /// 0 turns copying off
        #[arg(long)]
        replicas: Option<usize>,
        /// Days every device in the pool keeps replaced and deleted versions, 1 to 3650, or
        /// "forever" [default: 90]. Admins only, while kfs is running
        ///
        /// Older versions are removed for good. The current version of a file always stays.
        #[arg(long, value_name = "DAYS")]
        history: Option<Keep>,
    },
    /// Leave a pool and delete its data from this device
    ///
    /// Every file stored on this device is saved to ~/<pool> (left kfs) first. Refuses
    /// while files exist only on this device, unless --force is given.
    Leave {
        /// Leave even if files would be lost or stop being available
        #[arg(long)]
        force: bool,
        /// Folder to save your files in, instead of your home folder
        #[arg(long, hide = true)]
        files_to: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Answer {
    /// Bring back the files deleted on this device in the last 10 minutes or before the pause
    Undo,
    /// Allow deleting any number of files on this device for 10 minutes
    Allow,
}

#[derive(Args, Clone)]
struct StartArgs {
    /// Override the mount point of a single pool [default: ~/Library/KFS/<pool> on macOS, ~/kfs/<pool> on Linux]
    #[arg(long)]
    mount: Option<PathBuf>,
    /// Take part without mounting anything
    #[arg(long, conflicts_with = "mount")]
    no_mount: bool,
    /// Disk space per pool for other members' files, e.g. 500M or 20G [default: 5G, or `kfs set`]
    ///
    /// A value given here takes precedence over `kfs set` until this kfs stops.
    #[arg(long, value_parser = parse_size)]
    cache: Option<u64>,
    /// Copies to keep of every file across a pool [default: 2, storage devices: all, or `kfs set`]
    ///
    /// A value given here takes precedence over `kfs set` until this kfs stops.
    #[arg(long)]
    replicas: Option<usize>,
    /// "default", "none", or the URL of your own iroh relay
    #[arg(long, default_value = "default", value_parser = parse_relay)]
    relay: RelayMode,
    #[command(flatten)]
    discovery: node::Discovery,
    /// Invites to pools to join first, separated by spaces
    ///
    /// Pools this device is already in are left alone, so the same value can be given at
    /// every start. Set it in the environment to keep it out of the process list.
    #[arg(long, value_name = "TICKETS", env = "KFS_JOIN", hide_env_values = true)]
    join: Option<String>,
    /// Stop when standard input closes, so that kfs cannot outlive the app running it
    #[arg(long, hide = true)]
    exit_with_stdin: bool,
}

/// One line of `kfs pools`.
#[derive(serde::Serialize)]
struct PoolInfo {
    name: String,
    /// Query the pool volume even when a full disk prevents writing status.json.
    low_disk: Option<bool>,
    /// Absent unless the pool is running.
    status: Option<node::Status>,
    /// Why the running kfs could not start this pool; it keeps retrying.
    error: Option<String>,
}

fn pool_info(base: &Path, home: &Path) -> Result<PoolInfo> {
    let name = Config::load(home)?.name;
    let status = read_status(home).ok();
    let failed = status.is_none() && supervisor::running(base);
    let error = failed.then(|| supervisor::last_error(home)).flatten();
    let low_disk = rustix::fs::statvfs(home).ok()
        .map(|disk| disk.f_bavail.saturating_mul(disk.f_frsize) < 512 * 1024 * 1024);
    Ok(PoolInfo { name, low_disk, status, error })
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
    // Without a selection, start and status cover every pool.
    let all = cli.pool.is_none();
    let home = if let Some(name) = &cli.pool {
        layout::validate(name)?;
        layout::private_home(&base, name)?
    } else {
        base.clone()
    };
    // The first pool usually lives in the base folder, but it may have been left.
    let first = if all && !base.join("config.json").is_file() {
        layout::private_homes(&base)?.into_iter().next().unwrap_or_else(|| home.clone())
    } else {
        home.clone()
    };
    match cli.cmd {
        Cmd::Create { name, device, json } => {
            let name = layout::nfc(&name);
            layout::validate(&name)?;
            let home = layout::new_home(&home, &name, cli.pool.as_deref())?;
            let root = SecretKey::generate();
            let cfg = Config::new(root.public(), name.clone(), device_name(device)?);
            let (log, _) = Log::create(&root, cfg.as_device(), node::now_ms())?;
            cfg.init(&home, &log)?;
            let code = crypto::recovery_encode(&root.to_bytes());
            if json {
                println!("{}", serde_json::json!({ "name": name, "recovery": code }));
                return Ok(());
            }
            println!(
                "Pool created. {}\n\nRecovery code:\n\n    {code}\n\n\
                 Write it down and keep it offline. It is shown only once. If you lose every admin\n\
                 device, it is the only way back in. Anyone who has it controls the pool.",
                next_step(&base, &name)
            );
        }
        Cmd::Join { ticket, device } => {
            let (name, role) = enroll::join(&home, cli.pool.as_deref(), &ticket, device)?;
            println!("Joining {name:?} as {role}. {}", next_step(&base, &name));
        }
        Cmd::Recover { from, device, relay, discovery } => {
            let t = Ticket::decode(&from)?;
            layout::validate(&t.name)?;
            let home = layout::new_home(&home, &t.name, cli.pool.as_deref())?;
            let root = SecretKey::from_bytes(&crypto::recovery_decode(&read_code()?)?);
            let mut cfg = Config::new(t.pool, t.name.clone(), device_name(device)?);
            cfg.peers = t.peers;
            node::recover(&cfg, &home, &root, relay, discovery).await?;
            println!("This device is now an admin of {:?}. {}", t.name, next_step(&base, &t.name));
        }
        Cmd::Tag { name: None, .. } => {
            let reply = request(&first, &Request::Tags).await?;
            let active = reply["active"].as_str();
            println!("{} HEAD", if active.is_none() { "*" } else { " " });
            let mut names: Vec<&str> = reply["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if let Some(a) = active.filter(|a| !names.contains(a)) {
                println!("* {a} (deleted)");
            }
            names.sort_unstable();
            for n in names {
                println!("{} {n}", if active == Some(n) { "*" } else { " " });
            }
        }
        Cmd::Tag { name: Some(name), delete: false } => say(request(&first, &Request::Tag { name }).await?),
        Cmd::Tag { name: Some(name), delete: true } => say(request(&first, &Request::DeleteTag { name }).await?),
        Cmd::Checkout { version } => say(request(&first, &Request::Checkout { name: version }).await?),
        Cmd::History { path, json } => {
            let reply = request(&first, &Request::History { path }).await?;
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_history(&reply) }
        }
        Cmd::Keep { path, stop, json } => {
            let (home, path) = match path {
                Some(p) if Path::new(&p).is_absolute() => {
                    let (home, path) = find_mounted(&base, &p)?;
                    (home, Some(path))
                }
                path => (first, path),
            };
            let reply = request(&home, &Request::Keep { path, stop }).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
            } else if let Some(rows) = reply.as_array() {
                if rows.is_empty() { println!("No paths marked on this device") }
                for row in rows {
                    println!("{}  {}", row["path"].as_str().unwrap_or_default(), row["message"].as_str().unwrap_or_default());
                }
            } else {
                say(reply);
            }
        }
        Cmd::Info { path, json } => {
            let (home, path) = if Path::new(&path).is_absolute() { find_mounted(&base, &path)? } else { (first, path) };
            let mut reply = request(&home, &Request::Info { path }).await?;
            reply["pool"] = Config::load(&home)?.name.into();
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_info(&reply) }
        }
        Cmd::Share { cancel: Some(id), .. } => say(request(&first, &Request::CancelShare { id }).await?),
        Cmd::Share { path: None, json, .. } => {
            let reply = request(&first, &Request::Shares).await?;
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_shares(&reply) }
        }
        Cmd::Share { path: Some(path), days, json, .. } => {
            let (home, path) = if Path::new(&path).is_absolute() { find_mounted(&base, &path)? } else { (first, path) };
            let reply = request(&home, &Request::Share { path, days }).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
                return Ok(());
            }
            println!("{}", reply["link"].as_str().unwrap_or_default());
            // Apart from the link, so that the output can be passed on as it is.
            eprintln!(
                "\nAnyone with this link can download the file with `kfs get` for {days} day{}. To stop it: kfs share --cancel {}",
                if days == 1 { "" } else { "s" },
                reply["id"].as_str().unwrap_or_default()
            );
            if reply["stored"] != true {
                eprintln!("No storage device that can serve links has the file, so the link only works while a device with a copy is online.");
            }
        }
        Cmd::Get { link, to, relay, discovery } => get(&link, to, relay, discovery).await?,
        Cmd::Restore { path, version } => say(request(&first, &Request::Restore { path, version }).await?),
        Cmd::Deletes { answer } => {
            let ask = match answer {
                None => Request::Deletes,
                Some(Answer::Undo) => Request::UndoDeletes,
                Some(Answer::Allow) => Request::AllowDeletes,
            };
            say(request(&first, &ask).await?)
        }
        Cmd::Invite { role, uses, days } => {
            // Tell "no pool" apart from "not running".
            Config::load(&first)?;
            say(request(&first, &Request::Invite { role, uses, days }).await?)
        }
        Cmd::Verify { json } => {
            let reply = request(&first, &Request::Verify).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
            } else {
                for issue in reply["issues"].as_array().into_iter().flatten() {
                    println!("{}  {}", issue["status"].as_str().unwrap_or_default(), issue["hash"].as_str().unwrap_or_default());
                }
                println!("{} verified, {} missing, {} corrupt, {} unreadable, {} uncached, {} partial, {} evicted",
                    reply["verified"], reply["missing"], reply["corrupt"], reply["unreadable"],
                    reply["uncached"], reply["partial"], reply["evicted"]);
                if reply["wanted_known"] == false {
                    println!("The pool's file list is incomplete. More uncached files may exist.");
                }
            }
            ensure!(reply["ok"] == true, "local verification failed");
        }
        Cmd::Address => say(request(&first, &Request::Address).await?),
        Cmd::Members { json } => {
            let mut reply = request(&first, &Request::Members).await?;
            let s = read_status(&first)?;
            if json {
                reply.as_array_mut().context("expected a member list")?.push(serde_json::json!({
                    "id": s.id, "name": s.device, "role": s.role, "online": true,
                    "this_device": true, "removable": false, "kfs": s.kfs,
                }));
                println!("{}", serde_json::to_string_pretty(&reply)?);
                return Ok(());
            }
            println!("{}  {} ({}), this device{}", s.id, s.device, s.role.as_deref().unwrap_or("waiting"), kfs_note(&s.kfs));
            for p in serde_json::from_value::<Vec<node::PeerStatus>>(reply)? {
                let online = if p.online { "online" } else { "offline" };
                let note = if p.withheld { "; no access, because its invite was no longer valid: remove it and invite it again" } else { "" };
                println!("{}  {} ({}), {online}{}{note}", p.id, p.name, p.role, kfs_note(&p.kfs));
            }
        }
        Cmd::Remove { device, recovery } => {
            let recovery = recovery.then(read_code).transpose()?;
            say(request(&first, &Request::Remove { device, recovery }).await?)
        }
        Cmd::Pools { json } => {
            let mut pools = layout::private_homes(&base)?
                .iter()
                .map(|h| pool_info(&base, h))
                .collect::<Result<Vec<_>>>()?;
            pools.sort_by(|a, b| a.name.cmp(&b.name));
            if json {
                println!("{}", serde_json::to_string_pretty(&pools)?);
                return Ok(());
            }
            for p in pools {
                let state = match (&p.status, &p.error) {
                    (Some(s), _) => s.mount.as_ref().map_or("running".into(), |m| format!("mounted at {}", m.display())),
                    (None, Some(e)) => format!("failed: {e}"),
                    (None, None) => "not running".into(),
                };
                println!("{}: {state}", p.name);
            }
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
            let homes = layout::private_homes(&base)?;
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
        Cmd::Set { cache, replicas, history } => {
            let cfg = Config::load(&first)?;
            let name = &cfg.name;
            // First, because it can be refused, and then nothing should have changed.
            if let Some(keep) = history {
                say(request(&first, &Request::KeepHistory { keep }).await?);
            }
            let changing = cache.is_some() || replicas.is_some();
            if changing {
                settings::save(&first, cache, replicas)?;
            }
            println!("Pool {name:?}: {}", describe(settings::load(&first)?));
            let log = Log::decode(cfg.pool, &std::fs::read(first.join("members.bin")).context("reading the member list")?)?;
            let view = log.view();
            let source = if view.keep_set().is_some() { "set by an admin" } else { "default" };
            println!("Old versions are kept {} on every device ({source})", view.keep());
            if changing {
                println!("A running pool applies this within a few seconds.");
            }
        }
        Cmd::Leave { force, files_to } => {
            let home = if all { only_pool(&base)? } else { home };
            println!("{}", leave::leave(&base, &home, &user, force, files_to.as_deref())?);
        }
        Cmd::Start(args) => {
            if all && args.mount.is_some() {
                bail!("--mount applies to one pool; add --pool <name>");
            }
            let stop = stop_signal(args.exit_with_stdin)?;
            println!("Press Ctrl-C to stop.");
            tracing::info!("kfs {} started, data in {}", env!("CARGO_PKG_VERSION"), home.display());
            if all {
                supervisor::run(base, user, args, stop).await?;
            } else {
                if let Some(tickets) = &args.join {
                    enroll::join_all(&home, cli.pool.as_deref(), tickets);
                }
                start_pool(&home, &user, args, stop).await?;
            }
        }
    }
    Ok(())
}

fn say(reply: Value) {
    println!("{}", reply.as_str().map_or_else(|| reply.to_string(), str::to_string));
}

fn read_code() -> Result<String> {
    use std::io::{IsTerminal, Write};
    if std::io::stdin().is_terminal() {
        print!("Recovery code: ");
        std::io::stdout().flush()?;
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

/// The name given, or the one in KFS_NAME, or what this computer is called.
fn device_name(given: Option<String>) -> Result<String> {
    let set = || std::env::var("KFS_NAME").ok().filter(|n| !n.trim().is_empty());
    let name = given.or_else(set).unwrap_or_else(|| {
        let ask = |program: &str, args: &[&str]| {
            let out = std::process::Command::new(program).args(args).output().ok().filter(|o| o.status.success())?;
            let name = String::from_utf8(out.stdout).ok()?.trim().to_string();
            (!name.is_empty()).then_some(name)
        };
        ask("/usr/sbin/scutil", &["--get", "ComputerName"])
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
            .or_else(|| ask("hostname", &[]))
            .unwrap_or_else(|| "device".into())
    });
    ensure!(
        !name.trim().is_empty() && name.len() <= 64 && !name.chars().any(char::is_control),
        "a device name is 1–64 bytes without line breaks"
    );
    Ok(name.trim().to_string())
}

fn ago(ms: u64) -> String {
    let s = node::now_ms().saturating_sub(ms) / 1000;
    let (n, unit) = match s {
        0..60 => return "just now".into(),
        60..3600 => (s / 60, "minute"),
        3600..86400 => (s / 3600, "hour"),
        _ => (s / 86400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

fn print_history(reply: &Value) {
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    let when = |v: &Value, key: &str| ago(v[key].as_u64().unwrap_or(0));
    let size = |v: &Value| human(v["size"].as_u64().unwrap_or(0));
    if let Some(versions) = reply["versions"].as_array() {
        for v in versions {
            let fate = if v["current"] == true {
                "current".into()
            } else {
                format!("replaced or deleted {} by {}", when(v, "replaced"), text(v, "replaced_by"))
            };
            println!("{}  {}, changed {} by {}, {fate}", text(v, "version"), size(v), when(v, "modified"), text(v, "by"));
        }
        return;
    }
    let files = reply["files"].as_array().map_or(&[][..], |f| f);
    if files.is_empty() {
        println!("No old versions or deleted files. This pool keeps them {}", text(reply, "kept"));
    }
    for f in files {
        let what = if f["deleted"] == true { "deleted" } else { "changed" };
        println!("{what} {} by {}: {} ({})", when(f, "replaced"), text(f, "replaced_by"), text(f, "path"), size(f));
    }
}

fn print_shares(reply: &Value) {
    let links = reply.as_array().map_or(&[][..], |l| l);
    if links.is_empty() {
        println!("No links made on this device work now");
    }
    for l in links {
        let hours = l["expires"].as_u64().unwrap_or(0).saturating_sub(node::now_ms()) / 3_600_000;
        let left = match hours {
            0 => "less than an hour".into(),
            1 => "1 hour".into(),
            2..48 => format!("{hours} hours"),
            _ => format!("{} days", hours / 24),
        };
        println!("{}  {}, {left} left", l["id"].as_str().unwrap_or_default(), l["path"].as_str().unwrap_or_default());
    }
}

async fn get(link: &str, to: Option<PathBuf>, relay: RelayMode, discovery: node::Discovery) -> Result<()> {
    use std::io::IsTerminal;
    let link = share::Link::decode(link)?;
    let to = to.unwrap_or_else(|| ".".into());
    let dest = if to.is_dir() { to.join(&link.name) } else { to };
    let shown = std::io::stderr().is_terminal();
    let last = std::cell::Cell::new(None);
    let progress = |done: u64| {
        let percent = done * 100 / link.size.max(1);
        if shown && last.replace(Some(percent)) != Some(percent) {
            eprint!("\r{percent}% of {}", human(link.size));
        }
    };
    let result = tokio::select! {
        r = node::get(&link, &dest, relay, discovery, progress) => r,
        // Returning, rather than being killed, removes the unfinished file.
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("stopped")),
    };
    if last.get().is_some() {
        eprintln!();
    }
    result?;
    println!("Saved {}", dest.display());
    Ok(())
}

fn print_info(reply: &Value) {
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    println!("{}\n{}", text(reply, "summary"), text(reply, "detail"));
    for path in reply["pending"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        println!("  {path}");
    }
    if let Some(kept) = reply["kept"].as_bool() {
        if kept {
            println!("Kept on this device: {}", reply["keep_status"].as_str().unwrap_or_default());
        } else {
            println!("Not marked to keep on this device");
        }
    }
    if let Some(devices) = reply["devices"].as_array() {
        println!("\nCopies:");
        for d in devices {
            let holds = match d["holds"].as_str() {
                Some("full") => "full copy",
                Some("part") => "part of it",
                _ => "no copy",
            };
            let heard = match d["heard"].as_u64() {
                _ if d["online"] == true => String::new(),
                Some(at) => format!(", offline, last heard from {}", ago(at)),
                None => ", offline".into(),
            };
            println!("  {} ({}): {holds}{heard}", text(d, "name"), text(d, "role"));
        }
    }
    if reply["versions"].as_array().is_some_and(|v| !v.is_empty()) {
        println!("\nVersions:");
        print_history(reply);
    }
}

/// The running pool that shows a full path, and the path inside that pool.
fn find_mounted(base: &Path, path: &str) -> Result<(PathBuf, String)> {
    let given = Path::new(path);
    // Follow links in the folder's name, but not a dead mount.
    let real = given.parent().and_then(|p| p.canonicalize().ok()).zip(given.file_name()).map(|(p, n)| p.join(n));
    for home in layout::private_homes(base)? {
        let Some(mount) = read_status(&home).ok().and_then(|s| s.mount) else { continue };
        for p in [Some(given), real.as_deref()].into_iter().flatten() {
            let inside = p.strip_prefix(&mount).map(Path::to_path_buf).or_else(|_| {
                let plain = |p: &Path| PathBuf::from(layout::nfc(&p.to_string_lossy()));
                plain(p).strip_prefix(plain(&mount)).map(Path::to_path_buf)
            });
            if let Ok(inside) = inside {
                return Ok((home, inside.to_str().context("the name is not valid text")?.to_string()));
            }
        }
    }
    bail!("{path:?} is not in a pool that is mounted now")
}

/// The pool `kfs leave` acts on when no --pool is given: only if there is exactly one.
fn only_pool(base: &Path) -> Result<PathBuf> {
    let mut homes = layout::private_homes(base)?;
    match homes.len() {
        1 => Ok(homes.remove(0)),
        0 => bail!("you have no pools"),
        n => bail!("you have {n} pools; choose one with --pool NAME (see `kfs pools`)"),
    }
}

/// Saved values, and where each comes from.
fn describe(saved: settings::Saved) -> String {
    let cache = match saved.cache {
        Some(c) => format!("{} (saved)", human(c)),
        None => format!("{} (default)", human(settings::DEFAULT_CACHE)),
    };
    let replicas = match saved.replicas {
        Some(r) => format!("{r} (saved)"),
        None => format!("{} (default)", settings::DEFAULT_REPLICAS),
    };
    format!("cache {cache}, replicas {replicas}")
}

fn next_step(base: &Path, name: &str) -> String {
    if supervisor::running(base) {
        "The running kfs will mount it in a few seconds.".into()
    } else {
        format!("Run `kfs start` to mount all your pools, or `kfs start --pool {name:?}` for just this one.")
    }
}

/// Whether this device could be turned off without taking its own files away from
/// the pool. None when there is nothing to say.
fn copies_line(s: &node::Status) -> Option<String> {
    if s.only_here == 0 && s.unindexed == 0 {
        return (s.shared > 0).then(|| "All your files have a copy on another device".into());
    }
    if s.only_here == 0 {
        let files = if s.unindexed == 1 { "1 file".to_string() } else { format!("{} files", s.unindexed) };
        return Some(format!("{files} still being indexed"));
    }
    let (count, verb) = if s.only_here == 1 { ("1 file".to_string(), "exists") } else { (format!("{} files", s.only_here), "exist") };
    let mut line = format!("{count} ({}) {verb} only on this device", human(s.only_here_bytes));
    if s.unindexed > 0 {
        line.push_str(&format!(", {} still being indexed", s.unindexed));
    }
    Some(line)
}

fn kfs_note(kfs: &Option<node::KfsStatus>) -> String {
    let Some(k) = kfs else { return String::new() };
    let Some(version) = &k.version else {
        return ", older than the first kfs that reports its version".into();
    };
    let build = if k.build == 0 { "unknown build".into() } else { format!("build {}", k.build) };
    let older = if k.older { ", older kfs" } else { "" };
    format!(", kfs {version} ({build}){older}")
}

fn print_status(s: &node::Status) {
    println!("Pool {:?}: {} files, this device is {}{}", s.pool, s.files, s.role.as_deref().unwrap_or("not a member yet"), kfs_note(&s.kfs));
    if let Some(w) = &s.waiting {
        println!("Note: {w}");
    }
    if let Some(n) = s.deletes_paused {
        println!("Deleting is paused after {n} files. Run `kfs deletes undo` to bring them back or `kfs deletes allow` to go on");
    }
    println!("Added {} files", s.shared);
    if let Some(line) = copies_line(s) {
        println!("{line}");
    }
    match s.last_copies {
        0 => {}
        1 => println!("1 file from another member has its last copy on this device"),
        n => println!("{n} files from other members have their last copy on this device"),
    }
    match s.unavailable {
        0 => {}
        1 => println!("1 file is unavailable until the device holding it comes online"),
        n => println!("{n} files are unavailable until the devices holding them come online"),
    }
    println!("Holding {} of {} for the pool", human(s.cached), human(s.cache_limit));
    for p in &s.peers {
        let state = if p.online { "online " } else { "offline" };
        println!("  {state} {} ({}, {}): holds {} files, sent you {}{}", p.name, p.role, p.id, p.files, human(p.downloaded), kfs_note(&p.kfs));
    }
}

/// Becomes true on Ctrl-C or SIGTERM, and optionally when standard input closes.
fn stop_signal(stdin: bool) -> Result<watch::Receiver<bool>> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut int, mut term) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    let (tx, rx) = watch::channel(false);
    if stdin {
        let tx = tx.clone();
        // A plain thread: a blocked read on the runtime would delay shutdown.
        std::thread::spawn(move || {
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).ok();
            tx.send_replace(true);
        });
    }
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
async fn start_pool(home: &Path, user: &Path, args: StartArgs, stop: watch::Receiver<bool>) -> Result<()> {
    let cfg = Config::load(home)?;
    layout::validate(&cfg.name)?;
    let pool = cfg.name.clone();
    // Held until this pool has fully stopped, so that `kfs leave` can wait for it.
    let Some(_lock) = leave::try_lock(home)? else {
        bail!("{pool:?} is already running");
    };
    if leave::is_leaving(home) {
        bail!("leaving this pool was interrupted; run `kfs --pool {pool:?} leave --force` to finish");
    }
    let work = layout::work(home)?;
    let own = args.mount.is_none();
    let mount = if args.no_mount {
        None
    } else {
        if own && layout::old_mount_root(user) != layout::mount_root(user) {
            mount::clear_old(&layout::old_mount_root(user).join(&cfg.name)).await;
        }
        let path = args.mount.unwrap_or_else(|| layout::mount_root(user).join(&cfg.name));
        let dir = resolve(&path)?;
        if dir.starts_with(&work) || work.starts_with(&dir) || dir.is_symlink() {
            bail!("invalid mount point {}", path.display());
        }
        Some(dir)
    };
    let flags = settings::Saved { cache: args.cache, replicas: args.replicas };
    let set = node::Settings::new(home.to_owned(), work, args.relay, args.discovery, flags);
    let result = run(cfg, set, mount.clone(), &pool, stop).await;
    // Left there, it would look like the pool, and take files that nobody else gets.
    if let Some(dir) = mount.filter(|_| own) {
        std::fs::remove_dir(dir).ok(); // fails while mounted, or with files in it
    }
    result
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
    let mut mounted: Option<mount::Mounted> = None;
    let mut reporter = report::Reporter::default();
    let result = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = stop.wait_for(|s| *s) => break,
                _ = tick.tick() => {
                    // Stop the same way as on Ctrl-C, so `kfs leave` can finish.
                    if leave::is_leaving(&home) {
                        tracing::info!("{pool:?} is being left; stopping");
                        core.farewell().await;
                        break;
                    }
                    #[cfg(target_os = "macos")]
                    if let Some(m) = &mounted
                        && !m.is_live().await
                    {
                        tracing::warn!("{pool:?} was unmounted; mounting it again");
                        mounted = None;
                    }
                    // Only once there is something to show: a device that is still joining
                    // cannot read the pool, and a storage device never will.
                    if let Some(dir) = mount.as_ref().filter(|_| mounted.is_none() && core.readable()) {
                        mounted = Some(mount::mount(core.clone(), dir).await?);
                        println!("Pool {pool:?} is mounted at {}", dir.display());
                    }
                    core.set.reload();
                    let status = node::Status { mount: mount.clone().filter(|_| mounted.is_some()), ..core.status() };
                    reporter.update(&status);
                    write_private(&home.join("status.json"), &serde_json::to_vec(&status)?)?;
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
    fn status_before_devices_reported_versions() {
        let mut old = serde_json::to_value(status(0, 0, 0, 0)).unwrap();
        old.as_object_mut().unwrap().remove("kfs");
        old["peers"] = serde_json::json!([{
            "id": "ab", "name": "box", "role": "storage", "online": false,
            "removable": false, "files": 0, "downloaded": 0
        }]);
        let s: crate::node::Status = serde_json::from_value(old).unwrap();
        assert!(s.kfs.is_none() && s.peers[0].kfs.is_none());
    }

    #[test]
    fn discovery_is_opt_in_for_every_network_command() {
        use super::{Cli, Cmd, Parser};
        for command in ["start", "get link", "recover --from address"] {
            let parse = |flags: &str| {
                let args = format!("kfs {command} {flags}");
                Cli::try_parse_from(args.split_whitespace()).map(|cli| match cli.cmd {
                    Cmd::Start(args) => args.discovery,
                    Cmd::Get { discovery, .. } | Cmd::Recover { discovery, .. } => discovery,
                    _ => unreachable!(),
                })
            };
            for (flags, local, public) in [
                ("", false, false),
                ("--no-discovery", false, false),
                ("--local-discovery", true, false),
                ("--dht", false, true),
                ("--local-discovery --dht", true, true),
            ] {
                let d = parse(flags).unwrap();
                assert_eq!((d.local_discovery, d.dht), (local, public), "{command} {flags}");
            }
            assert!(parse("--no-discovery --dht").is_err());
            assert!(parse("--no-discovery --local-discovery").is_err());
        }
    }

    pub fn status(only_here: usize, only_here_bytes: u64, unindexed: usize, shared: usize) -> crate::node::Status {
        crate::node::Status {
            kfs: None,
            pid: 0,
            updated: 0,
            transfer: None,
            uptime: 0,
            pool: String::new(),
            id: String::new(),
            device: String::new(),
            role: None,
            waiting: None,
            mount: None,
            files: 0,
            shared,
            conflicts: 0,
            only_here,
            only_here_bytes,
            last_copies: 0,
            unindexed,
            unavailable: 0,
            cached: 0,
            cache_limit: 0,
            replicas: 0,
            history_days: Some(90),
            deletes_paused: None,
            peers: vec![],
        }
    }

    #[test]
    fn copies_lines() {
        use super::copies_line;
        assert_eq!(copies_line(&status(0, 0, 0, 3)).unwrap(), "All your files have a copy on another device");
        assert_eq!(copies_line(&status(0, 0, 0, 0)), None);
        assert_eq!(copies_line(&status(1, 2048, 0, 1)).unwrap(), "1 file (2.0 KB) exists only on this device");
        assert_eq!(copies_line(&status(2, 0, 0, 2)).unwrap(), "2 files (0 B) exist only on this device");
        assert_eq!(
            copies_line(&status(1, 5, 4, 2)).unwrap(),
            "1 file (5 B) exists only on this device, 4 still being indexed"
        );
        assert_eq!(copies_line(&status(0, 0, 1, 2)).unwrap(), "1 file still being indexed");
    }

    #[test]
    fn sizes() {
        assert_eq!(super::parse_size("500M"), Ok(500 << 20));
        assert_eq!(super::parse_size("2gb"), Ok(2 << 30));
        assert_eq!(super::parse_size("42"), Ok(42));
        assert!(super::parse_size("lots").is_err());
        assert!(super::parse_size("").is_err());
    }
}
